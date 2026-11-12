//! Tests d'acceptation verrouillés (WP317T) : `redeployer` (`re-deploy`) et `verifier_synchro`
//! (`check-sync`), contrat J3 (WP302, §6.3).
//!
//! Écrits contre les signatures et la documentation du contrat, sans lire d'implémentation. Modèles
//! YANG inventés, écrits ci-dessous ; le seul module appelé `tailf-ncs` est un module minimal écrit
//! pour ces tests (il ne déclare que `servicepoint`).
//!
//! Notes de conception :
//!
//! - Le service de test est un **rappel Rust** (`RappelService`) : il pose la MTU et une description
//!   sur chaque équipement nommé par l'instance ; l'équipement `r2` lit sa MTU dans une donnée hors
//!   instance (`/ex-svc:defaults/mtu`), les autres dans l'instance.
//! - « Appliquer » un plan, c'est ici fusionner `PlanService::cibles()` dans les configs gardées et
//!   garder `memoire_apres()` : `nos-services` n'a pas `nos-connect` (contrat WP302, §5.4), un test
//!   d'intégration ne peut pas nommer le connecteur de `nos-txn`. L'envoi réel est vérifié par WP316T
//!   et WP324T ; aucun message ne part ici (tout est calcul pur).
//! - Les états de départ passent par `CycleServices::calculer` (WP316) ou par
//!   `MemoireService::enregistrer` (WP315) : ces tests échouent d'abord sur ces corps tant qu'ils ne
//!   sont pas écrits.
//! - Aucun fichier `proptest-regressions/` : un cas de régression trouvé devient un test ordinaire.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_xml, encoder_edition_xml};
use nos_data::defauts::ModeDefauts;
use nos_data::diff::{GenreChangement, diff};
use nos_data::fusion::{OperationParDefaut, Suppression};
use nos_data::valeur::Valeur;
use nos_services::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::previsualisation::{
    FormatPrevisualisation, OptionsPrevisualisation, previsualiser,
};
use nos_services::redeploiement::{EcartService, EtatSynchroService, redeployer, verifier_synchro};
use nos_services::servicepoint::{Implementation, RappelService, RegistreServicePoint};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::{
    ContexteTemplate, EffetEquipement, Effets, FournisseurSchemas,
};
use nos_store::moteur::{IdEquipement, NumeroCommit};
use nos_txn::plan::{EmpreintePlan, EtapePlan, Plan};
use nos_txn::suivi::IdTransaction;
use nos_txn::transaction::{ModeProtection, PlanEquipement, PlanTransaction, SequenceEquipement};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const MODULE_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "urn:nos-test:tailf-ncs-minimal";
  prefix ncs;
  description "Module minimal de test : il ne déclare que l'extension servicepoint (inventé).";
  extension servicepoint {
    argument name;
  }
}
"#;

const MODULE_SVC: &str = r#"module ex-svc {
  yang-version 1.1;
  namespace "urn:nos-test:ex-svc";
  prefix svc;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key "name";
    ncs:servicepoint "vpn-p";
    leaf name { type string; }
    leaf mtu { type uint32; }
    leaf-list device { type string; }
  }
  container defaults {
    leaf mtu { type uint32; }
  }
}
"#;

const MODULE_EQ: &str = r#"module ex-eq {
  yang-version 1.1;
  namespace "urn:nos-test:ex-eq";
  prefix eq;
  container conf {
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint32; }
      leaf description { type string; }
    }
    list route {
      key "id";
      ordered-by user;
      leaf id { type string; }
    }
  }
}
"#;

const POINT: &str = "vpn-p";
const MTU: &str = "/ex-eq:conf/interface[nom='eth0']/mtu";
const DESCRIPTION: &str = "/ex-eq:conf/interface[nom='eth0']/description";

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect ; aucune assertion cachée)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn compiler(modules: &[&str]) -> Arc<ContexteYang> {
    let mut c = ConstructeurContexte::nouveau();
    for m in modules {
        c = ok(c.ajouter_module_texte(m, FormatSource::Yang), "module");
    }
    Arc::new(ok(c.compiler(), "compilation du schéma"))
}

fn schema_equipement() -> Arc<ContexteYang> {
    static S: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    S.get_or_init(|| compiler(&[MODULE_EQ])).clone()
}

fn schema_service() -> Arc<ContexteYang> {
    static S: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    S.get_or_init(|| compiler(&[MODULE_NCS, MODULE_SVC]))
        .clone()
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), "chemin")
}

fn id(nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&chemin(&format!("/ex-svc:vpn[name='{nom}']")))
}

struct Schemas;

impl FournisseurSchemas for Schemas {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        matches!(equipement, "r1" | "r2").then(schema_equipement)
    }
    fn profil(&self, equipement: &str) -> Option<String> {
        matches!(equipement, "r1" | "r2").then(|| "generique".to_owned())
    }
    fn equipements(&self) -> Vec<String> {
        vec!["r1".to_owned(), "r2".to_owned()]
    }
}

/// Service de test : pour chaque `device` de l'instance, l'interface `eth0` reçoit une MTU et une
/// description. `r2` lit sa MTU dans `/ex-svc:defaults/mtu` (donnée hors instance), les autres dans
/// l'instance.
struct RappelVpn;

impl RappelService for RappelVpn {
    fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        let donnees = contexte.donnees();
        let racine =
            donnees
                .obtenir(contexte.instance())
                .ok_or_else(|| ErreurService::RappelEchoue {
                    point: POINT.to_owned(),
                    raison: "instance absente".to_owned(),
                })?;
        let mut mtu = 0;
        let mut equipements = Vec::new();
        for enfant in racine.enfants() {
            match (enfant.nom(), enfant.valeur()) {
                ("mtu", Some(Valeur::Uint32(n))) => mtu = *n,
                ("device", Some(Valeur::Chaine(s))) => equipements.push(s.clone()),
                _ => {}
            }
        }
        let defaut = match donnees
            .obtenir(&chemin("/ex-svc:defaults/mtu"))
            .and_then(|v| v.valeur().cloned())
        {
            Some(Valeur::Uint32(n)) => n,
            _ => 0,
        };
        let mut effets = Vec::new();
        for equipement in equipements {
            let valeur = if equipement == "r2" { defaut } else { mtu };
            let nouvel = |c: &str, v: Option<Valeur>| EffetEquipement {
                equipement: equipement.clone(),
                chemin: chemin(c),
                operation: OperationTemplate::Fusion,
                valeur: v,
                insertion: None,
            };
            effets.push(nouvel("/ex-eq:conf/interface[nom='eth0']", None));
            effets.push(nouvel(MTU, Some(Valeur::Uint32(valeur))));
            effets.push(nouvel(DESCRIPTION, Some(Valeur::Chaine("vpn".to_owned()))));
        }
        Ok(Effets::nouveau(effets))
    }
}

fn cycle_avec_point(enregistrer: bool) -> CycleServices {
    let registre = RegistreServicePoint::nouveau();
    if enregistrer {
        ok(
            registre.enregistrer(POINT, Implementation::Rappel(Arc::new(RappelVpn))),
            "enregistrement du point",
        );
    }
    CycleServices::nouveau(Arc::new(registre), Arc::new(Schemas))
}

fn donnees_service(mtu: u32, defaut: u32, equipements: &[&str]) -> ArbreDonnees {
    let devices: String = equipements
        .iter()
        .map(|d| format!("<device>{d}</device>"))
        .collect();
    let xml = format!(
        "<vpn xmlns=\"urn:nos-test:ex-svc\"><name>v1</name><mtu>{mtu}</mtu>{devices}</vpn>\
         <defaults xmlns=\"urn:nos-test:ex-svc\"><mtu>{defaut}</mtu></defaults>"
    );
    ok(
        decoder_xml(
            &schema_service(),
            xml.as_bytes(),
            &OptionsDecodage::default(),
        ),
        "données de service",
    )
}

fn config_equipement() -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(schema_equipement());
    ok(a.definir_texte(&chemin(MTU), "1500"), "mtu");
    ok(
        a.definir_texte(&chemin(DESCRIPTION), "ancienne"),
        "description",
    );
    a
}

/// Change une feuille d'un équipement (changement hors bande) et rend les nouvelles configs.
fn hors_bande(
    configs: &EtatEquipements,
    equipement: &str,
    c: &str,
    texte: &str,
) -> EtatEquipements {
    let mut copie = configs.clone();
    match copie.get_mut(equipement) {
        Some(arbre) => ok(
            arbre.definir_texte(&chemin(c), texte),
            "changement hors bande",
        ),
        None => panic!("équipement {equipement} absent"),
    }
    copie
}

fn entree<'a>(
    donnees: &'a ArbreDonnees,
    configs: &'a EtatEquipements,
    memoire: &'a MemoireService,
) -> EntreeCycle<'a> {
    EntreeCycle {
        donnees,
        configs,
        memoire,
        operations: &[],
    }
}

/// « Applique » : les configs voulues du plan remplacent celles des équipements touchés.
fn appliquer(configs: &EtatEquipements, plan: &PlanService) -> EtatEquipements {
    let mut apres = configs.clone();
    for (nom, cible) in plan.cibles() {
        apres.insert(nom.clone(), cible.clone());
    }
    apres
}

/// Service `v1` créé sur `devices`, appliqué : l'état de départ des scénarios.
struct Monde {
    cycle: CycleServices,
    donnees: ArbreDonnees,
    configs: EtatEquipements,
    memoire: MemoireService,
}

fn monde(mtu: u32, defaut: u32, devices: &[&str]) -> Monde {
    let cycle = cycle_avec_point(true);
    let donnees = donnees_service(mtu, defaut, devices);
    let mut configs = EtatEquipements::new();
    configs.insert("r1".to_owned(), config_equipement());
    configs.insert("r2".to_owned(), config_equipement());
    let memoire = MemoireService::nouvelle();
    let operations = [OperationService::Creer {
        instance: id("v1"),
        point: POINT.to_owned(),
    }];
    let plan = ok(
        cycle.calculer(&EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &operations,
        }),
        "création de départ",
    );
    let configs = appliquer(&configs, &plan);
    let memoire = plan.memoire_apres().clone();
    Monde {
        cycle,
        donnees,
        configs,
        memoire,
    }
}

fn ecart_mtu(attendu: &str, trouve: Option<&str>) -> EcartService {
    EcartService {
        equipement: "r1".to_owned(),
        chemin: chemin(MTU),
        attendu: Some(attendu.to_owned()),
        trouve: trouve.map(str::to_owned),
    }
}

/// `PlanEquipement` de J1 de `r1` : l'édition nette entre deux configs, comme `calculer_plan`.
fn plan_transaction_r1(avant: &ArbreDonnees, apres: &ArbreDonnees) -> PlanTransaction {
    let difference = ok(diff(avant, apres), "différence");
    let edition = difference.en_edition(Suppression::Delete);
    let charge = ok(
        encoder_edition_xml(&edition, &OptionsEncodage::default()),
        "encodage",
    )
    .into_bytes();
    let equipement = ok(IdEquipement::nouveau("r1"), "identifiant d'équipement");
    let plan = Plan {
        id: IdTransaction::nouveau(),
        equipement: equipement.clone(),
        version_base: NumeroCommit(1),
        cible: IdDatastore::Running,
        difference,
        voulue: apres.clone(),
        edition_envoyee: edition,
        charge,
        etapes: vec![EtapePlan::Editer(IdDatastore::Running)],
        empreinte: EmpreintePlan::depuis_octets([1; 32]),
        operation_defaut: OperationParDefaut::default(),
        empreinte_schema: apres.empreinte_schema(),
        mode_defauts: ModeDefauts::Reduire,
    };
    PlanTransaction {
        id: IdTransaction::nouveau(),
        equipements: vec![PlanEquipement {
            plan,
            sequence: SequenceEquipement {
                equipement,
                mode: ModeProtection::RunningSeul,
                preparation: Vec::new(),
                decision: Vec::new(),
                fin: Vec::new(),
            },
        }],
        empreinte: EmpreintePlan::depuis_octets([7; 32]),
        confirme: None,
        jeton: "nos-test".to_owned(),
        delai_decision: Duration::from_secs(120),
        annexes: std::collections::BTreeMap::new(),
    }
}

fn effet(equipement: &str, c: &str, valeur: Option<Valeur>) -> EffetEquipement {
    EffetEquipement {
        equipement: equipement.to_owned(),
        chemin: chemin(c),
        operation: OperationTemplate::Fusion,
        valeur,
        insertion: None,
    }
}

// ---------------------------------------------------------------------------------------
// check-sync
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-CHECKSYNC-02
#[test]
fn check_sync_en_phase() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    let etat = ok(
        verifier_synchro(
            &m.cycle,
            &entree(&m.donnees, &m.configs, &m.memoire),
            &m.configs,
            &id("v1"),
        ),
        "verifier_synchro",
    );
    assert_eq!(etat, EtatSynchroService::Synchronise);
}

// exigence: NSO-SERVICE-CHECKSYNC-04, NSO-SERVICE-CHECKSYNC-01
#[test]
fn check_sync_detecte_ecart_hors_bande() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    // La MTU posée par le service est changée à la main sur `r1` : la mémoire ne le sait pas, seule la
    // config relue le montre.
    let reelles = hors_bande(&m.configs, "r1", MTU, "1400");
    let etat = ok(
        verifier_synchro(
            &m.cycle,
            &entree(&m.donnees, &m.configs, &m.memoire),
            &reelles,
            &id("v1"),
        ),
        "verifier_synchro",
    );
    assert_eq!(
        etat,
        EtatSynchroService::NonSynchronise {
            ecarts: vec![ecart_mtu("9000", Some("1400"))]
        }
    );
}

// exigence: NSO-SERVICE-CHECKSYNC-01
#[test]
fn check_sync_ne_modifie_rien() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    let reelles = hors_bande(&m.configs, "r1", MTU, "1400");
    let (reelles_avant, configs_avant, memoire_avant, donnees_avant) = (
        reelles.clone(),
        m.configs.clone(),
        m.memoire.clone(),
        m.donnees.clone(),
    );
    let etat = ok(
        verifier_synchro(
            &m.cycle,
            &entree(&m.donnees, &m.configs, &m.memoire),
            &reelles,
            &id("v1"),
        ),
        "verifier_synchro",
    );
    assert!(matches!(etat, EtatSynchroService::NonSynchronise { .. }));
    assert_eq!(reelles, reelles_avant);
    assert_eq!(m.configs, configs_avant);
    assert_eq!(m.memoire, memoire_avant);
    assert_eq!(m.donnees, donnees_avant);
}

// exigence: NSO-SERVICE-CHECKSYNC-04
#[test]
fn check_sync_equipement_absent_des_reelles() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    // `r1` n'est pas dans les configs relues : il est vu vide, un écart par chemin du service.
    let mut reelles = m.configs.clone();
    reelles.remove("r1");
    let etat = ok(
        verifier_synchro(
            &m.cycle,
            &entree(&m.donnees, &m.configs, &m.memoire),
            &reelles,
            &id("v1"),
        ),
        "verifier_synchro",
    );
    let ecarts = match etat {
        EtatSynchroService::NonSynchronise { ecarts } => ecarts,
        EtatSynchroService::Synchronise => panic!("un équipement absent n'est pas en phase"),
    };
    let modifications_r1 = ok(m.memoire.modifications(&id("v1")), "modifications")
        .into_iter()
        .filter(|x| x.equipement == "r1")
        .count();
    assert!(
        modifications_r1 >= 2,
        "MTU et description sont écrites sur r1"
    );
    assert_eq!(
        ecarts.len(),
        modifications_r1,
        "un écart par chemin du service"
    );
    assert!(
        ecarts
            .iter()
            .all(|e| e.equipement == "r1" && e.trouve.is_none()),
        "{ecarts:?}"
    );
    assert!(ecarts.contains(&ecart_mtu("9000", None)), "{ecarts:?}");
    assert!(
        ecarts
            .iter()
            .any(|e| e.chemin == chemin(DESCRIPTION) && e.attendu.as_deref() == Some("vpn")),
        "{ecarts:?}"
    );
    // Triés par (équipement, chemin).
    let mut tries = ecarts.clone();
    tries.sort_by(|a, b| (&a.equipement, &a.chemin).cmp(&(&b.equipement, &b.chemin)));
    assert_eq!(ecarts, tries);
}

// exigence: NSO-SERVICE-CHECKSYNC-04
#[test]
fn check_sync_noeud_partage_valeur_ecrasee() {
    // v1 pose 1400, v2 pose 9000 sur la même feuille : la config vaut 9000. L'écart est pour v1 (elle
    // attendait 1400), pas pour v2.
    let cycle = cycle_avec_point(false);
    let donnees = ArbreDonnees::nouveau(schema_service());
    let mut configs = EtatEquipements::new();
    configs.insert("r1".to_owned(), config_equipement());
    let mut memoire = MemoireService::nouvelle();
    for (nom, valeur) in [("v1", 1400), ("v2", 9000)] {
        let effets = Effets::nouveau(vec![effet("r1", MTU, Some(Valeur::Uint32(valeur)))]);
        let _nettes = ok(
            memoire.enregistrer(&id(nom), &mut configs, &effets),
            "enregistrer",
        );
    }
    let e = entree(&donnees, &configs, &memoire);
    let premiere = ok(verifier_synchro(&cycle, &e, &configs, &id("v1")), "v1");
    assert_eq!(
        premiere,
        EtatSynchroService::NonSynchronise {
            ecarts: vec![ecart_mtu("1400", Some("9000"))]
        }
    );
    let seconde = ok(verifier_synchro(&cycle, &e, &configs, &id("v2")), "v2");
    assert_eq!(seconde, EtatSynchroService::Synchronise);
}

// exigence: NSO-SERVICE-CHECKSYNC-04
#[test]
fn check_sync_ordre_des_listes_ordered_by_user_non_compare() {
    let cycle = cycle_avec_point(false);
    let donnees = ArbreDonnees::nouveau(schema_service());
    let mut configs = EtatEquipements::new();
    configs.insert("r1".to_owned(), ArbreDonnees::nouveau(schema_equipement()));
    let mut memoire = MemoireService::nouvelle();
    let mut effets = Vec::new();
    for route in ["a", "b"] {
        let mut e = effet("r1", &format!("/ex-eq:conf/route[id='{route}']"), None);
        e.insertion = Some(nos_services::template::evaluation::PositionInsertion::Dernier);
        effets.push(e);
    }
    let _nettes = ok(
        memoire.enregistrer(&id("v1"), &mut configs, &Effets::nouveau(effets)),
        "enregistrer",
    );
    let e = entree(&donnees, &configs, &memoire);

    // Mêmes routes dans l'ordre inverse : l'ordre n'est pas comparé, seule la présence l'est.
    let mut inversee = ArbreDonnees::nouveau(schema_equipement());
    for route in ["b", "a"] {
        ok(
            inversee.creer(&chemin(&format!("/ex-eq:conf/route[id='{route}']"))),
            "route",
        );
    }
    let mut reelles = EtatEquipements::new();
    reelles.insert("r1".to_owned(), inversee);
    let etat = ok(
        verifier_synchro(&cycle, &e, &reelles, &id("v1")),
        "verifier_synchro",
    );
    assert_eq!(etat, EtatSynchroService::Synchronise);

    // Une route absente est un écart.
    let mut partielle = ArbreDonnees::nouveau(schema_equipement());
    ok(
        partielle.creer(&chemin("/ex-eq:conf/route[id='b']")),
        "route",
    );
    let mut reelles = EtatEquipements::new();
    reelles.insert("r1".to_owned(), partielle);
    let etat = ok(
        verifier_synchro(&cycle, &e, &reelles, &id("v1")),
        "verifier_synchro",
    );
    match etat {
        EtatSynchroService::NonSynchronise { ecarts } => assert!(
            ecarts
                .iter()
                .any(|x| x.chemin == chemin("/ex-eq:conf/route[id='a']") && x.trouve.is_none()),
            "{ecarts:?}"
        ),
        EtatSynchroService::Synchronise => panic!("la route a manque"),
    }
}

// exigence: NSO-SERVICE-CHECKSYNC-01
#[test]
fn check_sync_instance_inconnue() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    let r = verifier_synchro(
        &m.cycle,
        &entree(&m.donnees, &m.configs, &m.memoire),
        &m.configs,
        &id("v9"),
    );
    assert!(
        matches!(r, Err(ErreurService::InstanceInconnue { .. })),
        "{r:?}"
    );
}

// ---------------------------------------------------------------------------------------
// re-deploy
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-REDEPLOY-01
#[test]
fn redeploy_corrige_ecart() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    // Après un `sync-from` qui a intégré le changement hors bande : les copies gardées sont à jour.
    let configs_a_jour = hors_bande(&m.configs, "r1", MTU, "1400");
    let plan = ok(
        redeployer(
            &m.cycle,
            &entree(&m.donnees, &configs_a_jour, &m.memoire),
            &id("v1"),
        ),
        "redeployer",
    );
    // Le plan ne contient que la feuille qui a dérivé.
    assert_eq!(
        plan.equipements_touches().into_iter().collect::<Vec<_>>(),
        vec!["r1".to_owned()]
    );
    let changements = match plan.differences().get("r1") {
        Some(d) => d.changements().to_vec(),
        None => panic!("r1 doit être dans le plan"),
    };
    assert_eq!(changements.len(), 1, "{changements:?}");
    assert_eq!(changements[0].chemin, chemin(MTU));
    assert_eq!(
        changements[0].genre,
        GenreChangement::ValeurModifiee {
            avant: Valeur::Uint32(1400),
            apres: Valeur::Uint32(9000)
        }
    );
    // Le plan est celui d'une opération `Modifier` de l'instance, avec son point.
    assert!(matches!(
        plan.operations(),
        [OperationService::Modifier { instance, point }] if *instance == id("v1") && point == POINT
    ));
    // Après application, le contrôle est en phase.
    let apres = appliquer(&configs_a_jour, &plan);
    let memoire = plan.memoire_apres().clone();
    let etat = ok(
        verifier_synchro(
            &m.cycle,
            &entree(&m.donnees, &apres, &memoire),
            &apres,
            &id("v1"),
        ),
        "verifier_synchro",
    );
    assert_eq!(etat, EtatSynchroService::Synchronise);
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn redeploy_donnee_lue_changee() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    // La donnée hors instance que lit `r2` change : 1400 devient 1600.
    let mut donnees = m.donnees.clone();
    ok(
        donnees.definir_texte(&chemin("/ex-svc:defaults/mtu"), "1600"),
        "donnée lue",
    );
    let plan = ok(
        redeployer(
            &m.cycle,
            &entree(&donnees, &m.configs, &m.memoire),
            &id("v1"),
        ),
        "redeployer",
    );
    // Seul l'équipement qui la lit est touché, et la nouvelle valeur est propagée.
    assert_eq!(
        plan.equipements_touches().into_iter().collect::<Vec<_>>(),
        vec!["r2".to_owned()]
    );
    let changements = match plan.differences().get("r2") {
        Some(d) => d.changements().to_vec(),
        None => panic!("r2 doit être dans le plan"),
    };
    assert_eq!(changements.len(), 1, "{changements:?}");
    assert_eq!(changements[0].chemin, chemin(MTU));
    assert_eq!(
        changements[0].genre,
        GenreChangement::ValeurModifiee {
            avant: Valeur::Uint32(1400),
            apres: Valeur::Uint32(1600)
        }
    );
}

// exigence: NSO-SERVICE-REDEPLOY-05
#[test]
fn redeploy_sans_changement_plan_vide() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    let plan = ok(
        redeployer(
            &m.cycle,
            &entree(&m.donnees, &m.configs, &m.memoire),
            &id("v1"),
        ),
        "redeployer",
    );
    // Plan vide : aucun équipement touché, donc rien à envoyer à aucun simulateur ; mémoire identique.
    assert!(plan.est_vide());
    assert!(plan.equipements_touches().is_empty());
    assert!(plan.cibles().is_empty());
    assert!(!plan.memoire_modifiee());
    assert_eq!(plan.memoire_apres(), &m.memoire);
    let texte = ok(
        previsualiser(
            &plan,
            None,
            FormatPrevisualisation::Diff,
            &OptionsPrevisualisation::default(),
        ),
        "previsualiser",
    );
    assert_eq!(texte, "aucun changement\n");
}

// exigence: NSO-SERVICE-REDEPLOY-01
#[test]
fn redeploy_instance_inconnue() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    // Jamais créée : hors mémoire.
    let r = redeployer(
        &m.cycle,
        &entree(&m.donnees, &m.configs, &m.memoire),
        &id("v9"),
    );
    assert!(
        matches!(&r, Err(ErreurService::InstanceInconnue { instance }) if *instance == id("v9")),
        "{r:?}"
    );
    // Dans la mémoire mais absente des données : même erreur.
    let vides = ArbreDonnees::nouveau(schema_service());
    let r = redeployer(&m.cycle, &entree(&vides, &m.configs, &m.memoire), &id("v1"));
    assert!(
        matches!(&r, Err(ErreurService::InstanceInconnue { instance }) if *instance == id("v1")),
        "{r:?}"
    );
}

// exigence: NSO-SERVICE-REDEPLOY-01
#[test]
fn redeploy_point_de_service_non_enregistre() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    let sans_point = cycle_avec_point(false);
    let r = redeployer(
        &sans_point,
        &entree(&m.donnees, &m.configs, &m.memoire),
        &id("v1"),
    );
    assert!(
        matches!(r, Err(ErreurService::PointServiceInconnu { .. })),
        "{r:?}"
    );
}

// exigence: NSO-SERVICE-REDEPLOY-01
#[test]
fn redeploy_ignore_les_operations_de_l_entree() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    let configs_a_jour = hors_bande(&m.configs, "r1", MTU, "1400");
    let normal = ok(
        redeployer(
            &m.cycle,
            &entree(&m.donnees, &configs_a_jour, &m.memoire),
            &id("v1"),
        ),
        "redeployer",
    );
    // `entree.operations` est ignoré sans erreur, y compris pour l'instance redéployée.
    let operations = [OperationService::Supprimer { instance: id("v1") }];
    let avec_operations = ok(
        redeployer(
            &m.cycle,
            &EntreeCycle {
                donnees: &m.donnees,
                configs: &configs_a_jour,
                memoire: &m.memoire,
                operations: &operations,
            },
            &id("v1"),
        ),
        "redeployer avec operations",
    );
    assert_eq!(avec_operations.operations(), normal.operations());
    assert_eq!(avec_operations.cibles(), normal.cibles());
    assert_eq!(avec_operations.memoire_apres(), normal.memoire_apres());
    assert_eq!(
        avec_operations.equipements_touches(),
        normal.equipements_touches()
    );
}

// exigence: NSO-SERVICE-REDEPLOY-04, NSO-SERVICE-DRYRUN-04
#[test]
fn redeploy_dry_run_trois_formats() {
    let m = monde(9000, 1400, &["r1", "r2"]);
    let configs_a_jour = hors_bande(&m.configs, "r1", MTU, "1400");
    let plan = ok(
        redeployer(
            &m.cycle,
            &entree(&m.donnees, &configs_a_jour, &m.memoire),
            &id("v1"),
        ),
        "redeployer",
    );
    let (avant_r1, apres_r1) = match (configs_a_jour.get("r1"), plan.cibles().get("r1")) {
        (Some(a), Some(b)) => (a, b),
        _ => panic!("r1 doit être dans le plan"),
    };
    let pt = plan_transaction_r1(avant_r1, apres_r1);
    let options = OptionsPrevisualisation::default();
    let sortie = |f| {
        ok(
            previsualiser(&plan, Some(&pt), f, &options),
            "previsualiser",
        )
    };

    // Les trois formats montrent la même différence : la MTU de `r1`, rien d'autre.
    let natif = sortie(FormatPrevisualisation::Natif);
    assert!(natif.starts_with("équipement : r1\n"), "{natif}");
    assert!(natif.contains("<mtu>9000</mtu>"), "{natif}");
    assert!(
        !natif.contains("r2") && !natif.contains("description"),
        "{natif}"
    );

    let diff_texte = sortie(FormatPrevisualisation::Diff);
    assert_eq!(
        diff_texte,
        "équipement : r1\n\
- /ex-eq:conf/interface[nom='eth0']/mtu = 1400\n\
+ /ex-eq:conf/interface[nom='eth0']/mtu = 9000\n"
    );

    let xml = sortie(FormatPrevisualisation::Xml);
    assert!(
        xml.starts_with("<plan-service>\n") && xml.ends_with("</plan-service>\n"),
        "{xml}"
    );
    assert!(xml.contains("<equipement nom=\"r1\">"), "{xml}");
    assert!(xml.contains("9000"), "{xml}");
    assert!(!xml.contains("r2") && !xml.contains("description"), "{xml}");
}

// ---------------------------------------------------------------------------------------
// Propriété
// ---------------------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: NSO-SERVICE-REDEPLOY-05, BRIEF-TEST-2
    #[test]
    fn prop_redeploy_idempotent(
        mtu in 1000u32..9000,
        defaut in 1000u32..9000,
        r1 in any::<bool>(),
        r2 in any::<bool>(),
    ) {
        let mut devices = Vec::new();
        if r1 || !r2 {
            devices.push("r1");
        }
        if r2 {
            devices.push("r2");
        }
        let m = monde(mtu, defaut, &devices);
        // Le service est appliqué : un premier `redeployer`, puis un second, rendent un plan vide.
        let premier = ok(
            redeployer(&m.cycle, &entree(&m.donnees, &m.configs, &m.memoire), &id("v1")),
            "premier redeployer",
        );
        prop_assert!(premier.est_vide());
        prop_assert!(premier.equipements_touches().is_empty());
        let configs = appliquer(&m.configs, &premier);
        let memoire = premier.memoire_apres().clone();
        let second = ok(
            redeployer(&m.cycle, &entree(&m.donnees, &configs, &memoire), &id("v1")),
            "second redeployer",
        );
        prop_assert!(second.est_vide());
        prop_assert_eq!(second.memoire_apres(), &m.memoire);
        prop_assert_eq!(&configs, &m.configs);
    }
}
