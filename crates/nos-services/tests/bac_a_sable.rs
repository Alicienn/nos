//! Tests d'acceptation verrouillés (WP319T) : le bac à sable de `nos-services` (tester un service sans
//! équipement, `BRIEF-SIG-2`), selon le contrat WP302 §8 (version finale).
//!
//! Le bac à sable fait tourner **le même** `CycleServices::calculer` que la production, en mémoire :
//! aucun réseau, aucun magasin, aucun fichier, aucune `async`. Ce fichier n'ouvre aucune socket et
//! n'utilise aucune connexion : chaque test est une fonction ordinaire.
//!
//! Les modèles et les templates sont inventés et écrits ici ; seuls les noms imposés par
//! l'interopérabilité (module `tailf-ncs` réduit à `servicepoint`, racine `config-template`, noms
//! `devices`, `device`, `name`, `config`) sont repris. Aucun fichier de fixture.
//!
//! Points laissés libres (le contrat ne les fixe pas) : le texte des messages d'erreur ; la forme
//! exacte du chemin dans une erreur de validation au-delà de « il nomme la feuille fautive » ; les
//! avertissements du plan ; le contenu de `Debug`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::erreurs::ErreurDonnees;
use nos_data::valeur::Valeur;
use nos_services::bac_a_sable::BacASable;
use nos_services::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::servicepoint::RegistreServicePoint;
use nos_services::template::Template;
use nos_services::template::evaluation::FournisseurSchemas;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

/// Module minimal de test (inventé) : il ne déclare que l'extension `servicepoint`.
const T_NCS: &str = r#"
module tailf-ncs {
  yang-version 1.1;
  namespace "urn:nos-test:tailf-ncs-minimal";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

/// Modèle de service (inventé) : trois listes, chacune liée à un point de service.
const T_SVC: &str = r#"
module t-svc {
  yang-version 1.1; namespace "urn:nos:test:svc"; prefix ts;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key nom;
    ncs:servicepoint "vpn-p1";
    leaf nom { type string; }
    leaf equipement { type string; }
    leaf mtu { type uint32; }
    leaf vrf { type string; }
  }
  list vpn-double {
    key nom;
    ncs:servicepoint "vpn-p2";
    leaf nom { type string; }
    leaf equipement { type string; }
    leaf secours { type string; }
  }
  list acl {
    key nom;
    ncs:servicepoint "acl-p3";
    leaf nom { type string; }
    leaf equipement { type string; }
  }
}
"#;

/// Modèle d'équipement (inventé) : `vrf` est une référence vers la liste `vrf` de l'équipement.
const T_EQUIP: &str = r#"
module t-equip {
  yang-version 1.1; namespace "urn:nos:test:equip"; prefix te;
  container systeme { leaf nom-hote { type string; } }
  list vrf {
    key nom;
    leaf nom { type string; }
    leaf rd { type string; }
  }
  list interface {
    key nom;
    leaf nom { type string; }
    leaf description { type string; }
    leaf mtu { type uint16 { range "68..9216"; } }
    leaf vrf { type leafref { path "/vrf/nom"; require-instance true; } }
  }
}
"#;

const TPL_VPN: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-p1">
  <devices xmlns="urn:nos-test:tailf-ncs-minimal">
    <device>
      <name>{/equipement}</name>
      <config>
        <interface xmlns="urn:nos:test:equip">
          <nom>{/nom}</nom>
          <description>vpn-{/nom}</description>
          <mtu>{/mtu}</mtu>
          <vrf>{/vrf}</vrf>
        </interface>
      </config>
    </device>
  </devices>
</config-template>
"#;

const TPL_DOUBLE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-p2">
  <devices xmlns="urn:nos-test:tailf-ncs-minimal">
    <device>
      <name>{/equipement}</name>
      <config>
        <interface xmlns="urn:nos:test:equip">
          <nom>{/nom}</nom>
          <description>double-{/nom}</description>
        </interface>
      </config>
    </device>
    <device>
      <name>{/secours}</name>
      <config>
        <interface xmlns="urn:nos:test:equip">
          <nom>{/nom}</nom>
          <description>double-{/nom}</description>
        </interface>
      </config>
    </device>
  </devices>
</config-template>
"#;

const TPL_ACL: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="acl-p3">
  <devices xmlns="urn:nos-test:tailf-ncs-minimal">
    <device>
      <name>{/equipement}</name>
      <config>
        <systeme xmlns="urn:nos:test:equip"><nom-hote>acl-{/nom}</nom-hote></systeme>
      </config>
    </device>
  </devices>
</config-template>
"#;

// --- Aides (aucune assertion ici : elles sont toutes dans les tests) ---

trait Attendu<T> {
    fn attendu(self) -> T;
}

impl<T, E: Debug> Attendu<T> for Result<T, E> {
    fn attendu(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("résultat attendu, obtenu l'erreur {e:?}"),
        }
    }
}

/// Contextes de service et d'équipement, compilés à neuf.
fn construire_modeles() -> (Arc<ContexteYang>, Arc<ContexteYang>) {
    let svc = ConstructeurContexte::nouveau()
        .ajouter_module_texte(T_NCS, FormatSource::Yang)
        .attendu()
        .ajouter_module_texte(T_SVC, FormatSource::Yang)
        .attendu()
        .compiler()
        .attendu();
    let equip = ConstructeurContexte::nouveau()
        .ajouter_module_texte(T_EQUIP, FormatSource::Yang)
        .attendu()
        .compiler()
        .attendu();
    (Arc::new(svc), Arc::new(equip))
}

fn modeles() -> &'static (Arc<ContexteYang>, Arc<ContexteYang>) {
    static M: OnceLock<(Arc<ContexteYang>, Arc<ContexteYang>)> = OnceLock::new();
    M.get_or_init(construire_modeles)
}

fn p(texte: &str) -> CheminDonnees {
    CheminDonnees::analyser(texte).attendu()
}

/// Registre avec les trois templates du modèle de service.
fn registre_complet() -> Arc<RegistreServicePoint> {
    let registre = RegistreServicePoint::nouveau();
    for (nom, source) in [
        ("vpn", TPL_VPN),
        ("vpn-double", TPL_DOUBLE),
        ("acl", TPL_ACL),
    ] {
        let t = Template::analyser(nom, source).attendu();
        registre.enregistrer_template(t).attendu();
    }
    Arc::new(registre)
}

/// Config d'un équipement : un nom d'hôte et la VRF « blanc ».
fn config_initiale(equip: &Arc<ContexteYang>, nom: &str) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(equip.clone());
    a.definir_texte(&p("/t-equip:systeme/nom-hote"), nom)
        .attendu();
    a.definir_texte(&p("/t-equip:vrf[nom='blanc']/rd"), "65000:1")
        .attendu();
    a
}

fn donnees_vides(svc: &Arc<ContexteYang>) -> ArbreDonnees {
    ArbreDonnees::nouveau(svc.clone())
}

fn ecrire(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    a.definir_texte(&p(chemin), texte).attendu();
}

fn ajouter_vpn(a: &mut ArbreDonnees, nom: &str, equipement: &str, mtu: u32) {
    let base = format!("/t-svc:vpn[nom='{nom}']");
    ecrire(a, &format!("{base}/equipement"), equipement);
    ecrire(a, &format!("{base}/mtu"), &mtu.to_string());
}

fn id_vpn(nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&p(&format!("/t-svc:vpn[nom='{nom}']")))
}

fn creer_vpn(nom: &str) -> OperationService {
    OperationService::Creer {
        instance: id_vpn(nom),
        point: "vpn-p1".to_owned(),
    }
}

/// Valeur d'une feuille d'un arbre, si elle existe.
fn valeur(a: &ArbreDonnees, chemin: &str) -> Option<Valeur> {
    a.obtenir(&p(chemin)).and_then(|v| v.valeur().cloned())
}

fn texte(s: &str) -> Option<Valeur> {
    Some(Valeur::Chaine(s.to_owned()))
}

/// Un bac avec les équipements donnés (config initiale de chaque) et les données de service.
fn bac_avec(
    registre: &Arc<RegistreServicePoint>,
    equipements: &[&str],
    donnees: ArbreDonnees,
) -> BacASable {
    let (_, equip) = modeles();
    let mut bac = BacASable::nouveau(registre.clone());
    for nom in equipements {
        bac.ajouter_equipement(
            nom,
            "profil-test",
            equip.clone(),
            config_initiale(equip, nom),
        )
        .attendu();
    }
    bac.charger_donnees(donnees);
    bac
}

/// Fournisseur de schémas de la production, bâti sur les mêmes équipements que le bac.
struct Fournisseur(BTreeMap<String, Arc<ContexteYang>>);

impl FournisseurSchemas for Fournisseur {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        self.0.get(equipement).cloned()
    }

    fn profil(&self, equipement: &str) -> Option<String> {
        self.0
            .contains_key(equipement)
            .then(|| "profil-test".to_owned())
    }

    fn equipements(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }
}

/// Le plan de `CycleServices::calculer` (celui de la production) pour les mêmes entrées que le bac.
fn plan_du_cycle(
    registre: &Arc<RegistreServicePoint>,
    equipements: &[&str],
    donnees: &ArbreDonnees,
    operations: &[OperationService],
) -> PlanService {
    let (_, equip) = modeles();
    let fournisseur = Fournisseur(
        equipements
            .iter()
            .map(|n| ((*n).to_owned(), equip.clone()))
            .collect(),
    );
    let configs: EtatEquipements = equipements
        .iter()
        .map(|n| ((*n).to_owned(), config_initiale(equip, n)))
        .collect();
    let cycle = CycleServices::nouveau(registre.clone(), Arc::new(fournisseur));
    let memoire = MemoireService::nouvelle();
    cycle
        .calculer(&EntreeCycle {
            donnees,
            configs: &configs,
            memoire: &memoire,
            operations,
        })
        .attendu()
}

/// Les entrées (noms) d'un dossier, pour comparer avant et après.
fn lister(dossier: &std::path::Path) -> BTreeSet<String> {
    match std::fs::read_dir(dossier) {
        Ok(entrees) => entrees
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => BTreeSet::new(),
    }
}

// --- Tests ---

// exigence: BRIEF-SIG-2
#[test]
fn bac_a_sable_execution_synchrone_sans_reseau() {
    let (svc, _) = modeles();
    let mut donnees = donnees_vides(svc);
    ecrire(&mut donnees, "/t-svc:vpn-double[nom='d1']/equipement", "r1");
    ecrire(&mut donnees, "/t-svc:vpn-double[nom='d1']/secours", "r2");
    let mut bac = bac_avec(&registre_complet(), &["r1", "r2"], donnees);

    // Appel depuis une fonction ordinaire : `executer` n'est pas asynchrone (sinon, ceci ne compile pas).
    let resultat = bac.executer(&[OperationService::Creer {
        instance: IdInstance::depuis_chemin(&p("/t-svc:vpn-double[nom='d1']")),
        point: "vpn-p2".to_owned(),
    }]);
    assert!(resultat.is_ok(), "exécution attendue : {resultat:?}");
    let Ok(resultat) = resultat else { return };

    assert!(!resultat.plan.est_vide());
    let touches: BTreeSet<String> = resultat.plan.equipements_touches();
    assert_eq!(touches, BTreeSet::from(["r1".to_owned(), "r2".to_owned()]));
    for eq in ["r1", "r2"] {
        let config = bac.config(eq);
        assert!(config.is_some(), "config de {eq}");
        let Some(config) = config else { return };
        assert_eq!(
            valeur(config, "/t-equip:interface[nom='d1']/description"),
            texte("double-d1"),
            "équipement {eq}"
        );
    }
}

// exigence: BRIEF-SIG-2
#[test]
fn bac_a_sable_parite_avec_cycle() {
    let (svc, _) = modeles();
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);
    ajouter_vpn(&mut donnees, "v2", "r2", 9000);
    ecrire(&mut donnees, "/t-svc:vpn[nom='v2']/vrf", "blanc");
    let operations = [creer_vpn("v1"), creer_vpn("v2")];
    let registre = registre_complet();

    let mut bac = bac_avec(&registre, &["r1", "r2"], donnees.clone());
    let resultat = bac.executer(&operations).attendu();
    let plan_cycle = plan_du_cycle(&registre, &["r1", "r2"], &donnees, &operations);

    assert_eq!(resultat.plan.differences(), plan_cycle.differences());
    assert_eq!(resultat.plan.memoire_apres(), plan_cycle.memoire_apres());
    assert_eq!(bac.memoire(), plan_cycle.memoire_apres());
    assert_eq!(
        resultat.plan.equipements_touches(),
        BTreeSet::from(["r1".to_owned(), "r2".to_owned()])
    );
    // Les configs du bac sont les cibles du plan.
    for eq in ["r1", "r2"] {
        assert_eq!(
            bac.config(eq),
            plan_cycle.cibles().get(eq),
            "config de {eq}"
        );
    }
}

// exigence: BRIEF-SIG-2
#[test]
fn bac_a_sable_rapidite_execution() {
    let debut = Instant::now();
    let (svc, equip) = construire_modeles();
    let registre = registre_complet();
    let mut donnees = donnees_vides(&svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);
    let mut bac = BacASable::nouveau(registre);
    for nom in ["r1", "r2"] {
        bac.ajouter_equipement(
            nom,
            "profil-test",
            equip.clone(),
            config_initiale(&equip, nom),
        )
        .attendu();
    }
    bac.charger_donnees(donnees);
    let resultat = bac.executer(&[creer_vpn("v1")]).attendu();
    let duree = debut.elapsed();

    assert!(!resultat.plan.est_vide());
    assert!(
        duree < Duration::from_secs(2),
        "cycle complet en {duree:?} (limite 2 s)"
    );
}

// exigence: BRIEF-SIG-2
#[test]
fn bac_a_sable_nettoyage_disque() {
    const VARIABLE_ENFANT: &str = "NOS_BAC_NETTOYAGE_ENFANT";
    let (svc, _) = modeles();
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);

    if std::env::var_os(VARIABLE_ENFANT).is_some() {
        // Processus enfant : son dossier temporaire (TMPDIR) et son dossier courant sont le dossier
        // réservé, vide au départ ; le bac à sable ne doit rien y laisser.
        let temporaire = std::env::temp_dir();
        let courant = std::env::current_dir().unwrap_or_else(|_| temporaire.clone());
        let avant_tmp = lister(&temporaire);
        let avant_cwd = lister(&courant);
        let mut bac = bac_avec(&registre_complet(), &["r1"], donnees);
        let resultat = bac.executer(&[creer_vpn("v1")]).attendu();
        assert!(!resultat.plan.est_vide());
        assert!(avant_tmp.is_empty() && avant_cwd.is_empty());
        assert!(
            lister(&temporaire).is_empty(),
            "fichier créé dans le dossier temporaire"
        );
        assert!(
            lister(&courant).is_empty(),
            "fichier créé dans le dossier courant"
        );
        return;
    }

    // Processus parent : dossier réservé à ce test, test relancé en enfant avec TMPDIR et le
    // dossier courant pointant dessus (aucune interférence avec les autres tests en parallèle).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let reserve =
        std::env::temp_dir().join(format!("nos-bac-nettoyage-{}-{nanos}", std::process::id()));
    assert!(std::fs::create_dir(&reserve).is_ok(), "dossier réservé");
    let sortie = std::process::Command::new(std::env::current_exe().attendu())
        .args(["bac_a_sable_nettoyage_disque", "--exact", "--nocapture"])
        .env(VARIABLE_ENFANT, "1")
        .env("TMPDIR", &reserve)
        .current_dir(&reserve)
        .output()
        .attendu();
    let restes = lister(&reserve);
    let _ = std::fs::remove_dir_all(&reserve);

    let texte = String::from_utf8_lossy(&sortie.stdout).into_owned();
    assert!(
        sortie.status.success() && texte.contains("1 passed"),
        "l'enfant doit exécuter le scénario : {texte} {}",
        String::from_utf8_lossy(&sortie.stderr)
    );
    assert!(
        restes.is_empty(),
        "rien ne doit rester sur le disque : {restes:?}"
    );
}

// exigence: BRIEF-SIG-2
#[test]
fn bac_a_sable_met_a_jour_configs_et_memoire() {
    let (svc, equip) = modeles();
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);
    let mut bac = bac_avec(&registre_complet(), &["r1", "r2"], donnees);
    assert!(bac.memoire().instances().is_empty());

    let resultat = bac.executer(&[creer_vpn("v1")]).attendu();
    assert_eq!(
        resultat.plan.equipements_touches(),
        BTreeSet::from(["r1".to_owned()])
    );

    let r1 = bac.config("r1");
    assert!(r1.is_some());
    let Some(r1) = r1 else { return };
    assert_eq!(
        valeur(r1, "/t-equip:interface[nom='v1']/mtu"),
        Some(Valeur::Uint16(1500))
    );
    assert_eq!(
        valeur(r1, "/t-equip:interface[nom='v1']/description"),
        texte("vpn-v1")
    );
    // La config d'origine est gardée.
    assert_eq!(valeur(r1, "/t-equip:systeme/nom-hote"), texte("r1"));

    // L'autre équipement n'a pas bougé ; un équipement inconnu n'a pas de config.
    assert_eq!(bac.config("r2"), Some(&config_initiale(equip, "r2")));
    assert!(bac.config("r9").is_none());

    assert_eq!(bac.memoire().instances(), vec![id_vpn("v1")]);
    assert!(bac.memoire().contient(&id_vpn("v1")));
    assert_eq!(bac.memoire(), resultat.plan.memoire_apres());
}

// exigence: BRIEF-SIG-2
#[test]
fn bac_a_sable_suppression_remet_config() {
    let (svc, equip) = modeles();
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);
    let mut bac = bac_avec(&registre_complet(), &["r1"], donnees);

    bac.executer(&[creer_vpn("v1")]).attendu();
    assert_ne!(bac.config("r1"), Some(&config_initiale(equip, "r1")));

    let resultat = bac
        .executer(&[OperationService::Supprimer {
            instance: id_vpn("v1"),
        }])
        .attendu();
    assert!(!resultat.plan.est_vide());
    assert_eq!(bac.config("r1"), Some(&config_initiale(equip, "r1")));
    assert!(bac.memoire().instances().is_empty());
    assert_eq!(bac.memoire(), &MemoireService::nouvelle());
}

// exigence: BRIEF-SIG-2
#[test]
fn bac_a_sable_modification_met_a_jour() {
    let (svc, _) = modeles();
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);
    let registre = registre_complet();
    let mut bac = bac_avec(&registre, &["r1"], donnees.clone());
    bac.executer(&[creer_vpn("v1")]).attendu();

    // Les données changent : la modification recalcule l'instance.
    ecrire(&mut donnees, "/t-svc:vpn[nom='v1']/mtu", "9000");
    bac.charger_donnees(donnees);
    let resultat = bac
        .executer(&[OperationService::Modifier {
            instance: id_vpn("v1"),
            point: "vpn-p1".to_owned(),
        }])
        .attendu();

    assert!(!resultat.plan.est_vide());
    let r1 = bac.config("r1");
    assert!(r1.is_some());
    let Some(r1) = r1 else { return };
    assert_eq!(
        valeur(r1, "/t-equip:interface[nom='v1']/mtu"),
        Some(Valeur::Uint16(9000))
    );
    assert_eq!(bac.memoire().instances(), vec![id_vpn("v1")]);
}

// exigence: BRIEF-TEST-1
#[test]
fn bac_a_sable_equipement_inconnu() {
    let (svc, equip) = modeles();
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v9", "r9", 1500);
    let mut bac = bac_avec(&registre_complet(), &["r1"], donnees);

    let refus = bac.executer(&[creer_vpn("v9")]);
    assert!(
        matches!(&refus, Err(ErreurService::SchemaEquipementAbsent { equipement }) if equipement == "r9"),
        "SchemaEquipementAbsent(r9) attendu, obtenu {refus:?}"
    );
    // Bac inchangé.
    assert_eq!(bac.config("r1"), Some(&config_initiale(equip, "r1")));
    assert!(bac.config("r9").is_none());
    assert!(bac.memoire().instances().is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn bac_a_sable_echec_atomique() {
    let (svc, equip) = modeles();
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);
    ajouter_vpn(&mut donnees, "v9", "r9", 1500);
    let mut bac = bac_avec(&registre_complet(), &["r1"], donnees);

    // v1 est calculable, v9 non : rien n'est gardé, pas même v1.
    let refus = bac.executer(&[creer_vpn("v1"), creer_vpn("v9")]);
    assert!(
        matches!(&refus, Err(ErreurService::SchemaEquipementAbsent { equipement }) if equipement == "r9"),
        "{refus:?}"
    );
    assert_eq!(bac.config("r1"), Some(&config_initiale(equip, "r1")));
    assert!(bac.memoire().instances().is_empty());

    // Le bac reste utilisable après l'erreur.
    let resultat = bac.executer(&[creer_vpn("v1")]).attendu();
    assert!(!resultat.plan.est_vide());
    assert_eq!(bac.memoire().instances(), vec![id_vpn("v1")]);
}

// exigence: BRIEF-TEST-1
#[test]
fn bac_a_sable_profil_vide_refuse() {
    let (_, equip) = modeles();
    let mut bac = BacASable::nouveau(registre_complet());

    // Profil vide.
    let refus = bac.ajouter_equipement("r1", "", equip.clone(), config_initiale(equip, "r1"));
    assert!(
        matches!(&refus, Err(ErreurService::EquipementInvalide { .. })),
        "profil vide : {refus:?}"
    );
    assert!(bac.config("r1").is_none(), "bac inchangé");

    // Identifiant vide.
    let refus = bac.ajouter_equipement(
        "",
        "profil-test",
        equip.clone(),
        config_initiale(equip, "x"),
    );
    assert!(
        matches!(&refus, Err(ErreurService::EquipementInvalide { .. })),
        "identifiant vide : {refus:?}"
    );

    // Premier ajout correct, puis identifiant déjà ajouté : la config d'origine reste.
    let origine = config_initiale(equip, "origine");
    bac.ajouter_equipement("r1", "profil-test", equip.clone(), origine.clone())
        .attendu();
    let refus = bac.ajouter_equipement(
        "r1",
        "profil-test",
        equip.clone(),
        config_initiale(equip, "autre"),
    );
    assert!(
        matches!(&refus, Err(ErreurService::EquipementInvalide { .. })),
        "identifiant déjà ajouté : {refus:?}"
    );
    assert_eq!(bac.config("r1"), Some(&origine));
}

// exigence: BRIEF-TEST-1
#[test]
fn bac_a_sable_config_sur_autre_schema_refusee() {
    let (svc, equip) = modeles();
    let mut bac = BacASable::nouveau(registre_complet());

    // La config est bâtie sur le schéma du service, pas sur celui donné pour l'équipement.
    let refus = bac.ajouter_equipement(
        "r1",
        "profil-test",
        equip.clone(),
        ArbreDonnees::nouveau(svc.clone()),
    );
    assert!(
        matches!(&refus, Err(ErreurService::EquipementInvalide { .. })),
        "{refus:?}"
    );
    assert!(bac.config("r1").is_none());
}

// exigence: NSO-SERVICE-MAPPING-03
#[test]
fn bac_a_sable_instance_sans_point_de_service() {
    let (svc, equip) = modeles();
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);
    let mut bac = bac_avec(&registre_complet(), &["r1"], donnees.clone());

    // Point jamais enregistré.
    let refus = bac.executer(&[OperationService::Creer {
        instance: id_vpn("v1"),
        point: "inconnu-p".to_owned(),
    }]);
    assert!(
        matches!(&refus, Err(ErreurService::PointServiceInconnu { point }) if point == "inconnu-p"),
        "{refus:?}"
    );
    assert_eq!(bac.config("r1"), Some(&config_initiale(equip, "r1")));
    assert!(bac.memoire().instances().is_empty());

    // Registre vide : même le bon point est inconnu.
    let vide = Arc::new(RegistreServicePoint::nouveau());
    let mut bac = bac_avec(&vide, &["r1"], donnees);
    let refus = bac.executer(&[creer_vpn("v1")]);
    assert!(
        matches!(&refus, Err(ErreurService::PointServiceInconnu { point }) if point == "vpn-p1"),
        "{refus:?}"
    );
    assert_eq!(bac.config("r1"), Some(&config_initiale(equip, "r1")));
}

// exigence: BRIEF-TEST-1
#[test]
fn bac_a_sable_sans_donnees_instance_inconnue() {
    let (_, equip) = modeles();
    let mut bac = BacASable::nouveau(registre_complet());
    bac.ajouter_equipement(
        "r1",
        "profil-test",
        equip.clone(),
        config_initiale(equip, "r1"),
    )
    .attendu();

    // Sans `charger_donnees`, aucune instance n'existe.
    let refus = bac.executer(&[creer_vpn("v1")]);
    assert!(
        matches!(&refus, Err(ErreurService::InstanceInconnue { .. })),
        "{refus:?}"
    );
    assert_eq!(bac.config("r1"), Some(&config_initiale(equip, "r1")));
}

// exigence: BRIEF-TEST-1
#[test]
fn bac_a_sable_donnees_invalides() {
    let (svc, equip) = modeles();

    // Une valeur du mauvais type est refusée dès la construction de l'arbre de données.
    let mut mauvais = donnees_vides(svc);
    let refus = mauvais.definir_texte(&p("/t-svc:vpn[nom='v1']/mtu"), "abc");
    assert!(refus.is_err(), "{refus:?}");

    // Ce que `executer` détecte : la config obtenue viole le schéma de l'équipement (référence
    // vers une VRF qui n'existe pas sur l'équipement).
    let mut donnees = donnees_vides(svc);
    ajouter_vpn(&mut donnees, "v1", "r1", 1500);
    ecrire(&mut donnees, "/t-svc:vpn[nom='v1']/vrf", "inconnue");
    let mut bac = bac_avec(&registre_complet(), &["r1"], donnees);

    let refus = bac.executer(&[creer_vpn("v1")]);
    let nomme = match &refus {
        Err(ErreurService::Donnees(d)) => match &**d {
            ErreurDonnees::Validation(rapport) => rapport
                .erreurs
                .iter()
                .any(|e| e.chemin.to_string().contains("interface[nom='v1']/vrf")),
            _ => false,
        },
        _ => false,
    };
    assert!(
        nomme,
        "Donnees(Validation) qui nomme la feuille fautive attendu, obtenu {refus:?}"
    );
    // Rien d'appliqué.
    assert_eq!(bac.config("r1"), Some(&config_initiale(equip, "r1")));
    assert!(bac.memoire().instances().is_empty());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, BRIEF-SIG-2
    #[test]
    fn prop_bac_a_sable_plan_egal_cycle(
        nb_equipements in 1usize..=3,
        instances in proptest::collection::vec((0usize..3, 68u32..=9216), 1..=4),
    ) {
        let (svc, _) = modeles();
        let noms: Vec<String> = (0..nb_equipements).map(|i| format!("r{i}")).collect();
        let refs: Vec<&str> = noms.iter().map(String::as_str).collect();

        let mut donnees = donnees_vides(svc);
        let mut operations = Vec::new();
        for (i, (cible, mtu)) in instances.iter().enumerate() {
            let nom = format!("v{i}");
            ajouter_vpn(&mut donnees, &nom, &noms[cible % nb_equipements], *mtu);
            operations.push(creer_vpn(&nom));
        }
        let registre = registre_complet();

        let mut premier = bac_avec(&registre, &refs, donnees.clone());
        let r1 = premier.executer(&operations).attendu();
        let plan_cycle = plan_du_cycle(&registre, &refs, &donnees, &operations);
        prop_assert_eq!(r1.plan.differences(), plan_cycle.differences());
        prop_assert_eq!(r1.plan.memoire_apres(), plan_cycle.memoire_apres());
        prop_assert_eq!(premier.memoire(), plan_cycle.memoire_apres());

        // Deux exécutions sur les mêmes entrées donnent le même plan.
        let mut second = bac_avec(&registre, &refs, donnees);
        let r2 = second.executer(&operations).attendu();
        prop_assert_eq!(r1.plan.differences(), r2.plan.differences());
        prop_assert_eq!(r1.plan.memoire_apres(), r2.plan.memoire_apres());
        prop_assert_eq!(r1.plan.equipements_touches(), r2.plan.equipements_touches());
    }
}
