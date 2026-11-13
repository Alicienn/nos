//! Tests d'acceptation verrouillés (WP317T) : prévisualisation (`dry-run`) des services, contrat J3
//! (WP302, §6.1) : `previsualiser` dans les trois formats, `FormatPrevisualisation`, options.
//!
//! Écrits contre les signatures et la documentation du contrat, sans lire d'implémentation. Modèles
//! YANG inventés, écrits ci-dessous.
//!
//! Notes de conception :
//!
//! - **Plans écrits à la main.** `PlanService::depuis_parties` et les champs publics de `Plan` et de
//!   `PlanTransaction` (J1, J2) sont des fonctions et des champs déjà écrits : les tests de mise en
//!   forme ne dépendent donc ni de FASTMAP (WP316) ni du registre de points de service (WP319). Seuls
//!   les tests qui ont besoin de compteurs et de pointeurs arrière passent par
//!   `MemoireService::enregistrer` (WP315).
//! - **« Envoi ».** `nos-services` n'a pas `nos-connect` (contrat WP302, §5.4) : un test d'intégration
//!   ne peut pas nommer le connecteur de `nos-txn`. L'envoi est donc représenté par un message
//!   `edit-config` fabriqué avec la `Plan::charge` de chaque équipement, comme le fait `appliquer_plan`
//!   (WP106) ; l'identité avec l'envoi réel de `nos-txn` est vérifiée par WP316T
//!   (`cycle_previsualisation_egale_envoi`) et par WP324T.
//! - Les formats sont écrits en entier dans les tests (texte du contrat, §6.1) ; les lignes d'un
//!   équipement avec `PlanTransaction` sont comparées à `Plan::resume()` (invariant `C7`).
//! - Aucun fichier `proptest-regressions/` : un cas de régression trouvé devient un test ordinaire.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{
    OptionsDecodage, OptionsEncodage, decoder_edition_xml, encoder_edition_xml,
};
use nos_data::defauts::ModeDefauts;
use nos_data::diff::diff;
use nos_data::fusion::{OperationParDefaut, Suppression};
use nos_data::valeur::Valeur;
use nos_services::cycle::{AvertissementService, OperationService, PlanService};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::previsualisation::{
    FormatPrevisualisation, OptionsPrevisualisation, previsualiser,
};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::{EffetEquipement, Effets};
use nos_store::moteur::{IdEquipement, NumeroCommit};
use nos_txn::plan::{EmpreintePlan, EtapePlan, Plan};
use nos_txn::suivi::IdTransaction;
use nos_txn::transaction::{ModeProtection, PlanEquipement, PlanTransaction, SequenceEquipement};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

/// Modèle d'équipement inventé : une liste d'interfaces et une liste de routes `ordered-by user`.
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
  }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect ; aucune assertion cachée)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Schéma de l'équipement, compilé une seule fois.
fn schema() -> Arc<ContexteYang> {
    static SCHEMA: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let constructeur = ok(
                ConstructeurContexte::nouveau().ajouter_module_texte(MODULE_EQ, FormatSource::Yang),
                "module ex-eq",
            );
            Arc::new(ok(constructeur.compiler(), "compilation du schéma"))
        })
        .clone()
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), "chemin")
}

fn instance(nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&chemin(&format!("/ex-svc:vpn[name='{nom}']")))
}

/// Config d'équipement : chaque couple (chemin, texte) est posé ; `entrees` sont des entrées
/// d'interface créées sans autre feuille que leur clé.
fn config(feuilles: &[(&str, &str)], entrees: &[&str]) -> ArbreDonnees {
    let mut arbre = ArbreDonnees::nouveau(schema());
    for (c, v) in feuilles {
        ok(arbre.definir_texte(&chemin(c), v), "feuille");
    }
    for nom in entrees {
        ok(
            arbre.creer(&chemin(&format!("/ex-eq:conf/interface[nom='{nom}']"))),
            "entrée",
        );
    }
    arbre
}

/// Un équipement du plan : son nom, sa config avant, sa config voulue.
type Equipement<'a> = (&'a str, &'a ArbreDonnees, &'a ArbreDonnees);

/// Plan de service construit à la main : un équipement n'y est que si sa différence n'est pas vide.
fn plan_service(
    equipements: &[Equipement<'_>],
    operations: Vec<OperationService>,
    avertissements: Vec<AvertissementService>,
    memoire: MemoireService,
) -> PlanService {
    let mut differences = BTreeMap::new();
    let mut cibles = EtatEquipements::new();
    for (nom, avant, apres) in equipements {
        let difference = ok(diff(avant, apres), "différence");
        if difference.est_vide() {
            continue;
        }
        differences.insert((*nom).to_owned(), difference);
        cibles.insert((*nom).to_owned(), (*apres).clone());
    }
    let modifiee = !operations.is_empty();
    PlanService::depuis_parties(
        operations,
        differences,
        cibles,
        memoire,
        modifiee,
        avertissements,
        BTreeMap::new(),
    )
}

/// Le `PlanEquipement` d'un équipement, avec la charge d'un vrai plan de J1 (`Plan::charge` est
/// l'encodage compact, sans enveloppe, de l'édition nette).
fn plan_equipement(
    nom: &str,
    avant: &ArbreDonnees,
    apres: &ArbreDonnees,
) -> Option<PlanEquipement> {
    let difference = ok(diff(avant, apres), "différence");
    if difference.est_vide() {
        return None;
    }
    let edition = difference.en_edition(Suppression::Delete);
    let charge = ok(
        encoder_edition_xml(&edition, &OptionsEncodage::default()),
        "encodage",
    )
    .into_bytes();
    let id = ok(IdEquipement::nouveau(nom), "identifiant d'équipement");
    let plan = Plan {
        id: IdTransaction::nouveau(),
        equipement: id.clone(),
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
    Some(PlanEquipement {
        plan,
        sequence: SequenceEquipement {
            equipement: id,
            mode: ModeProtection::RunningSeul,
            preparation: Vec::new(),
            decision: Vec::new(),
            fin: Vec::new(),
        },
    })
}

fn plan_transaction_de(plans: Vec<PlanEquipement>) -> PlanTransaction {
    PlanTransaction {
        id: IdTransaction::nouveau(),
        equipements: plans,
        empreinte: EmpreintePlan::depuis_octets([7; 32]),
        confirme: None,
        jeton: "nos-test".to_owned(),
        delai_decision: Duration::from_secs(120),
        annexes: BTreeMap::new(),
    }
}

/// `PlanTransaction` triée par nom d'équipement, comme celle de `nos-txn`.
fn plan_transaction(equipements: &[Equipement<'_>]) -> PlanTransaction {
    let mut plans: Vec<PlanEquipement> = equipements
        .iter()
        .filter_map(|(nom, avant, apres)| plan_equipement(nom, avant, apres))
        .collect();
    plans.sort_by(|a, b| a.sequence.equipement.cmp(&b.sequence.equipement));
    plan_transaction_de(plans)
}

fn creer(nom: &str) -> OperationService {
    OperationService::Creer {
        instance: instance(nom),
        point: "vpn-p".to_owned(),
    }
}

fn ecrire(
    options: &OptionsPrevisualisation,
    plan: &PlanService,
    pt: Option<&PlanTransaction>,
    f: FormatPrevisualisation,
) -> String {
    ok(previsualiser(plan, pt, f, options), "previsualiser")
}

/// Message `edit-config` tel que le simulateur d'équipement le reçoit : la charge du plan est le
/// contenu de `<config>` (`appliquer_plan`, WP106).
fn message_edit_config(charge: &[u8]) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(
        b"<rpc message-id=\"1\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><edit-config><target><running/></target><config>",
    );
    message.extend_from_slice(charge);
    message.extend_from_slice(b"</config></edit-config></rpc>");
    message
}

/// Le contenu de `<config>` d'un message `edit-config` reçu.
fn charge_recue(message: &[u8]) -> Vec<u8> {
    let debut = b"<config>";
    let fin = b"</config>";
    let i = message
        .windows(debut.len())
        .position(|f| f == debut)
        .map_or(0, |p| p + debut.len());
    let j = message
        .windows(fin.len())
        .rposition(|f| f == fin)
        .unwrap_or(message.len());
    message[i..j].to_vec()
}

/// Ce que reçoit chaque équipement quand on applique le plan (nom -> charge reçue).
fn octets_recus(pt: &PlanTransaction) -> BTreeMap<String, Vec<u8>> {
    pt.equipements
        .iter()
        .map(|e| {
            let message = message_edit_config(&e.plan.charge);
            (e.sequence.equipement.to_string(), charge_recue(&message))
        })
        .collect()
}

/// Sortie `Natif` attendue (texte du contrat, §6.1) : pour chaque équipement à plan non vide, dans
/// l'ordre alphabétique, `équipement : <nom>\n`, les octets reçus, `\n`.
fn natif_attendu(recus: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut sortie = Vec::new();
    for (nom, octets) in recus {
        sortie.extend_from_slice(format!("équipement : {nom}\n").as_bytes());
        sortie.extend_from_slice(octets);
        sortie.push(b'\n');
    }
    sortie
}

/// Sortie `Diff` attendue avec `PlanTransaction` : `Plan::resume` de chaque équipement, une ligne
/// vide entre deux équipements.
fn diff_attendu(pt: &PlanTransaction) -> String {
    let mut triees: Vec<&PlanEquipement> = pt.equipements.iter().collect();
    triees.sort_by(|a, b| a.sequence.equipement.cmp(&b.sequence.equipement));
    triees
        .iter()
        .map(|e| {
            format!(
                "équipement : {}\n{}",
                e.sequence.equipement,
                e.plan.resume()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn position(texte: &str, motif: &str) -> usize {
    texte
        .find(motif)
        .unwrap_or_else(|| panic!("« {motif} » absent de :\n{texte}"))
}

fn trois_formats() -> [FormatPrevisualisation; 3] {
    [
        FormatPrevisualisation::Natif,
        FormatPrevisualisation::Xml,
        FormatPrevisualisation::Diff,
    ]
}

const MTU_R1: &str = "/ex-eq:conf/interface[nom='eth0']/mtu";
const DESC_R1: &str = "/ex-eq:conf/interface[nom='eth0']/description";

/// Trois configs de départ et leurs configs voulues : `r1` change une MTU, `r2` crée une interface et
/// en retire une, `r3` ne change pas.
struct Reseau {
    avant: [ArbreDonnees; 3],
    apres: [ArbreDonnees; 3],
}

fn reseau() -> Reseau {
    let r1_avant = config(&[(MTU_R1, "1500"), (DESC_R1, "uplink")], &[]);
    let r1_apres = config(&[(MTU_R1, "9000"), (DESC_R1, "uplink")], &[]);
    let r2_avant = config(
        &[("/ex-eq:conf/interface[nom='eth0']/mtu", "1500")],
        &["eth5"],
    );
    let r2_apres = config(
        &[("/ex-eq:conf/interface[nom='eth0']/mtu", "1500")],
        &["eth1"],
    );
    let r3 = config(&[("/ex-eq:conf/interface[nom='eth0']/mtu", "1500")], &[]);
    Reseau {
        avant: [r1_avant, r2_avant, r3.clone()],
        apres: [r1_apres, r2_apres, r3],
    }
}

fn equipements(r: &Reseau) -> Vec<Equipement<'_>> {
    vec![
        ("r1", &r.avant[0], &r.apres[0]),
        ("r2", &r.avant[1], &r.apres[1]),
        ("r3", &r.avant[2], &r.apres[2]),
    ]
}

fn avertissement_mtu() -> AvertissementService {
    AvertissementService::EcritureConcurrente {
        equipement: "r1".to_owned(),
        chemin: chemin(MTU_R1),
        instances: vec![instance("v1"), instance("v2")],
    }
}

const LIGNE_AVERTISSEMENT: &str = "avertissement : écriture concurrente sur r1 /ex-eq:conf/interface[nom='eth0']/mtu : /ex-svc:vpn[name='v1'], /ex-svc:vpn[name='v2']\n";

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-DRYRUN-01, NSO-TXN-DRYRUN-01, NSO-SERVICE-CREATE-04
#[test]
fn dryrun_sans_connexion_ni_ecriture() {
    let r = reseau();
    let eqs = equipements(&r);
    let plan = plan_service(
        &eqs,
        vec![creer("v1")],
        vec![avertissement_mtu()],
        MemoireService::nouvelle(),
    );
    let pt = plan_transaction(&eqs);
    // Instantané de tout ce que la prévisualisation reçoit.
    let changements_avant: Vec<_> = plan
        .differences()
        .iter()
        .map(|(n, d)| (n.clone(), d.changements().to_vec()))
        .collect();
    let cibles_avant = plan.cibles().clone();
    let memoire_avant = plan.memoire_apres().clone();
    let avertissements_avant = plan.avertissements().to_vec();
    let empreinte_avant = pt.empreinte;
    let charges_avant: Vec<Vec<u8>> = pt
        .equipements
        .iter()
        .map(|e| e.plan.charge.clone())
        .collect();

    let options = OptionsPrevisualisation {
        avec_meta_donnees: true,
    };
    for format in trois_formats() {
        let texte = ecrire(&options, &plan, Some(&pt), format);
        assert!(
            texte.contains("r1"),
            "le format {format} doit parler de r1 :\n{texte}"
        );
    }

    let changements_apres: Vec<_> = plan
        .differences()
        .iter()
        .map(|(n, d)| (n.clone(), d.changements().to_vec()))
        .collect();
    assert_eq!(changements_avant, changements_apres);
    assert_eq!(&cibles_avant, plan.cibles());
    assert_eq!(&memoire_avant, plan.memoire_apres());
    assert_eq!(avertissements_avant.as_slice(), plan.avertissements());
    assert_eq!(empreinte_avant, pt.empreinte);
    let charges_apres: Vec<Vec<u8>> = pt
        .equipements
        .iter()
        .map(|e| e.plan.charge.clone())
        .collect();
    assert_eq!(charges_avant, charges_apres);
    // Aucun équipement sans différence n'est touché : r3 n'est ni dans le plan ni dans les sorties.
    assert_eq!(
        plan.equipements_touches().into_iter().collect::<Vec<_>>(),
        vec!["r1".to_owned(), "r2".to_owned()]
    );
    for format in trois_formats() {
        let texte = ecrire(&options, &plan, Some(&pt), format);
        assert!(!texte.contains("r3"), "r3 n'a aucune différence :\n{texte}");
    }
}

// exigence: BRIEF-SIG-1, NSO-TXN-DRYRUN-03
#[test]
fn dryrun_natif_identique_charge_envoyee() {
    let r = reseau();
    let eqs = equipements(&r);
    let plan = plan_service(
        &eqs,
        vec![creer("v1")],
        Vec::new(),
        MemoireService::nouvelle(),
    );
    let pt = plan_transaction(&eqs);
    let recus = octets_recus(&pt);
    assert_eq!(recus.len(), 2, "r1 et r2 reçoivent un edit-config, pas r3");

    let texte = ecrire(
        &OptionsPrevisualisation::default(),
        &plan,
        Some(&pt),
        FormatPrevisualisation::Natif,
    );
    // Ordre alphabétique, charge sans aucune transformation (ni indentation, ni retour à la ligne
    // ajouté dans la charge), chaque bloc suivi d'un seul `\n`.
    assert_eq!(texte.as_bytes(), natif_attendu(&recus).as_slice());
    for (nom, octets) in &recus {
        let bloc = [
            format!("équipement : {nom}\n").into_bytes(),
            octets.clone(),
            b"\n".to_vec(),
        ]
        .concat();
        assert!(
            texte
                .as_bytes()
                .windows(bloc.len())
                .any(|f| f == bloc.as_slice()),
            "le bloc de {nom} doit contenir exactement les octets reçus"
        );
    }
    assert!(position(&texte, "équipement : r1") < position(&texte, "équipement : r2"));
    // La charge reçue de r1 porte la nouvelle MTU.
    assert!(texte.contains("<mtu>9000</mtu>"), "{texte}");
}

// exigence: NSO-TXN-DRYRUN-02
#[test]
fn dryrun_format_diff() {
    let r = reseau();
    let eqs = equipements(&r);
    let plan = plan_service(
        &eqs,
        vec![creer("v1")],
        Vec::new(),
        MemoireService::nouvelle(),
    );
    let options = OptionsPrevisualisation::default();
    // Sans `PlanTransaction` : règle du contrat (tri par chemin, `-` / `+`, une ligne vide entre deux
    // équipements, aucun équipement sans différence).
    let attendu = "équipement : r1\n\
- /ex-eq:conf/interface[nom='eth0']/mtu = 1500\n\
+ /ex-eq:conf/interface[nom='eth0']/mtu = 9000\n\
\n\
équipement : r2\n\
+ /ex-eq:conf/interface[nom='eth1']/nom = eth1\n\
- /ex-eq:conf/interface[nom='eth5']/nom = eth5\n";
    let texte = ecrire(&options, &plan, None, FormatPrevisualisation::Diff);
    assert_eq!(texte, attendu);
    // Deux appels identiques donnent le même texte.
    assert_eq!(
        texte,
        ecrire(&options, &plan, None, FormatPrevisualisation::Diff)
    );
}

// exigence: NSO-TXN-DRYRUN-02, BRIEF-SIG-1
#[test]
fn dryrun_format_diff_egal_resume_du_plan_transaction() {
    let r = reseau();
    let eqs = equipements(&r);
    // Le plan de `nos-txn` a normalisé les valeurs par défaut : pour `r1`, il n'a gardé que la MTU
    // (la description est restée à son défaut), alors que la différence de service les montre toutes
    // les deux. Avec un `PlanTransaction`, les lignes sont **exactement** `Plan::resume()`.
    let r1_apres_complet = config(&[(MTU_R1, "9000"), (DESC_R1, "backbone")], &[]);
    let eqs_service: Vec<Equipement<'_>> = vec![
        ("r1", &r.avant[0], &r1_apres_complet),
        ("r2", &r.avant[1], &r.apres[1]),
    ];
    let plan = plan_service(
        &eqs_service,
        vec![creer("v1")],
        Vec::new(),
        MemoireService::nouvelle(),
    );
    let pt = plan_transaction(&eqs);
    let options = OptionsPrevisualisation::default();

    let avec = ecrire(&options, &plan, Some(&pt), FormatPrevisualisation::Diff);
    assert_eq!(avec, diff_attendu(&pt));
    assert!(
        !avec.contains("description"),
        "la description est normalisée :\n{avec}"
    );
    assert!(
        avec.contains("+ /ex-eq:conf/interface[nom='eth0']/mtu = 9000\n"),
        "{avec}"
    );

    // Sans `PlanTransaction`, le texte vient des différences du plan de service : la description y est.
    let sans = ecrire(&options, &plan, None, FormatPrevisualisation::Diff);
    assert!(
        sans.contains("+ /ex-eq:conf/interface[nom='eth0']/description = backbone\n"),
        "{sans}"
    );
    assert_ne!(avec, sans);
}

// exigence: NSO-TXN-DRYRUN-02
#[test]
fn dryrun_format_xml() {
    let r = reseau();
    let eqs = equipements(&r);
    let plan = plan_service(
        &eqs,
        vec![creer("v1")],
        Vec::new(),
        MemoireService::nouvelle(),
    );
    let texte = ecrire(
        &OptionsPrevisualisation::default(),
        &plan,
        None,
        FormatPrevisualisation::Xml,
    );
    assert!(texte.starts_with("<plan-service>\n"), "{texte}");
    assert!(texte.ends_with("</plan-service>\n"), "{texte}");
    assert_eq!(texte.matches("<equipement nom=").count(), 2, "{texte}");
    assert!(
        position(&texte, "<equipement nom=\"r1\">") < position(&texte, "<equipement nom=\"r2\">")
    );
    assert!(!texte.contains("r3"), "{texte}");

    // Le contenu de chaque `<equipement>` se relit avec `decoder_edition_xml` sur le schéma de
    // l'équipement ; c'est l'édition nette `en_edition(Delete)` de l'équipement.
    for (nom, difference) in plan.differences() {
        let ouverture = format!("<equipement nom=\"{nom}\">");
        let debut = position(&texte, &ouverture) + ouverture.len();
        let fin = debut + position(&texte[debut..], "</equipement>");
        let relue = ok(
            decoder_edition_xml(
                &schema(),
                texte[debut..fin].trim().as_bytes(),
                &OptionsDecodage::default(),
            ),
            "relecture de l'édition",
        );
        let attendue = difference.en_edition(Suppression::Delete);
        assert_eq!(
            ok(
                encoder_edition_xml(&relue, &OptionsEncodage::default()),
                "encodage relu"
            ),
            ok(
                encoder_edition_xml(&attendue, &OptionsEncodage::default()),
                "encodage attendu"
            ),
            "édition de {nom}"
        );
    }
    // Les éditions d'`r1` et d'`r2` portent bien leur changement.
    assert!(texte.contains("9000"), "{texte}");
    assert!(texte.contains("eth1"), "{texte}");
}

// exigence: NSO-TXN-DRYRUN-07, NSO-SERVICE-REFCOUNT-06, NSO-SERVICE-CREATE-04
#[test]
fn dryrun_avec_meta_donnees() {
    // Deux instances écrivent la même interface `eth9` de `r1` (mêmes valeurs) : le nœud est partagé.
    let base = config(&[(MTU_R1, "1500")], &[]);
    let effets = |instance_nom: &str| {
        let _ = instance_nom;
        Effets::nouveau(vec![
            EffetEquipement {
                equipement: "r1".to_owned(),
                chemin: chemin("/ex-eq:conf/interface[nom='eth9']"),
                operation: OperationTemplate::Fusion,
                valeur: None,
                insertion: None,
            },
            EffetEquipement {
                equipement: "r1".to_owned(),
                chemin: chemin("/ex-eq:conf/interface[nom='eth9']/mtu"),
                operation: OperationTemplate::Fusion,
                valeur: Some(Valeur::Uint32(9000)),
                insertion: None,
            },
        ])
    };
    let mut configs = EtatEquipements::new();
    configs.insert("r1".to_owned(), base.clone());
    let mut memoire = MemoireService::nouvelle();
    for nom in ["v1", "v2"] {
        let _nettes = ok(
            memoire.enregistrer(&instance(nom), &mut configs, &effets(nom)),
            "enregistrer",
        );
    }
    let apres = configs
        .get("r1")
        .cloned()
        .unwrap_or_else(|| panic!("r1 disparu"));
    let eqs: Vec<Equipement<'_>> = vec![("r1", &base, &apres)];
    let plan = plan_service(&eqs, vec![creer("v1"), creer("v2")], Vec::new(), memoire);

    let sans = ecrire(
        &OptionsPrevisualisation::default(),
        &plan,
        None,
        FormatPrevisualisation::Diff,
    );
    let avec = ecrire(
        &OptionsPrevisualisation {
            avec_meta_donnees: true,
        },
        &plan,
        None,
        FormatPrevisualisation::Diff,
    );
    assert!(
        !sans.lines().any(|l| l.starts_with('#')),
        "sans l'option, rien de tel :\n{sans}"
    );

    let entree = "# /ex-eq:conf/interface[nom='eth9'] compteur 2 pointeurs /ex-svc:vpn[name='v1'], /ex-svc:vpn[name='v2']\n";
    let feuille = "# /ex-eq:conf/interface[nom='eth9']/mtu compteur 2 pointeurs /ex-svc:vpn[name='v1'], /ex-svc:vpn[name='v2']\n";
    assert!(avec.contains(entree), "{avec}");
    assert!(avec.contains(feuille), "{avec}");
    // Triés par chemin, après les lignes de l'équipement.
    assert!(position(&avec, entree) < position(&avec, feuille));
    let derniere_ligne_diff = avec.lines().take_while(|l| !l.starts_with('#')).count();
    assert!(
        avec.lines()
            .skip(derniere_ligne_diff)
            .all(|l| l.starts_with('#')),
        "{avec}"
    );
    // Tous les nœuds référencés par les deux instances ont compteur 2 et les deux pointeurs.
    for ligne in avec.lines().filter(|l| l.starts_with('#')) {
        assert!(
            ligne.contains(" compteur 2 pointeurs /ex-svc:vpn[name='v1'], /ex-svc:vpn[name='v2']"),
            "{ligne}"
        );
    }
    // L'option n'ajoute que des lignes `#`.
    let sans_meta: String = avec
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(sans_meta, sans);
}

// exigence: NSO-SERVICE-DRYRUN-02
#[test]
fn dryrun_plan_vide() {
    let options = OptionsPrevisualisation::default();
    // Plan sans équipement : chaîne vide définie par le contrat, même sans `PlanTransaction`, sans erreur.
    let vide = plan_service(&[], Vec::new(), Vec::new(), MemoireService::nouvelle());
    assert!(vide.est_vide());
    assert_eq!(
        ecrire(&options, &vide, None, FormatPrevisualisation::Natif),
        "aucun changement\n"
    );
    assert_eq!(
        ecrire(&options, &vide, None, FormatPrevisualisation::Diff),
        "aucun changement\n"
    );
    assert_eq!(
        ecrire(&options, &vide, None, FormatPrevisualisation::Xml),
        "<plan-service/>\n"
    );

    // Les avertissements suivent, dans les trois formats.
    let r = reseau();
    let eqs = equipements(&r);
    let identique: Vec<Equipement<'_>> = vec![("r1", &r.avant[0], &r.avant[0])];
    let vide_avec_avertissement = plan_service(
        &identique,
        vec![creer("v1")],
        vec![avertissement_mtu()],
        MemoireService::nouvelle(),
    );
    assert!(vide_avec_avertissement.est_vide());
    assert!(vide_avec_avertissement.memoire_modifiee());
    assert_eq!(
        ecrire(
            &options,
            &vide_avec_avertissement,
            None,
            FormatPrevisualisation::Natif
        ),
        format!("aucun changement\n{LIGNE_AVERTISSEMENT}")
    );
    assert_eq!(
        ecrire(
            &options,
            &vide_avec_avertissement,
            None,
            FormatPrevisualisation::Diff
        ),
        format!("aucun changement\n{LIGNE_AVERTISSEMENT}")
    );
    assert_eq!(
        ecrire(
            &options,
            &vide_avec_avertissement,
            None,
            FormatPrevisualisation::Xml
        ),
        format!("<plan-service/>\n{LIGNE_AVERTISSEMENT}")
    );

    // Création identique à une instance existante : seule la mémoire changerait.
    let mut configs = EtatEquipements::new();
    configs.insert("r1".to_owned(), r.avant[0].clone());
    let effets = Effets::nouveau(vec![EffetEquipement {
        equipement: "r1".to_owned(),
        chemin: chemin(MTU_R1),
        operation: OperationTemplate::Fusion,
        valeur: Some(Valeur::Uint32(9000)),
        insertion: None,
    }]);
    let mut memoire = MemoireService::nouvelle();
    let _premiere = ok(
        memoire.enregistrer(&instance("v1"), &mut configs, &effets),
        "première instance",
    );
    let avant_v2 = configs
        .get("r1")
        .cloned()
        .unwrap_or_else(|| panic!("r1 disparu"));
    let _seconde = ok(
        memoire.enregistrer(&instance("v2"), &mut configs, &effets),
        "instance identique",
    );
    let apres_v2 = configs
        .get("r1")
        .cloned()
        .unwrap_or_else(|| panic!("r1 disparu"));
    let eqs_identique: Vec<Equipement<'_>> = vec![("r1", &avant_v2, &apres_v2)];
    let plan = plan_service(&eqs_identique, vec![creer("v2")], Vec::new(), memoire);
    assert!(plan.est_vide() && plan.memoire_modifiee());
    assert_eq!(
        ecrire(&options, &plan, None, FormatPrevisualisation::Diff),
        "aucun changement\n"
    );
    assert_eq!(
        ecrire(&options, &plan, None, FormatPrevisualisation::Xml),
        "<plan-service/>\n"
    );
    let _ = eqs;
}

// exigence: NSO-TXN-DRYRUN-03
#[test]
fn dryrun_natif_sans_plan_transaction_indisponible() {
    let r = reseau();
    let eqs = equipements(&r);
    let plan = plan_service(
        &eqs,
        vec![creer("v1")],
        Vec::new(),
        MemoireService::nouvelle(),
    );
    let options = OptionsPrevisualisation::default();

    let erreur = previsualiser(&plan, None, FormatPrevisualisation::Natif, &options);
    assert!(
        matches!(
            erreur,
            Err(ErreurService::FormatIndisponible {
                format: FormatPrevisualisation::Natif
            })
        ),
        "attendu FormatIndisponible {{ Natif }}, obtenu {erreur:?}"
    );
    // `Xml` et `Diff` fonctionnent sans `PlanTransaction`.
    let xml = ecrire(&options, &plan, None, FormatPrevisualisation::Xml);
    let diff_texte = ecrire(&options, &plan, None, FormatPrevisualisation::Diff);
    assert!(xml.starts_with("<plan-service>"), "{xml}");
    assert!(diff_texte.starts_with("équipement : r1\n"), "{diff_texte}");

    // Une charge qui n'est pas de l'UTF-8 : même erreur.
    let mut pt = plan_transaction(&eqs);
    if let Some(e) = pt.equipements.first_mut() {
        e.plan.charge = vec![0xff, 0xfe, 0xfd];
    }
    let erreur = previsualiser(&plan, Some(&pt), FormatPrevisualisation::Natif, &options);
    assert!(
        matches!(
            erreur,
            Err(ErreurService::FormatIndisponible {
                format: FormatPrevisualisation::Natif
            })
        ),
        "attendu FormatIndisponible {{ Natif }}, obtenu {erreur:?}"
    );
}

// exigence: NSO-SERVICE-DRYRUN-01
#[test]
fn dryrun_ecriture_concurrente_visible() {
    // Deux instances posent la même MTU à des valeurs différentes : la dernière l'emporte et
    // l'avertissement est listé avec les deux instances.
    let avant = config(&[(MTU_R1, "1500")], &[]);
    let apres = config(&[(MTU_R1, "9000")], &[]);
    let eqs: Vec<Equipement<'_>> = vec![("r1", &avant, &apres)];
    let plan = plan_service(
        &eqs,
        vec![creer("v1"), creer("v2")],
        vec![avertissement_mtu()],
        MemoireService::nouvelle(),
    );
    assert_eq!(plan.avertissements().len(), 1);
    let texte = ecrire(
        &OptionsPrevisualisation::default(),
        &plan,
        None,
        FormatPrevisualisation::Diff,
    );
    let attendu = format!(
        "équipement : r1\n\
- /ex-eq:conf/interface[nom='eth0']/mtu = 1500\n\
+ /ex-eq:conf/interface[nom='eth0']/mtu = 9000\n\
{LIGNE_AVERTISSEMENT}"
    );
    assert_eq!(texte, attendu);
}

// exigence: BRIEF-TEST-1
#[test]
fn dryrun_equipements_tries() {
    // Équipements touchés dans le désordre : `r3`, `r1`, `r2` (y compris dans la `PlanTransaction`).
    let a3 = config(&[(MTU_R1, "1500")], &[]);
    let b3 = config(&[(MTU_R1, "3000")], &[]);
    let a1 = config(&[(MTU_R1, "1500")], &[]);
    let b1 = config(&[(MTU_R1, "1000")], &[]);
    let a2 = config(&[(MTU_R1, "1500")], &[]);
    let b2 = config(&[(MTU_R1, "2000")], &[]);
    let eqs: Vec<Equipement<'_>> = vec![("r3", &a3, &b3), ("r1", &a1, &b1), ("r2", &a2, &b2)];
    let plan = plan_service(
        &eqs,
        vec![creer("v1")],
        Vec::new(),
        MemoireService::nouvelle(),
    );
    let mut plans: Vec<PlanEquipement> = eqs
        .iter()
        .filter_map(|(nom, avant, apres)| plan_equipement(nom, avant, apres))
        .collect();
    assert_eq!(
        plans.first().map(|p| p.sequence.equipement.to_string()),
        Some("r3".to_owned())
    );
    let pt_desordre = plan_transaction_de(std::mem::take(&mut plans));
    let options = OptionsPrevisualisation::default();

    for format in trois_formats() {
        let texte = ecrire(&options, &plan, Some(&pt_desordre), format);
        let (p1, p2, p3) = match format {
            FormatPrevisualisation::Xml => (
                position(&texte, "nom=\"r1\""),
                position(&texte, "nom=\"r2\""),
                position(&texte, "nom=\"r3\""),
            ),
            _ => (
                position(&texte, "équipement : r1"),
                position(&texte, "équipement : r2"),
                position(&texte, "équipement : r3"),
            ),
        };
        assert!(
            p1 < p2 && p2 < p3,
            "sections dans l'ordre r1, r2, r3 ({format}) :\n{texte}"
        );
        assert_eq!(
            texte,
            ecrire(&options, &plan, Some(&pt_desordre), format),
            "deux appels identiques ({format})"
        );
    }
    let natif = ecrire(
        &options,
        &plan,
        Some(&pt_desordre),
        FormatPrevisualisation::Natif,
    );
    assert_eq!(
        natif.as_bytes(),
        natif_attendu(&octets_recus(&pt_desordre)).as_slice()
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn formats_depuis_texte() {
    assert_eq!(
        "natif".parse::<FormatPrevisualisation>(),
        Ok(FormatPrevisualisation::Natif)
    );
    assert_eq!(
        "xml".parse::<FormatPrevisualisation>(),
        Ok(FormatPrevisualisation::Xml)
    );
    assert_eq!(
        "diff".parse::<FormatPrevisualisation>(),
        Ok(FormatPrevisualisation::Diff)
    );
    for refuse in ["NATIF", "autre", ""] {
        let erreur = match refuse.parse::<FormatPrevisualisation>() {
            Ok(f) => panic!("« {refuse} » ne doit pas être accepté, obtenu {f}"),
            Err(e) => e,
        };
        for choix in ["natif", "xml", "diff"] {
            assert!(
                erreur.contains(choix),
                "l'erreur doit citer le choix « {choix} » : {erreur}"
            );
        }
        if !refuse.is_empty() {
            assert!(
                erreur.contains(refuse),
                "l'erreur doit nommer la valeur « {refuse} » : {erreur}"
            );
        }
    }
    // `Display` ré-analysable : l'aller-retour redonne le format.
    for format in trois_formats() {
        assert_eq!(
            format.to_string().parse::<FormatPrevisualisation>(),
            Ok(format)
        );
    }
}

// ---------------------------------------------------------------------------------------
// Propriété
// ---------------------------------------------------------------------------------------

/// 1 à 3 équipements, chacun avec 1 à 4 interfaces (donc 1 à 4 instances) ; chaque interface passe d'une
/// MTU `avant` à une MTU `apres` toujours différente.
fn cas() -> impl Strategy<Value = Vec<Vec<(u32, u32)>>> {
    prop::collection::vec(
        prop::collection::vec((1u32..5000, 5001u32..9000), 1..=4),
        1..=3,
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_identique_envoi_services(c in cas()) {
        let mut avant = Vec::new();
        let mut apres = Vec::new();
        for interfaces in &c {
            let mut a = Vec::new();
            let mut b = Vec::new();
            for (i, (ancienne, nouvelle)) in interfaces.iter().enumerate() {
                let chemin_mtu = format!("/ex-eq:conf/interface[nom='eth{i}']/mtu");
                a.push((chemin_mtu.clone(), ancienne.to_string()));
                b.push((chemin_mtu, nouvelle.to_string()));
            }
            let a_ref: Vec<(&str, &str)> = a.iter().map(|(x, y)| (x.as_str(), y.as_str())).collect();
            let b_ref: Vec<(&str, &str)> = b.iter().map(|(x, y)| (x.as_str(), y.as_str())).collect();
            avant.push(config(&a_ref, &[]));
            apres.push(config(&b_ref, &[]));
        }
        let noms: Vec<String> = (1..=c.len()).map(|i| format!("r{i}")).collect();
        let eqs: Vec<Equipement<'_>> = noms
            .iter()
            .zip(avant.iter().zip(apres.iter()))
            .map(|(n, (a, b))| (n.as_str(), a, b))
            .collect();
        let instances = c.iter().map(Vec::len).max().unwrap_or(1);
        let operations: Vec<OperationService> = (1..=instances).map(|i| creer(&format!("v{i}"))).collect();
        let plan = plan_service(&eqs, operations, Vec::new(), MemoireService::nouvelle());
        let pt = plan_transaction(&eqs);
        let recus = octets_recus(&pt);
        prop_assert_eq!(recus.len(), c.len());

        let options = OptionsPrevisualisation::default();
        let natif = ok(previsualiser(&plan, Some(&pt), FormatPrevisualisation::Natif, &options), "natif");
        let attendu_natif = natif_attendu(&recus);
        prop_assert_eq!(natif.as_bytes(), attendu_natif.as_slice());
        let lignes = ok(previsualiser(&plan, Some(&pt), FormatPrevisualisation::Diff, &options), "diff");
        prop_assert_eq!(lignes, diff_attendu(&pt));
    }
}
