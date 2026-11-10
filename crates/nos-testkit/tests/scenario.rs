//! Tests d'acceptation (WP017T) du moteur de scénarios (`scenario`) et du binaire
//! `nos-scenario`.
//!
//! Les scénarios exécutés ici utilisent des cibles `type: simulateur` (lancées par le moteur,
//! dans ce processus) ou des simulateurs lancés par le test ; jamais le banc Containerlab.
//! Aucune cible `comportements` ni action `comparer` n'est exécutée. Les variables passent par
//! `OptionsExecution.environnement`, jamais par l'environnement du processus de test.
//!
//! Consigne du contrat (§13) : tant que les WP de code ne sont pas livrés, le `Debug` de
//! `Scenario` et de `Cible` panique. Aucun de ces types n'est formaté hors du test
//! `debug_cible_masque` ; les champs sont comparés un par un.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::scenario::{
    Action, Attendu, CaptureDemandee, Cible, CibleNetconf, ErreurScenario, OptionsExecution,
    Probleme, RapportScenario, ResultatEtape, Scenario, SourceXml, StatutEtape, ValeurOuReference,
    code_sortie,
};
use nos_testkit::sim_netconf::{
    Authentification, ConfigSimulateur, PoigneeSimulateur, Sens, Simulateur, journal_depuis_yaml,
};
use nos_testkit::sim_store::{Datastore, NoeudXml, OperationDefaut, OptionErreur};

/// Les tests qui ouvrent des sockets prennent le verrou en lecture ; `ressources_liberees`
/// le prend en écriture pour être seul à ouvrir des sockets dans le processus.
static VERROU: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

const ENTETE: &str = "version: 1\ndescription: scénario de test\nexigences: [BRIEF-TEST-4]\n";
const CIBLE_SIM: &str = "cibles:\n  sim:\n    type: simulateur\n    config_initiale: config_initiale.xml\n    schema: schema.yaml\n";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn some<T>(option: Option<T>, contexte: &str) -> T {
    option.unwrap_or_else(|| panic!("{contexte} : valeur absente"))
}

/// Borne la durée d'un test : un blocage devient un échec.
async fn borne<T>(futur: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(90), futur)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Chaîne aléatoire (hexadécimale, 32 chiffres) précédée de `prefixe`, générée à l'exécution.
fn aleatoire(prefixe: &str) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let mut sortie = String::from(prefixe);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        sortie.push_str(&format!("{:016x}", h.finish()));
    }
    sortie
}

fn port_ferme() -> u16 {
    let ecoute = ok(
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        "réservation d'un port",
    );
    ok(ecoute.local_addr(), "adresse locale").port()
}

/// Dossier temporaire supprimé à la fin du test.
struct Tmp(PathBuf);

impl Tmp {
    fn nouveau(prefixe: &str) -> Tmp {
        let chemin = std::env::temp_dir().join(aleatoire(prefixe));
        ok(
            std::fs::create_dir_all(&chemin),
            "création du dossier temporaire",
        );
        Tmp(chemin)
    }

    fn chemin(&self) -> &Path {
        &self.0
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("scenario")
}

fn dossier_binaires() -> PathBuf {
    some(
        Path::new(env!("CARGO_BIN_EXE_nos-sim"))
            .parent()
            .map(Path::to_path_buf),
        "dossier des binaires du workspace",
    )
}

fn options(captures: &Path, env: &[(&str, &str)]) -> OptionsExecution {
    OptionsExecution {
        dossier_captures: captures.to_path_buf(),
        environnement: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<BTreeMap<String, String>>(),
        dossier_binaires: Some(dossier_binaires()),
    }
}

fn messages(problemes: &[Probleme]) -> Vec<String> {
    problemes.iter().map(|p| p.message.clone()).collect()
}

/// Scénario YAML : en-tête commun, nom, variables, cibles et étapes.
fn yaml(nom: &str, supplement: &str, cibles: &str, etapes: &str) -> String {
    format!("{ENTETE}nom: {nom}\n{supplement}{cibles}etapes:\n{etapes}")
}

/// Analyse un texte de scénario avec les fichiers de `fixtures/scenario/fichiers`.
fn analyser_fichiers(texte: &str) -> Scenario {
    ok(
        Scenario::analyser(texte, &fixtures().join("fichiers")),
        "analyse du scénario de test",
    )
}

/// Exécute un scénario déjà analysé, sans prendre le verrou.
async fn executer(
    scenario: &Scenario,
    env: &[(&str, &str)],
    captures: &Path,
) -> Result<RapportScenario, ErreurScenario> {
    borne(scenario.executer(&options(captures, env))).await
}

/// Analyse, contrôle statiquement (aucun problème attendu) puis exécute un scénario de test.
async fn jouer(
    texte: &str,
    env: &[(&str, &str)],
    captures: &Path,
) -> Result<RapportScenario, ErreurScenario> {
    let scenario = analyser_fichiers(texte);
    let problemes = scenario.verifier();
    assert!(
        problemes.is_empty(),
        "verifier() sur un scénario de test valide : {:?}",
        messages(&problemes)
    );
    let _lecture = VERROU.read().await;
    executer(&scenario, env, captures).await
}

fn statuts(rapport: &RapportScenario) -> Vec<StatutEtape> {
    rapport.etapes.iter().map(|e| e.statut.clone()).collect()
}

fn noms_etapes(rapport: &RapportScenario) -> Vec<String> {
    rapport.etapes.iter().map(|e| e.nom.clone()).collect()
}

fn est_echouee(statut: &StatutEtape) -> bool {
    matches!(statut, StatutEtape::Echouee(_))
}

/// Un simulateur lancé par le test, avec des identifiants aléatoires.
async fn demarrer_sim() -> (PoigneeSimulateur, String, String) {
    let utilisateur = aleatoire("u");
    let mot_de_passe = aleatoire("m");
    let config = ConfigSimulateur::nouvelle(
        "externe",
        Authentification::MotDePasse {
            utilisateur: utilisateur.clone(),
            mot_de_passe: mot_de_passe.clone(),
        },
    );
    let sim = ok(
        Simulateur::demarrer(config).await,
        "démarrage du simulateur",
    );
    (sim, utilisateur, mot_de_passe)
}

async fn attendre_sessions_fermees(sim: &PoigneeSimulateur) {
    let debut = Instant::now();
    while sim.sessions_ouvertes() != 0 {
        assert!(
            debut.elapsed() < Duration::from_secs(5),
            "{} session(s) encore ouverte(s) après l'exécution",
            sim.sessions_ouvertes()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn lire_fichier(chemin: &Path) -> String {
    ok(
        std::fs::read_to_string(chemin),
        "lecture d'un fichier de test",
    )
}

// ---------------------------------------------------------------------------------------
// Lecture et contrôles statiques
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[test]
fn charger_valide() {
    let scenario = ok(
        Scenario::charger(&fixtures().join("valides").join("simple.yaml")),
        "chargement de valides/simple.yaml",
    );
    assert_eq!(scenario.version, 1);
    assert_eq!(scenario.nom, "lecture_simple");
    assert_eq!(
        scenario.description,
        "Écrit puis relit une interface sur un simulateur interne"
    );
    assert_eq!(
        scenario.exigences,
        vec!["BRIEF-TEST-4", "RFC6241-8.1-MUST-5"]
    );
    assert!(!scenario.banc);
    assert_eq!(scenario.variables.len(), 1);
    assert_eq!(
        scenario.variables.get("INTERFACE").map(String::as_str),
        Some("e1")
    );
    assert!(scenario.dossier.ends_with("valides"));

    assert_eq!(scenario.cibles.len(), 1);
    match scenario.cibles.get("sim") {
        Some(Cible::Simulateur(c)) => {
            assert_eq!(c.capacites, vec!["urn:exemple:capacite"]);
            assert_eq!(c.config_initiale, None);
            assert_eq!(c.schema, None);
            assert_eq!(c.comportements, None);
        }
        _ => panic!("la cible « sim » doit être un simulateur"),
    }

    let noms: Vec<&str> = scenario.etapes.iter().map(|e| e.nom.as_str()).collect();
    assert_eq!(noms, vec!["ouvrir", "modifier", "lire", "fermer"]);
    for etape in &scenario.etapes {
        assert_eq!(etape.cible.as_deref(), Some("sim"));
        assert_eq!(etape.session, "principale", "session par défaut");
        assert_eq!(etape.capturer_sous, None);
        assert_eq!(etape.delai_s, None);
    }

    let ouvrir = &scenario.etapes[0];
    assert!(matches!(ouvrir.action, Action::Connecter));
    assert_eq!(
        ouvrir.attendu,
        Some(Attendu {
            capacites_contiennent: vec![
                "urn:ietf:params:netconf:base:1.1".to_string(),
                "urn:exemple:capacite".to_string(),
            ],
            ..Attendu::default()
        })
    );

    let modifier = &scenario.etapes[1];
    match &modifier.action {
        Action::EditConfig {
            cible,
            config: SourceXml::Xml(xml),
            operation_defaut,
            option_erreur,
        } => {
            assert_eq!(*cible, Datastore::Running);
            assert!(
                xml.starts_with("<interfaces xmlns=\"urn:nos:test:ifs\">"),
                "{xml}"
            );
            assert!(xml.contains("<mtu>1500</mtu>"));
            assert_eq!(*operation_defaut, OperationDefaut::Replace);
            assert_eq!(*option_erreur, OptionErreur::ContinueOnError);
        }
        _ => panic!("edit-config attendu pour l'étape « modifier »"),
    }
    assert_eq!(
        modifier.attendu,
        Some(Attendu {
            ok: true,
            ..Attendu::default()
        })
    );

    let lire = &scenario.etapes[2];
    match &lire.action {
        Action::GetConfig { source, filtre } => {
            assert_eq!(*source, Datastore::Running);
            assert_eq!(
                *filtre,
                Some(SourceXml::Xml(
                    "<interfaces xmlns=\"urn:nos:test:ifs\"/>".to_string()
                ))
            );
        }
        _ => panic!("get-config attendu pour l'étape « lire »"),
    }
    assert_eq!(
        lire.attendu,
        Some(Attendu {
            contient_xml: Some(SourceXml::Xml(
                "<interfaces xmlns=\"urn:nos:test:ifs\"><interface><name>e1</name></interface></interfaces>"
                    .to_string()
            )),
            ..Attendu::default()
        })
    );

    let fermer = &scenario.etapes[3];
    assert!(matches!(fermer.action, Action::CloseSession));
    assert_eq!(fermer.attendu, None);
}

// exigence: BRIEF-TEST-4
#[test]
fn charger_valide_fichiers() {
    let scenario = ok(
        Scenario::charger(&fixtures().join("valides").join("avec_fichiers.yaml")),
        "chargement de valides/avec_fichiers.yaml",
    );
    assert_eq!(scenario.nom, "avec_fichiers");
    assert!(!scenario.banc, "banc vaut false par défaut");
    assert!(scenario.variables.is_empty(), "variables vide par défaut");
    assert_eq!(scenario.cibles.len(), 2);
    match scenario.cibles.get("sim") {
        Some(Cible::Simulateur(c)) => {
            assert_eq!(
                c.config_initiale.as_deref(),
                Some("../fichiers/config_initiale.xml")
            );
            assert_eq!(c.schema.as_deref(), Some("../fichiers/schema.yaml"));
            assert!(c.capacites.is_empty());
            assert_eq!(c.comportements, None);
        }
        _ => panic!("la cible « sim » doit être un simulateur"),
    }
    match scenario.cibles.get("copie") {
        Some(Cible::Simulateur(c)) => assert_eq!(c.config_initiale, None),
        _ => panic!("la cible « copie » doit être un simulateur"),
    }
    let etape = |nom: &str| {
        some(
            scenario.etapes.iter().find(|e| e.nom == nom),
            &format!("étape {nom}"),
        )
    };
    assert!(matches!(
        &etape("lire_rpc").action,
        Action::Rpc { contenu: SourceXml::Fichier(f) } if f == "../fichiers/rpc_get_config.xml"
    ));
    assert!(matches!(
        &etape("lire_filtre").action,
        Action::GetConfig { source: Datastore::Running, filtre: Some(SourceXml::Fichier(f)) }
            if f == "../fichiers/filtre_interfaces.xml"
    ));
    match &etape("capturer_config").action {
        Action::Capturer { contenu, vers } => {
            assert_eq!(vers, "avant/config/sim.xml");
            assert_eq!(
                *contenu,
                CaptureDemandee::Config {
                    datastore: Datastore::Running,
                    filtre: None
                }
            );
        }
        _ => panic!("capturer attendu pour l'étape « capturer_config »"),
    }
    match &etape("reprendre").action {
        Action::EditConfig {
            cible,
            config,
            operation_defaut,
            option_erreur,
        } => {
            assert_eq!(*cible, Datastore::Running);
            assert_eq!(
                *config,
                SourceXml::Fichier("capture:avant/config/sim.xml".to_string())
            );
            assert_eq!(*operation_defaut, OperationDefaut::Merge, "défaut : merge");
            assert_eq!(
                *option_erreur,
                OptionErreur::StopOnError,
                "défaut : stop-on-error"
            );
        }
        _ => panic!("edit-config attendu pour l'étape « reprendre »"),
    }
    assert_eq!(
        etape("comparer_copie").attendu,
        Some(Attendu {
            contient_xml: Some(SourceXml::Fichier(
                "../fichiers/filtre_interfaces.xml".to_string()
            )),
            ..Attendu::default()
        })
    );
}

// exigence: BRIEF-TEST-4
#[test]
fn verifier_valide_sans_environnement() {
    let scenario = ok(
        Scenario::charger(&fixtures().join("valides").join("variable_env.yaml")),
        "chargement de valides/variable_env.yaml",
    );
    // les références restent des références : rien n'est résolu à la lecture
    match scenario.cibles.get("nso") {
        Some(Cible::Netconf(c)) => {
            assert_eq!(c.hote, "127.0.0.1");
            assert_eq!(
                c.port,
                ValeurOuReference::Reference("${NOS_X_PORT}".to_string())
            );
            assert_eq!(c.utilisateur, "${NOS_X_UTILISATEUR}");
            assert_eq!(c.mot_de_passe, "${NOS_X}");
            assert_eq!(c.empreinte, None);
            assert_eq!(
                c.delai_s,
                Some(ValeurOuReference::Reference("${NOS_X_DELAI}".to_string()))
            );
        }
        _ => panic!("la cible « nso » doit être un équipement NETCONF"),
    }
    match scenario.cibles.get("autre") {
        Some(Cible::Netconf(c)) => {
            assert_eq!(c.port, ValeurOuReference::Valeur(2022));
            assert_eq!(c.delai_s, Some(ValeurOuReference::Valeur(30)));
            assert_eq!(
                c.empreinte.as_deref(),
                Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            );
        }
        _ => panic!("la cible « autre » doit être un équipement NETCONF"),
    }
    let patienter = some(
        scenario.etapes.iter().find(|e| e.nom == "patienter"),
        "étape patienter",
    );
    assert!(matches!(
        &patienter.action,
        Action::Attendre { secondes: ValeurOuReference::Reference(r) } if r == "${NOS_X_SECONDES}"
    ));
    // le contrôle statique ne lit pas l'environnement : aucune variable NOS_X* n'est définie
    let problemes = scenario.verifier();
    assert!(
        problemes.is_empty(),
        "problèmes inattendus : {:?}",
        messages(&problemes)
    );
}

fn problemes_de(fichier: &str) -> Vec<Probleme> {
    let scenario = ok(
        Scenario::charger(&fixtures().join("invalides").join(fichier)),
        "chargement structurel d'un fichier invalide sémantiquement",
    );
    scenario.verifier()
}

fn a_etape(problemes: &[Probleme], etape: &str) -> bool {
    problemes.iter().any(|p| p.etape.as_deref() == Some(etape))
}

fn cite(problemes: &[Probleme], fragment: &str) -> bool {
    problemes.iter().any(|p| p.message.contains(fragment))
}

// exigence: BRIEF-TEST-4
#[test]
fn verifier_invalides() {
    // noms d'étapes en double
    let p = problemes_de("etapes_doublees.yaml");
    assert!(!p.is_empty(), "noms d'étapes en double non signalés");
    assert!(
        a_etape(&p, "lire"),
        "le problème doit nommer l'étape « lire » : {:?}",
        messages(&p)
    );

    // cible inconnue
    let p = problemes_de("cible_inconnue.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].etape.as_deref(), Some("ouvrir"));

    // capture utilisée avant d'être créée
    let p = problemes_de("capture_avant_creation.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].etape.as_deref(), Some("rejouer"));

    // fichier egal_xml absent
    let p = problemes_de("egal_xml_absent.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].etape.as_deref(), Some("verifier_contenu"));
    assert!(
        cite(&p, "egal_xml") || cite(&p, "attendu_inexistant.xml"),
        "le message doit nommer le champ ou le fichier : {:?}",
        messages(&p)
    );

    // identifiant d'exigence mal formé
    let p = problemes_de("exigence_mal_formee.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert!(
        cite(&p, "BRIEF-TEST-x") || cite(&p, "exigences"),
        "le message doit nommer l'identifiant ou le champ : {:?}",
        messages(&p)
    );

    // mot de passe littéral
    let p = problemes_de("mot_de_passe_litteral.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert!(
        cite(&p, "mot_de_passe") || cite(&p, "equipement"),
        "le message doit nommer le champ ou la cible : {:?}",
        messages(&p)
    );

    // programme qui n'est pas un binaire nos-*
    let p = problemes_de("programme_ls.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].etape.as_deref(), Some("lister"));
}

fn probleme_structurel(fichier: &str) -> Vec<Probleme> {
    let chemin = fixtures().join("invalides").join(fichier);
    match Scenario::charger(&chemin).err() {
        Some(ErreurScenario::Invalide {
            chemin: fautif,
            problemes,
        }) => {
            assert_eq!(
                fautif,
                Some(chemin),
                "Invalide doit porter le chemin du fichier"
            );
            problemes
        }
        _ => panic!("{fichier} : ErreurScenario::Invalide attendue"),
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn analyser_invalides() {
    let p = probleme_structurel("exigences_vide.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert!(cite(&p, "exigences"), "{:?}", messages(&p));

    let p = probleme_structurel("deux_actions.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].etape.as_deref(), Some("double"));

    let p = probleme_structurel("aucune_action.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].etape.as_deref(), Some("vide"));

    let p = probleme_structurel("action_inconnue.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert_eq!(p[0].etape.as_deref(), Some("inconnue"));

    let p = probleme_structurel("version_2.yaml");
    assert_eq!(p.len(), 1, "{:?}", messages(&p));
    assert!(cite(&p, "version"), "{:?}", messages(&p));

    // à partir d'un texte (sans fichier), le chemin est absent
    let texte = lire_fichier(&fixtures().join("invalides").join("version_2.yaml"));
    match Scenario::analyser(&texte, Path::new(".")).err() {
        Some(ErreurScenario::Invalide { chemin, problemes }) => {
            assert_eq!(chemin, None);
            assert_eq!(problemes.len(), 1);
        }
        _ => panic!("ErreurScenario::Invalide attendue"),
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn yaml_illisible_et_fichier_absent() {
    match Scenario::analyser("nom: [a\n", Path::new(".")).err() {
        Some(ErreurScenario::Yaml { chemin, message }) => {
            assert_eq!(chemin, None);
            assert!(!message.is_empty());
        }
        _ => panic!("ErreurScenario::Yaml attendue pour un texte YAML illisible"),
    }

    let illisible = fixtures().join("dossier_ordre").join("sous").join("c.yaml");
    match Scenario::charger(&illisible).err() {
        Some(ErreurScenario::Yaml { chemin, .. }) => assert_eq!(chemin, Some(illisible)),
        _ => panic!("ErreurScenario::Yaml attendue pour un fichier YAML illisible"),
    }

    let absent = fixtures().join("valides").join("n_existe_pas.yaml");
    match Scenario::charger(&absent).err() {
        Some(ErreurScenario::Lecture { chemin, .. }) => assert_eq!(chemin, absent),
        _ => panic!("ErreurScenario::Lecture attendue pour un fichier absent"),
    }
}

// exigence: BRIEF-SEC-5
#[test]
fn debug_cible_masque() {
    let cible = Cible::Netconf(CibleNetconf {
        hote: "127.0.0.1".to_string(),
        port: ValeurOuReference::Valeur(830),
        utilisateur: "admin".to_string(),
        mot_de_passe: "${NOS_REFERENCE_SECRETE}".to_string(),
        empreinte: None,
        delai_s: None,
    });
    let texte = format!("{cible:?}");
    assert!(
        !texte.contains("NOS_REFERENCE_SECRETE"),
        "le mot de passe apparaît dans Debug : {texte}"
    );
    assert!(texte.contains("***"));
}

// ---------------------------------------------------------------------------------------
// Exécution
// ---------------------------------------------------------------------------------------

const ETAPES_REUSSIES: &str = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: lire
    cible: sim
    get-config:
      source: running
      filtre: filtre_interfaces.xml
    attendu:
      contient_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces>'
  - nom: modifier
    cible: sim
    edit-config:
      cible: running
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>9000</mtu></interface></interfaces>'
    attendu:
      ok: true
  - nom: relire
    cible: sim
    get-config:
      source: running
    attendu:
      egal_xml: attendu_e1_mtu_9000.xml
  - nom: patienter
    attendre:
      secondes: 0
  - nom: fermer
    cible: sim
    close-session: {}
"#;

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn executer_reussi() {
    let tmp = Tmp::nouveau("reussi");
    let texte = yaml("executer_reussi", "", CIBLE_SIM, ETAPES_REUSSIES);
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert_eq!(rapport.nom, "executer_reussi");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    assert_eq!(
        noms_etapes(&rapport),
        vec![
            "ouvrir",
            "lire",
            "modifier",
            "relire",
            "patienter",
            "fermer"
        ]
    );
    assert_eq!(statuts(&rapport), vec![StatutEtape::Reussie; 6]);
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fichiers_references() {
    let tmp = Tmp::nouveau("fichiers");
    let scenario = ok(
        Scenario::charger(&fixtures().join("valides").join("avec_fichiers.yaml")),
        "chargement de valides/avec_fichiers.yaml",
    );
    let problemes = scenario.verifier();
    assert!(problemes.is_empty(), "{:?}", messages(&problemes));
    let _lecture = VERROU.read().await;
    let rapport = ok(executer(&scenario, &[], tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    assert_eq!(rapport.etapes.len(), 7);
    assert!(
        tmp.chemin()
            .join("avant")
            .join("config")
            .join("sim.xml")
            .is_file()
    );
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn executer_echec_puis_non_executees() {
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: lire
    cible: sim
    get-config:
      source: running
    attendu:
      contient_xml: '<interfaces xmlns="urn:nos:test:ifs"/>'
  - nom: verifier_mtu
    cible: sim
    get-config:
      source: running
    attendu:
      egal_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1</mtu></interface></interfaces>'
  - nom: modifier
    cible: sim
    edit-config:
      cible: running
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>9000</mtu></interface></interfaces>'
  - nom: fermer
    cible: sim
    close-session: {}
"#;
    let tmp = Tmp::nouveau("echec");
    let texte = yaml("executer_echec", "", CIBLE_SIM, etapes);
    let rapport = ok(
        jouer(&texte, &[], tmp.chemin()).await,
        "une attente fausse n'est pas une erreur",
    );
    assert!(!rapport.reussi);
    let etats = statuts(&rapport);
    assert_eq!(etats.len(), 5);
    assert_eq!(etats[0], StatutEtape::Reussie);
    assert_eq!(etats[1], StatutEtape::Reussie);
    match &etats[2] {
        StatutEtape::Echouee(raison) => {
            assert!(
                raison.contains("egal_xml") || raison.contains("<mtu>1</mtu>"),
                "la raison doit citer l'attente : {raison}"
            );
        }
        autre => panic!("l'étape 3 doit échouer, obtenu {autre:?}"),
    }
    assert_eq!(etats[3], StatutEtape::NonExecutee);
    assert_eq!(etats[4], StatutEtape::NonExecutee);
    assert_eq!(rapport.etapes[2].nom, "verifier_mtu");
}

fn etapes_verrous(session_2: &str, datastore: &str, attendu: &str) -> String {
    let modele = r#"  - nom: ouvrir_1
    cible: sim
    connecter: {}
  - nom: ouvrir_2
    cible: sim
    session: s2
    connecter: {}
  - nom: verrou_1
    cible: sim
    lock:
      datastore: running
    attendu:
      ok: true
  - nom: verrou_2
    cible: sim
    session: @SESSION@
    lock:
      datastore: @DATASTORE@
    attendu:
@ATTENDU@"#;
    modele
        .replace("@SESSION@", session_2)
        .replace("@DATASTORE@", datastore)
        .replace("@ATTENDU@", attendu)
}

const ERREUR_LOCK_DENIED: &str =
    "      erreur:\n        type: protocol\n        tag: lock-denied\n";

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attendu_erreur() {
    let tmp = Tmp::nouveau("erreur");

    // le second lock est refusé : l'erreur attendue est observée
    let texte = yaml(
        "attendu_erreur",
        "",
        CIBLE_SIM,
        &etapes_verrous("s2", "running", ERREUR_LOCK_DENIED),
    );
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    assert_eq!(statuts(&rapport), vec![StatutEtape::Reussie; 4]);

    // un autre tag que celui renvoyé : échec
    let texte = yaml(
        "attendu_autre_tag",
        "",
        CIBLE_SIM,
        &etapes_verrous(
            "s2",
            "running",
            "      erreur:\n        type: protocol\n        tag: in-use\n",
        ),
    );
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(!rapport.reussi);
    assert!(
        est_echouee(&rapport.etapes[3].statut),
        "{:?}",
        statuts(&rapport)
    );

    // ok: true alors que le serveur répond par une erreur : échec
    let texte = yaml(
        "attendu_ok_mais_erreur",
        "",
        CIBLE_SIM,
        &etapes_verrous("s2", "running", "      ok: true\n"),
    );
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(!rapport.reussi);
    assert!(
        est_echouee(&rapport.etapes[3].statut),
        "{:?}",
        statuts(&rapport)
    );

    // erreur attendue alors que l'opération réussit : échec
    let texte = yaml(
        "attendu_erreur_absente",
        "",
        CIBLE_SIM,
        &etapes_verrous("s2", "candidate", ERREUR_LOCK_DENIED),
    );
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(!rapport.reussi);
    assert!(
        est_echouee(&rapport.etapes[3].statut),
        "{:?}",
        statuts(&rapport)
    );
}

fn scenario_capacites(capacites_cible: &str, attendues: &str) -> String {
    let cibles =
        format!("cibles:\n  sim:\n    type: simulateur\n    capacites: [{capacites_cible}]\n");
    let etapes = format!(
        "  - nom: ouvrir\n    cible: sim\n    connecter: {{}}\n    attendu:\n      capacites_contiennent: [{attendues}]\n"
    );
    yaml("attendu_capacites", "", &cibles, &etapes)
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attendu_capacites() {
    let tmp = Tmp::nouveau("capacites");

    let presentes = scenario_capacites(
        "",
        "\"urn:ietf:params:netconf:base:1.1\", \"urn:ietf:params:netconf:capability:candidate:1.0\"",
    );
    let rapport = ok(jouer(&presentes, &[], tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));

    let ajoutee = scenario_capacites("\"urn:exemple:ajoutee\"", "\"urn:exemple:ajoutee\"");
    let rapport = ok(jouer(&ajoutee, &[], tmp.chemin()).await, "exécution");
    assert!(
        rapport.reussi,
        "les capacités de la cible doivent être annoncées : {:?}",
        statuts(&rapport)
    );

    let absente = scenario_capacites(
        "",
        "\"urn:ietf:params:netconf:base:1.1\", \"urn:exemple:absente\"",
    );
    let rapport = ok(jouer(&absente, &[], tmp.chemin()).await, "exécution");
    assert!(!rapport.reussi);
    match &rapport.etapes[0].statut {
        StatutEtape::Echouee(raison) => {
            assert!(
                raison.contains("urn:exemple:absente"),
                "la raison doit citer la capacité : {raison}"
            );
        }
        autre => panic!("l'étape doit échouer, obtenu {autre:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Captures
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capturer_config() {
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: capturer_sim1
    cible: sim
    capturer:
      config:
        datastore: running
      vers: nous/config/sim1.xml
"#;
    let tmp = Tmp::nouveau("capture-config");
    let texte = yaml("capturer_config", "", CIBLE_SIM, etapes);
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    let ecrit = tmp.chemin().join("nous").join("config").join("sim1.xml");
    assert!(ecrit.is_file(), "capture absente : {}", ecrit.display());
    let capture = ok(NoeudXml::analyser(&lire_fichier(&ecrit)), "XML capturé");
    let initiale = ok(
        NoeudXml::analyser(&lire_fichier(
            &fixtures().join("fichiers").join("config_initiale.xml"),
        )),
        "configuration initiale",
    );
    assert_eq!(capture.nom, "data");
    assert_eq!(capture, initiale);
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capturer_reponse_selecteur() {
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: ecrire_note
    cible: sim
    edit-config:
      cible: running
      config: '<note xmlns="urn:nos:test:note">&lt;a xmlns=&quot;urn:nos:test:cap&quot;&gt;&lt;b&gt;1&lt;/b&gt;&lt;/a&gt;</note>'
    attendu:
      ok: true
  - nom: lire
    cible: sim
    rpc:
      xml: '<get-config><source><running/></source></get-config>'
    attendu:
      ok: true
  - nom: capturer_note
    capturer:
      reponse:
        etape: lire
        selecteur: /data/note
        texte_xml: true
      vers: nous/reponse/note.xml
"#;
    let tmp = Tmp::nouveau("capture-reponse");
    let texte = yaml("capturer_reponse", "", CIBLE_SIM, etapes);
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    let ecrit = tmp.chemin().join("nous").join("reponse").join("note.xml");
    let contenu = lire_fichier(&ecrit);
    assert!(
        !contenu.contains("&lt;"),
        "le XML doit être désérialisé : {contenu}"
    );
    let lu = ok(NoeudXml::analyser(&contenu), "XML capturé");
    let attendu = ok(
        NoeudXml::analyser(r#"<a xmlns="urn:nos:test:cap"><b>1</b></a>"#),
        "XML attendu",
    );
    assert_eq!(lu, attendu);
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capturer_journal() {
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: lire
    cible: sim
    get-config:
      source: running
  - nom: capturer_echanges
    cible: sim
    capturer:
      journal: {}
      vers: nous/echanges/sim1.yaml
"#;
    let tmp = Tmp::nouveau("capture-journal");
    let texte = yaml("capturer_journal", "", CIBLE_SIM, etapes);
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    let ecrit = tmp.chemin().join("nous").join("echanges").join("sim1.yaml");
    let journal = ok(
        journal_depuis_yaml(&lire_fichier(&ecrit)),
        "journal capturé",
    );
    assert!(!journal.is_empty());

    // vue équipement : Recu = reçu par l'équipement (les requêtes), Envoye = envoyé par lui
    let racine = |xml: &str| ok(NoeudXml::analyser(xml), "message du journal").nom;
    let recus: Vec<String> = journal
        .iter()
        .filter(|m| m.sens == Sens::Recu)
        .map(|m| racine(&m.xml))
        .collect();
    let envoyes: Vec<String> = journal
        .iter()
        .filter(|m| m.sens == Sens::Envoye)
        .map(|m| racine(&m.xml))
        .collect();
    assert!(
        recus.iter().any(|r| r == "rpc"),
        "aucune requête reçue : {recus:?}"
    );
    assert!(
        envoyes.iter().any(|r| r == "rpc-reply"),
        "aucune réponse envoyée : {envoyes:?}"
    );
    assert!(
        recus.iter().all(|r| r == "rpc" || r == "hello"),
        "sens inversé : l'équipement ne reçoit que des requêtes et le <hello> du client : {recus:?}"
    );
    assert!(
        envoyes.iter().all(|r| r == "rpc-reply" || r == "hello"),
        "sens inversé : l'équipement n'envoie que des réponses et son <hello> : {envoyes:?}"
    );
    let requete = some(
        journal
            .iter()
            .position(|m| m.sens == Sens::Recu && m.xml.contains("get-config")),
        "get-config reçu",
    );
    let reponse = some(
        journal
            .iter()
            .position(|m| m.sens == Sens::Envoye && m.xml.contains("rpc-reply")),
        "rpc-reply envoyé",
    );
    assert!(requete < reponse, "la requête précède sa réponse");
    for m in journal
        .iter()
        .filter(|m| m.xml.contains("<hello") || m.xml.contains(":hello"))
    {
        let avec_session = m.xml.contains("session-id");
        assert_eq!(
            avec_session,
            m.sens == Sens::Envoye,
            "seul le <hello> du serveur porte un <session-id> : {:?}",
            m.sens
        );
    }
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_reutilisee() {
    let cibles = "cibles:\n  a:\n    type: simulateur\n    config_initiale: config_initiale.xml\n    schema: schema.yaml\n  b:\n    type: simulateur\n    schema: schema.yaml\n";
    let etapes = r#"  - nom: ouvrir_a
    cible: a
    connecter: {}
  - nom: ouvrir_b
    cible: b
    connecter: {}
  - nom: capturer_a
    cible: a
    capturer:
      config:
        datastore: running
      vers: a/config/s1.xml
  - nom: reprendre
    cible: b
    edit-config:
      cible: running
      config: capture:a/config/s1.xml
    attendu:
      ok: true
  - nom: verifier_b
    cible: b
    get-config:
      source: running
    attendu:
      egal_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces>'
"#;
    let tmp = Tmp::nouveau("capture-reutilisee");
    let texte = yaml("capture_reutilisee", "", cibles, etapes);
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    assert_eq!(statuts(&rapport), vec![StatutEtape::Reussie; 5]);

    // une capture jamais écrite est signalée par le contrôle statique
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: reprendre
    cible: sim
    edit-config:
      cible: running
      config: capture:inexistant.xml
"#;
    let scenario = analyser_fichiers(&yaml("capture_inexistante", "", CIBLE_SIM, etapes));
    let problemes = scenario.verifier();
    assert!(
        a_etape(&problemes, "reprendre"),
        "le contrôle doit viser l'étape « reprendre » : {:?}",
        messages(&problemes)
    );
}

// ---------------------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn variables() {
    let supplement = "variables:\n  INTERFACE: e1\n  DOUBLE: depuis_variables\n";
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: modifier
    cible: sim
    edit-config:
      cible: running
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>${INTERFACE}</name><mtu>${NOS_Y}</mtu><description>${DOUBLE}</description></interface></interfaces>'
    attendu:
      ok: true
  - nom: relire
    cible: sim
    get-config:
      source: running
    attendu:
      egal_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>9000</mtu><description>depuis_variables</description></interface></interfaces>'
  - nom: patienter
    attendre:
      secondes: "${NOS_SECONDES}"
"#;
    let tmp = Tmp::nouveau("variables");
    let texte = yaml("variables", supplement, CIBLE_SIM, etapes);
    let env = [
        ("NOS_Y", "9000"),
        ("DOUBLE", "depuis_environnement"),
        ("NOS_SECONDES", "0"),
    ];
    let rapport = ok(jouer(&texte, &env, tmp.chemin()).await, "exécution");
    assert!(
        rapport.reussi,
        "`variables` du scénario l'emporte sur l'environnement : {:?}",
        statuts(&rapport)
    );
    assert_eq!(statuts(&rapport), vec![StatutEtape::Reussie; 4]);
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn variable_manquante() {
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: modifier
    cible: sim
    edit-config:
      cible: running
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>${NOS_ABSENT}</mtu></interface></interfaces>'
"#;
    let tmp = Tmp::nouveau("variable-manquante");
    let texte = yaml("variable_manquante", "", CIBLE_SIM, etapes);
    let resultat = jouer(&texte, &[("NOS_AUTRE", "1")], tmp.chemin()).await;
    assert_eq!(
        resultat.clone().err(),
        Some(ErreurScenario::VariableManquante {
            nom: "NOS_ABSENT".to_string()
        })
    );
    assert_eq!(code_sortie(&[resultat]), 3);
}

fn scenario_netconf(nom: &str, port: &str, empreinte: &str, etapes: &str) -> String {
    let cibles = format!(
        "cibles:\n  equip:\n    type: netconf\n    hote: 127.0.0.1\n    port: {port}\n    utilisateur: \"${{NOS_TEST_UTILISATEUR}}\"\n    mot_de_passe: \"${{NOS_TEST_MOT_DE_PASSE}}\"\n{empreinte}    delai_s: 10\n"
    );
    yaml(nom, "", &cibles, etapes)
}

const OUVRIR_ECHEC_ATTENDU: &str = r#"  - nom: ouvrir
    cible: equip
    connecter: {}
    attendu:
      echec_connexion: true
"#;

const OUVRIR_SIMPLE: &str = r#"  - nom: ouvrir
    cible: equip
    connecter: {}
"#;

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reference_non_convertible() {
    let tmp = Tmp::nouveau("non-convertible");
    let texte = scenario_netconf(
        "reference_non_convertible",
        "\"${NOS_TEST_PORT}\"",
        "",
        OUVRIR_SIMPLE,
    );
    let mot_de_passe = aleatoire("m");
    let env = [
        ("NOS_TEST_PORT", "abc"),
        ("NOS_TEST_UTILISATEUR", "admin"),
        ("NOS_TEST_MOT_DE_PASSE", mot_de_passe.as_str()),
    ];
    match jouer(&texte, &env, tmp.chemin()).await.err() {
        Some(ErreurScenario::Execution { etape, raison }) => {
            assert_eq!(etape, "ouvrir");
            assert!(
                raison.contains("abc"),
                "la valeur fautive doit être citée : {raison}"
            );
        }
        _ => panic!("ErreurScenario::Execution attendue pour un port « abc »"),
    }
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cible_injoignable() {
    let tmp = Tmp::nouveau("injoignable");
    let port = port_ferme().to_string();
    let mot_de_passe = aleatoire("m");
    let env = [
        ("NOS_TEST_UTILISATEUR", "admin"),
        ("NOS_TEST_MOT_DE_PASSE", mot_de_passe.as_str()),
    ];
    let texte = scenario_netconf("cible_injoignable", &port, "", OUVRIR_SIMPLE);
    let resultat = jouer(&texte, &env, tmp.chemin()).await;
    match resultat.clone().err() {
        Some(ErreurScenario::Execution { etape, .. }) => assert_eq!(etape, "ouvrir"),
        _ => panic!("ErreurScenario::Execution attendue pour une cible injoignable"),
    }
    assert_eq!(code_sortie(&[resultat]), 3);

    // la même panne, attendue : l'étape réussit
    let texte = scenario_netconf("echec_connexion_attendu", &port, "", OUVRIR_ECHEC_ATTENDU);
    let rapport = ok(jouer(&texte, &env, tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cible_netconf_externe() {
    let _lecture = VERROU.read().await;
    let tmp = Tmp::nouveau("externe");
    let (sim, utilisateur, mot_de_passe) = demarrer_sim().await;
    let port = sim.adresse().port().to_string();
    let empreinte = sim.empreinte_cle_hote();
    let correcte = format!("    empreinte: \"{empreinte}\"\n");
    let fausse = format!("    empreinte: \"SHA256:{}\"\n", "A".repeat(43));
    let faux_mot_de_passe = aleatoire("faux");
    let env_bon = [
        ("NOS_TEST_UTILISATEUR", utilisateur.as_str()),
        ("NOS_TEST_MOT_DE_PASSE", mot_de_passe.as_str()),
    ];
    let env_mauvais = [
        ("NOS_TEST_UTILISATEUR", utilisateur.as_str()),
        ("NOS_TEST_MOT_DE_PASSE", faux_mot_de_passe.as_str()),
    ];
    let jouer_netconf = |nom: &str, empreinte: &str, etapes: &str, env: &[(&str, &str)]| {
        let scenario = analyser_fichiers(&scenario_netconf(nom, &port, empreinte, etapes));
        let problemes = scenario.verifier();
        assert!(problemes.is_empty(), "{:?}", messages(&problemes));
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let captures = tmp.chemin().to_path_buf();
        async move {
            let paires: Vec<(&str, &str)> =
                env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            executer(&scenario, &paires, &captures).await
        }
    };

    // connexion normale avec l'empreinte exacte
    let etapes = r#"  - nom: ouvrir
    cible: equip
    connecter: {}
    attendu:
      capacites_contiennent: ["urn:ietf:params:netconf:base:1.1"]
  - nom: lire
    cible: equip
    get-config:
      source: running
    attendu:
      ok: true
  - nom: fermer
    cible: equip
    close-session: {}
"#;
    let rapport = ok(
        jouer_netconf("externe_normale", &correcte, etapes, &env_bon).await,
        "exécution",
    );
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    attendre_sessions_fermees(&sim).await;

    // mauvaise empreinte, échec attendu
    let rapport = ok(
        jouer_netconf("externe_empreinte", &fausse, OUVRIR_ECHEC_ATTENDU, &env_bon).await,
        "exécution",
    );
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));

    // mauvais mot de passe, échec attendu
    let rapport = ok(
        jouer_netconf(
            "externe_mot_de_passe",
            "",
            OUVRIR_ECHEC_ATTENDU,
            &env_mauvais,
        )
        .await,
        "exécution",
    );
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));

    // connexion réussie alors que l'échec était attendu : l'étape échoue, la session est fermée
    let rapport = ok(
        jouer_netconf(
            "externe_echec_inattendu",
            &correcte,
            OUVRIR_ECHEC_ATTENDU,
            &env_bon,
        )
        .await,
        "exécution",
    );
    assert!(!rapport.reussi);
    assert!(
        est_echouee(&rapport.etapes[0].statut),
        "{:?}",
        statuts(&rapport)
    );
    attendre_sessions_fermees(&sim).await;
    sim.arreter().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn programme() {
    let etapes = r#"  - nom: demarrer_sans_identifiants
    programme:
      nom: nos-sim
      arguments: ["--ecoute", "127.0.0.1:0"]
    attendu:
      code_sortie: 2
      sortie_contient: ["NOS_SIM_MOT_DE_PASSE"]
"#;
    let tmp = Tmp::nouveau("programme");
    // environnement minimal (contrat §15.3), indépendant de celui du processus de test
    let env = [("PATH", "/usr/bin:/bin"), ("HOME", "/tmp")];
    let texte = yaml("programme", "", CIBLE_SIM, etapes);
    let rapport = ok(jouer(&texte, &env, tmp.chemin()).await, "exécution");
    assert!(
        rapport.reussi,
        "nos-sim sans identifiants doit refuser de démarrer (code 2) : {:?}",
        statuts(&rapport)
    );

    // un code de sortie différent de celui observé fait échouer l'étape
    let mauvais_code = etapes.replace("code_sortie: 2", "code_sortie: 0");
    let texte = yaml("programme_mauvais_code", "", CIBLE_SIM, &mauvais_code);
    let rapport = ok(jouer(&texte, &env, tmp.chemin()).await, "exécution");
    assert!(!rapport.reussi);
    assert!(
        est_echouee(&rapport.etapes[0].statut),
        "{:?}",
        statuts(&rapport)
    );

    // un texte absent de la sortie fait échouer l'étape
    let mauvais_texte = etapes.replace("NOS_SIM_MOT_DE_PASSE", "texte-qui-ne-figure-nulle-part");
    let texte = yaml("programme_mauvais_texte", "", CIBLE_SIM, &mauvais_texte);
    let rapport = ok(jouer(&texte, &env, tmp.chemin()).await, "exécution");
    assert!(!rapport.reussi);
    assert!(
        est_echouee(&rapport.etapes[0].statut),
        "{:?}",
        statuts(&rapport)
    );
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operations_completes() {
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: verrouiller
    cible: sim
    lock:
      datastore: candidate
    attendu:
      ok: true
  - nom: copier
    cible: sim
    copy-config:
      cible: candidate
      source: '<running/>'
    attendu:
      ok: true
  - nom: modifier
    cible: sim
    edit-config:
      cible: candidate
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e2</name><mtu>9000</mtu></interface></interfaces>'
    attendu:
      ok: true
  - nom: lire_candidate
    cible: sim
    get-config:
      source: candidate
    attendu:
      contient_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e2</name><mtu>9000</mtu></interface></interfaces>'
  - nom: valider
    cible: sim
    commit: {}
    attendu:
      ok: true
  - nom: lire_tout
    cible: sim
    get: {}
    attendu:
      contient_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e2</name><mtu>9000</mtu></interface></interfaces>'
  - nom: modifier_encore
    cible: sim
    edit-config:
      cible: candidate
      config: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e3</name><mtu>1</mtu></interface></interfaces>'
  - nom: annuler
    cible: sim
    discard-changes: {}
    attendu:
      ok: true
  - nom: deverrouiller
    cible: sim
    unlock:
      datastore: candidate
    attendu:
      ok: true
  - nom: supprimer
    cible: sim
    delete-config:
      datastore: candidate
    attendu:
      ok: true
  - nom: fermer
    cible: sim
    close-session: {}
"#;
    let tmp = Tmp::nouveau("operations");
    let texte = yaml("operations_completes", "", CIBLE_SIM, etapes);
    let rapport = ok(jouer(&texte, &[], tmp.chemin()).await, "exécution");
    assert!(rapport.reussi, "étapes : {:?}", statuts(&rapport));
    assert_eq!(statuts(&rapport), vec![StatutEtape::Reussie; 12]);
}

// exigence: BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_non_divulgue() {
    let secret = aleatoire("secret");
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: verifier_secret
    cible: sim
    get-config:
      source: running
    attendu:
      egal_xml: '<note xmlns="urn:nos:test:note">${NOS_TEST_MOT_DE_PASSE}</note>'
  - nom: fermer
    cible: sim
    close-session: {}
"#;
    let tmp = Tmp::nouveau("secret");
    let texte = yaml("secret_non_divulgue", "", CIBLE_SIM, etapes);
    let env = [("NOS_TEST_MOT_DE_PASSE", secret.as_str())];
    let rapport = ok(jouer(&texte, &env, tmp.chemin()).await, "exécution");
    assert!(!rapport.reussi);
    match &rapport.etapes[1].statut {
        StatutEtape::Echouee(raison) => {
            assert!(
                !raison.contains(&secret),
                "la raison de l'échec divulgue le secret"
            );
        }
        autre => panic!("l'étape doit échouer, obtenu {autre:?}"),
    }
    assert_eq!(rapport.etapes[2].statut, StatutEtape::NonExecutee);
    assert!(
        !rapport.vers_yaml().contains(&secret),
        "le rapport divulgue le secret"
    );
}

// ---------------------------------------------------------------------------------------
// Ressources libérées
// ---------------------------------------------------------------------------------------

/// Inodes des sockets ouverts par ce processus.
fn sockets_du_processus() -> BTreeSet<u64> {
    let mut inodes = BTreeSet::new();
    for entree in ok(
        std::fs::read_dir("/proc/self/fd"),
        "lecture de /proc/self/fd",
    ) {
        let Ok(entree) = entree else { continue };
        let Ok(cible) = std::fs::read_link(entree.path()) else {
            continue;
        };
        let texte = cible.to_string_lossy().into_owned();
        let numero = texte
            .strip_prefix("socket:[")
            .and_then(|reste| reste.strip_suffix(']'))
            .and_then(|n| n.parse::<u64>().ok());
        if let Some(inode) = numero {
            inodes.insert(inode);
        }
    }
    inodes
}

/// Ports TCP (IPv4) en écoute dont le socket appartient à ce processus.
fn ports_en_ecoute() -> BTreeSet<u16> {
    let inodes = sockets_du_processus();
    let table = ok(
        std::fs::read_to_string("/proc/net/tcp"),
        "lecture de /proc/net/tcp",
    );
    let mut ports = BTreeSet::new();
    for ligne in table.lines().skip(1) {
        let colonnes: Vec<&str> = ligne.split_whitespace().collect();
        if colonnes.len() < 10 || colonnes[3] != "0A" {
            continue;
        }
        let Ok(inode) = colonnes[9].parse::<u64>() else {
            continue;
        };
        if !inodes.contains(&inode) {
            continue;
        }
        if let Some((_, port)) = colonnes[1].split_once(':')
            && let Ok(port) = u16::from_str_radix(port, 16)
        {
            ports.insert(port);
        }
    }
    ports
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ressources_liberees() {
    let _exclusif = VERROU.write().await;
    let avant = ports_en_ecoute();
    let etapes = r#"  - nom: ouvrir
    cible: sim
    connecter: {}
  - nom: patienter
    attendre:
      secondes: 1
  - nom: verifier_echec
    cible: sim
    get-config:
      source: running
    attendu:
      egal_xml: '<interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1</mtu></interface></interfaces>'
  - nom: fermer
    cible: sim
    close-session: {}
"#;
    let tmp = Tmp::nouveau("liberees");
    let scenario = analyser_fichiers(&yaml("ressources_liberees", "", CIBLE_SIM, etapes));
    let fini = Arc::new(AtomicBool::new(false));
    let (resultat, vus) = tokio::join!(
        async {
            let r = executer(&scenario, &[], tmp.chemin()).await;
            fini.store(true, Ordering::SeqCst);
            r
        },
        async {
            let mut vus: BTreeSet<u16> = BTreeSet::new();
            while !fini.load(Ordering::SeqCst) {
                vus.extend(ports_en_ecoute().difference(&avant).copied());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            vus
        }
    );
    let rapport = ok(resultat, "exécution");
    assert!(!rapport.reussi);
    let etats = statuts(&rapport);
    assert_eq!(etats[0], StatutEtape::Reussie);
    assert_eq!(etats[1], StatutEtape::Reussie);
    assert!(est_echouee(&etats[2]), "{etats:?}");
    assert_eq!(etats[3], StatutEtape::NonExecutee);
    assert!(
        !vus.is_empty(),
        "aucun port d'écoute du simulateur interne n'a été observé pendant l'exécution"
    );
    for port in &vus {
        let debut = Instant::now();
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", *port))
                .await
                .is_err()
            {
                break;
            }
            assert!(
                debut.elapsed() < Duration::from_secs(3),
                "le port {port} du simulateur est encore ouvert après l'exécution"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let debut = Instant::now();
    while ports_en_ecoute() != avant {
        assert!(
            debut.elapsed() < Duration::from_secs(3),
            "des ports d'écoute restent ouverts : {:?}",
            ports_en_ecoute()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------------------------------
// Codes de sortie, dossiers, rapports
// ---------------------------------------------------------------------------------------

type Resultat = Result<RapportScenario, ErreurScenario>;

fn rapport_reussi() -> Resultat {
    Ok(RapportScenario {
        nom: "r".to_string(),
        reussi: true,
        etapes: Vec::new(),
    })
}

fn rapport_en_echec() -> Resultat {
    Ok(RapportScenario {
        nom: "r".to_string(),
        reussi: false,
        etapes: Vec::new(),
    })
}

fn erreur_invalide() -> Resultat {
    Err(ErreurScenario::Invalide {
        chemin: None,
        problemes: Vec::new(),
    })
}

fn erreur_yaml() -> Resultat {
    Err(ErreurScenario::Yaml {
        chemin: None,
        message: "x".to_string(),
    })
}

fn erreur_lecture() -> Resultat {
    Err(ErreurScenario::Lecture {
        chemin: PathBuf::from("x"),
        raison: "x".to_string(),
    })
}

fn erreur_variable() -> Resultat {
    Err(ErreurScenario::VariableManquante {
        nom: "X".to_string(),
    })
}

fn erreur_execution() -> Resultat {
    Err(ErreurScenario::Execution {
        etape: "e".to_string(),
        raison: "x".to_string(),
    })
}

fn erreur_ecriture() -> Resultat {
    Err(ErreurScenario::Ecriture {
        chemin: PathBuf::from("x"),
        raison: "x".to_string(),
    })
}

// exigence: BRIEF-TEST-4
#[test]
fn codes_sortie() {
    assert_eq!(code_sortie(&[]), 0, "liste vide");
    assert_eq!(code_sortie(&[rapport_reussi()]), 0);
    assert_eq!(code_sortie(&[rapport_en_echec()]), 1);
    assert_eq!(code_sortie(&[erreur_invalide()]), 2);
    assert_eq!(code_sortie(&[erreur_yaml()]), 2);
    assert_eq!(code_sortie(&[erreur_lecture()]), 2);
    assert_eq!(code_sortie(&[erreur_variable()]), 3);
    assert_eq!(code_sortie(&[erreur_execution()]), 3);
    assert_eq!(code_sortie(&[erreur_ecriture()]), 3);

    // le plus grand code l'emporte, quel que soit l'ordre
    assert_eq!(code_sortie(&[rapport_reussi(), rapport_en_echec()]), 1);
    assert_eq!(code_sortie(&[rapport_en_echec(), rapport_reussi()]), 1);
    assert_eq!(code_sortie(&[rapport_en_echec(), erreur_invalide()]), 2);
    assert_eq!(code_sortie(&[erreur_invalide(), rapport_en_echec()]), 2);
    assert_eq!(code_sortie(&[erreur_invalide(), erreur_variable()]), 3);
    assert_eq!(code_sortie(&[erreur_variable(), erreur_invalide()]), 3);
    assert_eq!(code_sortie(&[erreur_execution(), rapport_en_echec()]), 3);
    assert_eq!(code_sortie(&[rapport_en_echec(), erreur_ecriture()]), 3);
    assert_eq!(
        code_sortie(&[
            rapport_reussi(),
            rapport_en_echec(),
            erreur_yaml(),
            rapport_reussi()
        ]),
        2
    );
    assert_eq!(
        code_sortie(&[
            erreur_lecture(),
            rapport_reussi(),
            erreur_execution(),
            rapport_en_echec()
        ]),
        3
    );
    assert_eq!(code_sortie(&[rapport_reussi(), rapport_reussi()]), 0);
}

// exigence: BRIEF-TEST-4
#[test]
fn charger_dossier_ordre() {
    let dossier = fixtures().join("dossier_ordre");
    let scenarios = ok(Scenario::charger_dossier(&dossier), "chargement du dossier");
    // a.yaml avant b.yaml (ordre des fichiers, pas des noms de scénarios) ; le sous-dossier,
    // dont le fichier est illisible, et le fichier .txt sont ignorés
    let noms: Vec<&str> = scenarios.iter().map(|s| s.nom.as_str()).collect();
    assert_eq!(noms, vec!["zz_a", "aa_b"]);
    assert!(
        scenarios
            .iter()
            .all(|s| s.dossier.ends_with("dossier_ordre"))
    );

    // un dossier inexistant est une erreur de lecture
    let absent = fixtures().join("n_existe_pas");
    match Scenario::charger_dossier(&absent).err() {
        Some(ErreurScenario::Lecture { chemin, .. }) => assert_eq!(chemin, absent),
        _ => panic!("ErreurScenario::Lecture attendue pour un dossier absent"),
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn rapport_yaml() {
    let rapport = RapportScenario {
        nom: "rapport_demo".to_string(),
        reussi: false,
        etapes: vec![
            ResultatEtape {
                nom: "ouvrir".to_string(),
                statut: StatutEtape::Reussie,
                duree_ms: 12,
            },
            ResultatEtape {
                nom: "lire".to_string(),
                statut: StatutEtape::Echouee("attendu egal_xml non satisfait".to_string()),
                duree_ms: 7,
            },
            ResultatEtape {
                nom: "fermer".to_string(),
                statut: StatutEtape::NonExecutee,
                duree_ms: 0,
            },
        ],
    };
    let texte = rapport.vers_yaml();
    let valeur: yaml_serde::Value = ok(yaml_serde::from_str(&texte), "YAML du rapport");
    assert_eq!(
        valeur.get("nom").and_then(|v| v.as_str()),
        Some("rapport_demo")
    );
    assert_eq!(valeur.get("reussi").and_then(|v| v.as_bool()), Some(false));
    let etapes = some(
        valeur.get("etapes").and_then(|v| v.as_sequence()),
        "liste des étapes",
    );
    assert_eq!(etapes.len(), 3);

    let champ = |i: usize, cle: &str| {
        etapes[i]
            .get(cle)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    assert_eq!(champ(0, "nom").as_deref(), Some("ouvrir"));
    assert_eq!(champ(0, "statut").as_deref(), Some("reussie"));
    assert_eq!(etapes[0].get("duree_ms").and_then(|v| v.as_u64()), Some(12));
    assert!(etapes[0].get("message").is_none());

    assert_eq!(champ(1, "nom").as_deref(), Some("lire"));
    assert_eq!(champ(1, "statut").as_deref(), Some("echouee"));
    assert_eq!(etapes[1].get("duree_ms").and_then(|v| v.as_u64()), Some(7));
    assert_eq!(
        champ(1, "message").as_deref(),
        Some("attendu egal_xml non satisfait")
    );

    assert_eq!(champ(2, "nom").as_deref(), Some("fermer"));
    assert_eq!(champ(2, "statut").as_deref(), Some("non_executee"));
    assert_eq!(etapes[2].get("duree_ms").and_then(|v| v.as_u64()), Some(0));
    assert!(etapes[2].get("message").is_none());
}

// ---------------------------------------------------------------------------------------
// Binaire nos-scenario
// ---------------------------------------------------------------------------------------

/// Lance une commande ; renvoie le code de sortie et les sorties standard et d'erreur.
fn lancer(commande: &mut Command) -> (i32, String) {
    let sortie = ok(commande.output(), "lancement de nos-scenario");
    let mut texte = String::from_utf8_lossy(&sortie.stdout).into_owned();
    texte.push_str(&String::from_utf8_lossy(&sortie.stderr));
    (some(sortie.status.code(), "code de sortie"), texte)
}

fn nos_scenario() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
}

// exigence: BRIEF-TEST-4
#[test]
fn binaire_verifier() {
    let valides = fixtures().join("valides");
    let (code, texte) = lancer(nos_scenario().arg("--verifier").arg(&valides));
    assert_eq!(code, 0, "--verifier valides/ : {texte}");

    let invalides = fixtures().join("invalides");
    let (code, texte) = lancer(nos_scenario().arg("--verifier").arg(&invalides));
    assert_eq!(code, 2, "--verifier invalides/ : {texte}");
    assert!(
        texte.contains("action_inconnue.yaml"),
        "la sortie doit citer le chemin du fichier invalide : {texte}"
    );

    let (code, texte) = lancer(
        nos_scenario()
            .arg("--verifier")
            .arg(valides.join("simple.yaml")),
    );
    assert_eq!(code, 0, "{texte}");

    let (code, texte) = lancer(
        nos_scenario()
            .arg("--verifier")
            .arg(invalides.join("etapes_doublees.yaml")),
    );
    assert_eq!(code, 2, "{texte}");
    assert!(texte.contains("etapes_doublees.yaml"), "{texte}");
    assert!(
        texte
            .lines()
            .any(|l| l.contains("etapes_doublees.yaml") && l.contains("lire")),
        "une ligne doit citer le fichier et l'étape en double : {texte}"
    );

    let (code, texte) = lancer(
        nos_scenario()
            .arg("--verifier")
            .arg(invalides.join("mot_de_passe_litteral.yaml")),
    );
    assert_eq!(code, 2, "{texte}");
    assert!(texte.contains("mot_de_passe_litteral.yaml"), "{texte}");
}

// exigence: BRIEF-TEST-4
#[test]
fn binaire_execution() {
    let tmp = Tmp::nouveau("binaire");
    let rapport = tmp.chemin().join("r.yaml");
    let captures = tmp.chemin().join("captures");
    let (code, texte) = lancer(
        nos_scenario()
            .current_dir(tmp.chemin())
            .arg("--rapport")
            .arg(&rapport)
            .arg("--captures")
            .arg(&captures)
            .arg(fixtures().join("valides").join("simple.yaml")),
    );
    assert_eq!(code, 0, "{texte}");
    assert!(
        texte.lines().any(|l| l.trim() == "OK lecture_simple"),
        "ligne « OK lecture_simple » attendue : {texte}"
    );
    assert!(rapport.is_file(), "rapport absent : {}", rapport.display());
    let contenu = lire_fichier(&rapport);
    assert!(contenu.contains("lecture_simple"), "{contenu}");
    assert!(contenu.contains("reussi: true"), "{contenu}");
    let _: yaml_serde::Value = ok(yaml_serde::from_str(&contenu), "YAML du rapport");

    let (code, texte) = lancer(
        nos_scenario()
            .current_dir(tmp.chemin())
            .arg("--captures")
            .arg(&captures)
            .arg(fixtures().join("valides").join("echec_attendu.yaml")),
    );
    assert_eq!(code, 1, "{texte}");
    assert!(
        texte
            .lines()
            .any(|l| l.trim_start().starts_with("ECHEC echec_attendu étape lire")),
        "ligne « ECHEC echec_attendu étape lire » attendue : {texte}"
    );

    let (code, texte) = lancer(
        nos_scenario()
            .current_dir(tmp.chemin())
            .arg("--captures")
            .arg(&captures)
            .arg(fixtures().join("invalides").join("version_2.yaml")),
    );
    assert_eq!(code, 2, "{texte}");
}
