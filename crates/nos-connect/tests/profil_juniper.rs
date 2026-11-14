//! Tests d'acceptation verrouillés (WP512T) : profil déclaratif Juniper Junos-router et moteur de
//! profils étendu (contrat WP501, `crates/nos-connect/src/profil.rs`).
//!
//! Aucun banc matériel. Deux sources de profils :
//! - le profil **du dépôt** `profils/juniper-junos/` (écrit par WP512) et le profil historique
//!   `profils/nokia-sros/` (J1) ;
//! - des profils **inventees dans ce fichier** (marque réelle, mais aucun contenu constructeur :
//!   noms de modules et espaces de noms de `example.test`), pour fixer une règle à la fois.
//!
//! Les tests de séquence (`p06` à `p08`) pilotent le simulateur NETCONF de `nos-testkit` avec le
//! client réel (`ClientNetconf`) selon la stratégie d'écriture et les réglages que le **profil**
//! donne. Le journal du simulateur est l'oracle indépendant de ce qui part sur le fil.
//!
//! Index des tests de banc, qui vivent dans `banc_junos.rs` (profil nextest `banc`, jamais lancés
//! ici). Cette liste existe parce que la ligne `done_when` de la spec ne cherche les noms `b01` à
//! `b08` que dans `profil_juniper.rs` et `pannes_profil_juniper.rs` :
//! - fn b01_connexion_ssh_hello_junos
//! - fn b02_recuperation_schemas_get_schema
//! - fn b03_lecture_idempotente_config
//! - fn b04_modification_interface_junos
//! - fn b05_transaction_invalide_rejetee
//! - fn b06_rollback_commit_confirme_expiration
//! - fn b07_detection_ecarts_hors_bande
//! - fn b08_conflit_verrou_session_tierce
//!
//! Choix de lecture (voir aussi le rapport `agentwork/reports/wp512t.md`) :
//! - un test sans profil du dépôt ne peut pas être vert avant WP512 : chaque test passe par au moins
//!   une partie du contrat qui n'existe pas encore (section `strategie_ecriture`, `particularites`,
//!   `transport_principal`, profil `juniper-junos`) ;
//! - le commit ordinaire (`p06`) est testé avec un profil inventee **sans** `commit_confirme` ;
//!   le commit confirmé (`p08`) avec le profil du dépôt, qui doit en déclarer un ;
//! - `p09` fixe la lecture de RFC 6243 §2 pour le client : le mode `with-defaults` vient du profil
//!   (`mode_defauts`) ou, à défaut, du mode de base annoncé par l'équipement.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::{ErreurConnexion, EtiquetteRpc};
use nos_connect::netconf_client::{
    Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, OptionsEdition, SessionEquipement,
};
use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
use nos_connect::profil::{
    ExtensionsProfil, NiveauSupport, ProfilEquipement, SourceModeles, StrategieEcriture,
    TransportProfil,
};
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_edition_xml};
use nos_data::defauts::{ModeDefauts, vue_recuperation};
use nos_data::erreurs::ErreurDonnees;
use nos_data::fusion::{Edition, GenreOperation, OperationParDefaut, appliquer_edition};
use nos_data::valeur::Valeur;
use nos_testkit::sim_comportements::{Declencheur, Effet, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthentificationSim, ConfigSimulateur, PoigneeSimulateur, Sens, Simulateur,
    VersionCommitConfirme,
};
use nos_testkit::sim_store::{Datastore, NoeudXml, TagErreur};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect : le lint du workspace vise aussi les tests)
// ---------------------------------------------------------------------------------------

fn racine_depot() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    match resultat {
        Ok(v) => v,
        Err(e) => panic!("{contexte} : {e:?}"),
    }
}

fn erreur_de<T: std::fmt::Debug>(
    resultat: Result<T, ErreurConnexion>,
    contexte: &str,
) -> ErreurConnexion {
    match resultat {
        Ok(v) => panic!("{contexte} : succès inattendu ({v:?})"),
        Err(e) => e,
    }
}

fn aleatoire() -> String {
    let mut h = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    format!("{:016x}", h.finish())
}

/// Dossier temporaire hors du dépôt, supprimé à la fin du test.
struct Temporaire {
    chemin: PathBuf,
}

impl Temporaire {
    fn nouveau() -> Temporaire {
        let chemin = std::env::temp_dir().join(format!("nos-wp512t-{}", aleatoire()));
        ok(
            fs::create_dir_all(&chemin),
            "création du dossier temporaire",
        );
        Temporaire { chemin }
    }
}

impl Drop for Temporaire {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.chemin);
    }
}

/// Tous les fichiers sous `dossier`, récursivement (les liens ne sont pas suivis).
fn fichiers_sous(dossier: &Path) -> Vec<PathBuf> {
    let mut resultat = Vec::new();
    let Ok(entrees) = fs::read_dir(dossier) else {
        return resultat;
    };
    for entree in entrees.flatten() {
        let chemin = entree.path();
        match entree.file_type() {
            Ok(t) if t.is_dir() => resultat.extend(fichiers_sous(&chemin)),
            Ok(t) if t.is_file() => resultat.push(chemin),
            _ => {}
        }
    }
    resultat.sort();
    resultat
}

fn profil_du_depot() -> ProfilEquipement {
    ok(
        ProfilEquipement::charger(&racine_depot().join("profils/juniper-junos")),
        "profil juniper-junos du dépôt",
    )
}

// ---------------------------------------------------------------------------------------
// Profils inventees (forme du contrat WP501, section 2.2 ; aucun contenu constructeur)
// ---------------------------------------------------------------------------------------

const TRANSPORT: &str = "transport: { type: netconf, port: 830 }";
const MODULES: &str = "modules: { source: get-schema, depart: [\"junos-essai-*\"] }";
const STRATEGIE_SIMPLE: &str = "strategie_ecriture:\n  type: candidate-commit";
const PARTICULARITES: &str = "particularites:\n  espaces_de_noms: { \"junos-essai-racine\": \"http://yang.example.test/junos-essai/racine\" }";

/// Profil inventee complet, dont on remplace une section à la fois.
fn yaml(
    transport: &str,
    modules: &str,
    strategie: &str,
    particularites: &str,
    ajout: &str,
) -> String {
    format!(
        "nom: junos-essai\n\
         marque: juniper\n\
         modele: junos-router\n\
         famille: junos\n\
         versions_logiciel: [\"23.2\"]\n\
         niveau_support: simulateur\n\
         reconnaissance: [\"urn:ietf:params:netconf:capability:candidate:1.0\"]\n\
         {transport}\n\
         {modules}\n\
         datastore_cible: candidate\n\
         filtres_lecture: ['<configuration xmlns=\"http://xml.example.test/junos-essai\"/>']\n\
         {strategie}\n\
         {particularites}\n\
         {ajout}\n"
    )
}

fn yaml_standard() -> String {
    yaml(TRANSPORT, MODULES, STRATEGIE_SIMPLE, PARTICULARITES, "")
}

fn profil_inline(texte: &str) -> ProfilEquipement {
    ok(ProfilEquipement::depuis_yaml(texte), "profil inventee")
}

fn invalide(texte: &str) -> ErreurConnexion {
    erreur_de(ProfilEquipement::depuis_yaml(texte), "profil à refuser")
}

/// Vrai si l'erreur est un `ProfilInvalide` et que `mot` figure dans le champ ou la raison.
fn profil_invalide_citant(e: &ErreurConnexion, mot: &str) -> bool {
    match e {
        ErreurConnexion::ProfilInvalide { champ, raison, .. } => {
            champ.as_deref().is_some_and(|c| c.contains(mot)) || raison.contains(mot)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------
// Aides du simulateur
// ---------------------------------------------------------------------------------------

const CONFIG_INITIALE: &str = concat!(
    "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
    "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom></conf>",
    "</data>"
);

const CHARGE: &str = "<conf xmlns=\"urn:example:conf\"><nom>pe-junos</nom></conf>";

struct Banc {
    sim: PoigneeSimulateur,
    utilisateur: String,
    mot_de_passe: String,
}

impl Banc {
    async fn demarrer(reglage: impl FnOnce(&mut ConfigSimulateur)) -> Banc {
        let utilisateur = format!("u{}", aleatoire());
        let mot_de_passe = format!("p{}{}", aleatoire(), aleatoire());
        let auth = AuthentificationSim::MotDePasse {
            utilisateur: utilisateur.clone(),
            mot_de_passe: mot_de_passe.clone(),
        };
        let mut config = ConfigSimulateur::nouvelle("sim-wp512t", auth);
        config.config_initiale = Some(Arc::new(ok(
            NoeudXml::analyser(CONFIG_INITIALE),
            "configuration initiale",
        )));
        config.horloge_manuelle = true;
        reglage(&mut config);
        let sim = ok(
            Simulateur::demarrer(config).await,
            "démarrage du simulateur",
        );
        Banc {
            sim,
            utilisateur,
            mot_de_passe,
        }
    }

    /// Simulateur avec `:candidate` et `:confirmed-commit:1.1`, sans `:validate`.
    async fn candidat() -> Banc {
        Banc::demarrer(|c| {
            c.avec_confirmed_commit = true;
            c.version_commit_confirme = VersionCommitConfirme::V1_1;
        })
        .await
    }

    fn cible(&self) -> CibleSsh {
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            &self.utilisateur,
            Authentification::MotDePasse(Secret::nouveau(self.mot_de_passe.clone())),
            VerificationHote::Empreinte(self.sim.empreinte_cle_hote()),
        );
        cible.port = self.sim.adresse().port();
        cible
    }

    /// Session ouverte avec les réglages calculés par le profil.
    async fn ouvrir(&self, profil: &ProfilEquipement) -> ClientNetconf {
        let connecteur = ConnecteurNetconf::pour_profil(profil.clone());
        ok(
            connecteur.ouvrir(&self.cible(), None).await,
            "ouverture de la session",
        )
    }
}

/// Contenu d'un `<rpc>` : ce qui est entre la balise ouvrante et `</rpc>`.
fn contenu_rpc(message: &str) -> String {
    let debut = message.find('>').map_or(0, |p| p + 1);
    let fin = message.rfind("</rpc>").unwrap_or(message.len());
    message[debut..fin].to_owned()
}

/// Contenus des `<rpc>` reçus par le simulateur, dans l'ordre (sans `close-session`).
fn contenus_recus(sim: &PoigneeSimulateur) -> Vec<String> {
    sim.journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu && m.xml.trim_start().starts_with("<rpc"))
        .map(|m| contenu_rpc(&m.xml))
        .filter(|c| !c.contains("<close-session"))
        .collect()
}

fn nom_operation(contenu: &str) -> String {
    contenu
        .trim_start()
        .trim_start_matches('<')
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '-')
        .collect()
}

/// Noms des opérations reçues, dans l'ordre.
fn operations(sim: &PoigneeSimulateur) -> Vec<String> {
    contenus_recus(sim)
        .iter()
        .map(|c| nom_operation(c))
        .collect()
}

fn running_contient(sim: &PoigneeSimulateur, nom: &str) -> bool {
    sim.config(Datastore::Running)
        .serialiser()
        .contains(&format!("<nom>{nom}</nom>"))
}

fn candidate_contient(sim: &PoigneeSimulateur, nom: &str) -> bool {
    sim.config(Datastore::Candidate)
        .serialiser()
        .contains(&format!("<nom>{nom}</nom>"))
}

/// Écriture telle que M4 la fait avec un profil `candidate-commit` : verrou si le profil le veut,
/// `edit-config`, `validate` si le profil et l'équipement le permettent, `commit` (confirmé si le
/// profil le déclare), puis confirmation sur la **même session** si `confirmer` ; en cas d'échec,
/// `discard-changes` ; déverrouillage dans tous les cas.
async fn appliquer(
    session: &mut ClientNetconf,
    strategie: &StrategieEcriture,
    charge: &[u8],
    confirmer: bool,
) -> Result<(), ErreurConnexion> {
    let reglages = match session.reglages() {
        Some(r) => r.clone(),
        None => panic!("la session n'a pas de réglages de profil"),
    };
    let options = OptionsEdition {
        operation_defaut: Some(reglages.operation_par_defaut),
        ..OptionsEdition::default()
    };
    if reglages.verrouiller {
        session.verrouiller(reglages.cible).await?;
    }
    let resultat = async {
        session.editer(reglages.cible, charge, &options).await?;
        if reglages.valider {
            session.valider(reglages.cible).await?;
        }
        match strategie {
            StrategieEcriture::CandidateCommit {
                commit_confirme: Some(cc),
            } => {
                let jeton = if cc.persist {
                    Some("jeton-essai")
                } else {
                    None
                };
                session.commit_confirme(cc.delai, jeton).await?;
                if confirmer {
                    session.confirmer_commit(jeton).await?;
                }
            }
            _ => session.valider_candidat().await?,
        }
        Ok::<(), ErreurConnexion>(())
    }
    .await;
    if resultat.is_err() && reglages.cible == IdDatastore::Candidate {
        let _ = session.abandonner().await;
    }
    if reglages.verrouiller {
        let deverrou = session.deverrouiller(reglages.cible).await;
        resultat?;
        return deverrou;
    }
    resultat
}

// ---------------------------------------------------------------------------------------
// p01 à p05 : le format de profil et le profil du dépôt
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
#[test]
fn p01_chargement_profil_juniper_valide() {
    let p = profil_du_depot();
    assert_eq!(p.nom, "juniper-junos");
    assert_eq!(p.marque, "juniper");
    assert_eq!(p.niveau_support, NiveauSupport::Simulateur);
    assert_eq!(p.datastore_cible, IdDatastore::Candidate);
    assert!(
        !p.reconnaissance.is_empty(),
        "aucun motif de reconnaissance"
    );
    assert!(!p.filtres_lecture.is_empty(), "aucune racine de lecture");
    assert_eq!(p.modules.source, SourceModeles::GetSchema);
    assert!(!p.modules.depart.is_empty(), "aucun module de départ");
    // Transport NETCONF sur SSH, port 830.
    match p.transport_principal() {
        TransportProfil::Netconf(n) => assert_eq!(n.port, 830),
        autre => panic!("transport NETCONF attendu, obtenu {autre:?}"),
    }
    assert_eq!(p.transport_principal().nom(), "netconf");
    assert_eq!(p.transports_par_priorite().len(), 1);
    // Stratégie : candidate avec commit confirmé, confirmation sur la même session (pas de persist).
    let strategie = ok(p.strategie_ecriture_effective(), "stratégie d'écriture");
    match strategie {
        StrategieEcriture::CandidateCommit {
            commit_confirme: Some(cc),
        } => {
            assert!(
                !cc.persist,
                "la confirmation doit rester sur la même session"
            );
            assert!(
                (1..=3600).contains(&cc.delai.as_secs()),
                "délai hors plage : {:?}",
                cc.delai
            );
        }
        autre => panic!("candidate-commit avec commit confirmé attendu, obtenu {autre:?}"),
    }
    ok(p.valider_structure(), "structure du profil du dépôt");
    // Kit de conformité : des fragments, déjà canonicalisés par `charger`.
    let kit = p.extensions.kit_conformite.as_ref();
    assert!(
        kit.is_some_and(|k| !k.fragments.is_empty()),
        "le profil doit déclarer des fragments de conformité"
    );
}

// exigence: BRIEF-PROD-3
#[test]
fn p02_compatibilite_profil_sros_j1() {
    let p = ok(
        ProfilEquipement::charger(&racine_depot().join("profils/nokia-sros")),
        "profil nokia-sros (format J1)",
    );
    assert_eq!(p.nom, "nokia-sros");
    assert_eq!(p.datastore_cible, IdDatastore::Candidate);
    assert_eq!(p.niveau_support, NiveauSupport::Simulateur);
    // Un profil J1 reçoit exactement les extensions par défaut, sans changement ni avertissement.
    assert_eq!(p.extensions, ExtensionsProfil::par_defaut_j1());
    ok(p.valider_structure(), "structure du profil J1");
    match p.transport_principal() {
        TransportProfil::Netconf(n) => assert_eq!(n.port, 830),
        autre => panic!("transport NETCONF attendu, obtenu {autre:?}"),
    }
    assert_eq!(
        ok(p.strategie_ecriture_effective(), "stratégie déduite"),
        StrategieEcriture::CandidateCommit {
            commit_confirme: None
        }
    );
}

// exigence: BRIEF-PROD-4
#[test]
fn p03_erreur_champ_obligatoire_manquant() {
    // Section `modules` absente : refus qui nomme la section.
    let sans_modules = yaml(TRANSPORT, "", STRATEGIE_SIMPLE, PARTICULARITES, "");
    let e = invalide(&sans_modules);
    assert!(profil_invalide_citant(&e, "modules"), "{e}");

    // Les autres champs obligatoires d'un profil NETCONF sont nommés eux aussi.
    let sans_reconnaissance = yaml_standard().replace(
        "reconnaissance: [\"urn:ietf:params:netconf:capability:candidate:1.0\"]\n",
        "",
    );
    let e = invalide(&sans_reconnaissance);
    assert!(profil_invalide_citant(&e, "reconnaissance"), "{e}");
    let sans_filtres = yaml_standard()
        .lines()
        .filter(|l| !l.starts_with("filtres_lecture"))
        .collect::<Vec<_>>()
        .join("\n");
    let e = invalide(&sans_filtres);
    assert!(profil_invalide_citant(&e, "filtres_lecture"), "{e}");
    // Sans `strategie_ecriture`, `datastore_cible` reste obligatoire (comme en J1).
    let sans_cible = yaml(TRANSPORT, MODULES, "", PARTICULARITES, "")
        .lines()
        .filter(|l| !l.starts_with("datastore_cible"))
        .collect::<Vec<_>>()
        .join("\n");
    let e = invalide(&sans_cible);
    assert!(profil_invalide_citant(&e, "datastore_cible"), "{e}");

    // `transport` absent reste valide : NETCONF, port 830 (comme le profil Nokia de J1).
    let sans_transport = profil_inline(&yaml("", MODULES, STRATEGIE_SIMPLE, PARTICULARITES, ""));
    match sans_transport.transport_principal() {
        TransportProfil::Netconf(n) => assert_eq!(n.port, 830),
        autre => panic!("NETCONF 830 attendu par défaut, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-PROD-4
#[test]
fn p04_detection_champ_inconnu() {
    // Témoin : le profil sans champ inconnu est accepté.
    let propre = profil_inline(&yaml_standard());
    assert_eq!(propre.nom, "junos-essai");

    // Champ inconnu à la racine et dans chaque section : refus qui nomme le champ.
    let cas = [
        (
            "racine",
            yaml(
                TRANSPORT,
                MODULES,
                STRATEGIE_SIMPLE,
                PARTICULARITES,
                "champ_inconnu_a: 1",
            ),
        ),
        (
            "transport",
            yaml(
                "transport: { type: netconf, port: 830, champ_inconnu_b: 1 }",
                MODULES,
                STRATEGIE_SIMPLE,
                PARTICULARITES,
                "",
            ),
        ),
        (
            "modules",
            yaml(
                TRANSPORT,
                "modules: { source: get-schema, depart: [\"junos-essai-*\"], champ_inconnu_c: 1 }",
                STRATEGIE_SIMPLE,
                PARTICULARITES,
                "",
            ),
        ),
        (
            "strategie_ecriture",
            yaml(
                TRANSPORT,
                MODULES,
                "strategie_ecriture:\n  type: candidate-commit\n  champ_inconnu_d: 1",
                PARTICULARITES,
                "",
            ),
        ),
        (
            "commit_confirme",
            yaml(
                TRANSPORT,
                MODULES,
                "strategie_ecriture:\n  type: candidate-commit\n  commit_confirme: { delai_s: 60, persist: false, champ_inconnu_e: 1 }",
                PARTICULARITES,
                "",
            ),
        ),
        (
            "particularites",
            yaml(
                TRANSPORT,
                MODULES,
                STRATEGIE_SIMPLE,
                "particularites:\n  champ_inconnu_f: 1",
                "",
            ),
        ),
        (
            "kit_conformite",
            yaml(
                TRANSPORT,
                MODULES,
                STRATEGIE_SIMPLE,
                PARTICULARITES,
                "kit_conformite:\n  champ_inconnu_g: 1",
            ),
        ),
    ];
    for (section, texte) in cas {
        let e = invalide(&texte);
        assert!(
            profil_invalide_citant(&e, "champ_inconnu_"),
            "section {section} : l'erreur ne nomme pas le champ inconnu : {e}"
        );
    }
}

// exigence: BRIEF-PROD-6
#[test]
fn p05_absence_modeles_yang_dans_depot() {
    let dossier = racine_depot().join("profils/juniper-junos");
    assert!(
        dossier.join("profil.yaml").is_file(),
        "profil du dépôt absent : {}",
        dossier.display()
    );
    let fichiers = fichiers_sous(&dossier);
    assert!(
        fichiers.len() >= 2,
        "profil et documentation attendus : {fichiers:?}"
    );
    // Aucun fichier de modèle, quel que soit son nom.
    let yang: Vec<&PathBuf> = fichiers
        .iter()
        .filter(|f| {
            f.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("yang") || e.eq_ignore_ascii_case("yin"))
        })
        .collect();
    assert!(yang.is_empty(), "modèle YANG dans le dépôt : {yang:?}");
    // Ni un texte de module renommé : un module YANG porte `yang-version` ou `namespace` et `prefix`.
    let ressemble_a_un_module: Vec<&PathBuf> = fichiers
        .iter()
        .filter(|f| {
            fs::read_to_string(f).is_ok_and(|t| {
                t.contains("yang-version") || (t.contains("namespace \"") && t.contains("prefix "))
            })
        })
        .collect();
    assert!(
        ressemble_a_un_module.is_empty(),
        "texte de module YANG dans : {ressemble_a_un_module:?}"
    );
    // La documentation de la version testée existe (LISEZMOI.md, livrable de WP512).
    assert!(
        dossier.join("LISEZMOI.md").is_file(),
        "LISEZMOI.md absent du profil juniper-junos"
    );
}

// ---------------------------------------------------------------------------------------
// p06 à p08 : séquences d'écriture contre le simulateur
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.1-MUST-1, RFC6241-8.3.4.1-MUST-2, BRIEF-SIG-1
#[tokio::test]
async fn p06_sequence_candidate_simulateur() {
    let profil = profil_inline(&yaml_standard());
    let strategie = ok(profil.strategie_ecriture_effective(), "stratégie");
    assert_eq!(
        strategie,
        StrategieEcriture::CandidateCommit {
            commit_confirme: None
        }
    );
    let banc = Banc::candidat().await;
    let mut session = banc.ouvrir(&profil).await;
    let reglages = match session.reglages() {
        Some(r) => r.clone(),
        None => panic!("la session n'a pas de réglages de profil"),
    };
    assert_eq!(reglages.cible, IdDatastore::Candidate);
    assert!(reglages.verrouiller);
    assert!(!reglages.valider, "le simulateur n'annonce pas :validate");

    ok(
        appliquer(&mut session, &strategie, CHARGE.as_bytes(), false).await,
        "écriture par la stratégie du profil",
    );

    // Séquence exacte : verrou, édition, commit, déverrouillage.
    assert_eq!(
        operations(&banc.sim),
        ["lock", "edit-config", "commit", "unlock"]
    );
    let recus = contenus_recus(&banc.sim);
    assert_eq!(recus[0], "<lock><target><candidate/></target></lock>");
    assert_eq!(recus[2], "<commit/>");
    assert_eq!(recus[3], "<unlock><target><candidate/></target></unlock>");
    // Le plan calculé est ce qui part : la charge est dans la trame, octet pour octet.
    assert_eq!(
        recus[1],
        format!(
            "<edit-config><target><candidate/></target><default-operation>merge</default-operation><config>{CHARGE}</config></edit-config>"
        )
    );
    // Running reçoit la candidate seulement au commit.
    assert!(running_contient(&banc.sim, "pe-junos"));
    assert!(banc.sim.confirmation_en_attente().is_none());
}

// exigence: RFC6241-8.3.4.1-MUST-1
#[tokio::test]
async fn p07_echec_commit_simulateur_rollback() {
    let profil = profil_inline(&yaml_standard());
    let strategie = ok(profil.strategie_ecriture_effective(), "stratégie");
    let banc = Banc::demarrer(|c| {
        c.comportements.pannes.push(Panne {
            declencheur: Declencheur::Operation("commit".to_owned()),
            effet: Effet::ErreurRpc {
                tag: TagErreur::OperationFailed,
                message: "commit refusé par l'équipement simulé".to_owned(),
            },
            repetition: Repetition::UneFois,
        });
    })
    .await;
    let mut session = banc.ouvrir(&profil).await;

    let e = erreur_de(
        appliquer(&mut session, &strategie, CHARGE.as_bytes(), false).await,
        "le commit simulé doit échouer",
    );
    assert!(
        matches!(
            e.cause(),
            ErreurConnexion::Rpc { erreurs, .. }
                if erreurs.iter().any(|r| r.etiquette == EtiquetteRpc::OperationFailed)
        ),
        "{e}"
    );
    // Retour arrière : discard-changes puis déverrouillage, dans cet ordre.
    assert_eq!(
        operations(&banc.sim),
        ["lock", "edit-config", "commit", "discard-changes", "unlock"]
    );
    // Running est resté tel qu'avant ; la candidate aussi après l'abandon.
    assert!(running_contient(&banc.sim, "pe-test"));
    assert!(!running_contient(&banc.sim, "pe-junos"));
    assert!(!candidate_contient(&banc.sim, "pe-junos"));
    // La session reste utilisable : on peut réessayer sans reconnecter.
    assert!(session.est_utilisable());
    ok(
        appliquer(&mut session, &strategie, CHARGE.as_bytes(), false).await,
        "second essai (la panne était unique)",
    );
    assert!(running_contient(&banc.sim, "pe-junos"));
}

// exigence: RFC6241-8.4.1-MUST-1, RFC6241-8.4.1-MUST-2
#[tokio::test]
async fn p08_sequence_confirmed_commit_simulateur() {
    let profil = profil_du_depot();
    let strategie = ok(profil.strategie_ecriture_effective(), "stratégie");
    let (delai, persist) = match &strategie {
        StrategieEcriture::CandidateCommit {
            commit_confirme: Some(cc),
        } => (cc.delai, cc.persist),
        autre => panic!("candidate-commit avec commit confirmé attendu, obtenu {autre:?}"),
    };
    assert!(
        !persist,
        "confirmation sur la même session : pas de persist"
    );
    let secondes = delai.as_secs();

    // Cas 1 : le commit confirmé est confirmé sur la même session.
    let banc = Banc::candidat().await;
    let mut session = banc.ouvrir(&profil).await;
    ok(
        appliquer(&mut session, &strategie, CHARGE.as_bytes(), true).await,
        "commit confirmé puis confirmation",
    );
    let recus = contenus_recus(&banc.sim);
    assert_eq!(
        operations(&banc.sim),
        ["lock", "edit-config", "commit", "commit", "unlock"]
    );
    assert_eq!(
        recus[2],
        format!("<commit><confirmed/><confirm-timeout>{secondes}</confirm-timeout></commit>")
    );
    assert!(!recus[2].contains("<persist"));
    assert_eq!(recus[3], "<commit/>", "confirmation sans persist-id");
    assert!(!recus[3].contains("persist-id"));
    assert!(banc.sim.confirmation_en_attente().is_none(), "confirmé");
    assert_eq!(banc.sim.sessions_ouvertes(), 1, "une seule session a servi");
    banc.sim.avancer(delai + Duration::from_secs(60));
    assert!(
        running_contient(&banc.sim, "pe-junos"),
        "confirmé : définitif"
    );

    // Cas 2 : sans confirmation, l'échéance ramène running à l'état d'avant.
    let banc = Banc::candidat().await;
    let mut session = banc.ouvrir(&profil).await;
    ok(
        appliquer(&mut session, &strategie, CHARGE.as_bytes(), false).await,
        "commit confirmé sans confirmation",
    );
    assert_eq!(
        operations(&banc.sim),
        ["lock", "edit-config", "commit", "unlock"]
    );
    let attente = banc.sim.confirmation_en_attente();
    assert_eq!(attente.map(|a| a.echeance), Some(delai));
    assert!(running_contient(&banc.sim, "pe-junos"), "provisoire");
    banc.sim
        .avancer(delai.saturating_sub(Duration::from_secs(1)));
    assert!(running_contient(&banc.sim, "pe-junos"), "avant l'échéance");
    banc.sim.avancer(Duration::from_secs(2));
    assert!(running_contient(&banc.sim, "pe-test"), "après l'échéance");
    assert!(!running_contient(&banc.sim, "pe-junos"));
    assert!(banc.sim.confirmation_en_attente().is_none());
}

// ---------------------------------------------------------------------------------------
// p09 : particularités Junos (espaces de noms, with-defaults)
// ---------------------------------------------------------------------------------------

const YANG_DEFAUTS: &str = r#"
module t-wd {
  yang-version 1.1; namespace "urn:nos:test:wd"; prefix w;
  container r {
    leaf nom { type string; }
    leaf mtu { type uint16; default 1500; }
  }
}
"#;

const MTU: &str = "/t-wd:r/mtu";
const NOM: &str = "/t-wd:r/nom";

fn contexte_defauts() -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(YANG_DEFAUTS, FormatSource::Yang),
        "module t-wd",
    );
    Arc::new(ok(constructeur.compiler(), "compilation de t-wd"))
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), texte)
}

/// Arbre à `nom` posé ; `mtu` posé par le client si donné.
fn arbre_defauts(contexte: &Arc<ContexteYang>, mtu: Option<&str>) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(Arc::clone(contexte));
    ok(a.definir_texte(&chemin(NOM), "x"), "nom");
    if let Some(m) = mtu {
        ok(a.definir_texte(&chemin(MTU), m), "mtu");
    }
    a
}

fn edition_mtu(contexte: &Arc<ContexteYang>, genre: GenreOperation) -> Edition {
    let mut e = Edition::nouvelle(Arc::clone(contexte));
    ok(
        e.ajouter(&chemin(MTU), Some(genre), Some(Valeur::Uint16(1500)), None),
        "édition de mtu",
    );
    e
}

/// Mode `with-defaults` que le client retient pour ce profil et cet équipement.
fn mode_retenu(profil: &ProfilEquipement, capacites: &Capacites) -> ModeDefauts {
    ok(profil.reglages_effectifs(capacites), "réglages effectifs").mode_defauts
}

fn capacites_defauts(base: &str, aussi: &str) -> Capacites {
    let uris = [
        "urn:ietf:params:netconf:base:1.0".to_owned(),
        "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
        format!(
            "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode={base}&also-supported={aussi}"
        ),
    ];
    ok(Capacites::depuis_uris(&uris), "capacités de l'équipement")
}

// exigence: RFC6243-2.1.3-MUST-1, RFC6243-2.1.3-MUST-2, RFC6243-2.1.3-MUST-3, RFC6243-2.1.3-MUST-4, RFC6243-2.2.3-MUST-1, RFC6243-2.3.1-MUST-1, BRIEF-PROD-3
#[test]
fn p09_particularites_junos_decodees() {
    // Espaces de noms : le profil du dépôt les déclare, jamais vides.
    let depot = profil_du_depot();
    let noms = &depot.extensions.particularites.espaces_de_noms;
    assert!(
        !noms.is_empty(),
        "le profil Junos doit déclarer ses espaces de noms"
    );
    assert!(
        noms.iter().all(|(m, u)| !m.is_empty() && !u.is_empty()),
        "{noms:?}"
    );
    // Profil inventee : la table est lue telle quelle.
    let inventee = profil_inline(&yaml_standard());
    assert_eq!(
        inventee
            .extensions
            .particularites
            .espaces_de_noms
            .get("junos-essai-racine")
            .map(String::as_str),
        Some("http://yang.example.test/junos-essai/racine")
    );

    let contexte = contexte_defauts();

    // report-all (RFC 6243 §2.1.3) : choisi par le profil, qui prime sur l'équipement.
    let report_all = profil_inline(&yaml(
        TRANSPORT,
        MODULES,
        STRATEGIE_SIMPLE,
        PARTICULARITES,
        "mode_defauts: report-all",
    ));
    let caps = capacites_defauts("explicit", "report-all,trim");
    let mode = mode_retenu(&report_all, &caps);
    assert_eq!(mode, ModeDefauts::RapporterTout);
    //   MUST-1 : tout nœud existe, même au défaut.
    let sans_mtu = arbre_defauts(&contexte, None);
    let vue = vue_recuperation(&sans_mtu, mode);
    assert!(
        vue.obtenir(&chemin(MTU)).is_some(),
        "le défaut doit être rapporté"
    );
    //   MUST-2 : `create` d'un nœud qui porte son défaut échoue (data-exists).
    let mut avec_mtu = arbre_defauts(&contexte, Some("1500"));
    let refus = appliquer_edition(
        &mut avec_mtu,
        &edition_mtu(&contexte, GenreOperation::Creation),
        OperationParDefaut::Fusion,
    );
    assert!(
        matches!(&refus, Err(ErreurDonnees::DonneesExistantes { .. })),
        "{refus:?}"
    );
    assert_eq!(refus.map_err(|e| e.etiquette_netconf()), Err("data-exists"));
    //   MUST-3 : `delete` d'un nœud qui porte son défaut réussit.
    let mut avec_mtu = arbre_defauts(&contexte, Some("1500"));
    let effacement = appliquer_edition(
        &mut avec_mtu,
        &edition_mtu(&contexte, GenreOperation::Effacement),
        OperationParDefaut::Fusion,
    );
    assert!(effacement.is_ok(), "{effacement:?}");
    //   MUST-4 : l'attribut `default` dans une édition est refusé (unknown-attribute).
    let avec_attribut = "<r xmlns=\"urn:nos:test:wd\" xmlns:wd=\"urn:ietf:params:xml:ns:netconf:default:1.0\"><mtu wd:default=\"true\">1500</mtu></r>";
    let decode = decoder_edition_xml(
        &contexte,
        avec_attribut.as_bytes(),
        &OptionsDecodage::default(),
    );
    assert!(
        matches!(&decode, Err(ErreurDonnees::AttributInconnu { .. })),
        "{:?}",
        decode.as_ref().err()
    );
    assert_eq!(
        decode.err().map(|e| e.etiquette_netconf()),
        Some("unknown-attribute")
    );

    // trim (§2.2.3) : un nœud au défaut n'existe pas, un autre existe (MUST-1).
    let trim = profil_inline(&yaml(
        TRANSPORT,
        MODULES,
        STRATEGIE_SIMPLE,
        PARTICULARITES,
        "mode_defauts: trim",
    ));
    let mode = mode_retenu(&trim, &caps);
    assert_eq!(mode, ModeDefauts::Reduire);
    let vue = vue_recuperation(&arbre_defauts(&contexte, Some("1500")), mode);
    assert!(
        vue.obtenir(&chemin(MTU)).is_none(),
        "défaut non rapporté en trim"
    );
    assert!(
        vue.obtenir(&chemin(NOM)).is_some(),
        "valeur non défaut rapportée"
    );
    let vue = vue_recuperation(&arbre_defauts(&contexte, Some("9000")), mode);
    assert!(
        vue.obtenir(&chemin(MTU)).is_some(),
        "valeur non défaut rapportée"
    );

    // explicit (§2.3.1) : sans surcharge du profil, le mode de base de l'équipement s'applique ;
    // un nœud posé par le client est rapporté même s'il porte son défaut (MUST-1).
    let suit_equipement = profil_inline(&yaml_standard());
    let mode = mode_retenu(&suit_equipement, &caps);
    assert_eq!(mode, ModeDefauts::Explicite);
    let pose = vue_recuperation(&arbre_defauts(&contexte, Some("1500")), mode);
    assert!(
        pose.obtenir(&chemin(MTU)).is_some_and(|v| !v.est_defaut()),
        "valeur posée par le client, rapportée telle quelle"
    );
    let non_pose = vue_recuperation(&arbre_defauts(&contexte, None), mode);
    assert!(
        non_pose.obtenir(&chemin(MTU)).is_none(),
        "défaut du serveur non rapporté"
    );
    // Le même profil suit un équipement dont le mode de base est trim.
    let caps_trim = capacites_defauts("trim", "report-all");
    assert_eq!(
        mode_retenu(&suit_equipement, &caps_trim),
        ModeDefauts::Reduire
    );
}

// ---------------------------------------------------------------------------------------
// Compléments : règles de cohérence du contrat (section 2.2), hors liste imposée
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-4
#[test]
fn p11_strategie_incoherente_refusee() {
    // Témoin : une stratégie cohérente avec la cible est acceptée.
    let propre = profil_inline(&yaml_standard());
    assert_eq!(
        ok(propre.strategie_ecriture_effective(), "stratégie"),
        StrategieEcriture::CandidateCommit {
            commit_confirme: None
        }
    );

    // `running-direct` avec une cible `candidate` : refus.
    let e = invalide(&yaml(
        TRANSPORT,
        MODULES,
        "strategie_ecriture:\n  type: running-direct",
        PARTICULARITES,
        "",
    ));
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e}");
    // `set-gnmi` sans transport gNMI : refus.
    let e = invalide(&yaml(
        TRANSPORT,
        MODULES,
        "strategie_ecriture:\n  type: set-gnmi",
        PARTICULARITES,
        "",
    ));
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e}");
    // `commit_confirme` : délai de 1 à 3600 secondes seulement.
    for delai in ["0", "3601"] {
        let e = invalide(&yaml(
            TRANSPORT,
            MODULES,
            &format!(
                "strategie_ecriture:\n  type: candidate-commit\n  commit_confirme: {{ delai_s: {delai}, persist: false }}"
            ),
            PARTICULARITES,
            "",
        ));
        assert!(profil_invalide_citant(&e, "delai_s"), "délai {delai} : {e}");
    }
    for delai in ["1", "3600"] {
        let p = profil_inline(&yaml(
            TRANSPORT,
            MODULES,
            &format!(
                "strategie_ecriture:\n  type: candidate-commit\n  commit_confirme: {{ delai_s: {delai}, persist: false }}"
            ),
            PARTICULARITES,
            "",
        ));
        let attendu = delai.parse::<u64>().unwrap_or(0);
        assert!(
            matches!(
                p.strategie_ecriture_effective(),
                Ok(StrategieEcriture::CandidateCommit { commit_confirme: Some(cc) })
                    if cc.delai.as_secs() == attendu
            ),
            "délai {delai}"
        );
    }
    // `commit_confirme` avec `running-direct` : refus (running n'a pas de commit).
    let running = yaml(
        TRANSPORT,
        MODULES,
        "strategie_ecriture:\n  type: running-direct\n  commit_confirme: { delai_s: 60, persist: false }",
        PARTICULARITES,
        "",
    )
    .replace("datastore_cible: candidate", "datastore_cible: running");
    let e = invalide(&running);
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e}");
}

// exigence: BRIEF-PROD-3
#[test]
fn p12_transports_declares_et_ordre() {
    // `transport` et `transports` ensemble : refus.
    let les_deux = yaml(
        TRANSPORT,
        MODULES,
        STRATEGIE_SIMPLE,
        PARTICULARITES,
        "transports:\n  - { type: netconf, port: 830 }",
    );
    let e = invalide(&les_deux);
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e}");
    // Deux transports de même type : refus.
    let deux_netconf = yaml(
        "transports:\n  - { type: netconf, port: 830 }\n  - { type: netconf, port: 2022 }",
        MODULES,
        STRATEGIE_SIMPLE,
        PARTICULARITES,
        "",
    );
    let e = invalide(&deux_netconf);
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e}");
    // Une liste d'un transport : valide ; le premier est le principal.
    let une_liste = profil_inline(&yaml(
        "transports:\n  - { type: netconf, port: 2022 }",
        MODULES,
        STRATEGIE_SIMPLE,
        PARTICULARITES,
        "",
    ));
    assert_eq!(une_liste.transports_par_priorite().len(), 1);
    match une_liste.transport_principal() {
        TransportProfil::Netconf(n) => assert_eq!(n.port, 2022),
        autre => panic!("NETCONF attendu, obtenu {autre:?}"),
    }
    // Un port NETCONF vaut 830 quand il n'est pas donné.
    let sans_port = profil_inline(&yaml(
        "transport: { type: netconf }",
        MODULES,
        STRATEGIE_SIMPLE,
        PARTICULARITES,
        "",
    ));
    assert!(matches!(
        sans_port.transport_principal(),
        TransportProfil::Netconf(n) if n.port == 830
    ));
}

// exigence: BRIEF-PROD-4
#[test]
fn p13_aucun_secret_dans_un_profil() {
    // Témoin.
    let propre = profil_inline(&yaml_standard());
    assert_eq!(propre.marque, "juniper");
    for champ in ["mot_de_passe", "secret", "cle_privee", "jeton"] {
        let e = invalide(&yaml(
            TRANSPORT,
            MODULES,
            STRATEGIE_SIMPLE,
            PARTICULARITES,
            &format!("{champ}: valeur-d-essai"),
        ));
        assert!(profil_invalide_citant(&e, champ), "{champ} : {e}");
        let texte = format!("{e}");
        assert!(
            !texte.contains("valeur-d-essai"),
            "la valeur d'un secret ne doit pas figurer dans l'erreur : {texte}"
        );
    }
}

// exigence: BRIEF-PROD-4
#[test]
fn p14_fragments_du_kit_sous_le_dossier_du_profil() {
    // Chemins refusés dès la lecture du texte : `..` et chemin absolu.
    for mauvais in [
        "../evil.yaml",
        "fragments/../../evil.yaml",
        "/etc/evil.yaml",
    ] {
        let e = invalide(&yaml(
            TRANSPORT,
            MODULES,
            STRATEGIE_SIMPLE,
            PARTICULARITES,
            &format!("kit_conformite:\n  fragments: [\"{mauvais}\"]"),
        ));
        assert!(
            profil_invalide_citant(&e, "kit_conformite") || profil_invalide_citant(&e, "fragments"),
            "{mauvais} : {e}"
        );
    }
    // Fragment absent du dossier : `charger` refuse.
    let temp = Temporaire::nouveau();
    let profil = yaml(
        TRANSPORT,
        MODULES,
        STRATEGIE_SIMPLE,
        PARTICULARITES,
        "kit_conformite:\n  fragments: [\"fragments/interface.yaml\"]",
    );
    ok(
        fs::write(temp.chemin.join("profil.yaml"), &profil),
        "profil.yaml",
    );
    let e = erreur_de(ProfilEquipement::charger(&temp.chemin), "fragment absent");
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e}");
    // Fragment présent : accepté, et conservé dans l'ordre.
    ok(
        fs::create_dir_all(temp.chemin.join("fragments")),
        "dossier fragments",
    );
    ok(
        fs::write(temp.chemin.join("fragments/interface.yaml"), "a: 1\n"),
        "fragment",
    );
    let charge = ok(
        ProfilEquipement::charger(&temp.chemin),
        "profil avec fragment",
    );
    assert_eq!(
        charge
            .extensions
            .kit_conformite
            .as_ref()
            .map(|k| k.fragments.clone()),
        Some(vec!["fragments/interface.yaml".to_owned()])
    );
}

// exigence: BRIEF-PROD-4
#[test]
fn p15_registre_mentionne_juniper() {
    let registre = racine_depot().join("profils/registre.yaml");
    let texte = ok(fs::read_to_string(&registre), "profils/registre.yaml");
    assert!(
        texte.contains("juniper-junos"),
        "le registre ne mentionne pas juniper-junos"
    );
    assert!(
        texte.contains("nokia-sros"),
        "l'entrée de J1 ne doit pas disparaître du registre"
    );
}
