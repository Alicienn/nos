//! Tests d'acceptation (WP121T) de l'inventaire d'un équipement : déclarer, relire, retirer, et ne
//! jamais stocker ni afficher un mot de passe.
//!
//! Écrits contre les signatures et la documentation du contrat `contrats/nos-devices/` (WP105),
//! sans lire `src/` au-delà des signatures publiques. Là où la spec du paquet et le contrat
//! divergent, le test suit le contrat (voir `agentwork/reports/wp121t.md`).
//!
//! Secrets : l'édition 2024 interdit `set_var` sans `unsafe` (`unsafe_code = "forbid"`). Les
//! tests qui ont besoin de variables d'environnement relancent donc le binaire de test sur un seul
//! test (`--exact`) avec des variables posées par `Command::env` ; les valeurs sont tirées au
//! hasard par le processus parent, jamais écrites en dur. Le processus parent vérifie que
//! l'enfant a réussi ; l'enfant porte les vraies assertions.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_devices::erreurs::ErreurEquipement;
use nos_devices::inventaire::{
    Equipement, Inventaire, PORT_PAR_DEFAUT, SourceIdentifiants, nom_equipement,
};
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
    OptionsMagasin,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const PROFIL: &str = "profil-wp121t";
const EMPREINTE: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const VAR_UTILISATEUR: &str = "NOS_WP121T_UTILISATEUR";
const VAR_MOT_DE_PASSE: &str = "NOS_WP121T_MOT_DE_PASSE";
const VAR_ENFANT: &str = "NOS_WP121T_ENFANT";

const MODULE_YANG: &str = r#"module nos-wp121t {
  yang-version 1.1;
  namespace "urn:nos:wp121t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint32; }
    }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`, tirée à l'exécution.
fn aleatoire(prefixe: &str) -> String {
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut sortie = String::from(prefixe);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        sortie.push_str(&format!("{:016x}", h.finish()));
    }
    sortie
}

/// Dossier temporaire supprimé à la fin du test.
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau() -> Dossier {
        let chemin = std::env::temp_dir().join(aleatoire("nos-wp121t-inv-"));
        ok(std::fs::create_dir_all(&chemin), "création du dossier");
        Dossier(chemin)
    }

    fn chemin(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Valeurs d'identifiants posées par le processus parent dans l'environnement de l'enfant.
struct Identifiants {
    utilisateur: String,
    mot_de_passe: String,
}

/// Dans l'enfant : rend les identifiants posés par le parent. Dans le parent : relance le binaire
/// de test sur `test` seul, avec deux variables aléatoires, et rend la sortie de l'enfant.
fn dans_enfant(test: &str) -> Result<Identifiants, Output> {
    if std::env::var(VAR_ENFANT).as_deref() == Ok(test) {
        return Ok(Identifiants {
            utilisateur: ok(std::env::var(VAR_UTILISATEUR), "variable utilisateur"),
            mot_de_passe: ok(std::env::var(VAR_MOT_DE_PASSE), "variable mot de passe"),
        });
    }
    let exe = ok(std::env::current_exe(), "binaire de test");
    let sortie = Command::new(exe)
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(VAR_ENFANT, test)
        .env(VAR_UTILISATEUR, aleatoire("u"))
        .env(VAR_MOT_DE_PASSE, aleatoire("mdp"))
        .output();
    Err(ok(sortie, "lancement du test enfant"))
}

/// L'enfant a réussi et a bien exécuté exactement un test (un filtre qui ne trouve rien échoue).
fn reussi(sortie: &Output) -> bool {
    sortie.status.success() && String::from_utf8_lossy(&sortie.stdout).contains("1 passed")
}

/// Texte de diagnostic d'un enfant.
fn texte(sortie: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&sortie.stdout),
        String::from_utf8_lossy(&sortie.stderr)
    )
}

fn schema() -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(constructeur.compiler(), "compilation du module"))
}

fn source() -> SourceIdentifiants {
    SourceIdentifiants::Environnement {
        utilisateur: VAR_UTILISATEUR.to_owned(),
        mot_de_passe: VAR_MOT_DE_PASSE.to_owned(),
    }
}

fn equipement(nom: &str) -> Equipement {
    ok(
        Equipement::nouveau(nom, "192.0.2.10", PROFIL, source(), EMPREINTE),
        "construction de l'équipement",
    )
}

fn profils() -> Vec<String> {
    vec![PROFIL.to_owned()]
}

fn id(nom: &str) -> IdEquipement {
    ok(nom_equipement(nom), "nom d'équipement")
}

fn horodatage(n: u64) -> Horodatage {
    Horodatage(1_700_000_000_000 + n)
}

/// Écrit une config d'un nœud pour `r1` directement dans le magasin (par le journal).
fn ecrire_config(magasin: &Magasin, schema: &Arc<ContexteYang>, eq: &IdEquipement) {
    let vide = ArbreDonnees::nouveau(Arc::clone(schema));
    let mut plein = ArbreDonnees::nouveau(Arc::clone(schema));
    let chemin = ok(CheminDonnees::analyser("/nos-wp121t:conf/nom"), "chemin");
    ok(plein.definir_texte(&chemin, "a"), "définir le nom");
    let difference = ok(diff(&vide, &plein), "différence");
    ok(
        magasin.valider_commit(NouveauCommit {
            auteur: "test".to_owned(),
            message: "config de test".to_owned(),
            horodatage: horodatage(50),
            changements: vec![ChangementEquipement::Config {
                equipement: eq.clone(),
                base: None,
                difference,
            }],
        }),
        "commit de config",
    );
}

// ---------------------------------------------------------------------------------------
// Inventaire
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-ARBRE-01
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_vide() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    assert!(ok(inventaire.lister(), "lister").is_empty());
    assert!(ok(inventaire.obtenir(&id("r1")), "obtenir").is_none());
}

// exigence: NSO-DEVICE-ARBRE-01, NSO-DEVICE-ARBRE-03, NSO-DEVICE-ARBRE-04
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_ajouter_relire() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let r1 = equipement("r1");
    assert_eq!(PORT_PAR_DEFAUT, 830);
    assert_eq!(r1.port, 830, "port omis : 830 par défaut");

    let numero = ok(
        inventaire.ajouter(r1.clone(), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    // un ajout est un commit du journal
    assert_eq!(ok(magasin.dernier_commit(), "dernier"), Some(numero));
    assert_eq!(numero, NumeroCommit(1));

    let relu = present(ok(inventaire.obtenir(&id("r1")), "obtenir"), "r1");
    assert_eq!(relu, r1, "relu à l'identique");
    assert_eq!(relu.port, 830);
    assert_eq!(relu.hote, "192.0.2.10");
    assert_eq!(relu.profil, PROFIL);
    assert_eq!(relu.empreinte_hote, EMPREINTE);
    assert_eq!(relu.identifiants, source());
    assert_eq!(ok(inventaire.lister(), "lister"), vec![r1]);
}

// exigence: NSO-DEVICE-ARBRE-02
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_nom_invalide() {
    let long = "a".repeat(300);
    let trop_long_de_un = "a".repeat(65);
    for nom in ["", "a b", "a/b", long.as_str(), trop_long_de_un.as_str()] {
        match nom_equipement(nom) {
            Err(ErreurEquipement::NomInvalide { nom: refuse, .. }) => {
                assert_eq!(refuse, nom, "l'erreur donne le nom refusé");
            }
            autre => panic!("nom {nom:?} : NomInvalide attendue, reçu {autre:?}"),
        }
        match Equipement::nouveau(nom, "192.0.2.10", PROFIL, source(), EMPREINTE) {
            Err(ErreurEquipement::NomInvalide { nom: refuse, .. }) => assert_eq!(refuse, nom),
            autre => panic!("nom {nom:?} : NomInvalide attendue, reçu {autre:?}"),
        }
    }
    // 64 caractères : accepté (limite du contrat)
    let limite = "a".repeat(64);
    assert!(nom_equipement(&limite).is_ok());
}

// exigence: NSO-DEVICE-ARBRE-02
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_nom_en_double() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let premier = equipement("r1");
    ok(
        inventaire.ajouter(premier.clone(), &profils(), "alice", horodatage(1)),
        "premier ajout",
    );
    let dernier = ok(magasin.dernier_commit(), "dernier");

    let mut second = equipement("r1");
    second.hote = "192.0.2.99".to_owned();
    match inventaire.ajouter(second, &profils(), "alice", horodatage(2)) {
        Err(ErreurEquipement::Doublon { id: doublon }) => assert_eq!(doublon.as_str(), "r1"),
        autre => panic!("Doublon attendue, reçu {autre:?}"),
    }
    // le premier est inchangé et rien n'est écrit
    assert_eq!(
        present(ok(inventaire.obtenir(&id("r1")), "obtenir"), "r1"),
        premier
    );
    assert_eq!(ok(magasin.dernier_commit(), "dernier"), dernier);
    // le nom est sensible à la casse
    assert!(
        inventaire
            .ajouter(equipement("R1"), &profils(), "alice", horodatage(3))
            .is_ok()
    );
}

// exigence: NSO-DEVICE-ARBRE-03, NSO-DEVICE-ARBRE-04
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_champs_invalides() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let mut cas: Vec<(&str, Equipement)> = Vec::new();
    let mut sans_hote = equipement("r1");
    sans_hote.hote = String::new();
    cas.push(("hôte vide", sans_hote));
    cas.push(("port 0", equipement("r1").avec_port(0)));
    for variable in ["", "1abc", "a-b", "a b"] {
        let mut e = equipement("r1");
        e.identifiants = SourceIdentifiants::Environnement {
            utilisateur: variable.to_owned(),
            mot_de_passe: VAR_MOT_DE_PASSE.to_owned(),
        };
        cas.push(("variable d'utilisateur invalide", e));
        let mut e = equipement("r1");
        e.identifiants = SourceIdentifiants::Environnement {
            utilisateur: VAR_UTILISATEUR.to_owned(),
            mot_de_passe: variable.to_owned(),
        };
        cas.push(("variable de mot de passe invalide", e));
    }
    for (nom, e) in cas {
        match inventaire.ajouter(e.clone(), &profils(), "alice", horodatage(1)) {
            Err(ErreurEquipement::InventaireInvalide { raison }) => {
                assert!(
                    raison.contains("r1"),
                    "{nom} : la raison nomme l'équipement : {raison}"
                );
            }
            autre => panic!("{nom} ({e:?}) : InventaireInvalide attendue, reçu {autre:?}"),
        }
        assert!(e.valider().is_err(), "{nom}");
    }
    assert!(ok(inventaire.lister(), "lister").is_empty());
    assert_eq!(
        ok(magasin.dernier_commit(), "dernier"),
        None,
        "rien n'est écrit"
    );
    // les noms de variables valides (lettre ou `_`, puis lettres, chiffres, `_`) sont acceptés
    let mut valide = equipement("r2");
    valide.identifiants = SourceIdentifiants::Environnement {
        utilisateur: "_u1".to_owned(),
        mot_de_passe: "MDP_2".to_owned(),
    };
    assert!(valide.valider().is_ok());
}

// exigence: NSO-DEVICE-ARBRE-05
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_profil_inconnu() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let mut r1 = equipement("r1");
    r1.profil = "inexistant".to_owned();
    let connus = vec!["profil-a".to_owned(), "profil-b".to_owned()];
    match inventaire.ajouter(r1, &connus, "alice", horodatage(1)) {
        Err(ErreurEquipement::ProfilInconnu {
            profil,
            connus: listes,
        }) => {
            assert_eq!(profil, "inexistant");
            assert_eq!(listes, connus, "l'erreur liste les profils connus");
        }
        autre => panic!("ProfilInconnu attendue, reçu {autre:?}"),
    }
    assert!(ok(inventaire.lister(), "lister").is_empty());
    assert_eq!(ok(magasin.dernier_commit(), "dernier"), None);
}

// exigence: NSO-DEVICE-ARBRE-01
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_retirer() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let schema = schema();
    let inventaire = Inventaire::sur(&magasin);
    let r1 = id("r1");
    ok(
        inventaire.ajouter(equipement("r1"), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    ecrire_config(&magasin, &schema, &r1);
    assert!(
        ok(magasin.lire_config(&r1, &schema), "lire la config").is_some(),
        "la copie est lisible avant le retrait"
    );

    let avant = ok(magasin.dernier_commit(), "dernier");
    let numero = ok(inventaire.retirer(&r1, "alice", horodatage(2)), "retirer");
    assert_eq!(Some(numero), ok(magasin.dernier_commit(), "dernier"));
    assert!(Some(numero) > avant, "le retrait est un commit");
    assert!(ok(inventaire.lister(), "lister").is_empty());
    assert!(ok(inventaire.obtenir(&r1), "obtenir").is_none());
    assert!(
        ok(magasin.lire_config(&r1, &schema), "lire la config").is_none(),
        "la copie de config n'est plus lisible"
    );
}

// exigence: NSO-DEVICE-ARBRE-01
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_retirer_absent() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    match inventaire.retirer(&id("r9"), "alice", horodatage(1)) {
        Err(ErreurEquipement::EquipementInconnu { id: inconnu }) => {
            assert_eq!(inconnu.as_str(), "r9");
        }
        autre => panic!("EquipementInconnu attendue, reçu {autre:?}"),
    }
    assert_eq!(
        ok(magasin.dernier_commit(), "dernier"),
        None,
        "rien n'est écrit"
    );
}

// exigence: NSO-DEVICE-ARBRE-01
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_persistance() {
    let dossier = Dossier::nouveau();
    let fichier = dossier.chemin().join("magasin.redb");
    let r1 = equipement("r1");
    {
        let magasin = ok(
            Magasin::ouvrir(&fichier, OptionsMagasin::default()),
            "ouvrir",
        );
        let inventaire = Inventaire::sur(&magasin);
        ok(
            inventaire.ajouter(r1.clone(), &profils(), "alice", horodatage(1)),
            "ajouter",
        );
    }
    let magasin = ok(
        Magasin::ouvrir(&fichier, OptionsMagasin::default()),
        "rouvrir",
    );
    let inventaire = Inventaire::sur(&magasin);
    assert_eq!(ok(inventaire.lister(), "lister"), vec![r1.clone()]);
    assert_eq!(
        present(ok(inventaire.obtenir(&id("r1")), "obtenir"), "r1"),
        r1
    );
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_secret_jamais_stocke() {
    let ids = match dans_enfant("inventaire_secret_jamais_stocke") {
        Ok(ids) => ids,
        Err(sortie) => {
            assert!(reussi(&sortie), "{}", texte(&sortie));
            return;
        }
    };
    let dossier = Dossier::nouveau();
    let fichier = dossier.chemin().join("magasin.redb");
    {
        let magasin = ok(
            Magasin::ouvrir(&fichier, OptionsMagasin::default()),
            "ouvrir",
        );
        let inventaire = Inventaire::sur(&magasin);
        let r1 = equipement("r1");
        ok(
            inventaire.ajouter(r1.clone(), &profils(), "alice", horodatage(1)),
            "ajouter",
        );
        // la lecture des identifiants et la mémorisation des capacités ne stockent rien de secret
        let cible = ok(Inventaire::cible_ssh(&r1), "cible SSH");
        assert_eq!(cible.utilisateur, ids.utilisateur);
        ok(
            inventaire.memoriser_capacites(
                &id("r1"),
                &["urn:ietf:params:netconf:base:1.0".to_owned()],
                "alice",
                horodatage(2),
            ),
            "capacités",
        );
    }
    let octets = ok(std::fs::read(&fichier), "lecture du fichier de base");
    assert!(!octets.is_empty());
    let secret = ids.mot_de_passe.as_bytes();
    assert!(
        !octets.windows(secret.len()).any(|f| f == secret),
        "le mot de passe apparaît dans le fichier de base"
    );
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_variable_absente() {
    let ids = match dans_enfant("inventaire_variable_absente") {
        Ok(ids) => ids,
        Err(sortie) => {
            assert!(reussi(&sortie), "{}", texte(&sortie));
            return;
        }
    };
    // la variable du mot de passe n'est pas posée (nom aléatoire), celle de l'utilisateur l'est
    let absente = aleatoire("NOS_WP121T_ABSENTE_").to_uppercase();
    let r1 = ok(
        Equipement::nouveau(
            "r1",
            "192.0.2.10",
            PROFIL,
            SourceIdentifiants::Environnement {
                utilisateur: VAR_UTILISATEUR.to_owned(),
                mot_de_passe: absente.clone(),
            },
            EMPREINTE,
        ),
        "équipement",
    );
    match Inventaire::cible_ssh(&r1) {
        Err(ErreurEquipement::IdentifiantsAbsents {
            equipement,
            variable,
        }) => {
            assert_eq!(equipement.as_str(), "r1");
            assert_eq!(variable, absente, "l'erreur nomme la variable");
        }
        autre => panic!("IdentifiantsAbsents attendue, reçu {autre:?}"),
    }
    // l'erreur n'affiche aucune valeur
    let message = match Inventaire::cible_ssh(&r1) {
        Err(e) => format!("{e} {e:?}"),
        Ok(_) => panic!("la variable est absente"),
    };
    assert!(!message.contains(&ids.utilisateur));

    // l'utilisateur est lu avant le mot de passe : sa variable absente est nommée en premier
    let sans_utilisateur = aleatoire("NOS_WP121T_ABSENTE_").to_uppercase();
    let r2 = ok(
        Equipement::nouveau(
            "r2",
            "192.0.2.11",
            PROFIL,
            SourceIdentifiants::Environnement {
                utilisateur: sans_utilisateur.clone(),
                mot_de_passe: absente,
            },
            EMPREINTE,
        ),
        "équipement",
    );
    match Inventaire::cible_ssh(&r2) {
        Err(ErreurEquipement::IdentifiantsAbsents { variable, .. }) => {
            assert_eq!(variable, sans_utilisateur);
        }
        autre => panic!("IdentifiantsAbsents attendue, reçu {autre:?}"),
    }
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn inventaire_secret_jamais_affiche() {
    let ids = match dans_enfant("inventaire_secret_jamais_affiche") {
        Ok(ids) => ids,
        Err(sortie) => {
            assert!(reussi(&sortie), "{}", texte(&sortie));
            return;
        }
    };
    let r1 = equipement("r1");
    let cible = ok(Inventaire::cible_ssh(&r1), "cible SSH");
    // les identifiants sont bien résolus : l'utilisateur est celui de l'environnement
    assert_eq!(cible.utilisateur, ids.utilisateur);
    assert_eq!(cible.hote, "192.0.2.10");
    assert_eq!(cible.port, 830);

    let secret = ids.mot_de_passe.as_str();
    let sorties = [
        format!("{r1:?}"),
        format!("{r1:#?}"),
        format!("{r1}"),
        format!("{:?}", r1.identifiants),
        format!("{}", r1.identifiants),
        format!("{cible:?}"),
        format!("{cible:#?}"),
        cible.adresse(),
    ];
    for sortie in &sorties {
        assert!(
            !sortie.contains(secret),
            "le mot de passe apparaît dans « {sortie} »"
        );
    }
}
