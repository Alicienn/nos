//! Format et moteur de scénarios de bout en bout.
//!
//! Contrat de WP017 (moteur) et WP018 (action `comparer`).
//!
//! Un scénario est un fichier YAML (clés fixées) :
//!
//! - `version: 1`, `nom` (`[a-z0-9_]+`), `description`, `exigences` (liste non vide
//!   d'identifiants précis), `banc` (`true` si le scénario a besoin du banc Containerlab),
//!   `variables` (valeurs non secrètes), `cibles`, `etapes` ;
//! - cible `type: netconf` : `hote`, `port`, `utilisateur`, `mot_de_passe` (obligatoirement
//!   une référence `${VAR}` lue dans l'environnement), `empreinte`, `delai_s` ;
//! - cible `type: simulateur` : `config_initiale`, `schema`, `capacites`, `comportements`
//!   (chemins relatifs au fichier de scénario) ;
//! - étape : `nom` (unique), `cible` (obligatoire pour les actions réseau seulement),
//!   `session` (défaut `principale`), une seule clé d'action, `attendu`, `capturer_sous`,
//!   `delai_s`.
//!
//! `${NOM}` est remplacé par `variables`, puis par l'environnement. Les nombres (`port`,
//! `delai_s`, `secondes`) peuvent être une référence `${VAR}` ([`ValeurOuReference`]),
//! résolue à l'exécution. Partout où un fichier est attendu, un chemin qui commence par
//! `capture:` est lu dans le dossier de captures.
//!
//! # Qui contrôle quoi
//!
//! - [`Scenario::analyser`] / [`Scenario::charger`] : contrôles **structurels** (YAML,
//!   `version != 1`, `nom` mal formé, `exigences` vide, étape sans clé d'action, avec
//!   plusieurs clés d'action ou avec une action inconnue, cible d'un type inconnu). Un
//!   échec est `Err(ErreurScenario::Invalide { problemes })`.
//! - [`Scenario::verifier`] : contrôles **sémantiques** sur un scénario déjà valide, sans
//!   réseau ni environnement.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use thiserror::Error;
use yaml_serde::{Mapping, Value};

use crate::client_netconf::{
    ClientNetconf, ErreurClient, OptionsEdition, ParametresConnexion, PolitiqueCleHote, ReponseRpc,
    Secret, SessionNetconf,
};
use crate::comparaison::{Aspect, Capture, ReglesComparaison, comparer_captures};
use crate::sim_comportements::Comportements;
use crate::sim_netconf::{
    Authentification, ConfigSimulateur, MessageJournal, PoigneeSimulateur, Sens, Simulateur,
    VersionBase, journal_vers_yaml,
};
use crate::sim_store::{
    Datastore, ErreurRpc, NS_NETCONF_BASE, NoeudXml, OperationDefaut, OptionErreur, SchemaLeger,
    Selecteur, TagErreur, TypeErreur,
};

/// Valeur littérale, ou référence `${VAR}` résolue à l'exécution (variables du scénario,
/// puis environnement ; sinon [`ErreurScenario::VariableManquante`]).
///
/// En YAML : `port: 830` (valeur) ou `port: "${PORT_NSO}"` (référence).
///
/// `Scenario::verifier` contrôle que chaque référence a exactement le motif `${NOM}`
/// (`NOM` en `[A-Za-z_][A-Za-z0-9_]*`). Si la valeur résolue à l'exécution ne se convertit
/// pas dans le type attendu (port « abc », délai négatif...), `executer` renvoie
/// [`ErreurScenario::Execution`] (nom de l'étape et valeur fautive dans `raison`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValeurOuReference<T> {
    /// Valeur littérale.
    Valeur(T),
    /// Référence : le texte `${VAR}` tel qu'écrit.
    Reference(String),
}

/// Cible `type: netconf` : un cible externe ou un simulateur déjà lancé.
#[derive(Clone, PartialEq, Eq)]
pub struct CibleNetconf {
    /// Hôte (peut être une référence `${VAR}`).
    pub hote: String,
    /// Port, ou référence `${VAR}`.
    pub port: ValeurOuReference<u16>,
    /// Nom d'utilisateur (peut être une référence `${VAR}`).
    pub utilisateur: String,
    /// Référence `${VAR}` du mot de passe ; un littéral est invalide (`verifier`).
    pub mot_de_passe: String,
    /// Empreinte attendue de la clé d'hôte (`SHA256:...`) ; `None` : tout accepter.
    pub empreinte: Option<String>,
    /// Délai maximal, en secondes (`None` : 30).
    pub delai_s: Option<ValeurOuReference<u64>>,
}

/// Cible `type: simulateur` : un simulateur lancé dans le processus par le moteur, avec des
/// identifiants aléatoires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CibleSimulateur {
    /// Fichier XML de la configuration initiale (élément `<data>`), relatif au scénario.
    pub config_initiale: Option<String>,
    /// Fichier YAML du schéma léger, relatif au scénario.
    pub schema: Option<String>,
    /// Capacités supplémentaires annoncées.
    pub capacites: Vec<String>,
    /// Fichier YAML des comportements, relatif au scénario.
    pub comportements: Option<String>,
}

/// Une cible de scénario. `Debug` masque le mot de passe de [`CibleNetconf`].
#[derive(Clone, PartialEq, Eq)]
pub enum Cible {
    /// Équipement NETCONF existant.
    Netconf(CibleNetconf),
    /// Simulateur lancé par le moteur.
    Simulateur(CibleSimulateur),
}

impl fmt::Debug for Cible {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cible::Netconf(c) => f
                .debug_struct("Netconf")
                .field("hote", &c.hote)
                .field("port", &c.port)
                .field("utilisateur", &c.utilisateur)
                .field("mot_de_passe", &"***")
                .field("empreinte", &c.empreinte)
                .field("delai_s", &c.delai_s)
                .finish(),
            Cible::Simulateur(c) => f.debug_tuple("Simulateur").field(c).finish(),
        }
    }
}

/// Contenu XML donné en ligne ou par fichier. Utilisé partout où le format YAML accepte du
/// XML : `xml` / `fichier` d'un `rpc`, `config`, `filtre`, `source` d'un `copy-config`,
/// `contient_xml`, `egal_xml`.
///
/// En YAML : une chaîne qui commence par `<` est du XML en ligne ; toute autre chaîne est
/// un chemin de fichier (relatif au scénario, ou `capture:...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceXml {
    /// XML en ligne.
    Xml(String),
    /// Chemin d'un fichier (relatif au scénario, ou `capture:...`).
    Fichier(String),
}

/// Ce que capture une étape `capturer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureDemandee {
    /// Contenu de `<data>` lu sur la cible de l'étape.
    Config {
        /// Datastore à lire.
        datastore: Datastore,
        /// Filtre de sous-arbre facultatif.
        filtre: Option<SourceXml>,
    },
    /// Une partie de la réponse d'une étape précédente.
    Reponse {
        /// Nom de l'étape.
        etape: String,
        /// Sélecteur dans la réponse (`None` : toute la réponse).
        selecteur: Option<String>,
        /// Capturer le texte XML (`true`) plutôt que le texte des nœuds.
        texte_xml: bool,
    },
    /// Le journal des échanges de la session de l'étape, en vue **équipement**
    /// (`Sens::Recu` = reçu par l'équipement ; le moteur inverse les sens du journal du
    /// client de test, qui est en vue client).
    Journal,
}

/// Action d'une étape (une seule par étape).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Ouvre la session.
    Connecter,
    /// Envoie un RPC (contenu placé dans `<rpc>`).
    Rpc {
        /// Contenu du RPC.
        contenu: SourceXml,
    },
    /// `<get-config>`.
    GetConfig {
        /// Datastore source.
        source: Datastore,
        /// Filtre de sous-arbre facultatif.
        filtre: Option<SourceXml>,
    },
    /// `<edit-config>`.
    EditConfig {
        /// Datastore cible.
        cible: Datastore,
        /// Contenu de `<config>`.
        config: SourceXml,
        /// `default-operation`.
        operation_defaut: OperationDefaut,
        /// `error-option`.
        option_erreur: OptionErreur,
    },
    /// `<copy-config>`.
    CopyConfig {
        /// Datastore cible.
        cible: Datastore,
        /// Contenu de `<source>` (par exemple `<running/>` ou `<config>...</config>`).
        source: SourceXml,
    },
    /// `<delete-config>`.
    DeleteConfig {
        /// Datastore supprimé.
        datastore: Datastore,
    },
    /// `<lock>`.
    Lock {
        /// Datastore verrouillé.
        datastore: Datastore,
    },
    /// `<unlock>`.
    Unlock {
        /// Datastore déverrouillé.
        datastore: Datastore,
    },
    /// `<get>`.
    Get {
        /// Filtre de sous-arbre facultatif.
        filtre: Option<SourceXml>,
    },
    /// `<commit>`.
    Commit,
    /// `<discard-changes>`.
    DiscardChanges,
    /// `<close-session>`.
    CloseSession,
    /// `<kill-session>` visant une autre session du scénario.
    KillSession {
        /// Nom de la session à tuer.
        session_de: String,
    },
    /// Capture dans le dossier de captures.
    Capturer {
        /// Ce qu'on capture.
        contenu: CaptureDemandee,
        /// Chemin relatif dans le dossier de captures.
        vers: String,
    },
    /// Compare deux dossiers de capture.
    Comparer {
        /// Premier dossier.
        a: String,
        /// Second dossier.
        b: String,
        /// Aspects comparés.
        aspects: Vec<Aspect>,
        /// Fichier de règles (`None` : règles par défaut).
        regles: Option<String>,
    },
    /// Attend un nombre de secondes.
    Attendre {
        /// Durée, en secondes (ou référence `${VAR}`).
        secondes: ValeurOuReference<u64>,
    },
    /// Lance un binaire `nos-*` du workspace.
    Programme {
        /// Nom du binaire (uniquement `nos-*`).
        nom: String,
        /// Arguments.
        arguments: Vec<String>,
    },
}

/// Erreur attendue (`attendu.erreur`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErreurAttendue {
    /// `error-type` attendu.
    pub type_erreur: TypeErreur,
    /// `error-tag` attendu.
    pub tag: TagErreur,
}

/// Résultat attendu d'une étape. `Default` (dérivé) : aucune attente.
///
/// **Sémantique des comparaisons XML.** Le XML « observé » est le contenu de `<data>`
/// (sans l'élément `<data>` lui-même) pour `get` et `get-config`, et le contenu de
/// `<rpc-reply>` (sans l'élément lui-même) pour toute autre action. Le XML attendu est un
/// **élément racine** (un document XML) ; il est comparé à **chacun des enfants** du
/// contenu observé, après canonicalisation (règles par défaut de `canonicaliser`) :
/// - `contient_xml` réussit si la racine attendue est **incluse comme sous-arbre** dans l'un
///   de ces enfants (même élément, mêmes attributs et texte ; chaque enfant attendu existe
///   dans l'observé ; l'observé peut avoir des nœuds en plus) ;
/// - `egal_xml` exige que le contenu observé ait **exactement un enfant** et qu'il soit égal
///   (canonique) au XML attendu. Pour comparer plusieurs enfants à la fois, envelopper le
///   XML attendu dans `<data>` : il est alors comparé au contenu observé entier, enveloppé
///   de la même façon.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Attendu {
    /// La réponse est `<ok/>` ou des données sans `<rpc-error>` de sévérité `error`.
    pub ok: bool,
    /// La réponse contient cette `<rpc-error>`.
    pub erreur: Option<ErreurAttendue>,
    /// Le XML observé contient ce XML (inclusion de sous-arbre).
    pub contient_xml: Option<SourceXml>,
    /// Le XML observé est égal à ce XML (après canonicalisation).
    pub egal_xml: Option<SourceXml>,
    /// Les capacités du serveur contiennent toutes ces chaînes.
    pub capacites_contiennent: Vec<String>,
    /// La connexion doit échouer.
    pub echec_connexion: bool,
    /// Le résultat d'une étape `comparer` doit être identique.
    pub identique: Option<bool>,
    /// Code de sortie attendu d'une étape `programme`.
    pub code_sortie: Option<i32>,
    /// La sortie d'une étape `programme` contient chacun de ces textes.
    pub sortie_contient: Vec<String>,
}

/// Une étape d'un scénario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Etape {
    /// Nom, unique dans le scénario (`verifier`).
    pub nom: String,
    /// Nom de la cible. Obligatoire pour les actions réseau (`connecter`, `rpc`,
    /// `get-config`, `edit-config`, `copy-config`, `delete-config`, `lock`, `unlock`, `get`,
    /// `commit`, `discard-changes`, `close-session`, `kill-session`, `capturer` de type
    /// `config` ou `journal`) : `verifier` l'exige seulement pour elles.
    pub cible: Option<String>,
    /// Nom de la session (défaut `principale`).
    pub session: String,
    /// Action.
    pub action: Action,
    /// Attente facultative.
    pub attendu: Option<Attendu>,
    /// Chemin de capture automatique de la réponse (facultatif).
    pub capturer_sous: Option<String>,
    /// Délai maximal de l'étape, en secondes (ou référence `${VAR}`).
    pub delai_s: Option<ValeurOuReference<u64>>,
}

/// Un scénario chargé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// Version du format (1).
    pub version: u32,
    /// Nom (`[a-z0-9_]+`).
    pub nom: String,
    /// Description.
    pub description: String,
    /// Identifiants d'exigences couvertes (liste non vide).
    pub exigences: Vec<String>,
    /// `true` si le scénario a besoin du banc Containerlab.
    pub banc: bool,
    /// Variables non secrètes.
    pub variables: BTreeMap<String, String>,
    /// Cibles, par nom.
    pub cibles: BTreeMap<String, Cible>,
    /// Étapes, dans l'ordre.
    pub etapes: Vec<Etape>,
    /// Dossier du fichier de scénario (base des chemins relatifs).
    pub dossier: PathBuf,
}

/// Problème trouvé dans un scénario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probleme {
    /// Fichier concerné (`None` quand le texte vient de `Scenario::analyser`, sans fichier).
    pub chemin: Option<PathBuf>,
    /// Étape concernée, s'il y en a une.
    pub etape: Option<String>,
    /// Description du problème.
    pub message: String,
}

impl Scenario {
    /// Charge un scénario depuis un fichier : lit le fichier, puis appelle
    /// [`Scenario::analyser`] avec le dossier du fichier.
    ///
    /// Les contrôles sont **structurels** seulement ; appeler [`Scenario::verifier`] pour
    /// les contrôles sémantiques. Les erreurs de `analyser` reçoivent le `chemin` du fichier.
    ///
    /// # Erreurs
    ///
    /// [`ErreurScenario::Lecture`], [`ErreurScenario::Yaml`] ou
    /// [`ErreurScenario::Invalide`] (avec `chemin: Some(fichier)`).
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::scenario::Scenario;
    /// let scenario = Scenario::charger(Path::new("tests/bout-en-bout/j0_exemple/lecture.yaml"));
    /// assert!(scenario.is_ok());
    /// ```
    pub fn charger(chemin: &Path) -> Result<Scenario, ErreurScenario> {
        let texte = std::fs::read_to_string(chemin).map_err(|e| ErreurScenario::Lecture {
            chemin: chemin.to_path_buf(),
            raison: e.to_string(),
        })?;
        let dossier = chemin.parent().map(Path::to_path_buf).unwrap_or_default();
        Scenario::analyser(&texte, &dossier).map_err(|e| avec_chemin(e, chemin))
    }

    /// Analyse le texte d'un scénario ; `dossier` sert de base aux chemins relatifs.
    ///
    /// Contrôles **structurels** : YAML valide ; `version == 1` ; `nom` conforme à
    /// `[a-z0-9_]+` ; `exigences` non vide ; chaque étape a exactement **une** clé d'action,
    /// connue ; chaque cible a un `type` connu. Aucun accès au disque, au réseau ni à
    /// l'environnement.
    ///
    /// # Erreurs
    ///
    /// [`ErreurScenario::Yaml`] pour du YAML illisible (`chemin: None`), ou
    /// [`ErreurScenario::Invalide`] avec `chemin: None` et la liste complète des problèmes
    /// structurels.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::scenario::Scenario;
    /// let scenario = Scenario::analyser("version: 1\nnom: vide\n", Path::new("."));
    /// assert!(scenario.is_err());
    /// ```
    pub fn analyser(texte: &str, dossier: &Path) -> Result<Scenario, ErreurScenario> {
        analyser_texte(texte, dossier)
    }

    /// Contrôle **sémantique** d'un scénario structurellement valide, sans réseau ni
    /// environnement.
    ///
    /// Vérifie : noms d'étapes uniques ; `cible` présente et connue pour les actions
    /// réseau ; sessions utilisées après leur `connecter` ; captures (`capture:...`)
    /// utilisées après l'étape qui les écrit ; références `${NOM}` de
    /// [`ValeurOuReference`] au bon motif ; fichiers référencés présents (hors
    /// `capture:`) ; identifiants d'exigence bien formés ; mots de passe en `${...}` ;
    /// programme `nos-*`. Un scénario sans problème donne une liste vide.
    ///
    /// ```no_run
    /// # fn f(scenario: &nos_testkit::scenario::Scenario) {
    /// for probleme in scenario.verifier() {
    ///     println!("{}", probleme.message);
    /// }
    /// # }
    /// ```
    pub fn verifier(&self) -> Vec<Probleme> {
        self.verifier_interne()
    }

    /// Charge les fichiers `*.yaml` d'un dossier (non récursif), par ordre alphabétique.
    ///
    /// # Erreurs
    ///
    /// L'erreur du premier fichier invalide, ou [`ErreurScenario::Lecture`] pour le dossier.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::scenario::Scenario;
    /// let scenarios = Scenario::charger_dossier(Path::new("tests/bout-en-bout/j0_exemple"));
    /// assert!(scenarios.is_ok());
    /// ```
    pub fn charger_dossier(dossier: &Path) -> Result<Vec<Scenario>, ErreurScenario> {
        let lecture = |e: std::io::Error| ErreurScenario::Lecture {
            chemin: dossier.to_path_buf(),
            raison: e.to_string(),
        };
        let mut fichiers: Vec<PathBuf> = Vec::new();
        for entree in std::fs::read_dir(dossier).map_err(lecture)? {
            let chemin = entree
                .map_err(|e| ErreurScenario::Lecture {
                    chemin: dossier.to_path_buf(),
                    raison: e.to_string(),
                })?
                .path();
            if chemin.extension().is_some_and(|e| e == "yaml") && chemin.is_file() {
                fichiers.push(chemin);
            }
        }
        fichiers.sort();
        fichiers.iter().map(|f| Scenario::charger(f)).collect()
    }

    /// Exécute le scénario.
    ///
    /// Les étapes sont jouées dans l'ordre ; après le premier échec, les suivantes sont
    /// `NonExecutee`. Sessions et simulateurs sont fermés dans tous les cas.
    ///
    /// # Erreurs
    ///
    /// [`ErreurScenario::VariableManquante`] (variable absente de `variables` et de
    /// `options.environnement`), [`ErreurScenario::Execution`] (cible injoignable, valeur
    /// résolue qui ne se convertit pas, par exemple un port « abc ») ou
    /// [`ErreurScenario::Ecriture`] (capture impossible à écrire). Une attente non
    /// satisfaite n'est pas une erreur : elle est dans le rapport.
    ///
    /// ```no_run
    /// use nos_testkit::scenario::{OptionsExecution, Scenario};
    /// # async fn f(scenario: &Scenario) -> Result<(), Box<dyn std::error::Error>> {
    /// let rapport = scenario.executer(&OptionsExecution::depuis_environnement()).await?;
    /// assert!(rapport.reussi);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn executer(
        &self,
        options: &OptionsExecution,
    ) -> Result<RapportScenario, ErreurScenario> {
        let mut moteur = Moteur::nouveau(self, options);
        let resultat = moteur.derouler().await;
        moteur.nettoyer().await;
        resultat
    }
}

/// Options d'exécution d'un scénario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsExecution {
    /// Dossier où écrire les captures.
    pub dossier_captures: PathBuf,
    /// Variables d'environnement visibles par `${NOM}`.
    pub environnement: BTreeMap<String, String>,
    /// Dossier des binaires `nos-*` ; `None` : celui du binaire courant.
    pub dossier_binaires: Option<PathBuf>,
}

impl OptionsExecution {
    /// Options construites depuis l'environnement du processus.
    ///
    /// `environnement` reçoit toutes les variables du processus, `dossier_captures` vaut
    /// `NOS_CAPTURES` ou, à défaut, `target/captures`, `dossier_binaires` vaut `None`.
    ///
    /// ```no_run
    /// use nos_testkit::scenario::OptionsExecution;
    /// let options = OptionsExecution::depuis_environnement();
    /// assert!(options.environnement.contains_key("PATH"));
    /// ```
    pub fn depuis_environnement() -> OptionsExecution {
        let environnement: BTreeMap<String, String> = std::env::vars_os()
            .filter_map(|(cle, valeur)| Some((cle.into_string().ok()?, valeur.into_string().ok()?)))
            .collect();
        let dossier_captures = environnement
            .get("NOS_CAPTURES")
            .map_or_else(|| PathBuf::from("target/captures"), PathBuf::from);
        OptionsExecution {
            dossier_captures,
            environnement,
            dossier_binaires: None,
        }
    }
}

/// Statut d'une étape exécutée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatutEtape {
    /// L'étape a réussi.
    Reussie,
    /// L'étape a échoué ; le texte dit pourquoi.
    Echouee(String),
    /// L'étape n'a pas été jouée (échec d'une étape précédente).
    NonExecutee,
}

/// Résultat d'une étape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatEtape {
    /// Nom de l'étape.
    pub nom: String,
    /// Statut.
    pub statut: StatutEtape,
    /// Durée, en millisecondes.
    pub duree_ms: u64,
}

/// Rapport d'un scénario exécuté.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RapportScenario {
    /// Nom du scénario.
    pub nom: String,
    /// `true` si toutes les étapes ont réussi.
    pub reussi: bool,
    /// Résultat de chaque étape, dans l'ordre.
    pub etapes: Vec<ResultatEtape>,
}

impl RapportScenario {
    /// Rapport en YAML. Clés fixées : `nom`, `reussi` (booléen) et `etapes`, liste de
    /// `{nom, statut, duree_ms}` avec `statut` = `reussie` | `echouee` | `non_executee` ;
    /// une étape `echouee` a en plus la clé `message` (le texte de l'échec).
    ///
    /// ```no_run
    /// # fn f(rapport: &nos_testkit::scenario::RapportScenario) {
    /// let _yaml = rapport.vers_yaml();
    /// # }
    /// ```
    pub fn vers_yaml(&self) -> String {
        rapport_en_yaml(self)
    }
}

/// Code de sortie de `nos-scenario` pour un ensemble de résultats.
///
/// Code de chaque résultat, le plus grand l'emporte :
///
/// | Résultat | Code |
/// |---|---|
/// | `Ok(rapport)` avec `reussi == true` | 0 |
/// | `Ok(rapport)` avec `reussi == false` (attente non satisfaite) | 1 |
/// | `Err(Lecture)`, `Err(Yaml)`, `Err(Invalide)` (fichier invalide) | 2 |
/// | `Err(VariableManquante)`, `Err(Execution)`, `Err(Ecriture)` | 3 |
///
/// Une liste vide donne 0.
///
/// ```no_run
/// use nos_testkit::scenario::code_sortie;
/// assert_eq!(code_sortie(&[]), 0);
/// ```
pub fn code_sortie(resultats: &[Result<RapportScenario, ErreurScenario>]) -> i32 {
    resultats.iter().map(code_de).max().unwrap_or(0)
}

/// Erreur de chargement ou d'exécution d'un scénario.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurScenario {
    /// Un fichier ou un dossier n'a pas pu être lu.
    #[error("lecture de {chemin:?} impossible : {raison}")]
    Lecture {
        /// Le chemin concerné.
        chemin: PathBuf,
        /// Cause.
        raison: String,
    },
    /// Un fichier ou un dossier n'a pas pu être écrit (captures).
    #[error("écriture de {chemin:?} impossible : {raison}")]
    Ecriture {
        /// Le chemin concerné.
        chemin: PathBuf,
        /// Cause.
        raison: String,
    },
    /// Le YAML est invalide.
    #[error("YAML invalide (fichier {chemin:?}) : {message}")]
    Yaml {
        /// Le fichier concerné (`None` : texte sans fichier).
        chemin: Option<PathBuf>,
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// Le scénario est lisible mais invalide.
    #[error("scénario invalide (fichier {chemin:?}) : {} problème(s)", .problemes.len())]
    Invalide {
        /// Le fichier concerné (`None` : texte sans fichier).
        chemin: Option<PathBuf>,
        /// Les problèmes trouvés.
        problemes: Vec<Probleme>,
    },
    /// Une variable `${NOM}` n'est définie nulle part.
    #[error("variable manquante : {nom}")]
    VariableManquante {
        /// Nom de la variable.
        nom: String,
    },
    /// Erreur pendant l'exécution d'une étape.
    #[error("exécution de l'étape {etape} : {raison}")]
    Execution {
        /// Nom de l'étape.
        etape: String,
        /// Cause.
        raison: String,
    },
}

// ---------------------------------------------------------------------------------------
// Lecture et analyse structurelle du YAML
// ---------------------------------------------------------------------------------------

/// Préfixe d'un chemin lu dans le dossier de captures.
const PREFIXE_CAPTURE: &str = "capture:";
/// Délai de connexion par défaut d'une cible, en secondes.
const DELAI_DEFAUT_S: u64 = 30;
/// Mots dont la présence dans un nom de variable en fait un secret (`***` dans les sorties).
const MOTS_SECRETS: [&str; 5] = ["MOT_DE_PASSE", "PASSWORD", "SECRET", "TOKEN", "CLE"];
/// Clés d'une étape qui ne sont pas des actions.
const CLES_ETAPE: [&str; 6] = [
    "nom",
    "cible",
    "session",
    "attendu",
    "capturer_sous",
    "delai_s",
];
/// Clés d'action connues.
const CLES_ACTION: [&str; 17] = [
    "connecter",
    "rpc",
    "get-config",
    "edit-config",
    "copy-config",
    "delete-config",
    "lock",
    "unlock",
    "get",
    "commit",
    "discard-changes",
    "close-session",
    "kill-session",
    "capturer",
    "comparer",
    "attendre",
    "programme",
];

/// `true` si `nom` est un identifiant de variable (`[A-Za-z_][A-Za-z0-9_]*`).
fn est_identifiant(nom: &str) -> bool {
    let mut caracteres = nom.chars();
    caracteres
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && caracteres.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `true` si `texte` est exactement une référence `${NOM}`.
fn est_reference(texte: &str) -> bool {
    texte
        .strip_prefix("${")
        .and_then(|reste| reste.strip_suffix('}'))
        .is_some_and(est_identifiant)
}

/// Texte d'un scalaire YAML (texte, nombre, booléen).
fn texte_de(valeur: &Value) -> Option<String> {
    if let Some(texte) = valeur.as_str() {
        return Some(texte.to_string());
    }
    if let Some(n) = valeur.as_u64() {
        return Some(n.to_string());
    }
    if let Some(n) = valeur.as_i64() {
        return Some(n.to_string());
    }
    if let Some(b) = valeur.as_bool() {
        return Some(b.to_string());
    }
    valeur.as_f64().map(|f| f.to_string())
}

/// Un identifiant d'exigence est-il bien formé (CATALOGUE §1.8) ?
fn exigence_valide(id: &str) -> bool {
    let chiffres = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    let parties: Vec<&str> = id.split('-').collect();
    match parties.as_slice() {
        // BRIEF-<THEME>-<n>
        ["BRIEF", theme, n] => {
            !theme.is_empty() && theme.chars().all(|c| c.is_ascii_uppercase()) && chiffres(n)
        }
        // RFC<n>, RFC<n>-<section>, RFC<n>-<section>-<MUST|SHOULD>-<k>
        [rfc, reste @ ..] if rfc.strip_prefix("RFC").is_some_and(chiffres) => match reste {
            [] => true,
            [section] => section_valide(section),
            [section, force, k] => {
                section_valide(section) && (*force == "MUST" || *force == "SHOULD") && chiffres(k)
            }
            _ => false,
        },
        // NSO-<DOMAINE>-<SUJET> ou NSO-<DOMAINE>-<SUJET>-<NN>
        ["NSO", domaine, sujet] => domaine_nso(domaine) && sujet_valide(sujet),
        ["NSO", domaine, sujet, nn] => domaine_nso(domaine) && sujet_valide(sujet) && chiffres(nn),
        // gNMI-spec, gNMI-spec-<section>, gNMI-spec-<section>-<MUST|SHOULD>-<k>
        ["gNMI", "spec"] => true,
        ["gNMI", "spec", section] => section_valide(section),
        ["gNMI", "spec", section, force, k] => {
            section_valide(section) && (*force == "MUST" || *force == "SHOULD") && chiffres(k)
        }
        _ => false,
    }
}

fn section_valide(section: &str) -> bool {
    !section.is_empty()
        && section.chars().all(|c| c.is_ascii_digit() || c == '.')
        && !section.starts_with('.')
        && !section.ends_with('.')
}

fn domaine_nso(domaine: &str) -> bool {
    [
        "DEVICE", "TXN", "SERVICE", "TEMPLATE", "NB", "CLI", "PKG", "PYAPI", "OPS", "HA",
    ]
    .contains(&domaine)
}

fn sujet_valide(sujet: &str) -> bool {
    !sujet.is_empty()
        && sujet
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Collecte des problèmes pendant la lecture.
struct Lecture {
    problemes: Vec<Probleme>,
    /// Étape en cours de lecture.
    etape: Option<String>,
}

impl Lecture {
    fn nouvelle() -> Lecture {
        Lecture {
            problemes: Vec::new(),
            etape: None,
        }
    }

    fn pb(&mut self, message: String) {
        self.problemes.push(Probleme {
            chemin: None,
            etape: self.etape.clone(),
            message,
        });
    }

    /// Signale chaque clé de `table` absente de `connues`.
    fn cles_inconnues(&mut self, table: &Mapping, connues: &[&str], contexte: &str) {
        for cle in table.keys() {
            match cle.as_str() {
                Some(nom) if connues.contains(&nom) => {}
                Some(nom) => self.pb(format!("{contexte} : clé inconnue « {nom} »")),
                None => self.pb(format!("{contexte} : clé qui n'est pas un texte")),
            }
        }
    }

    /// Une table (ou `null`, pour une table vide) ; sinon un problème.
    fn table<'a>(
        &mut self,
        valeur: &'a Value,
        vide: &'a Mapping,
        contexte: &str,
    ) -> Option<&'a Mapping> {
        match valeur {
            Value::Null => Some(vide),
            Value::Mapping(table) => Some(table),
            _ => {
                self.pb(format!("{contexte} : un dictionnaire est attendu"));
                None
            }
        }
    }

    fn texte(
        &mut self,
        table: &Mapping,
        cle: &str,
        contexte: &str,
        requis: bool,
    ) -> Option<String> {
        match table.get(cle) {
            None | Some(Value::Null) => {
                if requis {
                    self.pb(format!("{contexte} : « {cle} » est obligatoire"));
                }
                None
            }
            Some(valeur) => {
                let texte = texte_de(valeur);
                if texte.is_none() {
                    self.pb(format!("{contexte} : « {cle} » doit être un texte"));
                }
                texte
            }
        }
    }

    fn booleen(&mut self, table: &Mapping, cle: &str, contexte: &str) -> Option<bool> {
        let valeur = table.get(cle)?;
        let booleen = valeur.as_bool();
        if booleen.is_none() {
            self.pb(format!("{contexte} : « {cle} » doit être true ou false"));
        }
        booleen
    }

    fn datastore(&mut self, table: &Mapping, cle: &str, contexte: &str) -> Option<Datastore> {
        let texte = self.texte(table, cle, contexte, true)?;
        match texte.as_str() {
            "running" => Some(Datastore::Running),
            "candidate" => Some(Datastore::Candidate),
            autre => {
                self.pb(format!(
                    "{contexte} : « {cle} » : datastore inconnu « {autre} » (running ou candidate)"
                ));
                None
            }
        }
    }

    fn source_xml(&mut self, valeur: &Value, contexte: &str) -> Option<SourceXml> {
        match valeur.as_str() {
            Some(texte) if texte.trim_start().starts_with('<') => {
                Some(SourceXml::Xml(texte.to_string()))
            }
            Some(texte) if !texte.trim().is_empty() => {
                Some(SourceXml::Fichier(texte.trim().to_string()))
            }
            _ => {
                self.pb(format!(
                    "{contexte} : du XML (commençant par <) ou un chemin de fichier est attendu"
                ));
                None
            }
        }
    }

    fn source_xml_facultative(
        &mut self,
        table: &Mapping,
        cle: &str,
        contexte: &str,
    ) -> Option<SourceXml> {
        let valeur = table.get(cle)?;
        self.source_xml(valeur, &format!("{contexte}, « {cle} »"))
    }

    fn source_xml_requise(
        &mut self,
        table: &Mapping,
        cle: &str,
        contexte: &str,
    ) -> Option<SourceXml> {
        match table.get(cle) {
            Some(valeur) => self.source_xml(valeur, &format!("{contexte}, « {cle} »")),
            None => {
                self.pb(format!("{contexte} : « {cle} » est obligatoire"));
                None
            }
        }
    }

    /// Nombre entier ou référence `${VAR}`.
    fn nombre<T: TryFrom<u64>>(
        &mut self,
        valeur: &Value,
        contexte: &str,
    ) -> Option<ValeurOuReference<T>> {
        if let Some(n) = valeur.as_u64() {
            return match T::try_from(n) {
                Ok(n) => Some(ValeurOuReference::Valeur(n)),
                Err(_) => {
                    self.pb(format!("{contexte} : valeur {n} hors limites"));
                    None
                }
            };
        }
        if let Some(texte) = valeur.as_str() {
            if texte.contains("${") {
                return Some(ValeurOuReference::Reference(texte.to_string()));
            }
            if let Ok(n) = texte.trim().parse::<u64>() {
                return match T::try_from(n) {
                    Ok(n) => Some(ValeurOuReference::Valeur(n)),
                    Err(_) => {
                        self.pb(format!("{contexte} : valeur {n} hors limites"));
                        None
                    }
                };
            }
        }
        self.pb(format!(
            "{contexte} : un entier positif ou une référence ${{NOM}} est attendu"
        ));
        None
    }

    fn liste_textes(&mut self, valeur: &Value, contexte: &str) -> Vec<String> {
        if let Some(texte) = valeur.as_str() {
            return vec![texte.to_string()];
        }
        let Some(liste) = valeur.as_sequence() else {
            self.pb(format!("{contexte} : une liste de textes est attendue"));
            return Vec::new();
        };
        let mut textes = Vec::new();
        for element in liste {
            match texte_de(element) {
                Some(texte) => textes.push(texte),
                None => self.pb(format!("{contexte} : un élément n'est pas un texte")),
            }
        }
        textes
    }
}

/// Analyse un texte de scénario (contrôles structurels).
fn analyser_texte(texte: &str, dossier: &Path) -> Result<Scenario, ErreurScenario> {
    let valeur: Value = yaml_serde::from_str(texte).map_err(|e| ErreurScenario::Yaml {
        chemin: None,
        message: e.to_string(),
    })?;
    let mut lecture = Lecture::nouvelle();
    let scenario = lire_scenario(&valeur, dossier, &mut lecture);
    match scenario {
        Some(scenario) if lecture.problemes.is_empty() => Ok(scenario),
        _ => Err(ErreurScenario::Invalide {
            chemin: None,
            problemes: lecture.problemes,
        }),
    }
}

fn lire_scenario(valeur: &Value, dossier: &Path, lecture: &mut Lecture) -> Option<Scenario> {
    let Some(racine) = valeur.as_mapping() else {
        lecture.pb("le scénario doit être un dictionnaire YAML".to_string());
        return None;
    };
    lecture.cles_inconnues(
        racine,
        &[
            "version",
            "nom",
            "description",
            "exigences",
            "banc",
            "variables",
            "cibles",
            "etapes",
        ],
        "scénario",
    );
    let version = match racine.get("version").and_then(Value::as_u64) {
        Some(1) => 1,
        Some(autre) => {
            lecture.pb(format!("version : 1 attendu, {autre} trouvé"));
            0
        }
        None => {
            lecture.pb("version : 1 attendu (entier)".to_string());
            0
        }
    };
    let nom = lecture
        .texte(racine, "nom", "scénario", true)
        .unwrap_or_default();
    if !nom.is_empty()
        && !nom
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        lecture.pb(format!("nom « {nom} » : seuls a-z, 0-9 et _ sont permis"));
    }
    let description = lecture
        .texte(racine, "description", "scénario", false)
        .unwrap_or_default();
    let exigences = match racine.get("exigences") {
        Some(valeur) => lecture.liste_textes(valeur, "exigences"),
        None => Vec::new(),
    };
    if exigences.is_empty() {
        lecture.pb("exigences : une liste non vide d'identifiants est obligatoire".to_string());
    }
    let banc = lecture.booleen(racine, "banc", "scénario").unwrap_or(false);
    let variables = lire_variables(racine, lecture);
    let cibles = lire_cibles(racine, lecture);
    let etapes = lire_etapes(racine, lecture);
    Some(Scenario {
        version,
        nom,
        description,
        exigences,
        banc,
        variables,
        cibles,
        etapes,
        dossier: dossier.to_path_buf(),
    })
}

fn lire_variables(racine: &Mapping, lecture: &mut Lecture) -> BTreeMap<String, String> {
    let mut variables = BTreeMap::new();
    let Some(valeur) = racine.get("variables") else {
        return variables;
    };
    let vide = Mapping::new();
    let Some(table) = lecture.table(valeur, &vide, "variables") else {
        return variables;
    };
    for (cle, valeur) in table {
        match (cle.as_str(), texte_de(valeur)) {
            (Some(nom), Some(texte)) => {
                if !est_identifiant(nom) {
                    lecture.pb(format!(
                        "variables : « {nom} » n'est pas un nom de variable valide"
                    ));
                }
                variables.insert(nom.to_string(), texte);
            }
            _ => lecture.pb(
                "variables : chaque variable doit avoir un nom et une valeur texte".to_string(),
            ),
        }
    }
    variables
}

fn lire_cibles(racine: &Mapping, lecture: &mut Lecture) -> BTreeMap<String, Cible> {
    let mut cibles = BTreeMap::new();
    let Some(valeur) = racine.get("cibles") else {
        return cibles;
    };
    let vide = Mapping::new();
    let Some(table) = lecture.table(valeur, &vide, "cibles") else {
        return cibles;
    };
    for (cle, valeur) in table {
        let Some(nom) = cle.as_str() else {
            lecture.pb("cibles : un nom de cible n'est pas un texte".to_string());
            continue;
        };
        let contexte = format!("cible « {nom} »");
        let Some(definition) = valeur.as_mapping() else {
            lecture.pb(format!("{contexte} : un dictionnaire est attendu"));
            continue;
        };
        if let Some(cible) = lire_cible(definition, &contexte, lecture) {
            cibles.insert(nom.to_string(), cible);
        }
    }
    cibles
}

fn lire_cible(definition: &Mapping, contexte: &str, lecture: &mut Lecture) -> Option<Cible> {
    let type_cible = lecture.texte(definition, "type", contexte, true)?;
    match type_cible.as_str() {
        "netconf" => {
            lecture.cles_inconnues(
                definition,
                &[
                    "type",
                    "hote",
                    "port",
                    "utilisateur",
                    "mot_de_passe",
                    "empreinte",
                    "delai_s",
                ],
                contexte,
            );
            let hote = lecture.texte(definition, "hote", contexte, true);
            let utilisateur = lecture.texte(definition, "utilisateur", contexte, true);
            let mot_de_passe = lecture.texte(definition, "mot_de_passe", contexte, true);
            let empreinte = lecture.texte(definition, "empreinte", contexte, false);
            let port = match definition.get("port") {
                Some(valeur) => lecture.nombre::<u16>(valeur, &format!("{contexte}, « port »"))?,
                None => ValeurOuReference::Valeur(830),
            };
            let delai_s = match definition.get("delai_s") {
                Some(valeur) => {
                    Some(lecture.nombre::<u64>(valeur, &format!("{contexte}, « delai_s »"))?)
                }
                None => None,
            };
            Some(Cible::Netconf(CibleNetconf {
                hote: hote?,
                port,
                utilisateur: utilisateur?,
                mot_de_passe: mot_de_passe?,
                empreinte,
                delai_s,
            }))
        }
        "simulateur" => {
            lecture.cles_inconnues(
                definition,
                &[
                    "type",
                    "config_initiale",
                    "schema",
                    "capacites",
                    "comportements",
                ],
                contexte,
            );
            let capacites = match definition.get("capacites") {
                Some(valeur) => lecture.liste_textes(valeur, &format!("{contexte}, « capacites »")),
                None => Vec::new(),
            };
            Some(Cible::Simulateur(CibleSimulateur {
                config_initiale: lecture.texte(definition, "config_initiale", contexte, false),
                schema: lecture.texte(definition, "schema", contexte, false),
                capacites,
                comportements: lecture.texte(definition, "comportements", contexte, false),
            }))
        }
        autre => {
            lecture.pb(format!(
                "{contexte} : type inconnu « {autre} » (netconf ou simulateur)"
            ));
            None
        }
    }
}

fn lire_etapes(racine: &Mapping, lecture: &mut Lecture) -> Vec<Etape> {
    let mut etapes = Vec::new();
    let Some(liste) = racine.get("etapes").and_then(Value::as_sequence) else {
        lecture.pb("etapes : une liste d'étapes est obligatoire".to_string());
        return etapes;
    };
    if liste.is_empty() {
        lecture.pb("etapes : au moins une étape est obligatoire".to_string());
    }
    for (rang, valeur) in liste.iter().enumerate() {
        lecture.etape = None;
        if let Some(etape) = lire_etape(rang + 1, valeur, lecture) {
            etapes.push(etape);
        }
    }
    lecture.etape = None;
    etapes
}

fn lire_etape(rang: usize, valeur: &Value, lecture: &mut Lecture) -> Option<Etape> {
    let Some(table) = valeur.as_mapping() else {
        lecture.pb(format!("étape n° {rang} : un dictionnaire est attendu"));
        return None;
    };
    let nom = match table.get("nom").and_then(texte_de) {
        Some(nom) if !nom.is_empty() => nom,
        _ => {
            lecture.pb(format!("étape n° {rang} : « nom » est obligatoire"));
            return None;
        }
    };
    lecture.etape = Some(nom.clone());
    let contexte = format!("étape « {nom} »");
    // une seule clé d'action, connue
    let mut actions: Vec<&str> = Vec::new();
    for cle in table.keys() {
        match cle.as_str() {
            Some(c) if CLES_ETAPE.contains(&c) => {}
            Some(c) if CLES_ACTION.contains(&c) => actions.push(c),
            Some(c) => lecture.pb(format!("{contexte} : action inconnue « {c} »")),
            None => lecture.pb(format!("{contexte} : clé qui n'est pas un texte")),
        }
    }
    if actions.len() > 1 {
        lecture.pb(format!(
            "{contexte} : une seule action par étape, {} trouvées ({})",
            actions.len(),
            actions.join(", ")
        ));
    }
    if actions.is_empty()
        && table
            .keys()
            .all(|c| c.as_str().is_some_and(|c| CLES_ETAPE.contains(&c)))
    {
        lecture.pb(format!("{contexte} : aucune action"));
    }
    let cible = lecture.texte(table, "cible", &contexte, false);
    let session = lecture
        .texte(table, "session", &contexte, false)
        .unwrap_or_else(|| "principale".to_string());
    let capturer_sous = lecture.texte(table, "capturer_sous", &contexte, false);
    let delai_s = match table.get("delai_s") {
        Some(valeur) => lecture.nombre::<u64>(valeur, &format!("{contexte}, « delai_s »")),
        None => None,
    };
    let attendu = match table.get("attendu") {
        Some(valeur) => lire_attendu(valeur, &contexte, lecture),
        None => None,
    };
    let action = if actions.len() == 1 {
        let cle = actions[0];
        let valeur = table.get(cle)?;
        lire_action(cle, valeur, &contexte, lecture)
    } else {
        None
    };
    Some(Etape {
        nom,
        cible,
        session,
        action: action?,
        attendu,
        capturer_sous,
        delai_s,
    })
}

fn lire_attendu(valeur: &Value, contexte: &str, lecture: &mut Lecture) -> Option<Attendu> {
    let contexte = format!("{contexte}, « attendu »");
    let vide = Mapping::new();
    let table = lecture.table(valeur, &vide, &contexte)?;
    lecture.cles_inconnues(
        table,
        &[
            "ok",
            "erreur",
            "contient_xml",
            "egal_xml",
            "capacites_contiennent",
            "echec_connexion",
            "identique",
            "code_sortie",
            "sortie_contient",
        ],
        &contexte,
    );
    let mut attendu = Attendu {
        ok: lecture.booleen(table, "ok", &contexte).unwrap_or(false),
        echec_connexion: lecture
            .booleen(table, "echec_connexion", &contexte)
            .unwrap_or(false),
        identique: lecture.booleen(table, "identique", &contexte),
        ..Attendu::default()
    };
    attendu.contient_xml = lecture.source_xml_facultative(table, "contient_xml", &contexte);
    attendu.egal_xml = lecture.source_xml_facultative(table, "egal_xml", &contexte);
    if let Some(valeur) = table.get("capacites_contiennent") {
        attendu.capacites_contiennent = lecture.liste_textes(valeur, &contexte);
    }
    if let Some(valeur) = table.get("sortie_contient") {
        attendu.sortie_contient = lecture.liste_textes(valeur, &contexte);
    }
    if let Some(valeur) = table.get("code_sortie") {
        match valeur.as_i64().and_then(|n| i32::try_from(n).ok()) {
            Some(code) => attendu.code_sortie = Some(code),
            None => lecture.pb(format!("{contexte} : « code_sortie » doit être un entier")),
        }
    }
    if let Some(valeur) = table.get("erreur") {
        attendu.erreur = lire_erreur_attendue(valeur, &contexte, lecture);
    }
    Some(attendu)
}

fn lire_erreur_attendue(
    valeur: &Value,
    contexte: &str,
    lecture: &mut Lecture,
) -> Option<ErreurAttendue> {
    let contexte = format!("{contexte}, « erreur »");
    let table = valeur.as_mapping().or_else(|| {
        lecture.pb(format!(
            "{contexte} : un dictionnaire {{type, tag}} est attendu"
        ));
        None
    })?;
    lecture.cles_inconnues(table, &["type", "tag"], &contexte);
    let type_texte = lecture.texte(table, "type", &contexte, true)?;
    let tag_texte = lecture.texte(table, "tag", &contexte, true)?;
    let type_erreur = match type_texte.as_str() {
        "transport" => Some(TypeErreur::Transport),
        "rpc" => Some(TypeErreur::Rpc),
        "protocol" => Some(TypeErreur::Protocol),
        "application" => Some(TypeErreur::Application),
        autre => {
            lecture.pb(format!("{contexte} : type inconnu « {autre} »"));
            None
        }
    };
    let tag = TagErreur::depuis_texte(&tag_texte);
    if tag.is_none() {
        lecture.pb(format!("{contexte} : tag inconnu « {tag_texte} »"));
    }
    Some(ErreurAttendue {
        type_erreur: type_erreur?,
        tag: tag?,
    })
}

fn lire_action(cle: &str, valeur: &Value, contexte: &str, lecture: &mut Lecture) -> Option<Action> {
    let contexte = format!("{contexte}, action « {cle} »");
    let vide = Mapping::new();
    let table = lecture.table(valeur, &vide, &contexte)?;
    match cle {
        "connecter" => sans_argument(table, &contexte, lecture, Action::Connecter),
        "commit" => sans_argument(table, &contexte, lecture, Action::Commit),
        "discard-changes" => sans_argument(table, &contexte, lecture, Action::DiscardChanges),
        "close-session" => sans_argument(table, &contexte, lecture, Action::CloseSession),
        "rpc" => {
            lecture.cles_inconnues(table, &["xml", "fichier"], &contexte);
            match (table.get("xml"), table.get("fichier")) {
                (Some(xml), None) => match xml.as_str() {
                    Some(xml) => Some(Action::Rpc {
                        contenu: SourceXml::Xml(xml.to_string()),
                    }),
                    None => {
                        lecture.pb(format!("{contexte} : « xml » doit être un texte"));
                        None
                    }
                },
                (None, Some(fichier)) => match fichier.as_str() {
                    Some(fichier) => Some(Action::Rpc {
                        contenu: SourceXml::Fichier(fichier.trim().to_string()),
                    }),
                    None => {
                        lecture.pb(format!("{contexte} : « fichier » doit être un texte"));
                        None
                    }
                },
                _ => {
                    lecture.pb(format!(
                        "{contexte} : exactement un de « xml » et « fichier »"
                    ));
                    None
                }
            }
        }
        "get-config" => {
            lecture.cles_inconnues(table, &["source", "filtre"], &contexte);
            let source = lecture.datastore(table, "source", &contexte);
            let filtre = lecture.source_xml_facultative(table, "filtre", &contexte);
            Some(Action::GetConfig {
                source: source?,
                filtre,
            })
        }
        "edit-config" => {
            lecture.cles_inconnues(
                table,
                &["cible", "config", "operation_defaut", "option_erreur"],
                &contexte,
            );
            let cible = lecture.datastore(table, "cible", &contexte);
            let config = lecture.source_xml_requise(table, "config", &contexte);
            let operation_defaut = lire_operation_defaut(table, &contexte, lecture);
            let option_erreur = lire_option_erreur(table, &contexte, lecture);
            Some(Action::EditConfig {
                cible: cible?,
                config: config?,
                operation_defaut: operation_defaut?,
                option_erreur: option_erreur?,
            })
        }
        "copy-config" => {
            lecture.cles_inconnues(table, &["cible", "source"], &contexte);
            let cible = lecture.datastore(table, "cible", &contexte);
            let source = lecture.source_xml_requise(table, "source", &contexte);
            Some(Action::CopyConfig {
                cible: cible?,
                source: source?,
            })
        }
        "delete-config" | "lock" | "unlock" => {
            lecture.cles_inconnues(table, &["datastore"], &contexte);
            let datastore = lecture.datastore(table, "datastore", &contexte)?;
            Some(match cle {
                "delete-config" => Action::DeleteConfig { datastore },
                "lock" => Action::Lock { datastore },
                _ => Action::Unlock { datastore },
            })
        }
        "get" => {
            lecture.cles_inconnues(table, &["filtre"], &contexte);
            Some(Action::Get {
                filtre: lecture.source_xml_facultative(table, "filtre", &contexte),
            })
        }
        "kill-session" => {
            lecture.cles_inconnues(table, &["session_de"], &contexte);
            Some(Action::KillSession {
                session_de: lecture.texte(table, "session_de", &contexte, true)?,
            })
        }
        "capturer" => lire_capturer(table, &contexte, lecture),
        "comparer" => lire_comparer(table, &contexte, lecture),
        "attendre" => {
            lecture.cles_inconnues(table, &["secondes"], &contexte);
            match table.get("secondes") {
                Some(valeur) => Some(Action::Attendre {
                    secondes: lecture
                        .nombre::<u64>(valeur, &format!("{contexte}, « secondes »"))?,
                }),
                None => {
                    lecture.pb(format!("{contexte} : « secondes » est obligatoire"));
                    None
                }
            }
        }
        _ => {
            lecture.cles_inconnues(table, &["nom", "arguments"], &contexte);
            let nom = lecture.texte(table, "nom", &contexte, true);
            let arguments = match table.get("arguments") {
                Some(valeur) => lecture.liste_textes(valeur, &format!("{contexte}, « arguments »")),
                None => Vec::new(),
            };
            Some(Action::Programme {
                nom: nom?,
                arguments,
            })
        }
    }
}

fn sans_argument(
    table: &Mapping,
    contexte: &str,
    lecture: &mut Lecture,
    action: Action,
) -> Option<Action> {
    lecture.cles_inconnues(table, &[], contexte);
    Some(action)
}

fn lire_operation_defaut(
    table: &Mapping,
    contexte: &str,
    lecture: &mut Lecture,
) -> Option<OperationDefaut> {
    let Some(texte) = lecture.texte(table, "operation_defaut", contexte, false) else {
        return if table.contains_key("operation_defaut") {
            None
        } else {
            Some(OperationDefaut::Merge)
        };
    };
    match texte.as_str() {
        "merge" => Some(OperationDefaut::Merge),
        "replace" => Some(OperationDefaut::Replace),
        "none" => Some(OperationDefaut::Aucune),
        autre => {
            lecture.pb(format!(
                "{contexte} : operation_defaut inconnue « {autre} » (merge, replace ou none)"
            ));
            None
        }
    }
}

fn lire_option_erreur(
    table: &Mapping,
    contexte: &str,
    lecture: &mut Lecture,
) -> Option<OptionErreur> {
    let Some(texte) = lecture.texte(table, "option_erreur", contexte, false) else {
        return if table.contains_key("option_erreur") {
            None
        } else {
            Some(OptionErreur::StopOnError)
        };
    };
    match texte.as_str() {
        "stop-on-error" => Some(OptionErreur::StopOnError),
        "continue-on-error" => Some(OptionErreur::ContinueOnError),
        "rollback-on-error" => Some(OptionErreur::RollbackOnError),
        autre => {
            lecture.pb(format!(
                "{contexte} : option_erreur inconnue « {autre} » (stop-on-error, continue-on-error ou rollback-on-error)"
            ));
            None
        }
    }
}

fn lire_capturer(table: &Mapping, contexte: &str, lecture: &mut Lecture) -> Option<Action> {
    lecture.cles_inconnues(table, &["config", "reponse", "journal", "vers"], contexte);
    let vers = lecture.texte(table, "vers", contexte, true);
    let presentes: Vec<&str> = ["config", "reponse", "journal"]
        .into_iter()
        .filter(|c| table.contains_key(*c))
        .collect();
    if presentes.len() != 1 {
        lecture.pb(format!(
            "{contexte} : exactement un de « config », « reponse » et « journal »"
        ));
        return None;
    }
    let vide = Mapping::new();
    let valeur = table.get(presentes[0])?;
    let contexte_contenu = format!("{contexte}, « {} »", presentes[0]);
    let contenu = match presentes[0] {
        "config" => {
            let interne = lecture.table(valeur, &vide, &contexte_contenu)?;
            lecture.cles_inconnues(interne, &["datastore", "filtre"], &contexte_contenu);
            let datastore = lecture.datastore(interne, "datastore", &contexte_contenu);
            let filtre = lecture.source_xml_facultative(interne, "filtre", &contexte_contenu);
            CaptureDemandee::Config {
                datastore: datastore?,
                filtre,
            }
        }
        "reponse" => {
            let interne = lecture.table(valeur, &vide, &contexte_contenu)?;
            lecture.cles_inconnues(
                interne,
                &["etape", "selecteur", "texte_xml"],
                &contexte_contenu,
            );
            let etape = lecture.texte(interne, "etape", &contexte_contenu, true);
            let selecteur = lecture.texte(interne, "selecteur", &contexte_contenu, false);
            let texte_xml = lecture
                .booleen(interne, "texte_xml", &contexte_contenu)
                .unwrap_or(false);
            CaptureDemandee::Reponse {
                etape: etape?,
                selecteur,
                texte_xml,
            }
        }
        _ => {
            let interne = lecture.table(valeur, &vide, &contexte_contenu)?;
            lecture.cles_inconnues(interne, &[], &contexte_contenu);
            CaptureDemandee::Journal
        }
    };
    Some(Action::Capturer {
        contenu,
        vers: vers?,
    })
}

fn lire_comparer(table: &Mapping, contexte: &str, lecture: &mut Lecture) -> Option<Action> {
    lecture.cles_inconnues(table, &["a", "b", "aspects", "regles"], contexte);
    let a = lecture.texte(table, "a", contexte, true);
    let b = lecture.texte(table, "b", contexte, true);
    let regles = lecture.texte(table, "regles", contexte, false);
    let aspects = match table.get("aspects") {
        None => vec![Aspect::Config, Aspect::Echanges, Aspect::Plan],
        Some(valeur) => {
            let mut aspects = Vec::new();
            for texte in lecture.liste_textes(valeur, &format!("{contexte}, « aspects »")) {
                match texte.as_str() {
                    "config" => aspects.push(Aspect::Config),
                    "echanges" => aspects.push(Aspect::Echanges),
                    "plan" => aspects.push(Aspect::Plan),
                    autre => lecture.pb(format!(
                        "{contexte} : aspect inconnu « {autre} » (config, echanges ou plan)"
                    )),
                }
            }
            if aspects.is_empty() {
                lecture.pb(format!("{contexte} : au moins un aspect est obligatoire"));
            }
            aspects
        }
    };
    Some(Action::Comparer {
        a: a?,
        b: b?,
        aspects,
        regles,
    })
}

// ---------------------------------------------------------------------------------------
// Contrôle sémantique
// ---------------------------------------------------------------------------------------

/// Suivi des captures écrites par les étapes déjà passées.
#[derive(Default)]
struct Captures {
    ecrites: Vec<String>,
    /// Une capture porte un nom calculé (`${...}`) : le contrôle ne peut plus conclure.
    dynamiques: bool,
}

impl Captures {
    fn noter(&mut self, chemin: &str) {
        if chemin.contains("${") {
            self.dynamiques = true;
        } else {
            self.ecrites.push(retirer_prefixe(chemin).to_string());
        }
    }

    fn fichier_ecrit(&self, chemin: &str) -> bool {
        self.dynamiques || self.ecrites.iter().any(|e| e == retirer_prefixe(chemin))
    }

    fn dossier_ecrit(&self, dossier: &str) -> bool {
        let dossier = retirer_prefixe(dossier).trim_end_matches('/');
        self.dynamiques
            || self
                .ecrites
                .iter()
                .any(|e| e == dossier || e.starts_with(&format!("{dossier}/")))
    }
}

fn retirer_prefixe(chemin: &str) -> &str {
    chemin.strip_prefix(PREFIXE_CAPTURE).unwrap_or(chemin)
}

/// Un chemin de capture reste-t-il dans le dossier de captures ?
fn chemin_relatif_sur(chemin: &str) -> bool {
    let p = Path::new(chemin);
    !chemin.is_empty()
        && p.components().all(|c| {
            matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
}

impl Scenario {
    fn verifier_interne(&self) -> Vec<Probleme> {
        let mut problemes: Vec<Probleme> = Vec::new();
        let mut pb = |etape: Option<&str>, message: String| {
            problemes.push(Probleme {
                chemin: None,
                etape: etape.map(str::to_string),
                message,
            });
        };
        for id in &self.exigences {
            if !exigence_valide(id) {
                pb(None, format!("exigences : identifiant « {id} » mal formé"));
            }
        }
        for (nom, cible) in &self.cibles {
            match cible {
                Cible::Netconf(c) => {
                    if !est_reference(&c.mot_de_passe) {
                        pb(
                            None,
                            format!(
                                "cible « {nom} » : mot_de_passe doit être une référence ${{NOM}} (jamais un littéral)"
                            ),
                        );
                    }
                    if let ValeurOuReference::Reference(r) = &c.port
                        && !est_reference(r)
                    {
                        pb(
                            None,
                            format!("cible « {nom} » : référence « {r} » mal formée (port)"),
                        );
                    }
                    if let Some(ValeurOuReference::Reference(r)) = &c.delai_s
                        && !est_reference(r)
                    {
                        pb(
                            None,
                            format!("cible « {nom} » : référence « {r} » mal formée (delai_s)"),
                        );
                    }
                }
                Cible::Simulateur(c) => {
                    for (champ, chemin) in [
                        ("config_initiale", &c.config_initiale),
                        ("schema", &c.schema),
                        ("comportements", &c.comportements),
                    ] {
                        if let Some(chemin) = chemin
                            && !chemin.contains("${")
                            && !self.dossier.join(chemin).is_file()
                        {
                            pb(
                                None,
                                format!(
                                    "cible « {nom} » : {champ} : fichier « {chemin} » introuvable"
                                ),
                            );
                        }
                    }
                }
            }
        }

        let mut vus: BTreeSet<&str> = BTreeSet::new();
        let mut sessions: BTreeMap<(String, String), bool> = BTreeMap::new();
        let mut captures = Captures::default();
        for etape in &self.etapes {
            let nom = Some(etape.nom.as_str());
            if !vus.insert(etape.nom.as_str()) {
                pb(
                    nom,
                    format!(
                        "le nom d'étape « {} » est utilisé plusieurs fois",
                        etape.nom
                    ),
                );
            }
            self.verifier_references(etape, &mut pb);
            self.verifier_cible_et_session(etape, &mut sessions, &mut pb);
            self.verifier_fichiers(etape, &mut captures, &vus, &mut pb);
        }
        problemes
    }

    fn verifier_references(&self, etape: &Etape, pb: &mut impl FnMut(Option<&str>, String)) {
        let nom = Some(etape.nom.as_str());
        let mut controler = |champ: &str, valeur: &ValeurOuReference<u64>| {
            if let ValeurOuReference::Reference(r) = valeur
                && !est_reference(r)
            {
                pb(nom, format!("référence « {r} » mal formée ({champ})"));
            }
        };
        if let Some(delai) = &etape.delai_s {
            controler("delai_s", delai);
        }
        if let Action::Attendre { secondes } = &etape.action {
            controler("secondes", secondes);
        }
    }

    fn verifier_cible_et_session(
        &self,
        etape: &Etape,
        sessions: &mut BTreeMap<(String, String), bool>,
        pb: &mut impl FnMut(Option<&str>, String),
    ) {
        let nom = Some(etape.nom.as_str());
        if let Action::Programme { nom: programme, .. } = &etape.action
            && !programme_autorise(programme)
        {
            pb(
                nom,
                format!("programme « {programme} » : seuls les binaires nos-* sont permis"),
            );
        }
        let reseau = match &etape.action {
            Action::Capturer { contenu, .. } => !matches!(contenu, CaptureDemandee::Reponse { .. }),
            Action::Comparer { .. } | Action::Attendre { .. } | Action::Programme { .. } => false,
            _ => true,
        };
        if !reseau {
            return;
        }
        let Some(cible) = &etape.cible else {
            pb(
                nom,
                "la cible de l'étape est obligatoire pour cette action".to_string(),
            );
            return;
        };
        if !self.cibles.contains_key(cible) {
            pb(nom, format!("cible « {cible} » inconnue"));
            return;
        }
        let cle = (cible.clone(), etape.session.clone());
        match &etape.action {
            Action::Connecter => {
                sessions.insert(cle, true);
            }
            Action::Capturer {
                contenu: CaptureDemandee::Journal,
                ..
            } => {
                if !sessions.contains_key(&cle) {
                    pb(
                        nom,
                        format!(
                            "session « {} » utilisée avant son « connecter »",
                            etape.session
                        ),
                    );
                }
            }
            action => {
                if sessions.get(&cle) != Some(&true) {
                    pb(
                        nom,
                        format!(
                            "session « {} » de la cible « {cible} » non ouverte à cette étape",
                            etape.session
                        ),
                    );
                }
                if let Action::KillSession { session_de } = action
                    && sessions.get(&(cible.clone(), session_de.clone())) != Some(&true)
                {
                    pb(nom, format!("session « {session_de} » à tuer non ouverte"));
                }
                if matches!(action, Action::CloseSession) {
                    sessions.insert(cle, false);
                }
            }
        }
    }

    fn verifier_source(
        &self,
        nom: Option<&str>,
        champ: &str,
        source: &SourceXml,
        xml_unique: bool,
        captures: &Captures,
        pb: &mut impl FnMut(Option<&str>, String),
    ) {
        match source {
            SourceXml::Fichier(chemin) => {
                if chemin.starts_with(PREFIXE_CAPTURE) {
                    if !captures.fichier_ecrit(chemin) {
                        pb(
                            nom,
                            format!("{champ} : « {chemin} » lue avant d'être écrite par une étape"),
                        );
                    }
                } else if !chemin.contains("${") && !self.dossier.join(chemin).is_file() {
                    pb(nom, format!("{champ} : fichier « {chemin} » introuvable"));
                }
            }
            SourceXml::Xml(xml) => {
                if xml_unique
                    && !xml.contains("${")
                    && let Err(e) = NoeudXml::analyser(xml)
                {
                    pb(nom, format!("{champ} : XML invalide ({e})"));
                }
            }
        }
    }

    fn verifier_fichiers(
        &self,
        etape: &Etape,
        captures: &mut Captures,
        etapes_precedentes: &BTreeSet<&str>,
        pb: &mut impl FnMut(Option<&str>, String),
    ) {
        let nom = Some(etape.nom.as_str());
        match &etape.action {
            Action::Rpc { contenu } => {
                self.verifier_source(nom, "rpc", contenu, false, captures, pb)
            }
            Action::GetConfig {
                filtre: Some(filtre),
                ..
            }
            | Action::Get {
                filtre: Some(filtre),
            } => self.verifier_source(nom, "filtre", filtre, false, captures, pb),
            Action::EditConfig { config, .. } => {
                self.verifier_source(nom, "config", config, false, captures, pb);
            }
            Action::CopyConfig { source, .. } => {
                self.verifier_source(nom, "source", source, false, captures, pb);
            }
            _ => {}
        }
        if let Some(attendu) = &etape.attendu {
            if let Some(source) = &attendu.contient_xml {
                self.verifier_source(nom, "contient_xml", source, true, captures, pb);
            }
            if let Some(source) = &attendu.egal_xml {
                self.verifier_source(nom, "egal_xml", source, true, captures, pb);
            }
        }
        match &etape.action {
            Action::Capturer { contenu, vers } => {
                if !vers.contains("${") && !chemin_relatif_sur(vers) {
                    pb(
                        nom,
                        format!("vers : chemin « {vers} » hors du dossier de captures"),
                    );
                }
                match contenu {
                    CaptureDemandee::Config {
                        filtre: Some(filtre),
                        ..
                    } => self.verifier_source(nom, "filtre", filtre, false, captures, pb),
                    CaptureDemandee::Reponse {
                        etape: ciblee,
                        selecteur,
                        ..
                    } => {
                        if !etapes_precedentes.contains(ciblee.as_str()) || ciblee == &etape.nom {
                            pb(
                                nom,
                                format!(
                                    "reponse : l'étape « {ciblee} » n'existe pas avant celle-ci"
                                ),
                            );
                        }
                        if let Some(selecteur) = selecteur
                            && !selecteur.contains("${")
                            && let Err(e) = Selecteur::analyser(selecteur)
                        {
                            pb(nom, format!("selecteur « {selecteur} » invalide ({e})"));
                        }
                    }
                    _ => {}
                }
                captures.noter(vers);
            }
            Action::Comparer { a, b, regles, .. } => {
                for (champ, dossier) in [("a", a), ("b", b)] {
                    if !dossier.contains("${") && !captures.dossier_ecrit(dossier) {
                        pb(
                            nom,
                            format!(
                                "comparer : le dossier « {dossier} » ({champ}) n'est écrit par aucune étape précédente"
                            ),
                        );
                    }
                }
                if let Some(regles) = regles {
                    let source = SourceXml::Fichier(regles.clone());
                    self.verifier_source(nom, "regles", &source, false, captures, pb);
                }
            }
            _ => {}
        }
        if let Some(sous) = &etape.capturer_sous {
            captures.noter(sous);
        }
    }
}

/// Un programme est autorisé s'il s'appelle `nos-...` et ne contient aucun séparateur.
fn programme_autorise(nom: &str) -> bool {
    nom.starts_with("nos-")
        && nom.len() > 4
        && nom
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

// ---------------------------------------------------------------------------------------
// Variables ${NOM}
// ---------------------------------------------------------------------------------------

/// Erreur de remplacement d'une référence `${NOM}`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ErreurSubstitution {
    /// La variable n'est définie nulle part.
    Manquante(String),
    /// La référence est mal formée (imbriquée, non fermée, nom invalide).
    Syntaxe(String),
}

/// Remplace chaque `${NOM}` de `texte` par la valeur que donne `valeur_de`.
fn substituer(
    texte: &str,
    valeur_de: &dyn Fn(&str) -> Option<String>,
) -> Result<String, ErreurSubstitution> {
    let mut sortie = String::with_capacity(texte.len());
    let mut reste = texte;
    while let Some(debut) = reste.find("${") {
        sortie.push_str(&reste[..debut]);
        let apres = &reste[debut + 2..];
        let Some(fin) = apres.find('}') else {
            return Err(ErreurSubstitution::Syntaxe(format!(
                "référence « ${{ » non fermée dans « {} »",
                extrait(&reste[debut..])
            )));
        };
        let nom = &apres[..fin];
        if nom.contains("${") {
            return Err(ErreurSubstitution::Syntaxe(format!(
                "références imbriquées dans « {} »",
                extrait(&reste[debut..])
            )));
        }
        if !est_identifiant(nom) {
            return Err(ErreurSubstitution::Syntaxe(format!(
                "nom de variable invalide dans « ${{{nom}}} »"
            )));
        }
        match valeur_de(nom) {
            Some(valeur) => sortie.push_str(&valeur),
            None => return Err(ErreurSubstitution::Manquante(nom.to_string())),
        }
        reste = &apres[fin + 1..];
    }
    sortie.push_str(reste);
    Ok(sortie)
}

/// Début d'un texte, pour les messages.
fn extrait(texte: &str) -> String {
    let court: String = texte.chars().take(40).collect();
    if court.len() < texte.len() {
        format!("{court}...")
    } else {
        court
    }
}

/// Remplace chaque valeur secrète de `secrets` par `***`.
fn masquer_secrets(texte: &str, secrets: &[String]) -> String {
    secrets.iter().fold(texte.to_string(), |t, secret| {
        t.replace(secret.as_str(), "***")
    })
}

/// Le nom d'une variable désigne-t-il un secret ?
fn nom_secret(nom: &str) -> bool {
    let majuscules = nom.to_uppercase();
    MOTS_SECRETS.iter().any(|mot| majuscules.contains(mot))
}

/// Tronque un texte long pour un message.
fn tronquer(texte: &str) -> String {
    const MAX: usize = 1500;
    if texte.chars().count() > MAX {
        let debut: String = texte.chars().take(MAX).collect();
        format!("{debut}...")
    } else {
        texte.to_string()
    }
}

// ---------------------------------------------------------------------------------------
// Comparaison de XML pour `contient_xml` et `egal_xml`
// ---------------------------------------------------------------------------------------

/// Forme canonique : texte rogné (vide = absent), attributs `message-id` retirés puis triés,
/// enfants canoniques triés par leur sérialisation.
fn canonique(noeud: &NoeudXml) -> NoeudXml {
    let texte = noeud
        .texte
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string);
    let mut attributs: Vec<_> = noeud
        .attributs
        .iter()
        .filter(|a| a.nom != "message-id")
        .cloned()
        .collect();
    attributs.sort_by(|a, b| (&a.espace_noms, &a.nom).cmp(&(&b.espace_noms, &b.nom)));
    let mut enfants: Vec<NoeudXml> = noeud.enfants.iter().map(canonique).collect();
    enfants.sort_by_key(NoeudXml::serialiser);
    NoeudXml {
        espace_noms: noeud.espace_noms.clone(),
        nom: noeud.nom.clone(),
        attributs,
        enfants,
        texte,
    }
}

/// `attendu` est-il inclus comme sous-arbre dans `observe` ? (arbres canoniques)
fn inclus(observe: &NoeudXml, attendu: &NoeudXml) -> bool {
    observe.espace_noms == attendu.espace_noms
        && observe.nom == attendu.nom
        && attendu
            .attributs
            .iter()
            .all(|a| observe.attributs.contains(a))
        && (attendu.texte.is_none() || attendu.texte == observe.texte)
        && attendu
            .enfants
            .iter()
            .all(|e| observe.enfants.iter().any(|o| inclus(o, e)))
}

/// Enveloppe les nœuds observés dans un `<data>` de même espace de noms que l'attendu.
fn envelopper(observes: &[NoeudXml], attendu: &NoeudXml) -> NoeudXml {
    NoeudXml {
        espace_noms: attendu.espace_noms.clone(),
        nom: "data".to_string(),
        attributs: Vec::new(),
        enfants: observes.to_vec(),
        texte: None,
    }
}

fn contient_xml(observes: &[NoeudXml], attendu: &NoeudXml) -> bool {
    let attendu = canonique(attendu);
    if attendu.nom == "data" {
        inclus(&canonique(&envelopper(observes, &attendu)), &attendu)
    } else {
        observes.iter().any(|o| inclus(&canonique(o), &attendu))
    }
}

fn egal_xml(observes: &[NoeudXml], attendu: &NoeudXml) -> bool {
    let attendu = canonique(attendu);
    if attendu.nom == "data" {
        canonique(&envelopper(observes, &attendu)) == attendu
    } else {
        observes.len() == 1 && canonique(&observes[0]) == attendu
    }
}

fn serialiser_noeuds(noeuds: &[NoeudXml]) -> String {
    noeuds.iter().map(NoeudXml::serialiser).collect::<String>()
}

/// Retire la déclaration `<?xml ...?>` d'un document.
fn sans_declaration_xml(texte: &str) -> &str {
    let texte = texte.trim_start_matches('\u{feff}').trim();
    if texte.starts_with("<?xml")
        && let Some(fin) = texte.find("?>")
    {
        return texte[fin + 2..].trim();
    }
    texte
}

/// Contenu d'un `<config>` : si le texte est un document `<data>` ou `<config>` de l'espace de
/// noms NETCONF, ce sont ses enfants ; sinon le texte lui-même.
fn contenu_de_config(texte: &str) -> String {
    match NoeudXml::analyser(texte) {
        Ok(racine)
            if (racine.nom == "data" || racine.nom == "config")
                && racine
                    .espace_noms
                    .as_deref()
                    .is_none_or(|ns| ns == NS_NETCONF_BASE) =>
        {
            serialiser_noeuds(&racine.enfants)
        }
        _ => texte.to_string(),
    }
}

// ---------------------------------------------------------------------------------------
// Exécution
// ---------------------------------------------------------------------------------------

/// Issue d'une étape qui n'a pas réussi.
enum Echec {
    /// Une attente n'est pas satisfaite : l'étape est `Echouee`.
    Attente(String),
    /// L'exécution ne peut pas continuer.
    Fatale(ErreurScenario),
}

impl From<ErreurScenario> for Echec {
    fn from(e: ErreurScenario) -> Echec {
        Echec::Fatale(e)
    }
}

fn execution(etape: &Etape, raison: impl Into<String>) -> Echec {
    Echec::Fatale(ErreurScenario::Execution {
        etape: etape.nom.clone(),
        raison: raison.into(),
    })
}

fn attente(raison: impl Into<String>) -> Echec {
    Echec::Attente(raison.into())
}

/// Ce que l'on observe dans une réponse.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Observe {
    /// Le contenu de `<data>`.
    Donnees,
    /// Le contenu de `<rpc-reply>`.
    Reponse,
}

/// Un simulateur lancé par le moteur.
struct SimulateurLance {
    poignee: PoigneeSimulateur,
    utilisateur: String,
    mot_de_passe: String,
}

/// État d'une exécution.
struct Moteur<'a> {
    scenario: &'a Scenario,
    options: &'a OptionsExecution,
    /// Variables visibles : l'environnement, puis `variables` du scénario par-dessus.
    variables: BTreeMap<String, String>,
    secrets: Vec<String>,
    simulateurs: BTreeMap<String, SimulateurLance>,
    sessions: BTreeMap<(String, String), SessionNetconf>,
    journaux_clos: BTreeMap<(String, String), Vec<MessageJournal>>,
    reponses: BTreeMap<String, ReponseRpc>,
}

/// Chaîne hexadécimale imprévisible de `n` blocs de 16 chiffres (identifiants des simulateurs
/// internes ; l'état aléatoire de la bibliothèque standard est initialisé par le système).
fn aleatoire_hex(prefixe: &str, blocs: usize) -> String {
    use std::hash::{BuildHasher, Hasher};
    let heure = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut sortie = String::from(prefixe);
    for i in 0..blocs {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_usize(i);
        h.write_u128(heure);
        h.write_u32(std::process::id());
        sortie.push_str(&format!("{:016x}", h.finish()));
    }
    sortie
}

impl<'a> Moteur<'a> {
    fn nouveau(scenario: &'a Scenario, options: &'a OptionsExecution) -> Moteur<'a> {
        let mut variables = options.environnement.clone();
        variables.extend(scenario.variables.clone());
        let mut secrets: Vec<String> = variables
            .iter()
            .filter(|(nom, valeur)| nom_secret(nom) && !valeur.is_empty())
            .map(|(_, valeur)| valeur.clone())
            .collect();
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        secrets.dedup();
        Moteur {
            scenario,
            options,
            variables,
            secrets,
            simulateurs: BTreeMap::new(),
            sessions: BTreeMap::new(),
            journaux_clos: BTreeMap::new(),
            reponses: BTreeMap::new(),
        }
    }

    fn masquer(&self, texte: &str) -> String {
        masquer_secrets(texte, &self.secrets)
    }

    fn masquer_erreur(&self, erreur: ErreurScenario) -> ErreurScenario {
        match erreur {
            ErreurScenario::Execution { etape, raison } => ErreurScenario::Execution {
                etape,
                raison: self.masquer(&raison),
            },
            ErreurScenario::Ecriture { chemin, raison } => ErreurScenario::Ecriture {
                chemin,
                raison: self.masquer(&raison),
            },
            autre => autre,
        }
    }

    /// Remplace les `${NOM}` d'un texte.
    fn resoudre(&self, texte: &str, etape: &Etape) -> Result<String, Echec> {
        substituer(texte, &|nom| self.variables.get(nom).cloned()).map_err(|e| match e {
            ErreurSubstitution::Manquante(nom) => {
                Echec::Fatale(ErreurScenario::VariableManquante { nom })
            }
            ErreurSubstitution::Syntaxe(raison) => execution(etape, raison),
        })
    }

    fn nombre_u64(&self, valeur: &ValeurOuReference<u64>, etape: &Etape) -> Result<u64, Echec> {
        match valeur {
            ValeurOuReference::Valeur(n) => Ok(*n),
            ValeurOuReference::Reference(r) => {
                let texte = self.resoudre(r, etape)?;
                texte.trim().parse::<u64>().map_err(|_| {
                    execution(
                        etape,
                        format!("valeur « {texte} » non convertible en nombre de secondes"),
                    )
                })
            }
        }
    }

    fn nombre_u16(&self, valeur: &ValeurOuReference<u16>, etape: &Etape) -> Result<u16, Echec> {
        match valeur {
            ValeurOuReference::Valeur(n) => Ok(*n),
            ValeurOuReference::Reference(r) => {
                let texte = self.resoudre(r, etape)?;
                texte.trim().parse::<u16>().map_err(|_| {
                    execution(
                        etape,
                        format!("valeur « {texte} » non convertible en numéro de port"),
                    )
                })
            }
        }
    }

    /// Joue le scénario.
    async fn derouler(&mut self) -> Result<RapportScenario, ErreurScenario> {
        let mut resultats: Vec<ResultatEtape> = Vec::new();
        let mut echec = false;
        for etape in &self.scenario.etapes {
            if echec {
                resultats.push(ResultatEtape {
                    nom: etape.nom.clone(),
                    statut: StatutEtape::NonExecutee,
                    duree_ms: 0,
                });
                continue;
            }
            let debut = Instant::now();
            let issue = self.jouer_etape(etape).await;
            let duree_ms = u64::try_from(debut.elapsed().as_millis()).unwrap_or(u64::MAX);
            let statut = match issue {
                Ok(()) => StatutEtape::Reussie,
                Err(Echec::Attente(raison)) => {
                    echec = true;
                    StatutEtape::Echouee(self.masquer(&raison))
                }
                Err(Echec::Fatale(erreur)) => return Err(self.masquer_erreur(erreur)),
            };
            resultats.push(ResultatEtape {
                nom: etape.nom.clone(),
                statut,
                duree_ms,
            });
        }
        Ok(RapportScenario {
            nom: self.scenario.nom.clone(),
            reussi: !echec,
            etapes: resultats,
        })
    }

    /// Ferme les sessions puis arrête les simulateurs, quoi qu'il se soit passé.
    async fn nettoyer(&mut self) {
        for (_, session) in std::mem::take(&mut self.sessions) {
            let _ = tokio::time::timeout(Duration::from_secs(5), session.close_session()).await;
        }
        for (_, simulateur) in std::mem::take(&mut self.simulateurs) {
            simulateur.poignee.arreter().await;
        }
    }

    async fn jouer_etape(&mut self, etape: &'a Etape) -> Result<(), Echec> {
        let Some(delai) = &etape.delai_s else {
            return self.action(etape).await;
        };
        let secondes = self.nombre_u64(delai, etape)?;
        match tokio::time::timeout(Duration::from_secs(secondes), self.action(etape)).await {
            Ok(issue) => issue,
            Err(_) => Err(execution(etape, format!("délai de {secondes} s dépassé"))),
        }
    }

    fn nom_cible<'e>(&self, etape: &'e Etape) -> Result<&'e str, Echec> {
        etape
            .cible
            .as_deref()
            .ok_or_else(|| execution(etape, "l'étape n'a pas de cible"))
    }

    fn session_mut(&mut self, etape: &Etape) -> Result<&mut SessionNetconf, Echec> {
        let cle = (self.nom_cible(etape)?.to_string(), etape.session.clone());
        self.sessions.get_mut(&cle).ok_or_else(|| {
            execution(
                etape,
                format!("la session « {} » n'est pas ouverte", etape.session),
            )
        })
    }

    async fn action(&mut self, etape: &Etape) -> Result<(), Echec> {
        match &etape.action {
            Action::Connecter => self.connecter(etape).await,
            Action::Rpc { contenu } => {
                let xml = self.contenu_xml(contenu, etape)?;
                let reponse = self.session_mut(etape)?.rpc(&xml).await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::GetConfig { source, filtre } => {
                let filtre = self.filtre(filtre.as_ref(), etape)?;
                let reponse = self
                    .session_mut(etape)?
                    .get_config(*source, filtre.as_deref())
                    .await;
                self.apres_reponse(etape, reponse, Observe::Donnees)
            }
            Action::EditConfig {
                cible,
                config,
                operation_defaut,
                option_erreur,
            } => {
                let texte = self.contenu_config(config, etape)?;
                let options = OptionsEdition {
                    operation_defaut: *operation_defaut,
                    option_erreur: *option_erreur,
                };
                let reponse = self
                    .session_mut(etape)?
                    .edit_config(*cible, &texte, options)
                    .await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::CopyConfig { cible, source } => {
                let texte = self.source_copie(source, etape)?;
                let reponse = self.session_mut(etape)?.copy_config(*cible, &texte).await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::DeleteConfig { datastore } => {
                let reponse = self.session_mut(etape)?.delete_config(*datastore).await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::Lock { datastore } => {
                let reponse = self.session_mut(etape)?.lock(*datastore).await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::Unlock { datastore } => {
                let reponse = self.session_mut(etape)?.unlock(*datastore).await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::Get { filtre } => {
                let filtre = self.filtre(filtre.as_ref(), etape)?;
                let reponse = self.session_mut(etape)?.get(filtre.as_deref()).await;
                self.apres_reponse(etape, reponse, Observe::Donnees)
            }
            Action::Commit => {
                let reponse = self.session_mut(etape)?.commit().await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::DiscardChanges => {
                let reponse = self.session_mut(etape)?.discard_changes().await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::KillSession { session_de } => {
                let cle = (self.nom_cible(etape)?.to_string(), session_de.clone());
                let id = self
                    .sessions
                    .get(&cle)
                    .map(SessionNetconf::id_session)
                    .ok_or_else(|| {
                        execution(
                            etape,
                            format!("la session « {session_de} » n'est pas ouverte"),
                        )
                    })?;
                let reponse = self.session_mut(etape)?.kill_session(id).await;
                self.apres_reponse(etape, reponse, Observe::Reponse)
            }
            Action::CloseSession => self.fermer_session(etape).await,
            Action::Capturer { contenu, vers } => self.capturer(etape, contenu, vers).await,
            Action::Comparer {
                a,
                b,
                aspects,
                regles,
            } => self.comparer(etape, a, b, aspects, regles.as_deref()),
            Action::Attendre { secondes } => {
                let secondes = self.nombre_u64(secondes, etape)?;
                tokio::time::sleep(Duration::from_secs(secondes)).await;
                Ok(())
            }
            Action::Programme { nom, arguments } => self.programme(etape, nom, arguments).await,
        }
    }

    // --- entrées XML --------------------------------------------------------------------

    /// Lit un fichier du scénario ou de la capture.
    fn lire_fichier(&self, chemin: &str, etape: &Etape) -> Result<(String, bool), Echec> {
        let chemin = self.resoudre(chemin, etape)?;
        let (complet, capture) = match chemin.strip_prefix(PREFIXE_CAPTURE) {
            Some(reste) => {
                if !chemin_relatif_sur(reste) {
                    return Err(execution(
                        etape,
                        format!("chemin de capture « {reste} » refusé"),
                    ));
                }
                (self.options.dossier_captures.join(reste), true)
            }
            None => (self.scenario.dossier.join(&chemin), false),
        };
        let texte = std::fs::read_to_string(&complet).map_err(|e| {
            execution(
                etape,
                format!("lecture de {} impossible : {e}", complet.display()),
            )
        })?;
        Ok((texte, capture))
    }

    /// Texte XML d'une source ; `(texte, vient_d_un_fichier)`.
    fn charger_xml(&self, source: &SourceXml, etape: &Etape) -> Result<(String, bool), Echec> {
        match source {
            SourceXml::Xml(xml) => Ok((self.resoudre(xml, etape)?, false)),
            SourceXml::Fichier(chemin) => {
                let (texte, capture) = self.lire_fichier(chemin, etape)?;
                // une capture est lue telle quelle ; un fichier du scénario peut avoir des variables
                let texte = if capture {
                    texte
                } else {
                    self.resoudre(&texte, etape)?
                };
                Ok((sans_declaration_xml(&texte).to_string(), true))
            }
        }
    }

    fn contenu_xml(&self, source: &SourceXml, etape: &Etape) -> Result<String, Echec> {
        Ok(self.charger_xml(source, etape)?.0)
    }

    fn filtre(&self, filtre: Option<&SourceXml>, etape: &Etape) -> Result<Option<String>, Echec> {
        filtre.map(|f| self.contenu_xml(f, etape)).transpose()
    }

    /// Contenu de `<config>` d'un `edit-config`.
    fn contenu_config(&self, source: &SourceXml, etape: &Etape) -> Result<String, Echec> {
        let (texte, fichier) = self.charger_xml(source, etape)?;
        Ok(if fichier {
            contenu_de_config(&texte)
        } else {
            texte
        })
    }

    /// Contenu de `<source>` d'un `copy-config`.
    fn source_copie(&self, source: &SourceXml, etape: &Etape) -> Result<String, Echec> {
        let (texte, fichier) = self.charger_xml(source, etape)?;
        if !fichier {
            return Ok(texte);
        }
        Ok(match NoeudXml::analyser(&texte) {
            Ok(racine)
                if (racine.nom == "data" || racine.nom == "config")
                    && racine
                        .espace_noms
                        .as_deref()
                        .is_none_or(|ns| ns == NS_NETCONF_BASE) =>
            {
                format!("<config>{}</config>", serialiser_noeuds(&racine.enfants))
            }
            _ => texte,
        })
    }

    fn xml_attendu(
        &self,
        source: &SourceXml,
        champ: &str,
        etape: &Etape,
    ) -> Result<NoeudXml, Echec> {
        let (texte, _) = self.charger_xml(source, etape)?;
        NoeudXml::analyser(&texte)
            .map_err(|e| execution(etape, format!("{champ} : XML attendu invalide ({e})")))
    }

    // --- connexion ----------------------------------------------------------------------

    async fn connecter(&mut self, etape: &Etape) -> Result<(), Echec> {
        let nom_cible = self.nom_cible(etape)?.to_string();
        let cible = self
            .scenario
            .cibles
            .get(&nom_cible)
            .ok_or_else(|| execution(etape, format!("cible « {nom_cible} » inconnue")))?;
        let parametres = match cible {
            Cible::Netconf(c) => self.parametres_netconf(c, etape)?,
            Cible::Simulateur(c) => {
                self.assurer_simulateur(&nom_cible, c, etape).await?;
                self.parametres_simulateur(&nom_cible, etape)?
            }
        };
        let echec_attendu = etape.attendu.as_ref().is_some_and(|a| a.echec_connexion);
        match ClientNetconf::connecter(parametres).await {
            Ok(session) => {
                if echec_attendu {
                    let _ = session.close_session().await;
                    return Err(attente(
                        "la connexion a réussi alors qu'un échec était attendu (echec_connexion)",
                    ));
                }
                let cle = (nom_cible, etape.session.clone());
                if let Some(ancienne) = self.sessions.insert(cle, session) {
                    let _ = ancienne.close_session().await;
                }
                self.verifier_capacites(etape)
            }
            Err(_) if echec_attendu => Ok(()),
            Err(e) => Err(execution(etape, e.to_string())),
        }
    }

    fn parametres_netconf(
        &self,
        c: &CibleNetconf,
        etape: &Etape,
    ) -> Result<ParametresConnexion, Echec> {
        let delai_s = match &c.delai_s {
            Some(d) => self.nombre_u64(d, etape)?,
            None => DELAI_DEFAUT_S,
        };
        let cle_hote = match &c.empreinte {
            Some(e) => PolitiqueCleHote::Empreinte(self.resoudre(e, etape)?),
            None => PolitiqueCleHote::AccepterTout,
        };
        Ok(ParametresConnexion {
            hote: self.resoudre(&c.hote, etape)?,
            port: self.nombre_u16(&c.port, etape)?,
            utilisateur: self.resoudre(&c.utilisateur, etape)?,
            secret: Secret::MotDePasse(self.resoudre(&c.mot_de_passe, etape)?),
            cle_hote,
            delai: Duration::from_secs(delai_s),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        })
    }

    fn parametres_simulateur(
        &self,
        nom: &str,
        etape: &Etape,
    ) -> Result<ParametresConnexion, Echec> {
        let sim = self
            .simulateurs
            .get(nom)
            .ok_or_else(|| execution(etape, format!("simulateur « {nom} » non lancé")))?;
        Ok(ParametresConnexion {
            hote: "127.0.0.1".to_string(),
            port: sim.poignee.adresse().port(),
            utilisateur: sim.utilisateur.clone(),
            secret: Secret::MotDePasse(sim.mot_de_passe.clone()),
            cle_hote: PolitiqueCleHote::Empreinte(sim.poignee.empreinte_cle_hote()),
            delai: Duration::from_secs(DELAI_DEFAUT_S),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        })
    }

    /// Lance le simulateur d'une cible `simulateur` s'il ne l'est pas déjà.
    async fn assurer_simulateur(
        &mut self,
        nom: &str,
        cible: &CibleSimulateur,
        etape: &Etape,
    ) -> Result<(), Echec> {
        if self.simulateurs.contains_key(nom) {
            return Ok(());
        }
        let utilisateur = aleatoire_hex("u", 2);
        let mot_de_passe = aleatoire_hex("m", 3);
        let mut config = ConfigSimulateur::nouvelle(
            nom,
            Authentification::MotDePasse {
                utilisateur: utilisateur.clone(),
                mot_de_passe: mot_de_passe.clone(),
            },
        );
        config.capacites_supplementaires = cible.capacites.clone();
        if let Some(chemin) = &cible.config_initiale {
            let texte = self.lire_du_scenario(chemin, etape)?;
            let racine = NoeudXml::analyser(&texte).map_err(|e| {
                execution(
                    etape,
                    format!("config_initiale « {chemin} » invalide : {e}"),
                )
            })?;
            config.config_initiale = Some(Arc::new(racine));
        }
        if let Some(chemin) = &cible.schema {
            let texte = self.lire_du_scenario(chemin, etape)?;
            config.schema = SchemaLeger::depuis_yaml(&texte)
                .map_err(|e| execution(etape, format!("schema « {chemin} » invalide : {e}")))?;
        }
        if let Some(chemin) = &cible.comportements {
            let texte = self.lire_du_scenario(chemin, etape)?;
            config.comportements = Comportements::depuis_yaml(&texte).map_err(|e| {
                execution(etape, format!("comportements « {chemin} » invalides : {e}"))
            })?;
        }
        let poignee = Simulateur::demarrer(config)
            .await
            .map_err(|e| execution(etape, format!("démarrage du simulateur « {nom} » : {e}")))?;
        self.simulateurs.insert(
            nom.to_string(),
            SimulateurLance {
                poignee,
                utilisateur,
                mot_de_passe,
            },
        );
        Ok(())
    }

    fn lire_du_scenario(&self, chemin: &str, etape: &Etape) -> Result<String, Echec> {
        let chemin = self.resoudre(chemin, etape)?;
        let complet = self.scenario.dossier.join(&chemin);
        std::fs::read_to_string(&complet).map_err(|e| {
            execution(
                etape,
                format!("lecture de {} impossible : {e}", complet.display()),
            )
        })
    }

    fn verifier_capacites(&self, etape: &Etape) -> Result<(), Echec> {
        let Some(attendu) = &etape.attendu else {
            return Ok(());
        };
        if attendu.capacites_contiennent.is_empty() {
            return Ok(());
        }
        let cle = (self.nom_cible(etape)?.to_string(), etape.session.clone());
        let session = self.sessions.get(&cle).ok_or_else(|| {
            execution(
                etape,
                format!("la session « {} » n'est pas ouverte", etape.session),
            )
        })?;
        for capacite in &attendu.capacites_contiennent {
            let capacite = self.resoudre(capacite, etape)?;
            if !session.capacites_serveur().contains(&capacite) {
                return Err(attente(format!(
                    "capacité « {capacite} » absente des capacités du serveur"
                )));
            }
        }
        Ok(())
    }

    // --- réponses -----------------------------------------------------------------------

    /// Range la réponse d'un RPC, écrit la capture automatique et contrôle les attentes.
    fn apres_reponse(
        &mut self,
        etape: &Etape,
        reponse: Result<ReponseRpc, ErreurClient>,
        observe: Observe,
    ) -> Result<(), Echec> {
        let reponse = reponse.map_err(|e| execution(etape, e.to_string()))?;
        self.reponses.insert(etape.nom.clone(), reponse.clone());
        if let Some(chemin) = &etape.capturer_sous {
            let contenu = match &reponse.donnees {
                Some(donnees) => donnees.serialiser_indente(),
                None => match NoeudXml::analyser(&reponse.brut) {
                    Ok(racine) => racine.serialiser_indente(),
                    Err(_) => reponse.brut.clone(),
                },
            };
            self.ecrire_capture(etape, chemin, &contenu)?;
        }
        self.verifier_reponse(etape, &reponse, observe)?;
        self.verifier_capacites(etape)
    }

    fn verifier_reponse(
        &self,
        etape: &Etape,
        reponse: &ReponseRpc,
        observe: Observe,
    ) -> Result<(), Echec> {
        let attendu = etape.attendu.as_ref();
        let sans_attente_d_erreur = attendu.is_none_or(|a| !a.ok && a.erreur.is_none());
        if sans_attente_d_erreur && !reponse.ok {
            return Err(attente(format!(
                "réponse en erreur non attendue : {}",
                resume_erreurs(&reponse.erreurs)
            )));
        }
        let Some(attendu) = attendu else {
            return Ok(());
        };
        if attendu.ok && !reponse.ok {
            return Err(attente(format!(
                "attendu ok, mais le serveur répond par une erreur : {}",
                resume_erreurs(&reponse.erreurs)
            )));
        }
        if let Some(erreur) = &attendu.erreur {
            let trouvee = reponse
                .erreurs
                .iter()
                .any(|e| e.type_erreur == erreur.type_erreur && e.tag == erreur.tag);
            if !trouvee {
                return Err(attente(format!(
                    "attendu erreur {:?}/{}, obtenu : {}",
                    erreur.type_erreur,
                    erreur.tag.comme_texte(),
                    if reponse.erreurs.is_empty() {
                        "aucune erreur".to_string()
                    } else {
                        resume_erreurs(&reponse.erreurs)
                    }
                )));
            }
        }
        if attendu.contient_xml.is_some() || attendu.egal_xml.is_some() {
            let observes = observer(reponse, observe);
            if let Some(source) = &attendu.contient_xml {
                let attendu_xml = self.xml_attendu(source, "contient_xml", etape)?;
                if !contient_xml(&observes, &attendu_xml) {
                    return Err(attente(format!(
                        "contient_xml non satisfait : attendu {} ; observé {}",
                        tronquer(&attendu_xml.serialiser()),
                        tronquer(&serialiser_noeuds(&observes))
                    )));
                }
            }
            if let Some(source) = &attendu.egal_xml {
                let attendu_xml = self.xml_attendu(source, "egal_xml", etape)?;
                if !egal_xml(&observes, &attendu_xml) {
                    return Err(attente(format!(
                        "egal_xml non satisfait : attendu {} ; observé {}",
                        tronquer(&attendu_xml.serialiser()),
                        tronquer(&serialiser_noeuds(&observes))
                    )));
                }
            }
        }
        Ok(())
    }

    async fn fermer_session(&mut self, etape: &Etape) -> Result<(), Echec> {
        let cle = (self.nom_cible(etape)?.to_string(), etape.session.clone());
        let session = self.sessions.remove(&cle).ok_or_else(|| {
            execution(
                etape,
                format!("la session « {} » n'est pas ouverte", etape.session),
            )
        })?;
        self.journaux_clos.insert(cle, session.journal());
        let reponse = session.close_session().await;
        self.apres_reponse(etape, reponse, Observe::Reponse)
    }

    // --- captures -----------------------------------------------------------------------

    fn ecrire_capture(&self, etape: &Etape, vers: &str, contenu: &str) -> Result<(), Echec> {
        let vers = self.resoudre(vers, etape)?;
        if !chemin_relatif_sur(&vers) {
            return Err(execution(
                etape,
                format!("chemin de capture « {vers} » hors du dossier de captures"),
            ));
        }
        let complet = self.options.dossier_captures.join(&vers);
        if let Some(parent) = complet.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ErreurScenario::Ecriture {
                chemin: parent.to_path_buf(),
                raison: e.to_string(),
            })?;
        }
        std::fs::write(&complet, contenu).map_err(|e| ErreurScenario::Ecriture {
            chemin: complet.clone(),
            raison: e.to_string(),
        })?;
        Ok(())
    }

    async fn capturer(
        &mut self,
        etape: &Etape,
        contenu: &CaptureDemandee,
        vers: &str,
    ) -> Result<(), Echec> {
        let ecrit = match contenu {
            CaptureDemandee::Config { datastore, filtre } => {
                let filtre = self.filtre(filtre.as_ref(), etape)?;
                let reponse = self
                    .session_mut(etape)?
                    .get_config(*datastore, filtre.as_deref())
                    .await
                    .map_err(|e| execution(etape, e.to_string()))?;
                match reponse.donnees {
                    Some(donnees) if reponse.ok => donnees.serialiser_indente(),
                    _ => {
                        return Err(attente(format!(
                            "capture de la configuration impossible : {}",
                            resume_erreurs(&reponse.erreurs)
                        )));
                    }
                }
            }
            CaptureDemandee::Reponse {
                etape: ciblee,
                selecteur,
                texte_xml,
            } => {
                let reponse = self.reponses.get(ciblee).ok_or_else(|| {
                    attente(format!(
                        "aucune réponse enregistrée pour l'étape « {ciblee} »"
                    ))
                })?;
                let racine = NoeudXml::analyser(&reponse.brut)
                    .map_err(|e| execution(etape, format!("réponse illisible : {e}")))?;
                self.extraire_reponse(etape, &racine, selecteur.as_deref(), *texte_xml)?
            }
            CaptureDemandee::Journal => {
                let cle = (self.nom_cible(etape)?.to_string(), etape.session.clone());
                let journal = match self.sessions.get(&cle) {
                    Some(session) => session.journal(),
                    None => self.journaux_clos.get(&cle).cloned().ok_or_else(|| {
                        execution(
                            etape,
                            format!("la session « {} » n'a jamais été ouverte", etape.session),
                        )
                    })?,
                };
                journal_vers_yaml(&vue_equipement(journal))
            }
        };
        self.ecrire_capture(etape, vers, &ecrit)?;
        Ok(())
    }

    fn extraire_reponse(
        &self,
        etape: &Etape,
        racine: &NoeudXml,
        selecteur: Option<&str>,
        texte_xml: bool,
    ) -> Result<String, Echec> {
        let Some(selecteur) = selecteur else {
            return Ok(racine.serialiser_indente());
        };
        let selecteur = self.resoudre(selecteur, etape)?;
        let analyse = Selecteur::analyser(&selecteur)
            .map_err(|e| execution(etape, format!("selecteur « {selecteur} » invalide : {e}")))?;
        let choisis = analyse.selectionner(racine);
        if choisis.is_empty() {
            return Err(attente(format!(
                "le sélecteur « {selecteur} » ne désigne rien"
            )));
        }
        if texte_xml {
            let texte = choisis[0].texte.as_deref().unwrap_or_default();
            let noeud = NoeudXml::analyser(texte).map_err(|e| {
                attente(format!(
                    "le texte du nœud « {selecteur} » n'est pas du XML : {e}"
                ))
            })?;
            return Ok(noeud.serialiser_indente());
        }
        Ok(choisis
            .iter()
            .map(|n| n.texte.clone().unwrap_or_else(|| n.serialiser_indente()))
            .collect::<Vec<String>>()
            .join("\n"))
    }

    fn comparer(
        &self,
        etape: &Etape,
        a: &str,
        b: &str,
        aspects: &[Aspect],
        regles: Option<&str>,
    ) -> Result<(), Echec> {
        let charger = |dossier: &str| -> Result<Capture, Echec> {
            let dossier = self.resoudre(dossier, etape)?;
            let relatif = dossier.strip_prefix(PREFIXE_CAPTURE).unwrap_or(&dossier);
            if !chemin_relatif_sur(relatif) {
                return Err(execution(
                    etape,
                    format!("dossier de capture « {relatif} » refusé"),
                ));
            }
            Capture::charger(&self.options.dossier_captures.join(relatif))
                .map_err(|e| execution(etape, e.to_string()))
        };
        let capture_a = charger(a)?;
        let capture_b = charger(b)?;
        let regles = match regles {
            Some(chemin) => {
                let (texte, _) = self.lire_fichier(chemin, etape)?;
                ReglesComparaison::depuis_yaml(&texte)
                    .map_err(|e| execution(etape, e.to_string()))?
            }
            None => ReglesComparaison::default(),
        };
        let rapport = comparer_captures(&capture_a, &capture_b, &regles, aspects);
        let identique_attendu = etape
            .attendu
            .as_ref()
            .and_then(|attendu| attendu.identique)
            .unwrap_or(true);
        if rapport.est_identique() == identique_attendu {
            return Ok(());
        }
        Err(attente(if identique_attendu {
            format!("captures différentes : {}", tronquer(&rapport.texte()))
        } else {
            "captures identiques alors que des différences étaient attendues (identique: false)"
                .to_string()
        }))
    }

    // --- programmes ---------------------------------------------------------------------

    async fn programme(
        &mut self,
        etape: &Etape,
        nom: &str,
        arguments: &[String],
    ) -> Result<(), Echec> {
        let nom = self.resoudre(nom, etape)?;
        if !programme_autorise(&nom) {
            return Err(execution(
                etape,
                format!("programme « {nom} » refusé : seuls les binaires nos-* sont permis"),
            ));
        }
        let dossier = match &self.options.dossier_binaires {
            Some(dossier) => dossier.clone(),
            None => std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf))
                .ok_or_else(|| execution(etape, "dossier des binaires introuvable"))?,
        };
        let chemin = [dossier.join(&nom), dossier.join(format!("{nom}.exe"))]
            .into_iter()
            .find(|c| c.is_file())
            .ok_or_else(|| {
                execution(
                    etape,
                    format!("binaire « {nom} » introuvable dans {}", dossier.display()),
                )
            })?;
        let mut arguments_resolus = Vec::new();
        for argument in arguments {
            arguments_resolus.push(self.resoudre(argument, etape)?);
        }
        // environnement minimal : PATH et HOME, puis les variables des options et du scénario
        let mut environnement: BTreeMap<String, String> = BTreeMap::new();
        environnement.insert(
            "PATH".to_string(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string()),
        );
        environnement.insert(
            "HOME".to_string(),
            std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()),
        );
        environnement.extend(self.options.environnement.clone());
        environnement.extend(self.scenario.variables.clone());
        let mut commande = tokio::process::Command::new(&chemin);
        commande
            .args(&arguments_resolus)
            .env_clear()
            .envs(&environnement)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let sortie = tokio::time::timeout(Duration::from_secs(300), commande.output())
            .await
            .map_err(|_| {
                execution(
                    etape,
                    format!("le programme « {nom} » n'a pas fini en 300 s"),
                )
            })?
            .map_err(|e| execution(etape, format!("lancement de « {nom} » impossible : {e}")))?;
        let mut texte = String::from_utf8_lossy(&sortie.stdout).into_owned();
        texte.push_str(&String::from_utf8_lossy(&sortie.stderr));
        let code = sortie.status.code().unwrap_or(-1);
        let attendu = etape.attendu.as_ref();
        let code_attendu = attendu.and_then(|a| a.code_sortie).unwrap_or(0);
        if code != code_attendu {
            return Err(attente(format!(
                "code de sortie {code} au lieu de {code_attendu} pour « {nom} » : {}",
                tronquer(&texte)
            )));
        }
        if let Some(attendu) = attendu {
            for fragment in &attendu.sortie_contient {
                let fragment = self.resoudre(fragment, etape)?;
                if !texte.contains(&fragment) {
                    return Err(attente(format!(
                        "sortie_contient : « {fragment} » absent de la sortie de « {nom} » : {}",
                        tronquer(&texte)
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Le contenu observé dans une réponse (voir [`Attendu`]).
fn observer(reponse: &ReponseRpc, observe: Observe) -> Vec<NoeudXml> {
    match observe {
        Observe::Donnees => reponse
            .donnees
            .as_ref()
            .map(|d| d.enfants.clone())
            .unwrap_or_default(),
        Observe::Reponse => NoeudXml::analyser(&reponse.brut)
            .map(|r| r.enfants)
            .unwrap_or_default(),
    }
}

fn resume_erreurs(erreurs: &[ErreurRpc]) -> String {
    if erreurs.is_empty() {
        return "aucune rpc-error".to_string();
    }
    erreurs
        .iter()
        .map(|e| {
            format!(
                "{:?}/{}{}",
                e.type_erreur,
                e.tag.comme_texte(),
                e.message
                    .as_deref()
                    .map(|m| format!(" ({m})"))
                    .unwrap_or_default()
            )
        })
        .collect::<Vec<String>>()
        .join(", ")
}

/// Le journal du client est en vue client ; le format de capture est en vue équipement.
fn vue_equipement(journal: Vec<MessageJournal>) -> Vec<MessageJournal> {
    journal
        .into_iter()
        .map(|mut message| {
            message.sens = match message.sens {
                Sens::Recu => Sens::Envoye,
                Sens::Envoye => Sens::Recu,
            };
            message
        })
        .collect()
}

// ---------------------------------------------------------------------------------------
// Rapport
// ---------------------------------------------------------------------------------------

#[derive(Serialize)]
struct RapportSerie<'a> {
    nom: &'a str,
    reussi: bool,
    etapes: Vec<EtapeSerie<'a>>,
}

#[derive(Serialize)]
struct EtapeSerie<'a> {
    nom: &'a str,
    statut: &'static str,
    duree_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
}

fn rapport_en_yaml(rapport: &RapportScenario) -> String {
    let etapes = rapport
        .etapes
        .iter()
        .map(|e| {
            let (statut, message) = match &e.statut {
                StatutEtape::Reussie => ("reussie", None),
                StatutEtape::Echouee(m) => ("echouee", Some(m.as_str())),
                StatutEtape::NonExecutee => ("non_executee", None),
            };
            EtapeSerie {
                nom: &e.nom,
                statut,
                duree_ms: e.duree_ms,
                message,
            }
        })
        .collect();
    let serie = RapportSerie {
        nom: &rapport.nom,
        reussi: rapport.reussi,
        etapes,
    };
    yaml_serde::to_string(&serie).unwrap_or_default()
}

fn code_de(resultat: &Result<RapportScenario, ErreurScenario>) -> i32 {
    match resultat {
        Ok(rapport) if rapport.reussi => 0,
        Ok(_) => 1,
        Err(
            ErreurScenario::Lecture { .. }
            | ErreurScenario::Yaml { .. }
            | ErreurScenario::Invalide { .. },
        ) => 2,
        Err(
            ErreurScenario::VariableManquante { .. }
            | ErreurScenario::Execution { .. }
            | ErreurScenario::Ecriture { .. },
        ) => 3,
    }
}

/// Ajoute le chemin du fichier à une erreur d'analyse.
fn avec_chemin(erreur: ErreurScenario, fichier: &Path) -> ErreurScenario {
    match erreur {
        ErreurScenario::Yaml {
            chemin: None,
            message,
        } => ErreurScenario::Yaml {
            chemin: Some(fichier.to_path_buf()),
            message,
        },
        ErreurScenario::Invalide {
            chemin: None,
            problemes,
        } => ErreurScenario::Invalide {
            chemin: Some(fichier.to_path_buf()),
            problemes: problemes
                .into_iter()
                .map(|p| Probleme {
                    chemin: Some(fichier.to_path_buf()),
                    ..p
                })
                .collect(),
        },
        autre => autre,
    }
}
