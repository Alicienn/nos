//! Format et moteur de scénarios de bout en bout.
//!
//! Contrat de WP017 (moteur) et WP018 (action `compare`).
//!
//! Un scénario est un fichier YAML (clés fixées) :
//!
//! - `version: 1`, `name` (`[a-z0-9_]+`), `description`, `requirements` (liste non vide
//!   d'identifiants précis), `bench` (`true` si le scénario a besoin du banc Containerlab),
//!   `variables` (valeurs non secrètes), `targets`, `steps` ;
//! - cible `type: netconf` : `host`, `port`, `user`, `password` (obligatoirement
//!   une référence `${VAR}` lue dans l'environnement), `fingerprint`, `timeout_s` ;
//! - cible `type: simulator` : `config_initial`, `schema`, `capabilities`, `behaviors`
//!   (chemins relatifs au fichier de scénario) ;
//! - étape : `name` (unique), `target` (obligatoire pour les actions réseau seulement),
//!   `session` (défaut `principal`), une seule clé d'action, `expected`, `capture_sub`,
//!   `timeout_s`.
//!
//! `${NAME}` est remplacé par `variables`, puis par l'environnement. Les nombres (`port`,
//! `timeout_s`, `seconds`) peuvent être une référence `${VAR}` ([`ValueOrReference`]),
//! résolue à l'exécution. Partout où un fichier est attendu, un chemin qui commence par
//! `capture:` est lu dans le dossier de captures.
//!
//! # Qui contrôle quoi
//!
//! - [`Scenario::parse`] / [`Scenario::do_load`] : contrôles **structurels** (YAML,
//!   `version != 1`, `name` mal formé, `requirements` vide, étape sans clé d'action, avec
//!   plusieurs clés d'action ou avec une action inconnue, cible d'un type inconnu). Un
//!   échec est `Err(ScenarioError::Invalid { problems })`.
//! - [`Scenario::verify`] : contrôles **sémantiques** sur un scénario déjà valide, sans
//!   réseau ni environnement.

mod cli_ssh;
mod jsonrpc;
mod restconf;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use thiserror::Error;
use yaml_serde::{Mapping, Value};

mod gnmi;
mod kit;

use crate::client_netconf::{
    ClientNetconf, ClientError, OptionsEdition, ConnectionParameters, HostKeyPolicy, RpcResponse,
    Secret, SessionNetconf,
};
use crate::comparison::{Aspect, Capture, ComparisonRules, compare_captures};
use crate::sim_behaviors::Behaviors;
use crate::sim_netconf::{
    Authentication, ConfigSimulator, LogMessage, SimulatorHandle, Direction, Simulator,
    VersionBase, log_to_yaml,
};
use crate::sim_store::{
    Datastore, RpcError, NS_NETCONF_BASE, NodeXml, OperationDefault, ErrorOption, LightSchema,
    Selector, TagError, ErrorType,
};
use serde_json::Value as JsonValue;

/// Valeur littérale, ou référence `${VAR}` résolue à l'exécution (variables du scénario,
/// puis environnement ; sinon [`ScenarioError::MissingVariable`]).
///
/// En YAML : `port: 830` (valeur) ou `port: "${PORT_NSO}"` (référence).
///
/// `Scenario::verify` contrôle que chaque référence a exactement le motif `${NAME}`
/// (`NAME` en `[A-Za-z_][A-Za-z0-9_]*`). Si la valeur résolue à l'exécution ne se convertit
/// pas dans le type attendu (port « abc », délai négatif...), `execute` renvoie
/// [`ScenarioError::Execution`] (nom de l'étape et valeur fautive dans `reason`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueOrReference<T> {
    /// Valeur littérale.
    DataValue(T),
    /// Référence : le texte `${VAR}` tel qu'écrit.
    Reference(String),
}

/// Cible `type: netconf` : un cible externe ou un simulateur déjà lancé.
#[derive(Clone, PartialEq, Eq)]
pub struct NetconfTarget {
    /// Hôte (peut être une référence `${VAR}`).
    pub host: String,
    /// Port, ou référence `${VAR}`.
    pub port: ValueOrReference<u16>,
    /// Nom d'utilisateur (peut être une référence `${VAR}`).
    pub user: String,
    /// Référence `${VAR}` du mot de passe ; un littéral est invalide (`verify`).
    pub password: String,
    /// Empreinte attendue de la clé d'hôte (`SHA256:...`) ; `None` : tout accepter.
    pub fingerprint: Option<String>,
    /// Délai maximal, en secondes (`None` : 30).
    pub timeout_s: Option<ValueOrReference<u64>>,
}

/// Cible `type: simulator` : un simulateur lancé dans le processus par le moteur, avec des
/// identifiants aléatoires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatorTarget {
    /// Fichier XML de la configuration initiale (élément `<data>`), relatif au scénario.
    pub config_initial: Option<String>,
    /// Fichier YAML du schéma léger, relatif au scénario.
    pub schema: Option<String>,
    /// Capacités supplémentaires annoncées.
    pub capabilities: Vec<String>,
    /// Fichier YAML des comportements, relatif au scénario.
    pub behaviors: Option<String>,
}

/// Cible HTTPS RESTCONF ou JSON-RPC, avec TLS vérifié et secret masqué en `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpTarget {
    /// Hôte du serveur.
    pub host: String,
    /// Port HTTPS.
    pub port: ValueOrReference<u16>,
    /// Utilisateur HTTP Basic.
    pub user: String,
    /// Mot de passe (référence `${VAR}` en scénario).
    pub password: String,
    /// Autorité PEM ou empreinte SHA256 épinglée.
    pub authority: Option<String>,
    /// Empreinte SHA256 épinglée du certificat.
    pub fingerprint: Option<String>,
}

/// Cible SSH interactive, empreinte de clé d'hôte obligatoire.
#[derive(Clone, PartialEq, Eq)]
pub struct SshTarget {
    /// Hôte du serveur.
    pub host: String,
    /// Port SSH.
    pub port: ValueOrReference<u16>,
    /// Utilisateur SSH.
    pub user: String,
    /// Mot de passe (référence `${VAR}` en scénario).
    pub password: String,
    /// Empreinte SHA256 de la clé d'hôte.
    pub fingerprint: Option<String>,
}

/// Une cible de scénario. `Debug` masque le mot de passe de [`NetconfTarget`].
#[derive(Clone, PartialEq, Eq)]
pub enum Target {
    /// Équipement NETCONF existant.
    Netconf(NetconfTarget),
    /// Simulateur lancé par le moteur.
    Simulator(SimulatorTarget),
    /// Simulateur gNMI local, lancé avec TLS temporaire.
    GnmiSimulator(GnmiSimulatorTarget),
    /// Client HTTPS.
    Http(HttpTarget),
    /// Client SSH interactif.
    Ssh(SshTarget),
}

/// Réglages du simulateur gNMI de scénario.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct GnmiSimulatorTarget {
    /// Données JSON RFC 7951 par origine.
    pub data_initial: BTreeMap<String, serde_json::Value>,
    /// Mode du datastore (`standard`, `state-reflete` ou `reading-sole`).
    pub mode_datastore: String,
}

impl fmt::Debug for GnmiSimulatorTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimulateurGnmi")
            .field(
                "origines",
                &self.data_initial.keys().collect::<Vec<_>>(),
            )
            .field("mode_datastore", &self.mode_datastore)
            .finish()
    }
}

/// Commande gNMI d'une étape. Le contenu n'apparaît jamais dans `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct GnmiCommand(serde_json::Value);

impl GnmiCommand {
    pub(crate) fn value(&self) -> &serde_json::Value {
        &self.0
    }
}

impl fmt::Debug for GnmiCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CommandeGnmi(***)")
    }
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Netconf(c) => f
                .debug_struct("Netconf")
                .field("hote", &c.host)
                .field("port", &c.port)
                .field("user", &c.user)
                .field("mot_de_passe", &"***")
                .field("fingerprint", &c.fingerprint)
                .field("timeout_s", &c.timeout_s)
                .finish(),
            Target::Simulator(c) => f.debug_tuple("Simulateur").field(c).finish(),
            Target::GnmiSimulator(c) => f.debug_tuple("SimulateurGnmi").field(c).finish(),
            Target::Http(c) => f
                .debug_struct("Http")
                .field("hote", &c.host)
                .field("port", &c.port)
                .field("user", &c.user)
                .field("mot_de_passe", &"***")
                .field("authority", &c.authority)
                .field("fingerprint", &c.fingerprint)
                .finish(),
            Target::Ssh(c) => f
                .debug_struct("Ssh")
                .field("hote", &c.host)
                .field("port", &c.port)
                .field("user", &c.user)
                .field("mot_de_passe", &"***")
                .field("fingerprint", &c.fingerprint)
                .finish(),
        }
    }
}

/// Contenu XML donné en ligne ou par fichier. Utilisé partout où le format YAML accepte du
/// XML : `xml` / `file` d'un `rpc`, `config`, `filter`, `source` d'un `copy-config`,
/// `contains_xml`, `equal_xml`.
///
/// En YAML : une chaîne qui commence par `<` est du XML en ligne ; toute autre chaîne est
/// un chemin de fichier (relatif au scénario, ou `capture:...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceXml {
    /// XML en ligne.
    Xml(String),
    /// Chemin d'un fichier (relatif au scénario, ou `capture:...`).
    File(String),
}

/// Ce que capture une étape `capture`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestedCapture {
    /// Contenu de `<data>` lu sur la cible de l'étape.
    Config {
        /// Datastore à lire.
        datastore: Datastore,
        /// Filtre de sous-arbre facultatif.
        filter: Option<SourceXml>,
    },
    /// Une partie de la réponse d'une étape précédente.
    Response {
        /// Nom de l'étape.
        step: String,
        /// Sélecteur dans la réponse (`None` : toute la réponse).
        selector: Option<String>,
        /// Capturer le texte XML (`true`) plutôt que le texte des nœuds.
        xml_text: bool,
    },
    /// Le journal des échanges de la session de l'étape, en vue **équipement**
    /// (`Direction::Received` = reçu par l'équipement ; le moteur inverse les sens du journal du
    /// client de test, qui est en vue client).
    Log,
}

/// Action d'une étape (une seule par étape).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Exécute une commande gNMI.
    Gnmi {
        /// Commande gNMI sérialisée, validée par le vérificateur.
        command: GnmiCommand,
    },
    /// Audite un profil avec le kit de conformité.
    Kit {
        /// Dossier du profil, relatif au scénario.
        profile: String,
        /// Codes des contrôles à exécuter.
        checks: Vec<String>,
    },
    /// Ouvre la session.
    Connect,
    /// Envoie un RPC (contenu placé dans `<rpc>`).
    Rpc {
        /// Contenu du RPC.
        content: SourceXml,
    },
    /// `<get-config>`.
    GetConfig {
        /// Datastore source.
        source: Datastore,
        /// Filtre de sous-arbre facultatif.
        filter: Option<SourceXml>,
    },
    /// `<edit-config>`.
    EditConfig {
        /// Datastore cible.
        target: Datastore,
        /// Contenu de `<config>`.
        config: SourceXml,
        /// `default-operation`.
        default_operation: OperationDefault,
        /// `error-option`.
        option_error: ErrorOption,
    },
    /// `<copy-config>`.
    CopyConfig {
        /// Datastore cible.
        target: Datastore,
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
        filter: Option<SourceXml>,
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
        session_of: String,
    },
    /// Capture dans le dossier de captures.
    Capture {
        /// Ce qu'on capture.
        content: RequestedCapture,
        /// Chemin relatif dans le dossier de captures.
        to: String,
    },
    /// Compare deux dossiers de capture.
    Compare {
        /// Premier dossier.
        a: String,
        /// Second dossier.
        b: String,
        /// Aspects comparés.
        aspects: Vec<Aspect>,
        /// Fichier de règles (`None` : règles par défaut).
        rules: Option<String>,
    },
    /// Attend un nombre de secondes.
    Wait {
        /// Durée, en secondes (ou référence `${VAR}`).
        seconds: ValueOrReference<u64>,
    },
    /// Lance un binaire `nos-*` du workspace.
    Program {
        /// Nom du binaire (uniquement `nos-*`).
        name: String,
        /// Arguments.
        arguments: Vec<String>,
    },
    /// Requête RESTCONF.
    Restconf {
        /// Méthode HTTP.
        method: String,
        /// Chemin RESTCONF.
        path: String,
        /// Paramètres de requête.
        parameters: BTreeMap<String, String>,
        /// En-têtes HTTP.
        in_headers: BTreeMap<String, String>,
        /// Corps facultatif.
        body: Option<HttpBody>,
    },
    /// Appel JSON-RPC 2.0.
    Jsonrpc {
        /// Méthode JSON-RPC.
        method: String,
        /// Paramètres JSON-RPC.
        parameters: JsonValue,
    },
    /// Suite de commandes CLI dans une session SSH.
    CliSsh {
        /// Commandes envoyées dans le terminal.
        lines: Vec<String>,
        /// Délai par invite, en secondes.
        timeout_s: Option<u64>,
    },
    /// Répète des branches réseau en parallèle.
    Parallel {
        /// Nombre de répétitions du groupe.
        repetitions: u32,
        /// Branches exécutées en concurrence.
        branches: Vec<Branch>,
    },
}

/// Corps HTTP de RESTCONF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpBody {
    /// Valeur JSON sérialisée avant l'envoi.
    Json(JsonValue),
    /// Document XML en ligne.
    Xml(String),
    /// Chemin de fichier relatif au scénario.
    File(String),
}

/// Une branche d'étape parallèle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    /// Nom de cible.
    pub target: String,
    /// Session logique.
    pub session: String,
    /// Action réseau de cette branche.
    pub action: Box<Action>,
    /// Attente spécifique à cette branche.
    pub expected: Option<Expected>,
}

fn parallel_branch_valid(target: Option<&Target>, action: &Action) -> bool {
    matches!(
        (target, action),
        (Some(Target::Http(_)), Action::Restconf { .. })
            | (Some(Target::Ssh(_)), Action::CliSsh { .. })
    )
}

/// Erreur attendue (`expected.error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedError {
    /// `error-type` attendu.
    pub error_type: ErrorType,
    /// `error-tag` attendu.
    pub tag: TagError,
}

/// Résultat attendu d'une étape. `Default` (dérivé) : aucune attente.
///
/// **Sémantique des comparaisons XML.** Le XML « observé » est le contenu de `<data>`
/// (sans l'élément `<data>` lui-même) pour `get` et `get-config`, et le contenu de
/// `<rpc-reply>` (sans l'élément lui-même) pour toute autre action. Le XML attendu est un
/// **élément racine** (un document XML) ; il est comparé à **chacun des enfants** du
/// contenu observé, après canonicalisation (règles par défaut de `canonicalize`) :
/// - `contains_xml` réussit si la racine attendue est **incluse comme sous-arbre** dans l'un
///   de ces enfants (même élément, mêmes attributs et texte ; chaque enfant attendu existe
///   dans l'observé ; l'observé peut avoir des nœuds en plus) ;
/// - `equal_xml` exige que le contenu observé ait **exactement un enfant** et qu'il soit égal
///   (canonique) au XML attendu. Pour comparer plusieurs enfants à la fois, envelopper le
///   XML attendu dans `<data>` : il est alors comparé au contenu observé entier, enveloppé
///   de la même façon.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Expected {
    /// La réponse est `<ok/>` ou des données sans `<rpc-error>` de sévérité `error`.
    pub ok: bool,
    /// Indique si le scénario a explicitement fourni `ok` (distinct de la valeur par défaut).
    pub ok_explicit: bool,
    /// La réponse contient cette `<rpc-error>`.
    pub error: Option<ExpectedError>,
    /// Le XML observé contient ce XML (inclusion de sous-arbre).
    pub contains_xml: Option<SourceXml>,
    /// Le XML observé est égal à ce XML (après canonicalisation).
    pub equal_xml: Option<SourceXml>,
    /// Les capacités du serveur contiennent toutes ces chaînes.
    pub capabilities_contain: Vec<String>,
    /// La connexion doit échouer.
    pub connection_failure: bool,
    /// Le résultat d'une étape `compare` doit être identique.
    pub identical: Option<bool>,
    /// Code de sortie attendu d'une étape `program`.
    pub exit_code: Option<i32>,
    /// La sortie d'une étape `program` contient chacun de ces textes.
    pub output_contains: Vec<String>,
    /// Valeurs JSON attendues pour une lecture gNMI.
    pub values: Option<Vec<serde_json::Value>>,
    /// Code gRPC attendu, par exemple `NOT_FOUND`.
    pub code_grpc: Option<String>,
    /// Fragments attendus dans le message gRPC.
    pub grpc_contains_message: Vec<String>,
    /// Version gNMI attendue par `Capabilities`.
    pub version_gnmi: Option<String>,
    /// Encodages attendus parmi ceux de `Capabilities`.
    pub encodings_contain: Vec<String>,
    /// Verdicts de contrôles attendus dans l'audit du profil.
    pub verdicts_kit: BTreeMap<String, String>,
    /// Niveau de support attendu par l'audit.
    pub level_reached: Option<String>,
    /// Codes HTTP permis.
    pub status: Option<u16>,
    /// Ensemble de codes HTTP permis.
    pub status_among: Vec<u16>,
    /// En-têtes HTTP attendus.
    pub in_headers_contain: BTreeMap<String, String>,
    /// Sous-arbre JSON attendu.
    pub json_body_contains: Option<JsonValue>,
    /// JSON attendu exactement, fourni en fichier.
    pub json_body_equal: Option<String>,
    /// XML HTTP attendu exactement.
    pub xml_body_equal: Option<String>,
    /// Corps HTTP vide attendu.
    pub empty_body: bool,
    /// Résultat JSON-RPC attendu contenant ce sous-arbre.
    pub result_contains: Option<JsonValue>,
    /// Type d'erreur JSON-RPC attendu.
    pub error_type: Option<String>,
    /// Le serveur a posé un cookie de session.
    pub cookie_set: bool,
    /// Cookie Secure et HttpOnly attendu.
    pub cookie_secured: bool,
    /// Invite CLI attendue en fin d'étape.
    pub prompt_final: Option<String>,
    /// Durée maximale de l'étape en millisecondes.
    pub max_duration_ms: Option<u64>,
}

/// Une étape d'un scénario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Nom, unique dans le scénario (`verify`).
    pub name: String,
    /// Nom de la cible. Obligatoire pour les actions réseau (`connect`, `rpc`,
    /// `get-config`, `edit-config`, `copy-config`, `delete-config`, `lock`, `unlock`, `get`,
    /// `commit`, `discard-changes`, `close-session`, `kill-session`, `capture` de type
    /// `config` ou `log`) : `verify` l'exige seulement pour elles.
    pub target: Option<String>,
    /// Nom de la session (défaut `principal`).
    pub session: String,
    /// Action.
    pub action: Action,
    /// Attente facultative.
    pub expected: Option<Expected>,
    /// Chemin de capture automatique de la réponse (facultatif).
    pub capture_sub: Option<String>,
    /// Délai maximal de l'étape, en secondes (ou référence `${VAR}`).
    pub timeout_s: Option<ValueOrReference<u64>>,
    /// Variables à retenir à partir de la réponse JSON-RPC.
    pub retain: BTreeMap<String, String>,
}

/// Un scénario chargé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// Version du format (1).
    pub version: u32,
    /// Nom (`[a-z0-9_]+`).
    pub name: String,
    /// Description.
    pub description: String,
    /// Identifiants d'exigences couvertes (liste non vide).
    pub requirements: Vec<String>,
    /// `true` si le scénario a besoin du banc Containerlab.
    pub bench: bool,
    /// Variables non secrètes.
    pub variables: BTreeMap<String, String>,
    /// Cibles, par nom.
    pub targets: BTreeMap<String, Target>,
    /// Étapes, dans l'ordre.
    pub steps: Vec<Step>,
    /// Dossier du fichier de scénario (base des chemins relatifs).
    pub folder: PathBuf,
}

/// Problème trouvé dans un scénario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Fichier concerné (`None` quand le texte vient de `Scenario::parse`, sans fichier).
    pub path: Option<PathBuf>,
    /// Étape concernée, s'il y en a une.
    pub step: Option<String>,
    /// Description du problème.
    pub message: String,
}

impl Scenario {
    /// Charge un scénario depuis un fichier : lit le fichier, puis appelle
    /// [`Scenario::parse`] avec le dossier du fichier.
    ///
    /// Les contrôles sont **structurels** seulement ; appeler [`Scenario::verify`] pour
    /// les contrôles sémantiques. Les erreurs de `parse` reçoivent le `path` du fichier.
    ///
    /// # Erreurs
    ///
    /// [`ScenarioError::Read`], [`ScenarioError::Yaml`] ou
    /// [`ScenarioError::Invalid`] (avec `path: Some(file)`).
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::scenario::Scenario;
    /// let scenario = Scenario::do_load(Path::new("tests/bout-en-bout/j0_exemple/lecture.yaml"));
    /// assert!(scenario.is_ok());
    /// ```
    pub fn do_load(path: &Path) -> Result<Scenario, ScenarioError> {
        let size = std::fs::metadata(path)
            .map_err(|e| ScenarioError::Read {
                path: path.to_path_buf(),
                reason: e.to_string(),
            })?
            .len();
        if size > SCENARIO_SIZE_MAX {
            return Err(ScenarioError::Read {
                path: path.to_path_buf(),
                reason: "fichier de scénario supérieur à 8 Mio".to_string(),
            });
        }
        let text = std::fs::read_to_string(path).map_err(|e| ScenarioError::Read {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;
        let folder = path.parent().map(Path::to_path_buf).unwrap_or_default();
        Scenario::parse(&text, &folder).map_err(|e| with_path(e, path))
    }

    /// Analyse le texte d'un scénario ; `folder` sert de base aux chemins relatifs.
    ///
    /// Contrôles **structurels** : YAML valide ; `version == 1` ; `name` conforme à
    /// `[a-z0-9_]+` ; `requirements` non vide ; chaque étape a exactement **une** clé d'action,
    /// connue ; chaque cible a un `type` connu. Aucun accès au disque, au réseau ni à
    /// l'environnement.
    ///
    /// # Erreurs
    ///
    /// [`ScenarioError::Yaml`] pour du YAML illisible (`path: None`), ou
    /// [`ScenarioError::Invalid`] avec `path: None` et la liste complète des problèmes
    /// structurels.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::scenario::Scenario;
    /// let scenario = Scenario::parse("version: 1\nname: vide\n", Path::new("."));
    /// assert!(scenario.is_err());
    /// ```
    pub fn parse(text: &str, folder: &Path) -> Result<Scenario, ScenarioError> {
        parse_text(text, folder)
    }

    /// Contrôle **sémantique** d'un scénario structurellement valide, sans réseau ni
    /// environnement.
    ///
    /// Vérifie : noms d'étapes uniques ; `target` présente et connue pour les actions
    /// réseau ; sessions utilisées après leur `connect` ; captures (`capture:...`)
    /// utilisées après l'étape qui les écrit ; références `${NAME}` de
    /// [`ValueOrReference`] au bon motif ; fichiers référencés présents (hors
    /// `capture:`) ; identifiants d'exigence bien formés ; mots de passe en `${...}` ;
    /// programme `nos-*`. Un scénario sans problème donne une liste vide.
    ///
    /// ```no_run
    /// # fn f(scenario: &nos_testkit::scenario::Scenario) {
    /// for problem in scenario.verify() {
    ///     println!("{}", problem.message);
    /// }
    /// # }
    /// ```
    pub fn verify(&self) -> Vec<Problem> {
        self.verify_internal()
    }

    /// Charge les fichiers `*.yaml` d'un dossier (non récursif), par ordre alphabétique.
    ///
    /// # Erreurs
    ///
    /// L'erreur du premier fichier invalide, ou [`ScenarioError::Read`] pour le dossier.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::scenario::Scenario;
    /// let scenarios = Scenario::load_folder(Path::new("tests/bout-en-bout/j0_exemple"));
    /// assert!(scenarios.is_ok());
    /// ```
    pub fn load_folder(folder: &Path) -> Result<Vec<Scenario>, ScenarioError> {
        let reading = |e: std::io::Error| ScenarioError::Read {
            path: folder.to_path_buf(),
            reason: e.to_string(),
        };
        let mut files: Vec<PathBuf> = Vec::new();
        for entry in std::fs::read_dir(folder).map_err(reading)? {
            let path = entry
                .map_err(|e| ScenarioError::Read {
                    path: folder.to_path_buf(),
                    reason: e.to_string(),
                })?
                .path();
            if path.extension().is_some_and(|e| e == "yaml") && path.is_file() {
                files.push(path);
            }
        }
        files.sort();
        files.iter().map(|f| Scenario::do_load(f)).collect()
    }

    /// Exécute le scénario.
    ///
    /// Les étapes sont jouées dans l'ordre ; après le premier échec, les suivantes sont
    /// `NotExecuted`. Sessions et simulateurs sont fermés dans tous les cas.
    ///
    /// # Erreurs
    ///
    /// [`ScenarioError::MissingVariable`] (variable absente de `variables` et de
    /// `options.environment`), [`ScenarioError::Execution`] (cible injoignable, valeur
    /// résolue qui ne se convertit pas, par exemple un port « abc ») ou
    /// [`ScenarioError::Write`] (capture impossible à écrire). Une attente non
    /// satisfaite n'est pas une erreur : elle est dans le rapport.
    ///
    /// ```no_run
    /// use nos_testkit::scenario::{OptionsExecution, Scenario};
    /// # async fn f(scenario: &Scenario) -> Result<(), Box<dyn std::error::Error>> {
    /// let report = scenario.execute(&OptionsExecution::from_environment()).await?;
    /// assert!(report.succeeded);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn execute(
        &self,
        options: &OptionsExecution,
    ) -> Result<ScenarioReport, ScenarioError> {
        let mut engine = Engine::new(self, options);
        let outcome = engine.step_through().await;
        engine.clean().await;
        outcome
    }
}

/// Options d'exécution d'un scénario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsExecution {
    /// Dossier où écrire les captures.
    pub folder_captures: PathBuf,
    /// Variables d'environnement visibles par `${NAME}`.
    pub environment: BTreeMap<String, String>,
    /// Dossier des binaires `nos-*` ; `None` : celui du binaire courant.
    pub folder_binaries: Option<PathBuf>,
}

impl OptionsExecution {
    /// Options construites depuis l'environnement du processus.
    ///
    /// `environment` reçoit toutes les variables du processus, `folder_captures` vaut
    /// `NOS_CAPTURES` ou, à défaut, `target/captures`, `folder_binaries` vaut `None`.
    ///
    /// ```no_run
    /// use nos_testkit::scenario::OptionsExecution;
    /// let options = OptionsExecution::from_environment();
    /// assert!(options.environment.contains_key("PATH"));
    /// ```
    pub fn from_environment() -> OptionsExecution {
        let environment: BTreeMap<String, String> = std::env::vars_os()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
            .collect();
        let folder_captures = environment
            .get("NOS_CAPTURES")
            .map_or_else(|| PathBuf::from("target/captures"), PathBuf::from);
        OptionsExecution {
            folder_captures,
            environment,
            folder_binaries: None,
        }
    }
}

/// Statut d'une étape exécutée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepStatus {
    /// L'étape a réussi.
    Successful,
    /// L'étape a échoué ; le texte dit pourquoi.
    Unsuccessful(String),
    /// L'étape n'a pas été jouée (échec d'une étape précédente).
    NotExecuted,
}

/// Résultat d'une étape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepResult {
    /// Nom de l'étape.
    pub name: String,
    /// Statut.
    pub status: StepStatus,
    /// Durée, en millisecondes.
    pub duration_ms: u64,
}

/// Rapport d'un scénario exécuté.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioReport {
    /// Nom du scénario.
    pub name: String,
    /// `true` si toutes les étapes ont réussi.
    pub succeeded: bool,
    /// Résultat de chaque étape, dans l'ordre.
    pub steps: Vec<StepResult>,
}

impl ScenarioReport {
    /// Rapport en YAML. Clés fixées : `name`, `succeeded` (booléen) et `steps`, liste de
    /// `{name, status, duration_ms}` avec `status` = `reussie` | `failed` | `non_executee` ;
    /// une étape `failed` a en plus la clé `message` (le texte de l'échec).
    ///
    /// ```no_run
    /// # fn f(report: &nos_testkit::scenario::ScenarioReport) {
    /// let _yaml = report.to_yaml();
    /// # }
    /// ```
    pub fn to_yaml(&self) -> String {
        report_in_yaml(self)
    }
}

/// Code de sortie de `nos-scenario` pour un ensemble de résultats.
///
/// Code de chaque résultat, le plus grand l'emporte :
///
/// | Résultat | Code |
/// |---|---|
/// | `Ok(report)` avec `succeeded == true` | 0 |
/// | `Ok(report)` avec `succeeded == false` (attente non satisfaite) | 1 |
/// | `Err(Read)`, `Err(Yaml)`, `Err(Invalid)` (fichier invalide) | 2 |
/// | `Err(MissingVariable)`, `Err(Execution)`, `Err(Write)` | 3 |
///
/// Une liste vide donne 0.
///
/// ```no_run
/// use nos_testkit::scenario::exit_code;
/// assert_eq!(exit_code(&[]), 0);
/// ```
pub fn exit_code(results: &[Result<ScenarioReport, ScenarioError>]) -> i32 {
    results.iter().map(code_of).max().unwrap_or(0)
}

/// Erreur de chargement ou d'exécution d'un scénario.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScenarioError {
    /// Un fichier ou un dossier n'a pas pu être lu.
    #[error("lecture de {path:?} impossible : {reason}")]
    Read {
        /// Le chemin concerné.
        path: PathBuf,
        /// Cause.
        reason: String,
    },
    /// Un fichier ou un dossier n'a pas pu être écrit (captures).
    #[error("écriture de {path:?} impossible : {reason}")]
    Write {
        /// Le chemin concerné.
        path: PathBuf,
        /// Cause.
        reason: String,
    },
    /// Le YAML est invalide.
    #[error("YAML invalide (fichier {path:?}) : {message}")]
    Yaml {
        /// Le fichier concerné (`None` : texte sans fichier).
        path: Option<PathBuf>,
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// Le scénario est lisible mais invalide.
    #[error("scénario invalide (fichier {path:?}) : {} problème(s)", .problems.len())]
    Invalid {
        /// Le fichier concerné (`None` : texte sans fichier).
        path: Option<PathBuf>,
        /// Les problèmes trouvés.
        problems: Vec<Problem>,
    },
    /// Une variable `${NAME}` n'est définie nulle part.
    #[error("variable manquante : {name}")]
    MissingVariable {
        /// Nom de la variable.
        name: String,
    },
    /// Erreur pendant l'exécution d'une étape.
    #[error("exécution de l'étape {step} : {reason}")]
    Execution {
        /// Nom de l'étape.
        step: String,
        /// Cause.
        reason: String,
    },
}

// ---------------------------------------------------------------------------------------
// Lecture et analyse structurelle du YAML
// ---------------------------------------------------------------------------------------

/// Préfixe d'un chemin lu dans le dossier de captures.
const CAPTURE_PREFIX: &str = "capture:";
/// Délai de connexion par défaut d'une cible, en secondes.
const DEFAULT_TIMEOUT_S: u64 = 30;
const SCENARIO_SIZE_MAX: u64 = 8 * 1024 * 1024;
const SCENARIO_FILE_SIZE_MAX: u64 = 4 * 1024 * 1024;
/// Mots dont la présence dans un nom de variable en fait un secret (`***` dans les sorties).
const SECRET_WORDS: [&str; 5] = ["MOT_DE_PASSE", "PASSWORD", "SECRET", "TOKEN", "CLE"];
/// Clés d'une étape qui ne sont pas des actions.
const STEP_KEYS: [&str; 7] = [
    "name",
    "target",
    "session",
    "expected",
    "capturer_sous",
    "timeout_s",
    "retenir",
];
/// Clés d'action connues.
const ACTION_KEYS: [&str; 23] = [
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
    "wait",
    "restconf",
    "jsonrpc",
    "cli_ssh",
    "parallele",
    "programme",
    "gnmi",
    "kit",
];

/// `true` si `name` est un identifiant de variable (`[A-Za-z_][A-Za-z0-9_]*`).
fn is_identifier(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && characters.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `true` si `text` est exactement une référence `${NAME}`.
fn is_reference(text: &str) -> bool {
    text
        .strip_prefix("${")
        .and_then(|remains| remains.strip_suffix('}'))
        .is_some_and(is_identifier)
}

/// Texte d'un scalaire YAML (texte, nombre, booléen).
fn text_of(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_string());
    }
    if let Some(n) = value.as_u64() {
        return Some(n.to_string());
    }
    if let Some(n) = value.as_i64() {
        return Some(n.to_string());
    }
    if let Some(b) = value.as_bool() {
        return Some(b.to_string());
    }
    value.as_f64().map(|f| f.to_string())
}

/// Un identifiant d'exigence est-il bien formé (CATALOGUE §1.8) ?
fn requirement_valid(id: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    let parts: Vec<&str> = id.split('-').collect();
    match parts.as_slice() {
        // BRIEF-<THEME>-<n>
        ["BRIEF", theme, n] => {
            !theme.is_empty() && theme.chars().all(|c| c.is_ascii_uppercase()) && digits(n)
        }
        // RFC<n>, RFC<n>-<section>, RFC<n>-<section>-<MUST|SHOULD>-<k>
        [rfc, remains @ ..] if rfc.strip_prefix("RFC").is_some_and(digits) => match remains {
            [] => true,
            [section] => section_valid(section),
            [section, force, k] => {
                section_valid(section) && (*force == "MUST" || *force == "SHOULD") && digits(k)
            }
            _ => false,
        },
        // NSO-<DOMAINE>-<SUJET> ou NSO-<DOMAINE>-<SUJET>-<NN>
        ["NSO", domain, subject] => domain_nso(domain) && valid_subject(subject),
        ["NSO", domain, subject, nn] => domain_nso(domain) && valid_subject(subject) && digits(nn),
        // gNMI-spec, gNMI-spec-<section>, gNMI-spec-<section>-<MUST|SHOULD>-<k>
        ["gNMI", "spec"] => true,
        ["gNMI", "spec", section] => section_valid(section),
        ["gNMI", "spec", section, force, k] => {
            section_valid(section) && (*force == "MUST" || *force == "SHOULD") && digits(k)
        }
        _ => false,
    }
}

fn section_valid(section: &str) -> bool {
    !section.is_empty()
        && section.chars().all(|c| c.is_ascii_digit() || c == '.')
        && !section.starts_with('.')
        && !section.ends_with('.')
}

fn domain_nso(domain: &str) -> bool {
    [
        "DEVICE", "TXN", "SERVICE", "TEMPLATE", "NB", "CLI", "PKG", "PYAPI", "OPS", "HA",
    ]
    .contains(&domain)
}

fn valid_subject(subject: &str) -> bool {
    !subject.is_empty()
        && subject
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Collecte des problèmes pendant la lecture.
struct Read {
    problems: Vec<Problem>,
    /// Étape en cours de lecture.
    step: Option<String>,
}

impl Read {
    fn new_value() -> Read {
        Read {
            problems: Vec::new(),
            step: None,
        }
    }

    fn problem(&mut self, message: String) {
        self.problems.push(Problem {
            path: None,
            step: self.step.clone(),
            message,
        });
    }

    /// Signale chaque clé de `table` absente de `known_entries`.
    fn unknown_keys(&mut self, table: &Mapping, known_entries: &[&str], context: &str) {
        for key in table.keys() {
            match key.as_str() {
                Some(name) if known_entries.contains(&name) => {}
                Some(name) => self.problem(format!("{context} : clé inconnue « {name} »")),
                None => self.problem(format!("{context} : clé qui n'est pas un texte")),
            }
        }
    }

    /// Une table (ou `null`, pour une table vide) ; sinon un problème.
    fn table<'a>(
        &mut self,
        value: &'a Value,
        empty: &'a Mapping,
        context: &str,
    ) -> Option<&'a Mapping> {
        match value {
            Value::Null => Some(empty),
            Value::Mapping(table) => Some(table),
            _ => {
                self.problem(format!("{context} : un dictionnaire est attendu"));
                None
            }
        }
    }

    fn text(
        &mut self,
        table: &Mapping,
        key: &str,
        context: &str,
        required: bool,
    ) -> Option<String> {
        match table.get(key) {
            None | Some(Value::Null) => {
                if required {
                    self.problem(format!("{context} : « {key} » est obligatoire"));
                }
                None
            }
            Some(value) => {
                let text = text_of(value);
                if text.is_none() {
                    self.problem(format!("{context} : « {key} » doit être un texte"));
                }
                text
            }
        }
    }

    fn boolean(&mut self, table: &Mapping, key: &str, context: &str) -> Option<bool> {
        let value = table.get(key)?;
        let boolean = value.as_bool();
        if boolean.is_none() {
            self.problem(format!("{context} : « {key} » doit être true ou false"));
        }
        boolean
    }

    fn datastore(&mut self, table: &Mapping, key: &str, context: &str) -> Option<Datastore> {
        let text = self.text(table, key, context, true)?;
        match text.as_str() {
            "running" => Some(Datastore::Running),
            "candidate" => Some(Datastore::Candidate),
            other => {
                self.problem(format!(
                    "{context} : « {key} » : datastore inconnu « {other} » (running ou candidate)"
                ));
                None
            }
        }
    }

    fn source_xml(&mut self, value: &Value, context: &str) -> Option<SourceXml> {
        match value.as_str() {
            Some(text) if text.trim_start().starts_with('<') => {
                Some(SourceXml::Xml(text.to_string()))
            }
            Some(text) if !text.trim().is_empty() => {
                Some(SourceXml::File(text.trim().to_string()))
            }
            _ => {
                self.problem(format!(
                    "{context} : du XML (commençant par <) ou un chemin de fichier est attendu"
                ));
                None
            }
        }
    }

    fn source_xml_optional(
        &mut self,
        table: &Mapping,
        key: &str,
        context: &str,
    ) -> Option<SourceXml> {
        let value = table.get(key)?;
        self.source_xml(value, &format!("{context}, « {key} »"))
    }

    fn source_xml_required(
        &mut self,
        table: &Mapping,
        key: &str,
        context: &str,
    ) -> Option<SourceXml> {
        match table.get(key) {
            Some(value) => self.source_xml(value, &format!("{context}, « {key} »")),
            None => {
                self.problem(format!("{context} : « {key} » est obligatoire"));
                None
            }
        }
    }

    /// Nombre entier ou référence `${VAR}`.
    fn count<T: TryFrom<u64>>(
        &mut self,
        value: &Value,
        context: &str,
    ) -> Option<ValueOrReference<T>> {
        if let Some(n) = value.as_u64() {
            return match T::try_from(n) {
                Ok(n) => Some(ValueOrReference::DataValue(n)),
                Err(_) => {
                    self.problem(format!("{context} : valeur {n} hors limites"));
                    None
                }
            };
        }
        if let Some(text) = value.as_str() {
            if text.contains("${") {
                return Some(ValueOrReference::Reference(text.to_string()));
            }
            if let Ok(n) = text.trim().parse::<u64>() {
                return match T::try_from(n) {
                    Ok(n) => Some(ValueOrReference::DataValue(n)),
                    Err(_) => {
                        self.problem(format!("{context} : valeur {n} hors limites"));
                        None
                    }
                };
            }
        }
        self.problem(format!(
            "{context} : un entier positif ou une référence ${{NAME}} est attendu"
        ));
        None
    }

    fn list_texts(&mut self, value: &Value, context: &str) -> Vec<String> {
        if let Some(text) = value.as_str() {
            return vec![text.to_string()];
        }
        let Some(list) = value.as_sequence() else {
            self.problem(format!("{context} : une liste de textes est attendue"));
            return Vec::new();
        };
        let mut texts = Vec::new();
        for element in list {
            match text_of(element) {
                Some(text) => texts.push(text),
                None => self.problem(format!("{context} : un élément n'est pas un texte")),
            }
        }
        texts
    }
}

/// Analyse un texte de scénario (contrôles structurels).
fn parse_text(text: &str, folder: &Path) -> Result<Scenario, ScenarioError> {
    if text.len() as u64 > SCENARIO_SIZE_MAX {
        return Err(ScenarioError::Yaml {
            path: None,
            message: "texte de scénario supérieur à 8 Mio".to_string(),
        });
    }
    let value: Value = yaml_serde::from_str(text).map_err(|e| ScenarioError::Yaml {
        path: None,
        message: e.to_string(),
    })?;
    let mut reading = Read::new_value();
    let scenario = read_scenario(&value, folder, &mut reading);
    match scenario {
        Some(scenario) if reading.problems.is_empty() => Ok(scenario),
        _ => Err(ScenarioError::Invalid {
            path: None,
            problems: reading.problems,
        }),
    }
}

fn read_scenario(value: &Value, folder: &Path, reading: &mut Read) -> Option<Scenario> {
    let Some(root) = value.as_mapping() else {
        reading.problem("le scénario doit être un dictionnaire YAML".to_string());
        return None;
    };
    reading.unknown_keys(
        root,
        &[
            "version",
            "name",
            "description",
            "exigences",
            "banc",
            "variables",
            "cibles",
            "steps",
        ],
        "scénario",
    );
    let version = match root.get("version").and_then(Value::as_u64) {
        Some(1) => 1,
        Some(other) => {
            reading.problem(format!("version : 1 attendu, {other} trouvé"));
            0
        }
        None => {
            reading.problem("version : 1 attendu (entier)".to_string());
            0
        }
    };
    let name = reading
        .text(root, "name", "scénario", true)
        .unwrap_or_default();
    if !name.is_empty()
        && !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        reading.problem(format!("nom « {name} » : seuls a-z, 0-9 et _ sont permis"));
    }
    let description = reading
        .text(root, "description", "scénario", false)
        .unwrap_or_default();
    let requirements = match root.get("exigences") {
        Some(value) => reading.list_texts(value, "exigences"),
        None => Vec::new(),
    };
    if requirements.is_empty() {
        reading.problem("exigences : une liste non vide d'identifiants est obligatoire".to_string());
    }
    let bench = reading.boolean(root, "banc", "scénario").unwrap_or(false);
    let variables = read_variables(root, reading);
    let targets = read_targets(root, reading);
    let steps = read_steps(root, reading);
    Some(Scenario {
        version,
        name,
        description,
        requirements,
        bench,
        variables,
        targets,
        steps,
        folder: folder.to_path_buf(),
    })
}

fn read_variables(root: &Mapping, reading: &mut Read) -> BTreeMap<String, String> {
    let mut variables = BTreeMap::new();
    let Some(value) = root.get("variables") else {
        return variables;
    };
    let empty = Mapping::new();
    let Some(table) = reading.table(value, &empty, "variables") else {
        return variables;
    };
    for (key, value) in table {
        match (key.as_str(), text_of(value)) {
            (Some(name), Some(text)) => {
                if !is_identifier(name) {
                    reading.problem(format!(
                        "variables : « {name} » n'est pas un nom de variable valide"
                    ));
                }
                variables.insert(name.to_string(), text);
            }
            _ => reading.problem(
                "variables : chaque variable doit avoir un nom et une valeur texte".to_string(),
            ),
        }
    }
    variables
}

fn read_targets(root: &Mapping, reading: &mut Read) -> BTreeMap<String, Target> {
    let mut targets = BTreeMap::new();
    let Some(value) = root.get("cibles") else {
        return targets;
    };
    let empty = Mapping::new();
    let Some(table) = reading.table(value, &empty, "cibles") else {
        return targets;
    };
    for (key, value) in table {
        let Some(name) = key.as_str() else {
            reading.problem("cibles : un nom de cible n'est pas un texte".to_string());
            continue;
        };
        let context = format!("cible « {name} »");
        let Some(definition) = value.as_mapping() else {
            reading.problem(format!("{context} : un dictionnaire est attendu"));
            continue;
        };
        if let Some(target) = read_target(definition, &context, reading) {
            targets.insert(name.to_string(), target);
        }
    }
    targets
}

fn read_target(definition: &Mapping, context: &str, reading: &mut Read) -> Option<Target> {
    let target_type = reading.text(definition, "type", context, true)?;
    match target_type.as_str() {
        "netconf" => {
            reading.unknown_keys(
                definition,
                &[
                    "type",
                    "hote",
                    "port",
                    "user",
                    "mot_de_passe",
                    "fingerprint",
                    "timeout_s",
                ],
                context,
            );
            let host = reading.text(definition, "hote", context, true);
            let user = reading.text(definition, "user", context, true);
            let password = reading.text(definition, "mot_de_passe", context, true);
            let fingerprint = reading.text(definition, "fingerprint", context, false);
            let port = match definition.get("port") {
                Some(value) => reading.count::<u16>(value, &format!("{context}, « port »"))?,
                None => ValueOrReference::DataValue(830),
            };
            let timeout_s = match definition.get("timeout_s") {
                Some(value) => {
                    Some(reading.count::<u64>(value, &format!("{context}, « delai_s »"))?)
                }
                None => None,
            };
            Some(Target::Netconf(NetconfTarget {
                host: host?,
                port,
                user: user?,
                password: password?,
                fingerprint,
                timeout_s,
            }))
        }
        "simulateur" => {
            reading.unknown_keys(
                definition,
                &[
                    "type",
                    "config_initiale",
                    "schema",
                    "capacites",
                    "comportements",
                ],
                context,
            );
            let capabilities = match definition.get("capacites") {
                Some(value) => reading.list_texts(value, &format!("{context}, « capacites »")),
                None => Vec::new(),
            };
            Some(Target::Simulator(SimulatorTarget {
                config_initial: reading.text(definition, "config_initiale", context, false),
                schema: reading.text(definition, "schema", context, false),
                capabilities,
                behaviors: reading.text(definition, "comportements", context, false),
            }))
        }
        "simulateur-gnmi" => {
            reading.unknown_keys(
                definition,
                &["type", "donnees_initiales", "mode_datastore"],
                context,
            );
            let mode_datastore = reading
                .text(definition, "mode_datastore", context, false)
                .unwrap_or_else(|| "standard".to_string());
            if !matches!(
                mode_datastore.as_str(),
                "standard" | "etat-reflete" | "lecture-seule"
            ) {
                reading.problem(format!(
                    "{context} : mode_datastore inconnu « {mode_datastore} »"
                ));
            }
            let mut data_initial = BTreeMap::new();
            if let Some(value) = definition.get("donnees_initiales") {
                match value.as_mapping() {
                    Some(table) => {
                        for (origin, tree) in table {
                            if let Some(origin) = origin.as_str() {
                                match serde_json::to_value(tree) {
                                Ok(tree) if tree.is_object() => { data_initial.insert(origin.to_string(), tree); }
                                _ => reading.problem(format!("{context} : donnees_initiales[{origin}] doit être un objet JSON")),
                            }
                            } else {
                                reading.problem(format!(
                                    "{context} : origine de donnees_initiales non textuelle"
                                ));
                            }
                        }
                    }
                    None => reading.problem(format!(
                        "{context} : donnees_initiales doit être un dictionnaire"
                    )),
                }
            }
            Some(Target::GnmiSimulator(GnmiSimulatorTarget {
                data_initial,
                mode_datastore,
            }))
        }
        "http" | "ssh" => {
            let mut keys = vec![
                "type",
                "hote",
                "port",
                "user",
                "mot_de_passe",
                "fingerprint",
            ];
            if target_type == "http" {
                keys.push("authority");
            }
            reading.unknown_keys(definition, &keys, context);
            let host = reading.text(definition, "hote", context, true)?;
            let user = reading.text(definition, "user", context, true)?;
            let password = reading.text(definition, "mot_de_passe", context, true)?;
            let fingerprint = reading.text(definition, "fingerprint", context, false);
            let port = match definition.get("port") {
                Some(value) => reading.count::<u16>(value, &format!("{context}, « port »"))?,
                None => ValueOrReference::DataValue(if target_type == "http" { 443 } else { 22 }),
            };
            if target_type == "http" {
                Some(Target::Http(HttpTarget {
                    host,
                    port,
                    user,
                    password,
                    authority: reading.text(definition, "authority", context, false),
                    fingerprint,
                }))
            } else {
                Some(Target::Ssh(SshTarget {
                    host,
                    port,
                    user,
                    password,
                    fingerprint,
                }))
            }
        }
        other => {
            reading.problem(format!(
                "{context} : type inconnu « {other} » (netconf ou simulateur)"
            ));
            None
        }
    }
}

fn read_steps(root: &Mapping, reading: &mut Read) -> Vec<Step> {
    let mut steps = Vec::new();
    let Some(list) = root.get("steps").and_then(Value::as_sequence) else {
        reading.problem("etapes : une liste d'étapes est obligatoire".to_string());
        return steps;
    };
    if list.is_empty() {
        reading.problem("etapes : au moins une étape est obligatoire".to_string());
    }
    for (rank, value) in list.iter().enumerate() {
        reading.step = None;
        if let Some(step) = read_step(rank + 1, value, reading) {
            steps.push(step);
        }
    }
    reading.step = None;
    steps
}

fn read_step(rank: usize, value: &Value, reading: &mut Read) -> Option<Step> {
    let Some(table) = value.as_mapping() else {
        reading.problem(format!("étape n° {rank} : un dictionnaire est attendu"));
        return None;
    };
    let name = match table.get("name").and_then(text_of) {
        Some(name) if !name.is_empty() => name,
        _ => {
            reading.problem(format!("étape n° {rank} : « nom » est obligatoire"));
            return None;
        }
    };
    reading.step = Some(name.clone());
    let context = format!("étape « {name} »");
    // une seule clé d'action, connue
    let mut actions: Vec<&str> = Vec::new();
    for key in table.keys() {
        match key.as_str() {
            Some(c) if STEP_KEYS.contains(&c) => {}
            Some(c) if ACTION_KEYS.contains(&c) => actions.push(c),
            Some(c) => reading.problem(format!("{context} : action inconnue « {c} »")),
            None => reading.problem(format!("{context} : clé qui n'est pas un texte")),
        }
    }
    if actions.len() > 1 {
        reading.problem(format!(
            "{context} : une seule action par étape, {} trouvées ({})",
            actions.len(),
            actions.join(", ")
        ));
    }
    if actions.is_empty()
        && table
            .keys()
            .all(|c| c.as_str().is_some_and(|c| STEP_KEYS.contains(&c)))
    {
        reading.problem(format!("{context} : aucune action"));
    }
    let target = reading.text(table, "target", &context, false);
    let session = reading
        .text(table, "session", &context, false)
        .unwrap_or_else(|| "principale".to_string());
    let capture_sub = reading.text(table, "capturer_sous", &context, false);
    let timeout_s = match table.get("timeout_s") {
        Some(value) => reading.count::<u64>(value, &format!("{context}, « delai_s »")),
        None => None,
    };
    let retain = table
        .get("retenir")
        .and_then(Value::as_mapping)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.as_str()?.to_string(), text_of(v)?)))
                .collect()
        })
        .unwrap_or_default();
    let expected = match table.get("expected") {
        Some(value) => read_expected(value, &context, reading, actions.first().copied()),
        None => None,
    };
    let action = if actions.len() == 1 {
        let key = actions[0];
        let value = table.get(key)?;
        read_action(key, value, &context, reading)
    } else {
        None
    };
    Some(Step {
        name,
        target,
        session,
        action: action?,
        expected,
        capture_sub,
        timeout_s,
        retain,
    })
}

fn read_expected(
    value: &Value,
    context: &str,
    reading: &mut Read,
    action: Option<&str>,
) -> Option<Expected> {
    let context = format!("{context}, « attendu »");
    let empty = Mapping::new();
    let table = reading.table(value, &empty, &context)?;
    let all_of_them = [
        "ok",
        "erreur",
        "contient_xml",
        "egal_xml",
        "capacites_contiennent",
        "echec_connexion",
        "identique",
        "code_sortie",
        "sortie_contient",
        "status",
        "statut_parmi",
        "en_tetes_contiennent",
        "corps_json_contient",
        "corps_json_egal",
        "egal_xml",
        "corps_vide",
        "resultat_contient",
        "erreur_type",
        "cookie_pose",
        "cookie_securise",
        "invite_finale",
        "duree_max_ms",
    ];
    let mut keys = Vec::new();
    match action {
        Some("restconf") => keys.extend([
            "status",
            "statut_parmi",
            "en_tetes_contiennent",
            "corps_json_contient",
            "corps_json_egal",
            "egal_xml",
            "corps_vide",
            "duree_max_ms",
        ]),
        Some("jsonrpc") => keys.extend([
            "status",
            "statut_parmi",
            "resultat_contient",
            "erreur_type",
            "cookie_pose",
            "cookie_securise",
            "duree_max_ms",
        ]),
        Some("cli_ssh") => keys.extend(["sortie_contient", "invite_finale", "duree_max_ms"]),
        Some("parallele") | Some("wait") => keys.push("duree_max_ms"),
        Some("programme") => keys.extend(["code_sortie", "sortie_contient", "duree_max_ms"]),
        Some("comparer") => keys.extend(["ok", "identique", "duree_max_ms"]),
        Some("connecter") => keys.extend([
            "ok",
            "echec_connexion",
            "capacites_contiennent",
            "duree_max_ms",
        ]),
        Some("gnmi") => keys.extend([
            "ok",
            "valeurs",
            "code_grpc",
            "message_grpc_contient",
            "version_gnmi",
            "encodages_contiennent",
            "duree_max_ms",
        ]),
        Some("kit") => keys.extend(["verdicts_kit", "niveau_atteint", "duree_max_ms"]),
        Some("rpc") | Some("get-config") | Some("get") => {
            keys.extend(["ok", "erreur", "contient_xml", "egal_xml", "duree_max_ms"])
        }
        Some("edit-config")
        | Some("copy-config")
        | Some("delete-config")
        | Some("lock")
        | Some("unlock")
        | Some("commit")
        | Some("discard-changes")
        | Some("close-session")
        | Some("kill-session") => keys.extend(["ok", "erreur", "duree_max_ms"]),
        Some("capturer") => keys.push("duree_max_ms"),
        _ => keys.extend(all_of_them),
    }
    reading.unknown_keys(table, &keys, &context);
    let mut expected = Expected {
        ok: reading.boolean(table, "ok", &context).unwrap_or(false),
        ok_explicit: action == Some("gnmi") && table.contains_key("ok"),
        connection_failure: reading
            .boolean(table, "echec_connexion", &context)
            .unwrap_or(false),
        identical: reading.boolean(table, "identique", &context),
        ..Expected::default()
    };
    expected.contains_xml = reading.source_xml_optional(table, "contient_xml", &context);
    expected.equal_xml = reading.source_xml_optional(table, "egal_xml", &context);
    if let Some(value) = table.get("capacites_contiennent") {
        expected.capabilities_contain = reading.list_texts(value, &context);
    }
    if let Some(value) = table.get("sortie_contient") {
        expected.output_contains = reading.list_texts(value, &context);
    }
    if let Some(value) = table.get("code_sortie") {
        match value.as_i64().and_then(|n| i32::try_from(n).ok()) {
            Some(code) => expected.exit_code = Some(code),
            None => reading.problem(format!("{context} : « code_sortie » doit être un entier")),
        }
    }
    if let Some(value) = table.get("erreur") {
        expected.error = read_expected_error(value, &context, reading);
    }
    if let Some(v) = table.get("valeurs") {
        match serde_json::to_value(v) {
            Ok(serde_json::Value::Array(values)) => expected.values = Some(values),
            _ => reading.problem(format!("{context} : « valeurs » doit être une liste JSON")),
        }
    }
    expected.code_grpc = reading.text(table, "code_grpc", &context, false);
    if let Some(code) = &expected.code_grpc
        && !matches!(
            code.as_str(),
            "OK" | "CANCELLED"
                | "UNKNOWN"
                | "INVALID_ARGUMENT"
                | "DEADLINE_EXCEEDED"
                | "NOT_FOUND"
                | "ALREADY_EXISTS"
                | "PERMISSION_DENIED"
                | "RESOURCE_EXHAUSTED"
                | "FAILED_PRECONDITION"
                | "ABORTED"
                | "OUT_OF_RANGE"
                | "UNIMPLEMENTED"
                | "INTERNAL"
                | "UNAVAILABLE"
                | "DATA_LOSS"
                | "UNAUTHENTICATED"
        )
    {
        reading.problem(format!("{context} : code gRPC inconnu « {code} »"));
    }
    if let Some(v) = table.get("message_grpc_contient") {
        expected.grpc_contains_message = reading.list_texts(v, &context);
    }
    expected.version_gnmi = reading.text(table, "version_gnmi", &context, false);
    if let Some(v) = table.get("encodages_contiennent") {
        expected.encodings_contain = reading.list_texts(v, &context);
    }
    expected.level_reached = reading.text(table, "niveau_atteint", &context, false);
    if let Some(v) = table.get("verdicts_kit") {
        if let Some(m) = v.as_mapping() {
            for (k, v) in m {
                match (k.as_str(), v.as_str()) {
                    (Some(k), Some(v)) if matches!(v, "succeeded" | "echoue" | "non-applicable") => {
                        expected.verdicts_kit.insert(k.into(), v.into());
                    }
                    _ => reading.problem(format!("{context} : verdict de kit invalide")),
                }
            }
        } else {
            reading.problem(format!(
                "{context} : « verdicts_kit » doit être un dictionnaire"
            ));
        }
    }
    expected.status = table
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok());
    if let Some(v) = table.get("statut_parmi") {
        expected.status_among = reading
            .list_texts(v, &context)
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
    }
    if let Some(v) = table
        .get("en_tetes_contiennent")
        .and_then(Value::as_mapping)
    {
        for (k, v) in v {
            if let (Some(k), Some(v)) = (k.as_str(), text_of(v)) {
                expected
                    .in_headers_contain
                    .insert(k.to_ascii_lowercase(), v);
            }
        }
    }
    expected.json_body_contains = table
        .get("corps_json_contient")
        .and_then(|v| serde_json::to_value(v).ok());
    expected.json_body_equal = table.get("corps_json_egal").and_then(text_of);
    expected.xml_body_equal = table.get("egal_xml").and_then(text_of);
    expected.empty_body = reading
        .boolean(table, "corps_vide", &context)
        .unwrap_or(false);
    expected.result_contains = table
        .get("resultat_contient")
        .and_then(|v| serde_json::to_value(v).ok());
    expected.error_type = table.get("erreur_type").and_then(text_of);
    expected.cookie_set = reading
        .boolean(table, "cookie_pose", &context)
        .unwrap_or(false);
    expected.cookie_secured = reading
        .boolean(table, "cookie_securise", &context)
        .unwrap_or(false);
    expected.prompt_final = table.get("invite_finale").and_then(text_of);
    expected.max_duration_ms = table.get("duree_max_ms").and_then(Value::as_u64);
    Some(expected)
}

fn read_expected_error(
    value: &Value,
    context: &str,
    reading: &mut Read,
) -> Option<ExpectedError> {
    let context = format!("{context}, « erreur »");
    let table = value.as_mapping().or_else(|| {
        reading.problem(format!(
            "{context} : un dictionnaire {{type, tag}} est attendu"
        ));
        None
    })?;
    reading.unknown_keys(table, &["type", "tag"], &context);
    let text_type = reading.text(table, "type", &context, true)?;
    let text_tag = reading.text(table, "tag", &context, true)?;
    let error_type = match text_type.as_str() {
        "transport" => Some(ErrorType::Transport),
        "rpc" => Some(ErrorType::Rpc),
        "protocol" => Some(ErrorType::Protocol),
        "application" => Some(ErrorType::Application),
        other => {
            reading.problem(format!("{context} : type inconnu « {other} »"));
            None
        }
    };
    let tag = TagError::from_text(&text_tag);
    if tag.is_none() {
        reading.problem(format!("{context} : tag inconnu « {text_tag} »"));
    }
    Some(ExpectedError {
        error_type: error_type?,
        tag: tag?,
    })
}

fn read_action(key: &str, value: &Value, context: &str, reading: &mut Read) -> Option<Action> {
    let context = format!("{context}, action « {key} »");
    let empty = Mapping::new();
    let table = reading.table(value, &empty, &context)?;
    match key {
        "connecter" => without_argument(table, &context, reading, Action::Connect),
        "commit" => without_argument(table, &context, reading, Action::Commit),
        "discard-changes" => without_argument(table, &context, reading, Action::DiscardChanges),
        "close-session" => without_argument(table, &context, reading, Action::CloseSession),
        "rpc" => {
            reading.unknown_keys(table, &["xml", "fichier"], &context);
            match (table.get("xml"), table.get("fichier")) {
                (Some(xml), None) => match xml.as_str() {
                    Some(xml) => Some(Action::Rpc {
                        content: SourceXml::Xml(xml.to_string()),
                    }),
                    None => {
                        reading.problem(format!("{context} : « xml » doit être un texte"));
                        None
                    }
                },
                (None, Some(file)) => match file.as_str() {
                    Some(file) => Some(Action::Rpc {
                        content: SourceXml::File(file.trim().to_string()),
                    }),
                    None => {
                        reading.problem(format!("{context} : « fichier » doit être un texte"));
                        None
                    }
                },
                _ => {
                    reading.problem(format!(
                        "{context} : exactement un de « xml » et « fichier »"
                    ));
                    None
                }
            }
        }
        "get-config" => {
            reading.unknown_keys(table, &["source", "filtre"], &context);
            let source = reading.datastore(table, "source", &context);
            let filter = reading.source_xml_optional(table, "filtre", &context);
            Some(Action::GetConfig {
                source: source?,
                filter,
            })
        }
        "edit-config" => {
            reading.unknown_keys(
                table,
                &["target", "config", "operation_defaut", "option_erreur"],
                &context,
            );
            let target = reading.datastore(table, "target", &context);
            let config = reading.source_xml_required(table, "config", &context);
            let default_operation = read_default_operation(table, &context, reading);
            let option_error = read_option_error(table, &context, reading);
            Some(Action::EditConfig {
                target: target?,
                config: config?,
                default_operation: default_operation?,
                option_error: option_error?,
            })
        }
        "copy-config" => {
            reading.unknown_keys(table, &["target", "source"], &context);
            let target = reading.datastore(table, "target", &context);
            let source = reading.source_xml_required(table, "source", &context);
            Some(Action::CopyConfig {
                target: target?,
                source: source?,
            })
        }
        "delete-config" | "lock" | "unlock" => {
            reading.unknown_keys(table, &["datastore"], &context);
            let datastore = reading.datastore(table, "datastore", &context)?;
            Some(match key {
                "delete-config" => Action::DeleteConfig { datastore },
                "lock" => Action::Lock { datastore },
                _ => Action::Unlock { datastore },
            })
        }
        "get" => {
            reading.unknown_keys(table, &["filtre"], &context);
            Some(Action::Get {
                filter: reading.source_xml_optional(table, "filtre", &context),
            })
        }
        "gnmi" => {
            let command = serde_json::to_value(table).unwrap_or(serde_json::Value::Null);
            Some(Action::Gnmi {
                command: GnmiCommand(command),
            })
        }
        "kit" => {
            reading.unknown_keys(table, &["profile", "controles"], &context);
            let profile = reading.text(table, "profile", &context, true)?;
            if !relative_path_on(&profile) {
                reading.problem(format!(
                    "{context} : profil « {profile} » hors du dossier du scénario"
                ));
            }
            let checks = match table.get("controles") {
                Some(v) => reading.list_texts(v, &context),
                None => {
                    reading.problem(format!("{context} : « controles » est obligatoire"));
                    Vec::new()
                }
            };
            if checks.is_empty() {
                reading.problem(format!("{context} : au moins un contrôle est requis"));
            }
            for code in &checks {
                if !matches!(
                    code.as_str(),
                    "KIT-01"
                        | "KIT-02"
                        | "KIT-03"
                        | "KIT-04"
                        | "KIT-05"
                        | "KIT-06"
                        | "KIT-07"
                        | "KIT-08"
                        | "KIT-09"
                        | "KIT-10"
                        | "KIT-11"
                        | "KIT-12"
                        | "KIT-13"
                        | "KIT-14"
                ) {
                    reading.problem(format!("{context} : contrôle inconnu « {code} »"));
                }
            }
            Some(Action::Kit { profile, checks })
        }
        "restconf" => read_restconf(table, &context, reading),
        "jsonrpc" => read_jsonrpc(table, &context, reading),
        "cli_ssh" => read_cli_ssh(table, &context, reading),
        "parallele" => read_parallel(table, &context, reading),
        "kill-session" => {
            reading.unknown_keys(table, &["session_de"], &context);
            Some(Action::KillSession {
                session_of: reading.text(table, "session_de", &context, true)?,
            })
        }
        "capturer" => read_capture(table, &context, reading),
        "comparer" => read_compare(table, &context, reading),
        "wait" => {
            reading.unknown_keys(table, &["secondes"], &context);
            match table.get("secondes") {
                Some(value) => Some(Action::Wait {
                    seconds: reading
                        .count::<u64>(value, &format!("{context}, « secondes »"))?,
                }),
                None => {
                    reading.problem(format!("{context} : « secondes » est obligatoire"));
                    None
                }
            }
        }
        _ => {
            reading.unknown_keys(table, &["name", "arguments"], &context);
            let name = reading.text(table, "name", &context, true);
            let arguments = match table.get("arguments") {
                Some(value) => reading.list_texts(value, &format!("{context}, « arguments »")),
                None => Vec::new(),
            };
            Some(Action::Program {
                name: name?,
                arguments,
            })
        }
    }
}

fn read_restconf(table: &Mapping, context: &str, reading: &mut Read) -> Option<Action> {
    reading.unknown_keys(
        table,
        &["methode", "path", "parametres", "en_tetes", "corps"],
        context,
    );
    let method = reading.text(table, "methode", context, true)?;
    let path = reading.text(table, "path", context, true)?;
    let read_map = |key: &str| -> BTreeMap<String, String> {
        table
            .get(key)
            .and_then(Value::as_mapping)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| Some((k.as_str()?.to_string(), text_of(v)?)))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut body = None;
    if let Some(v) = table.get("corps") {
        if let Some(m) = v.as_mapping() {
            if let Some(j) = m.get("json") {
                body = serde_json::to_value(j).ok().map(HttpBody::Json);
            } else if let Some(x) = m.get("xml").and_then(text_of) {
                body = Some(HttpBody::Xml(x));
            } else if let Some(x) = m.get("fichier").and_then(text_of) {
                body = Some(HttpBody::File(x));
            }
        } else if let Some(s) = text_of(v) {
            body = Some(HttpBody::File(s));
        }
    }
    Some(Action::Restconf {
        method,
        path,
        parameters: read_map("parametres"),
        in_headers: read_map("en_tetes"),
        body,
    })
}

fn read_jsonrpc(table: &Mapping, context: &str, reading: &mut Read) -> Option<Action> {
    reading.unknown_keys(table, &["methode", "parametres"], context);
    let method = reading.text(table, "methode", context, true)?;
    let parameters = table
        .get("parametres")
        .and_then(|v| serde_json::to_value(v).ok())
        .unwrap_or(JsonValue::Null);
    Some(Action::Jsonrpc {
        method,
        parameters,
    })
}

fn read_cli_ssh(table: &Mapping, context: &str, reading: &mut Read) -> Option<Action> {
    reading.unknown_keys(table, &["lignes", "timeout_s"], context);
    let lines = table
        .get("lignes")
        .map(|v| reading.list_texts(v, context))
        .unwrap_or_else(|| {
            reading.problem(format!("{context} : « lignes » est obligatoire"));
            Vec::new()
        });
    let timeout_s = table.get("timeout_s").and_then(Value::as_u64);
    Some(Action::CliSsh { lines, timeout_s })
}

fn read_parallel(table: &Mapping, context: &str, reading: &mut Read) -> Option<Action> {
    reading.unknown_keys(table, &["repetitions", "branches"], context);
    let repetitions = table
        .get("repetitions")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    let mut branches = Vec::new();
    if let Some(list) = table.get("branches").and_then(Value::as_sequence) {
        for (i, value) in list.iter().enumerate() {
            let Some(m) = value.as_mapping() else {
                reading.problem(format!("{context} : branche {} invalide", i + 1));
                continue;
            };
            let target = m.get("target").and_then(text_of).unwrap_or_default();
            let session = m
                .get("session")
                .and_then(text_of)
                .unwrap_or_else(|| "principale".into());
            let expected = m.get("expected").and_then(|v| {
                let action = ["restconf", "jsonrpc", "cli_ssh"]
                    .into_iter()
                    .find(|key| m.contains_key(*key));
                read_expected(v, context, reading, action)
            });
            let mut action = None;
            for key in ["restconf", "jsonrpc", "cli_ssh"] {
                if let Some(v) = m.get(key) {
                    action = read_action(key, v, context, reading).map(Box::new);
                }
            }
            if let Some(action) = action {
                branches.push(Branch {
                    target,
                    session,
                    action,
                    expected,
                });
            } else {
                reading.problem(format!(
                    "{context} : action manquante dans la branche {}",
                    i + 1
                ));
            }
        }
    } else {
        reading.problem(format!("{context} : « branches » doit être une liste"));
    }
    Some(Action::Parallel {
        repetitions,
        branches,
    })
}

fn without_argument(
    table: &Mapping,
    context: &str,
    reading: &mut Read,
    action: Action,
) -> Option<Action> {
    reading.unknown_keys(table, &[], context);
    Some(action)
}

fn read_default_operation(
    table: &Mapping,
    context: &str,
    reading: &mut Read,
) -> Option<OperationDefault> {
    let Some(text) = reading.text(table, "operation_defaut", context, false) else {
        return if table.contains_key("operation_defaut") {
            None
        } else {
            Some(OperationDefault::Merge)
        };
    };
    match text.as_str() {
        "merge" => Some(OperationDefault::Merge),
        "replace" => Some(OperationDefault::Replace),
        "none" => Some(OperationDefault::NoneEntry),
        other => {
            reading.problem(format!(
                "{context} : operation_defaut inconnue « {other} » (merge, replace ou none)"
            ));
            None
        }
    }
}

fn read_option_error(
    table: &Mapping,
    context: &str,
    reading: &mut Read,
) -> Option<ErrorOption> {
    let Some(text) = reading.text(table, "option_erreur", context, false) else {
        return if table.contains_key("option_erreur") {
            None
        } else {
            Some(ErrorOption::StopOnError)
        };
    };
    match text.as_str() {
        "stop-on-error" => Some(ErrorOption::StopOnError),
        "continue-on-error" => Some(ErrorOption::ContinueOnError),
        "rollback-on-error" => Some(ErrorOption::RollbackOnError),
        other => {
            reading.problem(format!(
                "{context} : option_erreur inconnue « {other} » (stop-on-error, continue-on-error ou rollback-on-error)"
            ));
            None
        }
    }
}

fn read_capture(table: &Mapping, context: &str, reading: &mut Read) -> Option<Action> {
    reading.unknown_keys(table, &["config", "reponse", "journal", "to"], context);
    let to = reading.text(table, "to", context, true);
    let present_entries: Vec<&str> = ["config", "reponse", "journal"]
        .into_iter()
        .filter(|c| table.contains_key(*c))
        .collect();
    if present_entries.len() != 1 {
        reading.problem(format!(
            "{context} : exactement un de « config », « reponse » et « journal »"
        ));
        return None;
    }
    let empty = Mapping::new();
    let value = table.get(present_entries[0])?;
    let content_context = format!("{context}, « {} »", present_entries[0]);
    let content = match present_entries[0] {
        "config" => {
            let internal = reading.table(value, &empty, &content_context)?;
            reading.unknown_keys(internal, &["datastore", "filtre"], &content_context);
            let datastore = reading.datastore(internal, "datastore", &content_context);
            let filter = reading.source_xml_optional(internal, "filtre", &content_context);
            RequestedCapture::Config {
                datastore: datastore?,
                filter,
            }
        }
        "reponse" => {
            let internal = reading.table(value, &empty, &content_context)?;
            reading.unknown_keys(
                internal,
                &["etape", "selecteur", "texte_xml"],
                &content_context,
            );
            let step = reading.text(internal, "etape", &content_context, true);
            let selector = reading.text(internal, "selecteur", &content_context, false);
            let xml_text = reading
                .boolean(internal, "texte_xml", &content_context)
                .unwrap_or(false);
            RequestedCapture::Response {
                step: step?,
                selector,
                xml_text,
            }
        }
        _ => {
            let internal = reading.table(value, &empty, &content_context)?;
            reading.unknown_keys(internal, &[], &content_context);
            RequestedCapture::Log
        }
    };
    Some(Action::Capture {
        content,
        to: to?,
    })
}

fn read_compare(table: &Mapping, context: &str, reading: &mut Read) -> Option<Action> {
    reading.unknown_keys(table, &["a", "b", "aspects", "rules"], context);
    let a = reading.text(table, "a", context, true);
    let b = reading.text(table, "b", context, true);
    let rules = reading.text(table, "rules", context, false);
    let aspects = match table.get("aspects") {
        None => vec![Aspect::Config, Aspect::Exchanges, Aspect::Plan],
        Some(value) => {
            let mut aspects = Vec::new();
            for text in reading.list_texts(value, &format!("{context}, « aspects »")) {
                match text.as_str() {
                    "config" => aspects.push(Aspect::Config),
                    "echanges" => aspects.push(Aspect::Exchanges),
                    "plan" => aspects.push(Aspect::Plan),
                    other => reading.problem(format!(
                        "{context} : aspect inconnu « {other} » (config, echanges ou plan)"
                    )),
                }
            }
            if aspects.is_empty() {
                reading.problem(format!("{context} : au moins un aspect est obligatoire"));
            }
            aspects
        }
    };
    Some(Action::Compare {
        a: a?,
        b: b?,
        aspects,
        rules,
    })
}

// ---------------------------------------------------------------------------------------
// Contrôle sémantique
// ---------------------------------------------------------------------------------------

/// Suivi des captures écrites par les étapes déjà passées.
#[derive(Default)]
struct Captures {
    written_items: Vec<String>,
    /// Une capture porte un nom calculé (`${...}`) : le contrôle ne peut plus conclure.
    dynamic_items: bool,
}

impl Captures {
    fn note(&mut self, path: &str) {
        if path.contains("${") {
            self.dynamic_items = true;
        } else {
            self.written_items.push(remove_prefix(path).to_string());
        }
    }

    fn written_file(&self, path: &str) -> bool {
        self.dynamic_items || self.written_items.iter().any(|e| e == remove_prefix(path))
    }

    fn folder_written(&self, folder: &str) -> bool {
        let folder = remove_prefix(folder).trim_end_matches('/');
        self.dynamic_items
            || self
                .written_items
                .iter()
                .any(|e| e == folder || e.starts_with(&format!("{folder}/")))
    }
}

fn remove_prefix(path: &str) -> &str {
    path.strip_prefix(CAPTURE_PREFIX).unwrap_or(path)
}

/// Un chemin de capture reste-t-il dans le dossier de captures ?
fn relative_path_on(path: &str) -> bool {
    let p = Path::new(path);
    !path.is_empty()
        && p.components().all(|c| {
            matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
}

impl Scenario {
    fn verify_internal(&self) -> Vec<Problem> {
        let mut problems: Vec<Problem> = Vec::new();
        let mut problem = |step: Option<&str>, message: String| {
            problems.push(Problem {
                path: None,
                step: step.map(str::to_string),
                message,
            });
        };
        for (name, value) in &self.variables {
            if secret_name(name) && !is_reference(value) {
                problem(
                    None,
                    format!(
                        "variables : « {name} » est un secret, sa valeur doit être une référence ${{NAME}} (jamais un littéral)"
                    ),
                );
            }
        }
        for id in &self.requirements {
            if !requirement_valid(id) || (id.starts_with("RFC") && !id.contains('-')) {
                problem(None, format!("exigences : identifiant « {id} » mal formé"));
            }
        }
        for (name, target) in &self.targets {
            match target {
                Target::Netconf(c) => {
                    if !is_reference(&c.password) {
                        problem(
                            None,
                            format!(
                                "cible « {name} » : mot_de_passe doit être une référence ${{NAME}} (jamais un littéral)"
                            ),
                        );
                    }
                    if let ValueOrReference::Reference(r) = &c.port
                        && !is_reference(r)
                    {
                        problem(
                            None,
                            format!("cible « {name} » : référence « {r} » mal formée (port)"),
                        );
                    }
                    if let Some(ValueOrReference::Reference(r)) = &c.timeout_s
                        && !is_reference(r)
                    {
                        problem(
                            None,
                            format!("cible « {name} » : référence « {r} » mal formée (delai_s)"),
                        );
                    }
                }
                Target::Simulator(c) => {
                    for (field, path) in [
                        ("config_initiale", &c.config_initial),
                        ("schema", &c.schema),
                        ("comportements", &c.behaviors),
                    ] {
                        if let Some(path) = path
                            && !path.contains("${")
                            && !self.folder.join(path).is_file()
                        {
                            problem(
                                None,
                                format!(
                                    "cible « {name} » : {field} : fichier « {path} » introuvable"
                                ),
                            );
                        }
                    }
                }
                Target::GnmiSimulator(_) => {}
                Target::Http(c) => {
                    if !is_reference(&c.password) {
                        problem(
                            None,
                            format!(
                                "cible « {name} » : mot_de_passe doit être une référence ${{NAME}}"
                            ),
                        );
                    }
                    if c.authority.is_none() && c.fingerprint.is_none() {
                        problem(
                            None,
                            format!("cible « {name} » : TLS exige « autorite » ou « empreinte »"),
                        );
                    }
                    if let ValueOrReference::Reference(r) = &c.port
                        && !is_reference(r)
                    {
                        problem(
                            None,
                            format!("cible « {name} » : référence de port « {r} » mal formée"),
                        );
                    }
                }
                Target::Ssh(c) => {
                    if !is_reference(&c.password) {
                        problem(
                            None,
                            format!(
                                "cible « {name} » : mot_de_passe doit être une référence ${{NAME}}"
                            ),
                        );
                    }
                    if c.fingerprint.is_none() {
                        problem(
                            None,
                            format!("cible « {name} » : empreinte de clé SSH obligatoire"),
                        );
                    }
                    if let ValueOrReference::Reference(r) = &c.port
                        && !is_reference(r)
                    {
                        problem(
                            None,
                            format!("cible « {name} » : référence de port « {r} » mal formée"),
                        );
                    }
                }
            }
        }

        let mut seen_items: BTreeSet<&str> = BTreeSet::new();
        let mut sessions: BTreeMap<(String, String), bool> = BTreeMap::new();
        let mut captures = Captures::default();
        let all_retained: BTreeSet<String> = self
            .steps
            .iter()
            .flat_map(|e| e.retain.keys().cloned())
            .collect();
        let mut retained_items: BTreeSet<String> = BTreeSet::new();
        for step in &self.steps {
            let name = Some(step.name.as_str());
            if let Action::Restconf { in_headers, .. } = &step.action {
                let authorizations = in_headers
                    .keys()
                    .filter(|k| k.eq_ignore_ascii_case("authorization"))
                    .count();
                if authorizations > 1 {
                    problem(
                        name,
                        "plusieurs en-têtes Authorization dans une étape RESTCONF".to_string(),
                    );
                }
            }
            if !seen_items.insert(step.name.as_str()) {
                problem(
                    name,
                    format!(
                        "le nom d'étape « {} » est utilisé plusieurs fois",
                        step.name
                    ),
                );
            }
            self.verify_references(step, &mut problem);
            let action_text = format!("{:?}", step.action);
            let mut remains = action_text.as_str();
            while let Some(start) = remains.find("${") {
                let after = &remains[start + 2..];
                if let Some(end) = after.find('}') {
                    let variable = &after[..end];
                    if all_retained.contains(variable) && !retained_items.contains(variable) {
                        problem(
                            name,
                            format!("variable « {variable} » utilisée avant d'être retenue"),
                        );
                    }
                    remains = &after[end + 1..];
                } else {
                    break;
                }
            }
            self.verify_target_and_session(step, &mut sessions, &mut problem);
            self.verify_files(step, &mut captures, &seen_items, &mut problem);
            retained_items.extend(step.retain.keys().cloned());
        }
        problems
    }

    fn verify_references(&self, step: &Step, problem: &mut impl FnMut(Option<&str>, String)) {
        let name = Some(step.name.as_str());
        let mut check = |field: &str, value: &ValueOrReference<u64>| {
            if let ValueOrReference::Reference(r) = value
                && !is_reference(r)
            {
                problem(name, format!("référence « {r} » mal formée ({field})"));
            }
        };
        if let Some(timeout) = &step.timeout_s {
            check("timeout_s", timeout);
        }
        if let Action::Wait { seconds } = &step.action {
            check("secondes", seconds);
        }
    }

    fn verify_target_and_session(
        &self,
        step: &Step,
        sessions: &mut BTreeMap<(String, String), bool>,
        problem: &mut impl FnMut(Option<&str>, String),
    ) {
        let name = Some(step.name.as_str());
        if let Action::Program { name: program, .. } = &step.action
            && !program_authorized(program)
        {
            problem(
                name,
                format!("programme « {program} » : seuls les binaires nos-* sont permis"),
            );
        }
        if let Action::Parallel {
            repetitions,
            branches,
        } = &step.action
        {
            if *repetitions == 0 || *repetitions > 1000 {
                problem(
                    name,
                    "parallele : repetitions doit être entre 1 et 1000".to_string(),
                );
            }
            if branches.is_empty() || branches.len() > 16 {
                problem(
                    name,
                    "parallele : il faut entre 1 et 16 branches".to_string(),
                );
            }
            for (i, branch) in branches.iter().enumerate() {
                let ok = parallel_branch_valid(
                    self.targets.get(&branch.target),
                    branch.action.as_ref(),
                );
                if !ok {
                    problem(
                        name,
                        format!(
                            "branche {} : cible « {} » incompatible avec son action",
                            i + 1,
                            branch.target
                        ),
                    );
                }
            }
            return;
        }
        let network = match &step.action {
            Action::Gnmi { .. } | Action::Kit { .. } => false,
            Action::Capture { content, .. } => !matches!(content, RequestedCapture::Response { .. }),
            Action::Compare { .. } | Action::Wait { .. } | Action::Program { .. } => false,
            _ => true,
        };
        if !network {
            if matches!(step.action, Action::Gnmi { .. } | Action::Kit { .. }) {
                match step.target.as_deref().and_then(|c| self.targets.get(c)) {
                    None => problem(
                        name,
                        "la cible de l'étape est obligatoire et doit exister".to_string(),
                    ),
                    Some(Target::GnmiSimulator(_)) => {}
                    Some(_) => problem(
                        name,
                        "les étapes gnmi et kit exigent une cible simulateur-gnmi".to_string(),
                    ),
                }
            }
            return;
        }
        let Some(target) = &step.target else {
            problem(
                name,
                "la cible de l'étape est obligatoire pour cette action".to_string(),
            );
            return;
        };
        if !self.targets.contains_key(target) {
            problem(name, format!("cible « {target} » inconnue"));
            return;
        }
        let type_ok = match (&self.targets[target], &step.action) {
            (Target::Http(_), Action::Restconf { .. } | Action::Jsonrpc { .. }) => true,
            (Target::Ssh(_), Action::CliSsh { .. }) => true,
            (
                Target::Netconf(_) | Target::Simulator(_),
                Action::Restconf { .. } | Action::Jsonrpc { .. } | Action::CliSsh { .. },
            ) => false,
            (_, Action::Parallel { .. }) => true,
            (Target::Http(_) | Target::Ssh(_), _) => false,
            _ => true,
        };
        if !type_ok {
            problem(
                name,
                format!("cible « {target} » incompatible avec l'action de l'étape"),
            );
            return;
        }
        if matches!(
            step.action,
            Action::Restconf { .. } | Action::Jsonrpc { .. } | Action::CliSsh { .. }
        ) {
            return;
        }
        let key = (target.clone(), step.session.clone());
        match &step.action {
            Action::Connect => {
                sessions.insert(key, true);
            }
            Action::Capture {
                content: RequestedCapture::Log,
                ..
            } => {
                if !sessions.contains_key(&key) {
                    problem(
                        name,
                        format!(
                            "session « {} » utilisée avant son « connecter »",
                            step.session
                        ),
                    );
                }
            }
            action => {
                if sessions.get(&key) != Some(&true) {
                    problem(
                        name,
                        format!(
                            "session « {} » de la cible « {target} » non ouverte à cette étape",
                            step.session
                        ),
                    );
                }
                if let Action::KillSession { session_of } = action
                    && sessions.get(&(target.clone(), session_of.clone())) != Some(&true)
                {
                    problem(name, format!("session « {session_of} » à tuer non ouverte"));
                }
                if matches!(action, Action::CloseSession) {
                    sessions.insert(key, false);
                }
            }
        }
    }

    fn verify_source(
        &self,
        name: Option<&str>,
        field: &str,
        source: &SourceXml,
        xml_unique: bool,
        captures: &Captures,
        problem: &mut impl FnMut(Option<&str>, String),
    ) {
        match source {
            SourceXml::File(path) => {
                if path.starts_with(CAPTURE_PREFIX) {
                    if !captures.written_file(path) {
                        problem(
                            name,
                            format!("{field} : « {path} » lue avant d'être écrite par une étape"),
                        );
                    }
                } else if !path.contains("${") && !self.folder.join(path).is_file() {
                    problem(name, format!("{field} : fichier « {path} » introuvable"));
                }
            }
            SourceXml::Xml(xml) => {
                if xml_unique
                    && !xml.contains("${")
                    && let Err(e) = NodeXml::parse(xml)
                {
                    problem(name, format!("{field} : XML invalide ({e})"));
                }
            }
        }
    }

    fn verify_files(
        &self,
        step: &Step,
        captures: &mut Captures,
        previous_steps: &BTreeSet<&str>,
        problem: &mut impl FnMut(Option<&str>, String),
    ) {
        let name = Some(step.name.as_str());
        match &step.action {
            Action::Gnmi { command } => {
                if let Some(expected) = &step.expected {
                    for code in expected.verdicts_kit.keys() {
                        if !matches!(
                            code.as_str(),
                            "KIT-01"
                                | "KIT-02"
                                | "KIT-03"
                                | "KIT-04"
                                | "KIT-05"
                                | "KIT-06"
                                | "KIT-07"
                                | "KIT-08"
                                | "KIT-09"
                                | "KIT-10"
                                | "KIT-11"
                                | "KIT-12"
                                | "KIT-13"
                                | "KIT-14"
                        ) {
                            problem(name, format!("verdict_kit : contrôle inconnu « {code} »"));
                        }
                    }
                }
                for error in gnmi::verify(command.value(), step.expected.as_ref()) {
                    problem(name, error);
                }
            }
            Action::Kit { profile, checks } => {
                if !self.folder.join(profile).is_dir() {
                    problem(name, format!("profil « {profile} » introuvable"));
                }
                if let Some(expected) = &step.expected {
                    for code in expected.verdicts_kit.keys() {
                        if !checks.contains(code) {
                            problem(
                                name,
                                format!(
                                    "attendu.verdicts_kit : contrôle {code} absent de controles"
                                ),
                            );
                        }
                    }
                }
            }
            Action::Restconf {
                body: Some(HttpBody::File(path)),
                ..
            } => {
                self.verify_source(
                    name,
                    "corps",
                    &SourceXml::File(path.clone()),
                    false,
                    captures,
                    problem,
                );
            }
            Action::Restconf { .. }
            | Action::Jsonrpc { .. }
            | Action::CliSsh { .. }
            | Action::Parallel { .. } => {}
            Action::Rpc { content } => {
                self.verify_source(name, "rpc", content, false, captures, problem)
            }
            Action::GetConfig {
                filter: Some(filter),
                ..
            }
            | Action::Get {
                filter: Some(filter),
            } => self.verify_source(name, "filtre", filter, false, captures, problem),
            Action::EditConfig { config, .. } => {
                self.verify_source(name, "config", config, false, captures, problem);
            }
            Action::CopyConfig { source, .. } => {
                self.verify_source(name, "source", source, false, captures, problem);
            }
            _ => {}
        }
        if let Some(expected) = &step.expected {
            if let Some(source) = &expected.contains_xml {
                self.verify_source(name, "contient_xml", source, true, captures, problem);
            }
            if let Some(source) = &expected.equal_xml {
                self.verify_source(name, "egal_xml", source, true, captures, problem);
            }
        }
        match &step.action {
            Action::Capture { content, to } => {
                if !to.contains("${") && !relative_path_on(to) {
                    problem(
                        name,
                        format!("vers : chemin « {to} » hors du dossier de captures"),
                    );
                }
                match content {
                    RequestedCapture::Config {
                        filter: Some(filter),
                        ..
                    } => self.verify_source(name, "filtre", filter, false, captures, problem),
                    RequestedCapture::Response {
                        step: targeted,
                        selector,
                        ..
                    } => {
                        if !previous_steps.contains(targeted.as_str()) || targeted == &step.name {
                            problem(
                                name,
                                format!(
                                    "reponse : l'étape « {targeted} » n'existe pas avant celle-ci"
                                ),
                            );
                        }
                        if let Some(selector) = selector
                            && !selector.contains("${")
                            && let Err(e) = Selector::parse(selector)
                        {
                            problem(name, format!("selecteur « {selector} » invalide ({e})"));
                        }
                    }
                    _ => {}
                }
                captures.note(to);
            }
            Action::Compare { a, b, rules, .. } => {
                for (field, folder) in [("a", a), ("b", b)] {
                    if !folder.contains("${") && !captures.folder_written(folder) {
                        problem(
                            name,
                            format!(
                                "comparer : le dossier « {folder} » ({field}) n'est écrit par aucune étape précédente"
                            ),
                        );
                    }
                }
                if let Some(rules) = rules {
                    let source = SourceXml::File(rules.clone());
                    self.verify_source(name, "rules", &source, false, captures, problem);
                }
            }
            _ => {}
        }
        if let Some(sub) = &step.capture_sub {
            captures.note(sub);
        }
    }
}

/// Environnement transmis à un programme lancé par `program` : `PATH`, `HOME` et `LANG` (pris
/// dans `options`, puis dans le processus ; `PATH` et `HOME` ont une valeur par défaut), plus les
/// variables que le scénario nomme explicitement. Rien d'autre : les secrets de l'environnement
/// du processus n'atteignent pas l'enfant.
fn program_environment(
    options: &BTreeMap<String, String>,
    named_items: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut environment = BTreeMap::new();
    for (key, default_value) in [
        ("PATH", Some("/usr/bin:/bin")),
        ("HOME", Some("/tmp")),
        ("LANG", None),
    ] {
        let value = options
            .get(key)
            .cloned()
            .or_else(|| std::env::var(key).ok())
            .or_else(|| default_value.map(str::to_string));
        if let Some(value) = value {
            environment.insert(key.to_string(), value);
        }
    }
    environment.extend(named_items.clone());
    environment
}

/// Un programme est autorisé s'il s'appelle `nos-...` et ne contient aucun séparateur.
fn program_authorized(name: &str) -> bool {
    name.starts_with("nos-")
        && name.len() > 4
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

// ---------------------------------------------------------------------------------------
// Variables ${NOM}
// ---------------------------------------------------------------------------------------

/// Erreur de remplacement d'une référence `${NAME}`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SubstitutionError {
    /// La variable n'est définie nulle part.
    Missing(String),
    /// La référence est mal formée (imbriquée, non fermée, nom invalide).
    Syntax(String),
}

/// Remplace chaque `${NAME}` de `text` par la valeur que donne `value_of`.
fn substitute(
    text: &str,
    value_of: &dyn Fn(&str) -> Option<String>,
) -> Result<String, SubstitutionError> {
    let mut output = String::with_capacity(text.len());
    let mut remains = text;
    while let Some(start) = remains.find("${") {
        output.push_str(&remains[..start]);
        let after = &remains[start + 2..];
        let Some(end) = after.find('}') else {
            return Err(SubstitutionError::Syntax(format!(
                "référence « ${{ » non fermée dans « {} »",
                extracted(&remains[start..])
            )));
        };
        let name = &after[..end];
        if name.contains("${") {
            return Err(SubstitutionError::Syntax(format!(
                "références imbriquées dans « {} »",
                extracted(&remains[start..])
            )));
        }
        if !is_identifier(name) {
            return Err(SubstitutionError::Syntax(format!(
                "nom de variable invalide dans « ${{{name}}} »"
            )));
        }
        match value_of(name) {
            Some(value) => output.push_str(&value),
            None => return Err(SubstitutionError::Missing(name.to_string())),
        }
        remains = &after[end + 1..];
    }
    output.push_str(remains);
    Ok(output)
}

/// Début d'un texte, pour les messages.
fn extracted(text: &str) -> String {
    let short: String = text.chars().take(40).collect();
    if short.len() < text.len() {
        format!("{short}...")
    } else {
        short
    }
}

/// Remplace chaque valeur secrète de `secrets` par `***`.
fn mask_secrets(text: &str, secrets: &[String]) -> String {
    secrets.iter().fold(text.to_string(), |t, secret| {
        t.replace(secret.as_str(), "***")
    })
}

/// Remplace chaque occurrence exacte (en octets) d'un secret par `***`, sans toucher au reste.
fn mask_secrets_bytes(content: &[u8], secrets: &[String]) -> Vec<u8> {
    let mut output = content.to_vec();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        let pattern = secret.as_bytes();
        let mut sequence = Vec::with_capacity(output.len());
        let mut i = 0;
        while i < output.len() {
            if output[i..].starts_with(pattern) {
                sequence.extend_from_slice(b"***");
                i += pattern.len();
            } else {
                sequence.push(output[i]);
                i += 1;
            }
        }
        output = sequence;
    }
    output
}

/// Le nom d'une variable désigne-t-il un secret ?
fn secret_name(name: &str) -> bool {
    let uppercase_chars = name.to_uppercase();
    SECRET_WORDS.iter().any(|word| uppercase_chars.contains(word))
}

/// Tronque un texte long pour un message.
fn truncate(text: &str) -> String {
    const MAX: usize = 1500;
    if text.chars().count() > MAX {
        let start: String = text.chars().take(MAX).collect();
        format!("{start}...")
    } else {
        text.to_string()
    }
}

// ---------------------------------------------------------------------------------------
// Comparaison de XML pour `contains_xml` et `equal_xml`
// ---------------------------------------------------------------------------------------

/// Forme canonique : texte rogné (vide = absent), attributs `message-id` retirés puis triés,
/// enfants canoniques triés par leur sérialisation.
fn canonical_form(node: &NodeXml) -> NodeXml {
    let text = node
        .text
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string);
    let mut attributes: Vec<_> = node
        .attributes
        .iter()
        .filter(|a| a.name != "message-id")
        .cloned()
        .collect();
    attributes.sort_by(|a, b| (&a.namespace_names, &a.name).cmp(&(&b.namespace_names, &b.name)));
    let mut children: Vec<NodeXml> = node.children.iter().map(canonical_form).collect();
    children.sort_by_key(NodeXml::serialize);
    NodeXml {
        namespace_names: node.namespace_names.clone(),
        name: node.name.clone(),
        attributes,
        children,
        text,
    }
}

/// `expected` est-il inclus comme sous-arbre dans `observe` ? (arbres canoniques)
fn included(observe: &NodeXml, expected: &NodeXml) -> bool {
    observe.namespace_names == expected.namespace_names
        && observe.name == expected.name
        && expected
            .attributes
            .iter()
            .all(|a| observe.attributes.contains(a))
        && (expected.text.is_none() || expected.text == observe.text)
        && expected
            .children
            .iter()
            .all(|e| observe.children.iter().any(|o| included(o, e)))
}

/// Enveloppe les nœuds observés dans un `<data>` de même espace de noms que l'attendu.
fn wrap(observed_items: &[NodeXml], expected: &NodeXml) -> NodeXml {
    NodeXml {
        namespace_names: expected.namespace_names.clone(),
        name: "data".to_string(),
        attributes: Vec::new(),
        children: observed_items.to_vec(),
        text: None,
    }
}

fn contains_xml(observed_items: &[NodeXml], expected: &NodeXml) -> bool {
    let expected = canonical_form(expected);
    if expected.name == "data" {
        included(&canonical_form(&wrap(observed_items, &expected)), &expected)
    } else {
        observed_items.iter().any(|o| included(&canonical_form(o), &expected))
    }
}

fn equal_xml(observed_items: &[NodeXml], expected: &NodeXml) -> bool {
    let expected = canonical_form(expected);
    if expected.name == "data" {
        canonical_form(&wrap(observed_items, &expected)) == expected
    } else {
        observed_items.len() == 1 && canonical_form(&observed_items[0]) == expected
    }
}

fn serialize_nodes(nodes: &[NodeXml]) -> String {
    nodes.iter().map(NodeXml::serialize).collect::<String>()
}

/// Retire la déclaration `<?xml ...?>` d'un document.
fn without_xml_declaration(text: &str) -> &str {
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.starts_with("<?xml")
        && let Some(end) = text.find("?>")
    {
        return text[end + 2..].trim();
    }
    text
}

/// Contenu d'un `<config>` : si le texte est un document `<data>` ou `<config>` de l'espace de
/// noms NETCONF, ce sont ses enfants ; sinon le texte lui-même.
fn content_of_config(text: &str) -> String {
    match NodeXml::parse(text) {
        Ok(root)
            if (root.name == "data" || root.name == "config")
                && root
                    .namespace_names
                    .as_deref()
                    .is_none_or(|ns| ns == NS_NETCONF_BASE) =>
        {
            serialize_nodes(&root.children)
        }
        _ => text.to_string(),
    }
}

// ---------------------------------------------------------------------------------------
// Exécution
// ---------------------------------------------------------------------------------------

/// Issue d'une étape qui n'a pas réussi.
enum Failure {
    /// Une attente n'est pas satisfaite : l'étape est `Unsuccessful`.
    Waiting(String),
    /// L'exécution ne peut pas continuer.
    Fatal(ScenarioError),
}

impl From<ScenarioError> for Failure {
    fn from(e: ScenarioError) -> Failure {
        Failure::Fatal(e)
    }
}

fn execution(step: &Step, reason: impl Into<String>) -> Failure {
    Failure::Fatal(ScenarioError::Execution {
        step: step.name.clone(),
        reason: reason.into(),
    })
}

fn waiting(reason: impl Into<String>) -> Failure {
    Failure::Waiting(reason.into())
}

/// Ce que l'on observe dans une réponse.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Observed {
    /// Le contenu de `<data>`.
    Data,
    /// Le contenu de `<rpc-reply>`.
    Response,
}

/// Un simulateur lancé par le moteur.
struct SimulatorLaunched {
    handle: SimulatorHandle,
    user: String,
    password: String,
}

struct GnmiSimulatorLaunched {
    handle: Arc<crate::sim_gnmi::GnmiSimulatorHandle>,
}

/// État d'une exécution.
struct Engine<'a> {
    scenario: &'a Scenario,
    options: &'a OptionsExecution,
    /// Variables visibles : l'environnement, puis `variables` du scénario par-dessus.
    variables: BTreeMap<String, String>,
    secrets: Vec<String>,
    simulators: BTreeMap<String, SimulatorLaunched>,
    simulators_gnmi: BTreeMap<String, GnmiSimulatorLaunched>,
    sessions: BTreeMap<(String, String), SessionNetconf>,
    logs_closed: BTreeMap<(String, String), Vec<LogMessage>>,
    responses: BTreeMap<String, RpcResponse>,
    cookies_http: BTreeMap<(String, String), String>,
    sessions_ssh: BTreeMap<(String, String), cli_ssh::SessionCli>,
}

/// Chaîne hexadécimale imprévisible de `n` blocs de 16 chiffres (identifiants des simulateurs
/// internes ; l'état aléatoire de la bibliothèque standard est initialisé par le système).
fn random_hex_value(path_prefix: &str, blocks: usize) -> String {
    use std::hash::{BuildHasher, Hasher};
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut output = String::from(path_prefix);
    for i in 0..blocks {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_usize(i);
        h.write_u128(time);
        h.write_u32(std::process::id());
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

impl<'a> Engine<'a> {
    fn new(scenario: &'a Scenario, options: &'a OptionsExecution) -> Engine<'a> {
        let mut variables = options.environment.clone();
        variables.extend(scenario.variables.clone());
        let mut secrets: Vec<String> = variables
            .iter()
            .filter(|(name, value)| secret_name(name) && !value.is_empty())
            .map(|(_, value)| value.clone())
            .collect();
        // une variable de scénario au nom secret citant `${NAME}` : sa valeur résolue est masquée
        for (name, value) in &scenario.variables {
            if secret_name(name)
                && let Ok(resolue) = substitute(value, &|n| variables.get(n).cloned())
                && !resolue.is_empty()
            {
                secrets.push(resolue);
            }
        }
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        secrets.dedup();
        Engine {
            scenario,
            options,
            variables,
            secrets,
            simulators: BTreeMap::new(),
            simulators_gnmi: BTreeMap::new(),
            sessions: BTreeMap::new(),
            logs_closed: BTreeMap::new(),
            responses: BTreeMap::new(),
            cookies_http: BTreeMap::new(),
            sessions_ssh: BTreeMap::new(),
        }
    }

    fn mask(&self, text: &str) -> String {
        mask_secrets(text, &self.secrets)
    }

    fn mask_error(&self, error: ScenarioError) -> ScenarioError {
        match error {
            ScenarioError::Execution { step, reason } => ScenarioError::Execution {
                step,
                reason: self.mask(&reason),
            },
            ScenarioError::Write { path, reason } => ScenarioError::Write {
                path,
                reason: self.mask(&reason),
            },
            other => other,
        }
    }

    /// Remplace les `${NAME}` d'un texte.
    fn resolve(&self, text: &str, step: &Step) -> Result<String, Failure> {
        substitute(text, &|name| self.variables.get(name).cloned()).map_err(|e| match e {
            SubstitutionError::Missing(name) => {
                Failure::Fatal(ScenarioError::MissingVariable { name })
            }
            SubstitutionError::Syntax(reason) => execution(step, reason),
        })
    }

    fn count_u64(&self, value: &ValueOrReference<u64>, step: &Step) -> Result<u64, Failure> {
        match value {
            ValueOrReference::DataValue(n) => Ok(*n),
            ValueOrReference::Reference(r) => {
                let text = self.resolve(r, step)?;
                text.trim().parse::<u64>().map_err(|_| {
                    execution(
                        step,
                        format!("valeur « {text} » non convertible en nombre de secondes"),
                    )
                })
            }
        }
    }

    fn count_u16(&self, value: &ValueOrReference<u16>, step: &Step) -> Result<u16, Failure> {
        match value {
            ValueOrReference::DataValue(n) => Ok(*n),
            ValueOrReference::Reference(r) => {
                let text = self.resolve(r, step)?;
                text.trim().parse::<u16>().map_err(|_| {
                    execution(
                        step,
                        format!("valeur « {text} » non convertible en numéro de port"),
                    )
                })
            }
        }
    }

    /// Joue le scénario.
    async fn step_through(&mut self) -> Result<ScenarioReport, ScenarioError> {
        let mut results: Vec<StepResult> = Vec::new();
        let mut failure = false;
        for step in &self.scenario.steps {
            if failure {
                results.push(StepResult {
                    name: step.name.clone(),
                    status: StepStatus::NotExecuted,
                    duration_ms: 0,
                });
                continue;
            }
            let start = Instant::now();
            let mut issue = self.play_step(step).await;
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(maximum) = step.expected.as_ref().and_then(|a| a.max_duration_ms)
                && duration_ms > maximum
                && issue.is_ok()
            {
                issue = Err(waiting(format!(
                    "durée {duration_ms} ms supérieure au maximum de {maximum} ms"
                )));
            }
            let status = match issue {
                Ok(()) => StepStatus::Successful,
                Err(Failure::Waiting(reason)) => {
                    failure = true;
                    StepStatus::Unsuccessful(self.mask(&reason))
                }
                Err(Failure::Fatal(error)) => return Err(self.mask_error(error)),
            };
            results.push(StepResult {
                name: step.name.clone(),
                status,
                duration_ms,
            });
        }
        Ok(ScenarioReport {
            name: self.scenario.name.clone(),
            succeeded: !failure,
            steps: results,
        })
    }

    /// Ferme les sessions puis arrête les simulateurs, quoi qu'il se soit passé.
    async fn clean(&mut self) {
        for (_, session) in std::mem::take(&mut self.sessions_ssh) {
            let _ = close_ssh_bound(session.close()).await;
        }
        for (_, session) in std::mem::take(&mut self.sessions) {
            let _ = tokio::time::timeout(Duration::from_secs(5), session.close_session()).await;
        }
        for (_, simulator) in std::mem::take(&mut self.simulators) {
            simulator.handle.stop().await;
        }
        for (_, simulator) in std::mem::take(&mut self.simulators_gnmi) {
            if let Ok(handle) = Arc::try_unwrap(simulator.handle) {
                handle.stop().await;
            }
        }
    }

    async fn play_step(&mut self, step: &'a Step) -> Result<(), Failure> {
        let Some(timeout) = &step.timeout_s else {
            return self.action(step).await;
        };
        let seconds = self.count_u64(timeout, step)?;
        match tokio::time::timeout(Duration::from_secs(seconds), self.action(step)).await {
            Ok(issue) => issue,
            Err(_) => Err(execution(step, format!("délai de {seconds} s dépassé"))),
        }
    }

    fn target_name<'e>(&self, step: &'e Step) -> Result<&'e str, Failure> {
        step
            .target
            .as_deref()
            .ok_or_else(|| execution(step, "l'étape n'a pas de cible"))
    }

    fn session_mut(&mut self, step: &Step) -> Result<&mut SessionNetconf, Failure> {
        let key = (self.target_name(step)?.to_string(), step.session.clone());
        self.sessions.get_mut(&key).ok_or_else(|| {
            execution(
                step,
                format!("la session « {} » n'est pas ouverte", step.session),
            )
        })
    }

    async fn action(&mut self, step: &Step) -> Result<(), Failure> {
        match &step.action {
            Action::Connect => self.connect(step).await,
            Action::Rpc { content } => {
                let xml = self.xml_content(content, step)?;
                let response = self.session_mut(step)?.rpc(&xml).await;
                self.after_response(step, response, Observed::Response)
            }
            Action::GetConfig { source, filter } => {
                let filter = self.filter(filter.as_ref(), step)?;
                let response = self
                    .session_mut(step)?
                    .get_config(*source, filter.as_deref())
                    .await;
                self.after_response(step, response, Observed::Data)
            }
            Action::EditConfig {
                target,
                config,
                default_operation,
                option_error,
            } => {
                let text = self.config_content(config, step)?;
                let options = OptionsEdition {
                    default_operation: *default_operation,
                    option_error: *option_error,
                };
                let response = self
                    .session_mut(step)?
                    .edit_config(*target, &text, options)
                    .await;
                self.after_response(step, response, Observed::Response)
            }
            Action::CopyConfig { target, source } => {
                let text = self.source_copy(source, step)?;
                let response = self.session_mut(step)?.copy_config(*target, &text).await;
                self.after_response(step, response, Observed::Response)
            }
            Action::DeleteConfig { datastore } => {
                let response = self.session_mut(step)?.delete_config(*datastore).await;
                self.after_response(step, response, Observed::Response)
            }
            Action::Lock { datastore } => {
                let response = self.session_mut(step)?.lock(*datastore).await;
                self.after_response(step, response, Observed::Response)
            }
            Action::Unlock { datastore } => {
                let response = self.session_mut(step)?.unlock(*datastore).await;
                self.after_response(step, response, Observed::Response)
            }
            Action::Get { filter } => {
                let filter = self.filter(filter.as_ref(), step)?;
                let response = self.session_mut(step)?.get(filter.as_deref()).await;
                self.after_response(step, response, Observed::Data)
            }
            Action::Commit => {
                let response = self.session_mut(step)?.commit().await;
                self.after_response(step, response, Observed::Response)
            }
            Action::DiscardChanges => {
                let response = self.session_mut(step)?.discard_changes().await;
                self.after_response(step, response, Observed::Response)
            }
            Action::KillSession { session_of } => {
                let key = (self.target_name(step)?.to_string(), session_of.clone());
                let id = self
                    .sessions
                    .get(&key)
                    .map(SessionNetconf::id_session)
                    .ok_or_else(|| {
                        execution(
                            step,
                            format!("la session « {session_of} » n'est pas ouverte"),
                        )
                    })?;
                let response = self.session_mut(step)?.kill_session(id).await;
                self.after_response(step, response, Observed::Response)
            }
            Action::CloseSession => self.close_session(step).await,
            Action::Capture { content, to } => self.capture(step, content, to).await,
            Action::Compare {
                a,
                b,
                aspects,
                rules,
            } => self.compare(step, a, b, aspects, rules.as_deref()),
            Action::Wait { seconds } => {
                let seconds = self.count_u64(seconds, step)?;
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                Ok(())
            }
            Action::Program { name, arguments } => self.program(step, name, arguments).await,
            Action::Gnmi { command } => self.execute_gnmi(step, command.value()).await,
            Action::Kit { profile, checks } => self.execute_kit(step, profile, checks).await,
            Action::Restconf { .. } => restconf::execute(self, step).await,
            Action::Jsonrpc { .. } => jsonrpc::execute(self, step).await,
            Action::CliSsh { .. } => cli_ssh::execute(self, step).await,
            Action::Parallel {
                repetitions,
                branches,
            } => restconf::execute_parallel(self, step, *repetitions, branches).await,
        }
    }

    async fn ensure_simulator_gnmi(&mut self, target: &str, step: &Step) -> Result<(), Failure> {
        if self.simulators_gnmi.contains_key(target) {
            return Ok(());
        }
        let definition = match self.scenario.targets.get(target) {
            Some(Target::GnmiSimulator(c)) => c.clone(),
            _ => return Err(execution(step, "la cible n'est pas un simulateur gNMI")),
        };
        let tls =
            crate::sim_gnmi::FixtureTls::generate(&crate::sim_gnmi::OptionsFixtureTls::by_default())
                .map_err(|e| {
                    execution(
                        step,
                        format!("génération TLS du simulateur gNMI impossible : {e}"),
                    )
                })?;
        let config = gnmi::config(
            target,
            &definition.data_initial,
            &definition.mode_datastore,
            &tls,
        )
        .map_err(|e| execution(step, e))?;
        let handle = crate::sim_gnmi::GnmiSimulator::start(config)
            .await
            .map_err(|e| {
                execution(
                    step,
                    format!("démarrage du simulateur gNMI impossible : {e}"),
                )
            })?;
        self.simulators_gnmi.insert(
            target.to_string(),
            GnmiSimulatorLaunched {
                handle: Arc::new(handle),
            },
        );
        Ok(())
    }

    async fn execute_gnmi(
        &mut self,
        step: &Step,
        command: &serde_json::Value,
    ) -> Result<(), Failure> {
        let target = self.target_name(step)?.to_string();
        self.ensure_simulator_gnmi(&target, step).await?;
        let launched = self
            .simulators_gnmi
            .get(&target)
            .ok_or_else(|| execution(step, "simulateur gNMI non lancé"))?;
        gnmi::execute(command, step.expected.as_ref(), &launched.handle)
            .await
            .map_err(waiting)
    }

    async fn execute_kit(
        &mut self,
        step: &Step,
        profile: &str,
        checks: &[String],
    ) -> Result<(), Failure> {
        let target = self.target_name(step)?.to_string();
        self.ensure_simulator_gnmi(&target, step).await?;
        if !relative_path_on(profile) {
            return Err(execution(
                step,
                "chemin de profil hors du dossier du scénario",
            ));
        }
        let launched = self
            .simulators_gnmi
            .get(&target)
            .ok_or_else(|| execution(step, "simulateur gNMI non lancé"))?;
        let path = self.scenario.folder.join(profile);
        let (verdicts, level) = kit::execute(&path, checks, launched.handle.clone())
            .await
            .map_err(waiting)?;
        if let Some(expected) = &step.expected {
            for (code, verdict) in &expected.verdicts_kit {
                if verdicts.iter().find(|(c, _)| c == code).map(|(_, v)| v) != Some(verdict) {
                    return Err(waiting(format!(
                        "{code} : verdict attendu {verdict}, obtenu {}",
                        verdicts
                            .iter()
                            .find(|(c, _)| c == code)
                            .map_or("absent", |(_, v)| v)
                    )));
                }
            }
            if expected
                .level_reached
                .as_deref()
                .is_some_and(|v| v != level)
            {
                return Err(waiting(format!(
                    "niveau atteint attendu {}, obtenu {level}",
                    expected.level_reached.as_deref().unwrap_or_default()
                )));
            }
        }
        for (code, verdict) in &verdicts {
            let expected_failure = step
                .expected
                .as_ref()
                .and_then(|expected| expected.verdicts_kit.get(code))
                .is_some_and(|expected| expected == "echoue");
            if verdict == "echoue" && !expected_failure {
                return Err(waiting(format!("contrôle {code} en échec")));
            }
        }
        Ok(())
    }

    // --- entrées XML --------------------------------------------------------------------

    /// Lit un fichier du scénario ou de la capture.
    fn read_file(&self, path: &str, step: &Step) -> Result<(String, bool), Failure> {
        let path = self.resolve(path, step)?;
        let (complete, capture) = match path.strip_prefix(CAPTURE_PREFIX) {
            Some(remains) => {
                if !relative_path_on(remains) {
                    return Err(execution(
                        step,
                        format!("chemin de capture « {remains} » refusé"),
                    ));
                }
                (self.options.folder_captures.join(remains), true)
            }
            None => (self.scenario.folder.join(&path), false),
        };
        let size = std::fs::metadata(&complete)
            .map_err(|e| {
                execution(
                    step,
                    format!("lecture de {} impossible : {e}", complete.display()),
                )
            })?
            .len();
        if size > SCENARIO_FILE_SIZE_MAX {
            return Err(execution(step, "fichier d'étape supérieur à 4 Mio"));
        }
        let text = std::fs::read_to_string(&complete).map_err(|e| {
            execution(
                step,
                format!("lecture de {} impossible : {e}", complete.display()),
            )
        })?;
        Ok((text, capture))
    }

    /// Texte XML d'une source ; `(text, vient_d_un_fichier)`.
    fn load_xml(&self, source: &SourceXml, step: &Step) -> Result<(String, bool), Failure> {
        match source {
            SourceXml::Xml(xml) => Ok((self.resolve(xml, step)?, false)),
            SourceXml::File(path) => {
                let (text, capture) = self.read_file(path, step)?;
                // une capture est lue telle quelle ; un fichier du scénario peut avoir des variables
                let text = if capture {
                    text
                } else {
                    self.resolve(&text, step)?
                };
                Ok((without_xml_declaration(&text).to_string(), true))
            }
        }
    }

    fn xml_content(&self, source: &SourceXml, step: &Step) -> Result<String, Failure> {
        Ok(self.load_xml(source, step)?.0)
    }

    fn filter(&self, filter: Option<&SourceXml>, step: &Step) -> Result<Option<String>, Failure> {
        filter.map(|f| self.xml_content(f, step)).transpose()
    }

    /// Contenu de `<config>` d'un `edit-config`.
    fn config_content(&self, source: &SourceXml, step: &Step) -> Result<String, Failure> {
        let (text, file) = self.load_xml(source, step)?;
        Ok(if file {
            content_of_config(&text)
        } else {
            text
        })
    }

    /// Contenu de `<source>` d'un `copy-config`.
    fn source_copy(&self, source: &SourceXml, step: &Step) -> Result<String, Failure> {
        let (text, file) = self.load_xml(source, step)?;
        if !file {
            return Ok(text);
        }
        Ok(match NodeXml::parse(&text) {
            Ok(root)
                if (root.name == "data" || root.name == "config")
                    && root
                        .namespace_names
                        .as_deref()
                        .is_none_or(|ns| ns == NS_NETCONF_BASE) =>
            {
                format!("<config>{}</config>", serialize_nodes(&root.children))
            }
            _ => text,
        })
    }

    fn xml_expected(
        &self,
        source: &SourceXml,
        field: &str,
        step: &Step,
    ) -> Result<NodeXml, Failure> {
        let (text, _) = self.load_xml(source, step)?;
        NodeXml::parse(&text)
            .map_err(|e| execution(step, format!("{field} : XML attendu invalide ({e})")))
    }

    // --- connexion ----------------------------------------------------------------------

    async fn connect(&mut self, step: &Step) -> Result<(), Failure> {
        let target_name = self.target_name(step)?.to_string();
        let target = self
            .scenario
            .targets
            .get(&target_name)
            .ok_or_else(|| execution(step, format!("cible « {target_name} » inconnue")))?;
        let parameters = match target {
            Target::Netconf(c) => self.parameters_netconf(c, step)?,
            Target::Simulator(c) => {
                self.ensure_simulator(&target_name, c, step).await?;
                self.parameters_simulator(&target_name, step)?
            }
            Target::GnmiSimulator(_) => {
                return Err(execution(
                    step,
                    "une cible gNMI ne peut pas ouvrir de session NETCONF",
                ));
            }
            Target::Http(_) | Target::Ssh(_) => {
                return Err(execution(
                    step,
                    "connecter NETCONF ne peut pas viser une cible HTTP ou SSH",
                ));
            }
        };
        let expected_failure = step.expected.as_ref().is_some_and(|a| a.connection_failure);
        match ClientNetconf::connect(parameters).await {
            Ok(session) => {
                if expected_failure {
                    let _ = session.close_session().await;
                    return Err(waiting(
                        "la connexion a réussi alors qu'un échec était attendu (echec_connexion)",
                    ));
                }
                let key = (target_name, step.session.clone());
                if let Some(former) = self.sessions.insert(key, session) {
                    let _ = former.close_session().await;
                }
                self.verify_capabilities(step)
            }
            Err(_) if expected_failure => Ok(()),
            Err(e) => Err(execution(step, e.to_string())),
        }
    }

    fn parameters_netconf(
        &self,
        c: &NetconfTarget,
        step: &Step,
    ) -> Result<ConnectionParameters, Failure> {
        let timeout_s = match &c.timeout_s {
            Some(d) => self.count_u64(d, step)?,
            None => DEFAULT_TIMEOUT_S,
        };
        let host_key = match &c.fingerprint {
            Some(e) => HostKeyPolicy::Fingerprint(self.resolve(e, step)?),
            None => HostKeyPolicy::AcceptEverything,
        };
        Ok(ConnectionParameters {
            host: self.resolve(&c.host, step)?,
            port: self.count_u16(&c.port, step)?,
            user: self.resolve(&c.user, step)?,
            secret: Secret::Password(self.resolve(&c.password, step)?),
            host_key,
            timeout: Duration::from_secs(timeout_s),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        })
    }

    fn parameters_simulator(
        &self,
        name: &str,
        step: &Step,
    ) -> Result<ConnectionParameters, Failure> {
        let sim = self
            .simulators
            .get(name)
            .ok_or_else(|| execution(step, format!("simulateur « {name} » non lancé")))?;
        Ok(ConnectionParameters {
            host: "127.0.0.1".to_string(),
            port: sim.handle.address().port(),
            user: sim.user.clone(),
            secret: Secret::Password(sim.password.clone()),
            host_key: HostKeyPolicy::Fingerprint(sim.handle.fingerprint_host_key()),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_S),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        })
    }

    /// Lance le simulateur d'une cible `simulator` s'il ne l'est pas déjà.
    async fn ensure_simulator(
        &mut self,
        name: &str,
        target: &SimulatorTarget,
        step: &Step,
    ) -> Result<(), Failure> {
        if self.simulators.contains_key(name) {
            return Ok(());
        }
        let user = random_hex_value("u", 2);
        let password = random_hex_value("m", 3);
        let mut config = ConfigSimulator::new_value(
            name,
            Authentication::Password {
                user: user.clone(),
                password: password.clone(),
            },
        );
        config.capabilities_additional = target.capabilities.clone();
        if let Some(path) = &target.config_initial {
            let text = self.read_from_scenario(path, step)?;
            let root = NodeXml::parse(&text).map_err(|e| {
                execution(
                    step,
                    format!("config_initiale « {path} » invalide : {e}"),
                )
            })?;
            config.config_initial = Some(Arc::new(root));
        }
        if let Some(path) = &target.schema {
            let text = self.read_from_scenario(path, step)?;
            config.schema = LightSchema::from_yaml(&text)
                .map_err(|e| execution(step, format!("schema « {path} » invalide : {e}")))?;
        }
        if let Some(path) = &target.behaviors {
            let text = self.read_from_scenario(path, step)?;
            config.behaviors = Behaviors::from_yaml(&text).map_err(|e| {
                execution(step, format!("comportements « {path} » invalides : {e}"))
            })?;
        }
        let handle = Simulator::start(config)
            .await
            .map_err(|e| execution(step, format!("démarrage du simulateur « {name} » : {e}")))?;
        self.simulators.insert(
            name.to_string(),
            SimulatorLaunched {
                handle,
                user,
                password,
            },
        );
        Ok(())
    }

    fn read_from_scenario(&self, path: &str, step: &Step) -> Result<String, Failure> {
        let path = self.resolve(path, step)?;
        let complete = self.scenario.folder.join(&path);
        let size = std::fs::metadata(&complete)
            .map_err(|e| {
                execution(
                    step,
                    format!("lecture de {} impossible : {e}", complete.display()),
                )
            })?
            .len();
        if size > SCENARIO_FILE_SIZE_MAX {
            return Err(execution(step, "fichier du scénario supérieur à 4 Mio"));
        }
        std::fs::read_to_string(&complete).map_err(|e| {
            execution(
                step,
                format!("lecture de {} impossible : {e}", complete.display()),
            )
        })
    }

    fn verify_capabilities(&self, step: &Step) -> Result<(), Failure> {
        let Some(expected) = &step.expected else {
            return Ok(());
        };
        if expected.capabilities_contain.is_empty() {
            return Ok(());
        }
        let key = (self.target_name(step)?.to_string(), step.session.clone());
        let session = self.sessions.get(&key).ok_or_else(|| {
            execution(
                step,
                format!("la session « {} » n'est pas ouverte", step.session),
            )
        })?;
        for capability in &expected.capabilities_contain {
            let capability = self.resolve(capability, step)?;
            if !session.capabilities_server().contains(&capability) {
                return Err(waiting(format!(
                    "capacité « {capability} » absente des capacités du serveur"
                )));
            }
        }
        Ok(())
    }

    // --- réponses -----------------------------------------------------------------------

    /// Range la réponse d'un RPC, écrit la capture automatique et contrôle les attentes.
    fn after_response(
        &mut self,
        step: &Step,
        response: Result<RpcResponse, ClientError>,
        observe: Observed,
    ) -> Result<(), Failure> {
        let response = response.map_err(|e| execution(step, e.to_string()))?;
        self.responses.insert(step.name.clone(), response.clone());
        if let Some(path) = &step.capture_sub {
            let content = match &response.data {
                Some(data) => data.serialize_indented(),
                None => match NodeXml::parse(&response.raw) {
                    Ok(root) => root.serialize_indented(),
                    Err(_) => response.raw.clone(),
                },
            };
            self.write_capture(step, path, &content)?;
        }
        self.verify_response(step, &response, observe)?;
        self.verify_capabilities(step)
    }

    fn verify_response(
        &self,
        step: &Step,
        response: &RpcResponse,
        observe: Observed,
    ) -> Result<(), Failure> {
        let expected = step.expected.as_ref();
        let without_error_wait = expected.is_none_or(|a| !a.ok && a.error.is_none());
        if without_error_wait && !response.ok {
            return Err(waiting(format!(
                "réponse en erreur non attendue : {}",
                error_summary(&response.errors)
            )));
        }
        let Some(expected) = expected else {
            return Ok(());
        };
        if expected.ok && !response.ok {
            return Err(waiting(format!(
                "attendu ok, mais le serveur répond par une erreur : {}",
                error_summary(&response.errors)
            )));
        }
        if let Some(error) = &expected.error {
            let found_entry = response
                .errors
                .iter()
                .any(|e| e.error_type == error.error_type && e.tag == error.tag);
            if !found_entry {
                return Err(waiting(format!(
                    "attendu erreur {:?}/{}, obtenu : {}",
                    error.error_type,
                    error.tag.as_text(),
                    if response.errors.is_empty() {
                        "aucune erreur".to_string()
                    } else {
                        error_summary(&response.errors)
                    }
                )));
            }
        }
        if expected.contains_xml.is_some() || expected.equal_xml.is_some() {
            let observed_items = observer(response, observe);
            if let Some(source) = &expected.contains_xml {
                let expected_xml = self.xml_expected(source, "contient_xml", step)?;
                if !contains_xml(&observed_items, &expected_xml) {
                    return Err(waiting(format!(
                        "contient_xml non satisfait : attendu {} ; observé {}",
                        truncate(&expected_xml.serialize()),
                        truncate(&serialize_nodes(&observed_items))
                    )));
                }
            }
            if let Some(source) = &expected.equal_xml {
                let expected_xml = self.xml_expected(source, "egal_xml", step)?;
                if !equal_xml(&observed_items, &expected_xml) {
                    return Err(waiting(format!(
                        "egal_xml non satisfait : attendu {} ; observé {}",
                        truncate(&expected_xml.serialize()),
                        truncate(&serialize_nodes(&observed_items))
                    )));
                }
            }
        }
        Ok(())
    }

    async fn close_session(&mut self, step: &Step) -> Result<(), Failure> {
        let key = (self.target_name(step)?.to_string(), step.session.clone());
        let session = self.sessions.remove(&key).ok_or_else(|| {
            execution(
                step,
                format!("la session « {} » n'est pas ouverte", step.session),
            )
        })?;
        self.logs_closed.insert(key, session.log());
        let response = session.close_session().await;
        self.after_response(step, response, Observed::Response)
    }

    // --- captures -----------------------------------------------------------------------

    fn write_capture(&self, step: &Step, to: &str, content: &str) -> Result<(), Failure> {
        self.write_capture_bytes(step, to, content.as_bytes())
    }

    fn write_capture_bytes(
        &self,
        step: &Step,
        to: &str,
        content: &[u8],
    ) -> Result<(), Failure> {
        let to = self.resolve(to, step)?;
        if !relative_path_on(&to) {
            return Err(execution(
                step,
                format!("chemin de capture « {to} » hors du dossier de captures"),
            ));
        }
        let complete = self.options.folder_captures.join(&to);
        if let Some(parent) = complete.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ScenarioError::Write {
                path: parent.to_path_buf(),
                reason: e.to_string(),
            })?;
        }
        write_capture_secured(&complete, content).map_err(|e| ScenarioError::Write {
            path: complete.clone(),
            reason: e.to_string(),
        })?;
        Ok(())
    }

    async fn capture(
        &mut self,
        step: &Step,
        content: &RequestedCapture,
        to: &str,
    ) -> Result<(), Failure> {
        let written = match content {
            RequestedCapture::Config { datastore, filter } => {
                let filter = self.filter(filter.as_ref(), step)?;
                let response = self
                    .session_mut(step)?
                    .get_config(*datastore, filter.as_deref())
                    .await
                    .map_err(|e| execution(step, e.to_string()))?;
                match response.data {
                    Some(data) if response.ok => data.serialize_indented(),
                    _ => {
                        return Err(waiting(format!(
                            "capture de la configuration impossible : {}",
                            error_summary(&response.errors)
                        )));
                    }
                }
            }
            RequestedCapture::Response {
                step: targeted,
                selector,
                xml_text,
            } => {
                let response = self.responses.get(targeted).ok_or_else(|| {
                    waiting(format!(
                        "aucune réponse enregistrée pour l'étape « {targeted} »"
                    ))
                })?;
                let root = NodeXml::parse(&response.raw)
                    .map_err(|e| execution(step, format!("réponse illisible : {e}")))?;
                self.extract_response(step, &root, selector.as_deref(), *xml_text)?
            }
            RequestedCapture::Log => {
                let key = (self.target_name(step)?.to_string(), step.session.clone());
                let log = match self.sessions.get(&key) {
                    Some(session) => session.log(),
                    None => self.logs_closed.get(&key).cloned().ok_or_else(|| {
                        execution(
                            step,
                            format!("la session « {} » n'a jamais été ouverte", step.session),
                        )
                    })?,
                };
                log_to_yaml(&device_view(log))
            }
        };
        self.write_capture(step, to, &written)?;
        Ok(())
    }

    fn extract_response(
        &self,
        step: &Step,
        root: &NodeXml,
        selector: Option<&str>,
        xml_text: bool,
    ) -> Result<String, Failure> {
        let Some(selector) = selector else {
            return Ok(root.serialize_indented());
        };
        let selector = self.resolve(selector, step)?;
        let analysis = Selector::parse(&selector)
            .map_err(|e| execution(step, format!("selecteur « {selector} » invalide : {e}")))?;
        let chosen_items = analysis.select(root);
        if chosen_items.is_empty() {
            return Err(waiting(format!(
                "le sélecteur « {selector} » ne désigne rien"
            )));
        }
        if xml_text {
            let text = chosen_items[0].text.as_deref().unwrap_or_default();
            let node = NodeXml::parse(text).map_err(|e| {
                waiting(format!(
                    "le texte du nœud « {selector} » n'est pas du XML : {e}"
                ))
            })?;
            return Ok(node.serialize_indented());
        }
        Ok(chosen_items
            .iter()
            .map(|n| n.text.clone().unwrap_or_else(|| n.serialize_indented()))
            .collect::<Vec<String>>()
            .join("\n"))
    }

    fn compare(
        &self,
        step: &Step,
        a: &str,
        b: &str,
        aspects: &[Aspect],
        rules: Option<&str>,
    ) -> Result<(), Failure> {
        let do_load = |folder: &str| -> Result<Capture, Failure> {
            let folder = self.resolve(folder, step)?;
            let relative = folder.strip_prefix(CAPTURE_PREFIX).unwrap_or(&folder);
            if !relative_path_on(relative) {
                return Err(execution(
                    step,
                    format!("dossier de capture « {relative} » refusé"),
                ));
            }
            Capture::do_load(&self.options.folder_captures.join(relative))
                .map_err(|e| execution(step, e.to_string()))
        };
        let capture_a = do_load(a)?;
        let capture_b = do_load(b)?;
        let rules = match rules {
            Some(path) => {
                let (text, _) = self.read_file(path, step)?;
                ComparisonRules::from_yaml(&text)
                    .map_err(|e| execution(step, e.to_string()))?
            }
            None => ComparisonRules::default(),
        };
        let report = compare_captures(&capture_a, &capture_b, &rules, aspects);
        let identical_expected = step
            .expected
            .as_ref()
            .and_then(|expected| expected.identical)
            .unwrap_or(true);
        if report.is_identical() == identical_expected {
            return Ok(());
        }
        Err(waiting(if identical_expected {
            format!("captures différentes : {}", truncate(&report.text()))
        } else {
            "captures identiques alors que des différences étaient attendues (identique: false)"
                .to_string()
        }))
    }

    // --- programmes ---------------------------------------------------------------------

    async fn program(
        &mut self,
        step: &Step,
        name: &str,
        arguments: &[String],
    ) -> Result<(), Failure> {
        let name = self.resolve(name, step)?;
        if !program_authorized(&name) {
            return Err(execution(
                step,
                format!("programme « {name} » refusé : seuls les binaires nos-* sont permis"),
            ));
        }
        let folder = match &self.options.folder_binaries {
            Some(folder) => folder.clone(),
            None => std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf))
                .ok_or_else(|| execution(step, "dossier des binaires introuvable"))?,
        };
        let path = [folder.join(&name), folder.join(format!("{name}.exe"))]
            .into_iter()
            .find(|c| c.is_file())
            .ok_or_else(|| {
                execution(
                    step,
                    format!("binaire « {name} » introuvable dans {}", folder.display()),
                )
            })?;
        let mut arguments_resolved = Vec::new();
        for argument in arguments {
            arguments_resolved.push(self.resolve(argument, step)?);
        }
        // environnement minimal : PATH, HOME, LANG, puis les variables nommées par le scénario
        let mut named_items = BTreeMap::new();
        for (key, value) in &self.scenario.variables {
            named_items.insert(key.clone(), self.resolve(value, step)?);
        }
        let environment = program_environment(&self.options.environment, &named_items);
        // le dossier courant change : le binaire doit être désigné par un chemin absolu
        let path = std::path::absolute(&path).unwrap_or(path);
        // un scénario donné par un nom de fichier seul a un dossier vide : c'est le dossier courant
        let folder_current = if self.scenario.folder.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            self.scenario.folder.clone()
        };
        let mut command = tokio::process::Command::new(&path);
        command
            .args(&arguments_resolved)
            .current_dir(&folder_current)
            .env_clear()
            .envs(&environment)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(300), command.output())
            .await
            .map_err(|_| {
                execution(
                    step,
                    format!("le programme « {name} » n'a pas fini en 300 s"),
                )
            })?
            .map_err(|e| execution(step, format!("lancement de « {name} » impossible : {e}")))?;
        // §17.2 : la sortie standard complète est capturée telle quelle, même en cas d'échec
        if let Some(to) = &step.capture_sub {
            // §17.3 : un secret n'est jamais écrit dans une capture ; le reste est inchangé
            let masked = mask_secrets_bytes(&output.stdout, &self.secrets);
            self.write_capture_bytes(step, to, &masked)?;
        }
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        let code = output.status.code().unwrap_or(-1);
        let expected = step.expected.as_ref();
        let code_expected = expected.and_then(|a| a.exit_code).unwrap_or(0);
        if code != code_expected {
            return Err(waiting(format!(
                "code de sortie {code} au lieu de {code_expected} pour « {name} » : {}",
                truncate(&text)
            )));
        }
        if let Some(expected) = expected {
            for fragment in &expected.output_contains {
                let fragment = self.resolve(fragment, step)?;
                if !text.contains(&fragment) {
                    return Err(waiting(format!(
                        "sortie_contient : « {fragment} » absent de la sortie de « {name} » : {}",
                        truncate(&text)
                    )));
                }
            }
        }
        Ok(())
    }
}

async fn close_ssh_bound<F: std::future::Future>(
    closing: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    tokio::time::timeout(Duration::from_secs(2), closing).await
}

/// Le contenu observé dans une réponse (voir [`Expected`]).
fn observer(response: &RpcResponse, observe: Observed) -> Vec<NodeXml> {
    match observe {
        Observed::Data => response
            .data
            .as_ref()
            .map(|d| d.children.clone())
            .unwrap_or_default(),
        Observed::Response => NodeXml::parse(&response.raw)
            .map(|r| r.children)
            .unwrap_or_default(),
    }
}

fn error_summary(errors: &[RpcError]) -> String {
    if errors.is_empty() {
        return "aucune rpc-error".to_string();
    }
    errors
        .iter()
        .map(|e| {
            format!(
                "{:?}/{}{}",
                e.error_type,
                e.tag.as_text(),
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
fn device_view(log: Vec<LogMessage>) -> Vec<LogMessage> {
    log
        .into_iter()
        .map(|mut message| {
            message.direction = match message.direction {
                Direction::Received => Direction::Sent,
                Direction::Sent => Direction::Received,
            };
            message
        })
        .collect()
}

fn write_capture_secured(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "lien symbolique interdit",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o00400000); // O_NOFOLLOW (Linux/Android)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o00100000); // O_NOFOLLOW (Linux/Android)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x100); // O_NOFOLLOW (BSD family)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "architecture Linux sans O_NOFOLLOW connu",
        ));
    }
    use std::io::Write;
    options.open(path)?.write_all(content)
}

fn matched_multiset(
    observe: &[serde_json::Value],
    expected: &[serde_json::Value],
    corresponds: impl Fn(&serde_json::Value, &serde_json::Value) -> bool,
) -> bool {
    let key = |value: &serde_json::Value| value.to_string();
    let mut index = std::collections::HashMap::<String, Vec<usize>>::new();
    for (i, value) in observe.iter().enumerate() {
        index.entry(key(value)).or_default().push(i);
    }
    let mut used = vec![false; observe.len()];
    let mut remaining_entries = Vec::new();
    for value in expected {
        if let Some(i) = index.get_mut(&key(value)).and_then(Vec::pop) {
            used[i] = true;
        } else {
            remaining_entries.push(value);
        }
    }
    if remaining_entries.is_empty() {
        return true;
    }
    let observed_remaining: Vec<_> = observe
        .iter()
        .enumerate()
        .filter_map(|(i, v)| (!used[i]).then_some(v))
        .collect();
    let mut associated_observed: Vec<Option<usize>> = vec![None; observed_remaining.len()];
    let mut associated_expected: Vec<Option<usize>> = vec![None; remaining_entries.len()];
    for departure in 0..remaining_entries.len() {
        let mut file = std::collections::VecDeque::from([departure]);
        let mut visits = vec![false; remaining_entries.len()];
        visits[departure] = true;
        let mut parent: Vec<Option<usize>> = vec![None; observed_remaining.len()];
        let mut free = None;
        'search: while let Some(i) = file.pop_front() {
            for (j, item) in observed_remaining.iter().enumerate() {
                if parent[j].is_none() && corresponds(item, remaining_entries[i]) {
                    parent[j] = Some(i);
                    if let Some(old) = associated_observed[j] {
                        if !visits[old] {
                            visits[old] = true;
                            file.push_back(old);
                        }
                    } else {
                        free = Some(j);
                        break 'search;
                    }
                }
            }
        }
        let Some(mut j) = free else {
            return false;
        };
        loop {
            let Some(i) = parent[j] else {
                return false;
            };
            let old = associated_expected[i];
            associated_expected[i] = Some(j);
            associated_observed[j] = Some(i);
            if let Some(old) = old {
                j = old;
            } else {
                break;
            }
        }
    }
    true
}

#[cfg(test)]
mod wp426_tests {
    use super::*;

    // exigence: BRIEF-TEST-4
    #[test]
    fn comparison_multiset_shared_respects_duplicates() {
        assert!(!matched_multiset(
            &[serde_json::json!(1)],
            &[serde_json::json!(1), serde_json::json!(1)],
            |o, a| o == a,
        ));
        assert!(matched_multiset(
            &[serde_json::json!({"x":1,"y":2}), serde_json::json!({"x":1})],
            &[serde_json::json!({"x":1}), serde_json::json!({"x":1,"y":2})],
            |o, a| o == a,
        ));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn expected_other_action_type_refused() {
        let scenario = "version: 1\nname: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\nsteps:\n  - name: a\n    wait: {secondes: 1}\n    expected: {status: 200}\n";
        assert!(Scenario::parse(scenario, Path::new(".")).is_err());
    }
}

// ---------------------------------------------------------------------------------------
// Rapport
// ---------------------------------------------------------------------------------------

#[derive(Serialize)]
struct SeriesReport<'a> {
    name: &'a str,
    succeeded: bool,
    steps: Vec<SeriesStep<'a>>,
}

#[derive(Serialize)]
struct SeriesStep<'a> {
    name: &'a str,
    status: &'static str,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
}

fn report_in_yaml(report: &ScenarioReport) -> String {
    let steps = report
        .steps
        .iter()
        .map(|e| {
            let (status, message) = match &e.status {
                StepStatus::Successful => ("reussie", None),
                StepStatus::Unsuccessful(m) => ("echouee", Some(m.as_str())),
                StepStatus::NotExecuted => ("non_executee", None),
            };
            SeriesStep {
                name: &e.name,
                status,
                duration_ms: e.duration_ms,
                message,
            }
        })
        .collect();
    let series = SeriesReport {
        name: &report.name,
        succeeded: report.succeeded,
        steps,
    };
    yaml_serde::to_string(&series).unwrap_or_default()
}

fn code_of(outcome: &Result<ScenarioReport, ScenarioError>) -> i32 {
    match outcome {
        Ok(report) if report.succeeded => 0,
        Ok(_) => 1,
        Err(
            ScenarioError::Read { .. }
            | ScenarioError::Yaml { .. }
            | ScenarioError::Invalid { .. },
        ) => 2,
        Err(
            ScenarioError::MissingVariable { .. }
            | ScenarioError::Execution { .. }
            | ScenarioError::Write { .. },
        ) => 3,
    }
}

/// Ajoute le chemin du fichier à une erreur d'analyse.
fn with_path(error: ScenarioError, file: &Path) -> ScenarioError {
    match error {
        ScenarioError::Yaml {
            path: None,
            message,
        } => ScenarioError::Yaml {
            path: Some(file.to_path_buf()),
            message,
        },
        ScenarioError::Invalid {
            path: None,
            problems,
        } => ScenarioError::Invalid {
            path: Some(file.to_path_buf()),
            problems: problems
                .into_iter()
                .map(|p| Problem {
                    path: Some(file.to_path_buf()),
                    ..p
                })
                .collect(),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value_of(name: &str) -> Option<String> {
        match name {
            "A" => Some("1".to_string()),
            "B_2" => Some("deux".to_string()),
            _ => None,
        }
    }

    #[test]
    fn substitution() {
        assert_eq!(substitute("sans", &value_of).unwrap(), "sans");
        assert_eq!(
            substitute("x${A}y${B_2}z$", &value_of).unwrap(),
            "x1ydeuxz$"
        );
        assert_eq!(substitute("${A}${A}", &value_of).unwrap(), "11");
        assert_eq!(
            substitute("a${C}", &value_of),
            Err(SubstitutionError::Missing("C".to_string()))
        );
    }

    #[test]
    fn malformed_substitution() {
        for text in ["${A", "a ${A${B_2}}", "${}", "${1a}", "${a-b}", "${A} ${"] {
            assert!(
                matches!(
                    substitute(text, &value_of),
                    Err(SubstitutionError::Syntax(_))
                ),
                "{text}"
            );
        }
        let Err(SubstitutionError::Syntax(m)) = substitute("x ${A${B_2}}", &value_of) else {
            panic!("erreur attendue");
        };
        assert!(m.contains("imbriqu"));
        let Err(SubstitutionError::Syntax(m)) = substitute("x ${A", &value_of) else {
            panic!("erreur attendue");
        };
        assert!(m.contains("non fermée"));
    }

    #[test]
    fn secrets() {
        assert!(secret_name("NOS_MOT_DE_PASSE"));
        assert!(secret_name("api_token"));
        assert!(secret_name("MA_CLE"));
        assert!(secret_name("x_Secret_y"));
        assert!(secret_name("PASSWORD"));
        assert!(!secret_name("PATH"));
        let s = vec!["abcdef".to_string(), "bc".to_string()];
        assert_eq!(mask_secrets("x abcdef y bc", &s), "x *** y ***");
        assert_eq!(mask_secrets("rien", &s), "rien");
        assert_eq!(mask_secrets("abc", &[]), "abc");
    }

    #[test]
    fn identifiers_and_references() {
        assert!(is_identifier("A_1"));
        assert!(is_identifier("_x"));
        assert!(!is_identifier(""));
        assert!(!is_identifier("1a"));
        assert!(!is_identifier("a-b"));
        assert!(is_reference("${NAME}"));
        assert!(!is_reference("${NOM"));
        assert!(!is_reference("NOM}"));
        assert!(!is_reference("${}"));
        assert!(!is_reference("a${NAME}"));
        assert!(!is_reference("${NAME}a"));
    }

    #[test]
    fn requirements() {
        for ok in [
            "BRIEF-TEST-4",
            "RFC6241",
            "RFC6241-7.2",
            "RFC6241-7.2-MUST-3",
            "RFC6241-8.1-SHOULD-10",
            "NSO-TXN-ROLLBACK",
            "NSO-TXN-ROLLBACK-12",
            "gNMI-spec",
            "gNMI-spec-3.2",
            "gNMI-spec-3.2-MUST-1",
        ] {
            assert!(requirement_valid(ok), "{ok}");
        }
        for ko in [
            "",
            "BRIEF-TEST-x",
            "BRIEF-test-1",
            "BRIEF-TEST",
            "BRIEF--1",
            "RFC-7.2",
            "RFCx",
            "RFC6241-.1",
            "RFC6241-7.2-MAY-1",
            "RFC6241-7.2-MUST-x",
            "RFC6241-7.2-MUST",
            "RFC6241-7.2-MUST-1-2",
            "RFC6241-a",
            "NSO-XXX-SUJET",
            "NSO-TXN-sujet",
            "NSO-TXN-",
            "NSO-TXN-A-x",
            "gNMI",
            "gNMI-spec-x",
            "gNMI-spec-1-MAY-1",
            "autre",
        ] {
            assert!(!requirement_valid(ko), "{ko}");
        }
    }

    fn node(text: &str) -> NodeXml {
        NodeXml::parse(text).unwrap()
    }

    #[test]
    fn inclusion_and_equality() {
        let observation = vec![node(
            "<i xmlns=\"u\" a=\"1\"><n>e1</n><m> 5 </m><n>e2</n></i>",
        )];
        let c = |t: &str| contains_xml(&observation, &node(t));
        assert!(c("<i xmlns=\"u\"><n>e2</n></i>"));
        assert!(c("<i xmlns=\"u\" a=\"1\"><m>5</m><n>e1</n></i>"));
        assert!(c("<i xmlns=\"u\"/>"));
        assert!(!c("<i xmlns=\"u\" a=\"2\"/>"));
        assert!(!c("<i xmlns=\"u\"><n>e3</n></i>"));
        assert!(!c("<i xmlns=\"v\"/>"));
        assert!(!c("<j xmlns=\"u\"/>"));
        assert!(!c("<i xmlns=\"u\"><z/></i>"));
        assert!(c("<data xmlns=\"x\"><i xmlns=\"u\"><n>e1</n></i></data>"));
        assert!(!c("<data xmlns=\"x\"><k xmlns=\"u\"/></data>"));
        let e = |t: &str| equal_xml(&observation, &node(t));
        assert!(e("<i xmlns=\"u\" a=\"1\"><n>e2</n><n>e1</n><m>5</m></i>"));
        assert!(!e("<i xmlns=\"u\" a=\"1\"><n>e2</n><m>5</m></i>"));
        assert!(!e("<i xmlns=\"u\"><n>e2</n><n>e1</n><m>5</m></i>"));
        let two = vec![node("<a/>"), node("<b/>")];
        assert!(!equal_xml(&two, &node("<a/>")));
        assert!(equal_xml(&two, &node("<data><b/><a/></data>")));
        assert!(!equal_xml(&two, &node("<data><a/></data>")));
        assert!(!equal_xml(&[], &node("<a/>")));
        assert!(equal_xml(&[], &node("<data/>")));
        assert!(!contains_xml(&[], &node("<a/>")));
    }

    #[test]
    fn canonical_removed_and_sorted() {
        let c = canonical_form(&node(
            "<a z=\"1\" message-id=\"9\" b=\"2\"> <y/><x> t </x></a>",
        ));
        assert_eq!(c.attributes.len(), 2);
        assert_eq!(c.attributes[0].name, "b");
        assert_eq!(c.children[0].name, "x");
        assert_eq!(c.children[0].text.as_deref(), Some("t"));
        assert_eq!(c.text, None);
    }

    #[test]
    fn content_of_config_children() {
        let data = format!("<data xmlns=\"{NS_NETCONF_BASE}\"><a/><b/></data>");
        let c = content_of_config(&data);
        assert!(
            c.starts_with("<a ") && c.contains("<b ") && !c.contains("data"),
            "{c}"
        );
        assert_eq!(content_of_config("<config><a/></config>"), "<a/>");
        assert_eq!(
            content_of_config("<data xmlns=\"urn:autre\"><a/></data>"),
            "<data xmlns=\"urn:autre\"><a/></data>"
        );
        assert_eq!(content_of_config("<a/>"), "<a/>");
        assert_eq!(content_of_config("pas du xml"), "pas du xml");
        assert_eq!(
            without_xml_declaration("\u{feff} <?xml version=\"1.0\"?>\n<a/> "),
            "<a/>"
        );
        assert_eq!(without_xml_declaration("<a/>"), "<a/>");
    }

    #[test]
    fn safe_paths() {
        assert!(relative_path_on("a/b.xml"));
        assert!(relative_path_on("./a"));
        assert!(!relative_path_on(""));
        assert!(!relative_path_on("../a"));
        assert!(!relative_path_on("a/../../b"));
        assert!(!relative_path_on("/etc/passwd"));
        assert!(program_authorized("nos-sim"));
        assert!(!program_authorized("nos-"));
        assert!(!program_authorized("ls"));
        assert!(!program_authorized("nos-a/b"));
        assert!(!program_authorized("nos-a b"));
        assert!(!program_authorized("../nos-sim"));
    }

    #[test]
    fn truncated_and_extracted() {
        assert_eq!(truncate("court"), "court");
        let long = "x".repeat(2000);
        assert_eq!(truncate(&long).chars().count(), 1503);
        assert_eq!(extracted("abc"), "abc");
        assert!(extracted(&"y".repeat(50)).ends_with("..."));
    }

    fn scenario(text: &str) -> Result<Scenario, ScenarioError> {
        Scenario::parse(text, Path::new("."))
    }

    fn with(steps: &str) -> String {
        format!(
            "version: 1\nname: t\nexigences: [BRIEF-TEST-4]\ncibles:\n  sim:\n    type: simulateur\nsteps:\n{steps}"
        )
    }

    fn problems_of(text: &str) -> Vec<Problem> {
        match scenario(text) {
            Err(ScenarioError::Invalid { problems, .. }) => problems,
            Ok(s) => s.verify(),
            Err(e) => panic!("{e}"),
        }
    }

    fn messages(p: &[Problem]) -> String {
        p.iter()
            .map(|p| p.message.clone())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    #[test]
    fn parse_invalid_fields() {
        let case = [
            ("- 3", "dictionnaire"),
            ("- target: sim\n    connecter: {}", "name"),
            (
                "- name: a\n    target: sim\n    connecter: {x: 1}",
                "clé inconnue",
            ),
            ("- name: a\n    get-config: {}", "source"),
            ("- name: a\n    get-config: {source: foo}", "datastore"),
            ("- name: a\n    rpc: {}", "exactement"),
            ("- name: a\n    rpc: {xml: 3}", "texte"),
            ("- name: a\n    rpc: {xml: '<a/>', fichier: f}", "exactement"),
            ("- name: a\n    rpc: {fichier: 3}", "texte"),
            ("- name: a\n    edit-config: {target: running}", "config"),
            (
                "- name: a\n    edit-config: {target: running, config: '<a/>', operation_defaut: zz}",
                "operation_defaut",
            ),
            (
                "- name: a\n    edit-config: {target: running, config: '<a/>', option_erreur: zz}",
                "option_erreur",
            ),
            ("- name: a\n    copy-config: {target: running}", "source"),
            ("- name: a\n    lock: {}", "datastore"),
            ("- name: a\n    kill-session: {}", "session_de"),
            ("- name: a\n    capturer: {to: x}", "exactement"),
            (
                "- name: a\n    capturer: {config: {datastore: running}}",
                "to",
            ),
            ("- name: a\n    capturer: {config: {}, to: x}", "datastore"),
            ("- name: a\n    capturer: {reponse: {}, to: x}", "etape"),
            ("- name: a\n    comparer: {a: x}", "« b »"),
            (
                "- name: a\n    comparer: {a: x, b: y, aspects: [zz]}",
                "aspect",
            ),
            (
                "- name: a\n    comparer: {a: x, b: y, aspects: []}",
                "aspect",
            ),
            ("- name: a\n    wait: {}", "secondes"),
            ("- name: a\n    wait: {secondes: abc}", "entier"),
            ("- name: a\n    programme: {arguments: []}", "name"),
            ("- name: a\n    commit: {}\n    expected: 3", "dictionnaire"),
            (
                "- name: a\n    commit: {}\n    expected: {zz: 1}",
                "clé inconnue",
            ),
            (
                "- name: a\n    commit: {}\n    expected: {ok: 3}",
                "true ou false",
            ),
            (
                "- name: a\n    commit: {}\n    expected: {code_sortie: x}",
                "code_sortie",
            ),
            (
                "- name: a\n    commit: {}\n    expected: {erreur: 3}",
                "type, tag",
            ),
            (
                "- name: a\n    commit: {}\n    expected: {erreur: {type: zz, tag: in-use}}",
                "type inconnu",
            ),
            (
                "- name: a\n    commit: {}\n    expected: {erreur: {type: rpc, tag: zz}}",
                "tag inconnu",
            ),
            (
                "- name: a\n    commit: {}\n    expected: {egal_xml: 3}",
                "XML",
            ),
            ("- name: a\n    commit: {}\n    timeout_s: abc", "entier"),
        ];
        for (step, fragment) in case {
            let text = with(&format!("  {step}\n"));
            let p = problems_of(&text);
            assert!(
                p.iter().any(|p| p.message.contains(fragment)),
                "{step} -> {fragment} : {}",
                messages(&p)
            );
        }
    }

    #[test]
    fn parse_invalid_root() {
        let case = [
            ("", "dictionnaire"),
            ("- 1", "dictionnaire"),
            (
                "version: 1\nname: Mauvais\nexigences: [BRIEF-TEST-4]\nsteps: []\n",
                "name",
            ),
            ("version: 1\nname: t\nexigences: [BRIEF-TEST-4]\n", "steps"),
            (
                "version: 1\nname: t\nexigences: [BRIEF-TEST-4]\nsteps: []\n",
                "au moins",
            ),
            (
                "version: 1\nname: t\nexigences: [BRIEF-TEST-4]\nsteps: 3\n",
                "steps",
            ),
            (
                "version: x\nname: t\nexigences: [a]\nsteps: []\n",
                "version",
            ),
            ("name: t\nexigences: [a]\nsteps: []\n", "version"),
            ("version: 1\nexigences: [a]\nsteps: []\n", "name"),
            (
                "version: 1\nname: t\nexigences: [a]\nzut: 1\nsteps: []\n",
                "clé inconnue",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\nbanc: 3\nsteps: []\n",
                "true ou false",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\nvariables: 3\nsteps: []\n",
                "dictionnaire",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\nvariables: {1a: x}\nsteps: []\n",
                "variable",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\ncibles: 3\nsteps: []\n",
                "dictionnaire",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\ncibles: {x: 3}\nsteps: []\n",
                "dictionnaire",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\ncibles: {x: {}}\nsteps: []\n",
                "type",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\ncibles: {x: {type: zz}}\nsteps: []\n",
                "inconnu",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\ncibles: {x: {type: netconf}}\nsteps: []\n",
                "obligatoire",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\ncibles: {x: {type: netconf, hote: h, user: u, mot_de_passe: m, port: abc}}\nsteps: []\n",
                "entier",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\ncibles: {x: {type: netconf, hote: h, user: u, mot_de_passe: m, port: 70000}}\nsteps: []\n",
                "hors limites",
            ),
            (
                "version: 1\nname: t\nexigences: [a]\ncibles: {x: {type: simulateur, zz: 1}}\nsteps: []\n",
                "clé inconnue",
            ),
        ];
        for (text, fragment) in case {
            let p = problems_of(text);
            assert!(
                p.iter().any(|p| p.message.contains(fragment)),
                "{text:?} -> {fragment} : {}",
                messages(&p)
            );
        }
    }

    #[test]
    fn parse_values_and_defaults() {
        let s = scenario(
            "version: 1\nname: t\nexigences: [BRIEF-TEST-4]\nvariables: {N: 5, B: true, F: 1.5}\ncibles:\n  e:\n    type: netconf\n    hote: h\n    user: u\n    mot_de_passe: ${P}\n    port: '830'\n    timeout_s: 7\nsteps:\n  - name: a\n    target: e\n    session: s2\n    connecter: null\n    timeout_s: 3\n    capturer_sous: x/y.xml\n",
        )
        .unwrap();
        assert_eq!(s.variables["N"], "5");
        assert_eq!(s.variables["B"], "true");
        assert_eq!(s.variables["F"], "1.5");
        let Target::Netconf(c) = &s.targets["e"] else {
            panic!("netconf attendu");
        };
        assert_eq!(c.port, ValueOrReference::DataValue(830));
        assert_eq!(c.timeout_s, Some(ValueOrReference::DataValue(7)));
        assert_eq!(s.steps[0].session, "s2");
        assert_eq!(s.steps[0].timeout_s, Some(ValueOrReference::DataValue(3)));
        assert_eq!(s.steps[0].capture_sub.as_deref(), Some("x/y.xml"));
        let yaml_expected: Value = yaml_serde::from_str(
            "{sortie_contient: un, code_sortie: -1, identique: false, echec_connexion: true}",
        )
        .unwrap();
        let mut reading = Read::new_value();
        let a = read_expected(&yaml_expected, "attendu générique", &mut reading, None).unwrap();
        assert!(
            reading.problems.is_empty(),
            "{}",
            messages(&reading.problems)
        );
        assert_eq!(a.output_contains, vec!["un".to_string()]);
        assert_eq!(a.exit_code, Some(-1));
        assert_eq!(a.identical, Some(false));
        assert!(a.connection_failure);
        let default_value = scenario(
            "version: 1\nname: t\nexigences: [a]\ncibles: {e: {type: netconf, hote: h, user: u, mot_de_passe: m}}\nsteps:\n  - name: a\n    comparer: {a: x, b: y}\n    expected:\n",
        )
        .unwrap();
        let Target::Netconf(c) = &default_value.targets["e"] else {
            panic!("netconf attendu");
        };
        assert_eq!(c.port, ValueOrReference::DataValue(830));
        assert_eq!(default_value.steps[0].expected, Some(Expected::default()));
        assert!(matches!(
            &default_value.steps[0].action,
            Action::Compare { aspects, rules: None, .. } if aspects.len() == 3
        ));
    }

    #[test]
    fn parse_all_actions() {
        let s = scenario(&with(
            "  - {name: a1, target: sim, copy-config: {target: candidate, source: '<running/>'}}\n  - {name: a2, target: sim, delete-config: {datastore: candidate}}\n  - {name: a3, target: sim, unlock: {datastore: running}}\n  - {name: a4, target: sim, get: {filtre: f.xml}}\n  - {name: a5, target: sim, kill-session: {session_de: s2}}\n  - {name: a6, target: sim, capturer: {journal: {}, to: j.yaml}}\n  - {name: a7, capturer: {reponse: {etape: a1, selecteur: /d, texte_xml: true}, to: r.xml}}\n  - {name: a8, programme: {name: nos-sim, arguments: [x, 3]}}\n  - {name: a9, target: sim, discard-changes: {}}\n  - {name: a10, target: sim, edit-config: {target: running, config: '<a/>', operation_defaut: none, option_erreur: rollback-on-error}}\n  - {name: a11, comparer: {a: x, b: y, aspects: [plan, echanges], rules: r.yaml}}\n",
        ))
        .unwrap();
        assert_eq!(s.steps.len(), 11);
        assert!(matches!(
            &s.steps[7].action,
            Action::Program { arguments, .. } if arguments == &["x".to_string(), "3".to_string()]
        ));
        assert!(matches!(
            &s.steps[9].action,
            Action::EditConfig {
                default_operation: OperationDefault::NoneEntry,
                option_error: ErrorOption::RollbackOnError,
                ..
            }
        ));
        assert!(matches!(
            &s.steps[6].action,
            Action::Capture {
                content: RequestedCapture::Response {
                    xml_text: true,
                    selector: Some(_),
                    ..
                },
                ..
            }
        ));
        assert!(matches!(
            &s.steps[10].action,
            Action::Compare { aspects, rules: Some(_), .. } if aspects == &[Aspect::Plan, Aspect::Exchanges]
        ));
    }

    #[test]
    fn verification_semantic() {
        let case = [
            ("  - {name: a, commit: {}}", "target"),
            ("  - {name: a, target: zz, connecter: {}}", "inconnue"),
            ("  - {name: a, target: sim, commit: {}}", "non ouverte"),
            (
                "  - {name: a, target: sim, connecter: {}}\n  - {name: b, target: sim, session: s2, commit: {}}",
                "non ouverte",
            ),
            (
                "  - {name: a, target: sim, connecter: {}}\n  - {name: b, target: sim, close-session: {}}\n  - {name: c, target: sim, commit: {}}",
                "non ouverte",
            ),
            (
                "  - {name: a, target: sim, connecter: {}}\n  - {name: b, target: sim, kill-session: {session_de: zz}}",
                "à tuer",
            ),
            (
                "  - {name: a, target: sim, capturer: {journal: {}, to: j}}",
                "avant son",
            ),
            ("  - {name: a, programme: {name: ls}}", "nos-"),
            ("  - {name: a, wait: {secondes: '${A'}}", "mal formée"),
            (
                "  - {name: a, wait: {secondes: 1}, timeout_s: '${A'}",
                "mal formée",
            ),
            (
                "  - {name: a, capturer: {reponse: {etape: zz}, to: x}}",
                "n'existe pas",
            ),
            (
                "  - {name: a, capturer: {reponse: {etape: a}, to: x}}",
                "n'existe pas",
            ),
            (
                "  - {name: x, wait: {secondes: 1}}\n  - {name: a, capturer: {reponse: {etape: x, selecteur: zz}, to: x}}",
                "invalid",
            ),
            (
                "  - {name: a, capturer: {reponse: {etape: a}, to: ../x}}",
                "hors du dossier",
            ),
            ("  - {name: a, comparer: {a: x, b: y}}", "aucune étape"),
            (
                "  - {name: a, rpc: {xml: '<get/>'}, expected: {egal_xml: '<a'}}",
                "XML invalide",
            ),
            (
                "  - {name: a, rpc: {xml: '<get/>'}, expected: {contient_xml: 'absent.xml'}}",
                "introuvable",
            ),
            (
                "  - {name: a, rpc: {xml: '<get/>'}, expected: {contient_xml: 'capture:z.xml'}}",
                "avant d'être écrite",
            ),
            ("  - {name: a, rpc: {fichier: absent.xml}}", "introuvable"),
        ];
        for (steps, fragment) in case {
            let p = problems_of(&with(&format!("{steps}\n")));
            assert!(
                p.iter().any(|p| p.message.contains(fragment)),
                "{steps} -> {fragment} : {}",
                messages(&p)
            );
        }
    }

    #[test]
    fn verification_accepted() {
        let steps = "  - {name: a, target: sim, connecter: {}}\n  - {name: b, target: sim, session: s2, connecter: {}}\n  - {name: c, target: sim, session: s2, kill-session: {session_de: principale}}\n  - {name: d, target: sim, capturer: {config: {datastore: running}, to: 'x/c.xml'}}\n  - {name: e, target: sim, capturer: {journal: {}, to: x/j.yaml}}\n  - {name: f, target: sim, rpc: {xml: '<get/>'}, capturer_sous: x/r.xml}\n  - {name: g, comparer: {a: 'capture:x', b: x/}}\n  - {name: h, target: sim, close-session: {}}\n  - {name: i, target: sim, capturer: {journal: {}, to: j2}}\n  - {name: k, target: sim, session: s2, edit-config: {target: running, config: 'capture:x/c.xml'}}\n  - {name: l, capturer: {reponse: {etape: f, selecteur: '/data'}, to: 'y/${Z}'}}\n  - {name: m, comparer: {a: 'dyn/${Q}', b: y}}\n";
        let p = problems_of(&with(&format!("{steps}\n")));
        // h ferme la session principale, mais « i » ne lit que son journal ; k utilise s2
        assert!(p.is_empty(), "{}", messages(&p));
    }

    #[test]
    fn verification_targets_and_requirements() {
        let text = "version: 1\nname: t\nexigences: [BRIEF-TEST-4, nimporte]\ncibles:\n  e:\n    type: netconf\n    hote: h\n    user: u\n    mot_de_passe: litteral\n    port: '${P'\n    timeout_s: '${D'\n  s:\n    type: simulateur\n    schema: absent.yaml\n    config_initiale: absent.xml\n    comportements: absent.yaml\nsteps:\n  - {name: a, wait: {secondes: 1}}\n  - {name: a, wait: {secondes: 1}}\n";
        let p = problems_of(text);
        let m = messages(&p);
        for fragment in [
            "nimporte",
            "mot_de_passe",
            "(port)",
            "(delai_s)",
            "schema",
            "config_initiale",
            "comportements",
            "plusieurs fois",
        ] {
            assert!(m.contains(fragment), "{fragment} : {m}");
        }
        assert!(!m.contains("litteral\""), "{m}");
    }

    #[test]
    fn captures_tracked() {
        let mut c = Captures::default();
        assert!(!c.written_file("capture:a/b.xml"));
        c.note("a/b.xml");
        assert!(c.written_file("capture:a/b.xml"));
        assert!(c.written_file("a/b.xml"));
        assert!(!c.written_file("a/c.xml"));
        assert!(c.folder_written("a"));
        assert!(c.folder_written("capture:a/"));
        assert!(c.folder_written("a/b.xml"));
        assert!(!c.folder_written("ab"));
        assert!(!c.folder_written("b"));
        c.note("z/${X}");
        assert!(c.written_file("n'importe quoi"));
        assert!(c.folder_written("autre"));
    }

    #[test]
    fn codes_and_paths() {
        let ok = Ok(ScenarioReport {
            name: "a".into(),
            succeeded: true,
            steps: vec![],
        });
        assert_eq!(code_of(&ok), 0);
        let f = std::path::PathBuf::from("f.yaml");
        let e = with_path(
            ScenarioError::Invalid {
                path: None,
                problems: vec![Problem {
                    path: None,
                    step: None,
                    message: "m".into(),
                }],
            },
            &f,
        );
        match e {
            ScenarioError::Invalid { path, problems } => {
                assert_eq!(path, Some(f.clone()));
                assert_eq!(problems[0].path, Some(f.clone()));
                assert_eq!(problems[0].message, "m");
            }
            _ => panic!("Invalide attendue"),
        }
        let y = with_path(
            ScenarioError::Yaml {
                path: None,
                message: "x".into(),
            },
            &f,
        );
        assert!(matches!(
            y,
            ScenarioError::Yaml {
                path: Some(_),
                ..
            }
        ));
        let other = ScenarioError::MissingVariable { name: "N".into() };
        assert_eq!(with_path(other.clone(), &f), other);
    }

    #[test]
    fn inverse_device_view() {
        let m = |direction| LogMessage {
            session_id: 1,
            direction,
            instant_ms: 0,
            xml: String::new(),
            bytes: vec![],
        };
        let v = device_view(vec![m(Direction::Received), m(Direction::Sent)]);
        assert_eq!(v[0].direction, Direction::Sent);
        assert_eq!(v[1].direction, Direction::Received);
    }

    #[test]
    fn report_and_summary() {
        assert_eq!(error_summary(&[]), "aucune rpc-error");
        let e = RpcError {
            error_type: ErrorType::Protocol,
            tag: TagError::InUse,
            severity: crate::sim_store::Severity::Error,
            app_tag: None,
            path: None,
            message: Some("pris".into()),
            info: vec![],
        };
        let r = error_summary(&[e.clone(), RpcError { message: None, ..e }]);
        assert!(r.contains("in-use (pris)") && r.contains(", "));
        let o = OptionsExecution::from_environment();
        assert!(o.environment.contains_key("PATH"));
        assert!(!o.folder_captures.as_os_str().is_empty());
        assert!(o.folder_binaries.is_none());
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn program_environment_without_secret() {
        let mut options = BTreeMap::new();
        options.insert("PATH".to_string(), "/chemin/test".to_string());
        options.insert("SECRET_TOKEN".to_string(), "valeur-secrete".to_string());
        options.insert("AWS_SECRET_ACCESS_KEY".to_string(), "autre".to_string());
        let env = program_environment(&options, &BTreeMap::new());
        assert!(!env.contains_key("SECRET_TOKEN"));
        assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(env.values().all(|v| v != "valeur-secrete" && v != "autre"));
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn program_environment_variable_named_and_path() {
        let mut options = BTreeMap::new();
        options.insert("PATH".to_string(), "/chemin/test".to_string());
        let mut named_items = BTreeMap::new();
        named_items.insert("NOS_SIM_MOT_DE_PASSE".to_string(), "x".to_string());
        let env = program_environment(&options, &named_items);
        assert_eq!(env.get("PATH").map(String::as_str), Some("/chemin/test"));
        assert_eq!(
            env.get("NOS_SIM_MOT_DE_PASSE").map(String::as_str),
            Some("x")
        );
        assert!(env.contains_key("HOME"));
        assert!(env.keys().all(|k| matches!(
            k.as_str(),
            "PATH" | "HOME" | "LANG" | "NOS_SIM_MOT_DE_PASSE"
        )));
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[tokio::test]
    async fn program_child_does_not_see_secrets() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(random_hex_value("wp027-", 1));
        std::fs::create_dir_all(&folder).unwrap();
        let script = folder.join("nos-env");
        std::fs::write(
            &script,
            "#!/bin/sh
test -z \"$SECRET_WP027\" || exit 3
test \"$NOMMEE\" = ok || exit 4
test -n \"$PATH\" || exit 5
",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut environment = BTreeMap::new();
        environment.insert("SECRET_WP027".to_string(), "s".to_string());
        environment.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        let o = OptionsExecution {
            folder_captures: folder.clone(),
            environment,
            folder_binaries: Some(folder.clone()),
        };
        let text = format!(
            "{}variables: {{NOMMEE: ok}}
",
            with(
                "  - {name: a, programme: {name: nos-env}}
"
            )
        );
        let s = scenario(&text).unwrap();
        let r = s.execute(&o).await;
        let _ = std::fs::remove_dir_all(&folder);
        assert!(r.is_ok(), "{r:?}");
    }

    /// Dossier temporaire avec un script `nos-t` ; renvoie `(folder, options)`.
    #[cfg(unix)]
    fn bench_program(
        script: &str,
        environment: BTreeMap<String, String>,
    ) -> (PathBuf, OptionsExecution) {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(random_hex_value("wp029-", 1));
        std::fs::create_dir_all(folder.join("bin")).unwrap();
        std::fs::create_dir_all(folder.join("captures")).unwrap();
        let path = folder.join("bin").join("nos-t");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let options = OptionsExecution {
            folder_captures: folder.join("captures"),
            environment,
            folder_binaries: Some(folder.join("bin")),
        };
        (folder, options)
    }

    // exigence: BRIEF-TEST-5
    #[cfg(unix)]
    #[tokio::test]
    async fn program_current_folder_is_scenario_folder() {
        let (folder, options) = bench_program("#!/bin/sh\ncat \"$1\"\n", BTreeMap::new());
        let scenario = folder.join("scen");
        std::fs::create_dir_all(&scenario).unwrap();
        std::fs::write(scenario.join("donnee.txt"), "contenu-relatif").unwrap();
        let text = with(
            "  - {name: a, programme: {name: nos-t, arguments: [donnee.txt]}, expected: {sortie_contient: [contenu-relatif]}}\n",
        );
        let s = Scenario::parse(&text, &scenario).unwrap();
        let r = s.execute(&options).await;
        let _ = std::fs::remove_dir_all(&folder);
        assert!(matches!(r, Ok(ref rep) if rep.succeeded), "{r:?}");
    }

    // exigence: BRIEF-TEST-5
    #[cfg(unix)]
    #[tokio::test]
    async fn program_capture_stdout_even_on_failure() {
        let (folder, options) = bench_program(
            "#!/bin/sh\nprintf 'ligne1\\n\\000fin'\necho erreur >&2\nexit 3\n",
            BTreeMap::new(),
        );
        let text = with(
            "  - {name: a, programme: {name: nos-t}, capturer_sous: sous/p.txt, expected: {code_sortie: 3}}\n",
        );
        let s = Scenario::parse(&text, &folder).unwrap();
        let r = s.execute(&options).await;
        let capture = std::fs::read(options.folder_captures.join("sous/p.txt"));
        let _ = std::fs::remove_dir_all(&folder);
        assert!(matches!(r, Ok(ref rep) if rep.succeeded), "{r:?}");
        assert_eq!(capture.unwrap(), b"ligne1\n\0fin".to_vec());
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[tokio::test]
    async fn program_capture_out_of_folder_refused() {
        let (folder, options) = bench_program("#!/bin/sh\necho x\n", BTreeMap::new());
        let mut denial = Vec::new();
        for to in ["../evade.txt", "/tmp/evade-wp029.txt"] {
            let text = with(&format!(
                "  - {{name: a, programme: {{name: nos-t}}, capturer_sous: '{to}'}}\n"
            ));
            let s = Scenario::parse(&text, &folder).unwrap();
            denial.push((to, s.execute(&options).await));
        }
        let escape =
            folder.join("evade.txt").exists() || Path::new("/tmp/evade-wp029.txt").exists();
        let _ = std::fs::remove_dir_all(&folder);
        assert!(!escape);
        for (to, r) in denial {
            assert!(
                matches!(r, Err(ScenarioError::Execution { ref reason, .. }) if reason.contains("hors du dossier")),
                "{to} : {r:?}"
            );
        }
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[tokio::test]
    async fn program_variable_cited_transmitted_and_masked() {
        let mut env = BTreeMap::new();
        env.insert("BANC_ZZ".to_string(), "valeur-wp029-secrete".to_string());
        let (folder, options) = bench_program(
            "#!/bin/sh\ntest \"$MOT_DE_PASSE\" = valeur-wp029-secrete || exit 4\necho \"recu:$MOT_DE_PASSE\" >&2\nexit 9\n",
            env,
        );
        let text = format!(
            "{}variables: {{MOT_DE_PASSE: '${{BANC_ZZ}}'}}\n",
            with("  - {name: a, programme: {name: nos-t}, capturer_sous: p.txt}\n")
        );
        let s = Scenario::parse(&text, &folder).unwrap();
        let r = s.execute(&options).await;
        let capture = std::fs::read_to_string(options.folder_captures.join("p.txt"));
        let _ = std::fs::remove_dir_all(&folder);
        let report = r.unwrap();
        // le programme a bien reçu la valeur (code 9 et non 4), qui n'apparaît nulle part
        let message = match &report.steps[0].status {
            StepStatus::Unsuccessful(m) => m.clone(),
            other => format!("statut inattendu : {other:?}"),
        };
        assert!(message.contains("code de sortie 9"), "{message}");
        assert!(message.contains("recu:***"), "{message}");
        assert!(!message.contains("valeur-wp029-secrete"));
        assert!(!capture.unwrap().contains("valeur-wp029-secrete"));
    }

    // exigence: BRIEF-TEST-5
    #[cfg(unix)]
    #[tokio::test]
    async fn program_scenario_folder_empty() {
        let (folder, options) = bench_program(
            "#!/bin/sh
echo ok
",
            BTreeMap::new(),
        );
        let text = with(
            "  - {name: a, programme: {name: nos-t}, expected: {sortie_contient: [ok]}}
",
        );
        let s = Scenario::parse(&text, Path::new("")).unwrap();
        let r = s.execute(&options).await;
        let _ = std::fs::remove_dir_all(&folder);
        assert!(matches!(r, Ok(ref rep) if rep.succeeded), "{r:?}");
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[tokio::test]
    async fn program_secret_masked_in_capture() {
        let mut env = BTreeMap::new();
        env.insert("BANC_ZZ".to_string(), "valeur-wp029-secrete".to_string());
        let (folder, options) =
            bench_program("#!/bin/sh\nprintf 'a:%s:b\\n' \"$MOT_DE_PASSE\"\n", env);
        let text = format!(
            "{}variables: {{MOT_DE_PASSE: '${{BANC_ZZ}}'}}\n",
            with("  - {name: a, programme: {name: nos-t}, capturer_sous: p.txt}\n")
        );
        let s = Scenario::parse(&text, &folder).unwrap();
        let r = s.execute(&options).await;
        let capture = std::fs::read(options.folder_captures.join("p.txt"));
        let _ = std::fs::remove_dir_all(&folder);
        assert!(matches!(r, Ok(ref rep) if rep.succeeded), "{r:?}");
        assert_eq!(capture.unwrap(), b"a:***:b\n".to_vec());
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn variable_secret_literal_denied() {
        let text = format!(
            "{}variables: {{MOT_DE_PASSE: en-clair, JETON: '${{OK}}'}}\n",
            with("  - {name: a, wait: {secondes: 0}}\n")
        );
        let p = messages(&problems_of(&text));
        assert!(
            p.contains("MOT_DE_PASSE") && p.contains("jamais un littéral"),
            "{p}"
        );
        assert!(!p.contains("JETON"), "{p}");
    }

    #[tokio::test]
    async fn program_refused_and_missing() {
        let s = scenario(&with("  - {name: a, programme: {name: nos-zz-inexistant}}\n")).unwrap();
        let o = OptionsExecution {
            folder_captures: std::env::temp_dir(),
            environment: BTreeMap::new(),
            folder_binaries: Some(std::env::temp_dir()),
        };
        let r = s.execute(&o).await;
        assert!(
            matches!(r, Err(ScenarioError::Execution { ref step, ref reason }) if step == "a" && reason.contains("introuvable")),
            "{r:?}"
        );
        let s = scenario(&with("  - {name: a, programme: {name: ls}}\n")).unwrap();
        let r = s.execute(&o).await;
        assert!(matches!(r, Err(ScenarioError::Execution { .. })), "{r:?}");
    }

    #[tokio::test]
    async fn execution_errors() {
        let o = OptionsExecution {
            folder_captures: std::env::temp_dir(),
            environment: BTreeMap::new(),
            folder_binaries: None,
        };
        // formes mal fermées dans une valeur : erreur claire rattachée à l'étape
        let s = scenario(&with(
            "  - {name: a, target: sim, connecter: {}}\n  - {name: b, target: sim, rpc: {xml: '<a>${X</a>'}}\n",
        ))
        .unwrap();
        let r = s.execute(&o).await;
        assert!(
            matches!(r, Err(ScenarioError::Execution { ref step, ref reason }) if step == "b" && reason.contains("non fermée")),
            "{r:?}"
        );
        // étape qui dépasse son délai
        let s = scenario(&with("  - {name: a, wait: {secondes: 5}, timeout_s: 0}\n")).unwrap();
        let r = s.execute(&o).await;
        assert!(
            matches!(r, Err(ScenarioError::Execution { ref reason, .. }) if reason.contains("délai")),
            "{r:?}"
        );
        // chemin de capture hors du dossier
        let s = scenario(&with(
            "  - {name: a, target: sim, connecter: {}}\n  - {name: b, target: sim, capturer: {journal: {}, to: '../x'}}\n",
        ))
        .unwrap();
        assert!(
            s.verify()
                .iter()
                .any(|p| p.message.contains("hors du dossier"))
        );
        let r = s.execute(&o).await;
        assert!(matches!(r, Err(ScenarioError::Execution { .. })), "{r:?}");
    }

    #[test]
    fn report_multiple_yaml() {
        let r = ScenarioReport {
            name: "n".into(),
            succeeded: true,
            steps: vec![StepResult {
                name: "e".into(),
                status: StepStatus::Unsuccessful("a\nb: c".into()),
                duration_ms: 3,
            }],
        };
        let y = r.to_yaml();
        let v: Value = yaml_serde::from_str(&y).unwrap();
        assert_eq!(
            v.get("steps").unwrap().as_sequence().unwrap()[0]
                .get("message")
                .unwrap()
                .as_str(),
            Some("a\nb: c")
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn validation_parallel_accepts_restconf_and_ssh_but_refuses_jsonrpc() {
        let target = Target::Http(HttpTarget {
            host: "localhost".into(),
            port: ValueOrReference::DataValue(443),
            user: "u".into(),
            password: "p".into(),
            authority: None,
            fingerprint: None,
        });
        let action = Action::Restconf {
            method: "GET".into(),
            path: "/x".into(),
            parameters: BTreeMap::new(),
            in_headers: BTreeMap::new(),
            body: None,
        };
        let jsonrpc = Action::Jsonrpc {
            method: "get".into(),
            parameters: JsonValue::Null,
        };
        let cli = Action::CliSsh {
            lines: vec![],
            timeout_s: None,
        };
        let ssh_target = Target::Ssh(SshTarget {
            host: "localhost".into(),
            port: ValueOrReference::DataValue(22),
            user: "u".into(),
            password: "p".into(),
            fingerprint: Some("SHA256:pin".into()),
        });
        assert!(parallel_branch_valid(Some(&target), &action));
        assert!(!parallel_branch_valid(Some(&target), &jsonrpc));
        assert!(parallel_branch_valid(Some(&ssh_target), &cli));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn validation_refuses_two_authorization_in_restconf_step() {
        let mut in_headers = BTreeMap::new();
        in_headers.insert("Authorization".into(), "Bearer aaaa".into());
        in_headers.insert("authorization".into(), "Bearer bbbb".into());
        let scenario = Scenario {
            version: 1,
            name: "t".into(),
            description: String::new(),
            requirements: vec!["BRIEF-TEST-4".into()],
            bench: false,
            variables: BTreeMap::from([("PASS".into(), "secret".into())]),
            targets: BTreeMap::from([(
                "http".into(),
                Target::Http(HttpTarget {
                    host: "localhost".into(),
                    port: ValueOrReference::DataValue(443),
                    user: "u".into(),
                    password: "${PASS}".into(),
                    authority: None,
                    fingerprint: Some("SHA256:abc".into()),
                }),
            )]),
            steps: vec![Step {
                name: "appel".into(),
                target: Some("http".into()),
                session: "principale".into(),
                action: Action::Restconf {
                    method: "GET".into(),
                    path: "/".into(),
                    parameters: BTreeMap::new(),
                    in_headers,
                    body: None,
                },
                expected: None,
                capture_sub: None,
                timeout_s: None,
                retain: BTreeMap::new(),
            }],
            folder: PathBuf::from("."),
        };
        assert!(
            scenario
                .verify()
                .iter()
                .any(|p| p.message.contains("plusieurs en-têtes Authorization"))
        );
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[test]
    fn capture_refuses_a_symbolic_link() {
        use std::os::unix::fs::symlink;
        let folder = std::env::temp_dir().join(random_hex_value("wp426-capture-", 1));
        std::fs::create_dir_all(&folder).expect("dossier temporaire");
        let target = folder.join("cible.txt");
        let link = folder.join("capture.txt");
        std::fs::write(&target, b"original").expect("fichier cible");
        symlink(&target, &link).expect("lien symbolique");
        assert!(write_capture_secured(&link, b"secret").is_err());
        assert_eq!(std::fs::read(&target).expect("lecture cible"), b"original");
        std::fs::remove_dir_all(folder).expect("nettoyage dossier temporaire");
    }

    // exigence: BRIEF-TEST-6
    #[tokio::test]
    async fn closing_ssh_is_bounded_to_two_seconds() {
        let closing = tokio::spawn(close_ssh_bound(std::future::pending::<()>()));
        assert!(matches!(closing.await, Ok(Err(_))));
    }

    // exigence: BRIEF-PROD-4
    #[tokio::test]
    async fn kit_fails_even_with_expected_limited_to_duration() {
        let folder = std::env::temp_dir().join(random_hex_value("wp521-kit-attendu-", 1));
        let profile = folder.join("profils/avec_yang");
        std::fs::create_dir_all(&profile).unwrap();
        let profile_nominal = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/scenario_multi/valides/profils/nominal/profil.yaml");
        let content = std::fs::read_to_string(profile_nominal).unwrap();
        std::fs::write(
            profile.join("profil.yaml"),
            content.replace("\nname: nominal\n", "\nname: avec_yang\n"),
        )
        .unwrap();
        std::fs::write(
            profile.join("modele.yang"),
            "module demo { namespace 'urn:demo'; prefix d; }",
        )
        .unwrap();
        let text = "version: 1\nname: test_kit_echoue\nexigences: [BRIEF-TEST-4]\ncibles:\n  eq: {type: simulateur-gnmi}\nsteps:\n  - name: audit\n    target: eq\n    kit: {profile: profils/avec_yang, controles: [KIT-01, KIT-02]}\n    expected: {duree_max_ms: 60000}\n";
        let scenario = Scenario::parse(text, &folder).unwrap();
        assert!(scenario.verify().is_empty());
        let options = OptionsExecution {
            folder_captures: folder.join("captures"),
            environment: BTreeMap::new(),
            folder_binaries: None,
        };
        let report = scenario.execute(&options).await.unwrap();
        assert!(!report.succeeded, "{:?}", report.steps);
        assert!(matches!(report.steps[0].status, StepStatus::Unsuccessful(_)));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn gnmi_delete_object_refused_by_verifier() {
        let text = "version: 1\nname: test_gnmi_supprimer\nexigences: [BRIEF-TEST-4]\ncibles:\n  eq: {type: simulateur-gnmi}\nsteps:\n  - name: suppression\n    target: eq\n    gnmi:\n      set:\n        delete: [{path: /a}]\n";
        let scenario = Scenario::parse(text, Path::new(".")).unwrap();
        assert!(
            scenario
                .verify()
                .iter()
                .any(|p| p.message.contains("delete")),
            "le vérificateur doit refuser un objet dans delete"
        );
    }

    #[test]
    fn gnmi_set_empty_unknown_arguments_and_ok_false_refused() {
        let case = [
            ("set: {}", "opération"),
            ("get: {chemins: [/a], surprise: true}", "inconnu"),
            ("capabilities: {}", "ok: false"),
        ];
        for (command, expected) in case {
            let extra = if expected == "ok: false" {
                "    expected: {ok: false}\n"
            } else {
                ""
            };
            let text = format!(
                "version: 1\nname: test_gnmi_validation\nexigences: [BRIEF-TEST-4]\ncibles:\n  eq: {{type: simulateur-gnmi}}\nsteps:\n  - name: action\n    target: eq\n    gnmi: {{{command}}}\n{extra}"
            );
            let scenario = Scenario::parse(&text, Path::new(".")).unwrap();
            assert!(
                scenario
                    .verify()
                    .iter()
                    .any(|p| p.message.contains(expected)),
                "validation attendue pour {command}: {expected}"
            );
        }
    }
}
