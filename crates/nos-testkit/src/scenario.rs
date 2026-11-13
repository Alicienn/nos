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
use serde_json::Value as JsonValue;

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

/// Cible HTTPS RESTCONF ou JSON-RPC, avec TLS vérifié et secret masqué en `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct CibleHttp {
    /// Hôte du serveur.
    pub hote: String,
    /// Port HTTPS.
    pub port: ValeurOuReference<u16>,
    /// Utilisateur HTTP Basic.
    pub utilisateur: String,
    /// Mot de passe (référence `${VAR}` en scénario).
    pub mot_de_passe: String,
    /// Autorité PEM ou empreinte SHA256 épinglée.
    pub autorite: Option<String>,
    /// Empreinte SHA256 épinglée du certificat.
    pub empreinte: Option<String>,
}

/// Cible SSH interactive, empreinte de clé d'hôte obligatoire.
#[derive(Clone, PartialEq, Eq)]
pub struct CibleSsh {
    /// Hôte du serveur.
    pub hote: String,
    /// Port SSH.
    pub port: ValeurOuReference<u16>,
    /// Utilisateur SSH.
    pub utilisateur: String,
    /// Mot de passe (référence `${VAR}` en scénario).
    pub mot_de_passe: String,
    /// Empreinte SHA256 de la clé d'hôte.
    pub empreinte: Option<String>,
}

/// Une cible de scénario. `Debug` masque le mot de passe de [`CibleNetconf`].
#[derive(Clone, PartialEq, Eq)]
pub enum Cible {
    /// Équipement NETCONF existant.
    Netconf(CibleNetconf),
    /// Simulateur lancé par le moteur.
    Simulateur(CibleSimulateur),
    /// Simulateur gNMI local, lancé avec TLS temporaire.
    SimulateurGnmi(CibleSimulateurGnmi),
    /// Client HTTPS.
    Http(CibleHttp),
    /// Client SSH interactif.
    Ssh(CibleSsh),
}

/// Réglages du simulateur gNMI de scénario.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct CibleSimulateurGnmi {
    /// Données JSON RFC 7951 par origine.
    pub donnees_initiales: BTreeMap<String, serde_json::Value>,
    /// Mode du datastore (`standard`, `etat-reflete` ou `lecture-seule`).
    pub mode_datastore: String,
}

impl fmt::Debug for CibleSimulateurGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimulateurGnmi")
            .field(
                "origines",
                &self.donnees_initiales.keys().collect::<Vec<_>>(),
            )
            .field("mode_datastore", &self.mode_datastore)
            .finish()
    }
}

/// Commande gNMI d'une étape. Le contenu n'apparaît jamais dans `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandeGnmi(serde_json::Value);

impl CommandeGnmi {
    pub(crate) fn valeur(&self) -> &serde_json::Value {
        &self.0
    }
}

impl fmt::Debug for CommandeGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CommandeGnmi(***)")
    }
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
            Cible::SimulateurGnmi(c) => f.debug_tuple("SimulateurGnmi").field(c).finish(),
            Cible::Http(c) => f
                .debug_struct("Http")
                .field("hote", &c.hote)
                .field("port", &c.port)
                .field("utilisateur", &c.utilisateur)
                .field("mot_de_passe", &"***")
                .field("autorite", &c.autorite)
                .field("empreinte", &c.empreinte)
                .finish(),
            Cible::Ssh(c) => f
                .debug_struct("Ssh")
                .field("hote", &c.hote)
                .field("port", &c.port)
                .field("utilisateur", &c.utilisateur)
                .field("mot_de_passe", &"***")
                .field("empreinte", &c.empreinte)
                .finish(),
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
    /// Exécute une commande gNMI.
    Gnmi {
        /// Commande gNMI sérialisée, validée par le vérificateur.
        commande: CommandeGnmi,
    },
    /// Audite un profil avec le kit de conformité.
    Kit {
        /// Dossier du profil, relatif au scénario.
        profil: String,
        /// Codes des contrôles à exécuter.
        controles: Vec<String>,
    },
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
    /// Requête RESTCONF.
    Restconf {
        /// Méthode HTTP.
        methode: String,
        /// Chemin RESTCONF.
        chemin: String,
        /// Paramètres de requête.
        parametres: BTreeMap<String, String>,
        /// En-têtes HTTP.
        en_tetes: BTreeMap<String, String>,
        /// Corps facultatif.
        corps: Option<CorpsHttp>,
    },
    /// Appel JSON-RPC 2.0.
    Jsonrpc {
        /// Méthode JSON-RPC.
        methode: String,
        /// Paramètres JSON-RPC.
        parametres: JsonValue,
    },
    /// Suite de commandes CLI dans une session SSH.
    CliSsh {
        /// Commandes envoyées dans le terminal.
        lignes: Vec<String>,
        /// Délai par invite, en secondes.
        delai_s: Option<u64>,
    },
    /// Répète des branches réseau en parallèle.
    Parallele {
        /// Nombre de répétitions du groupe.
        repetitions: u32,
        /// Branches exécutées en concurrence.
        branches: Vec<Branche>,
    },
}

/// Corps HTTP de RESTCONF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorpsHttp {
    /// Valeur JSON sérialisée avant l'envoi.
    Json(JsonValue),
    /// Document XML en ligne.
    Xml(String),
    /// Chemin de fichier relatif au scénario.
    Fichier(String),
}

/// Une branche d'étape parallèle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branche {
    /// Nom de cible.
    pub cible: String,
    /// Session logique.
    pub session: String,
    /// Action réseau de cette branche.
    pub action: Box<Action>,
    /// Attente spécifique à cette branche.
    pub attendu: Option<Attendu>,
}

fn branche_parallele_valide(cible: Option<&Cible>, action: &Action) -> bool {
    matches!(
        (cible, action),
        (Some(Cible::Http(_)), Action::Restconf { .. })
            | (Some(Cible::Ssh(_)), Action::CliSsh { .. })
    )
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
    /// Indique si le scénario a explicitement fourni `ok` (distinct de la valeur par défaut).
    pub ok_explicite: bool,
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
    /// Valeurs JSON attendues pour une lecture gNMI.
    pub valeurs: Option<Vec<serde_json::Value>>,
    /// Code gRPC attendu, par exemple `NOT_FOUND`.
    pub code_grpc: Option<String>,
    /// Fragments attendus dans le message gRPC.
    pub message_grpc_contient: Vec<String>,
    /// Version gNMI attendue par `Capabilities`.
    pub version_gnmi: Option<String>,
    /// Encodages attendus parmi ceux de `Capabilities`.
    pub encodages_contiennent: Vec<String>,
    /// Verdicts de contrôles attendus dans l'audit du profil.
    pub verdicts_kit: BTreeMap<String, String>,
    /// Niveau de support attendu par l'audit.
    pub niveau_atteint: Option<String>,
    /// Codes HTTP permis.
    pub statut: Option<u16>,
    /// Ensemble de codes HTTP permis.
    pub statut_parmi: Vec<u16>,
    /// En-têtes HTTP attendus.
    pub en_tetes_contiennent: BTreeMap<String, String>,
    /// Sous-arbre JSON attendu.
    pub corps_json_contient: Option<JsonValue>,
    /// JSON attendu exactement, fourni en fichier.
    pub corps_json_egal: Option<String>,
    /// XML HTTP attendu exactement.
    pub corps_egal_xml: Option<String>,
    /// Corps HTTP vide attendu.
    pub corps_vide: bool,
    /// Résultat JSON-RPC attendu contenant ce sous-arbre.
    pub resultat_contient: Option<JsonValue>,
    /// Type d'erreur JSON-RPC attendu.
    pub erreur_type: Option<String>,
    /// Le serveur a posé un cookie de session.
    pub cookie_pose: bool,
    /// Cookie Secure et HttpOnly attendu.
    pub cookie_securise: bool,
    /// Invite CLI attendue en fin d'étape.
    pub invite_finale: Option<String>,
    /// Durée maximale de l'étape en millisecondes.
    pub duree_max_ms: Option<u64>,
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
    /// Variables à retenir à partir de la réponse JSON-RPC.
    pub retenir: BTreeMap<String, String>,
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
        let taille = std::fs::metadata(chemin)
            .map_err(|e| ErreurScenario::Lecture {
                chemin: chemin.to_path_buf(),
                raison: e.to_string(),
            })?
            .len();
        if taille > TAILLE_MAX_SCENARIO {
            return Err(ErreurScenario::Lecture {
                chemin: chemin.to_path_buf(),
                raison: "fichier de scénario supérieur à 8 Mio".to_string(),
            });
        }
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
const TAILLE_MAX_SCENARIO: u64 = 8 * 1024 * 1024;
const TAILLE_MAX_FICHIER_SCENARIO: u64 = 4 * 1024 * 1024;
/// Mots dont la présence dans un nom de variable en fait un secret (`***` dans les sorties).
const MOTS_SECRETS: [&str; 5] = ["MOT_DE_PASSE", "PASSWORD", "SECRET", "TOKEN", "CLE"];
/// Clés d'une étape qui ne sont pas des actions.
const CLES_ETAPE: [&str; 7] = [
    "nom",
    "cible",
    "session",
    "attendu",
    "capturer_sous",
    "delai_s",
    "retenir",
];
/// Clés d'action connues.
const CLES_ACTION: [&str; 23] = [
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
    "restconf",
    "jsonrpc",
    "cli_ssh",
    "parallele",
    "programme",
    "gnmi",
    "kit",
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
    if texte.len() as u64 > TAILLE_MAX_SCENARIO {
        return Err(ErreurScenario::Yaml {
            chemin: None,
            message: "texte de scénario supérieur à 8 Mio".to_string(),
        });
    }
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
        "simulateur-gnmi" => {
            lecture.cles_inconnues(
                definition,
                &["type", "donnees_initiales", "mode_datastore"],
                contexte,
            );
            let mode_datastore = lecture
                .texte(definition, "mode_datastore", contexte, false)
                .unwrap_or_else(|| "standard".to_string());
            if !matches!(
                mode_datastore.as_str(),
                "standard" | "etat-reflete" | "lecture-seule"
            ) {
                lecture.pb(format!(
                    "{contexte} : mode_datastore inconnu « {mode_datastore} »"
                ));
            }
            let mut donnees_initiales = BTreeMap::new();
            if let Some(valeur) = definition.get("donnees_initiales") {
                match valeur.as_mapping() {
                    Some(table) => {
                        for (origine, arbre) in table {
                            if let Some(origine) = origine.as_str() {
                                match serde_json::to_value(arbre) {
                                Ok(arbre) if arbre.is_object() => { donnees_initiales.insert(origine.to_string(), arbre); }
                                _ => lecture.pb(format!("{contexte} : donnees_initiales[{origine}] doit être un objet JSON")),
                            }
                            } else {
                                lecture.pb(format!(
                                    "{contexte} : origine de donnees_initiales non textuelle"
                                ));
                            }
                        }
                    }
                    None => lecture.pb(format!(
                        "{contexte} : donnees_initiales doit être un dictionnaire"
                    )),
                }
            }
            Some(Cible::SimulateurGnmi(CibleSimulateurGnmi {
                donnees_initiales,
                mode_datastore,
            }))
        }
        "http" | "ssh" => {
            let mut cles = vec![
                "type",
                "hote",
                "port",
                "utilisateur",
                "mot_de_passe",
                "empreinte",
            ];
            if type_cible == "http" {
                cles.push("autorite");
            }
            lecture.cles_inconnues(definition, &cles, contexte);
            let hote = lecture.texte(definition, "hote", contexte, true)?;
            let utilisateur = lecture.texte(definition, "utilisateur", contexte, true)?;
            let mot_de_passe = lecture.texte(definition, "mot_de_passe", contexte, true)?;
            let empreinte = lecture.texte(definition, "empreinte", contexte, false);
            let port = match definition.get("port") {
                Some(valeur) => lecture.nombre::<u16>(valeur, &format!("{contexte}, « port »"))?,
                None => ValeurOuReference::Valeur(if type_cible == "http" { 443 } else { 22 }),
            };
            if type_cible == "http" {
                Some(Cible::Http(CibleHttp {
                    hote,
                    port,
                    utilisateur,
                    mot_de_passe,
                    autorite: lecture.texte(definition, "autorite", contexte, false),
                    empreinte,
                }))
            } else {
                Some(Cible::Ssh(CibleSsh {
                    hote,
                    port,
                    utilisateur,
                    mot_de_passe,
                    empreinte,
                }))
            }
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
    let retenir = table
        .get("retenir")
        .and_then(Value::as_mapping)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.as_str()?.to_string(), texte_de(v)?)))
                .collect()
        })
        .unwrap_or_default();
    let attendu = match table.get("attendu") {
        Some(valeur) => lire_attendu(valeur, &contexte, lecture, actions.first().copied()),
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
        retenir,
    })
}

fn lire_attendu(
    valeur: &Value,
    contexte: &str,
    lecture: &mut Lecture,
    action: Option<&str>,
) -> Option<Attendu> {
    let contexte = format!("{contexte}, « attendu »");
    let vide = Mapping::new();
    let table = lecture.table(valeur, &vide, &contexte)?;
    let toutes = [
        "ok",
        "erreur",
        "contient_xml",
        "egal_xml",
        "capacites_contiennent",
        "echec_connexion",
        "identique",
        "code_sortie",
        "sortie_contient",
        "statut",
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
    let mut cles = Vec::new();
    match action {
        Some("restconf") => cles.extend([
            "statut",
            "statut_parmi",
            "en_tetes_contiennent",
            "corps_json_contient",
            "corps_json_egal",
            "egal_xml",
            "corps_vide",
            "duree_max_ms",
        ]),
        Some("jsonrpc") => cles.extend([
            "statut",
            "statut_parmi",
            "resultat_contient",
            "erreur_type",
            "cookie_pose",
            "cookie_securise",
            "duree_max_ms",
        ]),
        Some("cli_ssh") => cles.extend(["sortie_contient", "invite_finale", "duree_max_ms"]),
        Some("parallele") | Some("attendre") => cles.push("duree_max_ms"),
        Some("programme") => cles.extend(["code_sortie", "sortie_contient", "duree_max_ms"]),
        Some("comparer") => cles.extend(["ok", "identique", "duree_max_ms"]),
        Some("connecter") => cles.extend([
            "ok",
            "echec_connexion",
            "capacites_contiennent",
            "duree_max_ms",
        ]),
        Some("gnmi") => cles.extend([
            "ok",
            "valeurs",
            "code_grpc",
            "message_grpc_contient",
            "version_gnmi",
            "encodages_contiennent",
            "duree_max_ms",
        ]),
        Some("kit") => cles.extend(["verdicts_kit", "niveau_atteint", "duree_max_ms"]),
        Some("rpc") | Some("get-config") | Some("get") => {
            cles.extend(["ok", "erreur", "contient_xml", "egal_xml", "duree_max_ms"])
        }
        Some("edit-config")
        | Some("copy-config")
        | Some("delete-config")
        | Some("lock")
        | Some("unlock")
        | Some("commit")
        | Some("discard-changes")
        | Some("close-session")
        | Some("kill-session") => cles.extend(["ok", "erreur", "duree_max_ms"]),
        Some("capturer") => cles.push("duree_max_ms"),
        _ => cles.extend(toutes),
    }
    lecture.cles_inconnues(table, &cles, &contexte);
    let mut attendu = Attendu {
        ok: lecture.booleen(table, "ok", &contexte).unwrap_or(false),
        ok_explicite: action == Some("gnmi") && table.contains_key("ok"),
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
    if let Some(v) = table.get("valeurs") {
        match serde_json::to_value(v) {
            Ok(serde_json::Value::Array(values)) => attendu.valeurs = Some(values),
            _ => lecture.pb(format!("{contexte} : « valeurs » doit être une liste JSON")),
        }
    }
    attendu.code_grpc = lecture.texte(table, "code_grpc", &contexte, false);
    if let Some(code) = &attendu.code_grpc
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
        lecture.pb(format!("{contexte} : code gRPC inconnu « {code} »"));
    }
    if let Some(v) = table.get("message_grpc_contient") {
        attendu.message_grpc_contient = lecture.liste_textes(v, &contexte);
    }
    attendu.version_gnmi = lecture.texte(table, "version_gnmi", &contexte, false);
    if let Some(v) = table.get("encodages_contiennent") {
        attendu.encodages_contiennent = lecture.liste_textes(v, &contexte);
    }
    attendu.niveau_atteint = lecture.texte(table, "niveau_atteint", &contexte, false);
    if let Some(v) = table.get("verdicts_kit") {
        if let Some(m) = v.as_mapping() {
            for (k, v) in m {
                match (k.as_str(), v.as_str()) {
                    (Some(k), Some(v)) if matches!(v, "reussi" | "echoue" | "non-applicable") => {
                        attendu.verdicts_kit.insert(k.into(), v.into());
                    }
                    _ => lecture.pb(format!("{contexte} : verdict de kit invalide")),
                }
            }
        } else {
            lecture.pb(format!(
                "{contexte} : « verdicts_kit » doit être un dictionnaire"
            ));
        }
    }
    attendu.statut = table
        .get("statut")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok());
    if let Some(v) = table.get("statut_parmi") {
        attendu.statut_parmi = lecture
            .liste_textes(v, &contexte)
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
    }
    if let Some(v) = table
        .get("en_tetes_contiennent")
        .and_then(Value::as_mapping)
    {
        for (k, v) in v {
            if let (Some(k), Some(v)) = (k.as_str(), texte_de(v)) {
                attendu
                    .en_tetes_contiennent
                    .insert(k.to_ascii_lowercase(), v);
            }
        }
    }
    attendu.corps_json_contient = table
        .get("corps_json_contient")
        .and_then(|v| serde_json::to_value(v).ok());
    attendu.corps_json_egal = table.get("corps_json_egal").and_then(texte_de);
    attendu.corps_egal_xml = table.get("egal_xml").and_then(texte_de);
    attendu.corps_vide = lecture
        .booleen(table, "corps_vide", &contexte)
        .unwrap_or(false);
    attendu.resultat_contient = table
        .get("resultat_contient")
        .and_then(|v| serde_json::to_value(v).ok());
    attendu.erreur_type = table.get("erreur_type").and_then(texte_de);
    attendu.cookie_pose = lecture
        .booleen(table, "cookie_pose", &contexte)
        .unwrap_or(false);
    attendu.cookie_securise = lecture
        .booleen(table, "cookie_securise", &contexte)
        .unwrap_or(false);
    attendu.invite_finale = table.get("invite_finale").and_then(texte_de);
    attendu.duree_max_ms = table.get("duree_max_ms").and_then(Value::as_u64);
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
        "gnmi" => {
            let commande = serde_json::to_value(table).unwrap_or(serde_json::Value::Null);
            Some(Action::Gnmi {
                commande: CommandeGnmi(commande),
            })
        }
        "kit" => {
            lecture.cles_inconnues(table, &["profil", "controles"], &contexte);
            let profil = lecture.texte(table, "profil", &contexte, true)?;
            if !chemin_relatif_sur(&profil) {
                lecture.pb(format!(
                    "{contexte} : profil « {profil} » hors du dossier du scénario"
                ));
            }
            let controles = match table.get("controles") {
                Some(v) => lecture.liste_textes(v, &contexte),
                None => {
                    lecture.pb(format!("{contexte} : « controles » est obligatoire"));
                    Vec::new()
                }
            };
            if controles.is_empty() {
                lecture.pb(format!("{contexte} : au moins un contrôle est requis"));
            }
            for code in &controles {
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
                    lecture.pb(format!("{contexte} : contrôle inconnu « {code} »"));
                }
            }
            Some(Action::Kit { profil, controles })
        }
        "restconf" => lire_restconf(table, &contexte, lecture),
        "jsonrpc" => lire_jsonrpc(table, &contexte, lecture),
        "cli_ssh" => lire_cli_ssh(table, &contexte, lecture),
        "parallele" => lire_parallele(table, &contexte, lecture),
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

fn lire_restconf(table: &Mapping, contexte: &str, lecture: &mut Lecture) -> Option<Action> {
    lecture.cles_inconnues(
        table,
        &["methode", "chemin", "parametres", "en_tetes", "corps"],
        contexte,
    );
    let methode = lecture.texte(table, "methode", contexte, true)?;
    let chemin = lecture.texte(table, "chemin", contexte, true)?;
    let lire_map = |key: &str| -> BTreeMap<String, String> {
        table
            .get(key)
            .and_then(Value::as_mapping)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| Some((k.as_str()?.to_string(), texte_de(v)?)))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut corps = None;
    if let Some(v) = table.get("corps") {
        if let Some(m) = v.as_mapping() {
            if let Some(j) = m.get("json") {
                corps = serde_json::to_value(j).ok().map(CorpsHttp::Json);
            } else if let Some(x) = m.get("xml").and_then(texte_de) {
                corps = Some(CorpsHttp::Xml(x));
            } else if let Some(x) = m.get("fichier").and_then(texte_de) {
                corps = Some(CorpsHttp::Fichier(x));
            }
        } else if let Some(s) = texte_de(v) {
            corps = Some(CorpsHttp::Fichier(s));
        }
    }
    Some(Action::Restconf {
        methode,
        chemin,
        parametres: lire_map("parametres"),
        en_tetes: lire_map("en_tetes"),
        corps,
    })
}

fn lire_jsonrpc(table: &Mapping, contexte: &str, lecture: &mut Lecture) -> Option<Action> {
    lecture.cles_inconnues(table, &["methode", "parametres"], contexte);
    let methode = lecture.texte(table, "methode", contexte, true)?;
    let parametres = table
        .get("parametres")
        .and_then(|v| serde_json::to_value(v).ok())
        .unwrap_or(JsonValue::Null);
    Some(Action::Jsonrpc {
        methode,
        parametres,
    })
}

fn lire_cli_ssh(table: &Mapping, contexte: &str, lecture: &mut Lecture) -> Option<Action> {
    lecture.cles_inconnues(table, &["lignes", "delai_s"], contexte);
    let lignes = table
        .get("lignes")
        .map(|v| lecture.liste_textes(v, contexte))
        .unwrap_or_else(|| {
            lecture.pb(format!("{contexte} : « lignes » est obligatoire"));
            Vec::new()
        });
    let delai_s = table.get("delai_s").and_then(Value::as_u64);
    Some(Action::CliSsh { lignes, delai_s })
}

fn lire_parallele(table: &Mapping, contexte: &str, lecture: &mut Lecture) -> Option<Action> {
    lecture.cles_inconnues(table, &["repetitions", "branches"], contexte);
    let repetitions = table
        .get("repetitions")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    let mut branches = Vec::new();
    if let Some(liste) = table.get("branches").and_then(Value::as_sequence) {
        for (i, valeur) in liste.iter().enumerate() {
            let Some(m) = valeur.as_mapping() else {
                lecture.pb(format!("{contexte} : branche {} invalide", i + 1));
                continue;
            };
            let cible = m.get("cible").and_then(texte_de).unwrap_or_default();
            let session = m
                .get("session")
                .and_then(texte_de)
                .unwrap_or_else(|| "principale".into());
            let attendu = m.get("attendu").and_then(|v| {
                let action = ["restconf", "jsonrpc", "cli_ssh"]
                    .into_iter()
                    .find(|key| m.contains_key(*key));
                lire_attendu(v, contexte, lecture, action)
            });
            let mut action = None;
            for key in ["restconf", "jsonrpc", "cli_ssh"] {
                if let Some(v) = m.get(key) {
                    action = lire_action(key, v, contexte, lecture).map(Box::new);
                }
            }
            if let Some(action) = action {
                branches.push(Branche {
                    cible,
                    session,
                    action,
                    attendu,
                });
            } else {
                lecture.pb(format!(
                    "{contexte} : action manquante dans la branche {}",
                    i + 1
                ));
            }
        }
    } else {
        lecture.pb(format!("{contexte} : « branches » doit être une liste"));
    }
    Some(Action::Parallele {
        repetitions,
        branches,
    })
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
        for (nom, valeur) in &self.variables {
            if nom_secret(nom) && !est_reference(valeur) {
                pb(
                    None,
                    format!(
                        "variables : « {nom} » est un secret, sa valeur doit être une référence ${{NOM}} (jamais un littéral)"
                    ),
                );
            }
        }
        for id in &self.exigences {
            if !exigence_valide(id) || (id.starts_with("RFC") && !id.contains('-')) {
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
                Cible::SimulateurGnmi(_) => {}
                Cible::Http(c) => {
                    if !est_reference(&c.mot_de_passe) {
                        pb(
                            None,
                            format!(
                                "cible « {nom} » : mot_de_passe doit être une référence ${{NOM}}"
                            ),
                        );
                    }
                    if c.autorite.is_none() && c.empreinte.is_none() {
                        pb(
                            None,
                            format!("cible « {nom} » : TLS exige « autorite » ou « empreinte »"),
                        );
                    }
                    if let ValeurOuReference::Reference(r) = &c.port
                        && !est_reference(r)
                    {
                        pb(
                            None,
                            format!("cible « {nom} » : référence de port « {r} » mal formée"),
                        );
                    }
                }
                Cible::Ssh(c) => {
                    if !est_reference(&c.mot_de_passe) {
                        pb(
                            None,
                            format!(
                                "cible « {nom} » : mot_de_passe doit être une référence ${{NOM}}"
                            ),
                        );
                    }
                    if c.empreinte.is_none() {
                        pb(
                            None,
                            format!("cible « {nom} » : empreinte de clé SSH obligatoire"),
                        );
                    }
                    if let ValeurOuReference::Reference(r) = &c.port
                        && !est_reference(r)
                    {
                        pb(
                            None,
                            format!("cible « {nom} » : référence de port « {r} » mal formée"),
                        );
                    }
                }
            }
        }

        let mut vus: BTreeSet<&str> = BTreeSet::new();
        let mut sessions: BTreeMap<(String, String), bool> = BTreeMap::new();
        let mut captures = Captures::default();
        let toutes_retenues: BTreeSet<String> = self
            .etapes
            .iter()
            .flat_map(|e| e.retenir.keys().cloned())
            .collect();
        let mut retenues: BTreeSet<String> = BTreeSet::new();
        for etape in &self.etapes {
            let nom = Some(etape.nom.as_str());
            if let Action::Restconf { en_tetes, .. } = &etape.action {
                let autorisations = en_tetes
                    .keys()
                    .filter(|k| k.eq_ignore_ascii_case("authorization"))
                    .count();
                if autorisations > 1 {
                    pb(
                        nom,
                        "plusieurs en-têtes Authorization dans une étape RESTCONF".to_string(),
                    );
                }
            }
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
            let texte_action = format!("{:?}", etape.action);
            let mut reste = texte_action.as_str();
            while let Some(debut) = reste.find("${") {
                let apres = &reste[debut + 2..];
                if let Some(fin) = apres.find('}') {
                    let variable = &apres[..fin];
                    if toutes_retenues.contains(variable) && !retenues.contains(variable) {
                        pb(
                            nom,
                            format!("variable « {variable} » utilisée avant d'être retenue"),
                        );
                    }
                    reste = &apres[fin + 1..];
                } else {
                    break;
                }
            }
            self.verifier_cible_et_session(etape, &mut sessions, &mut pb);
            self.verifier_fichiers(etape, &mut captures, &vus, &mut pb);
            retenues.extend(etape.retenir.keys().cloned());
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
        if let Action::Parallele {
            repetitions,
            branches,
        } = &etape.action
        {
            if *repetitions == 0 || *repetitions > 1000 {
                pb(
                    nom,
                    "parallele : repetitions doit être entre 1 et 1000".to_string(),
                );
            }
            if branches.is_empty() || branches.len() > 16 {
                pb(
                    nom,
                    "parallele : il faut entre 1 et 16 branches".to_string(),
                );
            }
            for (i, branche) in branches.iter().enumerate() {
                let ok = branche_parallele_valide(
                    self.cibles.get(&branche.cible),
                    branche.action.as_ref(),
                );
                if !ok {
                    pb(
                        nom,
                        format!(
                            "branche {} : cible « {} » incompatible avec son action",
                            i + 1,
                            branche.cible
                        ),
                    );
                }
            }
            return;
        }
        let reseau = match &etape.action {
            Action::Gnmi { .. } | Action::Kit { .. } => false,
            Action::Capturer { contenu, .. } => !matches!(contenu, CaptureDemandee::Reponse { .. }),
            Action::Comparer { .. } | Action::Attendre { .. } | Action::Programme { .. } => false,
            _ => true,
        };
        if !reseau {
            if matches!(etape.action, Action::Gnmi { .. } | Action::Kit { .. }) {
                match etape.cible.as_deref().and_then(|c| self.cibles.get(c)) {
                    None => pb(
                        nom,
                        "la cible de l'étape est obligatoire et doit exister".to_string(),
                    ),
                    Some(Cible::SimulateurGnmi(_)) => {}
                    Some(_) => pb(
                        nom,
                        "les étapes gnmi et kit exigent une cible simulateur-gnmi".to_string(),
                    ),
                }
            }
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
        let type_ok = match (&self.cibles[cible], &etape.action) {
            (Cible::Http(_), Action::Restconf { .. } | Action::Jsonrpc { .. }) => true,
            (Cible::Ssh(_), Action::CliSsh { .. }) => true,
            (
                Cible::Netconf(_) | Cible::Simulateur(_),
                Action::Restconf { .. } | Action::Jsonrpc { .. } | Action::CliSsh { .. },
            ) => false,
            (_, Action::Parallele { .. }) => true,
            (Cible::Http(_) | Cible::Ssh(_), _) => false,
            _ => true,
        };
        if !type_ok {
            pb(
                nom,
                format!("cible « {cible} » incompatible avec l'action de l'étape"),
            );
            return;
        }
        if matches!(
            etape.action,
            Action::Restconf { .. } | Action::Jsonrpc { .. } | Action::CliSsh { .. }
        ) {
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
            Action::Gnmi { commande } => {
                if let Some(attendu) = &etape.attendu {
                    for code in attendu.verdicts_kit.keys() {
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
                            pb(nom, format!("verdict_kit : contrôle inconnu « {code} »"));
                        }
                    }
                }
                for erreur in gnmi::verifier(commande.valeur(), etape.attendu.as_ref()) {
                    pb(nom, erreur);
                }
            }
            Action::Kit { profil, controles } => {
                if !self.dossier.join(profil).is_dir() {
                    pb(nom, format!("profil « {profil} » introuvable"));
                }
                if let Some(attendu) = &etape.attendu {
                    for code in attendu.verdicts_kit.keys() {
                        if !controles.contains(code) {
                            pb(
                                nom,
                                format!(
                                    "attendu.verdicts_kit : contrôle {code} absent de controles"
                                ),
                            );
                        }
                    }
                }
            }
            Action::Restconf {
                corps: Some(CorpsHttp::Fichier(chemin)),
                ..
            } => {
                self.verifier_source(
                    nom,
                    "corps",
                    &SourceXml::Fichier(chemin.clone()),
                    false,
                    captures,
                    pb,
                );
            }
            Action::Restconf { .. }
            | Action::Jsonrpc { .. }
            | Action::CliSsh { .. }
            | Action::Parallele { .. } => {}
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

/// Environnement transmis à un programme lancé par `programme` : `PATH`, `HOME` et `LANG` (pris
/// dans `options`, puis dans le processus ; `PATH` et `HOME` ont une valeur par défaut), plus les
/// variables que le scénario nomme explicitement. Rien d'autre : les secrets de l'environnement
/// du processus n'atteignent pas l'enfant.
fn environnement_programme(
    options: &BTreeMap<String, String>,
    nommees: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut environnement = BTreeMap::new();
    for (cle, defaut) in [
        ("PATH", Some("/usr/bin:/bin")),
        ("HOME", Some("/tmp")),
        ("LANG", None),
    ] {
        let valeur = options
            .get(cle)
            .cloned()
            .or_else(|| std::env::var(cle).ok())
            .or_else(|| defaut.map(str::to_string));
        if let Some(valeur) = valeur {
            environnement.insert(cle.to_string(), valeur);
        }
    }
    environnement.extend(nommees.clone());
    environnement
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

/// Remplace chaque occurrence exacte (en octets) d'un secret par `***`, sans toucher au reste.
fn masquer_secrets_octets(contenu: &[u8], secrets: &[String]) -> Vec<u8> {
    let mut sortie = contenu.to_vec();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        let motif = secret.as_bytes();
        let mut suite = Vec::with_capacity(sortie.len());
        let mut i = 0;
        while i < sortie.len() {
            if sortie[i..].starts_with(motif) {
                suite.extend_from_slice(b"***");
                i += motif.len();
            } else {
                suite.push(sortie[i]);
                i += 1;
            }
        }
        sortie = suite;
    }
    sortie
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

struct SimulateurGnmiLance {
    poignee: Arc<crate::sim_gnmi::PoigneeSimulateurGnmi>,
}

/// État d'une exécution.
struct Moteur<'a> {
    scenario: &'a Scenario,
    options: &'a OptionsExecution,
    /// Variables visibles : l'environnement, puis `variables` du scénario par-dessus.
    variables: BTreeMap<String, String>,
    secrets: Vec<String>,
    simulateurs: BTreeMap<String, SimulateurLance>,
    simulateurs_gnmi: BTreeMap<String, SimulateurGnmiLance>,
    sessions: BTreeMap<(String, String), SessionNetconf>,
    journaux_clos: BTreeMap<(String, String), Vec<MessageJournal>>,
    reponses: BTreeMap<String, ReponseRpc>,
    cookies_http: BTreeMap<(String, String), String>,
    sessions_ssh: BTreeMap<(String, String), cli_ssh::SessionCli>,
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
        // une variable de scénario au nom secret citant `${NOM}` : sa valeur résolue est masquée
        for (nom, valeur) in &scenario.variables {
            if nom_secret(nom)
                && let Ok(resolue) = substituer(valeur, &|n| variables.get(n).cloned())
                && !resolue.is_empty()
            {
                secrets.push(resolue);
            }
        }
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        secrets.dedup();
        Moteur {
            scenario,
            options,
            variables,
            secrets,
            simulateurs: BTreeMap::new(),
            simulateurs_gnmi: BTreeMap::new(),
            sessions: BTreeMap::new(),
            journaux_clos: BTreeMap::new(),
            reponses: BTreeMap::new(),
            cookies_http: BTreeMap::new(),
            sessions_ssh: BTreeMap::new(),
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
            let mut issue = self.jouer_etape(etape).await;
            let duree_ms = u64::try_from(debut.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(maximum) = etape.attendu.as_ref().and_then(|a| a.duree_max_ms)
                && duree_ms > maximum
                && issue.is_ok()
            {
                issue = Err(attente(format!(
                    "durée {duree_ms} ms supérieure au maximum de {maximum} ms"
                )));
            }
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
        for (_, session) in std::mem::take(&mut self.sessions_ssh) {
            let _ = fermer_ssh_borne(session.fermer()).await;
        }
        for (_, session) in std::mem::take(&mut self.sessions) {
            let _ = tokio::time::timeout(Duration::from_secs(5), session.close_session()).await;
        }
        for (_, simulateur) in std::mem::take(&mut self.simulateurs) {
            simulateur.poignee.arreter().await;
        }
        for (_, simulateur) in std::mem::take(&mut self.simulateurs_gnmi) {
            if let Ok(poignee) = Arc::try_unwrap(simulateur.poignee) {
                poignee.arreter().await;
            }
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
            Action::Gnmi { commande } => self.executer_gnmi(etape, commande.valeur()).await,
            Action::Kit { profil, controles } => self.executer_kit(etape, profil, controles).await,
            Action::Restconf { .. } => restconf::executer(self, etape).await,
            Action::Jsonrpc { .. } => jsonrpc::executer(self, etape).await,
            Action::CliSsh { .. } => cli_ssh::executer(self, etape).await,
            Action::Parallele {
                repetitions,
                branches,
            } => restconf::executer_parallele(self, etape, *repetitions, branches).await,
        }
    }

    async fn assurer_simulateur_gnmi(&mut self, cible: &str, etape: &Etape) -> Result<(), Echec> {
        if self.simulateurs_gnmi.contains_key(cible) {
            return Ok(());
        }
        let definition = match self.scenario.cibles.get(cible) {
            Some(Cible::SimulateurGnmi(c)) => c.clone(),
            _ => return Err(execution(etape, "la cible n'est pas un simulateur gNMI")),
        };
        let tls =
            crate::sim_gnmi::FixtureTls::generer(&crate::sim_gnmi::OptionsFixtureTls::par_defaut())
                .map_err(|e| {
                    execution(
                        etape,
                        format!("génération TLS du simulateur gNMI impossible : {e}"),
                    )
                })?;
        let config = gnmi::config(
            cible,
            &definition.donnees_initiales,
            &definition.mode_datastore,
            &tls,
        )
        .map_err(|e| execution(etape, e))?;
        let poignee = crate::sim_gnmi::SimulateurGnmi::demarrer(config)
            .await
            .map_err(|e| {
                execution(
                    etape,
                    format!("démarrage du simulateur gNMI impossible : {e}"),
                )
            })?;
        self.simulateurs_gnmi.insert(
            cible.to_string(),
            SimulateurGnmiLance {
                poignee: Arc::new(poignee),
            },
        );
        Ok(())
    }

    async fn executer_gnmi(
        &mut self,
        etape: &Etape,
        commande: &serde_json::Value,
    ) -> Result<(), Echec> {
        let cible = self.nom_cible(etape)?.to_string();
        self.assurer_simulateur_gnmi(&cible, etape).await?;
        let lance = self
            .simulateurs_gnmi
            .get(&cible)
            .ok_or_else(|| execution(etape, "simulateur gNMI non lancé"))?;
        gnmi::executer(commande, etape.attendu.as_ref(), &lance.poignee)
            .await
            .map_err(attente)
    }

    async fn executer_kit(
        &mut self,
        etape: &Etape,
        profil: &str,
        controles: &[String],
    ) -> Result<(), Echec> {
        let cible = self.nom_cible(etape)?.to_string();
        self.assurer_simulateur_gnmi(&cible, etape).await?;
        if !chemin_relatif_sur(profil) {
            return Err(execution(
                etape,
                "chemin de profil hors du dossier du scénario",
            ));
        }
        let lance = self
            .simulateurs_gnmi
            .get(&cible)
            .ok_or_else(|| execution(etape, "simulateur gNMI non lancé"))?;
        let chemin = self.scenario.dossier.join(profil);
        let (verdicts, niveau) = kit::executer(&chemin, controles, lance.poignee.clone())
            .await
            .map_err(attente)?;
        if let Some(attendu) = &etape.attendu {
            for (code, verdict) in &attendu.verdicts_kit {
                if verdicts.iter().find(|(c, _)| c == code).map(|(_, v)| v) != Some(verdict) {
                    return Err(attente(format!(
                        "{code} : verdict attendu {verdict}, obtenu {}",
                        verdicts
                            .iter()
                            .find(|(c, _)| c == code)
                            .map_or("absent", |(_, v)| v)
                    )));
                }
            }
            if attendu
                .niveau_atteint
                .as_deref()
                .is_some_and(|v| v != niveau)
            {
                return Err(attente(format!(
                    "niveau atteint attendu {}, obtenu {niveau}",
                    attendu.niveau_atteint.as_deref().unwrap_or_default()
                )));
            }
        }
        for (code, verdict) in &verdicts {
            let echec_attendu = etape
                .attendu
                .as_ref()
                .and_then(|attendu| attendu.verdicts_kit.get(code))
                .is_some_and(|attendu| attendu == "echoue");
            if verdict == "echoue" && !echec_attendu {
                return Err(attente(format!("contrôle {code} en échec")));
            }
        }
        Ok(())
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
        let taille = std::fs::metadata(&complet)
            .map_err(|e| {
                execution(
                    etape,
                    format!("lecture de {} impossible : {e}", complet.display()),
                )
            })?
            .len();
        if taille > TAILLE_MAX_FICHIER_SCENARIO {
            return Err(execution(etape, "fichier d'étape supérieur à 4 Mio"));
        }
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
            Cible::SimulateurGnmi(_) => {
                return Err(execution(
                    etape,
                    "une cible gNMI ne peut pas ouvrir de session NETCONF",
                ));
            }
            Cible::Http(_) | Cible::Ssh(_) => {
                return Err(execution(
                    etape,
                    "connecter NETCONF ne peut pas viser une cible HTTP ou SSH",
                ));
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
        let taille = std::fs::metadata(&complet)
            .map_err(|e| {
                execution(
                    etape,
                    format!("lecture de {} impossible : {e}", complet.display()),
                )
            })?
            .len();
        if taille > TAILLE_MAX_FICHIER_SCENARIO {
            return Err(execution(etape, "fichier du scénario supérieur à 4 Mio"));
        }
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
        self.ecrire_capture_octets(etape, vers, contenu.as_bytes())
    }

    fn ecrire_capture_octets(
        &self,
        etape: &Etape,
        vers: &str,
        contenu: &[u8],
    ) -> Result<(), Echec> {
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
        ecrire_capture_securisee(&complet, contenu).map_err(|e| ErreurScenario::Ecriture {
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
        // environnement minimal : PATH, HOME, LANG, puis les variables nommées par le scénario
        let mut nommees = BTreeMap::new();
        for (cle, valeur) in &self.scenario.variables {
            nommees.insert(cle.clone(), self.resoudre(valeur, etape)?);
        }
        let environnement = environnement_programme(&self.options.environnement, &nommees);
        // le dossier courant change : le binaire doit être désigné par un chemin absolu
        let chemin = std::path::absolute(&chemin).unwrap_or(chemin);
        // un scénario donné par un nom de fichier seul a un dossier vide : c'est le dossier courant
        let dossier_courant = if self.scenario.dossier.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            self.scenario.dossier.clone()
        };
        let mut commande = tokio::process::Command::new(&chemin);
        commande
            .args(&arguments_resolus)
            .current_dir(&dossier_courant)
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
        // §17.2 : la sortie standard complète est capturée telle quelle, même en cas d'échec
        if let Some(vers) = &etape.capturer_sous {
            // §17.3 : un secret n'est jamais écrit dans une capture ; le reste est inchangé
            let masque = masquer_secrets_octets(&sortie.stdout, &self.secrets);
            self.ecrire_capture_octets(etape, vers, &masque)?;
        }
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

async fn fermer_ssh_borne<F: std::future::Future>(
    fermeture: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    tokio::time::timeout(Duration::from_secs(2), fermeture).await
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

fn ecrire_capture_securisee(chemin: &Path, contenu: &[u8]) -> std::io::Result<()> {
    if std::fs::symlink_metadata(chemin).is_ok_and(|m| m.file_type().is_symlink()) {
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
    options.open(chemin)?.write_all(contenu)
}

fn apparier_multiensemble(
    observe: &[serde_json::Value],
    attendu: &[serde_json::Value],
    correspond: impl Fn(&serde_json::Value, &serde_json::Value) -> bool,
) -> bool {
    let cle = |valeur: &serde_json::Value| valeur.to_string();
    let mut index = std::collections::HashMap::<String, Vec<usize>>::new();
    for (i, valeur) in observe.iter().enumerate() {
        index.entry(cle(valeur)).or_default().push(i);
    }
    let mut utilise = vec![false; observe.len()];
    let mut restants = Vec::new();
    for valeur in attendu {
        if let Some(i) = index.get_mut(&cle(valeur)).and_then(Vec::pop) {
            utilise[i] = true;
        } else {
            restants.push(valeur);
        }
    }
    if restants.is_empty() {
        return true;
    }
    let observe_restant: Vec<_> = observe
        .iter()
        .enumerate()
        .filter_map(|(i, v)| (!utilise[i]).then_some(v))
        .collect();
    let mut associe_observe: Vec<Option<usize>> = vec![None; observe_restant.len()];
    let mut associe_attendu: Vec<Option<usize>> = vec![None; restants.len()];
    for depart in 0..restants.len() {
        let mut file = std::collections::VecDeque::from([depart]);
        let mut visites = vec![false; restants.len()];
        visites[depart] = true;
        let mut parent: Vec<Option<usize>> = vec![None; observe_restant.len()];
        let mut libre = None;
        'recherche: while let Some(i) = file.pop_front() {
            for (j, item) in observe_restant.iter().enumerate() {
                if parent[j].is_none() && correspond(item, restants[i]) {
                    parent[j] = Some(i);
                    if let Some(ancien) = associe_observe[j] {
                        if !visites[ancien] {
                            visites[ancien] = true;
                            file.push_back(ancien);
                        }
                    } else {
                        libre = Some(j);
                        break 'recherche;
                    }
                }
            }
        }
        let Some(mut j) = libre else {
            return false;
        };
        loop {
            let Some(i) = parent[j] else {
                return false;
            };
            let ancien = associe_attendu[i];
            associe_attendu[i] = Some(j);
            associe_observe[j] = Some(i);
            if let Some(ancien) = ancien {
                j = ancien;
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
    fn comparaison_multiensemble_partagee_respecte_les_doublons() {
        assert!(!apparier_multiensemble(
            &[serde_json::json!(1)],
            &[serde_json::json!(1), serde_json::json!(1)],
            |o, a| o == a,
        ));
        assert!(apparier_multiensemble(
            &[serde_json::json!({"x":1,"y":2}), serde_json::json!({"x":1})],
            &[serde_json::json!({"x":1}), serde_json::json!({"x":1,"y":2})],
            |o, a| o == a,
        ));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn attendu_d_un_autre_type_d_action_est_refuse() {
        let scenario = "version: 1\nnom: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\netapes:\n  - nom: a\n    attendre: {secondes: 1}\n    attendu: {statut: 200}\n";
        assert!(Scenario::analyser(scenario, Path::new(".")).is_err());
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn valeur_de(nom: &str) -> Option<String> {
        match nom {
            "A" => Some("1".to_string()),
            "B_2" => Some("deux".to_string()),
            _ => None,
        }
    }

    #[test]
    fn substitution() {
        assert_eq!(substituer("sans", &valeur_de).unwrap(), "sans");
        assert_eq!(
            substituer("x${A}y${B_2}z$", &valeur_de).unwrap(),
            "x1ydeuxz$"
        );
        assert_eq!(substituer("${A}${A}", &valeur_de).unwrap(), "11");
        assert_eq!(
            substituer("a${C}", &valeur_de),
            Err(ErreurSubstitution::Manquante("C".to_string()))
        );
    }

    #[test]
    fn substitution_mal_formee() {
        for texte in ["${A", "a ${A${B_2}}", "${}", "${1a}", "${a-b}", "${A} ${"] {
            assert!(
                matches!(
                    substituer(texte, &valeur_de),
                    Err(ErreurSubstitution::Syntaxe(_))
                ),
                "{texte}"
            );
        }
        let Err(ErreurSubstitution::Syntaxe(m)) = substituer("x ${A${B_2}}", &valeur_de) else {
            panic!("erreur attendue");
        };
        assert!(m.contains("imbriqu"));
        let Err(ErreurSubstitution::Syntaxe(m)) = substituer("x ${A", &valeur_de) else {
            panic!("erreur attendue");
        };
        assert!(m.contains("non fermée"));
    }

    #[test]
    fn secrets() {
        assert!(nom_secret("NOS_MOT_DE_PASSE"));
        assert!(nom_secret("api_token"));
        assert!(nom_secret("MA_CLE"));
        assert!(nom_secret("x_Secret_y"));
        assert!(nom_secret("PASSWORD"));
        assert!(!nom_secret("PATH"));
        let s = vec!["abcdef".to_string(), "bc".to_string()];
        assert_eq!(masquer_secrets("x abcdef y bc", &s), "x *** y ***");
        assert_eq!(masquer_secrets("rien", &s), "rien");
        assert_eq!(masquer_secrets("abc", &[]), "abc");
    }

    #[test]
    fn identifiants_et_references() {
        assert!(est_identifiant("A_1"));
        assert!(est_identifiant("_x"));
        assert!(!est_identifiant(""));
        assert!(!est_identifiant("1a"));
        assert!(!est_identifiant("a-b"));
        assert!(est_reference("${NOM}"));
        assert!(!est_reference("${NOM"));
        assert!(!est_reference("NOM}"));
        assert!(!est_reference("${}"));
        assert!(!est_reference("a${NOM}"));
        assert!(!est_reference("${NOM}a"));
    }

    #[test]
    fn exigences() {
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
            assert!(exigence_valide(ok), "{ok}");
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
            assert!(!exigence_valide(ko), "{ko}");
        }
    }

    fn noeud(texte: &str) -> NoeudXml {
        NoeudXml::analyser(texte).unwrap()
    }

    #[test]
    fn inclusion_et_egalite() {
        let obs = vec![noeud(
            "<i xmlns=\"u\" a=\"1\"><n>e1</n><m> 5 </m><n>e2</n></i>",
        )];
        let c = |t: &str| contient_xml(&obs, &noeud(t));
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
        let e = |t: &str| egal_xml(&obs, &noeud(t));
        assert!(e("<i xmlns=\"u\" a=\"1\"><n>e2</n><n>e1</n><m>5</m></i>"));
        assert!(!e("<i xmlns=\"u\" a=\"1\"><n>e2</n><m>5</m></i>"));
        assert!(!e("<i xmlns=\"u\"><n>e2</n><n>e1</n><m>5</m></i>"));
        let deux = vec![noeud("<a/>"), noeud("<b/>")];
        assert!(!egal_xml(&deux, &noeud("<a/>")));
        assert!(egal_xml(&deux, &noeud("<data><b/><a/></data>")));
        assert!(!egal_xml(&deux, &noeud("<data><a/></data>")));
        assert!(!egal_xml(&[], &noeud("<a/>")));
        assert!(egal_xml(&[], &noeud("<data/>")));
        assert!(!contient_xml(&[], &noeud("<a/>")));
    }

    #[test]
    fn canonique_retire_et_trie() {
        let c = canonique(&noeud(
            "<a z=\"1\" message-id=\"9\" b=\"2\"> <y/><x> t </x></a>",
        ));
        assert_eq!(c.attributs.len(), 2);
        assert_eq!(c.attributs[0].nom, "b");
        assert_eq!(c.enfants[0].nom, "x");
        assert_eq!(c.enfants[0].texte.as_deref(), Some("t"));
        assert_eq!(c.texte, None);
    }

    #[test]
    fn contenu_de_config_enfants() {
        let data = format!("<data xmlns=\"{NS_NETCONF_BASE}\"><a/><b/></data>");
        let c = contenu_de_config(&data);
        assert!(
            c.starts_with("<a ") && c.contains("<b ") && !c.contains("data"),
            "{c}"
        );
        assert_eq!(contenu_de_config("<config><a/></config>"), "<a/>");
        assert_eq!(
            contenu_de_config("<data xmlns=\"urn:autre\"><a/></data>"),
            "<data xmlns=\"urn:autre\"><a/></data>"
        );
        assert_eq!(contenu_de_config("<a/>"), "<a/>");
        assert_eq!(contenu_de_config("pas du xml"), "pas du xml");
        assert_eq!(
            sans_declaration_xml("\u{feff} <?xml version=\"1.0\"?>\n<a/> "),
            "<a/>"
        );
        assert_eq!(sans_declaration_xml("<a/>"), "<a/>");
    }

    #[test]
    fn chemins_surs() {
        assert!(chemin_relatif_sur("a/b.xml"));
        assert!(chemin_relatif_sur("./a"));
        assert!(!chemin_relatif_sur(""));
        assert!(!chemin_relatif_sur("../a"));
        assert!(!chemin_relatif_sur("a/../../b"));
        assert!(!chemin_relatif_sur("/etc/passwd"));
        assert!(programme_autorise("nos-sim"));
        assert!(!programme_autorise("nos-"));
        assert!(!programme_autorise("ls"));
        assert!(!programme_autorise("nos-a/b"));
        assert!(!programme_autorise("nos-a b"));
        assert!(!programme_autorise("../nos-sim"));
    }

    #[test]
    fn tronque_et_extrait() {
        assert_eq!(tronquer("court"), "court");
        let long = "x".repeat(2000);
        assert_eq!(tronquer(&long).chars().count(), 1503);
        assert_eq!(extrait("abc"), "abc");
        assert!(extrait(&"y".repeat(50)).ends_with("..."));
    }

    fn scenario(texte: &str) -> Result<Scenario, ErreurScenario> {
        Scenario::analyser(texte, Path::new("."))
    }

    fn avec(etapes: &str) -> String {
        format!(
            "version: 1\nnom: t\nexigences: [BRIEF-TEST-4]\ncibles:\n  sim:\n    type: simulateur\netapes:\n{etapes}"
        )
    }

    fn problemes_de(texte: &str) -> Vec<Probleme> {
        match scenario(texte) {
            Err(ErreurScenario::Invalide { problemes, .. }) => problemes,
            Ok(s) => s.verifier(),
            Err(e) => panic!("{e}"),
        }
    }

    fn messages(p: &[Probleme]) -> String {
        p.iter()
            .map(|p| p.message.clone())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    #[test]
    fn analyse_champs_invalides() {
        let cas = [
            ("- 3", "dictionnaire"),
            ("- cible: sim\n    connecter: {}", "nom"),
            (
                "- nom: a\n    cible: sim\n    connecter: {x: 1}",
                "clé inconnue",
            ),
            ("- nom: a\n    get-config: {}", "source"),
            ("- nom: a\n    get-config: {source: foo}", "datastore"),
            ("- nom: a\n    rpc: {}", "exactement"),
            ("- nom: a\n    rpc: {xml: 3}", "texte"),
            ("- nom: a\n    rpc: {xml: '<a/>', fichier: f}", "exactement"),
            ("- nom: a\n    rpc: {fichier: 3}", "texte"),
            ("- nom: a\n    edit-config: {cible: running}", "config"),
            (
                "- nom: a\n    edit-config: {cible: running, config: '<a/>', operation_defaut: zz}",
                "operation_defaut",
            ),
            (
                "- nom: a\n    edit-config: {cible: running, config: '<a/>', option_erreur: zz}",
                "option_erreur",
            ),
            ("- nom: a\n    copy-config: {cible: running}", "source"),
            ("- nom: a\n    lock: {}", "datastore"),
            ("- nom: a\n    kill-session: {}", "session_de"),
            ("- nom: a\n    capturer: {vers: x}", "exactement"),
            (
                "- nom: a\n    capturer: {config: {datastore: running}}",
                "vers",
            ),
            ("- nom: a\n    capturer: {config: {}, vers: x}", "datastore"),
            ("- nom: a\n    capturer: {reponse: {}, vers: x}", "etape"),
            ("- nom: a\n    comparer: {a: x}", "« b »"),
            (
                "- nom: a\n    comparer: {a: x, b: y, aspects: [zz]}",
                "aspect",
            ),
            (
                "- nom: a\n    comparer: {a: x, b: y, aspects: []}",
                "aspect",
            ),
            ("- nom: a\n    attendre: {}", "secondes"),
            ("- nom: a\n    attendre: {secondes: abc}", "entier"),
            ("- nom: a\n    programme: {arguments: []}", "nom"),
            ("- nom: a\n    commit: {}\n    attendu: 3", "dictionnaire"),
            (
                "- nom: a\n    commit: {}\n    attendu: {zz: 1}",
                "clé inconnue",
            ),
            (
                "- nom: a\n    commit: {}\n    attendu: {ok: 3}",
                "true ou false",
            ),
            (
                "- nom: a\n    commit: {}\n    attendu: {code_sortie: x}",
                "code_sortie",
            ),
            (
                "- nom: a\n    commit: {}\n    attendu: {erreur: 3}",
                "type, tag",
            ),
            (
                "- nom: a\n    commit: {}\n    attendu: {erreur: {type: zz, tag: in-use}}",
                "type inconnu",
            ),
            (
                "- nom: a\n    commit: {}\n    attendu: {erreur: {type: rpc, tag: zz}}",
                "tag inconnu",
            ),
            (
                "- nom: a\n    commit: {}\n    attendu: {egal_xml: 3}",
                "XML",
            ),
            ("- nom: a\n    commit: {}\n    delai_s: abc", "entier"),
        ];
        for (etape, fragment) in cas {
            let texte = avec(&format!("  {etape}\n"));
            let p = problemes_de(&texte);
            assert!(
                p.iter().any(|p| p.message.contains(fragment)),
                "{etape} -> {fragment} : {}",
                messages(&p)
            );
        }
    }

    #[test]
    fn analyse_racine_invalide() {
        let cas = [
            ("", "dictionnaire"),
            ("- 1", "dictionnaire"),
            (
                "version: 1\nnom: Mauvais\nexigences: [BRIEF-TEST-4]\netapes: []\n",
                "nom",
            ),
            ("version: 1\nnom: t\nexigences: [BRIEF-TEST-4]\n", "etapes"),
            (
                "version: 1\nnom: t\nexigences: [BRIEF-TEST-4]\netapes: []\n",
                "au moins",
            ),
            (
                "version: 1\nnom: t\nexigences: [BRIEF-TEST-4]\netapes: 3\n",
                "etapes",
            ),
            (
                "version: x\nnom: t\nexigences: [a]\netapes: []\n",
                "version",
            ),
            ("nom: t\nexigences: [a]\netapes: []\n", "version"),
            ("version: 1\nexigences: [a]\netapes: []\n", "nom"),
            (
                "version: 1\nnom: t\nexigences: [a]\nzut: 1\netapes: []\n",
                "clé inconnue",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\nbanc: 3\netapes: []\n",
                "true ou false",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\nvariables: 3\netapes: []\n",
                "dictionnaire",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\nvariables: {1a: x}\netapes: []\n",
                "variable",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\ncibles: 3\netapes: []\n",
                "dictionnaire",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\ncibles: {x: 3}\netapes: []\n",
                "dictionnaire",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\ncibles: {x: {}}\netapes: []\n",
                "type",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\ncibles: {x: {type: zz}}\netapes: []\n",
                "inconnu",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\ncibles: {x: {type: netconf}}\netapes: []\n",
                "obligatoire",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\ncibles: {x: {type: netconf, hote: h, utilisateur: u, mot_de_passe: m, port: abc}}\netapes: []\n",
                "entier",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\ncibles: {x: {type: netconf, hote: h, utilisateur: u, mot_de_passe: m, port: 70000}}\netapes: []\n",
                "hors limites",
            ),
            (
                "version: 1\nnom: t\nexigences: [a]\ncibles: {x: {type: simulateur, zz: 1}}\netapes: []\n",
                "clé inconnue",
            ),
        ];
        for (texte, fragment) in cas {
            let p = problemes_de(texte);
            assert!(
                p.iter().any(|p| p.message.contains(fragment)),
                "{texte:?} -> {fragment} : {}",
                messages(&p)
            );
        }
    }

    #[test]
    fn analyse_valeurs_et_defauts() {
        let s = scenario(
            "version: 1\nnom: t\nexigences: [BRIEF-TEST-4]\nvariables: {N: 5, B: true, F: 1.5}\ncibles:\n  e:\n    type: netconf\n    hote: h\n    utilisateur: u\n    mot_de_passe: ${P}\n    port: '830'\n    delai_s: 7\netapes:\n  - nom: a\n    cible: e\n    session: s2\n    connecter: null\n    delai_s: 3\n    capturer_sous: x/y.xml\n",
        )
        .unwrap();
        assert_eq!(s.variables["N"], "5");
        assert_eq!(s.variables["B"], "true");
        assert_eq!(s.variables["F"], "1.5");
        let Cible::Netconf(c) = &s.cibles["e"] else {
            panic!("netconf attendu");
        };
        assert_eq!(c.port, ValeurOuReference::Valeur(830));
        assert_eq!(c.delai_s, Some(ValeurOuReference::Valeur(7)));
        assert_eq!(s.etapes[0].session, "s2");
        assert_eq!(s.etapes[0].delai_s, Some(ValeurOuReference::Valeur(3)));
        assert_eq!(s.etapes[0].capturer_sous.as_deref(), Some("x/y.xml"));
        let yaml_attendu: Value = yaml_serde::from_str(
            "{sortie_contient: un, code_sortie: -1, identique: false, echec_connexion: true}",
        )
        .unwrap();
        let mut lecture = Lecture::nouvelle();
        let a = lire_attendu(&yaml_attendu, "attendu générique", &mut lecture, None).unwrap();
        assert!(
            lecture.problemes.is_empty(),
            "{}",
            messages(&lecture.problemes)
        );
        assert_eq!(a.sortie_contient, vec!["un".to_string()]);
        assert_eq!(a.code_sortie, Some(-1));
        assert_eq!(a.identique, Some(false));
        assert!(a.echec_connexion);
        let defaut = scenario(
            "version: 1\nnom: t\nexigences: [a]\ncibles: {e: {type: netconf, hote: h, utilisateur: u, mot_de_passe: m}}\netapes:\n  - nom: a\n    comparer: {a: x, b: y}\n    attendu:\n",
        )
        .unwrap();
        let Cible::Netconf(c) = &defaut.cibles["e"] else {
            panic!("netconf attendu");
        };
        assert_eq!(c.port, ValeurOuReference::Valeur(830));
        assert_eq!(defaut.etapes[0].attendu, Some(Attendu::default()));
        assert!(matches!(
            &defaut.etapes[0].action,
            Action::Comparer { aspects, regles: None, .. } if aspects.len() == 3
        ));
    }

    #[test]
    fn analyse_toutes_les_actions() {
        let s = scenario(&avec(
            "  - {nom: a1, cible: sim, copy-config: {cible: candidate, source: '<running/>'}}\n  - {nom: a2, cible: sim, delete-config: {datastore: candidate}}\n  - {nom: a3, cible: sim, unlock: {datastore: running}}\n  - {nom: a4, cible: sim, get: {filtre: f.xml}}\n  - {nom: a5, cible: sim, kill-session: {session_de: s2}}\n  - {nom: a6, cible: sim, capturer: {journal: {}, vers: j.yaml}}\n  - {nom: a7, capturer: {reponse: {etape: a1, selecteur: /d, texte_xml: true}, vers: r.xml}}\n  - {nom: a8, programme: {nom: nos-sim, arguments: [x, 3]}}\n  - {nom: a9, cible: sim, discard-changes: {}}\n  - {nom: a10, cible: sim, edit-config: {cible: running, config: '<a/>', operation_defaut: none, option_erreur: rollback-on-error}}\n  - {nom: a11, comparer: {a: x, b: y, aspects: [plan, echanges], regles: r.yaml}}\n",
        ))
        .unwrap();
        assert_eq!(s.etapes.len(), 11);
        assert!(matches!(
            &s.etapes[7].action,
            Action::Programme { arguments, .. } if arguments == &["x".to_string(), "3".to_string()]
        ));
        assert!(matches!(
            &s.etapes[9].action,
            Action::EditConfig {
                operation_defaut: OperationDefaut::Aucune,
                option_erreur: OptionErreur::RollbackOnError,
                ..
            }
        ));
        assert!(matches!(
            &s.etapes[6].action,
            Action::Capturer {
                contenu: CaptureDemandee::Reponse {
                    texte_xml: true,
                    selecteur: Some(_),
                    ..
                },
                ..
            }
        ));
        assert!(matches!(
            &s.etapes[10].action,
            Action::Comparer { aspects, regles: Some(_), .. } if aspects == &[Aspect::Plan, Aspect::Echanges]
        ));
    }

    #[test]
    fn verification_semantique() {
        let cas = [
            ("  - {nom: a, commit: {}}", "cible"),
            ("  - {nom: a, cible: zz, connecter: {}}", "inconnue"),
            ("  - {nom: a, cible: sim, commit: {}}", "non ouverte"),
            (
                "  - {nom: a, cible: sim, connecter: {}}\n  - {nom: b, cible: sim, session: s2, commit: {}}",
                "non ouverte",
            ),
            (
                "  - {nom: a, cible: sim, connecter: {}}\n  - {nom: b, cible: sim, close-session: {}}\n  - {nom: c, cible: sim, commit: {}}",
                "non ouverte",
            ),
            (
                "  - {nom: a, cible: sim, connecter: {}}\n  - {nom: b, cible: sim, kill-session: {session_de: zz}}",
                "à tuer",
            ),
            (
                "  - {nom: a, cible: sim, capturer: {journal: {}, vers: j}}",
                "avant son",
            ),
            ("  - {nom: a, programme: {nom: ls}}", "nos-"),
            ("  - {nom: a, attendre: {secondes: '${A'}}", "mal formée"),
            (
                "  - {nom: a, attendre: {secondes: 1}, delai_s: '${A'}",
                "mal formée",
            ),
            (
                "  - {nom: a, capturer: {reponse: {etape: zz}, vers: x}}",
                "n'existe pas",
            ),
            (
                "  - {nom: a, capturer: {reponse: {etape: a}, vers: x}}",
                "n'existe pas",
            ),
            (
                "  - {nom: x, attendre: {secondes: 1}}\n  - {nom: a, capturer: {reponse: {etape: x, selecteur: zz}, vers: x}}",
                "invalide",
            ),
            (
                "  - {nom: a, capturer: {reponse: {etape: a}, vers: ../x}}",
                "hors du dossier",
            ),
            ("  - {nom: a, comparer: {a: x, b: y}}", "aucune étape"),
            (
                "  - {nom: a, rpc: {xml: '<get/>'}, attendu: {egal_xml: '<a'}}",
                "XML invalide",
            ),
            (
                "  - {nom: a, rpc: {xml: '<get/>'}, attendu: {contient_xml: 'absent.xml'}}",
                "introuvable",
            ),
            (
                "  - {nom: a, rpc: {xml: '<get/>'}, attendu: {contient_xml: 'capture:z.xml'}}",
                "avant d'être écrite",
            ),
            ("  - {nom: a, rpc: {fichier: absent.xml}}", "introuvable"),
        ];
        for (etapes, fragment) in cas {
            let p = problemes_de(&avec(&format!("{etapes}\n")));
            assert!(
                p.iter().any(|p| p.message.contains(fragment)),
                "{etapes} -> {fragment} : {}",
                messages(&p)
            );
        }
    }

    #[test]
    fn verification_acceptee() {
        let etapes = "  - {nom: a, cible: sim, connecter: {}}\n  - {nom: b, cible: sim, session: s2, connecter: {}}\n  - {nom: c, cible: sim, session: s2, kill-session: {session_de: principale}}\n  - {nom: d, cible: sim, capturer: {config: {datastore: running}, vers: 'x/c.xml'}}\n  - {nom: e, cible: sim, capturer: {journal: {}, vers: x/j.yaml}}\n  - {nom: f, cible: sim, rpc: {xml: '<get/>'}, capturer_sous: x/r.xml}\n  - {nom: g, comparer: {a: 'capture:x', b: x/}}\n  - {nom: h, cible: sim, close-session: {}}\n  - {nom: i, cible: sim, capturer: {journal: {}, vers: j2}}\n  - {nom: k, cible: sim, session: s2, edit-config: {cible: running, config: 'capture:x/c.xml'}}\n  - {nom: l, capturer: {reponse: {etape: f, selecteur: '/data'}, vers: 'y/${Z}'}}\n  - {nom: m, comparer: {a: 'dyn/${Q}', b: y}}\n";
        let p = problemes_de(&avec(&format!("{etapes}\n")));
        // h ferme la session principale, mais « i » ne lit que son journal ; k utilise s2
        assert!(p.is_empty(), "{}", messages(&p));
    }

    #[test]
    fn verification_cibles_et_exigences() {
        let texte = "version: 1\nnom: t\nexigences: [BRIEF-TEST-4, nimporte]\ncibles:\n  e:\n    type: netconf\n    hote: h\n    utilisateur: u\n    mot_de_passe: litteral\n    port: '${P'\n    delai_s: '${D'\n  s:\n    type: simulateur\n    schema: absent.yaml\n    config_initiale: absent.xml\n    comportements: absent.yaml\netapes:\n  - {nom: a, attendre: {secondes: 1}}\n  - {nom: a, attendre: {secondes: 1}}\n";
        let p = problemes_de(texte);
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
    fn captures_suivies() {
        let mut c = Captures::default();
        assert!(!c.fichier_ecrit("capture:a/b.xml"));
        c.noter("a/b.xml");
        assert!(c.fichier_ecrit("capture:a/b.xml"));
        assert!(c.fichier_ecrit("a/b.xml"));
        assert!(!c.fichier_ecrit("a/c.xml"));
        assert!(c.dossier_ecrit("a"));
        assert!(c.dossier_ecrit("capture:a/"));
        assert!(c.dossier_ecrit("a/b.xml"));
        assert!(!c.dossier_ecrit("ab"));
        assert!(!c.dossier_ecrit("b"));
        c.noter("z/${X}");
        assert!(c.fichier_ecrit("n'importe quoi"));
        assert!(c.dossier_ecrit("autre"));
    }

    #[test]
    fn codes_et_chemins() {
        let ok = Ok(RapportScenario {
            nom: "a".into(),
            reussi: true,
            etapes: vec![],
        });
        assert_eq!(code_de(&ok), 0);
        let f = std::path::PathBuf::from("f.yaml");
        let e = avec_chemin(
            ErreurScenario::Invalide {
                chemin: None,
                problemes: vec![Probleme {
                    chemin: None,
                    etape: None,
                    message: "m".into(),
                }],
            },
            &f,
        );
        match e {
            ErreurScenario::Invalide { chemin, problemes } => {
                assert_eq!(chemin, Some(f.clone()));
                assert_eq!(problemes[0].chemin, Some(f.clone()));
                assert_eq!(problemes[0].message, "m");
            }
            _ => panic!("Invalide attendue"),
        }
        let y = avec_chemin(
            ErreurScenario::Yaml {
                chemin: None,
                message: "x".into(),
            },
            &f,
        );
        assert!(matches!(
            y,
            ErreurScenario::Yaml {
                chemin: Some(_),
                ..
            }
        ));
        let autre = ErreurScenario::VariableManquante { nom: "N".into() };
        assert_eq!(avec_chemin(autre.clone(), &f), autre);
    }

    #[test]
    fn vue_equipement_inverse() {
        let m = |sens| MessageJournal {
            session_id: 1,
            sens,
            instant_ms: 0,
            xml: String::new(),
            octets: vec![],
        };
        let v = vue_equipement(vec![m(Sens::Recu), m(Sens::Envoye)]);
        assert_eq!(v[0].sens, Sens::Envoye);
        assert_eq!(v[1].sens, Sens::Recu);
    }

    #[test]
    fn rapport_et_resume() {
        assert_eq!(resume_erreurs(&[]), "aucune rpc-error");
        let e = ErreurRpc {
            type_erreur: TypeErreur::Protocol,
            tag: TagErreur::InUse,
            severite: crate::sim_store::Severite::Error,
            app_tag: None,
            chemin: None,
            message: Some("pris".into()),
            info: vec![],
        };
        let r = resume_erreurs(&[e.clone(), ErreurRpc { message: None, ..e }]);
        assert!(r.contains("in-use (pris)") && r.contains(", "));
        let o = OptionsExecution::depuis_environnement();
        assert!(o.environnement.contains_key("PATH"));
        assert!(!o.dossier_captures.as_os_str().is_empty());
        assert!(o.dossier_binaires.is_none());
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn programme_environnement_sans_secret() {
        let mut options = BTreeMap::new();
        options.insert("PATH".to_string(), "/chemin/test".to_string());
        options.insert("SECRET_TOKEN".to_string(), "valeur-secrete".to_string());
        options.insert("AWS_SECRET_ACCESS_KEY".to_string(), "autre".to_string());
        let env = environnement_programme(&options, &BTreeMap::new());
        assert!(!env.contains_key("SECRET_TOKEN"));
        assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(env.values().all(|v| v != "valeur-secrete" && v != "autre"));
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn programme_environnement_variable_nommee_et_path() {
        let mut options = BTreeMap::new();
        options.insert("PATH".to_string(), "/chemin/test".to_string());
        let mut nommees = BTreeMap::new();
        nommees.insert("NOS_SIM_MOT_DE_PASSE".to_string(), "x".to_string());
        let env = environnement_programme(&options, &nommees);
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
    async fn programme_enfant_ne_voit_pas_les_secrets() {
        use std::os::unix::fs::PermissionsExt;
        let dossier = std::env::temp_dir().join(aleatoire_hex("wp027-", 1));
        std::fs::create_dir_all(&dossier).unwrap();
        let script = dossier.join("nos-env");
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
        let mut environnement = BTreeMap::new();
        environnement.insert("SECRET_WP027".to_string(), "s".to_string());
        environnement.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        let o = OptionsExecution {
            dossier_captures: dossier.clone(),
            environnement,
            dossier_binaires: Some(dossier.clone()),
        };
        let texte = format!(
            "{}variables: {{NOMMEE: ok}}
",
            avec(
                "  - {nom: a, programme: {nom: nos-env}}
"
            )
        );
        let s = scenario(&texte).unwrap();
        let r = s.executer(&o).await;
        let _ = std::fs::remove_dir_all(&dossier);
        assert!(r.is_ok(), "{r:?}");
    }

    /// Dossier temporaire avec un script `nos-t` ; renvoie `(dossier, options)`.
    #[cfg(unix)]
    fn banc_programme(
        script: &str,
        environnement: BTreeMap<String, String>,
    ) -> (PathBuf, OptionsExecution) {
        use std::os::unix::fs::PermissionsExt;
        let dossier = std::env::temp_dir().join(aleatoire_hex("wp029-", 1));
        std::fs::create_dir_all(dossier.join("bin")).unwrap();
        std::fs::create_dir_all(dossier.join("captures")).unwrap();
        let chemin = dossier.join("bin").join("nos-t");
        std::fs::write(&chemin, script).unwrap();
        std::fs::set_permissions(&chemin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let options = OptionsExecution {
            dossier_captures: dossier.join("captures"),
            environnement,
            dossier_binaires: Some(dossier.join("bin")),
        };
        (dossier, options)
    }

    // exigence: BRIEF-TEST-5
    #[cfg(unix)]
    #[tokio::test]
    async fn programme_dossier_courant_est_celui_du_scenario() {
        let (dossier, options) = banc_programme("#!/bin/sh\ncat \"$1\"\n", BTreeMap::new());
        let scen = dossier.join("scen");
        std::fs::create_dir_all(&scen).unwrap();
        std::fs::write(scen.join("donnee.txt"), "contenu-relatif").unwrap();
        let texte = avec(
            "  - {nom: a, programme: {nom: nos-t, arguments: [donnee.txt]}, attendu: {sortie_contient: [contenu-relatif]}}\n",
        );
        let s = Scenario::analyser(&texte, &scen).unwrap();
        let r = s.executer(&options).await;
        let _ = std::fs::remove_dir_all(&dossier);
        assert!(matches!(r, Ok(ref rap) if rap.reussi), "{r:?}");
    }

    // exigence: BRIEF-TEST-5
    #[cfg(unix)]
    #[tokio::test]
    async fn programme_capture_la_sortie_standard_meme_en_echec() {
        let (dossier, options) = banc_programme(
            "#!/bin/sh\nprintf 'ligne1\\n\\000fin'\necho erreur >&2\nexit 3\n",
            BTreeMap::new(),
        );
        let texte = avec(
            "  - {nom: a, programme: {nom: nos-t}, capturer_sous: sous/p.txt, attendu: {code_sortie: 3}}\n",
        );
        let s = Scenario::analyser(&texte, &dossier).unwrap();
        let r = s.executer(&options).await;
        let capture = std::fs::read(options.dossier_captures.join("sous/p.txt"));
        let _ = std::fs::remove_dir_all(&dossier);
        assert!(matches!(r, Ok(ref rap) if rap.reussi), "{r:?}");
        assert_eq!(capture.unwrap(), b"ligne1\n\0fin".to_vec());
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[tokio::test]
    async fn programme_capture_hors_dossier_refusee() {
        let (dossier, options) = banc_programme("#!/bin/sh\necho x\n", BTreeMap::new());
        let mut refus = Vec::new();
        for vers in ["../evade.txt", "/tmp/evade-wp029.txt"] {
            let texte = avec(&format!(
                "  - {{nom: a, programme: {{nom: nos-t}}, capturer_sous: '{vers}'}}\n"
            ));
            let s = Scenario::analyser(&texte, &dossier).unwrap();
            refus.push((vers, s.executer(&options).await));
        }
        let evade =
            dossier.join("evade.txt").exists() || Path::new("/tmp/evade-wp029.txt").exists();
        let _ = std::fs::remove_dir_all(&dossier);
        assert!(!evade);
        for (vers, r) in refus {
            assert!(
                matches!(r, Err(ErreurScenario::Execution { ref raison, .. }) if raison.contains("hors du dossier")),
                "{vers} : {r:?}"
            );
        }
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[tokio::test]
    async fn programme_variable_citee_transmise_et_masquee() {
        let mut env = BTreeMap::new();
        env.insert("BANC_ZZ".to_string(), "valeur-wp029-secrete".to_string());
        let (dossier, options) = banc_programme(
            "#!/bin/sh\ntest \"$MOT_DE_PASSE\" = valeur-wp029-secrete || exit 4\necho \"recu:$MOT_DE_PASSE\" >&2\nexit 9\n",
            env,
        );
        let texte = format!(
            "{}variables: {{MOT_DE_PASSE: '${{BANC_ZZ}}'}}\n",
            avec("  - {nom: a, programme: {nom: nos-t}, capturer_sous: p.txt}\n")
        );
        let s = Scenario::analyser(&texte, &dossier).unwrap();
        let r = s.executer(&options).await;
        let capture = std::fs::read_to_string(options.dossier_captures.join("p.txt"));
        let _ = std::fs::remove_dir_all(&dossier);
        let rapport = r.unwrap();
        // le programme a bien reçu la valeur (code 9 et non 4), qui n'apparaît nulle part
        let message = match &rapport.etapes[0].statut {
            StatutEtape::Echouee(m) => m.clone(),
            autre => format!("statut inattendu : {autre:?}"),
        };
        assert!(message.contains("code de sortie 9"), "{message}");
        assert!(message.contains("recu:***"), "{message}");
        assert!(!message.contains("valeur-wp029-secrete"));
        assert!(!capture.unwrap().contains("valeur-wp029-secrete"));
    }

    // exigence: BRIEF-TEST-5
    #[cfg(unix)]
    #[tokio::test]
    async fn programme_dossier_de_scenario_vide() {
        let (dossier, options) = banc_programme(
            "#!/bin/sh
echo ok
",
            BTreeMap::new(),
        );
        let texte = avec(
            "  - {nom: a, programme: {nom: nos-t}, attendu: {sortie_contient: [ok]}}
",
        );
        let s = Scenario::analyser(&texte, Path::new("")).unwrap();
        let r = s.executer(&options).await;
        let _ = std::fs::remove_dir_all(&dossier);
        assert!(matches!(r, Ok(ref rap) if rap.reussi), "{r:?}");
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[tokio::test]
    async fn programme_secret_masque_dans_la_capture() {
        let mut env = BTreeMap::new();
        env.insert("BANC_ZZ".to_string(), "valeur-wp029-secrete".to_string());
        let (dossier, options) =
            banc_programme("#!/bin/sh\nprintf 'a:%s:b\\n' \"$MOT_DE_PASSE\"\n", env);
        let texte = format!(
            "{}variables: {{MOT_DE_PASSE: '${{BANC_ZZ}}'}}\n",
            avec("  - {nom: a, programme: {nom: nos-t}, capturer_sous: p.txt}\n")
        );
        let s = Scenario::analyser(&texte, &dossier).unwrap();
        let r = s.executer(&options).await;
        let capture = std::fs::read(options.dossier_captures.join("p.txt"));
        let _ = std::fs::remove_dir_all(&dossier);
        assert!(matches!(r, Ok(ref rap) if rap.reussi), "{r:?}");
        assert_eq!(capture.unwrap(), b"a:***:b\n".to_vec());
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn variable_secrete_litterale_refusee() {
        let texte = format!(
            "{}variables: {{MOT_DE_PASSE: en-clair, JETON: '${{OK}}'}}\n",
            avec("  - {nom: a, attendre: {secondes: 0}}\n")
        );
        let p = messages(&problemes_de(&texte));
        assert!(
            p.contains("MOT_DE_PASSE") && p.contains("jamais un littéral"),
            "{p}"
        );
        assert!(!p.contains("JETON"), "{p}");
    }

    #[tokio::test]
    async fn programme_refuse_et_introuvable() {
        let s = scenario(&avec("  - {nom: a, programme: {nom: nos-zz-inexistant}}\n")).unwrap();
        let o = OptionsExecution {
            dossier_captures: std::env::temp_dir(),
            environnement: BTreeMap::new(),
            dossier_binaires: Some(std::env::temp_dir()),
        };
        let r = s.executer(&o).await;
        assert!(
            matches!(r, Err(ErreurScenario::Execution { ref etape, ref raison }) if etape == "a" && raison.contains("introuvable")),
            "{r:?}"
        );
        let s = scenario(&avec("  - {nom: a, programme: {nom: ls}}\n")).unwrap();
        let r = s.executer(&o).await;
        assert!(matches!(r, Err(ErreurScenario::Execution { .. })), "{r:?}");
    }

    #[tokio::test]
    async fn erreurs_d_execution() {
        let o = OptionsExecution {
            dossier_captures: std::env::temp_dir(),
            environnement: BTreeMap::new(),
            dossier_binaires: None,
        };
        // formes mal fermées dans une valeur : erreur claire rattachée à l'étape
        let s = scenario(&avec(
            "  - {nom: a, cible: sim, connecter: {}}\n  - {nom: b, cible: sim, rpc: {xml: '<a>${X</a>'}}\n",
        ))
        .unwrap();
        let r = s.executer(&o).await;
        assert!(
            matches!(r, Err(ErreurScenario::Execution { ref etape, ref raison }) if etape == "b" && raison.contains("non fermée")),
            "{r:?}"
        );
        // étape qui dépasse son délai
        let s = scenario(&avec("  - {nom: a, attendre: {secondes: 5}, delai_s: 0}\n")).unwrap();
        let r = s.executer(&o).await;
        assert!(
            matches!(r, Err(ErreurScenario::Execution { ref raison, .. }) if raison.contains("délai")),
            "{r:?}"
        );
        // chemin de capture hors du dossier
        let s = scenario(&avec(
            "  - {nom: a, cible: sim, connecter: {}}\n  - {nom: b, cible: sim, capturer: {journal: {}, vers: '../x'}}\n",
        ))
        .unwrap();
        assert!(
            s.verifier()
                .iter()
                .any(|p| p.message.contains("hors du dossier"))
        );
        let r = s.executer(&o).await;
        assert!(matches!(r, Err(ErreurScenario::Execution { .. })), "{r:?}");
    }

    #[test]
    fn rapport_multiple_yaml() {
        let r = RapportScenario {
            nom: "n".into(),
            reussi: true,
            etapes: vec![ResultatEtape {
                nom: "e".into(),
                statut: StatutEtape::Echouee("a\nb: c".into()),
                duree_ms: 3,
            }],
        };
        let y = r.vers_yaml();
        let v: Value = yaml_serde::from_str(&y).unwrap();
        assert_eq!(
            v.get("etapes").unwrap().as_sequence().unwrap()[0]
                .get("message")
                .unwrap()
                .as_str(),
            Some("a\nb: c")
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn validation_parallele_accepte_restconf_et_ssh_mais_refuse_jsonrpc() {
        let cible = Cible::Http(CibleHttp {
            hote: "localhost".into(),
            port: ValeurOuReference::Valeur(443),
            utilisateur: "u".into(),
            mot_de_passe: "p".into(),
            autorite: None,
            empreinte: None,
        });
        let action = Action::Restconf {
            methode: "GET".into(),
            chemin: "/x".into(),
            parametres: BTreeMap::new(),
            en_tetes: BTreeMap::new(),
            corps: None,
        };
        let jsonrpc = Action::Jsonrpc {
            methode: "get".into(),
            parametres: JsonValue::Null,
        };
        let cli = Action::CliSsh {
            lignes: vec![],
            delai_s: None,
        };
        let cible_ssh = Cible::Ssh(CibleSsh {
            hote: "localhost".into(),
            port: ValeurOuReference::Valeur(22),
            utilisateur: "u".into(),
            mot_de_passe: "p".into(),
            empreinte: Some("SHA256:pin".into()),
        });
        assert!(branche_parallele_valide(Some(&cible), &action));
        assert!(!branche_parallele_valide(Some(&cible), &jsonrpc));
        assert!(branche_parallele_valide(Some(&cible_ssh), &cli));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn validation_refuse_deux_authorization_dans_une_etape_restconf() {
        let mut en_tetes = BTreeMap::new();
        en_tetes.insert("Authorization".into(), "Bearer aaaa".into());
        en_tetes.insert("authorization".into(), "Bearer bbbb".into());
        let scenario = Scenario {
            version: 1,
            nom: "t".into(),
            description: String::new(),
            exigences: vec!["BRIEF-TEST-4".into()],
            banc: false,
            variables: BTreeMap::from([("PASS".into(), "secret".into())]),
            cibles: BTreeMap::from([(
                "http".into(),
                Cible::Http(CibleHttp {
                    hote: "localhost".into(),
                    port: ValeurOuReference::Valeur(443),
                    utilisateur: "u".into(),
                    mot_de_passe: "${PASS}".into(),
                    autorite: None,
                    empreinte: Some("SHA256:abc".into()),
                }),
            )]),
            etapes: vec![Etape {
                nom: "appel".into(),
                cible: Some("http".into()),
                session: "principale".into(),
                action: Action::Restconf {
                    methode: "GET".into(),
                    chemin: "/".into(),
                    parametres: BTreeMap::new(),
                    en_tetes,
                    corps: None,
                },
                attendu: None,
                capturer_sous: None,
                delai_s: None,
                retenir: BTreeMap::new(),
            }],
            dossier: PathBuf::from("."),
        };
        assert!(
            scenario
                .verifier()
                .iter()
                .any(|p| p.message.contains("plusieurs en-têtes Authorization"))
        );
    }

    // exigence: BRIEF-SEC-5
    #[cfg(unix)]
    #[test]
    fn capture_refuse_un_lien_symbolique() {
        use std::os::unix::fs::symlink;
        let dossier = std::env::temp_dir().join(aleatoire_hex("wp426-capture-", 1));
        std::fs::create_dir_all(&dossier).expect("dossier temporaire");
        let cible = dossier.join("cible.txt");
        let lien = dossier.join("capture.txt");
        std::fs::write(&cible, b"original").expect("fichier cible");
        symlink(&cible, &lien).expect("lien symbolique");
        assert!(ecrire_capture_securisee(&lien, b"secret").is_err());
        assert_eq!(std::fs::read(&cible).expect("lecture cible"), b"original");
        std::fs::remove_dir_all(dossier).expect("nettoyage dossier temporaire");
    }

    // exigence: BRIEF-TEST-6
    #[tokio::test]
    async fn fermeture_ssh_est_bornee_a_deux_secondes() {
        let fermeture = tokio::spawn(fermer_ssh_borne(std::future::pending::<()>()));
        assert!(matches!(fermeture.await, Ok(Err(_))));
    }

    // exigence: BRIEF-PROD-4
    #[tokio::test]
    async fn kit_echoue_meme_avec_attendu_limite_a_la_duree() {
        let dossier = std::env::temp_dir().join(aleatoire_hex("wp521-kit-attendu-", 1));
        let profil = dossier.join("profils/avec_yang");
        std::fs::create_dir_all(&profil).unwrap();
        let profil_nominal = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/scenario_multi/valides/profils/nominal/profil.yaml");
        let contenu = std::fs::read_to_string(profil_nominal).unwrap();
        std::fs::write(
            profil.join("profil.yaml"),
            contenu.replace("\nnom: nominal\n", "\nnom: avec_yang\n"),
        )
        .unwrap();
        std::fs::write(
            profil.join("modele.yang"),
            "module demo { namespace 'urn:demo'; prefix d; }",
        )
        .unwrap();
        let texte = "version: 1\nnom: test_kit_echoue\nexigences: [BRIEF-TEST-4]\ncibles:\n  eq: {type: simulateur-gnmi}\netapes:\n  - nom: audit\n    cible: eq\n    kit: {profil: profils/avec_yang, controles: [KIT-01, KIT-02]}\n    attendu: {duree_max_ms: 60000}\n";
        let scenario = Scenario::analyser(texte, &dossier).unwrap();
        assert!(scenario.verifier().is_empty());
        let options = OptionsExecution {
            dossier_captures: dossier.join("captures"),
            environnement: BTreeMap::new(),
            dossier_binaires: None,
        };
        let rapport = scenario.executer(&options).await.unwrap();
        assert!(!rapport.reussi, "{:?}", rapport.etapes);
        assert!(matches!(rapport.etapes[0].statut, StatutEtape::Echouee(_)));
        std::fs::remove_dir_all(dossier).unwrap();
    }

    #[test]
    fn gnmi_supprimer_objet_est_refuse_par_le_verificateur() {
        let texte = "version: 1\nnom: test_gnmi_supprimer\nexigences: [BRIEF-TEST-4]\ncibles:\n  eq: {type: simulateur-gnmi}\netapes:\n  - nom: suppression\n    cible: eq\n    gnmi:\n      set:\n        supprimer: [{chemin: /a}]\n";
        let scenario = Scenario::analyser(texte, Path::new(".")).unwrap();
        assert!(
            scenario
                .verifier()
                .iter()
                .any(|p| p.message.contains("supprimer")),
            "le vérificateur doit refuser un objet dans supprimer"
        );
    }

    #[test]
    fn gnmi_set_vide_arguments_inconnus_et_ok_false_sont_refuses() {
        let cas = [
            ("set: {}", "opération"),
            ("get: {chemins: [/a], surprise: true}", "inconnu"),
            ("capabilities: {}", "ok: false"),
        ];
        for (commande, attendu) in cas {
            let extra = if attendu == "ok: false" {
                "    attendu: {ok: false}\n"
            } else {
                ""
            };
            let texte = format!(
                "version: 1\nnom: test_gnmi_validation\nexigences: [BRIEF-TEST-4]\ncibles:\n  eq: {{type: simulateur-gnmi}}\netapes:\n  - nom: action\n    cible: eq\n    gnmi: {{{commande}}}\n{extra}"
            );
            let scenario = Scenario::analyser(&texte, Path::new(".")).unwrap();
            assert!(
                scenario
                    .verifier()
                    .iter()
                    .any(|p| p.message.contains(attendu)),
                "validation attendue pour {commande}: {attendu}"
            );
        }
    }
}
