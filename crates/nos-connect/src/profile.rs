//! Profils déclaratifs d'équipement : modèles, réglages d'écriture, reconnaissance.
//!
//! Le brief exclut tout NED Cisco : un équipement NETCONF se pilote avec le connecteur générique
//! et un **profil déclaratif** (un fichier YAML, pas du code). Un profil dit :
//!
//! - **qui** est l'équipement (marque, famille, versions testées, niveau de support) et comment
//!   le reconnaître à son `<hello>` ;
//! - **quels modèles** prendre (modules de départ, motifs d'inclusion et d'exclusion,
//!   fonctionnalités) ;
//! - **comment écrire** (datastore cible, verrou, `validate`, opération de suppression) ;
//! - **comment lire** (racines de configuration, mode des valeurs par défaut).
//!
//! M4 et M5 n'utilisent que [`EffectiveSettings`], calculés par
//! [`DeviceProfile::effective_settings`] à partir du profil **et** des capacités réellement
//! annoncées. Un profil ne contient jamais de secret.
//!
//! # Format YAML
//!
//! Champs inconnus refusés. Champs obligatoires : `name`, `brand`, `model`, `family`, `support_level`,
//! `recognition` (non vide), `modules.departure` (non vide), `target_datastore`, `read_filters`
//! (non vide).
//!
//! ```yaml
//! # Profil d'un équipement inventé (aucune marque réelle).
//! nom: exemple-routeur            # identifiant unique ; sert de nom de dossier et d'`Device.profile`
//! marque: exemple
//! modele: routeur-x1000             # modèle ou simulateur (ex. `sr-os` pour SR OS)
//! famille: routeur-x
//! versions_logiciel: ["1.2", "1.3"]       # versions testées (informatif), défaut []
//! niveau_support: communautaire           # certifie | simulateur | communautaire
//! reconnaissance:                         # tous les motifs doivent correspondre à une capacité du <hello>
//!   - "urn:example:conf*"                 # `*` = toute suite de caractères
//!   - "urn:ietf:params:netconf:capability:candidate:1.0"
//! modules:
//!   source: get-schema                    # seule valeur permise en J1 (défaut : get-schema)
//!   depart: ["example-conf"]              # modules implémentés de départ (motifs)
//!   inclure: ["example-*"]                # autres modules implémentés à garder (motifs), défaut []
//!   exclure: ["example-debug"]            # modules à retirer (motifs), prioritaire, défaut []
//! fonctionnalites:                        # remplace la liste annoncée pour ces modules, défaut {}
//!   example-conf: ["ipv6", "vlan"]
//! datastore_cible: candidate              # running | candidate
//! verrouiller: true                       # verrou sur la cible avant édition (défaut true)
//! valider_avant_commit: true              # validate si l'équipement l'annonce (défaut true)
//! suppression: delete                     # delete | remove (défaut delete)
//! operation_par_defaut: merge             # merge | replace | none (défaut merge) : `default-operation`
//! mode_defauts: ~                         # report-all | trim | explicit | report-all-tagged ;
//!                                         # absent = celui annoncé par l'équipement
//! filtres_lecture:                        # racines de configuration lues (filtres de sous-arbre XML)
//!   - '<conf xmlns="urn:example:conf"/>'
//! delais:                                 # secondes, défaut 10 et 60
//!   connexion_s: 10
//!   reponse_s: 60
//! ```
//!
//! Le profile Nokia SR OS lui-même (`profiles/nokia-sros/`) est provided by ce package.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_connect::netconf_client::Capacites;
//! use nos_connect::profil::ProfilEquipement;
//! # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let profil = ProfilEquipement::charger(Path::new("profils/exemple-routeur"))?;
//! # let capacites = Capacites::default();
//! if profil.reconnait(&capacites) {
//!     let reglages = profil.reglages_effectifs(&capacites)?;
//!     println!("cible : {:?}", reglages.cible);
//! }
//! # Ok(()) }
//! ```
//!
//! Both [`DeviceProfile::from_yaml`] and the file-based
//! [`DeviceProfile::do_load`] entry point limit profile input to 1 MiB and enforce limits on
//! the expanded YAML content.
//!
//! # Format étendu (J5, contrat WP501)
//!
//! Le format J1 ci-dessus remains **valid without change** (le profile Nokia SR OS n'est step touché).
//! J5 added des sections **facultatives** ; item section absent guard current value J1. Champs unknown_fields :
//! always refusés. Single sole section de modèles exists : `modules` (J1) ; `source` y accepted
//! `get-schema`, `repository-git` and `capabilities-gnmi`.
//!
//! ```yaml
//! transport:                       # un transport ; ou `transports:` = liste par priorité
//!   type: gnmi                     # netconf | gnmi | cli
//!   port: 6030
//!   encodage: json_ietf            # seule valeur acceptée en J5
//!   origine: openconfig            # openconfig (défaut) | rfc7951 | native | <texte>
//!   chemins_lecture: ["/interfaces", "/network-instances"]   # obligatoire pour gnmi
//!   modeles_requis: ["openconfig-interfaces"]
//!   reconnaissance: ["openconfig-interfaces"]
//! modules:
//!   source: capacites-gnmi         # ou depot-git (avec `git_repository`) ou get-schema
//!   depart: ["openconfig-interfaces"]
//!   depot_git: { url: "https://exemple.test/modeles.git", revision: "<40 chiffres hexa>", chemins_recherche: ["yang", "yang/extra"] }
//! strategie_ecriture:
//!   type: set-gnmi                 # candidate-commit | running-direct | set-gnmi
//!   commit_confirme: { delai_s: 60, persist: false }   # candidate-commit seulement
//! particularites:
//!   motifs_sensibles: ["/system/aaa/*"]        # valeurs masquées dans les plans et les journaux
//!   espaces_de_noms: { "mon-module": "urn:exemple:mon-module" }
//!   ordre_listes: [{ chemin: "/interfaces/interface", ordre: systeme }]   # utilisateur | systeme
//!   operations_non_supportees: [creation]      # remplacement | creation | retrait | insertion
//! openconfig:
//!   modules: ["openconfig-interfaces", "openconfig-vlan"]
//!   deviations:
//!     - { fonction: vlan, chemin: "/vlans/vlan/config/name", action: { type: ignorer }, explication: "non accepté" }
//! kit_conformite:
//!   fragments: ["fragments/interface.yaml"]
//! ```
//!
//! Règles de cohérence : `recognition`, `read_filters` and `target_datastore` ne sont obligatoires
//! que purpose NETCONF ; `transport` absent = NETCONF port 830 ; `write_strategy` absent = déduite de
//! `target_datastore` ; `set-gnmi` requires one transport gNMI and refused `target_datastore`. Voir
//! [`DeviceProfile::validate_structure`].

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use nos_data::tree::IdDatastore;
use nos_data::defaults::DefaultMode;
use nos_data::merge::{DefaultOperation, Deletion};
use nos_yang::library::{Conformance, ModuleSet};
use serde::Deserialize;

use crate::errors::ConnectionError;
use crate::gnmi::{GnmiCapabilities, GnmiPath, GnmiEncoding, GnmiOrigin};
use crate::netconf_client::Capabilities;
use crate::netconf_transport::TransportTimeouts;
use crate::openconfig::CurrentFunction;

/// Niveau de support affiché pour un équipement (brief, « Produit »).
///
/// Valeurs YAML : `certifie`, `simulator`, `community`.
///
/// ```
/// use nos_connect::profile::SupportLevel;
/// assert_eq!(SupportLevel::Simulator.label(), "testé sur simulateur");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupportLevel {
    /// `certifie` : validé sur matériel.
    Certified,
    /// `simulator` : testé sur simulateur.
    Simulator,
    /// `community` : communautaire non vérifié.
    Community,
}

impl SupportLevel {
    /// Libellé affiché : « validé sur matériel », « testé sur simulateur » ou
    /// « communautaire non vérifié ».
    ///
    /// ```
    /// use nos_connect::profile::SupportLevel;
    /// assert_eq!(SupportLevel::Community.label(), "communautaire non vérifié");
    /// ```
    pub fn label(&self) -> &'static str {
        match self {
            SupportLevel::Certified => "validé sur matériel",
            SupportLevel::Simulator => "testé sur simulateur",
            SupportLevel::Community => "communautaire non vérifié",
        }
    }
}

/// D'où viennent les modèles de l'équipement.
///
/// ```
/// use nos_connect::profile::ModelSource;
/// assert_eq!(ModelSource::GetSchema, ModelSource::GetSchema);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelSource {
    /// Téléchargés de l'équipement par `get-schema` (RFC 6022). Seule source en J1 ; YAML
    /// `get-schema`.
    GetSchema,
    /// Dépôt Git du constructeur à révision figée (J5) ; YAML `repository-git`, avec
    /// [`ProfileExtensions::model_repository`] obligatoire. Aucun modèle n'est jamais commité dans le
    /// dépôt du projet : le chargement se fait dans le cache hors dépôt.
    GitRepository,
    /// Modèles annoncés par `Capabilities` gNMI (J5) ; YAML `capabilities-gnmi`. Seul le transport gNMI
    /// l'admet. Capabilities ne donne que des **noms** : le texte YANG vient du dépôt ou du cache.
    GnmiCapabilities,
}

/// Sélection des modules (motifs avec `*`, voir [`matches_pattern`]).
///
/// ```
/// use nos_connect::profile::{SelectionModules, ModelSource};
/// let s = SelectionModules {
///     source: ModelSource::GetSchema,
///     departure: vec!["example-conf".to_owned()],
///     include: Vec::new(),
///     exclude: Vec::new(),
/// };
/// assert_eq!(s.departure.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionModules {
    /// Source des modèles.
    pub source: ModelSource,
    /// Modules implémentés de départ : doivent exister dans le jeu de l'équipement.
    pub departure: Vec<String>,
    /// Autres modules implémentés à garder.
    pub include: Vec<String>,
    /// Modules à retirer ; prioritaire sur `departure` et `include`.
    pub exclude: Vec<String>,
}

/// Profil déclaratif d'un équipement.
///
/// Voir le format YAML dans la documentation du module. `PartialEq` compare tous les champs.
///
/// ```
/// use nos_connect::profile::DeviceProfile;
/// # fn exemple(yaml: &str) -> Result<(), nos_connect::errors::ConnectionError> {
/// let p = DeviceProfile::from_yaml(yaml)?;
/// assert!(!p.name.is_empty());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceProfile {
    /// Identifiant unique du profil (`nokia-sros`).
    pub name: String,
    /// Marque (`nokia`).
    pub brand: String,
    /// Modèle d'équipement ou de simulateur (`sr-os` pour le profil Nokia SR OS). Informatif ;
    /// obligatoire dans le YAML.
    pub model: String,
    /// Famille de produits (`sros`).
    pub family: String,
    /// Versions logicielles testées (informatif).
    pub software_versions: Vec<String>,
    /// Niveau de support affiché.
    pub support_level: SupportLevel,
    /// Motifs qui doivent **tous** correspondre à au moins une capacité du `<hello>`.
    pub recognition: Vec<String>,
    /// Sélection des modules.
    pub modules: SelectionModules,
    /// Fonctionnalités à activer par module (clé : nom exact du module). Quand un module du jeu
    /// a une entrée ici, la liste **remplace** celle annoncée par l'équipement.
    pub features: BTreeMap<String, Vec<String>>,
    /// Datastore où écrire : `Running` ou `Candidate`.
    pub target_datastore: IdDatastore,
    /// Prendre le verrou de la cible avant d'éditer.
    pub acquire_lock: bool,
    /// Valider avant d'appliquer (si l'équipement annonce `:validate`).
    pub validate_before_commit: bool,
    /// Opération utilisée pour les suppressions envoyées.
    pub deletion: Deletion,
    /// `default-operation` d'`edit-config` (`merge`, `replace`, `none`). Défaut : `Merge`
    /// (`merge`). YAML : `default_operation`.
    pub default_operation: DefaultOperation,
    /// Mode des valeurs par défaut imposé par le profil ; `None` : celui de l'équipement.
    pub defaults_mode: Option<DefaultMode>,
    /// Racines de configuration à lire, chacune un filtre de sous-arbre XML complet.
    pub read_filters: Vec<String>,
    /// Délais du transport.
    pub timeouts: TransportTimeouts,
    /// Extensions de J5 (transport, stratégie d'écriture, particularités, OpenConfig, kit). Pour un
    /// profil au format J1 : [`ProfileExtensions::by_default_j1`].
    pub extensions: ProfileExtensions,
}

/// Réglages calculés à partir d'un profil et des capacités annoncées : c'est tout ce que M4 et M5
/// savent d'un profil.
///
/// ```
/// use nos_connect::profile::EffectiveSettings;
/// # fn exemple(r: &EffectiveSettings) -> bool { r.acquire_lock }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveSettings {
    /// Datastore où écrire.
    pub target: IdDatastore,
    /// Prendre le verrou de la cible.
    pub acquire_lock: bool,
    /// Valider avant d'appliquer : vrai si le profil le veut **et** que `:validate` est annoncée.
    pub validate: bool,
    /// Opération pour les suppressions.
    pub deletion: Deletion,
    /// `default-operation` à écrire dans l'`edit-config` : M4 la place dans
    /// `OptionsEdition::default_operation` (`Some(value)`, donc écrite dans la requête).
    pub default_operation: DefaultOperation,
    /// Mode des valeurs par défaut : celui du profil s'il est forcé, sinon le mode de base annoncé
    /// (`with-defaults`), sinon `Explicit`.
    pub defaults_mode: DefaultMode,
    /// Filtres de lecture (copie de ceux du profil).
    pub read_filters: Vec<String>,
}

/// Transport d'un équipement (J5) : union étiquetée par `type`. L'ordre de la liste
/// [`ProfileExtensions::transports`] est la **priorité** : le premier est le principal.
///
/// ```
/// use nos_connect::profile::{NetconfParameters, ProfileTransport};
/// let t = ProfileTransport::Netconf(NetconfParameters::by_default());
/// assert_eq!(t.name(), "netconf");
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum ProfileTransport {
    /// NETCONF sur SSH.
    Netconf(NetconfParameters),
    /// gNMI sur TLS.
    Gnmi(GnmiProfileParameters),
    /// Ligne de commande, par un plugin.
    Cli(CliProfileParameters),
}

impl ProfileTransport {
    /// Nom YAML du transport : `netconf`, `gnmi` ou `cli`.
    ///
    /// ```
    /// use nos_connect::profile::{NetconfParameters, ProfileTransport};
    /// assert_eq!(ProfileTransport::Netconf(NetconfParameters::by_default()).name(), "netconf");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            ProfileTransport::Netconf(_) => "netconf",
            ProfileTransport::Gnmi(_) => "gnmi",
            ProfileTransport::Cli(_) => "cli",
        }
    }
}

/// Paramètres NETCONF du profil. Les secrets et la clé d'hôte sont ceux de l'inventaire (M5), jamais
/// du profil.
///
/// ```
/// use nos_connect::profile::NetconfParameters;
/// assert_eq!(NetconfParameters::by_default().port, 830);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetconfParameters {
    /// Port SSH (830 par défaut, RFC 6242).
    pub port: u16,
}

impl NetconfParameters {
    /// Valeurs de J1 : port 830.
    ///
    /// ```
    /// use nos_connect::profile::NetconfParameters;
    /// assert_eq!(NetconfParameters::by_default().port, 830);
    /// ```
    pub fn by_default() -> NetconfParameters {
        NetconfParameters { port: 830 }
    }
}

/// Paramètres gNMI du profil (YAML `transport` avec `type: gnmi`).
///
/// Ni certificat, ni empreinte, ni mot de passe : ils viennent de l'inventaire (M5) et des
/// variables d'environnement.
///
/// ```
/// use nos_connect::gnmi::{GnmiEncoding, GnmiOrigin};
/// use nos_connect::profile::GnmiProfileParameters;
/// let p = GnmiProfileParameters {
///     port: 6030,
///     encoding: GnmiEncoding::JsonIetf,
///     origin: GnmiOrigin::Openconfig,
///     read_paths: vec!["/interfaces".to_owned()],
///     required_models: vec!["openconfig-interfaces".to_owned()],
///     recognition: Vec::new(),
///     target: None,
/// };
/// assert_eq!(p.port, 6030);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnmiProfileParameters {
    /// Port gRPC (6030 pour Arista EOS ; 9339 par défaut).
    pub port: u16,
    /// Encodage exigé à la connexion : `json_ietf` seulement en J5 (`json` est refusé par la validation).
    pub encoding: GnmiEncoding,
    /// Origine écrite dans chaque chemin : `openconfig` (défaut), `rfc7951`, `native` ou un autre
    /// texte.
    pub origin: GnmiOrigin,
    /// Racines de configuration lues, en texte gNMI (`/interfaces`) ; **au moins une**.
    pub read_paths: Vec<String>,
    /// Motifs de modules qui doivent être annoncés par `Capabilities` (`openconfig-*`).
    pub required_models: Vec<String>,
    /// Motifs de reconnaissance : tous doivent correspondre à un nom de modèle annoncé (équivalent du
    /// `<hello>` NETCONF) ; vide = jamais reconnu automatiquement.
    pub recognition: Vec<String>,
    /// `target` du préfixe, ou `None`.
    pub target: Option<String>,
}

/// Paramètres CLI du profil (YAML `transport` avec `type: cli`).
///
/// ```
/// use nos_connect::profile::CliProfileParameters;
/// let p = CliProfileParameters { plugin: "exemple-cli".to_owned(), port: 22 };
/// assert_eq!(p.port, 22);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliProfileParameters {
    /// Nom du plugin, tel qu'enregistré dans `CliPluginRegistry`.
    pub plugin: String,
    /// Port SSH (22 par défaut).
    pub port: u16,
}

/// Commit confirmé demandé par le profil (RFC 6241 §8.4.1).
///
/// ```
/// use std::time::Duration;
/// use nos_connect::profile::ConfirmedCommitProfile;
/// let c = ConfirmedCommitProfile { timeout: Duration::from_secs(60), persist: false };
/// assert_eq!(c.timeout.as_secs(), 60);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedCommitProfile {
    /// Délai de confirmation, de 1 à 3 600 secondes (YAML `timeout_s`).
    pub timeout: Duration,
    /// Utiliser un `persist-id` (la confirmation peut venir d'une autre session).
    pub persist: bool,
}

/// Stratégie d'écriture (YAML `write_strategy`, champ `type`).
///
/// ```
/// use nos_connect::profile::WriteStrategy;
/// assert_ne!(WriteStrategy::RunningDirect, WriteStrategy::SetGnmi);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteStrategy {
    /// `candidate-commit` : verrou, `edit-config` sur `candidate`, `validate`, `commit`, déverrouillage ;
    /// avec `confirmed_commit`, `commit` confirmé puis confirmation sur la même session.
    CandidateCommit {
        /// Commit confirmé, ou `None` pour un commit ordinaire.
        confirmed_commit: Option<ConfirmedCommitProfile>,
    },
    /// `running-direct` : `edit-config` directement sur `running`.
    RunningDirect,
    /// `set-gnmi` : un `SetRequest` unique (transport gNMI seulement).
    SetGnmi,
}

/// Dépôt Git de modèles à révision figée (YAML `modules.git_repository`).
///
/// ```
/// use nos_connect::profile::ModelsRepository;
/// let d = ModelsRepository { url: "https://exemple.test/modeles.git".to_owned(), revision: "0".repeat(40), search_paths: Vec::new() };
/// assert_eq!(d.revision.len(), 40);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelsRepository {
    /// URL `https` du dépôt (le schéma `http`, `file` et `ssh` sont refusés).
    pub url: String,
    /// Empreinte de commit complète : 40 chiffres hexadécimaux en minuscules (pas de branche ni
    /// d'étiquette : une révision figée).
    pub revision: String,
    /// Dossiers de recherche des modèles dans le dépôt, **dans l'ordre** (le premier module trouvé
    /// gagne) ; chemins relatifs sans `..`, sans lien symbolique qui sorte du dépôt. Plusieurs : les
    /// modèles OpenConfig sont dispersés (`release/models/...`, `third_party/...`).
    pub search_paths: Vec<String>,
}

/// Ordre des entrées d'une liste.
///
/// ```
/// use nos_connect::profile::ListOrder;
/// assert_ne!(ListOrder::User, ListOrder::System);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListOrder {
    /// L'équipement garde l'ordre donné (`ordered-by user`).
    User,
    /// L'équipement range les entrées lui-même : une différence d'ordre n'est pas un écart.
    System,
}

/// Règle d'ordonnancement d'une liste.
///
/// ```
/// use nos_connect::profile::{ListOrder, ListOrderRule};
/// let r = ListOrderRule { path: "/interfaces/interface".to_owned(), order: ListOrder::System };
/// assert_eq!(r.order, ListOrder::System);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListOrderRule {
    /// Chemin de la liste (motif `*` permis).
    pub path: String,
    /// Ordre.
    pub order: ListOrder,
}

/// Opération que l'équipement ne sait pas faire : M4 refuse un plan qui l'emploierait.
///
/// ```
/// use nos_connect::profile::ProfileOperation;
/// assert_ne!(ProfileOperation::Creation, ProfileOperation::Removal);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileOperation {
    /// `replace`.
    Replacement,
    /// `create`.
    Creation,
    /// `remove`.
    Removal,
    /// Insertion positionnée (`yang:insert`).
    Insertion,
}

/// Particularités de l'équipement (YAML `quirks`). Le mode `with-defaults` reste dans
/// `defaults_mode` (format J1) : il n'est **pas** répété ici.
///
/// ```
/// use nos_connect::profile::Quirks;
/// assert!(Quirks::default().unsupported_operations.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quirks {
    /// Espace de noms XML imposé par module (nom du module vers URI), pour un équipement dont les
    /// espaces de noms s'écartent du YANG (Junos).
    pub namespaces: BTreeMap<String, String>,
    /// Règles d'ordonnancement des listes.
    pub list_order: Vec<ListOrderRule>,
    /// Opérations non supportées.
    pub unsupported_operations: Vec<ProfileOperation>,
    /// Motifs de chemin dont la valeur est sensible (`*` = toute suite de caractères) : masquée dans
    /// le plan affiché, les journaux et les rapports (`MaskedValues`). S'ajoutent au masquage par
    /// type YANG.
    pub sensitive_patterns: Vec<String>,
}

/// Action d'une déviation OpenConfig.
///
/// ```
/// use nos_connect::profile::ActionDeviation;
/// let a = ActionDeviation::Restrict { min: 1, max: 4094 };
/// assert!(matches!(a, ActionDeviation::Restrict { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionDeviation {
    /// Le nœud n'est pas accepté : il est omis du fragment.
    Ignore,
    /// Le nœud va ailleurs (par exemple VLAN rattaché sous `network-instance`) : chemin cible.
    Relocate {
        /// Chemin de destination.
        to: String,
    },
    /// Le nœud prend cette valeur fixe (en forme canonique).
    Fix {
        /// Valeur.
        value: String,
    },
    /// La plage de valeurs acceptée est réduite.
    Restrict {
        /// Minimum accepté.
        min: i64,
        /// Maximum accepté.
        max: i64,
    },
}

/// Une déviation OpenConfig déclarée par un profil.
///
/// ```
/// use nos_connect::openconfig::CurrentFunction;
/// use nos_connect::profile::{ActionDeviation, DeviationOpenconfig};
/// let d = DeviationOpenconfig {
///     function: CurrentFunction::Vlan,
///     path: "/vlans/vlan/config/name".to_owned(),
///     action: ActionDeviation::Ignore,
///     explanation: "nom de VLAN non accepté".to_owned(),
/// };
/// assert_eq!(d.function, CurrentFunction::Vlan);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviationOpenconfig {
    /// Fonction concernée.
    pub function: CurrentFunction,
    /// Chemin du nœud dévié, dans le fragment OpenConfig.
    pub path: String,
    /// Ce que le fragment doit faire.
    pub action: ActionDeviation,
    /// Pourquoi (texte libre, obligatoire : la déviation doit se justifier).
    pub explanation: String,
}

/// Section `openconfig` : modules pris en charge et déviations.
///
/// ```
/// use nos_connect::profile::OpenconfigParameters;
/// assert!(OpenconfigParameters::default().modules.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenconfigParameters {
    /// Modules OpenConfig pris en charge (noms exacts).
    pub modules: Vec<String>,
    /// Déviations, dans l'ordre d'application.
    pub deviations: Vec<DeviationOpenconfig>,
}

/// Section `conformance_kit` : fragments de test que `nos-conformance` applique.
///
/// ```
/// use nos_connect::profile::KitConformance;
/// assert!(KitConformance::default().fragments.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KitConformance {
    /// Chemins de fichiers **relatifs au dossier du profil**, sans `..` ni chemin absolu. `do_load` les
    /// **canonicalise** et refuse tout fichier dont le chemin réel sort du dossier du profil (lien
    /// symbolique, jonction Windows), qui n'existe pas ou n'est pas un fichier ordinaire. Le **format**
    /// d'un fragment (YAML de configuration de test) est fixé par le contrat du kit (WP502), pas ici.
    pub fragments: Vec<String>,
}

/// Extensions du format de profil introduites en J5. Tout est optionnel pour un profil au format J1.
///
/// ```
/// use nos_connect::profile::ProfileExtensions;
/// let e = ProfileExtensions::by_default_j1();
/// assert_eq!(e.transports.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileExtensions {
    /// Transports par priorité ; **jamais vide**. Format J1 : un seul, NETCONF port 830.
    pub transports: Vec<ProfileTransport>,
    /// Stratégie d'écriture déclarée ; `None` : déduite de `target_datastore` (voir
    /// [`DeviceProfile::effective_write_strategy`]).
    pub write_strategy: Option<WriteStrategy>,
    /// Dépôt de modèles (source `repository-git`).
    pub model_repository: Option<ModelsRepository>,
    /// Particularités.
    pub quirks: Quirks,
    /// Section `openconfig`, ou `None`.
    pub openconfig: Option<OpenconfigParameters>,
    /// Section `conformance_kit`, ou `None`.
    pub conformance_kit: Option<KitConformance>,
}

impl ProfileExtensions {
    /// Valeurs d'un profil au format J1 : NETCONF port 830, rien d'autre. Le profil Nokia SR OS
    /// produit exactement ceci (`p02`).
    ///
    /// ```
    /// use nos_connect::profile::ProfileExtensions;
    /// assert!(ProfileExtensions::by_default_j1().openconfig.is_none());
    /// ```
    pub fn by_default_j1() -> ProfileExtensions {
        ProfileExtensions {
            transports: vec![ProfileTransport::Netconf(NetconfParameters::by_default())],
            write_strategy: None,
            model_repository: None,
            quirks: Quirks::default(),
            openconfig: None,
            conformance_kit: None,
        }
    }
}

impl Default for ProfileExtensions {
    /// Comme [`ProfileExtensions::by_default_j1`].
    fn default() -> ProfileExtensions {
        ProfileExtensions::by_default_j1()
    }
}

/// Réglages d'écriture et de lecture d'un profil non NETCONF : l'équivalent de
/// [`EffectiveSettings`] pour gNMI. [`EffectiveSettings`] ne change pas (M4 et M5 l'emploient tel
/// quel).
///
/// ```no_run
/// # fn exemple(r: &nos_connect::profile::GnmiSettings) -> usize { r.read_paths.len() }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct GnmiSettings {
    /// Stratégie d'écriture effective (`SetGnmi`).
    pub strategy: WriteStrategy,
    /// Encodage exigé.
    pub encoding: GnmiEncoding,
    /// Origine des chemins.
    pub origin: GnmiOrigin,
    /// Chemins de lecture, déjà analysés.
    pub read_paths: Vec<GnmiPath>,
    /// Opérations que M4 ne doit pas employer.
    pub unsupported_operations: Vec<ProfileOperation>,
    /// `target` du préfixe.
    pub target: Option<String>,
    /// Délais du profil.
    pub timeouts: TransportTimeouts,
    /// Motifs de chemin sensibles (`quirks.sensitive_patterns`).
    pub sensitive_patterns: Vec<String>,
}

impl DeviceProfile {
    /// Transports par priorité (jamais vide).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profile::DeviceProfile) -> usize { p.transports_by_priority().len() }
    /// ```
    pub fn transports_by_priority(&self) -> &[ProfileTransport] {
        &self.extensions.transports
    }

    /// Transport principal : le premier, **le seul employé en J5** (un seul schéma de modèles actif
    /// par profil ; plusieurs transports peuvent être déclarés, sans repli automatique). Règle de
    /// repli future (appliquée par l'appelant, jamais en silence), **avant toute écriture
    /// seulement** (connexion, `Capabilities`, lecture) : après `Network`, `TimeoutExceeded` ou
    /// `UnsupportedTransport` ; **jamais** après `InvalidCertificate`, `HostKeyRefused` ou
    /// `AuthenticationDenied`, **jamais après l'envoi d'un `Set` ou d'un commit** (alors on relit,
    /// on n'écrit pas par l'autre transport).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profile::DeviceProfile) -> &'static str { p.transport_principal().name() }
    /// ```
    pub fn transport_principal(&self) -> &ProfileTransport {
        self.extensions.transports.first().unwrap_or_else(|| {
            // Un profil construit en Rust peut violer l'invariant du parseur YAML.
            // Le type public conserve la garantie documentée sans inventer de transport.
            static DEFAULT: std::sync::OnceLock<ProfileTransport> = std::sync::OnceLock::new();
            DEFAULT.get_or_init(|| ProfileTransport::Netconf(NetconfParameters::by_default()))
        })
    }

    /// Paramètres gNMI du profil, s'il déclare ce transport.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profile::DeviceProfile) -> bool { p.parameters_gnmi().is_some() }
    /// ```
    pub fn parameters_gnmi(&self) -> Option<&GnmiProfileParameters> {
        self.extensions.transports.iter().find_map(|t| match t {
            ProfileTransport::Gnmi(parameters) => Some(parameters),
            _ => None,
        })
    }

    /// Stratégie d'écriture effective : la déclarée ; sinon, déduite de `target_datastore` (`candidate`
    /// donne `CandidateCommit` sans commit confirmé, `running` donne `RunningDirect`).
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::InvalidProfile`] si la stratégie contredit `target_datastore` ou le transport
    /// (`SetGnmi` sans transport gNMI, `CandidateCommit` ou `RunningDirect` avec gNMI).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profile::DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _s = p.effective_write_strategy()?;
    /// # Ok(()) }
    /// ```
    pub fn effective_write_strategy(&self) -> Result<WriteStrategy, ConnectionError> {
        if let Some(strategy) = &self.extensions.write_strategy {
            return Ok(strategy.clone());
        }
        Ok(match self.target_datastore {
            IdDatastore::Candidate => WriteStrategy::CandidateCommit {
                confirmed_commit: None,
            },
            IdDatastore::Running => WriteStrategy::RunningDirect,
            _ => {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("datastore_cible"),
                    "datastore non pris en charge par une stratégie NETCONF",
                ));
            }
        })
    }

    /// Validation statique de la structure, **sans réseau** ni fichier ; appelée par `from_yaml`.
    /// Règles complètes : proposition de contrat, section 2.2. En bref : champs obligatoires selon le
    /// transport (`recognition`, `read_filters`, `target_datastore` seulement pour NETCONF ;
    /// `read_paths` non vide pour gNMI ; `plugin` pour CLI) ; stratégie cohérente ; dépôt Git
    /// complet quand la source est `repository-git` ; chemins du kit relatifs ; déviations justifiées.
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::InvalidProfile`] (`field` renseigné).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profile::DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
    /// p.validate_structure()?;
    /// # Ok(()) }
    /// ```
    pub fn validate_structure(&self) -> Result<(), ConnectionError> {
        if self.extensions.transports.is_empty() {
            return Err(invalid(
                &self.name,
                None,
                Some("transports"),
                "la liste de transports ne peut pas être vide",
            ));
        }
        let mut types = std::collections::BTreeSet::new();
        for transport in &self.extensions.transports {
            if !types.insert(transport.name()) {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("transports"),
                    format!("transport {} déclaré plusieurs fois", transport.name()),
                ));
            }
            match transport {
                ProfileTransport::Gnmi(p) => {
                    if p.target.as_deref().is_some_and(url_contains_secret) {
                        return Err(invalid(
                            &self.name,
                            None,
                            Some("transport.cible"),
                            "la cible gNMI ne peut contenir d'identifiants, de requête ni de fragment",
                        ));
                    }
                    if p.read_paths.is_empty() {
                        return Err(invalid(
                            &self.name,
                            None,
                            Some("transport.chemins_lecture"),
                            "au moins un chemin gNMI est requis",
                        ));
                    }
                    for path in &p.read_paths {
                        if !path.starts_with('/')
                            || path.contains("//")
                            || path.contains('*')
                            || path.contains("..")
                        {
                            return Err(invalid(
                                &self.name,
                                None,
                                Some("transport.chemins_lecture"),
                                format!("chemin gNMI invalide : {path}"),
                            ));
                        }
                    }
                }
                ProfileTransport::Cli(p) if p.plugin.trim().is_empty() => {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("transport.plugin"),
                        "le nom du plugin ne peut pas être vide",
                    ));
                }
                _ => {}
            }
        }
        let strategy = self.effective_write_strategy()?;
        let a_gnmi = self
            .extensions
            .transports
            .iter()
            .any(|t| matches!(t, ProfileTransport::Gnmi(_)));
        match &strategy {
            WriteStrategy::CandidateCommit { confirmed_commit } => {
                if a_gnmi || self.target_datastore != IdDatastore::Candidate {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("strategie_ecriture"),
                        "candidate-commit exige un transport NETCONF et datastore_cible: candidate",
                    ));
                }
                if let Some(c) = confirmed_commit
                    && !(1..=3600).contains(&c.timeout.as_secs())
                {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("strategie_ecriture.commit_confirme.delai_s"),
                        "le délai doit être compris entre 1 et 3600 secondes",
                    ));
                }
            }
            WriteStrategy::RunningDirect
                if a_gnmi || self.target_datastore != IdDatastore::Running =>
            {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("strategie_ecriture"),
                    "running-direct exige un transport NETCONF et datastore_cible: running",
                ));
            }
            WriteStrategy::SetGnmi if !a_gnmi => {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("strategie_ecriture"),
                    "set-gnmi exige un transport gNMI",
                ));
            }
            _ => {}
        }
        if (self.modules.source == ModelSource::GnmiCapabilities) && !a_gnmi {
            return Err(invalid(
                &self.name,
                None,
                Some("modules.source"),
                "capacites-gnmi exige un transport gNMI",
            ));
        }
        if self.modules.source == ModelSource::GitRepository {
            let d = self.extensions.model_repository.as_ref().ok_or_else(|| {
                invalid(
                    &self.name,
                    None,
                    Some("modules.depot_git"),
                    "configuration depot_git absente",
                )
            })?;
            if !d.url.starts_with("https://")
                || url_contains_secret(&d.url)
                || d.revision.len() != 40
                || !d
                    .revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || d.search_paths.len() > 16
                || d.search_paths
                    .iter()
                    .any(|p| !relative_path_valid(p))
            {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("modules.depot_git"),
                    "URL HTTPS, révision hexadécimale complète et chemins relatifs valides requis",
                ));
            }
        } else if self.extensions.model_repository.is_some() {
            return Err(invalid(
                &self.name,
                None,
                Some("modules.depot_git"),
                "depot_git n'est permis qu'avec modules.source: depot-git",
            ));
        }
        for path in self
            .extensions
            .conformance_kit
            .iter()
            .flat_map(|k| &k.fragments)
        {
            if !relative_path_valid(path) {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("kit_conformite.fragments"),
                    format!("chemin de fragment invalide : {path}"),
                ));
            }
        }
        if let Some(o) = &self.extensions.openconfig {
            if o.modules.iter().any(|m| m.trim().is_empty()) {
                return Err(invalid(
                    &self.name,
                    None,
                    Some("openconfig.modules"),
                    "les noms de modules ne peuvent pas être vides",
                ));
            }
            for d in &o.deviations {
                if let ActionDeviation::Fix { value } = &d.action
                    && (value.contains(':') && value.contains('@')
                        || value_fixed_secret(value))
                {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("openconfig.deviations.action.valeur"),
                        "la valeur fixe contient une forme de secret interdite",
                    ));
                }
                if d.path.is_empty() || d.explanation.trim().is_empty() {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("openconfig.deviations"),
                        "chemin et explication non vides requis",
                    ));
                }
                if let ActionDeviation::Restrict { min, max } = d.action
                    && min > max
                {
                    return Err(invalid(
                        &self.name,
                        None,
                        Some("openconfig.deviations.action"),
                        "min doit être inférieur ou égal à max",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Un profil gNMI reconnaît-il l'équipement d'après ses `Capabilities` ? Vrai si le profil a un
    /// transport gNMI, des motifs de `recognition` non vides, et que chacun correspond à un modèle
    /// annoncé. Un profil NETCONF seul rend `false`.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profile::DeviceProfile, c: &nos_connect::gnmi::GnmiCapabilities) -> bool { p.recognizes_gnmi(c) }
    /// ```
    pub fn recognizes_gnmi(&self, capabilities: &GnmiCapabilities) -> bool {
        self.parameters_gnmi().is_some_and(|p| {
            !p.recognition.is_empty() && p.recognition.iter().all(|m| capabilities.has_model(m))
        })
    }

    /// Réglages gNMI : vérifie les capacités (encodage exigé, modèles requis) puis rend les réglages.
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::UnsupportedTransport`] (`gnmi` : le profil n'a pas ce transport),
    /// [`ConnectionError::UnsupportedFunction`] (encodage), [`ConnectionError::ModelAbsent`]
    /// (module requis), [`ConnectionError::InvalidGnmiPath`] (chemin de lecture).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profile::DeviceProfile, c: &nos_connect::gnmi::GnmiCapabilities) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let r = p.gnmi_settings(c)?;
    /// println!("{}", r.read_paths.len());
    /// # Ok(()) }
    /// ```
    pub fn gnmi_settings(
        &self,
        capabilities: &GnmiCapabilities,
    ) -> Result<GnmiSettings, ConnectionError> {
        let p = self
            .parameters_gnmi()
            .ok_or_else(|| ConnectionError::UnsupportedTransport {
                transport: "gnmi".to_owned(),
            })?;
        let strategy = self.effective_write_strategy()?;
        if !matches!(strategy, WriteStrategy::SetGnmi) {
            return Err(invalid(
                &self.name,
                None,
                Some("strategie_ecriture"),
                "le transport gNMI exige la stratégie set-gnmi",
            ));
        }
        capabilities.require_encoding(&self.name, p.encoding)?;
        capabilities.require_models(&self.name, &p.required_models)?;
        let read_paths = p
            .read_paths
            .iter()
            .map(|c| {
                GnmiPath::parse(c, p.origin.clone()).map_err(|e| {
                    ConnectionError::InvalidGnmiPath {
                        path: c.clone(),
                        reason: e.to_string(),
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(GnmiSettings {
            strategy,
            encoding: p.encoding,
            origin: p.origin.clone(),
            read_paths,
            unsupported_operations: self
                .extensions
                .quirks
                .unsupported_operations
                .clone(),
            target: p.target.clone(),
            timeouts: self.timeouts,
            sensitive_patterns: self.extensions.quirks.sensitive_patterns.clone(),
        })
    }
}

impl ProfileRegistry {
    /// Comme `recognize`, pour un équipement gNMI : le profil dont `recognizes_gnmi` est vrai.
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::NoProfileRecognized`] ; [`ConnectionError::AmbiguousProfiles`] si plusieurs.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_connect::profile::ProfileRegistry, c: &nos_connect::gnmi::GnmiCapabilities) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let p = r.recognize_gnmi(c)?;
    /// println!("{}", p.name);
    /// # Ok(()) }
    /// ```
    pub fn recognize_gnmi(
        &self,
        capabilities: &GnmiCapabilities,
    ) -> Result<&DeviceProfile, ConnectionError> {
        let recognized_list: Vec<&DeviceProfile> = self
            .profiles
            .iter()
            .filter(|p| p.recognizes_gnmi(capabilities))
            .collect();
        match recognized_list.as_slice() {
            [p] => Ok(*p),
            [] => Err(ConnectionError::NoProfileRecognized {
                tried: self.names().into_iter().map(str::to_owned).collect(),
            }),
            several => Err(ConnectionError::AmbiguousProfiles {
                candidates: several.iter().map(|p| p.name.clone()).collect(),
            }),
        }
    }
}

impl DeviceProfile {
    /// Lit un profil YAML.
    ///
    /// Refuse `yaml` au-delà de 1 Mio avant toute analyse. [`Self::do_load`] applique le même
    /// plafond aux fichiers lus. Les deux méthodes bornent également le contenu YAML développé.
    ///
    /// # Validation
    ///
    /// - Champs inconnus refusés ; champs obligatoires voir le module ; types vérifiés.
    /// - `support_level`, `target_datastore` (`running` ou `candidate` seulement), `deletion`,
    ///   `defaults_mode`, `modules.source` : valeur hors liste → `InvalidProfile` qui donne la
    ///   valeur reçue **et** les valeurs permises.
    /// - `name` : identifiant (lettres minuscules, chiffres, `-`, `_` ; 1 à 64 caractères).
    /// - `recognition`, `modules.departure`, `read_filters` non vides ; chaque filtre est un
    ///   XML bien formé à un seul élément racine ; délais entiers de 1 à 3600 secondes.
    ///
    /// Les erreurs sont des `InvalidProfile { path_or_name: "(text)", line, field, reason }` ;
    /// `do_load` remplace `path_or_name` par le chemin du fichier.
    ///
    /// ```no_run
    /// use nos_connect::profile::DeviceProfile;
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let p = DeviceProfile::from_yaml("name: x\n")?;
    /// # let _ = p; Ok(()) }
    /// ```
    pub fn from_yaml(yaml: &str) -> Result<DeviceProfile, ConnectionError> {
        if yaml.len() > 1024 * 1024 {
            return Err(invalid(
                "(texte)",
                None,
                Some("fichier"),
                "taille maximale dépassée : 1 Mio",
            ));
        }
        if let Err(error) = yaml_measure_limits(yaml) {
            let message = yaml_bounded_message(error.to_string());
            if message.contains(YAML_LIMIT_EXCEEDED) {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some("fichier"),
                    "le contenu YAML développé dépasse les limites de nœuds ou de chaînes",
                ));
            }
            let line = error.location().map(|l| l.line() as u32);
            let field = field_error_yaml(&message);
            return Err(invalid("(texte)", line, field, message));
        }
        let raw: YamlProfile = {
            let _counter = YamlCounterRestoration::new();
            yaml_serde::from_str(yaml).map_err(|e| {
                let message = yaml_bounded_message(e.to_string());
                if message.contains(YAML_LIMIT_EXCEEDED) {
                    return invalid(
                        "(texte)",
                        None,
                        Some("fichier"),
                        "le contenu YAML développé dépasse les limites de nœuds ou de chaînes",
                    );
                }
                let line = e.location().map(|l| l.line() as u32);
                let field = field_error_yaml(&message);
                invalid("(texte)", line, field, message)
            })?
        };

        let name = required(raw.name, "nom")?;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(invalid(
                "(texte)",
                None,
                Some("nom"),
                format!(
                    "identifiant « {name} » invalide (lettres minuscules, chiffres, `-`, `_`, 1 à 64 caractères)"
                ),
            ));
        }
        let brand = required(raw.brand, "marque")?;
        let model = required(raw.model, "modele")?;
        let family = required(raw.family, "famille")?;
        for (field, value) in [
            ("marque", &brand),
            ("modele", &model),
            ("famille", &family),
        ] {
            if value.trim().is_empty() {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some(field),
                    format!("le champ {field} ne peut pas être vide"),
                ));
            }
        }
        let support_level = match required(raw.support_level, "niveau_support")?.as_str() {
            "certifie" => SupportLevel::Certified,
            "simulateur" => SupportLevel::Simulator,
            "communautaire" => SupportLevel::Community,
            v => {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some("niveau_support"),
                    format!(
                        "valeur « {v} » invalide ; valeurs permises : certifie, simulateur, communautaire"
                    ),
                ));
            }
        };
        let recognition = raw.recognition.clone().unwrap_or_default();
        if recognition.iter().any(String::is_empty) {
            return Err(invalid(
                "(texte)",
                None,
                Some("reconnaissance"),
                "la liste doit contenir au moins un motif non vide",
            ));
        }
        let modules_yaml = raw.modules.unwrap_or_default();
        let modules = SelectionModules {
            source: match modules_yaml.source.as_deref().unwrap_or("get-schema") {
                "get-schema" => ModelSource::GetSchema,
                "depot-git" => ModelSource::GitRepository,
                "capacites-gnmi" => ModelSource::GnmiCapabilities,
                v => {
                    return Err(invalid(
                        "(texte)",
                        None,
                        Some("modules.source"),
                        format!(
                            "valeur « {v} » invalide ; valeurs permises : get-schema, depot-git, capacites-gnmi"
                        ),
                    ));
                }
            },
            departure: required(modules_yaml.departure, "modules.depart")?,
            include: modules_yaml.include.unwrap_or_default(),
            exclude: modules_yaml.exclude.unwrap_or_default(),
        };
        if modules.departure.is_empty() || modules.departure.iter().any(String::is_empty) {
            return Err(invalid(
                "(texte)",
                None,
                Some("modules.depart"),
                "la liste doit contenir au moins un nom de module non vide",
            ));
        }
        let datastore_raw = raw.target_datastore.clone();
        let default_target = if raw
            .write_strategy
            .as_ref()
            .is_some_and(|s| s.kind == "running-direct")
        {
            "running"
        } else {
            "candidate"
        };
        let target_datastore = match raw.target_datastore.as_deref().unwrap_or(default_target) {
            "running" => IdDatastore::Running,
            "candidate" => IdDatastore::Candidate,
            v => {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some("datastore_cible"),
                    format!("valeur « {v} » invalide ; valeurs permises : running, candidate"),
                ));
            }
        };
        let deletion = match raw.deletion.as_deref().unwrap_or("delete") {
            "delete" => Deletion::Delete,
            "remove" => Deletion::Remove,
            v => {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some("suppression"),
                    format!("valeur « {v} » invalide ; valeurs permises : delete, remove"),
                ));
            }
        };
        let default_operation = match raw.default_operation.as_deref().unwrap_or("merge") {
            "merge" => DefaultOperation::Merge,
            "replace" => DefaultOperation::Replacement,
            "none" => DefaultOperation::NoneEntry,
            v => {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some("operation_par_defaut"),
                    format!("valeur « {v} » invalide ; valeurs permises : merge, replace, none"),
                ));
            }
        };
        let defaults_mode = match raw.defaults_mode.as_deref() {
            None => None,
            Some(v) => DefaultMode::from_parameter(v).map(Some).ok_or_else(|| invalid("(texte)", None, Some("mode_defauts"), format!("valeur « {v} » invalide ; valeurs permises : report-all, trim, explicit, report-all-tagged")))?,
        };
        let read_filters = raw.read_filters.clone().unwrap_or_default();
        if read_filters.is_empty()
            && (raw.transport.is_none() && raw.transports.is_none()
                || raw
                    .transport
                    .as_ref()
                    .is_some_and(|t| matches!(t, TransportYaml::Netconf { .. }))
                || raw.transports.as_ref().is_some_and(|ts| {
                    ts.iter()
                        .any(|t| matches!(t, TransportYaml::Netconf { .. }))
                }))
        {
            return Err(invalid(
                "(texte)",
                None,
                Some("filtres_lecture"),
                "la liste doit contenir au moins un filtre XML",
            ));
        }
        for (index, filter) in read_filters.iter().enumerate() {
            validate_filter(filter).map_err(|reason| {
                invalid(
                    "(texte)",
                    None,
                    Some("filtres_lecture"),
                    format!("filtre {} invalide : {reason}", index + 1),
                )
            })?;
        }
        let yaml_timeouts = raw.timeouts.unwrap_or_default();
        let connection = yaml_timeouts.connection_s.unwrap_or(10);
        let response = yaml_timeouts.response_s.unwrap_or(60);
        for (field, value) in [
            ("delais.connexion_s", connection),
            ("delais.reponse_s", response),
        ] {
            if !(1..=3600).contains(&value) {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some(field),
                    format!("durée {value} invalide ; valeurs permises : 1 à 3600 secondes"),
                ));
            }
        }
        let features = raw.features.unwrap_or_default();
        let transport_yaml = match (raw.transport, raw.transports) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some("transport"),
                    "transport et transports ne peuvent pas être déclarés ensemble",
                ));
            }
            (Some(t), None) => vec![t],
            (None, Some(ts)) => ts,
            (None, None) => vec![TransportYaml::Netconf { port: Some(830) }],
        };
        let mut transports = Vec::new();
        for t in transport_yaml {
            transports.push(match t {
                TransportYaml::Netconf { port } => ProfileTransport::Netconf(NetconfParameters {
                    port: port.unwrap_or(830),
                }),
                TransportYaml::Cli { plugin, port } => ProfileTransport::Cli(CliProfileParameters {
                    plugin,
                    port: port.unwrap_or(22),
                }),
                TransportYaml::Gnmi {
                    port,
                    encoding,
                    origin,
                    read_paths,
                    required_models,
                    recognition,
                    target,
                } => {
                    let encoding = match encoding.as_deref().unwrap_or("json_ietf") {
                        "json_ietf" => GnmiEncoding::JsonIetf,
                        v => {
                            return Err(invalid(
                                "(texte)",
                                None,
                                Some("transport.encodage"),
                                format!("encodage non pris en charge : {v}"),
                            ));
                        }
                    };
                    let origin = match origin.as_deref().unwrap_or("openconfig") {
                        "openconfig" => GnmiOrigin::Openconfig,
                        "rfc7951" => GnmiOrigin::Rfc7951,
                        "native" => GnmiOrigin::Native,
                        v => GnmiOrigin::from_text(v),
                    };
                    ProfileTransport::Gnmi(GnmiProfileParameters {
                        port: port.unwrap_or(9339),
                        encoding,
                        origin,
                        read_paths,
                        required_models,
                        recognition,
                        target,
                    })
                }
            });
        }
        let write_strategy = raw
            .write_strategy
            .map(|s| -> Result<WriteStrategy, ConnectionError> {
                match s.kind.as_str() {
                    "candidate-commit" => Ok(WriteStrategy::CandidateCommit {
                        confirmed_commit: s.confirmed_commit.map(|c| ConfirmedCommitProfile {
                            timeout: Duration::from_secs(c.timeout_s),
                            persist: c.persist,
                        }),
                    }),
                    "running-direct" if s.confirmed_commit.is_none() => {
                        Ok(WriteStrategy::RunningDirect)
                    }
                    "set-gnmi" if s.confirmed_commit.is_none() => Ok(WriteStrategy::SetGnmi),
                    v => Err(invalid(
                        "(texte)",
                        None,
                        Some("strategie_ecriture.type"),
                        format!("stratégie invalide ou commit_confirme interdit : {v}"),
                    )),
                }
            })
            .transpose()?;
        let model_repository = modules_yaml.git_repository.map(|d| ModelsRepository {
            url: d.url,
            revision: d.revision,
            search_paths: d.search_paths,
        });
        let quirks = convert_quirks(raw.quirks)?;
        let openconfig = convert_openconfig(raw.openconfig)?;
        let conformance_kit = raw.conformance_kit.map(|k| KitConformance {
            fragments: k.fragments,
        });
        let profile = DeviceProfile {
            name,
            brand,
            model,
            family,
            software_versions: raw.software_versions.unwrap_or_default(),
            support_level,
            recognition,
            modules,
            features,
            target_datastore,
            acquire_lock: raw.acquire_lock.unwrap_or(true),
            validate_before_commit: raw.validate_before_commit.unwrap_or(true),
            deletion,
            default_operation,
            defaults_mode,
            read_filters,
            timeouts: TransportTimeouts {
                connection: Duration::from_secs(u64::from(connection)),
                response: Duration::from_secs(u64::from(response)),
            },
            extensions: ProfileExtensions {
                transports,
                write_strategy,
                model_repository,
                quirks,
                openconfig,
                conformance_kit,
            },
        };
        profile.validate_structure()?;
        let netconf = profile
            .extensions
            .transports
            .iter()
            .any(|t| matches!(t, ProfileTransport::Netconf(_)));
        if netconf && profile.recognition.is_empty() {
            return Err(invalid(
                "(texte)",
                None,
                Some("reconnaissance"),
                "NETCONF exige au moins un motif",
            ));
        }
        if netconf && profile.read_filters.is_empty() {
            return Err(invalid(
                "(texte)",
                None,
                Some("filtres_lecture"),
                "NETCONF exige au moins un filtre XML",
            ));
        }
        if netconf && datastore_raw.is_none() && profile.extensions.write_strategy.is_none() {
            return Err(invalid(
                "(texte)",
                None,
                Some("datastore_cible"),
                "champ obligatoire absent : datastore_cible",
            ));
        }
        if matches!(
            profile.effective_write_strategy()?,
            WriteStrategy::SetGnmi
        ) && datastore_raw.is_some()
        {
            return Err(invalid(
                "(texte)",
                None,
                Some("datastore_cible"),
                "set-gnmi refuse un datastore_cible explicite",
            ));
        }
        Ok(profile)
    }

    /// Lit un profil dans un fichier, ou dans le fichier `profile.yaml` du dossier donné.
    ///
    /// Fichier illisible : `Io`. Erreur de contenu : `InvalidProfile` avec le chemin, la ligne si
    /// le lecteur YAML la donne, et le champ.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_connect::profile::DeviceProfile;
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _p = DeviceProfile::do_load(Path::new("profils/nokia-sros"))?;
    /// # Ok(()) }
    /// ```
    pub fn do_load(path: &Path) -> Result<DeviceProfile, ConnectionError> {
        let file = if path.is_dir() {
            path.join("profil.yaml")
        } else {
            path.to_path_buf()
        };
        const SIZE_MAX: u64 = 1024 * 1024;
        let mut content = Vec::new();
        File::open(&file)
            .and_then(|f| f.take(SIZE_MAX + 1).read_to_end(&mut content))
            .map_err(|e| ConnectionError::Io {
                path: file.clone(),
                message: e.to_string(),
            })?;
        if content.len() as u64 > SIZE_MAX {
            return Err(invalid(
                file.display().to_string(),
                None,
                Some("fichier"),
                "taille maximale dépassée : 1 Mio",
            ));
        }
        let content = String::from_utf8(content).map_err(|e| {
            invalid(
                file.display().to_string(),
                None,
                Some("fichier"),
                format!("le profil n'est pas un texte UTF-8 valide : {e}"),
            )
        })?;
        let mut profile = Self::from_yaml(&content).map_err(|e| match e {
            ConnectionError::InvalidProfile {
                line,
                field,
                reason,
                ..
            } => invalid(file.display().to_string(), line, field, reason),
            other => other,
        })?;
        if let Some(kit) = profile.extensions.conformance_kit.as_mut() {
            let canonical_file = file.canonicalize().map_err(|e| ConnectionError::Io {
                path: file.clone(),
                message: e.to_string(),
            })?;
            let root = canonical_file
                .parent()
                .ok_or_else(|| ConnectionError::Io {
                    path: file.clone(),
                    message: "le profil canonique n'a pas de dossier parent".to_owned(),
                })?;
            for fragment in &mut kit.fragments {
                let target = root.join(&*fragment);
                let canonical_form = target.canonicalize().map_err(|_| {
                    invalid(
                        file.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!("fragment absent : {fragment}"),
                    )
                })?;
                let meta = fs::metadata(&canonical_form).map_err(|e| {
                    invalid(
                        file.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!("fragment illisible : {e}"),
                    )
                })?;
                if !canonical_form.starts_with(root) || !meta.is_file() {
                    return Err(invalid(
                        file.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!(
                            "le fragment sort du profil ou n'est pas un fichier ordinaire : {fragment}"
                        ),
                    ));
                }
                *fragment = canonical_form
                    .strip_prefix(root)
                    .map_err(|_| {
                        invalid(
                            file.display().to_string(),
                            None,
                            Some("kit_conformite.fragments"),
                            "chemin canonique hors du profil",
                        )
                    })?
                    .to_string_lossy()
                    .replace('\\', "/");
            }
        }
        Ok(profile)
    }

    /// `true` si **chaque** motif de `recognition` correspond (en entier, voir
    /// [`matches_pattern`]) à au moins une capacité de `Capabilities::all_of_them`, paramètres `?…`
    /// compris.
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capabilities, profile::DeviceProfile};
    /// # fn exemple(p: &DeviceProfile, c: &Capabilities) -> bool { p.recognizes(c) }
    /// ```
    pub fn recognizes(&self, capabilities: &Capabilities) -> bool {
        self.recognition.iter().all(|pattern| {
            capabilities
                .all_of_them
                .iter()
                .any(|uri| matches_pattern(pattern, uri))
        })
    }

    /// Calcule les réglages à appliquer à cet équipement.
    ///
    /// - `target` = `target_datastore`. `Candidate` sans `:candidate`, ou `Running` sans
    ///   `:writable-running` → `IncompatibleProfile { profile, reason }`.
    /// - `validate` = `validate_before_commit` **et** `:validate` annoncée.
    /// - `acquire_lock`, `deletion`, `default_operation`, `read_filters` : ceux du profil.
    /// - `with-defaults` est une **déclaration** de l'équipement, pas une demande : on lit son
    ///   mode de base, on n'envoie jamais le paramètre `with-defaults`.
    ///
    /// # Flux des réglages
    ///
    /// 1. Avec une connexion : `NetconfConnector::per_profile(profile)` calcule les réglages à
    ///    l'ouverture depuis le `<hello>` ; la session les expose (`DeviceSession::settings`).
    /// 2. Sans connexion (M4 `compute_plan`, fonction pure) : M5 conserve dans l'inventaire les
    ///    `Capabilities` du dernier `<hello>` (`Capabilities::all_of_them` suffit, relue par
    ///    `Capabilities::from_uris`) et M4 appelle cette méthode avec elles.
    /// 3. Les deux voies appliquent la même règle : mêmes capacités, mêmes réglages.
    /// - `defaults_mode` : `defaults_mode` du profil s'il est donné (il prime sur l'équipement) ;
    ///   sinon `Capabilities::with_defaults.base` ; sinon `Explicit`.
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capabilities, profile::DeviceProfile};
    /// # fn exemple(p: &DeviceProfile, c: &Capabilities) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let r = p.effective_settings(c)?;
    /// assert!(!r.read_filters.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn effective_settings(
        &self,
        capabilities: &Capabilities,
    ) -> Result<EffectiveSettings, ConnectionError> {
        if matches!(
            self.effective_write_strategy()?,
            WriteStrategy::CandidateCommit {
                confirmed_commit: Some(_)
            }
        ) && !capabilities.confirmed_commit
        {
            return Err(ConnectionError::IncompatibleProfile {
                profile: self.name.clone(),
                reason: "le commit confirmé est requis, mais la capacité :confirmed-commit est absente du <hello>".to_owned(),
            });
        }
        let target = match self.target_datastore {
            IdDatastore::Candidate if !capabilities.candidate => return Err(ConnectionError::IncompatibleProfile { profile: self.name.clone(), reason: "la cible candidate est configurée, mais la capacité :candidate est absente du <hello>".to_owned() }),
            IdDatastore::Running if !capabilities.writable_running => return Err(ConnectionError::IncompatibleProfile { profile: self.name.clone(), reason: "la cible running est configurée, mais la capacité :writable-running est absente du <hello>".to_owned() }),
            c => c,
        };
        Ok(EffectiveSettings {
            target,
            acquire_lock: self.acquire_lock,
            validate: self.validate_before_commit && capabilities.validate,
            deletion: self.deletion,
            default_operation: self.default_operation,
            defaults_mode: self
                .defaults_mode
                .or_else(|| capabilities.with_defaults.as_ref().map(|c| c.base))
                .unwrap_or(DefaultMode::Explicit),
            read_filters: self.read_filters.clone(),
        })
    }

    /// Applique la sélection de modules du profil à un jeu lu sur l'équipement
    /// (`schemas::read_library`).
    ///
    /// 1. Parmi les entrées `Implemented`, ne garde que celles dont le nom correspond à un motif de
    ///    `departure` ou `include` et à aucun motif de `exclude`. Les entrées `ImportOnly` sont
    ///    retirées (les imports sont résolus par la fermeture des dépendances de
    ///    `ContextBuilder::from_set`).
    /// 2. Les modules de déviation cités par une entrée gardée sont gardés aussi ; s'ils sont
    ///    exclus → `IncompatibleProfile`.
    /// 3. Pour chaque module ayant une entrée dans `features`, la liste de l'entrée du jeu
    ///    est remplacée par `ModuleSet::define_features(name, None, …)` (qui conserve
    ///    `identifier_content` et `format_source`) ; son erreur est transmise en `Schema`.
    ///
    /// Erreur `IncompatibleProfile` si un motif de `departure` ne correspond à aucun module de
    /// l'équipement, ou s'il n'en reste aucun. Le jeu est inchangé en cas d'erreur.
    ///
    /// ```no_run
    /// # use nos_connect::profile::DeviceProfile;
    /// # use nos_yang::library::ModuleSet;
    /// # fn exemple(p: &DeviceProfile, set: &mut ModuleSet) -> Result<(), nos_connect::errors::ConnectionError> {
    /// p.apply_selection(set)
    /// # }
    /// ```
    pub fn apply_selection(&self, set: &mut ModuleSet) -> Result<(), ConnectionError> {
        let prior = set.clone();
        let implemented: Vec<String> = set
            .entries()
            .iter()
            .filter(|e| e.conformance == Conformance::Implemented)
            .map(|e| e.name.clone())
            .collect();
        for pattern in &self.modules.departure {
            if !implemented.iter().any(|n| matches_pattern(pattern, n)) {
                return Err(ConnectionError::IncompatibleProfile {
                    profile: self.name.clone(),
                    reason: format!(
                        "aucun module implémenté ne correspond au motif de départ « {pattern} »"
                    ),
                });
            }
        }
        let retained_set: Vec<String> = implemented
            .into_iter()
            .filter(|name| {
                (self
                    .modules
                    .departure
                    .iter()
                    .chain(self.modules.include.iter())
                    .any(|m| matches_pattern(m, name)))
                    && !self
                        .modules
                        .exclude
                        .iter()
                        .any(|m| matches_pattern(m, name))
            })
            .collect();
        let mut with_deviations = retained_set.clone();
        for e in set.entries().iter().filter(|e| retained_set.contains(&e.name)) {
            for deviation in &e.deviations {
                if self
                    .modules
                    .exclude
                    .iter()
                    .any(|m| matches_pattern(m, deviation))
                {
                    return Err(ConnectionError::IncompatibleProfile {
                        profile: self.name.clone(),
                        reason: format!(
                            "le module de déviation « {deviation} » requis par « {} » est exclu",
                            e.name
                        ),
                    });
                }
                with_deviations.push(deviation.clone());
            }
        }
        if with_deviations.is_empty() {
            return Err(ConnectionError::IncompatibleProfile {
                profile: self.name.clone(),
                reason: "aucun module ne reste après sélection".to_owned(),
            });
        }
        set.retain(|e| e.conformance == Conformance::Implemented && with_deviations.contains(&e.name));
        for (name, features) in &self.features {
            if set.entries().iter().any(|e| e.name == *name) {
                let refs: Vec<&str> = features.iter().map(String::as_str).collect();
                if let Err(e) = set.define_features(name, None, &refs) {
                    *set = prior;
                    return Err(ConnectionError::Schema(e));
                }
            }
        }
        Ok(())
    }
}

/// Compare un motif avec `*` (toute suite de caractères, y compris vide) à un texte **en
/// entier**. Pas d'autre caractère spécial. Sert à la reconnaissance et à la sélection des
/// modules.
///
/// ```no_run
/// use nos_connect::profile::matches_pattern;
/// assert!(matches_pattern("urn:ex:conf*", "urn:ex:conf?module=ex&revision=2024-01-10"));
/// assert!(!matches_pattern("ex-*", "autre-ex"));
/// assert!(matches_pattern("*", ""));
/// ```
pub fn matches_pattern(pattern: &str, text: &str) -> bool {
    let mut star: Option<(usize, usize)> = None;
    let mc: Vec<char> = pattern.chars().collect();
    let tc: Vec<char> = text.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    while j < tc.len() {
        if i < mc.len() && mc[i] == tc[j] {
            i += 1;
            j += 1;
        } else if i < mc.len() && mc[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if let Some((mid, tj)) = star {
            i = mid + 1;
            j = tj + 1;
            star = Some((mid, j));
        } else {
            return false;
        }
    }
    while i < mc.len() && mc[i] == '*' {
        i += 1;
    }
    i == mc.len()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlProfile {
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    brand: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    model: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    family: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    software_versions: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    support_level: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    recognition: Option<Vec<String>>,
    modules: Option<ModulesYaml>,
    #[serde(default, deserialize_with = "yaml_budget_option_map_string_vec_string")]
    features: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    target_datastore: Option<String>,
    acquire_lock: Option<bool>,
    validate_before_commit: Option<bool>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    deletion: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    default_operation: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    defaults_mode: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    read_filters: Option<Vec<String>>,
    timeouts: Option<YamlTimeouts>,
    transport: Option<TransportYaml>,
    transports: Option<Vec<TransportYaml>>,
    write_strategy: Option<YamlStrategy>,
    quirks: Option<YamlQuirks>,
    openconfig: Option<OpenconfigYaml>,
    conformance_kit: Option<KitYaml>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields, rename_all = "kebab-case")]
enum TransportYaml {
    Netconf {
        port: Option<u16>,
    },
    Gnmi {
        port: Option<u16>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        encoding: Option<String>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        origin: Option<String>,
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        read_paths: Vec<String>,
        #[serde(default)]
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        required_models: Vec<String>,
        #[serde(default)]
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        recognition: Vec<String>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        target: Option<String>,
    },
    Cli {
        #[serde(deserialize_with = "yaml_budget_string")]
        plugin: String,
        port: Option<u16>,
    },
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlStrategy {
    #[serde(rename = "type")]
    #[serde(deserialize_with = "yaml_budget_string")]
    kind: String,
    confirmed_commit: Option<CommitYaml>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitYaml {
    timeout_s: u64,
    #[serde(default)]
    persist: bool,
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlQuirks {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_map_string_string")]
    namespaces: BTreeMap<String, String>,
    #[serde(default)]
    list_order: Vec<YamlOrder>,
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    unsupported_operations: Vec<String>,
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    sensitive_patterns: Vec<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlOrder {
    #[serde(deserialize_with = "yaml_budget_string")]
    path: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    order: String,
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenconfigYaml {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    modules: Vec<String>,
    #[serde(default)]
    deviations: Vec<DeviationYaml>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviationYaml {
    #[serde(deserialize_with = "yaml_budget_string")]
    function: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    path: String,
    action: ActionYaml,
    #[serde(deserialize_with = "yaml_budget_string")]
    explanation: String,
}
#[derive(Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields, rename_all = "kebab-case")]
enum ActionYaml {
    Ignore,
    Relocate {
        #[serde(deserialize_with = "yaml_budget_string")]
        to: String,
    },
    Fix {
        #[serde(deserialize_with = "yaml_budget_string")]
        value: String,
    },
    Restrict {
        min: i64,
        max: i64,
    },
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KitYaml {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    fragments: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModulesYaml {
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    source: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    departure: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    include: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    exclude: Option<Vec<String>>,
    git_repository: Option<YamlRepository>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlRepository {
    #[serde(deserialize_with = "yaml_budget_string")]
    url: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    revision: String,
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    search_paths: Vec<String>,
}

fn convert_quirks(
    yaml: Option<YamlQuirks>,
) -> Result<Quirks, ConnectionError> {
    let Some(yaml) = yaml else {
        return Ok(Quirks::default());
    };
    let mut list_order = Vec::new();
    for r in yaml.list_order {
        let order = match r.order.as_str() {
            "utilisateur" => ListOrder::User,
            "systeme" => ListOrder::System,
            v => {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some("particularites.ordre_listes.ordre"),
                    format!("valeur invalide : {v}"),
                ));
            }
        };
        list_order.push(ListOrderRule {
            path: r.path,
            order,
        });
    }
    let mut unsupported_operations = Vec::new();
    for op in yaml.unsupported_operations {
        unsupported_operations.push(match op.as_str() {
            "remplacement" => ProfileOperation::Replacement,
            "creation" => ProfileOperation::Creation,
            "retrait" => ProfileOperation::Removal,
            "insertion" => ProfileOperation::Insertion,
            v => {
                return Err(invalid(
                    "(texte)",
                    None,
                    Some("particularites.operations_non_supportees"),
                    format!("opération inconnue : {v}"),
                ));
            }
        });
    }
    if yaml
        .namespaces
        .iter()
        .any(|(m, n)| m.trim().is_empty() || n.trim().is_empty())
    {
        return Err(invalid(
            "(texte)",
            None,
            Some("particularites.espaces_de_noms"),
            "module et espace de noms doivent être non vides",
        ));
    }
    Ok(Quirks {
        namespaces: yaml.namespaces,
        list_order,
        unsupported_operations,
        sensitive_patterns: yaml.sensitive_patterns,
    })
}

fn convert_openconfig(
    yaml: Option<OpenconfigYaml>,
) -> Result<Option<OpenconfigParameters>, ConnectionError> {
    let Some(yaml) = yaml else { return Ok(None) };
    let mut deviations = Vec::new();
    for d in yaml.deviations {
        let function = CurrentFunction::from_name(&d.function).ok_or_else(|| {
            invalid(
                "(texte)",
                None,
                Some("openconfig.deviations.fonction"),
                format!("fonction inconnue : {}", d.function),
            )
        })?;
        let action = match d.action {
            ActionYaml::Ignore => ActionDeviation::Ignore,
            ActionYaml::Relocate { to } => ActionDeviation::Relocate { to },
            ActionYaml::Fix { value } => ActionDeviation::Fix { value },
            ActionYaml::Restrict { min, max } => ActionDeviation::Restrict { min, max },
        };
        deviations.push(DeviationOpenconfig {
            function,
            path: d.path,
            action,
            explanation: d.explanation,
        });
    }
    Ok(Some(OpenconfigParameters {
        modules: yaml.modules,
        deviations,
    }))
}

fn relative_path_valid(text: &str) -> bool {
    let p = Path::new(text);
    !text.is_empty()
        && !p.is_absolute()
        && p.components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlTimeouts {
    connection_s: Option<u32>,
    response_s: Option<u32>,
}

fn required<T>(value: Option<T>, field: &str) -> Result<T, ConnectionError> {
    value.ok_or_else(|| {
        invalid(
            "(texte)",
            None,
            Some(field),
            format!("champ obligatoire absent : {field}"),
        )
    })
}

fn invalid(
    path: impl Into<String>,
    line: Option<u32>,
    field: Option<impl Into<String>>,
    reason: impl Into<String>,
) -> ConnectionError {
    ConnectionError::InvalidProfile {
        path_or_name: path.into(),
        line,
        field: field.map(Into::into),
        reason: reason.into(),
    }
}

fn field_error_yaml(message: &str) -> Option<String> {
    ["unknown field `", "missing field `"]
        .iter()
        .find_map(|marker| {
            let start = message.find(marker)? + marker.len();
            let end = message[start..].find('`')? + start;
            Some(message[start..end].to_owned())
        })
}

fn yaml_bounded_message(message: String) -> String {
    const MAX_CHARACTERS: usize = 256;
    let mut characters = message.chars();
    let path_prefix: String = characters.by_ref().take(MAX_CHARACTERS).collect();
    if characters.next().is_some() {
        format!("{path_prefix}… [message tronqué]")
    } else {
        path_prefix
    }
}

// yaml_serde ne publie pas ses événements Alias/Anchor. On parcourt donc l'arbre produit par
// son désérialiseur, sans le stocker, et on arrête dès que l'expansion dépasse les plafonds.
const YAML_NODES_MAX: usize = 1_000_000;
const YAML_DEPTH_MAX: usize = 256;
const YAML_BYTES_STRINGS_MAX: usize = 1024 * 1024;
const YAML_SCALAR_COST_TYPE: usize = 1024;
const YAML_LIMIT_EXCEEDED: &str = "limite de contenu YAML développé dépassée";

thread_local! {
    static YAML_OCTETS_CHAINES_CHARGEES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct YamlCounterRestoration(usize);

impl YamlCounterRestoration {
    fn new() -> Self {
        let previous = YAML_OCTETS_CHAINES_CHARGEES.with(|counter| counter.replace(0));
        Self(previous)
    }
}

impl Drop for YamlCounterRestoration {
    fn drop(&mut self) {
        YAML_OCTETS_CHAINES_CHARGEES.with(|counter| counter.set(self.0));
    }
}

fn count_yaml_text<E: serde::de::Error>(text: &str) -> Result<(), E> {
    YAML_OCTETS_CHAINES_CHARGEES.with(|counter| {
        let total = counter.get().saturating_add(text.len());
        if total > YAML_BYTES_STRINGS_MAX {
            return Err(E::custom(YAML_LIMIT_EXCEEDED));
        }
        counter.set(total);
        Ok(())
    })
}

fn count_scalar_type_cost<E: serde::de::Error>(limits: &mut YamlLimits) -> Result<(), E> {
    limits.string_bytes = limits
        .string_bytes
        .saturating_add(YAML_SCALAR_COST_TYPE);
    if limits.string_bytes > YAML_BYTES_STRINGS_MAX {
        return Err(E::custom(YAML_LIMIT_EXCEEDED));
    }
    Ok(())
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
// The typed profile pass requests strings for every schema field that will be stored as `String`.
// yaml_serde's `deserialize_str` returns the scalar text even when its implicit YAML type is a
// number, boolean, or null, and follows aliases before invoking this visitor. Count before making
// the owned copy so the decision does not depend on YAML's scalar type inference.
struct YamlTextBound(String);

impl<'de> Deserialize<'de> for YamlTextBound {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct YamlTextVisitor;

        impl serde::de::Visitor<'_> for YamlTextVisitor {
            type Value = YamlTextBound;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("un scalaire YAML converti en texte")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                count_yaml_text::<E>(value)?;
                Ok(YamlTextBound(value.to_owned()))
            }

            fn visit_borrowed_str<E>(self, value: &'_ str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(value)
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                count_yaml_text::<E>(&value)?;
                Ok(YamlTextBound(value))
            }
        }

        deserializer.deserialize_string(YamlTextVisitor)
    }
}

fn yaml_budget_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    YamlTextBound::deserialize(deserializer).map(|text| text.0)
}

fn yaml_budget_option_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<YamlTextBound>::deserialize(deserializer).map(|text| text.map(|text| text.0))
}

fn yaml_budget_vec_string<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<YamlTextBound>::deserialize(deserializer)
        .map(|texts| texts.into_iter().map(|text| text.0).collect())
}

fn yaml_budget_option_vec_string<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<Vec<YamlTextBound>>::deserialize(deserializer)
        .map(|texts| texts.map(|texts| texts.into_iter().map(|text| text.0).collect()))
}

fn yaml_budget_map_string_string<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    BTreeMap::<YamlTextBound, YamlTextBound>::deserialize(deserializer).map(|entries| {
        entries
            .into_iter()
            .map(|(key, value)| (key.0, value.0))
            .collect()
    })
}

fn yaml_budget_option_map_string_vec_string<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, Vec<String>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<BTreeMap<YamlTextBound, Vec<YamlTextBound>>>::deserialize(deserializer).map(
        |entries| {
            entries.map(|entries| {
                entries
                    .into_iter()
                    .map(|(key, values)| {
                        (key.0, values.into_iter().map(|value| value.0).collect())
                    })
                    .collect()
            })
        },
    )
}

#[derive(Default)]
struct YamlLimits {
    nodes: usize,
    string_bytes: usize,
    depth: usize,
}

struct NodeYaml<'a>(&'a mut YamlLimits);

impl<'de> serde::de::DeserializeSeed<'de> for NodeYaml<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        self.0.nodes = self.0.nodes.saturating_add(1);
        if self.0.nodes > YAML_NODES_MAX {
            return Err(serde::de::Error::custom(YAML_LIMIT_EXCEEDED));
        }
        self.0.depth = self.0.depth.saturating_add(1);
        if self.0.depth > YAML_DEPTH_MAX {
            self.0.depth -= 1;
            return Err(serde::de::Error::custom(YAML_LIMIT_EXCEEDED));
        }
        let outcome = deserializer.deserialize_any(YamlVisitor(self.0));
        self.0.depth -= 1;
        outcome
    }
}

struct YamlVisitor<'a>(&'a mut YamlLimits);

impl<'de> serde::de::Visitor<'de> for YamlVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("une valeur YAML")
    }

    fn visit_str<E>(self, value: &str) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.0.string_bytes = self.0.string_bytes.saturating_add(value.len());
        if self.0.string_bytes > YAML_BYTES_STRINGS_MAX {
            return Err(E::custom(YAML_LIMIT_EXCEEDED));
        }
        Ok(())
    }

    fn visit_borrowed_str<E>(self, value: &'de str) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.visit_str(value)
    }

    fn visit_string<E>(self, value: String) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.visit_str(&value)
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_unit<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }
    fn visit_none<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        count_scalar_type_cost::<E>(self.0)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::DeserializeSeed;
        NodeYaml(self.0).deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq.next_element_seed(NodeYaml(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        while map.next_key_seed(NodeYaml(self.0))?.is_some() {
            map.next_value_seed(NodeYaml(self.0))?;
        }
        Ok(())
    }

    fn visit_enum<A>(self, data: A) -> Result<(), A::Error>
    where
        A: serde::de::EnumAccess<'de>,
    {
        use serde::de::{DeserializeSeed, VariantAccess};

        struct YamlTag<'a>(&'a mut YamlLimits);

        impl<'de> DeserializeSeed<'de> for YamlTag<'_> {
            type Value = ();

            fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct TagVisitor<'a>(&'a mut YamlLimits);

                impl serde::de::Visitor<'_> for TagVisitor<'_> {
                    type Value = ();

                    fn expecting(
                        &self,
                        formatter: &mut std::fmt::Formatter<'_>,
                    ) -> std::fmt::Result {
                        formatter.write_str("une balise YAML")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.0.string_bytes = self.0.string_bytes.saturating_add(value.len());
                        if self.0.string_bytes > YAML_BYTES_STRINGS_MAX {
                            return Err(E::custom(YAML_LIMIT_EXCEEDED));
                        }
                        Ok(())
                    }

                    fn visit_borrowed_str<E>(self, value: &'_ str) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.visit_str(value)
                    }

                    fn visit_string<E>(self, value: String) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.visit_str(&value)
                    }
                }

                deserializer.deserialize_identifier(TagVisitor(self.0))
            }
        }

        let (_variant, content) = data.variant_seed(YamlTag(self.0))?;
        content.newtype_variant_seed(NodeYaml(self.0))
    }
}

fn yaml_measure_limits(yaml: &str) -> Result<(), yaml_serde::Error> {
    use serde::de::DeserializeSeed;

    let mut limits = YamlLimits::default();
    NodeYaml(&mut limits).deserialize(yaml_serde::Deserializer::from_str(yaml))
}

fn url_contains_secret(url: &str) -> bool {
    if url.contains('?') || url.contains('#') {
        return true;
    }
    let remains = url.find("://").map_or(url, |start| &url[start + 3..]);
    let authority_end = remains.find('/').unwrap_or(remains.len());
    remains[..authority_end].contains('@')
}

fn value_fixed_secret(value: &str) -> bool {
    const BENIGN_COMPOSED_WORDS: [&str; 2] = ["keepalive-key", "token-bucket"];

    crate::plugin_cli::DEFAULT_SECRET_WORDS
        .iter()
        .any(|word| {
            value
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_'))
                .any(|part| {
                    if BENIGN_COMPOSED_WORDS
                        .iter()
                        .any(|benign| part.eq_ignore_ascii_case(benign))
                    {
                        return false;
                    }
                    part
                        .split(['-', '_'])
                        .any(|mot_partie| mot_partie.eq_ignore_ascii_case(word))
                })
        })
}

fn validate_filter(xml: &str) -> Result<(), String> {
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut depth = 0usize;
    let mut roots = 0usize;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(_)) => {
                if depth == 0 {
                    roots += 1;
                }
                depth += 1;
            }
            Ok(quick_xml::events::Event::Empty(_)) => {
                if depth == 0 {
                    roots += 1;
                }
            }
            Ok(quick_xml::events::Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(quick_xml::events::Event::DocType(_)) => return Err("DOCTYPE interdit".to_owned()),
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(format!("XML mal formé : {e}")),
        }
    }
    if roots != 1 || depth != 0 {
        return Err("un seul élément racine complet est requis".to_owned());
    }
    Ok(())
}

/// Registre des profils connus : un dossier par profil, `profiles/<name>/profile.yaml`.
///
/// ```no_run
/// use std::path::Path;
/// use nos_connect::profile::ProfileRegistry;
/// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
/// let registry = ProfileRegistry::from_directory(Path::new("profils"))?;
/// let known_items: Vec<String> = registry.names().iter().map(|n| (*n).to_owned()).collect();
/// println!("{connus:?}");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default)]
pub struct ProfileRegistry {
    profiles: Vec<DeviceProfile>,
}

impl ProfileRegistry {
    /// Registre vide.
    ///
    /// ```no_run
    /// use nos_connect::profile::ProfileRegistry;
    /// assert!(ProfileRegistry::new().names().is_empty());
    /// ```
    pub fn new() -> ProfileRegistry {
        ProfileRegistry {
            profiles: Vec::new(),
        }
    }

    /// Ajoute un profil. Un deuxième profil de même `name` → `InvalidProfile`.
    ///
    /// ```no_run
    /// # use nos_connect::profile::*;
    /// # fn exemple(r: &mut ProfileRegistry, p: DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
    /// r.add(p)
    /// # }
    /// ```
    pub fn add(&mut self, profile: DeviceProfile) -> Result<(), ConnectionError> {
        if self.profiles.iter().any(|p| p.name == profile.name) {
            return Err(invalid(
                profile.name,
                None,
                Some("nom"),
                "un profil de ce nom existe déjà",
            ));
        }
        self.profiles.push(profile);
        self.profiles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(())
    }

    /// Charge tous les sous-dossiers de `directory` qui contiennent un `profile.yaml` (les autres
    /// entrées sont ignorées, ordre alphabétique). Le dossier doit porter le nom du profil, sinon
    /// `InvalidProfile`. Dossier illisible : `Io`.
    ///
    /// ```no_run
    /// # use std::path::Path;
    /// # use nos_connect::profile::*;
    /// # fn exemple() -> Result<ProfileRegistry, nos_connect::errors::ConnectionError> {
    /// ProfileRegistry::from_directory(Path::new("profils"))
    /// # }
    /// ```
    pub fn from_directory(directory: &Path) -> Result<ProfileRegistry, ConnectionError> {
        let entries = fs::read_dir(directory).map_err(|e| ConnectionError::Io {
            path: directory.to_path_buf(),
            message: e.to_string(),
        })?;
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| ConnectionError::Io {
                path: directory.to_path_buf(),
                message: e.to_string(),
            })?;
            let path = entry.path();
            if path.is_dir() && path.join("profil.yaml").is_file() {
                paths.push(path);
            }
        }
        paths.sort();
        let mut registry = Self::new();
        for path in paths {
            let profile = DeviceProfile::do_load(&path)?;
            if path.file_name().and_then(|n| n.to_str()) != Some(profile.name.as_str()) {
                return Err(invalid(
                    path.display().to_string(),
                    None,
                    Some("nom"),
                    format!("le dossier doit porter le nom du profil « {} »", profile.name),
                ));
            }
            registry.add(profile)?;
        }
        Ok(registry)
    }

    /// Noms des profils, triés.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_connect::profile::ProfileRegistry) -> Vec<&str> { r.names() }
    /// ```
    pub fn names(&self) -> Vec<&str> {
        self.profiles.iter().map(|p| p.name.as_str()).collect()
    }

    /// Profil de ce nom.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_connect::profile::ProfileRegistry) -> bool { r.obtain("nokia-sros").is_some() }
    /// ```
    pub fn obtain(&self, name: &str) -> Option<&DeviceProfile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// Cherche le profil qui reconnaît ces capacités.
    ///
    /// Aucun → `NoProfileRecognized { tried }` (tous les noms, triés) ; plusieurs →
    /// `AmbiguousProfiles { candidates }` (on ne choisit jamais le premier).
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capabilities, profile::*};
    /// # fn exemple(r: &ProfileRegistry, c: &Capabilities) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let profile = r.recognize(c)?;
    /// println!("{}", profile.support_level.label());
    /// # Ok(()) }
    /// ```
    pub fn recognize(&self, capabilities: &Capabilities) -> Result<&DeviceProfile, ConnectionError> {
        let recognized_list: Vec<&DeviceProfile> = self
            .profiles
            .iter()
            .filter(|p| p.recognizes(capabilities))
            .collect();
        match recognized_list.as_slice() {
            [only] => Ok(only),
            [] => Err(ConnectionError::NoProfileRecognized {
                tried: self.names().into_iter().map(str::to_owned).collect(),
            }),
            several => Err(ConnectionError::AmbiguousProfiles {
                candidates: several.iter().map(|p| p.name.clone()).collect(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netconf_client::CAP_CANDIDATE;
    use nos_yang::library::{ModuleEntry, ModuleSet};

    fn yaml(mode: &str) -> String {
        format!(
            "name: test\nbrand: x\nmodel: x\nfamily: x\nsupport_level: communautaire\nrecognition: [\"urn:x*\"]\nmodules:\n  departure: [x]\ntarget_datastore: candidate\nread_filters: ['<x/>']\n{mode}"
        )
    }

    // exigence: RFC6243-2-MUST-1
    #[test]
    fn capability_defaults_read_base_mode_and_accepted_modes() {
        let uri = "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=trim&also-supported=explicit,report-all".to_owned();
        let capabilities = Capabilities::from_uris(&[uri]).expect("URI de capacité valide");
        let defaults = capabilities.with_defaults.expect("capacité with-defaults lue");
        assert_eq!(defaults.base, DefaultMode::Reduce);
        assert!(defaults.also.contains(&DefaultMode::Explicit));
        assert!(defaults.also.contains(&DefaultMode::ReportAll));
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn pattern_recognition_accepts_uri_with_parameters() {
        assert!(matches_pattern(
            "urn:nokia:sros:conf*",
            "urn:nokia:sros:conf?module=nokia-conf"
        ));
        assert!(!matches_pattern(
            "urn:nokia:sros:conf",
            "urn:nokia:sros:conf?module=nokia-conf"
        ));
        assert!(matches_pattern(
            "urn:nokia:sros:conf",
            "urn:nokia:sros:conf"
        ));
        assert!(!matches_pattern(
            "urn:nokia:sros:conf?module=nokia-conf",
            "urn:nokia:sros:conf"
        ));
    }

    // exigence: NSO-DEVICE-DEFAUTS-06
    #[test]
    fn mode_defaults_imprecise_takes_hello_capability() {
        let profile = DeviceProfile::from_yaml(&yaml("")).expect("profil valide");
        let capabilities = Capabilities::from_uris(&[
            CAP_CANDIDATE.to_owned(),
            "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=trim&also-supported=explicit".to_owned(),
        ]).expect("capacités valides");
        let settings = profile
            .effective_settings(&capabilities)
            .expect("réglages compatibles");
        assert_eq!(settings.defaults_mode, DefaultMode::Reduce);
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn schema_yaml_rejects_unknown_fields_and_invalid_values() {
        let case = [
            (
                yaml("").replace("family: x", "family: x\ncouleur: bleu"),
                "couleur",
            ),
            (
                yaml("").replace("support_level: communautaire", "support_level: mauvais"),
                "niveau_support",
            ),
            (
                yaml("").replace("target_datastore: candidate", "target_datastore: bureau"),
                "datastore_cible",
            ),
            (
                yaml("").replace("departure: [x]", "departure: []"),
                "modules.depart",
            ),
            (
                yaml("").replace("read_filters: ['<x/>']", "read_filters: ['<x>']"),
                "filtres_lecture",
            ),
            (
                yaml("").replace(
                    "target_datastore: candidate",
                    "target_datastore: candidate\ntimeouts:\n  connection_s: 0",
                ),
                "delais.connexion_s",
            ),
            (
                yaml("").replace("modules:\n  depart", "modules:\n  inconnu: oui\n  depart"),
                "inconnu",
            ),
        ];
        for (text, champ_attendu) in case {
            let outcome = DeviceProfile::from_yaml(&text);
            assert!(
                outcome.is_err(),
                "le profil invalide {champ_attendu} a été accepté"
            );
            assert!(
                outcome
                    .err()
                    .is_some_and(|e| e.to_string().contains(champ_attendu))
            );
        }
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn yaml_values_optional_out_of_set_are_explained() {
        for (text, value, permise) in [
            (
                yaml("").replace("modules:\n  depart", "modules:\n  source: autre\n  depart"),
                "autre",
                "get-schema",
            ),
            (
                yaml("").replace(
                    "target_datastore: candidate",
                    "target_datastore: running\ndeletion: conserve",
                ),
                "conserve",
                "remove",
            ),
            (
                yaml("").replace(
                    "target_datastore: candidate",
                    "target_datastore: running\ndefault_operation: erase",
                ),
                "erase",
                "replace",
            ),
            (
                yaml("").replace(
                    "target_datastore: candidate",
                    "target_datastore: running\ndefaults_mode: strange",
                ),
                "strange",
                "report-all",
            ),
        ] {
            let error = DeviceProfile::from_yaml(&text).err();
            assert!(
                error
                    .as_ref()
                    .is_some_and(|e| e.to_string().contains(value))
            );
            assert!(
                error
                    .as_ref()
                    .is_some_and(|e| e.to_string().contains(permise))
            );
        }
    }

    // exigence: NSO-DEVICE-SCHEMAS-01
    #[test]
    fn selection_reduces_modules_and_replaces_features() {
        let text = yaml("").replace("departure: [x]", "departure: [x-conf]").replace(
            "read_filters: ['<x/>']",
            "features:\n  x-conf: [ipv6]\nread_filters: ['<x/>']",
        );
        let profile = DeviceProfile::from_yaml(&text).expect("profil de sélection valide");
        let entries = vec![
            ModuleEntry::new_value("x-conf", None, Conformance::Implemented),
            ModuleEntry::new_value("x-extra", None, Conformance::Implemented),
            ModuleEntry::new_value("x-types", None, Conformance::ImportOnly),
        ];
        let mut set = ModuleSet::from_entries(entries).expect("jeu valide");
        profile
            .apply_selection(&mut set)
            .expect("sélection valide");
        assert_eq!(set.entries().len(), 1);
        assert_eq!(set.entries()[0].name, "x-conf");
        assert_eq!(set.entries()[0].features, vec!["ipv6"]);
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[test]
    fn selection_incompatible_does_not_modify_set() {
        let text = yaml("").replace("departure: [x]", "departure: [absent]");
        let profile = DeviceProfile::from_yaml(&text).expect("profil valide");
        let mut set = ModuleSet::from_entries(vec![ModuleEntry::new_value(
            "x-conf",
            None,
            Conformance::Implemented,
        )])
        .expect("jeu valide");
        let prior = set.clone();
        assert!(profile.apply_selection(&mut set).is_err());
        assert_eq!(set.entries(), prior.entries());
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn filter_xml_refuses_document_with_multiple_roots() {
        assert!(validate_filter("<a/><b/>").is_err());
        assert!(validate_filter("<a/> ").is_ok());
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn profile_file_greater_than_one_mib_refused() {
        let folder =
            std::env::temp_dir().join(format!("profil-trop-grand-{}", std::process::id()));
        fs::create_dir_all(&folder).expect("création du dossier temporaire");
        let path = folder.join("profil.yaml");
        fs::write(&path, vec![b' '; 1024 * 1024 + 1]).expect("écriture du profil temporaire");
        let outcome = DeviceProfile::do_load(&path);
        assert!(
            outcome
                .as_ref()
                .is_err_and(|e| e.to_string().contains("1 Mio"))
        );
        fs::remove_dir_all(folder).expect("suppression du dossier temporaire");
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn identity_profile_refused_empty_fields() {
        for field in ["marque", "modele", "famille"] {
            let text = yaml("").replace(&format!("{field}: x"), &format!("{field}: ''"));
            let outcome = DeviceProfile::from_yaml(&text);
            assert!(
                outcome
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains(field))
            );
        }
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn profile_gnmi_resolves_capacities_and_read_paths() {
        let text = "name: profil-gnmi\nbrand: exemple\nmodel: routeur\nfamily: exemple\nsupport_level: communautaire\ntransport:\n  type: gnmi\n  read_paths: [/interfaces]\n  recognition: [openconfig-interfaces]\n  required_models: [openconfig-interfaces]\nmodules:\n  source: capacites-gnmi\n  departure: [openconfig-interfaces]\nwrite_strategy:\n  type: set-gnmi\n";
        let profile = DeviceProfile::from_yaml(text).expect("profil gNMI valide");
        let capabilities = GnmiCapabilities {
            version_gnmi: "0.10.0".to_owned(),
            encodings: vec![GnmiEncoding::JsonIetf],
            models: vec![crate::gnmi::GnmiModel {
                name: "openconfig-interfaces".to_owned(),
                organization: String::new(),
                version: "1.0".to_owned(),
            }],
        };
        assert!(profile.recognizes_gnmi(&capabilities));
        assert!(!profile.recognizes_gnmi(&GnmiCapabilities::default()));
        assert!(matches!(
            profile.gnmi_settings(&GnmiCapabilities::default()),
            Err(ConnectionError::UnsupportedFunction { .. })
        ));
        assert!(matches!(
            DeviceProfile::from_yaml(&yaml(""))
                .expect("profil NETCONF")
                .gnmi_settings(&capabilities),
            Err(ConnectionError::UnsupportedTransport { .. })
        ));
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn profile_rejects_unfrozen_git_repository_and_absolute_path() {
        let profile = yaml("").replace(
            "modules:\n  departure: [x]",
            "modules:\n  source: depot-git\n  departure: [x]\n  git_repository: { url: 'http://exemple.test/modeles', revision: branche, search_paths: ['/tmp'] }",
        );
        let error = DeviceProfile::from_yaml(&profile).expect_err("dépôt non figé refusé");
        assert!(error.to_string().contains("depot_git"));
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn extensions_j5_validate_strategies_sources_and_deviations() {
        let running = yaml("write_strategy:\n  type: running-direct")
            .replace("target_datastore: candidate", "");
        let running =
            DeviceProfile::from_yaml(&running).expect("running-direct infère running");
        assert_eq!(running.target_datastore, IdDatastore::Running);
        assert_eq!(running.transport_principal().name(), "netconf");
        assert_eq!(
            running.effective_write_strategy().expect("stratégie"),
            WriteStrategy::RunningDirect
        );

        let repository = yaml("").replace(
            "modules:\n  departure: [x]",
            &format!("modules:\n  source: depot-git\n  departure: [x]\n  git_repository: {{ url: 'https://example.test/yang.git', revision: {}, search_paths: [yang, extra] }}", "a".repeat(40)),
        );
        let repository = DeviceProfile::from_yaml(&repository).expect("dépôt figé valide");
        assert_eq!(
            repository
                .extensions
                .model_repository
                .as_ref()
                .map(|d| d.search_paths.len()),
            Some(2)
        );

        let rich = format!(
            "{}\nquirks:\n  namespaces: {{ exemple: urn:exemple }}\n  list_order: [{{ path: '/interfaces/*', order: utilisateur }}]\n  unsupported_operations: [remplacement, creation, retrait, insertion]\n  sensitive_patterns: ['/system/*']\nopenconfig:\n  modules: [openconfig-interfaces]\n  deviations:\n    - {{ function: interfaces, path: /interfaces/interface, action: {{ type: ignorer }}, explanation: test }}\n    - {{ function: bgp, path: /bgp, action: {{ type: deplacer, to: /native/bgp }}, explanation: test }}\n    - {{ function: vlan, path: /vlans, action: {{ type: fixer, value: '1' }}, explanation: test }}\n    - {{ function: routage-statique, path: /routes, action: {{ type: restreindre, min: 1, max: 10 }}, explanation: test }}",
            yaml("")
        );
        let rich =
            DeviceProfile::from_yaml(&rich).expect("particularités et déviations valides");
        let p = &rich.extensions.quirks;
        assert_eq!(p.list_order[0].order, ListOrder::User);
        assert_eq!(p.unsupported_operations.len(), 4);
        assert_eq!(p.sensitive_patterns, vec!["/system/*"]);
        assert_eq!(
            rich
                .extensions
                .openconfig
                .as_ref()
                .map(|o| o.deviations.len()),
            Some(4)
        );

        let mut without_transport = rich.clone();
        without_transport.extensions.transports.clear();
        assert!(without_transport.validate_structure().is_err());
        for addition in [
            "quirks:\n  list_order: [{ path: /x, order: autre }]",
            "quirks:\n  unsupported_operations: [autre]",
            "quirks:\n  namespaces: { '': urn:x }",
            "openconfig:\n  modules: ['']",
            "openconfig:\n  deviations: [{ function: autre, path: /x, action: { type: ignorer }, explanation: test }]",
            "openconfig:\n  deviations: [{ function: vlan, path: /x, action: { type: restreindre, min: 9, max: 1 }, explanation: test }]",
            "openconfig:\n  deviations: [{ function: vlan, path: '', action: { type: ignorer }, explanation: test }]",
        ] {
            assert!(
                DeviceProfile::from_yaml(&yaml(addition)).is_err(),
                "{addition}"
            );
        }
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn gnmi_registry_handles_success_absence_and_ambiguity() {
        let text = "name: profil-gnmi\nbrand: exemple\nmodel: routeur\nfamily: exemple\nsupport_level: communautaire\ntransport: { type: gnmi, read_paths: [/interfaces], recognition: [openconfig-*] }\nmodules: { source: capacites-gnmi, departure: [openconfig-interfaces] }\nwrite_strategy: { type: set-gnmi }\n";
        let profile = DeviceProfile::from_yaml(text).expect("profil gNMI valide");
        let caps = GnmiCapabilities {
            version_gnmi: "0.10.0".into(),
            encodings: vec![GnmiEncoding::JsonIetf],
            models: vec![crate::gnmi::GnmiModel {
                name: "openconfig-interfaces".into(),
                organization: String::new(),
                version: String::new(),
            }],
        };
        let mut registry = ProfileRegistry::new();
        registry.add(profile.clone()).expect("ajout du profil");
        assert_eq!(registry.names(), vec!["profil-gnmi"]);
        assert!(registry.obtain("profil-gnmi").is_some());
        assert_eq!(
            registry
                .recognize_gnmi(&caps)
                .expect("reconnaissance")
                .name,
            "profil-gnmi"
        );
        assert!(
            registry
                .recognize_gnmi(&GnmiCapabilities::default())
                .is_err()
        );
        registry.add(profile).expect_err("doublon refusé");
        registry
            .add(
                DeviceProfile::from_yaml(&text.replace("profil-gnmi", "second-gnmi"))
                    .expect("second profil"),
            )
            .expect("second ajout");
        assert!(registry.recognize_gnmi(&caps).is_err());
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn registry_loads_declared_profile_directory() {
        let root = std::env::temp_dir().join(format!("registre-profils-{}", std::process::id()));
        let folder = root.join("test");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&folder).expect("création du dossier");
        fs::write(folder.join("profil.yaml"), yaml("")).expect("écriture du profil");
        fs::write(root.join("note.txt"), "entrée ignorée").expect("écriture de l'entrée annexe");
        let registry = ProfileRegistry::from_directory(&root).expect("chargement du registre");
        assert_eq!(registry.names(), vec!["test"]);
        assert!(registry.obtain("test").is_some());
        fs::remove_dir_all(root).expect("suppression du dossier temporaire");
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn profile_j5_max_size_is_parsed() {
        let mut text = "name: profil-max\nbrand: exemple\nmodel: routeur\nfamily: exemple\nsupport_level: communautaire\nrecognition: [urn:exemple:configuration]\nmodules:\n  departure:\n".to_owned();
        let end = "target_datastore: candidate\nread_filters: ['<configuration/>']\ntransport: { type: netconf, port: 830 }\nwrite_strategy: { type: candidate-commit }\n";
        let mut index_value = 0u32;
        loop {
            let line = format!("    - module-reseau-{index_value:08}-configuration\n");
            if text.len() + line.len() + end.len() + 2 > 1024 * 1024 {
                break;
            }
            text.push_str(&line);
            index_value += 1;
        }
        text.push_str(end);
        text.push_str("# ");
        text.extend(std::iter::repeat_n('x', 1024 * 1024 - text.len()));
        assert_eq!(text.len(), 1024 * 1024);
        let start = std::time::Instant::now();
        let outcome = DeviceProfile::from_yaml(&text);
        let elapsed = start.elapsed();
        assert!(
            outcome.is_ok(),
            "le profil J5 de taille maximale doit être accepté : {outcome:?}"
        );
        eprintln!(
            "WP512 mesure + désérialisation YAML J5 de 1 Mio (release, en mémoire) : {elapsed:?}"
        );
    }

    #[test]
    fn from_yaml_refuses_entry_greater_than_one_mib() {
        let text = "!".repeat(1024 * 1024 + 1);
        let error = DeviceProfile::from_yaml(&text)
            .expect_err("le plafond de taille est appliqué avant l’analyse YAML");
        assert!(
            error
                .to_string()
                .contains("taille maximale dépassée : 1 Mio"),
            "le refus doit provenir du plafond d’entrée : {error}"
        );
    }

    #[test]
    fn from_yaml_measures_worst_case_alias_yaml_under_ten_seconds() {
        const CAP: usize = 1024 * 1024;

        fn maximum_entry(path_prefix: &str) -> String {
            let marker = "@nombre@";
            let mut text = yaml("").replace("brand: x", path_prefix);
            let mut aliases = String::from("read_filters: [");
            for index in 0..1_000 {
                if index != 0 {
                    aliases.push(',');
                }
                aliases.push_str("*charge");
            }
            aliases.push(']');
            text = text.replace("read_filters: ['<x/>']", &aliases);
            let base = text.len() - marker.len();
            let digits = CAP - base - 2;
            text = text.replace(marker, &format!("0.{}", "1".repeat(digits)));
            assert_eq!(text.len(), CAP);
            text
        }

        let variants = [
            ("ancre sur la ligne suivante", "brand: &charge\n  @nombre@"),
            (
                "apostrophe avant l’ancre sur la ligne suivante",
                "brand: l'interface\nmodel: &charge\n  @nombre@",
            ),
        ];
        for (name, path_prefix) in variants {
            let text = maximum_entry(path_prefix);
            let start = std::time::Instant::now();
            let outcome = DeviceProfile::from_yaml(&text);
            let elapsed = start.elapsed();
            let status = if outcome.is_ok() {
                "chargé"
            } else {
                "refusé"
            };
            eprintln!("WP512 pire cas alias YAML ({name}, release, 1 Mio) : {status}, {elapsed:?}");
            assert!(
                elapsed < Duration::from_secs(10),
                "depuis_yaml a dépassé 10 s pour {name} : {elapsed:?}; résultat : {outcome:?}"
            );
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn loading_rejects_yaml_alias_before_deserialization() {
        let huge = "z".repeat(500_000);
        let prefixes = [
            "",                      // bombe simple
            "a: x'y\n",              // apostrophe dans un scalaire simple
            "a: 'a''b'\n",           // apostrophes doublées dans une chaîne YAML
            "a: |\n  l'interface\n", // apostrophe dans un scalaire bloc
        ];
        for path_prefix in prefixes {
            let mut text = yaml("");
            text.push('\n');
            text.push_str(path_prefix);
            text.push_str(&format!("charge: &charge '{huge}'\nvaleurs: ["));
            for i in 0..50_000 {
                if i != 0 {
                    text.push(',');
                }
                text.push_str("*charge");
            }
            text.push_str("]\nb: z'w\n");
            let error = DeviceProfile::from_yaml(&text).expect_err("expansion YAML bornée");
            assert!(
                error
                    .to_string()
                    .contains("limites de nœuds ou de chaînes"),
                "refus par plafond avant désérialisation du profil : {error}"
            );
            assert!(!error.to_string().contains(&huge[..32]));
        }
    }

    #[test]
    fn loading_bounds_text_of_yaml_alias_scalars_independently_of_type() {
        fn profile_with_alias(sources: &str, count: usize) -> String {
            let mut text = yaml("").replace("brand: x", &format!("brand: &c {sources}"));
            let mut filters = String::from("read_filters: [");
            for index in 0..count {
                if index != 0 {
                    filters.push(',');
                }
                filters.push_str("*c");
            }
            filters.push(']');
            text = text.replace("read_filters: ['<x/>']", &filters);
            text
        }

        let case = [
            (
                "long nombre décimal",
                profile_with_alias(&format!("0.{}1", "0".repeat(500_000)), 8),
            ),
            ("nombre", profile_with_alias(&"9".repeat(300), 5_000)),
            ("booléen", profile_with_alias("true", 1_100)),
            ("null", profile_with_alias("null", 1_100)),
            (
                "balise numérique",
                profile_with_alias("!x 0.0000000001", 1_100),
            ),
            (
                "chaîne longue",
                profile_with_alias(&format!("!!str {}", "s".repeat(1_200)), 1_000),
            ),
        ];

        for (name, text) in case {
            let error = DeviceProfile::from_yaml(&text)
                .expect_err("le texte développé des alias doit respecter le plafond");
            assert!(
                error
                    .to_string()
                    .contains("limites de nœuds ou de chaînes"),
                "le refus de {name} doit provenir de la limite du contenu développé : {error}"
            );
        }

        assert!(
            DeviceProfile::from_yaml(&yaml("")).is_ok(),
            "un profil valide reste accepté"
        );
    }

    #[test]
    fn loading_bounds_flat_numbers_booleans_and_null() {
        for (name, scalar) in [("nombre", "1"), ("booléen", "true"), ("null", "null")] {
            let values = std::iter::repeat_n(scalar, 1_100)
                .collect::<Vec<_>>()
                .join(",");
            let text = format!(
                "{}
valeurs_inconnues: [{values}]
",
                yaml("")
            );
            assert!(text.len() <= 1024 * 1024);
            let error = DeviceProfile::from_yaml(&text)
                .expect_err("le forfait des scalaires doit s'appliquer au premier parcours");
            assert!(
                error
                    .to_string()
                    .contains("limites de nœuds ou de chaînes"),
                "le forfait de {name} doit arrêter la mesure : {error}"
            );
        }
    }

    #[test]
    fn loading_counts_yaml_tag_by_deserializer() {
        let values = std::iter::repeat_n("true", 800)
            .collect::<Vec<_>>()
            .join(",");
        let tag = format!("!{}", "x".repeat(300_000));
        let text = format!("{}\nvaleurs_inconnues: {tag} [{values}]\n", yaml(""));
        assert!(text.len() <= 1024 * 1024);
        let error = DeviceProfile::from_yaml(&text)
            .expect_err("le coût du tag doit se cumuler aux scalaires mesurés");
        assert!(
            error
                .to_string()
                .contains("limites de nœuds ou de chaînes"),
            "le tag doit être compté pendant la mesure : {error}"
        );
    }

    #[test]
    fn loading_counts_yaml_alias_keys_in_features() {
        let key = "m".repeat(300_000);
        let mut text = yaml("").replace("brand: x", &format!("brand: &c {key}"));
        let mut features = String::from("features:\n");
        for _ in 0..5 {
            features.push_str("  *c: [x]\n");
        }
        text = text.replace(
            "read_filters: ['<x/>']",
            &format!("{}read_filters: ['<x/>']", features),
        );

        let error = DeviceProfile::from_yaml(&text)
            .expect_err("les clés aliasées sont comptées dans le budget développé");
        assert!(
            error
                .to_string()
                .contains("limites de nœuds ou de chaînes"),
            "le refus doit venir du budget de mesure : {error}"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn loading_accepts_quotes_and_yaml_block_scalars() {
        let text = yaml("")
            .replace("brand: x", "brand: l'interface")
            .replace("model: x", "model: |\n  routeur l'interface\n  Junos");
        let profile = DeviceProfile::from_yaml(&text)
            .expect("les apostrophes et scalaires bloc sont des valeurs YAML valides");
        assert_eq!(profile.brand, "l'interface");
        assert!(profile.model.contains("routeur l'interface"));
    }

    #[test]
    fn yaml_syntax_error_keeps_its_line() {
        let text = format!(
            "{}\nmodules: [}}",
            yaml("").lines().take(6).collect::<Vec<_>>().join("\n")
        );
        let error = DeviceProfile::from_yaml(&text).expect_err("syntaxe YAML invalide");
        assert!(
            matches!(
                error,
                ConnectionError::InvalidProfile { line: Some(7), .. }
            ),
            "l'erreur doit conserver la ligne donnée par yaml_serde : {error}"
        );
    }

    #[test]
    fn yaml_error_does_not_return_integer_scalar() {
        let text = format!("{}\n{}: x\n", yaml(""), "x".repeat(500_000));
        let error =
            DeviceProfile::from_yaml(&text).expect_err("un champ YAML inconnu est invalide");
        let message = error.to_string();
        assert!(
            message.len() < 1024,
            "message trop long : {} octets",
            message.len()
        );
        assert!(!message.contains(&"x".repeat(1024)));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn loading_rejects_yaml_tag_content_exceeding_limits() {
        let load = "s".repeat(300_000);
        let sequence = yaml("")
            .replace("brand: x", &format!("brand: &charge '{load}'"))
            .replace(
                "recognition: [\"urn:x*\"]",
                "recognition: !x [*charge, *charge, *charge, *charge]",
            );
        let mapping = yaml("")
            .replace("brand: x", &format!("brand: &charge '{load}'"))
            .replace(
                "modules:\n  departure: [x]",
                "modules: !x { departure: [*charge, *charge, *charge, *charge] }",
            );

        for (name, text) in [("séquence", sequence), ("mapping", mapping)] {
            let error = DeviceProfile::from_yaml(&text)
                .expect_err("le contenu développé d'une balise doit respecter les plafonds");
            assert!(
                matches!(&error, ConnectionError::InvalidProfile { .. }),
                "le refus du {name} balisé doit être ProfilInvalide"
            );
            assert!(
                error.to_string().contains("parcours du contenu YAML")
                    || error
                        .to_string()
                        .contains("limites de nœuds ou de chaînes"),
                "le {name} balisé doit être refusé pendant la mesure : {error}"
            );
        }

        let mut bomb = yaml("").replace("name: test", "name: !x exemple");
        bomb = bomb.replace(
            "brand: x",
            &format!("brand: &charge '{}'", "s".repeat(500_000)),
        );
        let mut aliases = String::from("read_filters: [");
        for index in 0..50_000 {
            if index != 0 {
                aliases.push(',');
            }
            aliases.push_str("*charge");
        }
        aliases.push_str("]\n");
        bomb = bomb.replace("read_filters: ['<x/>']", &aliases);
        let error = DeviceProfile::from_yaml(&bomb)
            .expect_err("la bombe d'alias sous une balise doit être refusée");
        assert!(
            matches!(&error, ConnectionError::InvalidProfile { .. }),
            "le refus de la bombe balisée doit être ProfilInvalide"
        );
        assert!(
            error.to_string().contains("parcours du contenu YAML")
                || error
                    .to_string()
                    .contains("limites de nœuds ou de chaînes"),
            "la mesure doit refuser la bombe avant sa désérialisation complète : {error}"
        );

        assert!(
            DeviceProfile::from_yaml(&yaml("")).is_ok(),
            "un profil légitime sans balise reste accepté"
        );
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn loading_rejects_secrets_in_url_and_fixed_value() {
        let revision = "a".repeat(40);
        for url in [
            "https://ci:ghp_secret@git.exemple.org/modeles.git",
            "https://git.exemple.org/modeles.git?token=secret",
            "https://git.exemple.org/modeles.git#secret",
        ] {
            let text = yaml("").replace(
                "modules:\n  departure: [x]",
                &format!("modules:\n  source: depot-git\n  departure: [x]\n  git_repository: {{ url: '{url}', revision: {revision}, search_paths: [yang] }}"),
            );
            let error = DeviceProfile::from_yaml(&text).expect_err("URL sensible refusée");
            assert!(error.to_string().contains("depot_git"));
            assert!(!error.to_string().contains("ghp_secret"));
        }
        for target in [
            "https://ci:secret@host/path",
            "host?token=secret",
            "host#secret",
            "ci:secret@host",
        ] {
            let gnmi = yaml(&format!(
                "transport: {{ type: gnmi, read_paths: [/interfaces], target: '{target}' }}\nwrite_strategy: {{ type: set-gnmi }}"
            ))
            .replace(
                "modules:\n  departure: [x]",
                "modules: { source: capacites-gnmi, departure: [x] }",
            )
            .replace("target_datastore: candidate\n", "");
            let error =
                DeviceProfile::from_yaml(&gnmi).expect_err("cible gNMI sensible refusée");
            assert!(error.to_string().contains("transport.cible"));
        }
        for value in ["keepalive-key", "token-bucket"] {
            let benign = yaml(&format!(
                "openconfig:\n  deviations: [{{ function: vlan, path: /vlans, action: {{ type: fixer, value: {value} }}, explanation: test }}]"
            ));
            assert!(
                DeviceProfile::from_yaml(&benign).is_ok(),
                "une valeur bénigne contenant {value} est acceptée"
            );
        }
        let value = "token abc123";
        {
            let text = yaml(&format!(
                "openconfig:\n  deviations: [{{ function: vlan, path: /vlans, action: {{ type: fixer, value: '{value}' }}, explanation: test }}]"
            ));
            let error =
                DeviceProfile::from_yaml(&text).expect_err("valeur sensible refusée");
            assert!(
                matches!(error, ConnectionError::InvalidProfile { field: Some(ref field), .. } if field == "openconfig.deviations.action.valeur"),
                "l'erreur désigne le champ de valeur fixe : {error}"
            );
        }
        for value in [
            "username:password@host",
            "password secret",
            "db_password=x",
            "api-key abc",
            "snmp-community public",
        ] {
            let text = yaml(&format!(
                "openconfig:\n  deviations: [{{ function: vlan, path: /vlans, action: {{ type: fixer, value: '{value}' }}, explanation: test }}]"
            ));
            let error = DeviceProfile::from_yaml(&text)
                .expect_err("valeur contenant un mot secret refusée");
            assert!(
                matches!(&error, ConnectionError::InvalidProfile { field: Some(field), .. } if field == "openconfig.deviations.action.valeur"),
                "l'erreur doit nommer le champ de valeur sensible ({value}) : {error}"
            );
        }
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn loading_conformance_kit_from_relative_root_path_and_symbolic_link() {
        use std::sync::Mutex;

        struct CwdRestoration(std::path::PathBuf);

        impl Drop for CwdRestoration {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        static CWD_LOCK: Mutex<()> = Mutex::new(());
        let _guard = CWD_LOCK.lock().expect("verrou du cwd");
        let base = std::env::temp_dir().join(format!("wp512-chemins-{}", std::process::id()));
        let target = base.join("cible");
        let link = base.join("lien");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(target.join("fragments")).expect("création du dossier cible");
        fs::create_dir_all(&link).expect("création du dossier lien");
        fs::write(target.join("fragments/interface.yaml"), "interface: {}").expect("fragment");
        let content = yaml("conformance_kit:\n  fragments: [fragments/interface.yaml]");
        fs::write(target.join("profil.yaml"), &content).expect("profil cible");
        #[cfg(unix)]
        std::os::unix::fs::symlink(target.join("profil.yaml"), link.join("profil.yaml"))
            .expect("lien symbolique");

        let old_cwd = std::env::current_dir().expect("cwd actuel");
        std::env::set_current_dir(&target).expect("changement de cwd");
        let _restoration = CwdRestoration(old_cwd);
        let relative = DeviceProfile::do_load(Path::new("profil.yaml"))
            .expect("kit relatif chargé depuis le cwd");
        assert_eq!(
            relative.extensions.conformance_kit.unwrap().fragments,
            ["fragments/interface.yaml"]
        );
        #[cfg(unix)]
        {
            let via_link = DeviceProfile::do_load(&link.join("profil.yaml"))
                .expect("racine dérivée de la cible canonique");
            assert_eq!(
                via_link.extensions.conformance_kit.unwrap().fragments,
                ["fragments/interface.yaml"]
            );
        }
        fs::remove_dir_all(base).expect("nettoyage");
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn commit_confirmed_requires_capability_before_apply() {
        let text = yaml(
            "write_strategy:\n  type: candidate-commit\n  confirmed_commit: { timeout_s: 30 }",
        );
        let profile = DeviceProfile::from_yaml(&text).expect("profil valide");
        let capabilities =
            Capabilities::from_uris(&[CAP_CANDIDATE.to_owned()]).expect("capacité candidate");
        let error = profile
            .effective_settings(&capabilities)
            .expect_err("capacité absente");
        assert!(matches!(error, ConnectionError::IncompatibleProfile { .. }));
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn loading_covers_structure_denial_j5() {
        let valid_items = yaml("");
        let repository = format!(
            "modules:\n  source: depot-git\n  departure: [x]\n  git_repository: {{ url: 'https://git.example.org/modeles', revision: {}, search_paths: [yang] }}",
            "b".repeat(40)
        );
        for (addition, field) in [
            (
                "transports: []\ntarget_datastore: candidate\nmodules: { departure: [x] }",
                "transports",
            ),
            (
                "transport: { type: gnmi, read_paths: [] }\nmodules: { source: capacites-gnmi, departure: [x] }\nwrite_strategy: { type: set-gnmi }",
                "transport.chemins_lecture",
            ),
            (
                "transport: { type: gnmi, read_paths: [interfaces] }\nmodules: { source: capacites-gnmi, departure: [x] }\nwrite_strategy: { type: set-gnmi }",
                "transport.chemins_lecture",
            ),
            (
                "transport: { type: cli, plugin: ' ' }\nwrite_strategy: { type: running-direct }\ntarget_datastore: running\nmodules: { departure: [x] }",
                "transport.plugin",
            ),
            (
                "transport: { type: gnmi, read_paths: [/interfaces] }\nmodules: { source: capacites-gnmi, departure: [x] }\nwrite_strategy: { type: candidate-commit }",
                "strategie_ecriture",
            ),
            (
                "target_datastore: candidate\nmodules: { departure: [x] }\nwrite_strategy: { type: candidate-commit, confirmed_commit: { timeout_s: 3601 } }",
                "strategie_ecriture.commit_confirme.delai_s",
            ),
            (
                "target_datastore: candidate\nmodules: { departure: [x] }\nwrite_strategy: { type: running-direct }",
                "strategie_ecriture",
            ),
            (
                "target_datastore: candidate\nmodules: { departure: [x] }\nwrite_strategy: { type: set-gnmi }",
                "strategie_ecriture",
            ),
            (
                "target_datastore: candidate\nmodules: { source: capacites-gnmi, departure: [x] }",
                "modules.source",
            ),
            (
                "conformance_kit: { fragments: [/tmp/fragment.yaml] }",
                "kit_conformite.fragments",
            ),
            ("openconfig: { modules: [''] }", "openconfig.modules"),
            (
                "openconfig: { deviations: [{ function: vlan, path: '', action: { type: ignorer }, explanation: test }] }",
                "openconfig.deviations",
            ),
        ] {
            let mut path_prefix = valid_items.clone();
            if addition.lines().any(|line| line.starts_with("modules:")) {
                path_prefix = path_prefix.replace("modules:\n  departure: [x]\n", "");
            }
            if addition.contains("target_datastore:") || addition.contains("type: set-gnmi") {
                path_prefix = path_prefix.replace("target_datastore: candidate\n", "");
            }
            let text = format!("{path_prefix}\n{addition}");
            let error = DeviceProfile::from_yaml(&text).expect_err(addition);
            assert!(
                matches!(error, ConnectionError::InvalidProfile { field: Some(ref champ_erreur), .. } if champ_erreur == field),
                "{addition}: champ attendu {field}, erreur: {error}"
            );
        }
        let error =
            DeviceProfile::from_yaml(&valid_items.replace("modules:\n  departure: [x]", &repository));
        assert!(error.is_ok(), "dépôt valide accepté");
    }
}
