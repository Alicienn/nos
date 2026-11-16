//! Kit de conformité des profils et niveaux de support (contrat de WP502, réalisation de WP515).
//!
//! Le kit juge un **profil d'équipement** (dossier `profiles/<name>/`) en **boîte noire** : il
//! pilote `nos-server` par RESTCONF ([`ServerDriver`]), interroge l'équipement directement
//! ([`DeviceProbe`]) et compare. Il n'importe **aucune** crate produit (`nos-connect`,
//! `nos-txn`...) : il relit lui-même le profil ([`SeenProfile`]) et décode lui-même les octets reçus
//! par l'équipement. C'est ce qui le garde indépendant (CATALOGUE 6.5).
//!
//! Il exécute 14 contrôles `KIT-01` à `KIT-14` ([`KitControl`]), produit un
//! [`ConformanceReport`] (JSON et Markdown, sans secret), calcule un niveau de support
//! ([`SupportLevel`]) et alimente `profiles/registry.yaml`
//! ([`update_registry`]). Le kit **ne peut jamais** inscrire `certifie` sans une signature
//! humaine consignée ([`HumanSignature`]).
//!
//! Le contrat complet est dans `agentwork/proposals/contrats/WP502-contrat-j5-testkit.md`
//! (format des fragments, règles de niveau, format du registre). Corps :
//! Les accès concrets qui ne disposent pas d'un transport vérifié rendent une erreur typée.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_testkit::conformance::{
//!     audit, update_registry, DeviceAccess, ProfilePath, VerificationTarget,
//!     OptionsAudit, RestconfDriver, GnmiProbe, TargetTransport,
//! };
//! # async fn exemple(access: DeviceAccess, driver: RestconfDriver, probe: GnmiProbe)
//! #     -> Result<(), nos_testkit::sim_gnmi::TestkitError> {
//! let profile = ProfilePath::new(Path::new("profils/arista-eos"));
//! let target = VerificationTarget::ImageBuilder { image: "eos:4.30".into(), access };
//! let report = audit(&profile, &target, &probe, &driver, &OptionsAudit::by_default()).await?;
//! update_registry(Path::new("profils/registre.yaml"), &report)?;
//! std::process::exit(report.exit_code());
//! # }
//! ```

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::sim_gnmi::{ControlPath, SetRequest, CapturedGnmiRequest};
pub use crate::sim_gnmi::{TestkitError, FutureKit, SecretGnmi, TlsControlVerification};
use crate::sim_netconf::LogMessage;

/// Version du format du rapport JSON (`version_format`).
pub const VERSION_REPORT_FORMAT: u32 = 1;

/// Version du kit : celle de la crate `nos-testkit`.
pub const VERSION_KIT: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// Niveaux de support
// ---------------------------------------------------------------------------

/// Niveau de support d'un profil. **Les seuls niveaux sont ceux du contrat J1** : `certifie`,
/// `simulator`, `community` (`nos_connect::profile::SupportLevel`).
///
/// Ce type est la **copie du testkit** : il ne peut pas importer celui de `nos-connect` (oracle
/// indépendant). Il n'y a pas d'enum parallèle : ce sont les mêmes trois valeurs, échangées en
/// **texte** (`text`, `from_text`) ; un test de WP515T lit **comme du texte** le fichier du
/// dépôt `crates/nos-connect/src/profile.rs` (sans l'importer) et vérifie que les trois textes
/// y figurent dans la documentation de `SupportLevel` (valeurs YAML de J1). L'ordre dérivé est `Communautaire < Simulateur <
/// Certifie`.
///
/// ```
/// use nos_testkit::conformance::SupportLevel;
/// assert!(SupportLevel::Community < SupportLevel::Simulator);
/// assert_eq!(SupportLevel::from_text("certifie"), Some(SupportLevel::Certified));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupportLevel {
    /// `community` : validé sur le simulateur du testkit, ou contrôle manquant, ou échec.
    Community,
    /// `simulator` : validé sur une image constructeur virtualisée (Junos, EOS, SR OS).
    Simulator,
    /// `certifie` : matériel physique avéré **et** signature humaine consignée.
    Certified,
}

impl SupportLevel {
    /// Texte du registre et du profil : `community`, `simulator` ou `certifie`.
    pub fn text(&self) -> &'static str {
        match self {
            SupportLevel::Community => "communautaire",
            SupportLevel::Simulator => "simulateur",
            SupportLevel::Certified => "certifie",
        }
    }

    /// Lit un texte ; `None` pour toute autre valeur (aucune variante cachée).
    pub fn from_text(text: &str) -> Option<SupportLevel> {
        match text {
            "communautaire" => Some(SupportLevel::Community),
            "simulateur" => Some(SupportLevel::Simulator),
            "certifie" => Some(SupportLevel::Certified),
            _ => None,
        }
    }

    /// Niveau que le kit peut inscrire **seul** : au plus `Simulator`.
    pub fn autonomous_cap() -> SupportLevel {
        SupportLevel::Simulator
    }
}

// ---------------------------------------------------------------------------
// Les 14 contrôles
// ---------------------------------------------------------------------------

/// Un contrôle du kit. `KIT-01` à `KIT-13` sont **obligatoires** ; `KIT-14` est informatif.
///
/// | Contrôle | Objet |
/// |---|---|
/// | `KIT-01` | structure du profil (champs, transports, stratégie, fragments) |
/// | `KIT-02` | propreté : aucun secret, aucun fichier `.yang` constructeur, aucune licence douteuse |
/// | `KIT-03` | négociation TLS ou SSH et capacités annoncées = capacités du profil |
/// | `KIT-04` | schémas : la source de modèles du profil est atteinte et compile |
/// | `KIT-05` | lecture idempotente : deux lectures donnent le même arbre |
/// | `KIT-06` | application des fragments : plan affiché = requête reçue (`BRIEF-SIG-1`) |
/// | `KIT-07` | suppression et retour à vide : aucun résidu |
/// | `KIT-08` | atomicité : une erreur au milieu ne change rien |
/// | `KIT-09` | commit confirmé : déclaré par le profil = pris en charge par la cible |
/// | `KIT-10` | écart hors bande : un changement fait sur l'équipement est détecté |
/// | `KIT-11` | mode `with-defaults` : déclaré par le profil = comportement de la cible |
/// | `KIT-12` | résilience : une cible muette ne bloque ni le serveur ni les délais |
/// | `KIT-13` | OpenConfig : chaque fonction déclarée est réellement prise en charge |
/// | `KIT-14` | mesure du temps de lecture complète (informatif, jamais bloquant) |
///
/// ```
/// use nos_testkit::conformance::KitControl;
/// assert_eq!(KitControl::Kit06.code(), "KIT-06");
/// assert!(KitControl::Kit13.mandatory());
/// assert!(!KitControl::Kit14.mandatory());
/// assert_eq!(KitControl::all().len(), 14);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KitControl {
    /// `KIT-01`.
    Kit01,
    /// `KIT-02`.
    Kit02,
    /// `KIT-03`.
    Kit03,
    /// `KIT-04`.
    Kit04,
    /// `KIT-05`.
    Kit05,
    /// `KIT-06`.
    Kit06,
    /// `KIT-07`.
    Kit07,
    /// `KIT-08`.
    Kit08,
    /// `KIT-09`.
    Kit09,
    /// `KIT-10`.
    Kit10,
    /// `KIT-11`.
    Kit11,
    /// `KIT-12`.
    Kit12,
    /// `KIT-13`.
    Kit13,
    /// `KIT-14`.
    Kit14,
}

impl KitControl {
    /// Les 14 contrôles, dans l'ordre d'exécution.
    pub fn all() -> [KitControl; 14] {
        [
            KitControl::Kit01,
            KitControl::Kit02,
            KitControl::Kit03,
            KitControl::Kit04,
            KitControl::Kit05,
            KitControl::Kit06,
            KitControl::Kit07,
            KitControl::Kit08,
            KitControl::Kit09,
            KitControl::Kit10,
            KitControl::Kit11,
            KitControl::Kit12,
            KitControl::Kit13,
            KitControl::Kit14,
        ]
    }

    /// Numéro de 1 à 14.
    pub fn number_value(&self) -> u8 {
        match self {
            KitControl::Kit01 => 1,
            KitControl::Kit02 => 2,
            KitControl::Kit03 => 3,
            KitControl::Kit04 => 4,
            KitControl::Kit05 => 5,
            KitControl::Kit06 => 6,
            KitControl::Kit07 => 7,
            KitControl::Kit08 => 8,
            KitControl::Kit09 => 9,
            KitControl::Kit10 => 10,
            KitControl::Kit11 => 11,
            KitControl::Kit12 => 12,
            KitControl::Kit13 => 13,
            KitControl::Kit14 => 14,
        }
    }

    /// Code écrit dans les rapports : `KIT-01` à `KIT-14`.
    pub fn code(&self) -> String {
        format!("KIT-{:02}", self.number_value())
    }

    /// Lit un code `KIT-nn` ; `None` pour tout autre texte.
    pub fn from_code(code: &str) -> Option<KitControl> {
        KitControl::all().into_iter().find(|c| c.code() == code)
    }

    /// Vrai pour `KIT-01` à `KIT-13`. Un échec obligatoire donne un code de sortie non nul.
    pub fn mandatory(&self) -> bool {
        self.number_value() <= 13
    }

    /// Titre court, en français, pour le rapport Markdown.
    pub fn title(&self) -> &'static str {
        match self {
            KitControl::Kit01 => "structure du profil",
            KitControl::Kit02 => "propreté (secrets, modèles, licence)",
            KitControl::Kit03 => "négociation TLS ou SSH et capacités",
            KitControl::Kit04 => "source et compilation des modèles",
            KitControl::Kit05 => "lecture idempotente",
            KitControl::Kit06 => "plan affiché égal à la requête reçue",
            KitControl::Kit07 => "suppression et retour à vide",
            KitControl::Kit08 => "atomicité en cas d'erreur",
            KitControl::Kit09 => "commit confirmé",
            KitControl::Kit10 => "détection d'un écart hors bande",
            KitControl::Kit11 => "mode with-defaults",
            KitControl::Kit12 => "résilience en cas de cible muette",
            KitControl::Kit13 => "conformité OpenConfig",
            KitControl::Kit14 => "temps de lecture complète (informatif)",
        }
    }
}

/// Verdict d'un contrôle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Le contrôle a été exécuté et passe.
    Succeeded,
    /// Le contrôle a été exécuté et échoue (ou n'a pas pu s'exécuter alors qu'il le devait).
    Failed,
    /// Le contrôle ne s'applique pas ; voir [`NotApplicableReason`].
    NotApplicable,
}

/// Pourquoi un contrôle est `NotApplicable`. Seule `UndeclaredFunction` garde le droit au niveau
/// `simulator` ; les deux autres comptent comme « contrôle manquant » et ramènent à
/// `community` (voir [`compute_levels`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotApplicableReason {
    /// Le profil ne déclare pas la fonction (pas de commit confirmé, pas d'OpenConfig, pas de
    /// `with-defaults` pour un profil gNMI).
    UndeclaredFunction,
    /// Le profil ne donne pas ce qu'il faut pour exécuter (pas de fragment, pas de
    /// `return_to_empty`, pas d'`invalid`).
    AbsentProfileData,
    /// La cible ne permet pas de faire le contrôle (pas de journal des requêtes sur du matériel,
    /// pas d'accès hors bande).
    UnsuitableTarget,
}

/// Force d'une preuve de `KIT-06`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofLevel {
    /// Les **octets reçus** par la cible ont été comparés au plan affiché (simulateur du testkit,
    /// qui journalise). Preuve forte.
    ReceivedBytes,
    /// Seul l'**effet** a été comparé (relecture de la cible après l'écriture) : l'cible externe
    /// ne donne pas ses requêtes reçues. Preuve plus faible, écrite comme telle dans le rapport.
    RereadEffect,
}

/// Sens d'un échange de preuve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofDirection {
    /// Envoyé à la cible ou au serveur.
    Sent,
    /// Reçu de la cible ou du serveur.
    Received,
}

/// Protocole d'un échange de preuve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofProtocol {
    /// RESTCONF vers `nos-server`.
    Restconf,
    /// NETCONF vers l'équipement.
    Netconf,
    /// gNMI vers l'équipement.
    Gnmi,
    /// Lecture d'un fichier du profil.
    File,
}

/// Preuve textuelle d'un échange réseau : un résumé **masqué** et borné, et l'empreinte du message
/// complet. Jamais le message entier (il contient de la configuration), jamais un secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeProof {
    /// Sens.
    pub direction: ProofDirection,
    /// Protocole.
    pub protocole: ProofProtocol,
    /// Résumé lisible (au plus 2 048 caractères, secrets remplacés par `***`).
    pub summary: String,
    /// SHA-256 du message complet, 64 chiffres hexadécimaux minuscules.
    pub sha256: String,
}

/// Résultat d'un contrôle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResult {
    /// Le contrôle.
    pub control: KitControl,
    /// Le verdict.
    pub verdict: Verdict,
    /// Raison si `NotApplicable`.
    pub reason_not_applicable: Option<NotApplicableReason>,
    /// Force de la preuve (`KIT-06` seulement).
    pub proof_level: Option<ProofLevel>,
    /// Durée du contrôle, en millisecondes.
    pub duration_ms: u64,
    /// Diagnostic en une ou deux phrases (jamais de secret, jamais de configuration entière).
    pub diagnostic: String,
    /// Preuves des échanges réseau.
    pub proofs: Vec<ExchangeProof>,
}

// ---------------------------------------------------------------------------
// Cible, accès, options
// ---------------------------------------------------------------------------

/// Nature d'une cible : elle décide du niveau de support atteignable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetNature {
    /// Simulateur de `nos-testkit` : niveau maximal `community`.
    TestkitSimulator,
    /// Image constructeur virtualisée (Containerlab : Junos, EOS, SR OS) : `simulator`.
    ImageBuilder,
    /// Matériel physique : `certifie` **proposé**, jamais attribué sans signature humaine.
    RealHardware,
}

/// Transport direct vers l'équipement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetTransport {
    /// gNMI sur TLS.
    Gnmi,
    /// NETCONF sur SSH.
    Netconf,
}

/// Comment joindre l'équipement. **Aucun secret** : le mot de passe est donné par le **nom d'une
/// variable d'environnement**, lu au moment de s'en servir.
///
/// ```
/// use nos_testkit::conformance::{DeviceAccess, TargetTransport};
/// let a = DeviceAccess::new("eos1", TargetTransport::Gnmi, "127.0.0.1:6030");
/// assert!(a.variable_password.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAccess {
    /// Nom de l'équipement dans l'inventaire de `nos-server`.
    pub name: String,
    /// Transport direct.
    pub transport: TargetTransport,
    /// Adresse `hôte:port`.
    pub address: String,
    /// Nom d'utilisateur.
    pub user: Option<String>,
    /// Nom de la variable d'environnement qui porte le mot de passe.
    pub variable_password: Option<String>,
    /// gNMI : vérification du certificat. `None` : le kit refuse de se connecter (pas de mode sans
    /// vérification).
    pub verification_tls: Option<TlsControlVerification>,
    /// NETCONF : empreinte de la clé d'hôte `SHA256:<base64>`. `None` : refus de se connecter.
    pub fingerprint_host_key: Option<String>,
    /// gNMI : nom TLS attendu (SNI et nom du certificat) quand `address` est celle d'un
    /// [`TcpRelay`] et non celle de l'équipement. `None` : le nom de l'hôte de `address`. Inutile
    /// avec `TlsControlVerification::Fingerprint`, qui ne dépend ni du nom ni de l'adresse.
    pub tls_name: Option<String>,
    /// Chemins complets de lecture venant du profil gNMI.
    pub read_paths: Vec<String>,
}

impl DeviceAccess {
    /// Accès sans identifiants ni vérification (à compléter avant d'auditer).
    pub fn new(name: &str, transport: TargetTransport, address: &str) -> DeviceAccess {
        DeviceAccess {
            name: name.to_string(),
            transport,
            address: address.to_string(),
            user: None,
            variable_password: None,
            verification_tls: None,
            fingerprint_host_key: None,
            tls_name: None,
            read_paths: Vec::new(),
        }
    }
}

/// Cible d'un audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationTarget {
    /// Simulateur de `nos-testkit` (gNMI ou NETCONF) : niveau `community` au mieux.
    TestkitSimulator(DeviceAccess),
    /// Image constructeur virtualisée : niveau `simulator` au mieux.
    ImageBuilder {
        /// Image et version (texte libre : `eos:4.30`).
        image: String,
        /// Accès.
        access: DeviceAccess,
    },
    /// Matériel physique : `certifie` proposé, bloqué sans signature humaine.
    RealHardware {
        /// Référence du matériel (numéro d'inventaire, pas de numéro de série secret).
        reference: String,
        /// Accès.
        access: DeviceAccess,
    },
}

impl VerificationTarget {
    /// Nature de la cible.
    pub fn nature(&self) -> TargetNature {
        match self {
            VerificationTarget::TestkitSimulator(_) => TargetNature::TestkitSimulator,
            VerificationTarget::ImageBuilder { .. } => TargetNature::ImageBuilder,
            VerificationTarget::RealHardware { .. } => TargetNature::RealHardware,
        }
    }

    /// Accès à l'équipement.
    pub fn access(&self) -> &DeviceAccess {
        match self {
            VerificationTarget::TestkitSimulator(access) => access,
            VerificationTarget::ImageBuilder { access, .. } => access,
            VerificationTarget::RealHardware { access, .. } => access,
        }
    }
}

/// Chemin d'un dossier de profil (`profiles/<name>/`).
///
/// ```
/// use std::path::Path;
/// use nos_testkit::conformance::ProfilePath;
/// let p = ProfilePath::new(Path::new("profils/arista-eos"));
/// assert_eq!(p.folder_name(), "arista-eos");
/// assert!(p.profile_file().ends_with("profil.yaml"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePath(PathBuf);

impl ProfilePath {
    /// Enveloppe un chemin (rien n'est lu).
    pub fn new(folder: &Path) -> ProfilePath {
        ProfilePath(folder.to_path_buf())
    }

    /// Le dossier du profil.
    pub fn folder(&self) -> &Path {
        &self.0
    }

    /// `<folder>/profile.yaml`.
    pub fn profile_file(&self) -> PathBuf {
        self.0.join("profil.yaml")
    }

    /// Nom du dossier (dernier élément du chemin), `""` si le chemin n'en a pas.
    pub fn folder_name(&self) -> String {
        self.0
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// Options d'un audit.
///
/// ```
/// use nos_testkit::conformance::OptionsAudit;
/// let o = OptionsAudit::by_default();
/// assert!(o.checks.is_none());
/// assert!(!o.stop_at_first_failure);
/// ```
#[derive(Debug, Clone)]
pub struct OptionsAudit {
    /// Contrôles à exécuter (`None` : les 14). Les autres sont absents du rapport : l'audit est
    /// **partiel**, il n'écrit rien au registre (un audit partiel ne prouve rien).
    pub checks: Option<Vec<KitControl>>,
    /// Délai maximal d'un contrôle. Défaut : 60 s.
    pub control_timeout: Duration,
    /// Délai que `KIT-12` laisse à une cible muette avant de conclure à la panne. Défaut : 3 s.
    pub silent_timeout: Duration,
    /// Horodatage imposé (RFC 3339, UTC), pour un rapport reproductible. `None` : l'horloge.
    pub timestamp: Option<String>,
    /// Valeurs secrètes connues (mots de passe et jetons) : elles sont **recherchées et masquées**
    /// dans tout ce que le kit écrit (`KIT-02` les cherche dans le profil).
    pub secrets_known: Vec<SecretGnmi>,
    /// S'arrête après le premier contrôle obligatoire qui échoue (les suivants sont absents).
    pub stop_at_first_failure: bool,
}

impl OptionsAudit {
    /// Options par défaut : 14 contrôles, 60 s, muet 3 s, horloge, aucun secret connu.
    pub fn by_default() -> OptionsAudit {
        OptionsAudit {
            checks: None,
            control_timeout: Duration::from_secs(60),
            silent_timeout: Duration::from_secs(3),
            timestamp: None,
            secrets_known: Vec::new(),
            stop_at_first_failure: false,
        }
    }

    /// Contrôle les options : tout secret connu doit faire **au moins 6 octets** ;
    /// `control_timeout` et `silent_timeout` non nuls ;
    /// `timestamp` au format RFC 3339 UTC s'il est donné. Erreur :
    /// [`TestkitError::Configuration`] (sans citer le secret). `audit` l'appelle d'abord.
    pub fn verify(&self) -> Result<(), TestkitError> {
        if self.control_timeout.is_zero() || self.silent_timeout.is_zero() {
            return Err(TestkitError::Configuration {
                reason: "les délais de contrôle doivent être positifs".into(),
            });
        }
        if self.secrets_known.iter().any(|s| s.value().len() < 6) {
            return Err(TestkitError::Configuration {
                reason: "un secret connu doit contenir au moins six octets".into(),
            });
        }
        if let Some(date) = &self.timestamp
            && (!date.ends_with('Z') || date.len() < 20 || !date.contains('T'))
        {
            return Err(TestkitError::Configuration {
                reason: "l'horodatage doit être RFC 3339 en UTC".into(),
            });
        }
        if let Some(checks) = &self.checks {
            let mut seen_items = HashSet::new();
            if checks.iter().any(|c| !seen_items.insert(*c)) {
                return Err(TestkitError::Configuration {
                    reason: "la sélection contient un contrôle répété".into(),
                });
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Le profil, relu par le kit
// ---------------------------------------------------------------------------

/// Transport déclaré par un profil, tel que le kit le lit (sa propre lecture du YAML).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenTransport {
    /// `netconf`, `gnmi` ou `cli`.
    pub type_transport: String,
    /// Port, si déclaré.
    pub port: Option<u16>,
    /// gNMI : origine (`openconfig`, `native`...), si déclarée.
    pub origin: Option<String>,
    /// gNMI : modèles requis.
    pub required_models: Vec<String>,
    /// Chemins de lecture déclarés pour gNMI.
    pub read_paths: Vec<String>,
}

/// Ce que le kit retient d'un profil. Lecture **indépendante** de celle de `nos-connect` : un
/// désaccord entre les deux est un défaut à signaler, pas à cacher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenProfile {
    /// Nom du profil.
    pub name: String,
    /// Marque.
    pub brand: String,
    /// Transports par priorité (vide : NETCONF 830 implicite, comme en J1).
    pub transports: Vec<SeenTransport>,
    /// Niveau déclaré par le profil (`support_level`), s'il l'est.
    pub level_declared: Option<SupportLevel>,
    /// Source des modèles : `get-schema`, `repository-git`, `capabilities-gnmi`.
    pub source_models: Option<String>,
    /// Stratégie d'écriture (`candidate-commit`, `running-direct`, `set-gnmi`), si déclarée.
    pub write_strategy: Option<String>,
    /// Le profil déclare un commit confirmé (`KIT-09`).
    pub confirmed_commit: bool,
    /// Mode `with-defaults` déclaré (`defaults_mode`), s'il l'est (`KIT-11`).
    pub defaults_mode: Option<String>,
    /// Fonctions OpenConfig déclarées prises en charge (`KIT-13`).
    pub openconfig_functions: Vec<String>,
    /// Chemins relatifs des fragments (`conformance_kit.fragments`).
    pub fragments: Vec<String>,
}

impl SeenProfile {
    /// Lit `<folder>/profile.yaml` : champs inconnus refusés (comme le profil de J1), fichier
    /// ordinaire de 1 Mio au plus, pas de lien symbolique. Rend [`TestkitError::Profile`]. C'est
    /// l'objet de `KIT-01` : la lecture **est** la validation structurelle.
    pub fn read(profile: &ProfilePath) -> Result<SeenProfile, TestkitError> {
        let path = profile.profile_file();
        let meta = fs::symlink_metadata(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 1024 * 1024 {
            return Err(profile_error(
                &path,
                "fichier non ordinaire ou supérieur à 1 Mio",
            ));
        }
        let content = fs::read_to_string(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            name: String,
            brand: String,
            #[serde(default)]
            model: Option<String>,
            #[serde(default)]
            family: Option<String>,
            #[serde(default)]
            software_versions: Vec<String>,
            #[serde(default)]
            recognition: Vec<String>,
            #[serde(default)]
            acquire_lock: Option<bool>,
            #[serde(default)]
            validate_before_commit: Option<bool>,
            #[serde(default)]
            deletion: Option<String>,
            #[serde(default)]
            default_operation: Option<String>,
            #[serde(default)]
            read_filters: Vec<String>,
            #[serde(default)]
            support_level: Option<String>,
            #[serde(default)]
            transport: Option<RawTransport>,
            #[serde(default)]
            transports: Option<Vec<RawTransport>>,
            #[serde(default)]
            modules: Option<RawModules>,
            #[serde(default)]
            write_strategy: Option<RawStrategy>,
            #[serde(default)]
            target_datastore: Option<String>,
            #[serde(default)]
            defaults_mode: Option<String>,
            #[serde(default)]
            openconfig_functions: Vec<String>,
            #[serde(default)]
            openconfig: Option<BTreeMap<String, bool>>,
            #[serde(default)]
            conformance_kit: Option<RawKit>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawTransport {
            #[serde(rename = "type")]
            kind: String,
            #[serde(default)]
            port: Option<u16>,
            #[serde(default)]
            origin: Option<String>,
            #[serde(default)]
            required_models: Vec<String>,
            #[serde(default)]
            read_paths: Vec<String>,
            #[serde(default)]
            encoding: Option<String>,
            #[serde(default)]
            recognition: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawModules {
            source: String,
            #[serde(default)]
            departure: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[serde(untagged)]
        enum RawStrategy {
            Text(String),
            Map(MapStrategy),
        }
        #[derive(Deserialize)]
        struct MapStrategy {
            #[serde(rename = "type")]
            kind: String,
            #[serde(default)]
            confirmed_commit: Option<Value>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawKit {
            #[serde(default)]
            fragments: Vec<String>,
        }
        let raw: Raw =
            yaml_serde::from_str(&content).map_err(|e| profile_error(&path, e.to_string()))?;
        if raw.name != profile.folder_name() {
            return Err(profile_error(
                &path,
                "le nom déclaré doit correspondre au nom du dossier",
            ));
        }
        let _struct_fields = (
            &raw.model,
            &raw.family,
            &raw.software_versions,
            &raw.recognition,
            &raw.acquire_lock,
            &raw.validate_before_commit,
            &raw.deletion,
            &raw.default_operation,
            &raw.read_filters,
        );
        let level_declared = match raw.support_level.as_deref() {
            Some(t) => Some(
                SupportLevel::from_text(t)
                    .ok_or_else(|| profile_error(&path, "niveau_support inconnu"))?,
            ),
            None => None,
        };
        if raw.transport.is_some() && raw.transports.is_some() {
            return Err(profile_error(
                &path,
                "transport et transports ne peuvent pas coexister",
            ));
        }
        let transports_raw = raw
            .transports
            .unwrap_or_else(|| raw.transport.into_iter().collect());
        if transports_raw.is_empty() {
            return Err(profile_error(&path, "au moins un transport est requis"));
        }
        let mut transports = Vec::with_capacity(transports_raw.len());
        for t in transports_raw {
            let _recognition = &t.recognition;
            if !matches!(t.kind.as_str(), "netconf" | "gnmi" | "cli") {
                return Err(profile_error(&path, "type de transport inconnu"));
            }
            if t.kind == "gnmi"
                && (t.read_paths.is_empty()
                    || !matches!(t.encoding.as_deref(), Some("json_ietf" | "JSON_IETF")))
            {
                return Err(profile_error(
                    &path,
                    "transport gNMI sans chemins de lecture ou encodage JSON_IETF",
                ));
            }
            transports.push(SeenTransport {
                type_transport: t.kind,
                port: t.port,
                origin: t.origin,
                required_models: t.required_models,
                read_paths: t.read_paths,
            });
        }
        let source_models = raw.modules.as_ref().map(|m| m.source.clone());
        if let Some(m) = &raw.modules
            && m.departure.is_empty()
        {
            return Err(profile_error(&path, "modules.depart ne peut pas être vide"));
        }
        let (write_strategy, confirmed_commit) = match raw.write_strategy {
            Some(RawStrategy::Text(s)) => (Some(s), false),
            Some(RawStrategy::Map(s)) => (Some(s.kind), s.confirmed_commit.is_some()),
            None => (None, false),
        };
        if let Some(s) = &write_strategy {
            let t = transports
                .first()
                .map(|x| x.type_transport.as_str())
                .unwrap_or("");
            if (t == "gnmi") != (s == "set-gnmi") {
                return Err(profile_error(
                    &path,
                    "stratégie incohérente avec le transport",
                ));
            }
        }
        let mut functions = raw.openconfig_functions;
        if let Some(map) = raw.openconfig {
            functions.extend(map.into_iter().filter_map(|(k, v)| v.then_some(k)));
        }
        if let Some(ds) = raw.target_datastore.as_deref()
            && ds.is_empty()
        {
            return Err(profile_error(&path, "datastore_cible vide"));
        }
        let profile_seen = SeenProfile {
            name: raw.name,
            brand: raw.brand,
            transports,
            level_declared,
            source_models,
            write_strategy,
            confirmed_commit,
            defaults_mode: raw.defaults_mode,
            openconfig_functions: functions,
            fragments: raw.conformance_kit.map(|k| k.fragments).unwrap_or_default(),
        };
        for fragment in &profile_seen.fragments {
            FragmentKit::do_load(profile, fragment)
                .map_err(|_| profile_error(&path, "fragment déclaré absent ou invalide"))?;
        }
        Ok(profile_seen)
    }
}

/// Empreinte SHA-256 d'un profil : somme, dans l'ordre alphabétique des chemins relatifs (séparateur
/// `/`), de `path NUL length NUL bytes` pour chaque fichier **ordinaire** du dossier (liens
/// symboliques refusés, 256 fichiers et 1 Mio par fichier au plus). Octets lus tels quels (la fin de
/// ligne est fixée par `.gitattributes`). Le fichier `signature-certification.yaml`, s'il existe,
/// est **exclu** (il signe l'empreinte, il ne peut pas y entrer).
///
/// 64 chiffres hexadécimaux minuscules.
pub fn fingerprint_profile(profile: &ProfilePath) -> Result<String, TestkitError> {
    let mut files = Vec::new();
    collect_files(profile.folder(), profile.folder(), &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if files.len() > 256 {
        return Err(profile_error(profile.folder(), "plus de 256 fichiers"));
    }
    let mut hash = Sha256::new();
    for (rel, path) in files {
        if rel == "signature-certification.yaml" {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        if meta.len() > 1024 * 1024 {
            return Err(profile_error(&path, "fichier supérieur à 1 Mio"));
        }
        let data = fs::read(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        hash.update(rel.as_bytes());
        hash.update([0]);
        hash.update(data.len().to_string().as_bytes());
        hash.update([0]);
        hash.update(data);
    }
    Ok(hex(&hash.finalize()))
}

// ---------------------------------------------------------------------------
// Fragments de test
// ---------------------------------------------------------------------------

/// Une valeur à un chemin.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueToPath {
    /// Chemin absolu `[origin:]/a/b[k=v]` (mêmes règles que `ControlPath`). Pas de joker.
    pub path: String,
    /// Valeur en JSON de la RFC 7951 (feuille : valeur nue ; conteneur : objet ; liste : tableau).
    pub value: Value,
}

/// Opérations d'un fragment, dans l'ordre canonique `delete`, `replace`, `update`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OperationsFragment {
    /// Chemins à supprimer.
    pub deletions: Vec<String>,
    /// Remplacements.
    pub replacements: Vec<ValueToPath>,
    /// Mises à jour.
    pub updates: Vec<ValueToPath>,
}

/// Ce qu'une lecture doit trouver à un chemin après l'application d'un fragment.
#[derive(Debug, Clone, PartialEq)]
pub enum ExpectedValue {
    /// Le chemin existe avec cette valeur.
    Present(Value),
    /// Le chemin n'existe pas.
    Absent,
}

/// Un attendu : chemin et valeur.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpectedFragment {
    /// Chemin absolu.
    pub path: String,
    /// Valeur attendue.
    pub value: ExpectedValue,
}

/// Fragment de test de configuration (`conformance_kit.fragments` d'un profil).
///
/// Format YAML, version 1 (champs inconnus refusés ; 1 Mio et 1 000 opérations au plus ; aucun
/// champ nommé `password`, `secret`, `private_key` ou `token`) :
///
/// ```yaml
/// format: 1
/// nom: interface-mtu
/// description: "Règle le MTU d'une interface puis la supprime."
/// origine: openconfig            # facultatif ; défaut : origine du transport gNMI du profil
/// espaces_de_noms: {}            # facultatif ; préfixe -> URI, pour les profils NETCONF
/// appliquer:
///   mises_a_jour:
///     - chemin: "/interfaces/interface[name=Ethernet1]/config"
///       valeur: { name: Ethernet1, mtu: 9000 }
/// attendu:
///   - chemin: "/interfaces/interface[name=Ethernet1]/config/mtu"
///     valeur: 9000
///   - chemin: "/interfaces/interface[name=Ethernet9]"
///     absent: true
/// retour_a_vide:                 # facultatif ; absent : KIT-07 non applicable (donnée absente)
///   suppressions: ["/interfaces/interface[name=Ethernet1]"]
/// invalide:                      # facultatif ; absent : KIT-08 non applicable (donnée absente)
///   mises_a_jour:
///     - chemin: "/interfaces/interface[name=Ethernet1]/config/mtu"
///       valeur: "pas-un-entier"
/// ```
///
/// Les fields d'item opération (`deletions`, `replacements`, `updates`) sont facultatifs.
/// One expected listener `value:` **or** `absent: true`, never les two.
#[derive(Debug, Clone, PartialEq)]
pub struct FragmentKit {
    /// Nom du fragment.
    pub name: String,
    /// Description libre.
    pub description: Option<String>,
    /// Origine gNMI des chemins.
    pub origin: Option<String>,
    /// Espaces de noms (NETCONF) : préfixe vers URI.
    pub namespaces: BTreeMap<String, String>,
    /// Opérations à appliquer en **une** transaction.
    pub apply: OperationsFragment,
    /// Ce que la lecture doit montrer ensuite.
    pub expected: Vec<ExpectedFragment>,
    /// Opérations qui ramènent l'équipement à l'état d'avant `apply`.
    pub return_to_empty: Option<OperationsFragment>,
    /// Opérations que la cible doit **refuser** (ajoutées après `apply` dans une même
    /// transaction par `KIT-08`).
    pub invalid: Option<OperationsFragment>,
    /// Chemin relatif du fichier, pour les messages.
    pub file: String,
}

impl FragmentKit {
    /// Lit un fragment du dossier du profil : le chemin `relative` est **canonicalisé** et refusé
    /// s'il sort du dossier du profil (lien symbolique, jonction), s'il est absent ou non ordinaire.
    /// Erreur : [`TestkitError::Fragment`].
    pub fn do_load(profile: &ProfilePath, relative: &str) -> Result<FragmentKit, TestkitError> {
        let rel = Path::new(relative);
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(fragment_error(relative, "chemin relatif invalide"));
        }
        let path = profile.folder().join(rel);
        let canonical_base = fs::canonicalize(profile.folder())
            .map_err(|e| fragment_error(relative, e.to_string()))?;
        let canonical = fs::canonicalize(&path).map_err(|e| fragment_error(relative, e.to_string()))?;
        let meta =
            fs::symlink_metadata(&path).map_err(|e| fragment_error(relative, e.to_string()))?;
        if !canonical.starts_with(&canonical_base)
            || meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > 1024 * 1024
        {
            return Err(fragment_error(
                relative,
                "fichier absent, non ordinaire, trop grand ou hors du profil",
            ));
        }
        let text =
            fs::read_to_string(path).map_err(|e| fragment_error(relative, e.to_string()))?;
        Self::from_yaml(&text, relative)
    }

    /// Analyse le texte YAML d'un fragment (pour les tests : pas de fichier). `file` ne sert
    /// qu'aux messages d'erreur.
    pub fn from_yaml(text: &str, file: &str) -> Result<FragmentKit, TestkitError> {
        parse_fragment(text, file)
    }
}

// ---------------------------------------------------------------------------
// Plan affiché, requêtes reçues, comparaison (KIT-06)
// ---------------------------------------------------------------------------

/// Genre d'une opération d'un plan affiché.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisplayedKind {
    /// `delete`.
    Deletion,
    /// `replace`.
    Replacement,
    /// `update`.
    Update,
}

/// Valeur d'une opération affichée.
#[derive(Debug, Clone, PartialEq)]
pub enum DisplayedValue {
    /// JSON lisible.
    Json(Value),
    /// Valeur masquée par le serveur (`***`). Elle **ne passe jamais sans comparaison** : le plan
    /// ne la montre pas, donc `plan_equal_request` la compare **à la valeur du fragment** et la
    /// requête reçue doit porter cette même valeur ; sans fragment pour la contrôler, le
    /// verdict est `Failed`.
    Masked,
}

/// Une opération du plan affiché par le serveur.
#[derive(Debug, Clone, PartialEq)]
pub struct DisplayedOperation {
    /// Genre.
    pub kind: DisplayedKind,
    /// Chemin absolu, **analysé** : la comparaison est **structurelle**
    /// (`ControlPath::equivalent` : éléments et clés ; origine absente, vide ou `native`
    /// équivalentes), jamais sur le texte.
    pub path: ControlPath,
    /// Valeur (`None` pour une suppression).
    pub value: Option<DisplayedValue>,
}

/// Plan que le serveur **affiche** avant d'écrire (`dry-run`).
///
/// Pour gNMI, une ligne par opération : `delete <path>`, `replace <path> <JSON>`,
/// `update <path> <JSON>`, dans l'ordre d'envoi. Pour NETCONF : la charge XML `edit-config`
/// (`xml`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DisplayedPlan {
    /// Opérations (gNMI).
    pub operations: Vec<DisplayedOperation>,
    /// Charge XML d'`edit-config` (NETCONF).
    pub xml: Option<String>,
}

impl DisplayedPlan {
    /// Analyse le texte d'un plan gNMI (une ligne par opération ; chemins analysés par
    /// `ControlPath::parse`). Ligne inconnue : erreur [`TestkitError::Protocol`] ; ne
    /// panique jamais.
    pub fn from_gnmi_text(text: &str) -> Result<DisplayedPlan, TestkitError> {
        let mut operations = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut it = line.splitn(3, ' ');
            let (kind, path) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            let kind = match kind {
                "delete" => DisplayedKind::Deletion,
                "replace" => DisplayedKind::Replacement,
                "update" => DisplayedKind::Update,
                _ => return Err(protocole("genre de ligne inconnu")),
            };
            let value = if kind == DisplayedKind::Deletion {
                None
            } else {
                let raw = it
                    .next()
                    .ok_or_else(|| protocole("valeur absente du plan"))?;
                Some(DisplayedValue::Json(serde_json::from_str(raw).map_err(
                    |_| protocole("valeur JSON invalide dans le plan"),
                )?))
            };
            operations.push(DisplayedOperation {
                kind,
                path: parse_local_path(path)?,
                value,
            });
        }
        Ok(DisplayedPlan {
            operations,
            xml: None,
        })
    }
}

/// Ce que l'équipement a vraiment reçu, quand on peut l'observer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestSource {
    /// Journal du simulateur gNMI du testkit : octets protobuf exacts.
    Gnmi(Vec<CapturedGnmiRequest>),
    /// Journal du simulateur NETCONF du testkit.
    Netconf(Vec<LogMessage>),
}

/// Compare un plan gNMI affiché à la requête `Set` reçue **et** aux opérations du fragment
/// (`BRIEF-SIG-1`) : mêmes opérations, **même ordre** (`delete`, `replace`, `update`), mêmes chemins
/// (comparaison structurelle), mêmes valeurs **en JSON décodé** (l'ordre des clés d'objet ne
/// compte pas, celui des éléments d'un tableau compte). Une valeur `Masked` est comparée à celle du
/// fragment (et la requête doit l'égaler) ; elle ne passe jamais sans comparaison. Rend
/// `Err(diagnostic)` au premier écart, avec le rang de l'opération, son genre et son chemin,
/// **sans valeur**.
///
/// ```no_run
/// # fn f(plan: &nos_testkit::conformance::DisplayedPlan, received: &nos_testkit::sim_gnmi::SetRequest,
/// #      fragment: &nos_testkit::conformance::OperationsFragment) {
/// if let Err(diagnostic) = nos_testkit::conformance::plan_equal_request(plan, received, fragment, None) {
///     eprintln!("{diagnostic}");
/// }
/// # }
/// ```
pub fn plan_equal_request(
    plan: &DisplayedPlan,
    received: &SetRequest,
    fragment: &OperationsFragment,
    origin_default: Option<&str>,
) -> Result<(), String> {
    let expected = ops_requested(fragment, origin_default).map_err(|e| e.to_string())?;
    let received_ops = request_to_ops(received);
    if expected != received_ops {
        let mismatch = expected
            .iter()
            .zip(&received_ops)
            .position(|(a, b)| a != b)
            .or_else(|| Some(expected.len().min(received_ops.len())));
        if let Some(i) = mismatch
            && let Some((_, path, _)) = received_ops.get(i).or_else(|| expected.get(i))
        {
            return Err(format!(
                "opération {} : requête différente au chemin {}",
                i + 1,
                path
            ));
        }
        return Err("la requête reçue diffère du fragment".into());
    }
    if plan.operations.len() != received_ops.len() {
        return Err("le plan et la requête n'ont pas le même nombre d'opérations".into());
    }
    for (i, ((kind, path, value), displayed)) in received_ops.iter().zip(&plan.operations).enumerate()
    {
        if kind != &displayed.kind || !path.equivalent(&displayed.path) {
            return Err(format!("opération {} : genre ou chemin différent", i + 1));
        }
        let displayed_value = match (&displayed.value, value) {
            (None, None) => true,
            (Some(DisplayedValue::Json(v)), Some(expected)) => v == expected,
            (Some(DisplayedValue::Masked), Some(_)) => true,
            _ => false,
        };
        if !displayed_value {
            return Err(format!(
                "opération {} : valeur différente au chemin {}",
                i + 1,
                path
            ));
        }
    }
    Ok(())
}

/// Compare la requête `Set` reçue aux opérations du **fragment** (sans passer par le plan) : un
/// serveur dont le plan affiché et la requête envoyée sont faux **de la même façon** est ainsi
/// vu. Mêmes règles de comparaison que `plan_equal_request`. Les chemins du fragment sont absolus :
/// l'origine du fragment (à défaut `origin_default`) est ajoutée à ceux qui n'en ont pas.
pub fn request_equal_fragment(
    received: &SetRequest,
    fragment: &OperationsFragment,
    origin_default: Option<&str>,
) -> Result<(), String> {
    if ops_requested(fragment, origin_default).map_err(|e| e.to_string())? == request_to_ops(received) {
        Ok(())
    } else {
        Err("la requête reçue diffère des opérations du fragment".into())
    }
}

/// Forme canonique d'un document XML pour comparer deux `edit-config` : espaces entre balises
/// retirés, attributs triés, espaces de noms résolus. Rend [`TestkitError::Protocol`] si le XML
/// est mal formé.
pub fn canonical_xml(xml: &str) -> Result<String, TestkitError> {
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut writer = quick_xml::Writer::new(Vec::new());
    let mut names: Vec<String> = Vec::new();
    let mut spaces: Vec<BTreeMap<String, String>> = Vec::new();
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Eof) => {
                if !names.is_empty() {
                    return Err(protocole("balise XML non refermée"));
                }
                break;
            }
            Ok(quick_xml::events::Event::Start(e)) => {
                let attrs = e
                    .attributes()
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| protocole("attribut XML invalide"))?;
                let mut ns = spaces.last().cloned().unwrap_or_default();
                for a in &attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        let path_prefix = k.strip_prefix("xmlns:").unwrap_or("");
                        ns.insert(path_prefix.to_string(), a.value.as_ref().to_string());
                    }
                }
                let name = extended_xml_name(e.name().as_ref(), &ns, false)?;
                names.push(name.clone());
                spaces.push(ns.clone());
                let mut attrs_extended = Vec::new();
                for a in attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        continue;
                    }
                    attrs_extended.push((
                        extended_xml_name(a.key.as_ref(), &ns, true)?,
                        a.value.into_owned(),
                    ));
                }
                attrs_extended.sort_by(|a, b| a.0.cmp(&b.0));
                let mut start = quick_xml::events::BytesStart::new(name);
                for (k, v) in attrs_extended {
                    start.push_attribute((k.as_str(), v.as_str()));
                }
                writer
                    .write_event(quick_xml::events::Event::Start(start))
                    .map_err(|_| protocole("écriture XML impossible"))?;
            }
            Ok(quick_xml::events::Event::End(e)) => {
                let name = extended_xml_name(
                    e.name().as_ref(),
                    spaces
                        .last()
                        .ok_or_else(|| protocole("fermeture XML inattendue"))?,
                    false,
                )?;
                if names.pop().as_deref() != Some(name.as_str()) {
                    return Err(protocole("balises XML non correspondantes"));
                }
                spaces.pop();
                writer
                    .write_event(quick_xml::events::Event::End(
                        quick_xml::events::BytesEnd::new(name),
                    ))
                    .map_err(|_| protocole("écriture XML impossible"))?;
            }
            Ok(quick_xml::events::Event::Empty(e)) => {
                let attrs = e
                    .attributes()
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| protocole("attribut XML invalide"))?;
                let mut ns = spaces.last().cloned().unwrap_or_default();
                for a in &attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        let path_prefix = k.strip_prefix("xmlns:").unwrap_or("");
                        ns.insert(path_prefix.to_string(), a.value.as_ref().to_string());
                    }
                }
                let name = extended_xml_name(e.name().as_ref(), &ns, false)?;
                let mut attrs_extended = Vec::new();
                for a in attrs {
                    let k = a.key.as_ref();
                    if k != "xmlns" && !k.starts_with("xmlns:") {
                        attrs_extended.push((
                            extended_xml_name(a.key.as_ref(), &ns, true)?,
                            a.value.into_owned(),
                        ));
                    }
                }
                attrs_extended.sort_by(|a, b| a.0.cmp(&b.0));
                let mut empty = quick_xml::events::BytesStart::new(name);
                for (k, v) in attrs_extended {
                    empty.push_attribute((k.as_str(), v.as_str()));
                }
                writer
                    .write_event(quick_xml::events::Event::Empty(empty))
                    .map_err(|_| protocole("écriture XML impossible"))?;
            }
            Ok(event) => writer
                .write_event(event)
                .map_err(|_| protocole("écriture XML impossible"))?,
            Err(_) => return Err(protocole("document XML mal formé")),
        }
    }
    String::from_utf8(writer.into_inner()).map_err(|_| protocole("XML non UTF-8"))
}

fn extended_xml_name(
    name: &str,
    spaces: &BTreeMap<String, String>,
    attribute: bool,
) -> Result<String, TestkitError> {
    let (path_prefix, local) = name.split_once(':').unwrap_or(("", name));
    let uri = if path_prefix.is_empty() && attribute {
        None
    } else {
        spaces.get(path_prefix).map(String::as_str)
    };
    match (path_prefix.is_empty(), uri) {
        (false, None) => Err(protocole("préfixe XML non déclaré")),
        (_, Some(uri)) if !uri.is_empty() => Ok(format!("{{{uri}}}{local}")),
        _ => Ok(local.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Accès au serveur (RESTCONF) et à l'équipement (boîte noire)
// ---------------------------------------------------------------------------

/// Résultat d'une application demandée au serveur.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplicationResult {
    /// Plan que le serveur a affiché pour cette écriture.
    pub plan: DisplayedPlan,
    /// Vrai si le serveur annonce un succès.
    pub success: bool,
    /// Message du serveur (borné, masqué).
    pub message: String,
}

/// État de synchronisation d'un équipement vu par le serveur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    /// La copie du serveur est égale à l'équipement.
    InSync,
    /// Écarts détectés (chemins, sans valeur).
    OutOfSync {
        /// Chemins en écart.
        drifts: Vec<String>,
    },
}

/// Pilote de `nos-server` **par RESTCONF seulement** (jamais par appel de code). Trait objet-sûr :
/// les tests de WP515T le remplacent par un faux serveur qui affiche un plan faux, perd une
/// écriture, envoie deux `Set` ou ne répond plus.
///
/// Le mapping exact des URL RESTCONF (inventaire, plan, application, comparaison) est une question
/// ouverte du contrat (WP502, question 1) : il est caché derrière ce trait, **dans
/// `RestconfDriver`**, et fixé par WP515.
pub trait ServerDriver: Send + Sync {
    /// Variable d'environnement du jeton RESTCONF, si le pilote l'utilise.
    fn variable_token(&self) -> Option<&str> {
        None
    }
    /// Synchronise la copie du serveur depuis l'équipement.
    fn sync_from<'a>(&'a self, device: &'a str) -> FutureKit<'a, ()>;
    /// Demande le plan **sans rien envoyer à l'équipement** : le kit vérifie qu'**aucun** `Set` n'a
    /// été reçu pendant cet appel (`KIT-06`).
    fn display_plan<'a>(
        &'a self,
        device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, DisplayedPlan>;
    /// Applique un jeu d'opérations en une transaction : **exactement un** `Set` doit arriver à
    /// l'équipement (`KIT-06`).
    fn apply<'a>(
        &'a self,
        device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, ApplicationResult>;
    /// Lit la configuration de l'équipement vue par le serveur (JSON RFC 7951).
    fn read_config<'a>(&'a self, device: &'a str) -> FutureKit<'a, Value>;
    /// Compare la copie du serveur à l'équipement.
    fn verify_sync<'a>(&'a self, device: &'a str) -> FutureKit<'a, SyncState>;
    /// Vrai si le serveur répond (utilisé par `KIT-12` pendant que la cible est muette).
    fn available<'a>(&'a self) -> FutureKit<'a, bool>;
}

/// Capacités observées sur l'équipement, en texte (gNMI : `model:version`, `encoding:JSON_IETF` ;
/// NETCONF : URN de capacité).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObservedCapabilities {
    /// Capacités, triées.
    pub capabilities: Vec<String>,
    /// Modes `with-defaults` annoncés par la cible (`report-all`, `trim`, `explicit`,
    /// `report-all-tagged`) ; vide pour gNMI.
    pub default_modes: Vec<String>,
}

/// Un module de schéma observé sur l'équipement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedModule {
    /// Nom du module.
    pub name: String,
    /// Révision ou version, si l'équipement la donne.
    pub revision: Option<String>,
}

/// Schéma observé sur l'équipement (`KIT-04`) : NETCONF `get-schema` et YANG library, gNMI
/// `Capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObservedSchema {
    /// Modules, triés par nom.
    pub modules: Vec<ObservedModule>,
}

/// Résultat d'un essai de commit confirmé (`KIT-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmedCommitResult {
    /// La cible annonce `:confirmed-commit`.
    pub announcement: bool,
    /// Le commit confirmé, **non confirmé**, a été défait seul dans le délai (config relue égale à
    /// celle d'avant). Faux si `announcement` est faux (rien n'a alors été écrit).
    pub undone_only: bool,
}

/// Accès direct à l'équipement, en boîte noire. Un faux de WP515T implémente ce trait pour
/// fabriquer chaque défaut : schéma incomplet (`KIT-04`), commit confirmé annoncé mais pas défait
/// (`KIT-09`), mode `with-defaults` faux (`KIT-11`), cible muette (`KIT-12`).
pub trait DeviceProbe: Send + Sync {
    /// Nature de la cible **imposée par la sonde** (pas par l'appelant) : `GnmiProbe::simulator`
    /// rend `TestkitSimulator`. `audit` refuse (`Configuration`) une `VerificationTarget` dont la
    /// nature diffère : on ne peut pas faire passer un simulateur pour une image.
    fn nature(&self) -> TargetNature;
    /// Négocie TLS ou SSH puis lit les capacités (`KIT-03`). Le certificat ou la clé d'hôte sont
    /// **toujours** vérifiés.
    fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities>;
    /// Lit la configuration aux chemins donnés (JSON RFC 7951 ; chemins vides : toute la
    /// configuration).
    fn read<'a>(&'a self, paths: &'a [String]) -> FutureKit<'a, Value>;
    /// Lit le schéma que l'équipement sert (`KIT-04`).
    fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema>;
    /// Lit toute la configuration avec un mode `with-defaults` (`KIT-11`) : `report-all`, `trim`,
    /// `explicit`, `report-all-tagged`. gNMI : refuse (`Configuration`).
    fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value>;
    /// Essaie un commit confirmé d'un changement inoffensif avec ce délai (secondes), ne le confirme
    /// pas, attend le délai plus une marge et relit (`KIT-09`). Cible sans `:confirmed-commit` :
    /// n'écrit rien et rend `announcement: false`.
    fn confirmed_commit<'a>(&'a self, timeout_s: u32) -> FutureKit<'a, ConfirmedCommitResult>;
    /// Diagnostic auxiliaire du dernier essai KIT-09, s'il a dû restaurer manuellement la cible.
    fn diagnostic_commit_confirmed(&self) -> Option<String> {
        None
    }
    /// Variante qui permet aux sondes NETCONF de prendre le chemin et l'espace de noms depuis le
    /// profil. Les sondes de test gardent leur implémentation historique par défaut.
    fn commit_confirmed_profile<'a>(
        &'a self,
        timeout_s: u32,
        _profile: &'a ProfilePath,
    ) -> FutureKit<'a, ConfirmedCommitResult> {
        self.confirmed_commit(timeout_s)
    }
    /// Requêtes que l'équipement a reçues, si on peut les observer (`None` : image ou matériel qui
    /// ne les montre pas ; `KIT-06` se rabat sur l'effet, `ProofLevel::RereadEffect`). Le kit
    /// l'appelle **avant** et **après** chaque appel au serveur et compare les journaux ; un
    /// journal **vide** là où une requête est attendue est un échec.
    fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>>;
    /// Change une valeur **hors bande** par un `Set` (gNMI) ou un `edit-config` (NETCONF)
    /// envoyé **directement par la sonde à l'équipement**, sans passer par `nos-server` : c'est
    /// ce qui rend `KIT-10` possible sur une vraie image ou un vrai matériel.
    fn modify_out_of_band<'a>(&'a self, path: &'a str, value: &'a Value) -> FutureKit<'a, ()>;
    /// Rend la cible **muette** (`true`) ou la rétablit (`false`) pour `KIT-12`. Simulateur du
    /// testkit : panne `Silent`. Image ou matériel : le [`TcpRelay`] du testkit (la connexion reste
    /// ouverte, plus aucun octet ne passe). Sans relais ni simulateur : `Configuration`, et
    /// `KIT-12` est `NotApplicable(UnsuitableTarget)`.
    fn render_silent<'a>(&'a self, silent: bool) -> FutureKit<'a, ()>;
}

/// Petit relais TCP du testkit, posé **entre `nos-server` et l'équipement** pour rendre une vraie
/// cible muette (`KIT-12`) sans toucher à l'équipement. Il copie les octets dans les deux sens sans
/// les lire : TLS et SSH restent de bout en bout (rien n'est déchiffré). Écoute **sur loopback
/// seulement** ; l'inventaire du serveur doit pointer sur son adresse pour que le contrôle ait un
/// sens, **mais garder le nom TLS de l'équipement** ([`DeviceAccess::tls_name`]) pour le SNI et
/// la vérification du certificat : sinon une vraie image échouerait à tort. Avec la vérification par
/// empreinte, ni nom ni adresse n'entrent en jeu.
pub struct TcpRelay {
    address: std::net::SocketAddr,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl TcpRelay {
    /// Démarre un relais vers `target` sur un port libre de loopback.
    pub async fn start(target: std::net::SocketAddr) -> Result<TcpRelay, TestkitError> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| TestkitError::Configuration {
                reason: format!("écoute relais impossible : {e}"),
            })?;
        let address = listener
            .local_addr()
            .map_err(|e| TestkitError::Configuration {
                reason: format!("adresse relais impossible : {e}"),
            })?;
        let silent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let state = silent.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted_flag = listener.accept() => {
                        let Ok((client, _)) = accepted_flag else { break };
                        let Ok(Ok(target)) = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(target)).await else { continue };
                        let silent = state.clone();
                        connections.spawn(async move { relay_connection(client, target, silent).await; });
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(TcpRelay {
            address,
            silent,
            task,
        })
    }

    /// Adresse d'écoute du relais.
    pub fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    /// `true` : plus aucun octet ne passe, les connexions restent ouvertes (mutisme). `false` : le
    /// trafic reprend.
    pub fn render_silent(&self, silent: bool) {
        self.silent.store(silent, std::sync::atomic::Ordering::SeqCst);
    }

    /// Coupe toutes les connexions en cours (sans fermeture propre).
    pub fn do_cut(&self) {
        self.task.abort();
    }

    /// Arrête le relais.
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

async fn relay_connection(
    client: tokio::net::TcpStream,
    target: tokio::net::TcpStream,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let (client_lire, client_ecrire) = client.into_split();
    let (cible_lire, cible_ecrire) = target.into_split();
    let to_target = pump_bytes(client_lire, cible_ecrire, silent.clone());
    let to_client = pump_bytes(cible_lire, client_ecrire, silent);
    let _ = tokio::join!(to_target, to_client);
}

async fn pump_bytes<R, W>(
    mut read: R,
    mut write: W,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let n = match read.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if !silent.load(std::sync::atomic::Ordering::SeqCst)
            && (write.write_all(&buffer[..n]).await.is_err() || write.flush().await.is_err())
        {
            break;
        }
    }
    let _ = write.shutdown().await;
}

/// Pilote RESTCONF de `nos-server` (réalisation de [`ServerDriver`]).
pub struct RestconfDriver {
    url_base: String,
    variable_token: String,
}

impl RestconfDriver {
    /// Prépare un pilote. `url_base` : `https://hôte:port` ; `http://` est **refusé** à l'usage
    /// (`BRIEF-SEC-1`). L'autorité de confiance et les identifiants viennent de l'environnement :
    /// `variable_token` est le **nom** de la variable qui porte le jeton ou le mot de passe.
    pub fn new(url_base: &str, pem_authority: &str, variable_token: &str) -> RestconfDriver {
        let _ = pem_authority;
        RestconfDriver {
            url_base: url_base.to_string(),
            variable_token: variable_token.to_string(),
        }
    }

    /// L'URL de base donnée.
    pub fn url_base(&self) -> &str {
        &self.url_base
    }

    /// Nom de variable d'environnement qui porte le jeton Restconf.
    pub fn variable_token(&self) -> &str {
        &self.variable_token
    }
}

impl ServerDriver for RestconfDriver {
    fn variable_token(&self) -> Option<&str> {
        (!self.variable_token.is_empty()).then_some(self.variable_token.as_str())
    }
    fn sync_from<'a>(&'a self, device: &'a str) -> FutureKit<'a, ()> {
        let _ = device;
        Box::pin(async {
            Err(TestkitError::Transport {
                reason: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn display_plan<'a>(
        &'a self,
        device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, DisplayedPlan> {
        let _ = (device, operations, origin);
        Box::pin(async {
            Err(TestkitError::Transport {
                reason: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn apply<'a>(
        &'a self,
        device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, ApplicationResult> {
        let _ = (device, operations, origin);
        Box::pin(async {
            Err(TestkitError::Transport {
                reason: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn read_config<'a>(&'a self, device: &'a str) -> FutureKit<'a, Value> {
        let _ = device;
        Box::pin(async {
            Err(TestkitError::Transport {
                reason: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn verify_sync<'a>(&'a self, device: &'a str) -> FutureKit<'a, SyncState> {
        let _ = device;
        Box::pin(async {
            Err(TestkitError::Transport {
                reason: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn available<'a>(&'a self) -> FutureKit<'a, bool> {
        Box::pin(async { Ok(false) })
    }
}

/// Refuse `TestkitSimulator` pour une sonde externe : seule une sonde de simulateur le porte.
fn verify_external_nature(nature: TargetNature) -> Result<(), TestkitError> {
    match nature {
        TargetNature::ImageBuilder | TargetNature::RealHardware => Ok(()),
        TargetNature::TestkitSimulator => Err(TestkitError::Configuration {
            reason: "une sonde externe vise une image ou un materiel ; un simulateur passe par SondeGnmi::simulateur".to_string(),
        }),
    }
}

/// Sonde gNMI (sur `GnmiControlClient`). Pour un simulateur du testkit, la sonde sait lire son
/// journal, le rendre muet et écrire hors bande ; pour une image ou un matériel, elle écrit hors
/// bande par un `Set` direct et rend muet par un [`TcpRelay`].
pub struct GnmiProbe {
    access: DeviceAccess,
    nature: TargetNature,
    simulator: Option<std::sync::Arc<crate::sim_gnmi::GnmiSimulatorHandle>>,
    relay: Option<std::sync::Arc<TcpRelay>>,
}

impl GnmiProbe {
    /// Sonde vers une image constructeur ou un matériel. `nature` doit être `ImageBuilder` ou
    /// `RealHardware` ; `TestkitSimulator` est **refusé ici** ([`TestkitError::Configuration`]) :
    /// un simulateur passe par [`GnmiProbe::simulator`]. Pas de journal des requêtes
    /// (`requests_received` rend `None`). `relay` : le relais posé devant l'équipement, s'il y en a
    /// un (`KIT-12`).
    pub fn external(
        access: DeviceAccess,
        nature: TargetNature,
        relay: Option<std::sync::Arc<TcpRelay>>,
    ) -> Result<GnmiProbe, TestkitError> {
        verify_external_nature(nature)?;
        Ok(GnmiProbe {
            access,
            nature,
            simulator: None,
            relay,
        })
    }

    /// Sonde vers un simulateur du testkit en processus : nature `TestkitSimulator` (fixée ici, non
    /// modifiable), journal des requêtes, mutisme et écriture hors bande par l'interface du
    /// simulateur.
    pub fn simulator(
        access: DeviceAccess,
        simulator: std::sync::Arc<crate::sim_gnmi::GnmiSimulatorHandle>,
    ) -> GnmiProbe {
        GnmiProbe {
            access,
            nature: TargetNature::TestkitSimulator,
            simulator: Some(simulator),
            relay: None,
        }
    }

    /// L'accès utilisé.
    pub fn access(&self) -> &DeviceAccess {
        &self.access
    }
}

impl DeviceProbe for GnmiProbe {
    fn nature(&self) -> TargetNature {
        self.nature
    }
    fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
        Box::pin(async move {
            let client = connect_gnmi(&self.access, self.simulator.as_deref()).await?;
            let caps = client.capabilities().await?;
            let mut capabilities = Vec::new();
            if caps
                .encodings
                .contains(&crate::sim_gnmi::ControlEncoding::JsonIetf)
            {
                capabilities.push("encodage:JSON_IETF".to_string());
            }
            capabilities.extend(caps.models.into_iter().map(|m| m.name));
            capabilities.sort();
            capabilities.dedup();
            Ok(ObservedCapabilities {
                capabilities,
                default_modes: Vec::new(),
            })
        })
    }
    fn read<'a>(&'a self, paths: &'a [String]) -> FutureKit<'a, Value> {
        Box::pin(async move {
            let client = connect_gnmi(&self.access, self.simulator.as_deref()).await?;
            let effective_paths = if paths.is_empty() {
                &self.access.read_paths
            } else {
                paths
            };
            if effective_paths.is_empty() {
                return Err(TestkitError::Configuration {
                    reason: "le profil gNMI ne déclare aucun chemin de lecture".into(),
                });
            }
            let paths = effective_paths
                .iter()
                .map(|p| parse_local_path(p))
                .collect::<Result<Vec<_>, _>>()?;
            let response = client
                .read(&crate::sim_gnmi::GetRequest {
                    paths: paths,
                    data_type: crate::sim_gnmi::ControlDataType::All,
                    encoding: crate::sim_gnmi::ControlEncoding::JsonIetf,
                    ..Default::default()
                })
                .await?;
            let mut outcome = serde_json::Map::new();
            for notification in response.notifications {
                for update in notification.updates {
                    let key = update.path.to_string();
                    let value = update.value.to_json()?;
                    outcome.insert(key, value);
                }
            }
            if outcome.is_empty() {
                Ok(Value::Null)
            } else {
                Ok(Value::Object(outcome))
            }
        })
    }
    fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
        Box::pin(async move {
            let client = connect_gnmi(&self.access, self.simulator.as_deref()).await?;
            let caps = client.capabilities().await?;
            let modules = caps
                .models
                .into_iter()
                .map(|m| ObservedModule {
                    name: m.name,
                    revision: Some(m.version),
                })
                .collect();
            Ok(ObservedSchema { modules })
        })
    }
    fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value> {
        let _ = mode;
        let _ = mode;
        Box::pin(async {
            Err(TestkitError::Configuration {
                reason: "with-defaults ne s'applique pas à gNMI".into(),
            })
        })
    }
    fn confirmed_commit<'a>(&'a self, timeout_s: u32) -> FutureKit<'a, ConfirmedCommitResult> {
        let _ = timeout_s;
        let _ = timeout_s;
        Box::pin(async {
            Err(TestkitError::Configuration {
                reason: "commit confirmé indisponible sur gNMI".into(),
            })
        })
    }
    fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
        Box::pin(async move {
            Ok(self
                .simulator
                .as_ref()
                .map(|s| RequestSource::Gnmi(s.log_requests())))
        })
    }
    fn modify_out_of_band<'a>(&'a self, path: &'a str, value: &'a Value) -> FutureKit<'a, ()> {
        Box::pin(async move {
            if let Some(sim) = &self.simulator {
                return sim.write_out_of_band(&parse_local_path(path)?, value.clone());
            }
            let client = connect_gnmi(&self.access, None).await?;
            let request = crate::sim_gnmi::SetRequest {
                updates: vec![crate::sim_gnmi::UpdateControl {
                    path: parse_local_path(path)?,
                    value: crate::sim_gnmi::ControlValue::json_ietf(value),
                }],
                ..Default::default()
            };
            client.write(&request).await?;
            Ok(())
        })
    }
    fn render_silent<'a>(&'a self, silent: bool) -> FutureKit<'a, ()> {
        Box::pin(async move {
            if let Some(relay) = &self.relay {
                relay.render_silent(silent);
                return Ok(());
            }
            Err(TestkitError::Configuration {
                reason: "mutisme gNMI indisponible sans relais".into(),
            })
        })
    }
}

async fn connect_gnmi(
    access: &DeviceAccess,
    simulator: Option<&crate::sim_gnmi::GnmiSimulatorHandle>,
) -> Result<crate::sim_gnmi::GnmiControlClient, TestkitError> {
    let address = access
        .address
        .parse()
        .map_err(|_| TestkitError::Configuration {
            reason: "adresse gNMI invalide".into(),
        })?;
    let verification = if let Some(sim) = simulator {
        TlsControlVerification::Fingerprint(sim.fingerprint_certificate())
    } else {
        access
            .verification_tls
            .clone()
            .ok_or_else(|| TestkitError::Configuration {
                reason: "vérification TLS gNMI requise".into(),
            })?
    };
    let mut params = crate::sim_gnmi::GnmiControlParameters::new(
        address,
        access.tls_name.as_deref().unwrap_or("localhost"),
        verification,
    );
    if let (Some(user), Some(var)) = (&access.user, &access.variable_password) {
        let password = std::env::var(var).map_err(|_| TestkitError::Configuration {
            reason: "variable d'environnement d'authentification absente".into(),
        })?;
        params = params.with_credentials(user, SecretGnmi::new(&password));
    }
    crate::sim_gnmi::GnmiControlClient::connect(params).await
}

async fn connect_netconf(
    access: &DeviceAccess,
) -> Result<crate::client_netconf::SessionNetconf, TestkitError> {
    let user = access
        .user
        .as_deref()
        .ok_or_else(|| TestkitError::Configuration {
            reason: "nom d'utilisateur NETCONF requis".into(),
        })?;
    let variable =
        access
            .variable_password
            .as_deref()
            .ok_or_else(|| TestkitError::Configuration {
                reason: "variable du mot de passe NETCONF requise".into(),
            })?;
    let secret = std::env::var(variable).map_err(|_| TestkitError::Configuration {
        reason: "variable d'environnement NETCONF absente".into(),
    })?;
    let (host, port) =
        access
            .address
            .rsplit_once(':')
            .ok_or_else(|| TestkitError::Configuration {
                reason: "adresse NETCONF attend hôte:port".into(),
            })?;
    let port = port
        .parse::<u16>()
        .map_err(|_| TestkitError::Configuration {
            reason: "port NETCONF invalide".into(),
        })?;
    let fingerprint =
        access
            .fingerprint_host_key
            .clone()
            .ok_or_else(|| TestkitError::Configuration {
                reason: "empreinte de clé d'hôte SSH requise".into(),
            })?;
    crate::client_netconf::ClientNetconf::connect(crate::client_netconf::ConnectionParameters {
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        port,
        user: user.to_string(),
        secret: crate::client_netconf::Secret::Password(secret),
        host_key: crate::client_netconf::HostKeyPolicy::Fingerprint(fingerprint),
        timeout: Duration::from_secs(10),
        versions: vec![
            crate::sim_netconf::VersionBase::V1_0,
            crate::sim_netconf::VersionBase::V1_1,
        ],
    })
    .await
    .map_err(|e| TestkitError::Transport {
        reason: format!("connexion NETCONF : {e}"),
    })
}

fn node_xml_to_json(node: &crate::sim_store::NodeXml) -> Value {
    if node.children.is_empty() {
        if let Some(text) = &node.text {
            return serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.clone()));
        }
        return Value::Null;
    }
    let mut object_value = serde_json::Map::new();
    for child in &node.children {
        let value = node_xml_to_json(child);
        match object_value.entry(child.name.clone()) {
            serde_json::map::Entry::Vacant(e) => {
                e.insert(value);
            }
            serde_json::map::Entry::Occupied(mut e) => {
                if let Value::Array(items) = e.get_mut() {
                    items.push(value);
                } else {
                    let former = e.insert(Value::Null);
                    *e.get_mut() = Value::Array(vec![former, value]);
                }
            }
        }
    }
    Value::Object(object_value)
}

fn data_response_netconf(response: &crate::client_netconf::RpcResponse) -> Option<Value> {
    if let Some(data) = &response.data {
        return Some(node_xml_to_json(data));
    }
    let root = crate::sim_store::NodeXml::parse(&response.raw).ok()?;
    root
        .children
        .iter()
        .find(|child| child.name == "data")
        .map(node_xml_to_json)
}

fn rpc_edit_config_leaf(path: &str, value: &str, namespace_names: &str) -> String {
    let elements: Vec<_> = path
        .split('/')
        .filter(|element| !element.is_empty())
        .collect();
    let mut content = value.to_owned();
    for (rank, element) in elements.iter().enumerate().rev() {
        let namespace = if rank == 0 {
            format!(" xmlns=\"{}\"", escape_xml_attribute(namespace_names))
        } else {
            String::new()
        };
        content = format!("<{element}{namespace}>{content}</{element}>");
    }
    format!("<edit-config><target><candidate/></target><config>{content}</config></edit-config>")
}

fn escape_xml_attribute(text: &str) -> String {
    text
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn restore_hostname(
    session: &mut crate::client_netconf::SessionNetconf,
    path: &str,
    value: &str,
    namespace_names: &str,
) -> Result<String, TestkitError> {
    // RFC 6241 §8.4 : après expiration, le commit confirmé peut déjà être définitif et
    // `cancel-commit` est alors refusé. Conserver l'issue pour le diagnostic, mais tenter tout de
    // même la restauration manuelle.
    let diagnostic_cancel = match session.rpc("<cancel-commit/>").await {
        Ok(response) if response.ok => "cancel-commit accepté".to_string(),
        Ok(_) => "cancel-commit refusé".to_string(),
        Err(_) => "cancel-commit impossible (erreur de transport)".to_string(),
    };
    let restore_error = |operation: &str| {
        protocole(format!(
            "{operation} NETCONF impossible après {diagnostic_cancel}"
        ))
    };
    let copy = session
        .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
        .await
        .map_err(|_| restore_error("copy-config"))?;
    if !copy.ok {
        return Err(restore_error("copy-config"));
    }
    let value = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;");
    let edition = rpc_edit_config_leaf(path, &value, namespace_names);
    let response = session
        .rpc(&edition)
        .await
        .map_err(|_| restore_error("edit-config"))?;
    if !response.ok {
        return Err(restore_error("edit-config"));
    }
    let response = session
        .rpc("<commit/>")
        .await
        .map_err(|_| restore_error("commit"))?;
    if !response.ok {
        return Err(restore_error("commit"));
    }
    Ok(diagnostic_cancel)
}

/// Sonde NETCONF (sur `client_netconf`). Elle ne vise qu'une image ou un matériel dans ce contrat ;
/// un simulateur NETCONF du testkit se pilotera par un constructeur `simulator` que WP515 ajoutera
/// au besoin (même règle : nature `TestkitSimulator` fixée par la sonde).
pub struct NetconfProbe {
    access: DeviceAccess,
    nature: TargetNature,
    relay: Option<std::sync::Arc<TcpRelay>>,
    hostname_profile: Option<(String, String)>,
    diagnostic_restoration: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl NetconfProbe {
    /// Sonde vers un équipement NETCONF ; `relay` : relais posé devant l'équipement (`KIT-12`).
    /// `nature` : `ImageBuilder` ou `RealHardware` seulement, sinon
    /// [`TestkitError::Configuration`].
    pub fn new_value(
        access: DeviceAccess,
        nature: TargetNature,
        relay: Option<std::sync::Arc<TcpRelay>>,
    ) -> Result<NetconfProbe, TestkitError> {
        verify_external_nature(nature)?;
        Ok(NetconfProbe {
            access,
            nature,
            relay,
            hostname_profile: None,
            diagnostic_restoration: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Sonde liée au profil pour utiliser son chemin et son espace de noms hostname dans KIT-09.
    pub fn new_for_profile(
        access: DeviceAccess,
        nature: TargetNature,
        relay: Option<std::sync::Arc<TcpRelay>>,
        profile: &ProfilePath,
    ) -> Result<NetconfProbe, TestkitError> {
        let mut probe = Self::new_value(access, nature, relay)?;
        probe.hostname_profile = hostname_profile_configuration(profile)?;
        Ok(probe)
    }

    /// L'accès utilisé.
    pub fn access(&self) -> &DeviceAccess {
        &self.access
    }
}

fn hostname_profile_configuration(
    profile: &ProfilePath,
) -> Result<Option<(String, String)>, TestkitError> {
    let file_path = profile.profile_file();
    let content = fs::read_to_string(&file_path).map_err(|e| TestkitError::Profile {
        path: file_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let yaml: Value = yaml_serde::from_str(&content).map_err(|e| TestkitError::Profile {
        path: file_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let Some(parameters) = yaml
        .pointer("/strategie_ecriture/commit_confirme")
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };
    let path = parameters
        .get("chemin_hostname")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let namespace_names = parameters
        .get("namespace_hostname")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if path.is_empty() || namespace_names.is_empty() {
        return Ok(None);
    }
    let segments: Vec<_> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty()
        || segments.iter().any(|s| {
            !s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(TestkitError::Configuration {
            reason: "chemin hostname invalide dans le profil".into(),
        });
    }
    Ok(Some((
        format!("/{}", segments.join("/")),
        namespace_names.to_string(),
    )))
}

impl DeviceProbe for NetconfProbe {
    fn nature(&self) -> TargetNature {
        self.nature
    }
    fn diagnostic_commit_confirmed(&self) -> Option<String> {
        self.diagnostic_restoration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
        Box::pin(async move {
            let session = connect_netconf(&self.access).await?;
            let caps = session.capabilities_server();
            let mut modes = Vec::new();
            for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
                if caps
                    .iter()
                    .any(|c| c.contains("with-defaults") && c.contains(mode))
                {
                    modes.push(mode.to_string());
                }
            }
            Ok(ObservedCapabilities {
                capabilities: caps.to_vec(),
                default_modes: modes,
            })
        })
    }
    fn read<'a>(&'a self, paths: &'a [String]) -> FutureKit<'a, Value> {
        Box::pin(async move {
            let _ = paths;
            let mut session = connect_netconf(&self.access).await?;
            let response = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .map_err(|e| TestkitError::Transport {
                    reason: format!("lecture NETCONF : {e}"),
                })?;
            let value = data_response_netconf(&response).unwrap_or(Value::Null);
            let _ = session.close_session().await;
            Ok(value)
        })
    }
    fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
        Box::pin(async move {
            let session = connect_netconf(&self.access).await?;
            let mut modules = Vec::new();
            for cap in session.capabilities_server() {
                if let Some(module) = cap
                    .split("module=")
                    .nth(1)
                    .and_then(|s| s.split(['&', '?']).next())
                {
                    let revision = cap
                        .split("revision=")
                        .nth(1)
                        .and_then(|s| s.split(['&', '?']).next())
                        .map(str::to_owned);
                    modules.push(ObservedModule {
                        name: module.to_string(),
                        revision,
                    });
                }
            }
            modules.sort_by(|a, b| a.name.cmp(&b.name));
            modules.dedup_by(|a, b| a.name == b.name);
            Ok(ObservedSchema { modules })
        })
    }
    fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value> {
        Box::pin(async move {
            if !matches!(
                mode,
                "trim" | "report-all" | "explicit" | "report-all-tagged"
            ) {
                return Err(TestkitError::Configuration {
                    reason: "mode with-defaults inconnu".into(),
                });
            }
            let mut session = connect_netconf(&self.access).await?;
            let rpc = format!(
                "<get-config><source><running/></source><with-defaults xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults\">{mode}</with-defaults></get-config>"
            );
            let response = session
                .rpc(&rpc)
                .await
                .map_err(|e| TestkitError::Transport {
                    reason: format!("lecture with-defaults : {e}"),
                })?;
            let value = data_response_netconf(&response).unwrap_or(Value::Null);
            let _ = session.close_session().await;
            Ok(value)
        })
    }
    fn confirmed_commit<'a>(&'a self, timeout_s: u32) -> FutureKit<'a, ConfirmedCommitResult> {
        *self
            .diagnostic_restoration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let diagnostic_restoration = std::sync::Arc::clone(&self.diagnostic_restoration);
        Box::pin(async move {
            if timeout_s == 0 {
                return Err(TestkitError::Configuration {
                    reason: "délai de commit confirmé nul".into(),
                });
            }
            if timeout_s > 60 {
                return Err(TestkitError::Configuration {
                    reason: "délai de commit confirmé supérieur à la limite de 60 secondes".into(),
                });
            }
            let mut session = connect_netconf(&self.access).await?;
            let capabilities = session.capabilities_server().to_vec();
            let announcement = capabilities.iter().any(|c| c.contains(":confirmed-commit"));
            if !announcement {
                return Ok(ConfirmedCommitResult {
                    announcement: false,
                    undone_only: false,
                });
            }
            let candidate = capabilities.iter().any(|c| c.contains(":candidate:"));
            if !candidate {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let response_before = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .map_err(|e| TestkitError::Transport {
                    reason: format!("lecture avant commit confirmé : {e}"),
                })?;
            let prior = data_response_netconf(&response_before).ok_or_else(|| {
                TestkitError::Protocol {
                    reason: "configuration absente avant commit confirmé".into(),
                }
            })?;
            let Some((chemin_hostname, namespace_names)) = self.hostname_profile.clone() else {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            };
            let Some(hostname) = value_path(&prior, &chemin_hostname).and_then(Value::as_str)
            else {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            };
            let hostname = hostname.to_string();
            let probe = format!("{hostname}-nos-kit-probe");
            if probe.len() > 255 {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let copy = session
                .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                .await;
            if !copy.as_ref().is_ok_and(|r| r.ok) {
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let escaped = probe
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&apos;");
            let edition = rpc_edit_config_leaf(&chemin_hostname, &escaped, &namespace_names);
            let edition_result = session.rpc(&edition).await;
            if !edition_result.as_ref().is_ok_and(|r| r.ok) {
                let _ = session
                    .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                    .await;
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let commit = format!(
                "<commit><confirmed/><confirm-timeout>{timeout_s}</confirm-timeout></commit>"
            );
            let commit_result = session.rpc(&commit).await;
            if !commit_result.as_ref().is_ok_and(|r| r.ok) {
                let _ = session
                    .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                    .await;
                return Ok(ConfirmedCommitResult {
                    announcement: true,
                    undone_only: false,
                });
            }
            let immediate = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .ok()
                .and_then(|r| data_response_netconf(&r));
            let effect_confirmed = immediate
                .as_ref()
                .is_some_and(|v| hostname_probe_visible(v, &chemin_hostname, &probe));
            tokio::time::sleep(Duration::from_secs(u64::from(timeout_s) + 1)).await;
            let after = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .ok()
                .and_then(|r| data_response_netconf(&r));
            let undone = effect_confirmed && after.as_ref() == Some(&prior);
            if after.as_ref() != Some(&prior) {
                match restore_hostname(&mut session, &chemin_hostname, &hostname, &namespace_names)
                    .await
                {
                    Ok(diagnostic) => {
                        *diagnostic_restoration
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(diagnostic);
                    }
                    Err(error) => {
                        let _ = session.close_session().await;
                        return Err(error);
                    }
                }
            }
            let _ = session.close_session().await;
            Ok(ConfirmedCommitResult {
                announcement: true,
                undone_only: undone,
            })
        })
    }
    fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
        Box::pin(async { Ok(None) })
    }
    fn modify_out_of_band<'a>(&'a self, path: &'a str, value: &'a Value) -> FutureKit<'a, ()> {
        Box::pin(async move {
            let _ = (path, value);
            Err(TestkitError::Configuration { reason: "écriture NETCONF hors bande exige un fragment XML avec espaces de noms explicites".into() })
        })
    }
    fn render_silent<'a>(&'a self, silent: bool) -> FutureKit<'a, ()> {
        Box::pin(async move {
            if let Some(relay) = &self.relay {
                relay.render_silent(silent);
                Ok(())
            } else {
                Err(TestkitError::Configuration {
                    reason: "mutisme indisponible sans relais".into(),
                })
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Rapport
// ---------------------------------------------------------------------------

/// Identité du profil audité.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileIdentity {
    /// Nom (`name` du profil, à défaut nom du dossier).
    pub name: String,
    /// Chemin du dossier tel qu'il a été donné.
    pub path: String,
    /// Empreinte SHA-256 du profil ([`fingerprint_profile`]).
    pub fingerprint_sha256: String,
}

/// Résumé de la cible : jamais de secret, jamais de chemin de clé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSummary {
    /// Nature.
    pub nature: TargetNature,
    /// Transport direct.
    pub transport: TargetTransport,
    /// Adresse `hôte:port`.
    pub address: String,
    /// Image ou référence du matériel, si donnée.
    pub reference: Option<String>,
}

/// Signature humaine d'une certification. Le kit **ne signe jamais** et ne crée jamais ce fichier :
/// c'est une personne qui le rédige après avoir lu le rapport proposé.
///
/// Fichier YAML `profiles/<name>/signature-certification.yaml` :
///
/// ```yaml
/// signataire: "Prénom Nom"
/// date: "2026-11-13T09:00:00Z"
/// empreinte_profil: "<SHA-256 du profil audité>"
/// empreinte_rapport: "<empreinte de la forme proposée du rapport>"
/// ```
///
/// **En J5, `certifie` remains manuel** : le kit vérifie current cohérence (fingerprints, signer inside
/// item list fournie by l'appelant) mais **step current cryptographie** (step de signature numérique ;
/// SSHSIG est prévu en J6, voir contrat, question 3). Le dépôt Git guard current trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanSignature {
    /// Nom du signataire.
    pub signer: String,
    /// Date RFC 3339.
    pub date: String,
    /// Empreinte du profil signé.
    pub fingerprint_profile: String,
    /// Empreinte de la forme proposée du rapport (`ConformanceReport::fingerprint_proposed`).
    pub fingerprint_report: String,
}

impl HumanSignature {
    /// Lit le YAML ci-dessus (champs inconnus refusés, quatre champs non vides, empreintes de 64
    /// chiffres hexadécimaux). Erreur : [`TestkitError::Signature`].
    pub fn from_yaml(text: &str) -> Result<HumanSignature, TestkitError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            signer: String,
            date: String,
            fingerprint_profile: String,
            fingerprint_report: String,
        }
        if text.len() > 8192 {
            return Err(TestkitError::Signature {
                reason: "signature trop volumineuse".into(),
            });
        }
        let b: Raw = yaml_serde::from_str(text).map_err(|_| TestkitError::Signature {
            reason: "YAML de signature invalide".into(),
        })?;
        if b.signer.trim().is_empty()
            || b.date.trim().is_empty()
            || !sha_valid(&b.fingerprint_profile)
            || !sha_valid(&b.fingerprint_report)
        {
            return Err(TestkitError::Signature {
                reason: "champs de signature incomplets ou empreinte invalide".into(),
            });
        }
        Ok(HumanSignature {
            signer: b.signer,
            date: b.date,
            fingerprint_profile: b.fingerprint_profile,
            fingerprint_report: b.fingerprint_report,
        })
    }
}

/// État de la certification dans un rapport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificationState {
    /// Pas de matériel réel, ou audit partiel, ou un contrôle obligatoire a échoué : rien à
    /// certifier.
    NoneEntry,
    /// Matériel réel, tous les contrôles obligatoires passent : `certifie` est **proposé** et
    /// **bloqué** tant qu'un humain n'a pas signé. Le rapport ne porte **jamais** de signature.
    Proposed,
}

/// Mesures informatives (`KIT-14`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InformativeMeasures {
    /// Temps de lecture complète de la configuration, en millisecondes.
    pub reading_complete_ms: Option<u64>,
}

/// Ce qu'un audit fournit pour construire un rapport. Les **niveaux ne sont pas dans l'entrée** :
/// `ConformanceReport::build` les calcule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportEntry {
    /// Horodatage RFC 3339, UTC.
    pub timestamp: String,
    /// Profil audité.
    pub profile: ProfileIdentity,
    /// Cible.
    pub target: TargetSummary,
    /// Résultats, dans l'ordre des contrôles exécutés.
    pub checks: Vec<ControlResult>,
    /// Niveau que le profil déclare (`support_level`).
    pub level_declared: Option<SupportLevel>,
    /// Mesures informatives.
    pub measures: InformativeMeasures,
    /// Audit partiel (`OptionsAudit::checks` ou arrêt au premier échec) : les 14 contrôles ne
    /// sont pas tous présents.
    pub partial: bool,
}

/// Rapport d'un audit. Sérialisé en JSON (`to_json`) et en Markdown (`to_markdown`).
///
/// **Les champs ne sont pas publics** : `level_reached`, `level_assigned` et `certification` ne
/// se choisissent pas, ils se **calculent** à la construction ([`ConformanceReport::build`])
/// par [`compute_levels`], et `from_json` **recalcule** et refuse un rapport incohérent (un
/// JSON retouché à la main pour afficher `simulator` ou `certifie` est refusé). Le rapport n'est
/// pas une preuve cryptographique : il est la sortie du kit, relue et recontrôlée.
///
/// **Aucun secret** : mot de passe, clé, jeton, valeur de configuration entière n'y entrent jamais ;
/// les secrets connus (`OptionsAudit::secrets_known`) et les mots de [`SECRET_WORDS`] sont masqués
/// en `***` ([`mask_secrets`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceReport {
    version_format: u32,
    version_kit: String,
    entry: ReportEntry,
    level_reached: SupportLevel,
    level_assigned: Option<SupportLevel>,
    certification: CertificationState,
}

impl ConformanceReport {
    /// Construit le rapport : vérifie l'entrée (contrôles sans doublon, dans l'ordre, au plus un
    /// par code ; `partial` vrai si les 14 ne sont pas là ; diagnostics sans secret) et **calcule**
    /// les niveaux avec [`compute_levels`]. Erreur : [`TestkitError::Configuration`].
    pub fn build(entry: ReportEntry) -> Result<ConformanceReport, TestkitError> {
        if entry
            .checks
            .iter()
            .any(|c| diagnostic_contains_sensitive_field_unmasked(&c.diagnostic))
        {
            return Err(TestkitError::Configuration {
                reason: "un diagnostic contient un champ sensible".into(),
            });
        }
        if entry.checks.len() > 14
            || entry
                .checks
                .windows(2)
                .any(|w| w[0].control >= w[1].control)
        {
            return Err(TestkitError::Configuration {
                reason: "contrôles répétés ou dans un ordre invalide".into(),
            });
        }
        if entry.checks.iter().any(|c| {
            c.diagnostic.len() > 4096
                || c.proofs.len() > 256
                || c.proofs
                    .iter()
                    .any(|p| p.summary.len() > 2048 || !sha_valid(&p.sha256))
        }) {
            return Err(TestkitError::Configuration {
                reason: "diagnostic ou preuve hors limites".into(),
            });
        }
        let (level_reached, level_assigned, certification) =
            compute_levels(entry.target.nature, &entry.checks, entry.partial);
        Ok(ConformanceReport {
            version_format: VERSION_REPORT_FORMAT,
            version_kit: VERSION_KIT.into(),
            entry,
            level_reached,
            level_assigned,
            certification,
        })
    }

    /// Version du format (`VERSION_REPORT_FORMAT`).
    pub fn version_format(&self) -> u32 {
        self.version_format
    }

    /// Version du kit (`VERSION_KIT`).
    pub fn version_kit(&self) -> &str {
        &self.version_kit
    }

    /// Horodatage RFC 3339, UTC.
    pub fn timestamp(&self) -> &str {
        &self.entry.timestamp
    }

    /// Profil audité.
    pub fn profile(&self) -> &ProfileIdentity {
        &self.entry.profile
    }

    /// Cible.
    pub fn target(&self) -> &TargetSummary {
        &self.entry.target
    }

    /// Résultats des contrôles.
    pub fn checks(&self) -> &[ControlResult] {
        &self.entry.checks
    }

    /// Niveau déclaré par le profil, pour signaler un écart avec le résultat.
    pub fn level_declared(&self) -> Option<SupportLevel> {
        self.entry.level_declared
    }

    /// Niveau que les preuves permettent (peut être `Certified` sur matériel réel).
    pub fn level_reached(&self) -> SupportLevel {
        self.level_reached
    }

    /// Niveau que le kit peut **inscrire** : `None` : ne pas toucher au registre (audit partiel,
    /// matériel réel sans signature) ; jamais `Certified`.
    pub fn level_assigned(&self) -> Option<SupportLevel> {
        self.level_assigned
    }

    /// État de la certification.
    pub fn certification(&self) -> CertificationState {
        self.certification
    }

    /// Mesures informatives.
    pub fn measures(&self) -> &InformativeMeasures {
        &self.entry.measures
    }

    /// Audit partiel (voir `ReportEntry::partial`).
    pub fn partial(&self) -> bool {
        self.entry.partial
    }

    fn as_json_value(&self) -> Value {
        serde_json::json!({
            "version_format":self.version_format,"version_kit":self.version_kit,"horodatage":self.entry.timestamp,
            "profile":{"name":self.entry.profile.name,"path":self.entry.profile.path,"empreinte_sha256":self.entry.profile.fingerprint_sha256},
            "target":{"nature":text_nature(self.entry.target.nature),"transport":transport_text(self.entry.target.transport),"address":self.entry.target.address,"reference":self.entry.target.reference},
            "controles":self.entry.checks.iter().map(|c| serde_json::json!({"controle":c.control.code(),"verdict":verdict_text(c.verdict),"raison_non_applicable":c.reason_not_applicable.map(reason_text),"niveau_preuve":c.proof_level.map(proof_text),"duration_ms":c.duration_ms,"diagnostic":c.diagnostic,"preuves":c.proofs.iter().map(|p|serde_json::json!({"direction":match p.direction{ProofDirection::Sent=>"envoye",ProofDirection::Received=>"recu"},"protocole":match p.protocole{ProofProtocol::Restconf=>"restconf",ProofProtocol::Netconf=>"netconf",ProofProtocol::Gnmi=>"gnmi",ProofProtocol::File=>"fichier"},"resume":p.summary,"sha256":p.sha256})).collect::<Vec<_>>() })).collect::<Vec<_>>(),
            "niveau_declare":self.entry.level_declared.map(|n|n.text()),"niveau_atteint":self.level_reached.text(),"niveau_attribue":self.level_assigned.map(|n|n.text()),"certification":{"etat":certification_text(self.certification)},
            "mesures": {"lecture_complete_ms":self.entry.measures.reading_complete_ms},"partiel":self.entry.partial
        })
    }

    /// Rapport JSON (indenté, clés dans l'ordre des champs, `NaN` impossible). Aucun secret.
    pub fn to_json(&self) -> Result<String, TestkitError> {
        serde_json::to_string_pretty(&self.as_json_value())
            .map_err(|_| protocole("sérialisation du rapport impossible"))
    }

    /// Relit un rapport JSON (limite 16 Mio ; version de format inconnue refusée) puis le **fait
    /// passer par `build`** : niveaux, certification et ordre sont recalculés et doivent
    /// égaler ceux du texte, sinon [`TestkitError::Protocol`].
    pub fn from_json(text: &str) -> Result<ConformanceReport, TestkitError> {
        if text.len() > 16 * 1024 * 1024 {
            return Err(protocole("rapport supérieur à 16 Mio"));
        }
        let v: Value =
            serde_json::from_str(text).map_err(|_| protocole("JSON de rapport invalide"))?;
        if v.get("version_format").and_then(Value::as_u64)
            != Some(u64::from(VERSION_REPORT_FORMAT))
        {
            return Err(protocole("version de rapport inconnue"));
        }
        let e = entry_from_json(&v)?;
        let r = Self::build(e)?;
        if v.get("niveau_atteint").and_then(Value::as_str) != Some(r.level_reached.text())
            || v.get("niveau_attribue").and_then(Value::as_str)
                != r.level_assigned.map(|n| n.text())
            || v.get("certification")
                .and_then(|c| c.get("etat"))
                .and_then(Value::as_str)
                != Some(certification_text(r.certification))
        {
            return Err(protocole("niveaux ou certification du rapport incohérents"));
        }
        Ok(r)
    }

    /// Rapport Markdown : titre, tableau des 14 contrôles (code, titre, verdict, diagnostic), niveau
    /// atteint et attribué, état de la certification, preuves. Aucun secret.
    pub fn to_markdown(&self) -> String {
        let mut s = format!(
            "# Rapport de conformité — {}\n\n- Horodatage : {}\n- Cible : {}\n- Niveau atteint : {}\n- Niveau attribué : {}\n\n| Contrôle | Verdict | Diagnostic |\n|---|---|---|\n",
            self.entry.profile.name,
            self.entry.timestamp,
            text_nature(self.entry.target.nature),
            self.level_reached.text(),
            self.level_assigned.map(|n| n.text()).unwrap_or("aucun")
        );
        for c in &self.entry.checks {
            s.push_str(&format!(
                "| {} {} | {} | {} |\n",
                c.control.code(),
                c.control.title(),
                verdict_text(c.verdict),
                c.diagnostic.replace('|', "\\|")
            ));
        }
        s
    }

    /// SHA-256 de la **forme proposée** du rapport (64 chiffres hexadécimaux) : le JSON **sans**
    /// l'horodatage (mis à `""`), **sans** les durées (mises à 0), sans mesures. C'est elle que la
    /// signature humaine signe : deux audits identiques à l'horodatage près donnent la même
    /// empreinte, et la signature ne peut pas s'y mettre elle-même.
    pub fn fingerprint_proposed(&self) -> Result<String, TestkitError> {
        let mut v = self.as_json_value();
        if let Some(o) = v.as_object_mut() {
            o.insert("horodatage".into(), Value::String(String::new()));
            o.insert("mesures".into(), serde_json::json!({}));
            if let Some(cs) = o.get_mut("controles").and_then(Value::as_array_mut) {
                for c in cs {
                    if let Some(co) = c.as_object_mut() {
                        co.insert("duration_ms".into(), Value::from(0));
                    }
                }
            }
        }
        let b = serde_json::to_vec(&v).map_err(|_| protocole("empreinte du rapport impossible"))?;
        Ok(hex(&Sha256::digest(b)))
    }

    /// Code de sortie de `nos-conformance` : 0 si **tous les contrôles obligatoires exécutés**
    /// réussissent ou sont non applicables, 1 sinon. `KIT-14` n'y entre pas. Un audit partiel ne
    /// fait pas de 0 un « tout va bien » : voir `partial`.
    pub fn exit_code(&self) -> i32 {
        let failure = self
            .entry
            .checks
            .iter()
            .any(|c| c.control.mandatory() && c.verdict == Verdict::Failed);
        i32::from(failure)
    }

    /// Vérifie que ni le JSON ni le Markdown ne contiennent un des `secrets` (sous toutes ses
    /// formes : brute, échappée JSON `\"` `\\` `\uXXXX`, encodée en pourcentage) ni un mot de
    /// [`SECRET_WORDS`] suivi d'une valeur non masquée. Rend [`TestkitError::Internal`] (sans
    /// citer le secret) au premier trouvé.
    pub fn verify_without_secret(&self, secrets: &[SecretGnmi]) -> Result<(), TestkitError> {
        let text = format!("{}\n{}", self.to_json()?, self.to_markdown());
        if secrets.iter().any(|s| {
            let value = s.value();
            value.len() >= 6
                && [
                    value.to_string(),
                    serde_json::to_string(value)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_string(),
                    percent_encode(value),
                ]
                .iter()
                .any(|form| text.contains(form))
        }) {
            return Err(TestkitError::Internal {
                reason: "un secret connu est présent dans le rapport".into(),
            });
        }
        if SECRET_WORDS.iter().any(|m| {
            text
                .to_ascii_lowercase()
                .contains(&format!("{m}:").to_ascii_lowercase())
        }) {
            return Err(TestkitError::Internal {
                reason: "un champ sensible est présent dans le rapport".into(),
            });
        }
        Ok(())
    }
}

/// Mots qui déclenchent le masquage **et** que `KIT-02` cherche comme noms de champ dans un profil
/// (une seule liste pour les deux : ce que le kit masque est ce qu'il refuse de trouver). Casse
/// ignorée.
pub const SECRET_WORDS: [&str; 8] = [
    "password",
    "passwd",
    "secret",
    "key",
    "community",
    "token",
    "api_key",
    "jeton",
];

fn diagnostic_contains_sensitive_field_unmasked(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|word| {
        [format!("{word}="), format!("{word}:")]
            .iter()
            .any(|marker| {
                let mut start = 0;
                while let Some(rel) = lower[start..].find(marker) {
                    let value = start + rel + marker.len();
                    let end = text[value..]
                        .find('\n')
                        .map(|n| value + n)
                        .unwrap_or(text.len());
                    if !text[value..end].trim_start().starts_with("***") {
                        return true;
                    }
                    start = end.saturating_add(1);
                    if start >= lower.len() {
                        break;
                    }
                }
                false
            })
    })
}

/// Remplace dans `text` chaque valeur de `secrets` **sous ses formes brute, échappée JSON et
/// encodée en pourcentage**, et tout ce qui suit un des mots de [`SECRET_WORDS`] jusqu'à la fin de
/// la ligne, par `***`. Fonction pure, ne panique jamais. Un secret vide ou de moins de 6 octets
/// n'est pas cherché (il masquerait trop facilement du texte banal).
///
/// ```no_run
/// use nos_testkit::conformance::mask_secrets;
/// use nos_testkit::sim_gnmi::SecretGnmi;
/// let s = mask_secrets("user=a password=xyz-secret", &[SecretGnmi::new("xyz-secret")]);
/// assert!(!s.contains("xyz-secret"));
/// ```
pub fn mask_secrets(text: &str, secrets: &[SecretGnmi]) -> String {
    let mut s = text.to_string();
    for secret in secrets {
        let v = secret.value();
        if v.len() >= 6 {
            let enc_short = serde_json::to_string(v).unwrap_or_default();
            let percent = percent_encode(v);
            for form in [v.to_string(), enc_short.trim_matches('"').to_string(), percent] {
                if !form.is_empty() {
                    s = s.replace(&form, "***");
                }
            }
        }
    }
    let lower = s.to_ascii_lowercase();
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < s.len() {
        let tail = &lower[pos..];
        let next = SECRET_WORDS
            .iter()
            .filter_map(|m| tail.find(m).map(|i| (i, m.len())))
            .min_by_key(|x| x.0);
        if let Some((i, n)) = next {
            out.push_str(&s[pos..pos + i + n]);
            let after = pos + i + n;
            let end = s[after..].find('\n').map(|x| after + x).unwrap_or(s.len());
            let value_start = s[after..end]
                .find(['=', ':'])
                .map(|x| after + x + 1)
                .unwrap_or(after);
            out.push_str(&s[after..value_start]);
            if value_start < end {
                out.push_str("***");
            }
            pos = end;
            if pos < s.len() {
                out.push('\n');
                pos += 1;
            }
        } else {
            out.push_str(&s[pos..]);
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// Exécute l'audit d'un profil.
///
/// Vérifie d'abord `options.verify()` et que `probe.nature() == target.nature()` (sinon
/// [`TestkitError::Configuration`]). Ordre : `KIT-01` (lecture du profil ; son échec arrête tout,
/// les autres sont absents), puis `KIT-02` à `KIT-14`. Chaque contrôle est borné par
/// `OptionsAudit::control_timeout` ; un contrôle qui dépasse est `Failed`. Le rapport est construit
/// même si des contrôles échouent : `Err` n'est rendu que pour une erreur du kit lui-même (profil
/// introuvable, `TestkitError::Internal`).
///
/// Règles par contrôle (détail en section 3.3 du contrat) : un contrôle dont la fonction n'est pas
/// déclarée par le profil est `NotApplicable(UndeclaredFunction)` ; dont la donnée manque dans le
/// profil, `NotApplicable(AbsentProfileData)` ; que la cible ne permet pas,
/// `NotApplicable(UnsuitableTarget)`.
///
/// **Aucune écriture de configuration n'est laissée** : chaque fragment appliqué est suivi de son
/// `return_to_empty` ; si le retour échoue, le rapport le dit (`KIT-07` échoue) et le kit ne retente
/// pas.
pub async fn audit(
    profile: &ProfilePath,
    target: &VerificationTarget,
    probe: &dyn DeviceProbe,
    server: &dyn ServerDriver,
    options: &OptionsAudit,
) -> Result<ConformanceReport, TestkitError> {
    let mut effective_options = options.clone();
    for variable in [
        target.access().variable_password.as_deref(),
        server.variable_token(),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(secret) = std::env::var(variable)
            && secret.len() >= 6
            && !effective_options
                .secrets_known
                .iter()
                .any(|s| s.value() == secret)
        {
            effective_options
                .secrets_known
                .push(SecretGnmi::new(secret));
        }
    }
    let options = &effective_options;
    options.verify()?;
    if probe.nature() != target.nature() {
        return Err(TestkitError::Configuration {
            reason: "la nature déclarée ne correspond pas à la sonde".into(),
        });
    }
    let meta_folder =
        fs::symlink_metadata(profile.folder()).map_err(|e| TestkitError::Profile {
            path: profile.folder().display().to_string(),
            reason: e.to_string(),
        })?;
    if !meta_folder.is_dir() || meta_folder.file_type().is_symlink() {
        return Err(TestkitError::Profile {
            path: profile.folder().display().to_string(),
            reason: "dossier de profil absent ou non ordinaire".into(),
        });
    }
    let start = Instant::now();
    let seen = match SeenProfile::read(profile) {
        Ok(v) => v,
        Err(_e) => {
            let c = simple_result(
                KitControl::Kit01,
                Verdict::Failed,
                None,
                "profil refusé : structure ou contenu du profil invalide".to_string(),
                start.elapsed(),
            );
            let entry = ReportEntry {
                timestamp: options.timestamp.clone().unwrap_or_else(timestamp_utc),
                profile: ProfileIdentity {
                    name: profile.folder_name(),
                    path: profile.folder().display().to_string(),
                    fingerprint_sha256: String::new(),
                },
                target: target_summary(target),
                checks: vec![c],
                level_declared: None,
                measures: InformativeMeasures::default(),
                partial: false,
            };
            return ConformanceReport::build(entry);
        }
    };
    let mut checks = Vec::new();
    let selection = options
        .checks
        .clone()
        .unwrap_or_else(|| KitControl::all().to_vec());
    for control in selection {
        let r = tokio::time::timeout(
            options.control_timeout,
            execute_control(control, profile, &seen, target, probe, server, options),
        )
        .await;
        let outcome = match r {
            Ok(Ok(x)) => x,
            Ok(Err(e)) => simple_result(
                control,
                Verdict::Failed,
                None,
                mask_secrets(&e.to_string(), &options.secrets_known),
                Duration::ZERO,
            ),
            Err(_) => simple_result(
                control,
                Verdict::Failed,
                None,
                "délai du contrôle dépassé".into(),
                options.control_timeout,
            ),
        };
        let stop = options.stop_at_first_failure
            && control.mandatory()
            && outcome.verdict == Verdict::Failed;
        checks.push(outcome);
        if stop {
            break;
        }
    }
    let partial = checks.len() != 14 || options.checks.is_some();
    let measure = checks
        .iter()
        .find(|c| c.control == KitControl::Kit14 && c.verdict == Verdict::Succeeded)
        .map(|c| c.duration_ms);
    let report = ConformanceReport::build(ReportEntry {
        timestamp: options.timestamp.clone().unwrap_or_else(timestamp_utc),
        profile: ProfileIdentity {
            name: seen.name.clone(),
            path: profile.folder().display().to_string(),
            fingerprint_sha256: fingerprint_profile(profile)?,
        },
        target: target_summary(target),
        checks,
        level_declared: seen.level_declared,
        measures: InformativeMeasures {
            reading_complete_ms: measure,
        },
        partial,
    })?;
    report.verify_without_secret(&options.secrets_known)?;
    let _ = start;
    Ok(report)
}

/// Exécute **un** contrôle sur un profil déjà relu (pour les tests unitaires du kit et les
/// scénarios `type: kit`). Même règles que `audit`.
pub async fn execute_control(
    control: KitControl,
    profile: &ProfilePath,
    seen: &SeenProfile,
    target: &VerificationTarget,
    probe: &dyn DeviceProbe,
    server: &dyn ServerDriver,
    options: &OptionsAudit,
) -> Result<ControlResult, TestkitError> {
    let start = Instant::now();
    let no = |r| {
        Ok(simple_result(
            control,
            Verdict::NotApplicable,
            Some(r),
            "contrôle non applicable selon le profil ou la cible".into(),
            start.elapsed(),
        ))
    };
    let ok = |d: String| {
        Ok(simple_result(
            control,
            Verdict::Succeeded,
            None,
            d,
            start.elapsed(),
        ))
    };
    let fail = |d: String| {
        Ok(simple_result(
            control,
            Verdict::Failed,
            None,
            mask_secrets(&d, &options.secrets_known),
            start.elapsed(),
        ))
    };
    let access = target.access();
    match control {
        KitControl::Kit01 => ok("structure du profil valide".into()),
        KitControl::Kit02 => {
            let mut queues = Vec::new();
            if collect_files(profile.folder(), profile.folder(), &mut queues).is_err() {
                return fail("fichier de profil inaccessible ou lien symbolique".into());
            }
            if queues.len() > 256 {
                return fail("profil supérieur à 256 fichiers".into());
            }
            for (name, path) in queues {
                if name.to_ascii_lowercase().ends_with(".yang") {
                    return fail("un modèle YANG est présent dans le profil".into());
                }
                let meta = match fs::metadata(&path) {
                    Ok(m) => m,
                    Err(_) => return fail("fichier du profil illisible".into()),
                };
                if meta.len() > 1024 * 1024 {
                    return fail("fichier du profil supérieur à 1 Mio".into());
                }
                let mut bytes = Vec::new();
                if fs::File::open(path)
                    .and_then(|f| f.take(1024 * 1024 + 1).read_to_end(&mut bytes))
                    .is_err()
                {
                    return fail("fichier du profil illisible".into());
                }
                let t = String::from_utf8_lossy(&bytes);
                let lower = t.to_ascii_lowercase();
                let pem = lower.contains("-----begin private key-----")
                    || lower.contains("-----begin openssh private key-----")
                    || lower.contains("-----begin rsa private key-----");
                let known = options
                    .secrets_known
                    .iter()
                    .any(|s| s.value().len() >= 6 && t.contains(s.value()));
                let field = contains_secret_field(&lower);
                if pem || known || field {
                    return fail("secret, clé privée ou champ sensible détecté".into());
                }
            }
            ok("aucun secret ni modèle interdit détecté".into())
        }
        KitControl::Kit03 => {
            let caps = match limit(probe.capabilities(), options.control_timeout, "capacités").await {
                Ok(x) => x,
                Err(e) => return fail(e.to_string()),
            };
            let t = seen.transports.first();
            let need = if t.is_some_and(|t| t.type_transport == "gnmi") {
                t.map(|x| x.required_models.clone()).unwrap_or_default()
            } else {
                vec![]
            };
            let transport = t.map(|x| x.type_transport.as_str()).unwrap_or("");
            let coherence = if transport == "gnmi" {
                caps.capabilities.iter().any(|x| x == "encodage:JSON_IETF")
                    && need
                        .iter()
                        .all(|m| caps.capabilities.iter().any(|x| x.starts_with(m)))
            } else {
                let expected = recognition_required(profile);
                !expected.is_empty()
                    && expected
                        .iter()
                        .all(|x| caps.capabilities.iter().any(|c| c.contains(x)))
            };
            if coherence {
                ok("capacités observées conformes".into())
            } else {
                fail("une capacité déclarée est absente de la cible".into())
            }
        }
        KitControl::Kit04 => {
            let Some(source) = seen.source_models.as_deref() else {
                return no(NotApplicableReason::AbsentProfileData);
            };
            if source == "depot-git" {
                return no(NotApplicableReason::UnsuitableTarget);
            }
            let schema = match limit(
                probe.read_schema(),
                options.control_timeout,
                "lecture du schéma",
            )
            .await
            {
                Ok(x) => x,
                Err(e) => return fail(e.to_string()),
            };
            let departure = required_modules(profile).unwrap_or_default();
            if !departure.is_empty()
                && departure
                    .iter()
                    .all(|n| schema.modules.iter().any(|m| &m.name == n))
            {
                ok("source de modèles joignable".into())
            } else {
                fail("module demandé absent du schéma".into())
            }
        }
        KitControl::Kit05 => {
            let a = match limit(probe.read(&[]), options.control_timeout, "première lecture").await
            {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            let b = match limit(probe.read(&[]), options.control_timeout, "seconde lecture").await {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            if a.is_null() || a == serde_json::json!({}) || a != b {
                fail("les deux lectures complètes sont vides ou différentes".into())
            } else {
                ok("les deux lectures complètes sont identiques".into())
            }
        }
        KitControl::Kit06 | KitControl::Kit07 | KitControl::Kit08 | KitControl::Kit13 => {
            let fragments = load_fragments(profile, seen)?;
            if fragments.is_empty() {
                return no(NotApplicableReason::AbsentProfileData);
            }
            let mut proof = None;
            let mut proofs = Vec::new();
            let mut verified_functions = Vec::new();
            for f in fragments {
                let origin = f
                    .origin
                    .as_deref()
                    .or_else(|| seen.transports.first().and_then(|x| x.origin.as_deref()));
                if control == KitControl::Kit13 {
                    if seen.openconfig_functions.is_empty() {
                        return no(NotApplicableReason::UndeclaredFunction);
                    }
                    let touched_functions = openconfig_functions_touched(&f);
                    if !touched_functions.is_empty() {
                        verified_functions.extend(touched_functions);
                    }
                    if f.expected.is_empty() {
                        return fail("fragment OpenConfig sans attendu vérifiable".into());
                    }
                }
                if matches!(
                    control,
                    KitControl::Kit06 | KitControl::Kit07 | KitControl::Kit08
                ) && f.expected.is_empty()
                    && (target.nature() != TargetNature::TestkitSimulator
                        || control == KitControl::Kit07
                        || control == KitControl::Kit08)
                {
                    return fail(format!(
                        "{} : fragment sans attendu, aucune preuve de l'effet sur la cible",
                        control.code()
                    ));
                }
                if matches!(
                    control,
                    KitControl::Kit06
                        | KitControl::Kit07
                        | KitControl::Kit08
                        | KitControl::Kit13
                ) && target.nature() != TargetNature::TestkitSimulator
                    && f.return_to_empty.is_none()
                {
                    return no(NotApplicableReason::AbsentProfileData);
                }
                if control == KitControl::Kit07 && f.return_to_empty.is_none() {
                    return no(NotApplicableReason::AbsentProfileData);
                }
                if control == KitControl::Kit08 && f.invalid.is_none() {
                    return no(NotApplicableReason::AbsentProfileData);
                }
                let prior =
                    match limit(probe.read(&[]), options.control_timeout, "lecture initiale").await
                    {
                        Ok(v) => v,
                        Err(e) => return fail(e.to_string()),
                    };
                let before = match limit(
                    probe.requests_received(),
                    options.control_timeout,
                    "journal",
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => return fail(e.to_string()),
                };
                if control == KitControl::Kit06
                    || control == KitControl::Kit07
                    || control == KitControl::Kit08
                    || control == KitControl::Kit13
                {
                    let plan = match limit(
                        server.display_plan(&access.name, &f.apply, origin),
                        options.control_timeout,
                        "plan",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return fail(e.to_string()),
                    };
                    let during =
                        match limit(probe.requests_received(), options.control_timeout, "journal")
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => return fail(e.to_string()),
                        };
                    if log_count(&during) > log_count(&before) {
                        return fail("l'affichage du plan a envoyé une écriture".into());
                    }
                    macro_rules! fail_after_application {
                        ($message:expr) => {{
                            let cleanup = clean_after_failure(
                                server,
                                &access.name,
                                f.return_to_empty.as_ref(),
                                origin,
                                options.control_timeout,
                            )
                            .await;
                            let diagnostic = match cleanup {
                                Some(error) => format!("{} ; {}", $message, error),
                                None => ($message).to_string(),
                            };
                            return fail(diagnostic);
                        }};
                    }
                    let applied = match limit(
                        server.apply(&access.name, &f.apply, origin),
                        options.control_timeout,
                        "application",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => fail_after_application!(e.to_string()),
                    };
                    if !applied.success {
                        fail_after_application!(
                            "le serveur a refusé le fragment d'application".to_string()
                        );
                    }
                    if applied.plan != plan {
                        fail_after_application!(
                            "le plan utilisé diffère du plan affiché".to_string()
                        );
                    }
                    let after =
                        match limit(probe.requests_received(), options.control_timeout, "journal")
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => fail_after_application!(e.to_string()),
                        };
                    if let (Some(RequestSource::Gnmi(_)), Some(RequestSource::Gnmi(_))) =
                        (&before, &after)
                    {
                        if log_count(&after).saturating_sub(log_count(&before)) != 1 {
                            fail_after_application!(
                                "l'application doit envoyer exactement un Set".to_string()
                            );
                        }
                        let Some(RequestSource::Gnmi(j)) = after.as_ref() else {
                            fail_after_application!("journal de requêtes absent".to_string());
                        };
                        if let Some(last) = j.last() {
                            let req = crate::sim_gnmi::decode_set_request(&last.bytes);
                            if let Ok(req) = req {
                                if let Err(diagnostic) =
                                    plan_equal_request(&plan, &req, &f.apply, origin)
                                {
                                    fail_after_application!(diagnostic);
                                }
                                if let Err(diagnostic) =
                                    request_equal_fragment(&req, &f.apply, origin)
                                {
                                    fail_after_application!(diagnostic);
                                }
                                proofs.push(ExchangeProof {
                                    direction: ProofDirection::Sent,
                                    protocole: ProofProtocol::Gnmi,
                                    summary: format!(
                                        "Set reçu : {} opération(s)",
                                        request_to_ops(&req).len()
                                    ),
                                    sha256: hex(&Sha256::digest(&last.bytes)),
                                });
                            } else {
                                fail_after_application!("requête reçue illisible".to_string());
                            }
                        } else {
                            fail_after_application!("journal de requêtes vide".to_string());
                        }
                        proof = Some(ProofLevel::ReceivedBytes);
                    } else {
                        proof = Some(ProofLevel::RereadEffect);
                    }
                    let lu = match limit(
                        probe.read(&[]),
                        options.control_timeout,
                        "relecture après application",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => fail_after_application!(e.to_string()),
                    };
                    if !expected_compliant(&f.expected, &lu) {
                        fail_after_application!("effet observé différent du plan".to_string());
                    }
                    if control == KitControl::Kit07
                        && let Some(ret) = &f.return_to_empty
                    {
                        let r = limit(
                            server.apply(&access.name, ret, origin),
                            options.control_timeout,
                            "retour à vide KIT-07",
                        )
                        .await;
                        if r.as_ref().map(|x| !x.success).unwrap_or(true) {
                            fail_after_application!("retour à vide refusé".to_string());
                        }
                        let reread = limit(
                            probe.read(&[]),
                            options.control_timeout,
                            "relecture après KIT-07",
                        )
                        .await;
                        if reread.as_ref().map(|v| v != &prior).unwrap_or(true) {
                            fail_after_application!("la suppression laisse un résidu".to_string());
                        }
                    }
                    if control == KitControl::Kit08 {
                        if let Some(inv) = &f.invalid {
                            // Le premier `apply` est une preuve indépendante que le
                            // fragment est valable. On remet la cible dans son état initial
                            // avant d'envoyer la transaction volontairement invalide.
                            let Some(ret) = &f.return_to_empty else {
                                fail_after_application!(
                                    "retour à vide absent pour KIT-08".to_string()
                                );
                            };
                            let cancellation = limit(
                                server.apply(&access.name, ret, origin),
                                options.control_timeout,
                                "annulation avant KIT-08",
                            )
                            .await;
                            if cancellation.as_ref().map(|x| !x.success).unwrap_or(true) {
                                fail_after_application!(
                                    "le fragment valide n'a pas pu être défait avant KIT-08"
                                        .to_string()
                                );
                            }
                            let reread_before = limit(
                                probe.read(&[]),
                                options.control_timeout,
                                "relecture avant KIT-08",
                            )
                            .await;
                            if reread_before.as_ref().map(|v| v != &prior).unwrap_or(true) {
                                fail_after_application!(
                                    "l'état initial n'a pas été restauré avant KIT-08".to_string()
                                );
                            }
                            let mut combo = f.apply.clone();
                            combo.replacements.extend(inv.replacements.clone());
                            combo.updates.extend(inv.updates.clone());
                            combo.deletions.extend(inv.deletions.clone());
                            let invalid_path = inv
                                .deletions
                                .first()
                                .cloned()
                                .or_else(|| inv.replacements.first().map(|x| x.path.clone()))
                                .or_else(|| inv.updates.first().map(|x| x.path.clone()));
                            let log_before_combo = limit(
                                probe.requests_received(),
                                options.control_timeout,
                                "journal avant KIT-08",
                            )
                            .await
                            .ok()
                            .flatten();
                            let r = limit(
                                server.apply(&access.name, &combo, origin),
                                options.control_timeout,
                                "transaction invalide KIT-08",
                            )
                            .await;
                            let j = limit(
                                probe.requests_received(),
                                options.control_timeout,
                                "journal après KIT-08",
                            )
                            .await
                            .ok()
                            .flatten();
                            let state = limit(
                                probe.read(&[]),
                                options.control_timeout,
                                "relecture après KIT-08",
                            )
                            .await;
                            if r.as_ref()
                                .map(|x| {
                                    x.success
                                        || invalid_path
                                            .as_ref()
                                            .map(|path| !x.message.contains(path))
                                            .unwrap_or(true)
                                })
                                .unwrap_or(true)
                                || (target.nature() == TargetNature::TestkitSimulator
                                    && log_count(&j) <= log_count(&log_before_combo))
                                || state.as_ref().map(|v| v != &prior).unwrap_or(true)
                            {
                                fail_after_application!(
                                    "échec atomique non démontré ou modification résiduelle"
                                        .to_string()
                                );
                            }
                        }
                        if let Some(ret) = &f.return_to_empty {
                            let cleanup = limit(
                                server.apply(&access.name, ret, origin),
                                options.control_timeout,
                                "retour à vide KIT-08",
                            )
                            .await;
                            if cleanup.as_ref().map(|r| !r.success).unwrap_or(true) {
                                let detail = match cleanup {
                                    Err(e) => format!(": {e}"),
                                    Ok(r) => format!(": {}", r.message),
                                };
                                fail_after_application!(format!(
                                    "retour à vide KIT-08 impossible{detail}"
                                ));
                            }
                        }
                    }
                    if (control == KitControl::Kit06 || control == KitControl::Kit13)
                        && let Some(ret) = &f.return_to_empty
                    {
                        let r = limit(
                            server.apply(&access.name, ret, origin),
                            options.control_timeout,
                            "nettoyage du fragment",
                        )
                        .await;
                        if r.as_ref().map(|x| !x.success).unwrap_or(true) {
                            fail_after_application!("nettoyage du fragment impossible".to_string());
                        }
                    }
                }
            }
            let mut r = simple_result(
                control,
                Verdict::Succeeded,
                None,
                "contrôle des fragments réussi".into(),
                start.elapsed(),
            );
            r.proof_level = proof;
            if control == KitControl::Kit06 {
                r.proofs = proofs;
            }
            if control == KitControl::Kit13
                && !seen
                    .openconfig_functions
                    .iter()
                    .all(|f| verified_functions.contains(&f.as_str()))
            {
                return fail(
                    "une fonction OpenConfig déclarée n'est couverte par aucun fragment".into(),
                );
            }
            Ok(r)
        }
        KitControl::Kit09 => {
            if !seen.confirmed_commit {
                return no(NotApplicableReason::UndeclaredFunction);
            }
            let x = match probe.commit_confirmed_profile(30, profile).await {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            if x.announcement && x.undone_only {
                ok("commit confirmé annulé automatiquement".into())
            } else if access.transport == TargetTransport::Netconf
                && matches!(hostname_profile_configuration(profile), Ok(None))
            {
                fail("profil incomplet : chemin_hostname et namespace_hostname requis".into())
            } else {
                let diagnostic = probe
                    .diagnostic_commit_confirmed()
                    .map(|d| format!("; restauration manuelle: {d}"))
                    .unwrap_or_default();
                fail(format!(
                    "commit confirmé absent ou non défait par l'équipement{diagnostic}"
                ))
            }
        }
        KitControl::Kit10 => {
            if seen.fragments.is_empty() {
                return no(NotApplicableReason::AbsentProfileData);
            }
            let sync = server.verify_sync(&access.name).await;
            if !matches!(sync, Ok(SyncState::InSync)) {
                return fail("serveur déjà hors synchronisation avant l'essai".into());
            }
            let fragments = match load_fragments(profile, seen) {
                Ok(f) => f,
                Err(e) => return fail(e.to_string()),
            };
            let prior =
                match limit(probe.read(&[]), options.control_timeout, "lecture KIT-10").await {
                    Ok(v) => v,
                    Err(e) => return fail(e.to_string()),
                };
            let Some(path) = fragments
                .iter()
                .flat_map(|f| &f.expected)
                .find_map(|a| present_path(&prior, &a.path))
            else {
                return fail("aucun chemin de fragment présent sur la cible pour KIT-10".into());
            };
            let Some(valeur_initiale) = value_path(&prior, &path).cloned() else {
                return fail("chemin de test absent avant l'écart hors bande".into());
            };
            let value_test = match &valeur_initiale {
                Value::Number(n) if n.as_i64().is_some() => {
                    serde_json::json!(n.as_i64().unwrap_or_default().saturating_add(1))
                }
                Value::Number(n) if n.as_u64().is_some() => {
                    serde_json::json!(n.as_u64().unwrap_or_default().saturating_add(1))
                }
                Value::Bool(b) => Value::Bool(!b),
                Value::String(s) => Value::String(format!("{s}-kit")),
                _ => return fail("type de valeur du chemin KIT-10 non modifiable".into()),
            };
            if limit(
                probe.modify_out_of_band(&path, &value_test),
                options.control_timeout,
                "écriture hors bande",
            )
            .await
            .is_err()
            {
                let _ = limit(
                    probe.modify_out_of_band(&path, &valeur_initiale),
                    options.control_timeout,
                    "restauration après échec KIT-10",
                )
                .await;
                return fail("écriture hors bande impossible".into());
            }
            let detected = matches!(
                limit(
                    server.verify_sync(&access.name),
                    options.control_timeout,
                    "vérification de synchronisation",
                )
                .await,
                Ok(SyncState::OutOfSync { ref drifts }) if drifts.iter().any(|c| c == &path)
            );
            let restoration = limit(
                probe.modify_out_of_band(&path, &valeur_initiale),
                options.control_timeout,
                "restauration KIT-10",
            )
            .await;
            if restoration.is_err() {
                return fail("restauration de l'état après KIT-10 impossible".into());
            }
            if detected {
                ok("écart hors bande détecté et valeur restaurée".into())
            } else {
                fail("écart hors bande non détecté".into())
            }
        }
        KitControl::Kit11 => {
            let Some(mode) = seen.defaults_mode.as_deref() else {
                return no(NotApplicableReason::UndeclaredFunction);
            };
            if access.transport == TargetTransport::Gnmi {
                return no(NotApplicableReason::UndeclaredFunction);
            }
            let caps = probe.capabilities().await;
            if caps
                .as_ref()
                .map(|c| !c.default_modes.iter().any(|m| m == mode))
                .unwrap_or(true)
            {
                return fail("mode with-defaults non annoncé par la cible".into());
            }
            let rendered = match probe.read_with_defaults(mode).await {
                Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                _ => return fail("lecture with-defaults vide ou impossible".into()),
            };
            let report_all = if matches!(mode, "report-all" | "report-all-tagged") {
                rendered.clone()
            } else {
                match probe.read_with_defaults("report-all").await {
                    Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                    _ => return fail("lecture report-all vide ou impossible".into()),
                }
            };
            let trim = if mode == "trim" {
                rendered.clone()
            } else {
                match probe.read_with_defaults("trim").await {
                    Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                    _ => return fail("lecture trim vide ou impossible".into()),
                }
            };
            fn contains_all(complete: &Value, reduced: &Value) -> bool {
                match (complete, reduced) {
                    (Value::Object(a), Value::Object(b)) => b
                        .iter()
                        .all(|(k, v)| a.get(k).is_some_and(|x| contains_all(x, v))),
                    (Value::Array(a), Value::Array(b)) => {
                        b.len() <= a.len() && b.iter().zip(a).all(|(x, y)| contains_all(y, x))
                    }
                    (a, b) => a == b,
                }
            }
            let defaults_exposed = report_all != trim && contains_all(&report_all, &trim);
            let conformant = match mode {
                "trim" => rendered == trim && defaults_exposed,
                "report-all" | "report-all-tagged" => rendered == report_all && defaults_exposed,
                "explicit" => {
                    contains_all(&rendered, &trim)
                        && contains_all(&report_all, &rendered)
                        && defaults_exposed
                }
                _ => false,
            };
            if conformant {
                ok("mode with-defaults conforme".into())
            } else {
                fail("mode with-defaults déclaré différent du comportement".into())
            }
        }
        KitControl::Kit12 => {
            if probe.render_silent(true).await.is_err() {
                return no(NotApplicableReason::UnsuitableTarget);
            }
            let silent_start = Instant::now();
            let response =
                tokio::time::timeout(options.silent_timeout, server.sync_from(&access.name))
                    .await;
            let avail = server.available().await;
            let restored = probe.render_silent(false).await;
            let expire =
                matches!(response, Ok(Err(TestkitError::TimeoutExceeded { .. }))) || response.is_err();
            if restored.is_err()
                || !expire
                || silent_start.elapsed() > options.silent_timeout
                || avail != Ok(true)
            {
                fail("le délai ou la disponibilité du serveur n'est pas respecté".into())
            } else {
                ok("la cible muette expire dans le délai et le serveur reste disponible".into())
            }
        }
        KitControl::Kit14 => {
            let t = Instant::now();
            let reading = probe.read(&[]).await;
            let duration = t.elapsed();
            let mut r = simple_result(
                control,
                Verdict::Succeeded,
                None,
                "mesure informative de lecture complète".into(),
                duration,
            );
            if let Ok(value) = reading {
                let bytes = serde_json::to_vec(&value).unwrap_or_default();
                r.proofs.push(ExchangeProof {
                    direction: ProofDirection::Received,
                    protocole: match access.transport {
                        TargetTransport::Gnmi => ProofProtocol::Gnmi,
                        TargetTransport::Netconf => ProofProtocol::Netconf,
                    },
                    summary: format!("lecture complète : {} ms", duration.as_millis()),
                    sha256: hex(&Sha256::digest(bytes)),
                });
            }
            Ok(r)
        }
    }
}

fn contains_secret_field(text: &str) -> bool {
    let secrets = [
        "password",
        "passwd",
        "secret",
        "key",
        "community",
        "token",
        "jeton",
        "mot_de_passe",
        "cle_privee",
        "api_key",
    ];
    for chunk in text.split(['\n', ',', '{', '}']) {
        let chunk = chunk.trim().trim_start_matches('-').trim();
        let Some((key, _)) = chunk.split_once(':').or_else(|| chunk.split_once('=')) else {
            continue;
        };
        let key = key.trim().trim_matches(['"', '\'', ' ']);
        let compacted = key
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect::<String>();
        let mut tokens = Vec::new();
        let mut token = String::new();
        for (index, c) in key.chars().enumerate() {
            if (!c.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && index > 0))
                && !token.is_empty()
            {
                tokens.push(token.to_ascii_lowercase());
                token.clear();
            }
            if c.is_ascii_alphanumeric() {
                token.push(c);
            }
        }
        if !token.is_empty() {
            tokens.push(token.to_ascii_lowercase());
        }
        if secrets.iter().any(|s| tokens.iter().any(|part| part == s))
            || ["motdepasse", "cleprivee", "apikey"].contains(&compacted.as_str())
            || compacted.starts_with("secret")
        {
            return true;
        }
    }
    false
}

fn simple_result(
    control: KitControl,
    verdict: Verdict,
    reason_not_applicable: Option<NotApplicableReason>,
    diagnostic: String,
    duration: Duration,
) -> ControlResult {
    ControlResult {
        control,
        verdict,
        reason_not_applicable,
        proof_level: None,
        duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        diagnostic: diagnostic.chars().take(4096).collect(),
        proofs: Vec::new(),
    }
}
async fn clean_after_failure(
    server: &dyn ServerDriver,
    device: &str,
    returned: Option<&OperationsFragment>,
    origin: Option<&str>,
    timeout: Duration,
) -> Option<String> {
    let returned = returned?;
    match limit(
        server.apply(device, returned, origin),
        timeout,
        "retour à vide après erreur",
    )
    .await
    {
        Ok(outcome) if outcome.success => None,
        Ok(_) => Some("retour à vide refusé".to_string()),
        Err(error) => Some(format!("retour à vide impossible : {error}")),
    }
}

async fn limit<F, T>(f: F, d: Duration, operation: &str) -> Result<T, TestkitError>
where
    F: std::future::Future<Output = Result<T, TestkitError>>,
{
    match tokio::time::timeout(d, f).await {
        Ok(r) => r,
        Err(_) => Err(TestkitError::TimeoutExceeded {
            operation: operation.to_string(),
        }),
    }
}
fn target_summary(c: &VerificationTarget) -> TargetSummary {
    let a = c.access();
    let (nature, reference) = match c {
        VerificationTarget::TestkitSimulator(_) => (TargetNature::TestkitSimulator, None),
        VerificationTarget::ImageBuilder { image, .. } => {
            (TargetNature::ImageBuilder, Some(image.clone()))
        }
        VerificationTarget::RealHardware { reference, .. } => {
            (TargetNature::RealHardware, Some(reference.clone()))
        }
    };
    TargetSummary {
        nature,
        transport: a.transport,
        address: a.address.clone(),
        reference,
    }
}
fn timestamp_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}
fn load_fragments(
    profile: &ProfilePath,
    seen: &SeenProfile,
) -> Result<Vec<FragmentKit>, TestkitError> {
    seen.fragments
        .iter()
        .map(|f| FragmentKit::do_load(profile, f))
        .collect()
}

fn openconfig_functions_touched(fragment: &FragmentKit) -> Vec<&'static str> {
    let paths = fragment
        .apply
        .deletions
        .iter()
        .chain(fragment.apply.replacements.iter().map(|x| &x.path))
        .chain(fragment.apply.updates.iter().map(|x| &x.path))
        .chain(fragment.expected.iter().map(|x| &x.path));
    let mut functions = Vec::new();
    for path in paths {
        let c = path.to_ascii_lowercase();
        let function = if c.contains("/interfaces/") {
            Some("interfaces")
        } else if c.contains("/bgp") || c.contains("/protocols/protocol[identifier=bgp]") {
            Some("bgp")
        } else if c.contains("/vlans/") {
            Some("vlan")
        } else if c.contains("/static-routes/") || c.contains("/static-routes[") {
            Some("routage-statique")
        } else {
            None
        };
        if let Some(function) = function
            && !functions.contains(&function)
        {
            functions.push(function);
        }
    }
    functions
}

fn required_modules(profile: &ProfilePath) -> Result<Vec<String>, TestkitError> {
    let text = fs::read_to_string(profile.profile_file())
        .map_err(|e| profile_error(&profile.profile_file(), e.to_string()))?;
    let v: Value = yaml_serde::from_str(&text)
        .map_err(|_| profile_error(&profile.profile_file(), "YAML invalide"))?;
    Ok(v.get("modules")
        .and_then(|m| m.get("departure"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default())
}
fn recognition_required(profile: &ProfilePath) -> Vec<String> {
    let text = fs::read_to_string(profile.profile_file()).unwrap_or_default();
    let Ok(v) = yaml_serde::from_str::<Value>(&text) else {
        return Vec::new();
    };
    v.get("recognition")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
fn log_count(j: &Option<RequestSource>) -> usize {
    match j {
        Some(RequestSource::Gnmi(v)) => v.len(),
        Some(RequestSource::Netconf(v)) => v.len(),
        None => 0,
    }
}
fn expected_compliant(expected_all: &[ExpectedFragment], v: &Value) -> bool {
    expected_all.iter().all(|a| match &a.value {
        ExpectedValue::Present(x) => value_path(v, &a.path) == Some(x),
        ExpectedValue::Absent => value_path(v, &a.path).is_none(),
    })
}
fn value_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(value) = v.get(path) {
        return Some(value);
    }
    let c = parse_local_path(path).ok()?;
    let mut cur = v;
    for e in c.elements {
        let mut next = cur.get(&e.name);
        if let Some(keys) = cur.get(&e.name).and_then(Value::as_array) {
            next = keys.iter().find(|item| {
                e.keys.iter().all(|(k, x)| {
                    item.get(k).map(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| v.to_string())
                    }) == Some(x.clone())
                })
            });
        }
        cur = next?;
    }
    Some(cur)
}

fn hostname_probe_visible(configuration: &Value, path: &str, probe: &str) -> bool {
    value_path(configuration, path) == Some(&Value::String(probe.to_string()))
}

fn present_path(v: &Value, path: &str) -> Option<String> {
    if v.get(path).is_some() {
        return Some(path.to_string());
    }
    let parsed = parse_local_path(path).ok()?;
    let mut cur = v;
    let mut rendered = String::new();
    for element in parsed.elements {
        let child = cur.get(&element.name)?;
        rendered.push('/');
        rendered.push_str(&element.name);
        if let Some(items) = child.as_array() {
            let item = items
                .iter()
                .find(|item| {
                    element.keys.iter().all(|(k, expected)| {
                        item.get(k).map(|x| {
                            x.as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| x.to_string())
                        }) == Some(expected.clone())
                    })
                })
                .or_else(|| items.first())?;
            let object = item.as_object()?;
            for key in element.keys.keys() {
                let value = object.get(key)?;
                let value = value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string());
                rendered.push('[');
                rendered.push_str(key);
                rendered.push('=');
                for cur_path in value.chars() {
                    if cur_path == ']' || cur_path == '\\' {
                        rendered.push('\\');
                    }
                    rendered.push(cur_path);
                }
                rendered.push(']');
            }
            cur = item;
        } else {
            if !element.keys.is_empty() {
                return None;
            }
            cur = child;
        }
    }
    Some(rendered)
}

/// Calcule `(level_reached, level_assigned, certification)` à partir de la nature de la cible,
/// des résultats et du caractère partiel de l'audit. Fonction pure, **sans signature en entrée** :
/// le kit n'attribue jamais `certifie`.
///
/// Règles, dans cet ordre :
///
/// 1. Audit **partiel** : `(Community, None, NoneEntry)` : on ne touche pas au registre.
/// 2. Un contrôle **obligatoire** (`KIT-01` à `KIT-13`) `Failed` : `(Communautaire,
///    Some(Communautaire), Aucune)` (`n04`).
/// 3. Un contrôle obligatoire absent ou `NotApplicable` pour une raison autre que
///    `UndeclaredFunction` (contrôle manquant) : même résultat qu'en 2.
/// 4. Tout passe. `TestkitSimulator` : `(Community, Some(Community), NoneEntry)` (`n01`).
/// 5. `ImageBuilder` : `(Simulator, Some(Simulator), NoneEntry)` (`n02`).
/// 6. `RealHardware` : `(Certified, None, Proposed)` : `certifie` est **proposé**, le registre garde
///    son niveau (`n03`).
pub fn compute_levels(
    nature: TargetNature,
    checks: &[ControlResult],
    partial: bool,
) -> (SupportLevel, Option<SupportLevel>, CertificationState) {
    if partial {
        return (
            SupportLevel::Community,
            None,
            CertificationState::NoneEntry,
        );
    }
    for c in KitControl::all()
        .into_iter()
        .filter(KitControl::mandatory)
    {
        match checks.iter().find(|r| r.control == c) {
            Some(r) if r.verdict == Verdict::Failed => {
                return (
                    SupportLevel::Community,
                    Some(SupportLevel::Community),
                    CertificationState::NoneEntry,
                );
            }
            Some(r)
                if r.verdict == Verdict::NotApplicable
                    && r.reason_not_applicable
                        != Some(NotApplicableReason::UndeclaredFunction) =>
            {
                return (
                    SupportLevel::Community,
                    Some(SupportLevel::Community),
                    CertificationState::NoneEntry,
                );
            }
            None => {
                return (
                    SupportLevel::Community,
                    Some(SupportLevel::Community),
                    CertificationState::NoneEntry,
                );
            }
            _ => {}
        }
    }
    match nature {
        TargetNature::TestkitSimulator => (
            SupportLevel::Community,
            Some(SupportLevel::Community),
            CertificationState::NoneEntry,
        ),
        TargetNature::ImageBuilder => (
            SupportLevel::Simulator,
            Some(SupportLevel::Simulator),
            CertificationState::NoneEntry,
        ),
        TargetNature::RealHardware => (SupportLevel::Certified, None, CertificationState::Proposed),
    }
}

// ---------------------------------------------------------------------------
// Registre
// ---------------------------------------------------------------------------

/// État d'un profil dans le registre, comparé à l'empreinte actuelle du dossier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileRegistryState {
    /// Le profil n'est pas inscrit.
    Absent,
    /// Inscrit, empreinte identique : le niveau tient.
    UpToDate {
        /// Niveau inscrit.
        level: SupportLevel,
    },
    /// Inscrit, mais le dossier a changé depuis l'audit : **à revalider**. Le niveau inscrit n'est
    /// plus une preuve.
    ToRevalidate {
        /// Niveau inscrit avant le changement.
        previous_level: SupportLevel,
    },
    /// Entrée incohérente : `certifie` sans signature, ou dont la signature ne porte pas l'empreinte
    /// du profil inscrite, ou dont le signataire manque. **Le niveau n'est pas une preuve.**
    Incoherent {
        /// Pourquoi (sans secret).
        reason: String,
    },
}

/// Inscrit le résultat d'un audit dans `profiles/registry.yaml` (créé s'il n'existe pas).
///
/// Format (version 1) : une entrée par profil sous `profiles:` ; le détail est en section 3.6 du
/// contrat. Règles :
///
/// - **n'altère que l'entrée du profil** : les autres entrées gardent leur contenu et leur ordre
///   (les **commentaires** du fichier sont perdus : limite connue) ;
/// - écriture **atomique** (fichier temporaire dans le même dossier, puis renommage) ; pas de
///   verrou entre processus (les paquets qui l'écrivent sont en série) ;
/// - **audit partiel** (`report.partial()`) : **n'écrit rien** (un audit partiel ne dégrade pas un
///   niveau supérieur et n'en donne pas) ;
/// - **audit sur `TestkitSimulator`** : ne baisse **jamais** un niveau existant (`simulator` ou
///   `certifie`), même en cas d'échec : l'entrée existante reste telle quelle (niveau, empreinte,
///   signature) ; sans entrée, elle est créée avec `community` ;
/// - **échec obligatoire** (image ou matériel) : le niveau devient `community` ; la signature
///   humaine éventuelle est **retirée** ;
/// - sinon le niveau inscrit est `level_assigned`, **jamais plus haut** ; **sauf** un `certifie`
///   déjà inscrit avec la **même empreinte de profil**, qui reste (avec sa signature) ; toute autre
///   modification de niveau ou d'empreinte **retire la signature** ;
/// - `RealHardware` sans signature (`level_assigned` est `None`) : le niveau déjà inscrit **ne
///   change pas** ; une `proposal` (`level: certifie`, `rapport_sha256` = empreinte proposée,
///   `en_attente_signature: true`) est écrite ;
/// - `a_revalider` est mis à `false` ; la date et l'empreinte du profil sont celles du rapport.
///
/// Erreur : [`TestkitError::Registry`] (YAML illisible, `version_format` inconnue, écriture
/// impossible). Le fichier n'est **pas** modifié en cas d'erreur.
pub fn update_registry(
    registry_path: &Path,
    report: &ConformanceReport,
) -> Result<(), TestkitError> {
    if report.partial() {
        return Ok(());
    }
    if !sha_valid(&report.profile().fingerprint_sha256) {
        return Err(registry_error(
            registry_path,
            "empreinte de profil absente ou invalide",
        ));
    }
    let mut root = read_registry(registry_path)?;
    let profiles = root
        .get_mut("profiles")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| registry_error(registry_path, "profils doit être un objet"))?;
    let name = &report.profile().name;
    let existing = profiles.get(name).cloned();
    if report.target().nature == TargetNature::TestkitSimulator {
        if existing.is_none() {
            profiles.insert(
                name.clone(),
                registry_json_entry(report, SupportLevel::Community, None),
            );
        }
        return if existing.is_none() {
            write_registry_atomic(registry_path, &root)
        } else {
            Ok(())
        };
    }
    if matches!(
        report.level_reached(),
        SupportLevel::Simulator | SupportLevel::Certified
    ) && let Some(entry) = existing.as_ref()
        && entry.get("level").and_then(Value::as_str) == Some("certifie")
        && entry.get("fingerprint_profile").and_then(Value::as_str)
            == Some(&report.profile().fingerprint_sha256)
        && entry.get("signature_humaine").is_some()
    {
        return Ok(());
    }
    if report.certification() == CertificationState::Proposed
        && report.level_reached() == SupportLevel::Certified
    {
        let report_hash = report.fingerprint_proposed()?;
        let mut entry = existing
            .unwrap_or_else(|| registry_json_entry(report, SupportLevel::Community, None));
        if let Some(o) = entry.as_object_mut() {
            o.insert(
                "fingerprint_profile".into(),
                Value::String(report.profile().fingerprint_sha256.clone()),
            );
            if o.get("signature_humaine")
                .and_then(|s| s.get("fingerprint_profile"))
                .and_then(Value::as_str)
                != Some(&report.profile().fingerprint_sha256)
            {
                o.remove("signature_humaine");
                if o.get("level").and_then(Value::as_str) == Some("certifie") {
                    o.insert("level".into(), Value::String("communautaire".into()));
                }
            }
            o.insert("proposition".into(),serde_json::json!({"level":"certifie","rapport_sha256":report_hash,"en_attente_signature":true}));
        }
        profiles.insert(name.clone(), entry);
    } else {
        let level = report
            .level_assigned()
            .unwrap_or(SupportLevel::Community);
        let report_json = mask_secrets(&report.to_json()?, &[]);
        let mut entry = registry_json_entry(report, level, Some(report_json));
        if matches!(
            report.level_reached(),
            SupportLevel::Simulator | SupportLevel::Certified
        ) && let Some(old) = existing
            && old.get("level").and_then(Value::as_str) == Some("certifie")
            && old.get("fingerprint_profile").and_then(Value::as_str)
                == Some(&report.profile().fingerprint_sha256)
            && let Some(sig) = old.get("signature_humaine")
            && let Some(o) = entry.as_object_mut()
        {
            o.insert("level".into(), Value::String("certifie".into()));
            o.insert("signature_humaine".into(), sig.clone());
        }
        profiles.insert(name.clone(), entry);
    }
    write_registry_atomic(registry_path, &root)
}

/// Applique une signature humaine à une **proposition** du registre. Vérifie : la proposition
/// existe ; `signature.fingerprint_report` égale celle de la proposition ; `signature.fingerprint_profile`
/// égale l'empreinte inscrite **et l'empreinte courante du dossier** (`profile`) ; le signataire est
/// dans `authorized_signers` (**liste vide : refus** : en J5 la liste n'existe pas encore, donc
/// `certifie` reste manuel). Puis inscrit `level: certifie` et le bloc `signature_humaine`, et
/// retire la proposition. Toute violation : [`TestkitError::Signature`], rien n'est écrit.
pub fn apply_human_signature(
    registry_path: &Path,
    profile: &ProfilePath,
    signature: &HumanSignature,
    authorized_signers: &[String],
) -> Result<(), TestkitError> {
    if authorized_signers.is_empty()
        || !authorized_signers
            .iter()
            .any(|s| s == &signature.signer)
    {
        return Err(TestkitError::Signature {
            reason: "signataire non autorisé".into(),
        });
    }
    if !sha_valid(&signature.fingerprint_profile) || !sha_valid(&signature.fingerprint_report) {
        return Err(TestkitError::Signature {
            reason: "empreinte invalide".into(),
        });
    }
    let current = fingerprint_profile(profile).map_err(|_| TestkitError::Signature {
        reason: "empreinte courante du profil illisible".into(),
    })?;
    let mut root = read_registry(registry_path)?;
    let profiles = root
        .get_mut("profiles")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| TestkitError::Signature {
            reason: "registre sans profils".into(),
        })?;
    let entry =
        profiles
            .get_mut(&profile.folder_name())
            .ok_or_else(|| TestkitError::Signature {
                reason: "profil absent du registre".into(),
            })?;
    let prop = entry
        .get("proposition")
        .ok_or_else(|| TestkitError::Signature {
            reason: "proposition absente".into(),
        })?;
    if prop.get("level").and_then(Value::as_str) != Some("certifie")
        || prop.get("rapport_sha256").and_then(Value::as_str) != Some(&signature.fingerprint_report)
        || entry.get("fingerprint_profile").and_then(Value::as_str)
            != Some(&signature.fingerprint_profile)
        || current != signature.fingerprint_profile
    {
        return Err(TestkitError::Signature {
            reason: "la signature ne correspond pas à la proposition et au profil courant".into(),
        });
    }
    let o = entry
        .as_object_mut()
        .ok_or_else(|| TestkitError::Signature {
            reason: "entrée de registre invalide".into(),
        })?;
    o.insert("level".into(), Value::String("certifie".into()));
    o.insert("signature_humaine".into(),serde_json::json!({"signer":signature.signer,"date":signature.date,"fingerprint_profile":signature.fingerprint_profile,"fingerprint_report":signature.fingerprint_report}));
    o.remove("proposition");
    write_registry_atomic(registry_path, &root)
}

/// Lit l'état d'un profil dans le registre et le compare à l'empreinte actuelle du dossier. Un
/// registre absent donne `Absent` ; un registre illisible une erreur. **Contrôle la signature** :
/// une entrée `certifie` dont le bloc `signature_humaine` manque ou ne porte pas l'empreinte
/// inscrite est `Incoherent`. N'écrit rien.
pub fn profile_registry_state(
    registry_path: &Path,
    profile_name: &str,
    fingerprint_current: &str,
) -> Result<ProfileRegistryState, TestkitError> {
    if !registry_path.exists() {
        return Ok(ProfileRegistryState::Absent);
    }
    let root = read_registry(registry_path)?;
    let Some(entry) = root.get("profiles").and_then(|p| p.get(profile_name)) else {
        return Ok(ProfileRegistryState::Absent);
    };
    let level = entry
        .get("level")
        .and_then(Value::as_str)
        .and_then(SupportLevel::from_text)
        .ok_or_else(|| registry_error(registry_path, "niveau absent ou invalide"))?;
    if level == SupportLevel::Certified {
        let Some(sig) = entry.get("signature_humaine") else {
            return Ok(ProfileRegistryState::Incoherent {
                reason: "niveau certifie sans signature humaine".into(),
            });
        };
        if sig.get("fingerprint_profile").and_then(Value::as_str)
            != entry.get("fingerprint_profile").and_then(Value::as_str)
            || sig
                .get("signer")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
        {
            return Ok(ProfileRegistryState::Incoherent {
                reason: "signature humaine incohérente".into(),
            });
        }
    }
    if entry.get("fingerprint_profile").and_then(Value::as_str) != Some(fingerprint_current) {
        return Ok(ProfileRegistryState::ToRevalidate {
            previous_level: level,
        });
    }
    Ok(ProfileRegistryState::UpToDate { level })
}

fn profile_error(path: &Path, reason: impl Into<String>) -> TestkitError {
    TestkitError::Profile {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}
fn fragment_error(file: &str, reason: impl Into<String>) -> TestkitError {
    TestkitError::Fragment {
        file: file.to_string(),
        reason: reason.into(),
    }
}
fn protocole(reason: impl Into<String>) -> TestkitError {
    TestkitError::Protocol {
        reason: reason.into(),
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn collect_files(
    base: &Path,
    folder: &Path,
    outcome: &mut Vec<(String, PathBuf)>,
) -> Result<(), TestkitError> {
    let entries = fs::read_dir(folder).map_err(|e| profile_error(folder, e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| profile_error(folder, e.to_string()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| profile_error(&path, e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(profile_error(&path, "lien symbolique interdit"));
        }
        if meta.is_dir() {
            collect_files(base, &path, outcome)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|_| profile_error(&path, "chemin hors profil"))?
                .to_string_lossy()
                .replace('\\', "/");
            outcome.push((rel, path));
        } else {
            return Err(profile_error(&path, "type de fichier interdit"));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFragment {
    format: u32,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    namespaces: BTreeMap<String, String>,
    apply: Option<RawOps>,
    #[serde(default)]
    expected: Vec<RawExpected>,
    #[serde(default)]
    return_to_empty: Option<RawOps>,
    #[serde(default)]
    invalid: Option<RawOps>,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawOps {
    #[serde(default)]
    deletions: Vec<String>,
    #[serde(default)]
    replacements: Vec<RawValue>,
    #[serde(default)]
    updates: Vec<RawValue>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawValue {
    path: String,
    value: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExpected {
    path: String,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    absent: Option<bool>,
}
fn ops_convert(x: RawOps) -> OperationsFragment {
    OperationsFragment {
        deletions: x.deletions,
        replacements: x
            .replacements
            .into_iter()
            .map(|v| ValueToPath {
                path: v.path,
                value: v.value,
            })
            .collect(),
        updates: x
            .updates
            .into_iter()
            .map(|v| ValueToPath {
                path: v.path,
                value: v.value,
            })
            .collect(),
    }
}
fn parse_fragment(text: &str, file: &str) -> Result<FragmentKit, TestkitError> {
    if text.len() > 1024 * 1024 {
        return Err(fragment_error(file, "fragment supérieur à 1 Mio"));
    }
    let low = text.to_ascii_lowercase();
    if ["mot_de_passe:", "secret:", "cle_privee:", "jeton:"]
        .iter()
        .any(|m| low.contains(m))
    {
        return Err(fragment_error(file, "champ sensible interdit"));
    }
    let b: RawFragment =
        yaml_serde::from_str(text).map_err(|e| fragment_error(file, e.to_string()))?;
    if b.format != 1 || b.name.is_empty() {
        return Err(fragment_error(file, "format ou nom invalide"));
    }
    let mut total = 0usize;
    let apply = ops_convert(
        b.apply
            .ok_or_else(|| fragment_error(file, "appliquer absent"))?,
    );
    total = total.saturating_add(
        apply.deletions.len() + apply.replacements.len() + apply.updates.len(),
    );
    let ret = b.return_to_empty.map(ops_convert);
    let inv = b.invalid.map(ops_convert);
    total = total
        .saturating_add(ret.as_ref().map_or(0, |o| {
            o.deletions.len() + o.replacements.len() + o.updates.len()
        }))
        .saturating_add(inv.as_ref().map_or(0, |o| {
            o.deletions.len() + o.replacements.len() + o.updates.len()
        }))
        .saturating_add(b.expected.len());
    if total > 1000 {
        return Err(fragment_error(file, "plus de 1 000 opérations"));
    }
    let mut expected_all = Vec::new();
    for a in b.expected {
        match (a.value, a.absent) {
            (Some(v), None | Some(false)) => expected_all.push(ExpectedFragment {
                path: a.path,
                value: ExpectedValue::Present(v),
            }),
            (None, Some(true)) => expected_all.push(ExpectedFragment {
                path: a.path,
                value: ExpectedValue::Absent,
            }),
            _ => {
                return Err(fragment_error(
                    file,
                    "attendu doit avoir valeur ou absent: true",
                ));
            }
        }
    }
    for op in apply
        .replacements
        .iter()
        .chain(&apply.updates)
        .chain(
            ret.iter()
                .flat_map(|o| o.replacements.iter().chain(&o.updates)),
        )
        .chain(
            inv.iter()
                .flat_map(|o| o.replacements.iter().chain(&o.updates)),
        )
    {
        parse_local_path(&op.path)
            .map_err(|_| fragment_error(file, "chemin d'opération invalide"))?;
    }
    Ok(FragmentKit {
        name: b.name,
        description: b.description,
        origin: b.origin,
        namespaces: b.namespaces,
        apply: apply,
        expected: expected_all,
        return_to_empty: ret,
        invalid: inv,
        file: file.to_string(),
    })
}

fn ops_requested(
    ops: &OperationsFragment,
    origin: Option<&str>,
) -> Result<Vec<(DisplayedKind, ControlPath, Option<Value>)>, TestkitError> {
    let mut out = Vec::new();
    for c in &ops.deletions {
        let mut p = parse_local_path(c)?;
        if p.origin.is_none() {
            p.origin = origin.map(str::to_string);
        }
        out.push((DisplayedKind::Deletion, p, None));
    }
    for (items, g) in [
        (&ops.replacements, DisplayedKind::Replacement),
        (&ops.updates, DisplayedKind::Update),
    ] {
        for v in items {
            let mut p = parse_local_path(&v.path)?;
            if p.origin.is_none() {
                p.origin = origin.map(str::to_string);
            }
            out.push((g, p, Some(v.value.clone())));
        }
    }
    Ok(out)
}
fn request_to_ops(d: &SetRequest) -> Vec<(DisplayedKind, ControlPath, Option<Value>)> {
    let mut o = Vec::new();
    for p in &d.deletions {
        o.push((DisplayedKind::Deletion, p.clone(), None));
    }
    for (vs, g) in [
        (&d.replacements, DisplayedKind::Replacement),
        (&d.updates, DisplayedKind::Update),
    ] {
        for v in vs {
            o.push((g, v.path.clone(), v.value.to_json().ok()));
        }
    }
    o
}

fn parse_local_path(text: &str) -> Result<ControlPath, TestkitError> {
    let (origin, body) = if let Some(i) = text.find(':').filter(|_| !text.starts_with('/')) {
        (Some(text[..i].to_string()), &text[i + 1..])
    } else {
        (None, text)
    };
    if !body.starts_with('/') || body.len() > 8192 {
        return Err(protocole("chemin absolu invalide"));
    }
    if body == "/" {
        return Ok(ControlPath {
            origin,
            elements: Vec::new(),
        });
    }
    let mut elements = Vec::new();
    for segment in body.split('/').skip(1) {
        if segment.is_empty() {
            return Err(protocole("segment de chemin vide"));
        }
        let mut chars = segment.chars().peekable();
        let mut name = String::new();
        let mut keys = BTreeMap::new();
        for c in chars.by_ref() {
            if c == '[' {
                break;
            }
            name.push(c);
        }
        if name.is_empty() {
            return Err(protocole("nom d'élément absent"));
        }
        while chars.peek().is_some() {
            let mut key = String::new();
            let mut equal = false;
            for c in chars.by_ref() {
                if c == '=' {
                    equal = true;
                    break;
                }
                if c == ']' {
                    return Err(protocole("prédicat invalide"));
                }
                key.push(c);
            }
            if !equal || key.is_empty() {
                return Err(protocole("clé de prédicat invalide"));
            }
            let mut value = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    value.push(
                        chars
                            .next()
                            .ok_or_else(|| protocole("échappement final dans le chemin"))?,
                    );
                } else if c == ']' {
                    closed = true;
                    break;
                } else {
                    value.push(c);
                }
            }
            if !closed || keys.insert(key, value).is_some() {
                return Err(protocole("prédicat invalide ou dupliqué"));
            }
            if chars.peek() == Some(&'[') {
                chars.next();
            } else if chars.peek().is_some() {
                return Err(protocole("texte après prédicat"));
            }
        }
        elements.push(crate::sim_gnmi::ControlItem { name, keys });
    }
    Ok(ControlPath { origin, elements })
}

fn registry_error(path: &Path, reason: impl Into<String>) -> TestkitError {
    TestkitError::Registry {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}
fn read_registry(path: &Path) -> Result<Value, TestkitError> {
    if !path.exists() {
        return Ok(serde_json::json!({"version_format":1,"profiles":{}}));
    }
    let meta = fs::metadata(path).map_err(|e| registry_error(path, e.to_string()))?;
    if meta.len() > 4 * 1024 * 1024 {
        return Err(registry_error(path, "registre supérieur à 4 Mio"));
    }
    let content = fs::read_to_string(path).map_err(|e| registry_error(path, e.to_string()))?;
    let v: Value =
        yaml_serde::from_str(&content).map_err(|_| registry_error(path, "YAML illisible"))?;
    if v.get("version_format").and_then(Value::as_u64) != Some(1) {
        return Err(registry_error(path, "version_format inconnue"));
    }
    if !v.get("profiles").is_some_and(Value::is_object) {
        return Err(registry_error(path, "profils doit être un objet"));
    }
    Ok(v)
}
fn registry_json_entry(
    r: &ConformanceReport,
    level: SupportLevel,
    json: Option<String>,
) -> Value {
    let success = r
        .checks()
        .iter()
        .filter(|c| c.verdict == Verdict::Succeeded)
        .count();
    let failed_items = r
        .checks()
        .iter()
        .filter(|c| c.verdict == Verdict::Failed)
        .count();
    let na = r
        .checks()
        .iter()
        .filter(|c| c.verdict == Verdict::NotApplicable)
        .count();
    let e = serde_json::json!({"level":level.text(),"fingerprint_profile":r.profile().fingerprint_sha256,"version_kit":VERSION_KIT,"date":r.timestamp(),"target":text_nature(r.target().nature),"rapport_sha256":json.as_ref().map(|s|hex(&Sha256::digest(s.as_bytes()))).unwrap_or_default(),"controles":{"reussis":success,"echoues":failed_items,"non_applicables":na},"a_revalider":false});
    e
}
fn write_registry_atomic(path: &Path, value: &Value) -> Result<(), TestkitError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| registry_error(path, e.to_string()))?;
    }
    let text = yaml_serde::to_string(value)
        .map_err(|_| registry_error(path, "sérialisation YAML impossible"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .unwrap_or(std::ffi::OsStr::new("registre.yaml"));
    let temp = path.with_file_name(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        stamp
    ));
    let result = (|| {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|e| registry_error(path, e.to_string()))
}
fn sha_valid(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn percent_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(char::from(b));
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}
fn text_nature(n: TargetNature) -> &'static str {
    match n {
        TargetNature::TestkitSimulator => "simulateur-testkit",
        TargetNature::ImageBuilder => "image-constructeur",
        TargetNature::RealHardware => "materiel-reel",
    }
}
fn nature_parse(s: &str) -> Option<TargetNature> {
    match s {
        "simulateur-testkit" => Some(TargetNature::TestkitSimulator),
        "image-constructeur" => Some(TargetNature::ImageBuilder),
        "materiel-reel" => Some(TargetNature::RealHardware),
        _ => None,
    }
}
fn transport_text(t: TargetTransport) -> &'static str {
    match t {
        TargetTransport::Gnmi => "gnmi",
        TargetTransport::Netconf => "netconf",
    }
}
fn verdict_text(v: Verdict) -> &'static str {
    match v {
        Verdict::Succeeded => "succeeded",
        Verdict::Failed => "echoue",
        Verdict::NotApplicable => "non_applicable",
    }
}
fn proof_text(v: ProofLevel) -> &'static str {
    match v {
        ProofLevel::ReceivedBytes => "octets_recus",
        ProofLevel::RereadEffect => "effet_relu",
    }
}
fn reason_text(v: NotApplicableReason) -> &'static str {
    match v {
        NotApplicableReason::UndeclaredFunction => "fonction_non_declaree",
        NotApplicableReason::AbsentProfileData => "donnee_profil_absente",
        NotApplicableReason::UnsuitableTarget => "cible_inadaptee",
    }
}
fn certification_text(v: CertificationState) -> &'static str {
    match v {
        CertificationState::NoneEntry => "aucune",
        CertificationState::Proposed => "proposee",
    }
}
fn entry_from_json(v: &Value) -> Result<ReportEntry, TestkitError> {
    fn obj<'a>(x: &'a Value, k: &str) -> Result<&'a Value, TestkitError> {
        x.get(k)
            .ok_or_else(|| protocole(format!("champ {k} absent")))
    }
    let strf = |x: &Value, k: &str| {
        obj(x, k)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| protocole(format!("champ {k} invalide")))
    };
    let p = obj(v, "profile")?;
    let c = obj(v, "target")?;
    let profile = ProfileIdentity {
        name: strf(p, "name")?,
        path: strf(p, "path")?,
        fingerprint_sha256: strf(p, "empreinte_sha256")?,
    };
    let nature = nature_parse(&strf(c, "nature")?).ok_or_else(|| protocole("nature inconnue"))?;
    let transport = match strf(c, "transport")?.as_str() {
        "gnmi" => TargetTransport::Gnmi,
        "netconf" => TargetTransport::Netconf,
        _ => return Err(protocole("transport inconnu")),
    };
    let reference = c
        .get("reference")
        .and_then(Value::as_str)
        .map(str::to_string);
    let target = TargetSummary {
        nature,
        transport,
        address: strf(c, "address")?,
        reference,
    };
    let arr = obj(v, "controles")?
        .as_array()
        .ok_or_else(|| protocole("controles doit être une liste"))?;
    if arr.len() > 14 {
        return Err(protocole("trop de contrôles"));
    }
    let mut checks = Vec::with_capacity(arr.len());
    for x in arr {
        let ctrl = KitControl::from_code(&strf(x, "controle")?)
            .ok_or_else(|| protocole("code de contrôle inconnu"))?;
        let verdict = match strf(x, "verdict")?.as_str() {
            "succeeded" => Verdict::Succeeded,
            "echoue" => Verdict::Failed,
            "non_applicable" => Verdict::NotApplicable,
            _ => return Err(protocole("verdict inconnu")),
        };
        let enum_opt = |key: &str| x.get(key).and_then(Value::as_str);
        let reason = match enum_opt("raison_non_applicable") {
            None => None,
            Some("fonction_non_declaree") => Some(NotApplicableReason::UndeclaredFunction),
            Some("donnee_profil_absente") => Some(NotApplicableReason::AbsentProfileData),
            Some("cible_inadaptee") => Some(NotApplicableReason::UnsuitableTarget),
            _ => return Err(protocole("raison non applicable inconnue")),
        };
        let proof = match enum_opt("niveau_preuve") {
            None => None,
            Some("octets_recus") => Some(ProofLevel::ReceivedBytes),
            Some("effet_relu") => Some(ProofLevel::RereadEffect),
            _ => return Err(protocole("niveau de preuve inconnu")),
        };
        let d = x
            .get("duration_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| protocole("durée invalide"))?;
        let diagnostic = strf(x, "diagnostic")?;
        checks.push(ControlResult {
            control: ctrl,
            verdict,
            reason_not_applicable: reason,
            proof_level: proof,
            duration_ms: d,
            diagnostic,
            proofs: x
                .get("preuves")
                .and_then(Value::as_array)
                .ok_or_else(|| protocole("preuves doit être une liste"))?
                .iter()
                .map(|p| {
                    let s = |k: &str| {
                        p.get(k)
                            .and_then(Value::as_str)
                            .ok_or_else(|| protocole(format!("preuve {k} invalide")))
                    };
                    let direction = match s("direction")? {
                        "envoye" => ProofDirection::Sent,
                        "recu" => ProofDirection::Received,
                        _ => return Err(protocole("sens de preuve inconnu")),
                    };
                    let protocol_exchange = match s("protocole")? {
                        "restconf" => ProofProtocol::Restconf,
                        "netconf" => ProofProtocol::Netconf,
                        "gnmi" => ProofProtocol::Gnmi,
                        "fichier" => ProofProtocol::File,
                        _ => return Err(protocole("protocole de preuve inconnu")),
                    };
                    let sha256 = s("sha256")?.to_string();
                    if !sha_valid(&sha256) {
                        return Err(protocole("empreinte de preuve invalide"));
                    }
                    Ok(ExchangeProof {
                        direction,
                        protocole: protocol_exchange,
                        summary: s("resume")?.to_string(),
                        sha256,
                    })
                })
                .collect::<Result<Vec<_>, TestkitError>>()?,
        });
    }
    let nd = match v.get("niveau_declare").and_then(Value::as_str) {
        None => None,
        Some(s) => Some(
            SupportLevel::from_text(s).ok_or_else(|| protocole("niveau déclaré invalide"))?,
        ),
    };
    let measures = InformativeMeasures {
        reading_complete_ms: v
            .get("mesures")
            .and_then(|m| m.get("lecture_complete_ms"))
            .and_then(Value::as_u64),
    };
    Ok(ReportEntry {
        timestamp: strf(v, "horodatage")?,
        profile,
        target,
        checks,
        level_declared: nd,
        measures,
        partial: v
            .get("partiel")
            .and_then(Value::as_bool)
            .ok_or_else(|| protocole("champ partiel invalide"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct InertServer;
    struct RollbackServer {
        applications: std::sync::atomic::AtomicUsize,
    }
    struct RespondingServer {
        plans: std::sync::atomic::AtomicUsize,
        applications: std::sync::atomic::AtomicUsize,
    }
    struct Kit08CleanupServer {
        applications: std::sync::atomic::AtomicUsize,
    }
    struct InertProbe {
        nature: TargetNature,
    }
    struct Kit08FragmentProbe {
        reads: std::sync::atomic::AtomicUsize,
    }

    fn inert_error<'a, T: Send + 'a>() -> FutureKit<'a, T> {
        Box::pin(async {
            Err(TestkitError::Configuration {
                reason: "opération non utilisée par KIT-02".into(),
            })
        })
    }

    impl ServerDriver for InertServer {
        fn sync_from<'a>(&'a self, _: &'a str) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn display_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, DisplayedPlan> {
            inert_error()
        }
        fn apply<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, ApplicationResult> {
            inert_error()
        }
        fn read_config<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn verify_sync<'a>(&'a self, _: &'a str) -> FutureKit<'a, SyncState> {
            inert_error()
        }
        fn available<'a>(&'a self) -> FutureKit<'a, bool> {
            Box::pin(async { Ok(false) })
        }
    }

    impl ServerDriver for RollbackServer {
        fn sync_from<'a>(&'a self, _: &'a str) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn display_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, DisplayedPlan> {
            inert_error()
        }
        fn apply<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, ApplicationResult> {
            self.applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(ApplicationResult {
                    plan: DisplayedPlan::default(),
                    success: true,
                    message: "retour appliqué".into(),
                })
            })
        }
        fn read_config<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn verify_sync<'a>(&'a self, _: &'a str) -> FutureKit<'a, SyncState> {
            inert_error()
        }
        fn available<'a>(&'a self) -> FutureKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl ServerDriver for RespondingServer {
        fn sync_from<'a>(&'a self, _: &'a str) -> FutureKit<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn display_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, DisplayedPlan> {
            self.plans.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(DisplayedPlan::default()) })
        }
        fn apply<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, ApplicationResult> {
            self.applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(ApplicationResult {
                    plan: DisplayedPlan::default(),
                    success: true,
                    message: "application réussie".into(),
                })
            })
        }
        fn read_config<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            Box::pin(async { Ok(Value::Null) })
        }
        fn verify_sync<'a>(&'a self, _: &'a str) -> FutureKit<'a, SyncState> {
            Box::pin(async { Ok(SyncState::InSync) })
        }
        fn available<'a>(&'a self) -> FutureKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl ServerDriver for Kit08CleanupServer {
        fn sync_from<'a>(&'a self, _: &'a str) -> FutureKit<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn display_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, DisplayedPlan> {
            Box::pin(async { Ok(DisplayedPlan::default()) })
        }
        fn apply<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FutureKit<'a, ApplicationResult> {
            let call = self
                .applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                Ok(match call {
                    0 | 1 => ApplicationResult {
                        plan: DisplayedPlan::default(),
                        success: true,
                        message: "application réussie".into(),
                    },
                    2 => ApplicationResult {
                        plan: DisplayedPlan::default(),
                        success: false,
                        message: "/interfaces/interface[name=Ethernet1]/config/mtu refusé".into(),
                    },
                    _ => ApplicationResult {
                        plan: DisplayedPlan::default(),
                        success: false,
                        message: "retour à vide refusé".into(),
                    },
                })
            })
        }
        fn read_config<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            Box::pin(async { Ok(Value::Null) })
        }
        fn verify_sync<'a>(&'a self, _: &'a str) -> FutureKit<'a, SyncState> {
            Box::pin(async { Ok(SyncState::InSync) })
        }
        fn available<'a>(&'a self) -> FutureKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl DeviceProbe for InertProbe {
        fn nature(&self) -> TargetNature {
            self.nature
        }
        fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
            inert_error()
        }
        fn read<'a>(&'a self, _: &'a [String]) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
            inert_error()
        }
        fn read_with_defaults<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn confirmed_commit<'a>(&'a self, _: u32) -> FutureKit<'a, ConfirmedCommitResult> {
            Box::pin(async {
                Err(TestkitError::Protocol {
                    reason: "restauration NETCONF impossible".into(),
                })
            })
        }
        fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
            inert_error()
        }
        fn modify_out_of_band<'a>(&'a self, _: &'a str, _: &'a Value) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn render_silent<'a>(&'a self, _: bool) -> FutureKit<'a, ()> {
            inert_error()
        }
    }

    impl DeviceProbe for Kit08FragmentProbe {
        fn nature(&self) -> TargetNature {
            TargetNature::ImageBuilder
        }
        fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
            Box::pin(async {
                Ok(ObservedCapabilities {
                    capabilities: Vec::new(),
                    default_modes: Vec::new(),
                })
            })
        }
        fn read<'a>(&'a self, _: &'a [String]) -> FutureKit<'a, Value> {
            let reading = self
                .reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                let mtu = if reading == 1 { 9000 } else { 1500 };
                Ok(
                    serde_json::json!({"interfaces":{"interface":[{"name":"Ethernet1","config":{"mtu":mtu}}]}}),
                )
            })
        }
        fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
            inert_error()
        }
        fn read_with_defaults<'a>(&'a self, _: &'a str) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn confirmed_commit<'a>(&'a self, _: u32) -> FutureKit<'a, ConfirmedCommitResult> {
            inert_error()
        }
        fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
            Box::pin(async { Ok(None) })
        }
        fn modify_out_of_band<'a>(&'a self, _: &'a str, _: &'a Value) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn render_silent<'a>(&'a self, _: bool) -> FutureKit<'a, ()> {
            inert_error()
        }
    }

    struct ProbeWithDefaults {
        rendered_trim: Value,
    }

    impl DeviceProbe for ProbeWithDefaults {
        fn nature(&self) -> TargetNature {
            TargetNature::ImageBuilder
        }
        fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
            Box::pin(async {
                Ok(ObservedCapabilities {
                    capabilities: Vec::new(),
                    default_modes: vec!["trim".into(), "report-all".into()],
                })
            })
        }
        fn read<'a>(&'a self, _: &'a [String]) -> FutureKit<'a, Value> {
            inert_error()
        }
        fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
            inert_error()
        }
        fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value> {
            Box::pin(async move {
                Ok(if mode == "trim" {
                    self.rendered_trim.clone()
                } else {
                    serde_json::json!({"system":{"config":{"hostname":"edge"},"state":{"uptime":1}}})
                })
            })
        }
        fn confirmed_commit<'a>(&'a self, _: u32) -> FutureKit<'a, ConfirmedCommitResult> {
            inert_error()
        }
        fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
            inert_error()
        }
        fn modify_out_of_band<'a>(&'a self, _: &'a str, _: &'a Value) -> FutureKit<'a, ()> {
            inert_error()
        }
        fn render_silent<'a>(&'a self, _: bool) -> FutureKit<'a, ()> {
            inert_error()
        }
    }

    #[tokio::test]
    async fn kit11_validate_and_refuse_per_rendered_trim_real() {
        let folder = std::env::temp_dir().join(format!(
            "kit11-modes-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("dossier temporaire");
        let name = folder.file_name().and_then(|x| x.to_str()).expect("name");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {name}\nbrand: test\ntransport: {{ type: netconf }}\ndefaults_mode: trim\n"
            ),
        )
        .expect("profile");
        let target = VerificationTarget::ImageBuilder {
            image: "image-test".into(),
            access: DeviceAccess::new("edge", TargetTransport::Netconf, "127.0.0.1:830"),
        };
        let mut options = OptionsAudit::by_default();
        options.checks = Some(vec![KitControl::Kit11]);
        let trim = serde_json::json!({"system":{"config":{"hostname":"edge"}}});
        let conformant = audit(
            &ProfilePath::new(&folder),
            &target,
            &ProbeWithDefaults {
                rendered_trim: trim.clone(),
            },
            &InertServer,
            &options,
        )
        .await
        .expect("audit KIT-11 conforme");
        assert_eq!(conformant.checks()[0].verdict, Verdict::Succeeded);
        let invalid = audit(
            &ProfilePath::new(&folder),
            &target,
            &ProbeWithDefaults {
                rendered_trim: serde_json::json!({"system":{"config":{"hostname":"edge"},"state":{"uptime":1}}}),
            },
            &InertServer,
            &options,
        )
        .await
        .expect("audit KIT-11 invalide");
        assert_eq!(invalid.checks()[0].verdict, Verdict::Failed);
        std::fs::remove_dir_all(folder).expect("nettoyage");
    }

    #[tokio::test]
    async fn return_to_empty_applied_after_comparison_failure() {
        let server = RollbackServer {
            applications: std::sync::atomic::AtomicUsize::new(0),
        };
        let returned = OperationsFragment {
            deletions: vec!["/interfaces/interface[name=Ethernet1]".into()],
            ..OperationsFragment::default()
        };
        let diagnostic = clean_after_failure(
            &server,
            "routeur-test",
            Some(&returned),
            Some("openconfig"),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(diagnostic, None);
        assert_eq!(
            server
                .applications
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn kit09_reports_restoration_error_in_verdict() {
        const VARIABLE: &str = "NOS_TESTKIT_KIT09_RESTAURATION_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("binaire de test courant"),
            )
            .args([
                "--exact",
                "conformite::tests::kit09_rapporte_une_erreur_de_restauration_dans_le_verdict",
                "--nocapture",
            ])
            .env(VARIABLE, "mot-de-passe-test")
            .output()
            .expect("lancer le sous-processus NETCONF isolé");
            assert!(
                output.status.success(),
                "test enfant NETCONF échoué: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use crate::sim_behaviors::{Trigger, Effect, Failure, Repetition};
        use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use crate::sim_store::{NodeXml, TagError};

        let mut config = ConfigSimulator::new_j2(
            "kit09-restauration-erreur",
            Authentication::Password {
                user: "testeur".into(),
                password: "mot-de-passe-test".into(),
            },
        )
        .with_confirmed_commit(crate::sim_netconf::ConfirmedCommitVersion::V1_0);
        config.ignore_timer = true;
        config.behaviors.outages.push(Failure {
            // Le chemin réseau envoie huit RPC avant l'edit-config de restauration.
            trigger: Trigger::AfterMessages(8),
            effect: Effect::RpcError {
                tag: TagError::OperationFailed,
                message: "édition de restauration refusée".into(),
            },
            repetition: Repetition::Once,
        });
        config.modules.push(ModuleYang {
            name: "ietf-system".into(),
            revision: "2014-08-06".into(),
            namespace_names: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            text: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initial = Some(std::sync::Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration hostname"),
        ));
        let sim = Simulator::start(config)
            .await
            .expect("simulateur NETCONF");
        let mut access = DeviceAccess::new(
            "fixture",
            TargetTransport::Netconf,
            &sim.address().to_string(),
        );
        access.user = Some("testeur".into());
        access.variable_password = Some(VARIABLE.into());
        access.fingerprint_host_key = Some(sim.fingerprint_host_key());
        let folder = std::env::temp_dir().join(format!(
            "kit09-restauration-erreur-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("dossier profil");
        let profile_name = folder
            .file_name()
            .and_then(|x| x.to_str())
            .expect("nom dossier");
        std::fs::write(
            folder.join("profil.yaml"),
            format!("name: {profile_name}\nbrand: test\ntransport: {{ type: netconf }}\nwrite_strategy:\n  type: candidate-commit\n  confirmed_commit:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n"),
        )
        .expect("profil KIT-09");
        let profile = ProfilePath::new(&folder);
        let seen = SeenProfile::read(&profile).expect("profil lu");
        let probe = NetconfProbe::new_for_profile(
            access,
            TargetNature::ImageBuilder,
            None,
            &profile,
        )
        .expect("sonde NETCONF");
        let target = VerificationTarget::ImageBuilder {
            image: "fixture".into(),
            access: probe.access().clone(),
        };
        let outcome = execute_control(
            KitControl::Kit09,
            &profile,
            &seen,
            &target,
            &probe,
            &InertServer,
            &OptionsAudit::by_default(),
        )
        .await
        .expect("contrôle KIT-09");
        assert_eq!(outcome.verdict, Verdict::Failed);
        assert!(
            outcome
                .diagnostic
                .contains("edit-config NETCONF impossible")
        );
        assert!(outcome.diagnostic.contains("cancel-commit refusé"));
        sim.stop().await;
        std::fs::remove_dir_all(folder).expect("nettoyage");
    }

    #[tokio::test]
    async fn kit06_07_08_simulator_without_expected_does_not_succeed_without_proof() {
        let folder = std::env::temp_dir().join(format!(
            "kit-sans-attendu-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(folder.join("fragments")).expect("dossier profil");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {}\nbrand: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, departure: [openconfig-interfaces] }}\nwrite_strategy: {{ type: set-gnmi }}\nconformance_kit: {{ fragments: [fragments/test.yaml] }}\n",
                folder.file_name().and_then(|x| x.to_str()).expect("nom dossier")
            ),
        )
        .expect("profil fixture");
        std::fs::write(
            folder.join("fragments/test.yaml"),
            "format: 1\nname: test\napply:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: 9000\nreturn_to_empty:\n  deletions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalid:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: faux\n",
        )
        .expect("fragment fixture");
        let profile = ProfilePath::new(&folder);
        let target = VerificationTarget::TestkitSimulator(DeviceAccess::new(
            "sim",
            TargetTransport::Gnmi,
            "127.0.0.1:9339",
        ));
        for control in [KitControl::Kit06, KitControl::Kit07, KitControl::Kit08] {
            let mut options = OptionsAudit::by_default();
            options.checks = Some(vec![control]);
            let report = audit(
                &profile,
                &target,
                &InertProbe {
                    nature: TargetNature::TestkitSimulator,
                },
                &InertServer,
                &options,
            )
            .await
            .expect("audit simulé");
            assert_ne!(report.checks()[0].verdict, Verdict::Succeeded);
        }
        std::fs::remove_dir_all(folder).expect("nettoyage");
    }

    #[tokio::test]
    async fn restoration_hostname_continues_after_denial_cancel_commit() {
        const VARIABLE: &str = "NOS_TESTKIT_CANCEL_REFUSE_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("binaire de test courant"),
            )
            .args([
                "--exact",
                "conformite::tests::restauration_hostname_continue_apres_refus_cancel_commit",
                "--nocapture",
            ])
            .env(VARIABLE, "mot-de-passe-test")
            .output()
            .expect("lancer le sous-processus NETCONF isolé");
            assert!(
                output.status.success(),
                "test enfant NETCONF échoué: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use crate::sim_store::NodeXml;

        let mut config = ConfigSimulator::new_j2(
            "cancel-refuse-restauration",
            Authentication::Password {
                user: "testeur".into(),
                password: "mot-de-passe-test".into(),
            },
        )
        .with_confirmed_commit(crate::sim_netconf::ConfirmedCommitVersion::V1_0);
        config.modules.push(ModuleYang {
            name: "ietf-system".into(),
            revision: "2014-08-06".into(),
            namespace_names: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            text: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initial = Some(std::sync::Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration hostname"),
        ));
        let sim = Simulator::start(config)
            .await
            .expect("simulateur NETCONF");
        let mut access = DeviceAccess::new(
            "fixture",
            TargetTransport::Netconf,
            &sim.address().to_string(),
        );
        access.user = Some("testeur".into());
        access.variable_password = Some(VARIABLE.into());
        access.fingerprint_host_key = Some(sim.fingerprint_host_key());
        let mut session = connect_netconf(&access).await.expect("session NETCONF");
        let prior = session
            .get_config(crate::sim_store::Datastore::Running, None)
            .await
            .expect("lecture initiale");
        assert!(prior.ok);
        let copy = session
            .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
            .await
            .expect("copie candidate");
        assert!(copy.ok);
        let probe = rpc_edit_config_leaf(
            "/system/config/hostname",
            "router-finalise",
            "urn:ietf:params:xml:ns:yang:ietf-system",
        );
        assert!(session.rpc(&probe).await.expect("édition hostname").ok);
        assert!(
            session
                .rpc("<commit><confirmed/><confirm-timeout>30</confirm-timeout></commit>")
                .await
                .expect("commit confirmé")
                .ok
        );
        assert!(
            session
                .rpc("<commit/>")
                .await
                .expect("confirmation définitive")
                .ok
        );
        assert!(
            !session
                .rpc("<cancel-commit/>")
                .await
                .expect("réponse cancel-commit")
                .ok
        );
        let diagnostic = restore_hostname(
            &mut session,
            "/system/config/hostname",
            "router-original",
            "urn:ietf:params:xml:ns:yang:ietf-system",
        )
        .await
        .expect("restauration malgré le refus cancel-commit");
        assert_eq!(diagnostic, "cancel-commit refusé");
        let after = session
            .get_config(crate::sim_store::Datastore::Running, None)
            .await
            .expect("lecture après restauration");
        assert_eq!(
            value_path(
                &data_response_netconf(&after).expect("configuration relue"),
                "/system/config/hostname"
            ),
            Some(&Value::String("router-original".into()))
        );
        let _ = session.close_session().await;
        sim.stop().await;
    }

    #[tokio::test]
    async fn kit07_08_simulator_without_expected_fail_for_absent_expected_responding_server() {
        let folder = std::env::temp_dir().join(format!(
            "kit-sans-attendu-repondant-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(folder.join("fragments")).expect("dossier profil");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {}\nbrand: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, departure: [openconfig-interfaces] }}\nwrite_strategy: {{ type: set-gnmi }}\nconformance_kit: {{ fragments: [fragments/test.yaml] }}\n",
                folder.file_name().and_then(|x| x.to_str()).expect("nom dossier")
            ),
        )
        .expect("profil fixture");
        std::fs::write(
            folder.join("fragments/test.yaml"),
            "format: 1\nname: test\napply:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: 9000\nreturn_to_empty:\n  deletions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalid:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: faux\n",
        )
        .expect("fragment sans attendu");
        let profile = ProfilePath::new(&folder);
        parse_fragment(
            &std::fs::read_to_string(folder.join("fragments/test.yaml")).expect("fragment"),
            "fragments/test.yaml",
        )
        .expect("fragment valide");
        SeenProfile::read(&profile).expect("profil fixture valide");
        let target = VerificationTarget::TestkitSimulator(DeviceAccess::new(
            "sim",
            TargetTransport::Gnmi,
            "127.0.0.1:9339",
        ));
        let server = RespondingServer {
            plans: std::sync::atomic::AtomicUsize::new(0),
            applications: std::sync::atomic::AtomicUsize::new(0),
        };
        for control in [KitControl::Kit07, KitControl::Kit08] {
            let mut options = OptionsAudit::by_default();
            options.checks = Some(vec![control]);
            let report = audit(
                &profile,
                &target,
                &InertProbe {
                    nature: TargetNature::TestkitSimulator,
                },
                &server,
                &options,
            )
            .await
            .expect("audit simulé");
            let outcome = &report.checks()[0];
            assert_eq!(outcome.verdict, Verdict::Failed);
            assert!(
                outcome
                    .diagnostic
                    .contains(&format!("{} : fragment sans attendu", control.code())),
                "diagnostic inattendu pour {}: {}",
                control.code(),
                outcome.diagnostic
            );
        }
        assert_eq!(server.plans.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            server
                .applications
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        std::fs::remove_dir_all(folder).expect("nettoyage");
    }

    #[tokio::test]
    async fn kit08_fails_if_cleanup_final_return_to_empty_refused() {
        let folder = std::env::temp_dir().join(format!(
            "kit08-nettoyage-refuse-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(folder.join("fragments")).expect("dossier profil");
        let name = folder
            .file_name()
            .and_then(|x| x.to_str())
            .expect("nom dossier");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {name}\nbrand: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, departure: [openconfig-interfaces] }}\nwrite_strategy: {{ type: set-gnmi }}\nconformance_kit: {{ fragments: [fragments/test.yaml] }}\n"
            ),
        )
        .expect("profil fixture");
        std::fs::write(
            folder.join("fragments/test.yaml"),
            "format: 1\nname: test\napply:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: 9000\nexpected:\n  - path: /interfaces/interface[name=Ethernet1]/config/mtu\n    value: 9000\nreturn_to_empty:\n  deletions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalid:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config/mtu\n      value: faux\n",
        )
        .expect("fragment KIT-08");
        let profile = ProfilePath::new(&folder);
        let target = VerificationTarget::ImageBuilder {
            image: "fixture".into(),
            access: DeviceAccess::new("sim", TargetTransport::Gnmi, "127.0.0.1:9339"),
        };
        let mut options = OptionsAudit::by_default();
        options.checks = Some(vec![KitControl::Kit08]);
        let report = audit(
            &profile,
            &target,
            &Kit08FragmentProbe {
                reads: std::sync::atomic::AtomicUsize::new(0),
            },
            &Kit08CleanupServer {
                applications: std::sync::atomic::AtomicUsize::new(0),
            },
            &options,
        )
        .await
        .expect("audit KIT-08");
        let outcome = &report.checks()[0];
        assert_eq!(outcome.verdict, Verdict::Failed);
        assert!(
            outcome
                .diagnostic
                .contains("retour à vide KIT-08 impossible"),
            "diagnostic inattendu: {}",
            outcome.diagnostic
        );
        assert!(outcome.diagnostic.contains("retour à vide refusé"));
        std::fs::remove_dir_all(folder).expect("nettoyage");
    }

    #[test]
    fn profile_rejects_name_different_from_folder() {
        let folder = std::env::temp_dir().join(format!(
            "profil-conformite-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&folder).expect("dossier fixture");
        fs::write(folder.join("profil.yaml"), "name: nokia-sros\nbrand: nokia\ntransport: { type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }\n").expect("profil fixture");
        let result = SeenProfile::read(&ProfilePath::new(&folder));
        assert!(matches!(result, Err(TestkitError::Profile { .. })));
        fs::remove_dir_all(folder).expect("nettoyage fixture");
    }

    #[test]
    fn levels_stable() {
        assert_eq!(
            SupportLevel::from_text("simulateur"),
            Some(SupportLevel::Simulator)
        );
        assert_eq!(KitControl::all().len(), 14);
    }

    #[test]
    fn local_path_accepts_escaped_keys_and_rejects_empty_segments() {
        let c = parse_local_path("openconfig:/interfaces/interface[name=Ethernet\\]1]/config")
            .expect("chemin de fixture valide");
        assert_eq!(c.origin.as_deref(), Some("openconfig"));
        assert_eq!(c.elements.len(), 3);
        assert!(parse_local_path("/interfaces//config").is_err());
    }

    #[test]
    fn masking_processes_known_keys_and_values() {
        let secret = SecretGnmi::new("mot-passe-test-6");
        let text = mask_secrets("api_key=abc\npassword=visible mot-passe-test-6", &[secret]);
        assert!(!text.contains("abc"));
        assert!(!text.contains("visible"));
        assert!(!text.contains("mot-passe-test-6"));
    }

    #[test]
    fn masking_also_covers_known_short_passwords() {
        assert_eq!(mask_secrets("password=abc", &[]), "password=***");
    }

    #[test]
    fn path_and_namespace_hostname_come_from_profile() {
        let folder = std::env::temp_dir().join(format!(
            "hostname-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("dossier profil");
        std::fs::write(
            folder.join("profil.yaml"),
            "name: hostname-profil\nbrand: test\ntransport: { type: netconf }\nwrite_strategy:\n  type: candidate-commit\n  confirmed_commit:\n    chemin_hostname: /constructeur/systeme/config/hostname\n    namespace_hostname: urn:vendor:test\n",
        )
        .expect("profil fixture");
        let profile = ProfilePath::new(&folder);
        let (path, namespace) = hostname_profile_configuration(&profile)
            .expect("profil lu")
            .expect("hostname déclaré");
        assert_eq!(path, "/constructeur/systeme/config/hostname");
        assert_eq!(namespace, "urn:vendor:test");
        assert!(
            rpc_edit_config_leaf(&path, "edge-1", &namespace)
                .contains("<constructeur xmlns=\"urn:vendor:test\"")
        );
        std::fs::remove_dir_all(folder).expect("nettoyage");
    }

    #[test]
    fn kit09_does_not_validate_accepted_commit_without_effect() {
        let configuration = serde_json::json!({
            "constructeur": { "systeme": { "config": { "hostname": "edge" } } }
        });
        assert!(!hostname_probe_visible(
            &configuration,
            "/constructeur/systeme/config/hostname",
            "edge-nos-kit-probe"
        ));
        assert!(hostname_probe_visible(
            &serde_json::json!({"constructeur":{"systeme":{"config":{"hostname":"edge-nos-kit-probe"}}}}),
            "/constructeur/systeme/config/hostname",
            "edge-nos-kit-probe"
        ));
    }

    fn report_with_nature_and_failure(nature: TargetNature, failure: bool) -> ConformanceReport {
        let checks = KitControl::all()
            .into_iter()
            .map(|control| ControlResult {
                control,
                verdict: if failure && control == KitControl::Kit01 {
                    Verdict::Failed
                } else {
                    Verdict::Succeeded
                },
                reason_not_applicable: None,
                proof_level: None,
                duration_ms: 1,
                diagnostic: "test".into(),
                proofs: Vec::new(),
            })
            .collect();
        ConformanceReport::build(ReportEntry {
            timestamp: "2026-11-13T09:00:00Z".into(),
            profile: ProfileIdentity {
                name: "fixture".into(),
                path: "profils/fixture".into(),
                fingerprint_sha256: "a".repeat(64),
            },
            target: TargetSummary {
                nature,
                transport: TargetTransport::Gnmi,
                address: "127.0.0.1:9339".into(),
                reference: Some("image:1".into()),
            },
            checks,
            level_declared: None,
            measures: InformativeMeasures::default(),
            partial: false,
        })
        .expect("rapport de test valide")
    }

    #[test]
    fn registry_keeps_certified_only_if_level_reached_permits() {
        for (failure, niveau_attendu, signature_attendue) in
            [(false, "certifie", true), (true, "communautaire", false)]
        {
            let folder = std::env::temp_dir().join(format!(
                "registre-niveau-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("horloge")
                    .as_nanos(),
                failure
            ));
            std::fs::create_dir_all(&folder).expect("dossier temporaire");
            let path = folder.join("registre.yaml");
            std::fs::write(
                &path,
                format!(
                    "version_format: 1\nprofiles:\n  fixture:\n    level: certifie\n    fingerprint_profile: {}\n    signature_humaine: {{ signer: humain, fingerprint_profile: {} }}\n",
                    "a".repeat(64),
                    "a".repeat(64)
                ),
            )
            .expect("registre initial");
            let report = report_with_nature_and_failure(TargetNature::ImageBuilder, failure);
            update_registry(&path, &report).expect("mise à jour du registre");
            let registry: Value =
                yaml_serde::from_str(&std::fs::read_to_string(&path).expect("registre relu"))
                    .expect("YAML valide");
            let entry = &registry["profiles"]["fixture"];
            assert_eq!(entry["level"], niveau_attendu);
            assert_eq!(
                entry.get("signature_humaine").is_some(),
                signature_attendue
            );
            std::fs::remove_dir_all(folder).expect("nettoyage");
        }
    }

    #[test]
    fn proposal_after_fingerprint_change_does_not_keep_certified_without_signature() {
        let folder = std::env::temp_dir().join(format!(
            "registre-proposition-sans-signature-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("dossier temporaire");
        let path = folder.join("registre.yaml");
        std::fs::write(
            &path,
            format!(
                "version_format: 1\nprofiles:\n  fixture:\n    level: certifie\n    fingerprint_profile: {}\n    signature_humaine: {{ signer: humain, fingerprint_profile: {} }}\n",
                "b".repeat(64), "b".repeat(64)
            ),
        )
        .expect("registre signé initial");
        let report = report_with_nature_and_failure(TargetNature::RealHardware, false);
        update_registry(&path, &report).expect("proposition mise à jour");
        let registry: Value =
            yaml_serde::from_str(&std::fs::read_to_string(&path).expect("registre relu"))
                .expect("YAML valide");
        let entry = &registry["profiles"]["fixture"];
        assert_eq!(entry["level"], "communautaire");
        assert!(entry.get("signature_humaine").is_none());
        assert_eq!(entry["proposition"]["level"], "certifie");
        std::fs::remove_dir_all(folder).expect("nettoyage");
    }

    #[test]
    fn fingerprint_proposal_is_recalculated_from_current_report() {
        let folder = std::env::temp_dir().join(format!(
            "registre-proposition-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("dossier temporaire");
        let path = folder.join("registre.yaml");
        std::fs::write(&path, "version_format: 1\nprofiles: {}\n").expect("registre vide");
        let report = report_with_nature_and_failure(TargetNature::RealHardware, false);
        update_registry(&path, &report).expect("proposition inscrite");
        let registry: Value =
            yaml_serde::from_str(&std::fs::read_to_string(&path).expect("registre relu"))
                .expect("YAML valide");
        assert_eq!(
            registry["profiles"]["fixture"]["proposition"]["rapport_sha256"],
            report.fingerprint_proposed().expect("empreinte actuelle")
        );
        std::fs::remove_dir_all(folder).expect("nettoyage");
    }

    #[test]
    fn report_json_recalculates_its_levels() {
        let checks = KitControl::all()
            .into_iter()
            .map(|control| ControlResult {
                control,
                verdict: Verdict::Succeeded,
                reason_not_applicable: None,
                proof_level: None,
                duration_ms: 1,
                diagnostic: "ok".into(),
                proofs: if control == KitControl::Kit01 {
                    vec![ExchangeProof {
                        direction: ProofDirection::Received,
                        protocole: ProofProtocol::Gnmi,
                        summary: "preuve test".into(),
                        sha256: "b".repeat(64),
                    }]
                } else {
                    Vec::new()
                },
            })
            .collect();
        let report = ConformanceReport::build(ReportEntry {
            timestamp: "2026-11-13T09:00:00Z".into(),
            profile: ProfileIdentity {
                name: "fixture".into(),
                path: "profils/fixture".into(),
                fingerprint_sha256: "a".repeat(64),
            },
            target: TargetSummary {
                nature: TargetNature::ImageBuilder,
                transport: TargetTransport::Gnmi,
                address: "127.0.0.1:9339".into(),
                reference: Some("image:1".into()),
            },
            checks,
            level_declared: None,
            measures: InformativeMeasures::default(),
            partial: false,
        })
        .expect("rapport valide");
        let json = report.to_json().expect("JSON du rapport");
        assert_eq!(ConformanceReport::from_json(&json), Ok(report));
    }

    #[test]
    fn kit02_detect_secret_field_names_yaml_json_and_flow() {
        for input in [
            "- mot_de_passe: x",
            "{\"PASSWORD\": \"x\"}",
            "{password: x}",
            "api-key: x",
            "community: x",
            "token: x",
            "secret: x",
            "{user: a, password: x}",
            "{user: a, secretKey: x}",
        ] {
            assert!(
                contains_secret_field(&input.to_ascii_lowercase()),
                "champ non détecté: {input}"
            );
        }
    }

    #[tokio::test]
    async fn audit_masked_secret_env_variable() {
        const MARKER: &str = "NOS_TESTKIT_AUDIT_SECRET_ENFANT";
        const VARIABLE_SECRET: &str = "NOS_TESTKIT_AUDIT_SECRET";
        const SECRET_VALUE: &str = "Secret-env-2026-long";
        if std::env::var_os(MARKER).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("binaire de test courant"),
            )
            .args([
                "--exact",
                "conformite::tests::auditer_masque_un_secret_de_la_variable_environnement",
                "--nocapture",
            ])
            .env(MARKER, "1")
            .env(VARIABLE_SECRET, SECRET_VALUE)
            .output()
            .expect("lancer le sous-processus de test isolé");
            assert!(
                output.status.success(),
                "test enfant de masquage échoué: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let folder = std::env::temp_dir().join(format!(
            "nos-conformite-secret-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge monotone")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("dossier profil");
        let profile_name = folder
            .file_name()
            .and_then(|name| name.to_str())
            .expect("nom de dossier UTF-8");
        std::fs::write(
            folder.join("profil.yaml"),
            format!("name: {profile_name}\nbrand: test\nmodel: test\nfamily: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\n"),
        )
        .expect("profil minimal");
        std::fs::write(
            folder.join("LISEZMOI.md"),
            format!("secret temporaire: {SECRET_VALUE}"),
        )
        .expect("fichier contenant le secret d'environnement");
        let mut options = OptionsAudit::by_default();
        options.checks = Some(vec![KitControl::Kit02]);
        let mut access = DeviceAccess::new("target", TargetTransport::Gnmi, "127.0.0.1:6030");
        access.variable_password = Some(VARIABLE_SECRET.into());
        let target = VerificationTarget::ImageBuilder {
            image: "image-test".into(),
            access,
        };
        let report = audit(
            &ProfilePath::new(&folder),
            &target,
            &InertProbe {
                nature: TargetNature::ImageBuilder,
            },
            &InertServer,
            &options,
        )
        .await
        .expect("audit partiel KIT-02");
        let kit02 = report
            .checks()
            .iter()
            .find(|c| c.control == KitControl::Kit02)
            .expect("résultat KIT-02");
        assert_eq!(kit02.verdict, Verdict::Failed);
        assert!(!kit02.diagnostic.contains(SECRET_VALUE));
        std::fs::remove_dir_all(folder).expect("nettoyage profil");
    }

    #[tokio::test]
    async fn audit_image_refuses_fragments_without_return_or_expected() {
        let folder = std::env::temp_dir().join(format!(
            "nos-conformite-fragment-incomplet-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge monotone")
                .as_nanos()
        ));
        std::fs::create_dir_all(folder.join("fragments")).expect("dossier fragments");
        let profile_name = folder
            .file_name()
            .and_then(|name| name.to_str())
            .expect("nom de dossier UTF-8");
        std::fs::write(
            folder.join("profil.yaml"),
            format!(
                "name: {profile_name}\nbrand: test\nmodel: test\nfamily: test\ntransport: {{ type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }}\nopenconfig_functions: [interfaces]\nconformance_kit: {{ fragments: [fragments/interface.yaml] }}\n"
            ),
        )
        .expect("profil nominal");
        let fragment_base = "format: 1\nname: interface-test\norigin: openconfig\napply:\n  updates:\n    - path: /interfaces/interface[name=Ethernet1]/config\n      value: { name: Ethernet1, mtu: 9000 }\n";
        let fragment_with_expected = format!(
            "{fragment_base}expected:\n  - path: /interfaces/interface[name=Ethernet1]/config/mtu\n    value: 9000\n"
        );
        let target = VerificationTarget::ImageBuilder {
            image: "image-test".into(),
            access: DeviceAccess::new("target", TargetTransport::Gnmi, "127.0.0.1:6030"),
        };
        for control in [
            KitControl::Kit06,
            KitControl::Kit07,
            KitControl::Kit08,
            KitControl::Kit13,
        ] {
            let fragment_path = folder.join("fragments/interface.yaml");
            std::fs::write(&fragment_path, &fragment_with_expected).expect("fragment sans retour");
            let mut options = OptionsAudit::by_default();
            options.checks = Some(vec![control]);
            let report = audit(
                &ProfilePath::new(&folder),
                &target,
                &InertProbe {
                    nature: TargetNature::ImageBuilder,
                },
                &InertServer,
                &options,
            )
            .await
            .expect("audit fragment sans retour");
            let outcome = report.checks().first().expect("résultat du contrôle");
            assert_eq!(outcome.control, control);
            assert_eq!(
                outcome.verdict,
                Verdict::NotApplicable,
                "{control:?}: {}",
                outcome.diagnostic
            );

            if control != KitControl::Kit13 {
                std::fs::write(&fragment_path, fragment_base).expect("fragment sans attendu");
                let report = audit(
                    &ProfilePath::new(&folder),
                    &target,
                    &InertProbe {
                        nature: TargetNature::ImageBuilder,
                    },
                    &InertServer,
                    &options,
                )
                .await
                .expect("audit fragment sans attendu");
                let outcome = report.checks().first().expect("résultat du contrôle");
                assert_eq!(outcome.verdict, Verdict::Failed, "{control:?}");
            }
        }
        std::fs::remove_dir_all(folder).expect("nettoyage profil");
    }

    #[tokio::test]
    async fn probe_gnmi_external_queries_real_simulator() {
        use crate::sim_gnmi::{
            ConfigGnmiSimulator, FixtureTls, OptionsFixtureTls, GnmiSimulator,
        };

        let fixture =
            FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS générée");
        let config = ConfigGnmiSimulator::new_value("sonde-conformite", fixture.identity_server());
        let sim = GnmiSimulator::start(config)
            .await
            .expect("simulateur gNMI");
        let mut access = DeviceAccess::new(
            "sonde-conformite",
            TargetTransport::Gnmi,
            &sim.address().to_string(),
        );
        access.verification_tls = Some(TlsControlVerification::Fingerprint(
            sim.fingerprint_certificate(),
        ));
        let probe = GnmiProbe::external(access, TargetNature::ImageBuilder, None)
            .expect("sonde gNMI externe");
        let caps = probe.capabilities().await.expect("Capabilities gNMI");
        assert!(caps.capabilities.iter().any(|c| c == "encodage:JSON_IETF"));
        sim.stop().await;
    }

    #[tokio::test]
    async fn probe_netconf_queries_real_simulator() {
        const CHILD: &str = "NOS_TESTKIT_SONDE_NETCONF_ENFANT";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("binaire de test courant"),
            )
            .args([
                "--exact",
                "conformite::tests::sonde_netconf_interroge_le_simulateur_reel",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("NOS_TESTKIT_SONDE_NETCONF_MDP", "mot-de-passe-test")
            .output()
            .expect("lancer le sous-processus de test isolé");
            assert!(
                output.status.success(),
                "test enfant NETCONF échoué: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use crate::sim_store::NodeXml;

        let mut config = ConfigSimulator::new_j2(
            "sonde-conformite-netconf",
            Authentication::Password {
                user: "testeur".into(),
                password: "mot-de-passe-test".into(),
            },
        );
        config.modules.push(ModuleYang {
            name: "ietf-system".into(),
            revision: "2014-08-06".into(),
            namespace_names: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            text: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initial = Some(std::sync::Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>test-router</hostname></config></system></data>",
            )
            .expect("configuration avec hostname"),
        ));
        let sim = Simulator::start(config)
            .await
            .expect("simulateur NETCONF");
        let mut access = DeviceAccess::new(
            "sonde-conformite-netconf",
            TargetTransport::Netconf,
            &sim.address().to_string(),
        );
        access.user = Some("testeur".into());
        access.variable_password = Some("NOS_TESTKIT_SONDE_NETCONF_MDP".into());
        access.fingerprint_host_key = Some(sim.fingerprint_host_key());
        let folder_profile = std::env::temp_dir().join(format!(
            "sonde-netconf-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder_profile).expect("dossier profil");
        std::fs::write(
            folder_profile.join("profil.yaml"),
            "name: sonde-netconf-profil\nbrand: test\ntransport: { type: netconf }\nwrite_strategy:\n  type: candidate-commit\n  confirmed_commit:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n",
        )
        .expect("profil KIT-09");
        let profile_path = ProfilePath::new(&folder_profile);
        let probe = NetconfProbe::new_for_profile(
            access,
            TargetNature::ImageBuilder,
            None,
            &profile_path,
        )
        .expect("sonde NETCONF externe");
        let caps = probe.capabilities().await.expect("hello NETCONF");
        assert!(
            caps.capabilities
                .iter()
                .any(|c| c.contains(":confirmed-commit:1.1"))
        );
        let read_data = probe.read(&[]).await.expect("lecture gNMI de contrôle");
        assert_eq!(
            read_data.pointer("/system/config/hostname"),
            Some(&serde_json::json!("test-router"))
        );
        let commit = probe
            .confirmed_commit(1)
            .await
            .expect("sonde du commit confirmé");
        assert!(commit.announcement && commit.undone_only, "{commit:?}");
        sim.stop().await;
        std::fs::remove_dir_all(folder_profile).expect("nettoyage profil");
    }

    #[tokio::test]
    async fn kit09_rewrites_initial_hostname_if_confirmed_commit_does_not_revert() {
        const VARIABLE: &str = "NOS_TESTKIT_RESTAURATION_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("binaire de test courant"),
            )
            .args([
                "--exact",
                "conformite::tests::kit09_recrit_hostname_initial_si_le_commit_confirme_ne_revertit_pas",
                "--nocapture",
            ])
            .env(VARIABLE, "mot-de-passe-test")
            .output()
            .expect("lancer le sous-processus NETCONF isolé");
            assert!(
                output.status.success(),
                "test enfant NETCONF échoué: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use crate::sim_store::NodeXml;

        let mut config = ConfigSimulator::new_j2(
            "hostname-restauration",
            Authentication::Password {
                user: "testeur".into(),
                password: "mot-de-passe-test".into(),
            },
        );
        config.ignore_timer = true;
        config.modules.push(ModuleYang {
            name: "ietf-system".into(),
            revision: "2014-08-06".into(),
            namespace_names: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            text: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initial = Some(std::sync::Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration avec hostname"),
        ));
        let sim = Simulator::start(config)
            .await
            .expect("simulateur NETCONF");
        let mut access = DeviceAccess::new(
            "hostname-restauration",
            TargetTransport::Netconf,
            &sim.address().to_string(),
        );
        access.user = Some("testeur".into());
        access.fingerprint_host_key = Some(sim.fingerprint_host_key());
        access.variable_password = Some("NOS_TESTKIT_RESTAURATION_MDP".into());
        let folder = std::env::temp_dir().join(format!(
            "hostname-restauration-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&folder).expect("dossier profil");
        let profile_name = folder
            .file_name()
            .and_then(|x| x.to_str())
            .expect("nom dossier");
        std::fs::write(
            folder.join("profil.yaml"),
            format!("name: {profile_name}\nbrand: test\ntransport: {{ type: netconf }}\nwrite_strategy:\n  type: candidate-commit\n  confirmed_commit:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n"),
        )
        .expect("profil KIT-09");
        let profile = ProfilePath::new(&folder);
        let probe = NetconfProbe::new_for_profile(
            access,
            TargetNature::ImageBuilder,
            None,
            &profile,
        )
        .expect("sonde NETCONF");
        let seen = SeenProfile::read(&profile).expect("profil lu");
        let target = VerificationTarget::ImageBuilder {
            image: "fixture".into(),
            access: probe.access().clone(),
        };
        let outcome = execute_control(
            KitControl::Kit09,
            &profile,
            &seen,
            &target,
            &probe,
            &InertServer,
            &OptionsAudit::by_default(),
        )
        .await
        .expect("contrôle après commit confirmé");
        assert_eq!(outcome.verdict, Verdict::Failed);
        assert!(outcome.diagnostic.contains("non défait par l'équipement"));
        assert!(outcome.diagnostic.contains("cancel-commit accepté"));
        let configuration = probe.read(&[]).await.expect("lecture après restauration");
        assert_eq!(
            value_path(&configuration, "/system/config/hostname"),
            Some(&Value::String("router-original".into()))
        );
        sim.stop().await;
        std::fs::remove_dir_all(folder).expect("nettoyage profil");
    }

    #[test]
    fn kit10_path_derived_from_fragment_and_linked_to_read_data() {
        let config = serde_json::json!({"interfaces":{"interface":[{"name":"Ethernet2","config":{"mtu":1500}}]}});
        let actual = present_path(&config, "/interfaces/interface[name=Ethernet1]/config/mtu");
        assert_eq!(
            actual.as_deref(),
            Some("/interfaces/interface[name=Ethernet2]/config/mtu")
        );
        assert_eq!(
            value_path(&config, actual.as_deref().unwrap_or_default()),
            Some(&serde_json::json!(1500))
        );
        let flat = serde_json::json!({"/interfaces/interface[name=Ethernet2]/config/mtu":1500});
        assert_eq!(
            value_path(&flat, "/interfaces/interface[name=Ethernet2]/config/mtu"),
            Some(&serde_json::json!(1500))
        );
    }

    #[test]
    fn netconf_conversion_preserves_values_and_lists() {
        let leaf = |text: &str| crate::sim_store::NodeXml {
            namespace_names: None,
            name: "name".into(),
            attributes: Vec::new(),
            children: Vec::new(),
            text: Some(text.into()),
        };
        let item = |text: &str| crate::sim_store::NodeXml {
            namespace_names: None,
            name: "interface".into(),
            attributes: Vec::new(),
            children: vec![leaf(text)],
            text: None,
        };
        let root = crate::sim_store::NodeXml {
            namespace_names: None,
            name: "data".into(),
            attributes: Vec::new(),
            children: vec![item("eth0"), item("eth1")],
            text: None,
        };
        assert_eq!(
            node_xml_to_json(&root),
            serde_json::json!({"interface":[{"name":"eth0"},{"name":"eth1"}]})
        );
        let mut scalar = leaf("1500");
        scalar.name = "mtu".into();
        assert_eq!(node_xml_to_json(&scalar), serde_json::json!(1500));
        scalar.text = Some("enabled".into());
        assert_eq!(node_xml_to_json(&scalar), serde_json::json!("enabled"));
        scalar.text = None;
        assert_eq!(node_xml_to_json(&scalar), Value::Null);
    }

    #[tokio::test]
    async fn probe_netconf_rejects_each_operation_without_verified_identity() {
        let access = DeviceAccess::new("edge", TargetTransport::Netconf, "127.0.0.1:830");
        let probe = NetconfProbe::new_value(access, TargetNature::ImageBuilder, None)
            .expect("sonde externe");
        assert!(probe.capabilities().await.is_err());
        assert!(probe.read(&[]).await.is_err());
        assert!(probe.read_schema().await.is_err());
        assert!(probe.read_with_defaults("trim").await.is_err());
        assert!(probe.confirmed_commit(30).await.is_err());
        assert!(probe.confirmed_commit(0).await.is_err());
        assert!(
            probe
                .modify_out_of_band(
                    "/interfaces/interface[name=eth0]/mtu",
                    &serde_json::json!(1500)
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn tcp_relay_transmits_then_blocks_and_resumes_without_closing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("serveur echo");
        let server_address = server.local_addr().expect("adresse serveur");
        let server_task = tokio::spawn(async move {
            let Ok((mut flow, _)) = server.accept().await else {
                return;
            };
            let mut bytes = [0u8; 32];
            while let Ok(n) = flow.read(&mut bytes).await {
                if n == 0 || flow.write_all(&bytes[..n]).await.is_err() {
                    break;
                }
            }
        });
        let relay = TcpRelay::start(server_address)
            .await
            .expect("relais démarré");
        let mut client = tokio::net::TcpStream::connect(relay.address())
            .await
            .expect("connexion relais");
        client.write_all(b"ping").await.expect("écriture initiale");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut buf))
            .await
            .expect("réponse initiale à temps")
            .expect("réponse initiale");
        assert_eq!(&buf, b"ping");
        relay.render_silent(true);
        client
            .write_all(b"drop")
            .await
            .expect("écriture pendant mutisme");
        assert!(
            tokio::time::timeout(Duration::from_millis(40), client.read_exact(&mut buf))
                .await
                .is_err()
        );
        relay.render_silent(false);
        client
            .write_all(b"pong")
            .await
            .expect("écriture après rétablissement");
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut buf))
            .await
            .expect("reprise à temps")
            .expect("réponse après reprise");
        assert_eq!(&buf, b"pong");
        relay.stop().await;
        server_task.abort();
    }

    #[test]
    fn xml_canonical_rejects_malformed_document() {
        assert_eq!(
            canonical_xml("<a z=\"1\" a=\"2\">  <b/> </a>").expect("XML valide"),
            "<a a=\"2\" z=\"1\"><b/></a>"
        );
        assert!(canonical_xml("<a>").is_err());
    }
}
