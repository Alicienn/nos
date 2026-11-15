//! Kit de conformité des profils et niveaux de support (contrat de WP502, réalisation de WP515).
//!
//! Le kit juge un **profil d'équipement** (dossier `profils/<nom>/`) en **boîte noire** : il
//! pilote `nos-server` par RESTCONF ([`PiloteServeur`]), interroge l'équipement directement
//! ([`SondeEquipement`]) et compare. Il n'importe **aucune** crate produit (`nos-connect`,
//! `nos-txn`...) : il relit lui-même le profil ([`ProfilVu`]) et décode lui-même les octets reçus
//! par l'équipement. C'est ce qui le garde indépendant (CATALOGUE 6.5).
//!
//! Il exécute 14 contrôles `KIT-01` à `KIT-14` ([`ControleKit`]), produit un
//! [`RapportConformite`] (JSON et Markdown, sans secret), calcule un niveau de support
//! ([`NiveauSupport`]) et alimente `profils/registre.yaml`
//! ([`mettre_a_jour_registre`]). Le kit **ne peut jamais** inscrire `certifie` sans une signature
//! humaine consignée ([`SignatureHumaine`]).
//!
//! Le contrat complet est dans `agentwork/propositions/contrats/WP502-contrat-j5-testkit.md`
//! (format des fragments, règles de niveau, format du registre). Corps :
//! Les accès concrets qui ne disposent pas d'un transport vérifié rendent une erreur typée.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_testkit::conformite::{
//!     auditer, mettre_a_jour_registre, AccesEquipement, CheminProfil, CibleVerification,
//!     OptionsAudit, PiloteRestconf, SondeGnmi, TransportCible,
//! };
//! # async fn exemple(acces: AccesEquipement, pilote: PiloteRestconf, sonde: SondeGnmi)
//! #     -> Result<(), nos_testkit::sim_gnmi::ErreurTestkit> {
//! let profil = CheminProfil::nouveau(Path::new("profils/arista-eos"));
//! let cible = CibleVerification::ImageConstructeur { image: "eos:4.30".into(), acces };
//! let rapport = auditer(&profil, &cible, &sonde, &pilote, &OptionsAudit::par_defaut()).await?;
//! mettre_a_jour_registre(Path::new("profils/registre.yaml"), &rapport)?;
//! std::process::exit(rapport.code_sortie());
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

use crate::sim_gnmi::{CheminControle, DemandeSet, RequeteCaptureeGnmi};
pub use crate::sim_gnmi::{ErreurTestkit, FuturKit, SecretGnmi, VerificationTlsControle};
use crate::sim_netconf::MessageJournal;

/// Version du format du rapport JSON (`version_format`).
pub const VERSION_FORMAT_RAPPORT: u32 = 1;

/// Version du kit : celle de la crate `nos-testkit`.
pub const VERSION_KIT: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// Niveaux de support
// ---------------------------------------------------------------------------

/// Niveau de support d'un profil. **Les seuls niveaux sont ceux du contrat J1** : `certifie`,
/// `simulateur`, `communautaire` (`nos_connect::profil::NiveauSupport`).
///
/// Ce type est la **copie du testkit** : il ne peut pas importer celui de `nos-connect` (oracle
/// indépendant). Il n'y a pas d'enum parallèle : ce sont les mêmes trois valeurs, échangées en
/// **texte** (`texte`, `depuis_texte`) ; un test de WP515T lit **comme du texte** le fichier du
/// dépôt `crates/nos-connect/src/profil.rs` (sans l'importer) et vérifie que les trois textes
/// y figurent dans la documentation de `NiveauSupport` (valeurs YAML de J1). L'ordre dérivé est `Communautaire < Simulateur <
/// Certifie`.
///
/// ```
/// use nos_testkit::conformite::NiveauSupport;
/// assert!(NiveauSupport::Communautaire < NiveauSupport::Simulateur);
/// assert_eq!(NiveauSupport::depuis_texte("certifie"), Some(NiveauSupport::Certifie));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NiveauSupport {
    /// `communautaire` : validé sur le simulateur du testkit, ou contrôle manquant, ou échec.
    Communautaire,
    /// `simulateur` : validé sur une image constructeur virtualisée (Junos, EOS, SR OS).
    Simulateur,
    /// `certifie` : matériel physique avéré **et** signature humaine consignée.
    Certifie,
}

impl NiveauSupport {
    /// Texte du registre et du profil : `communautaire`, `simulateur` ou `certifie`.
    pub fn texte(&self) -> &'static str {
        match self {
            NiveauSupport::Communautaire => "communautaire",
            NiveauSupport::Simulateur => "simulateur",
            NiveauSupport::Certifie => "certifie",
        }
    }

    /// Lit un texte ; `None` pour toute autre valeur (aucune variante cachée).
    pub fn depuis_texte(texte: &str) -> Option<NiveauSupport> {
        match texte {
            "communautaire" => Some(NiveauSupport::Communautaire),
            "simulateur" => Some(NiveauSupport::Simulateur),
            "certifie" => Some(NiveauSupport::Certifie),
            _ => None,
        }
    }

    /// Niveau que le kit peut inscrire **seul** : au plus `Simulateur`.
    pub fn plafond_autonome() -> NiveauSupport {
        NiveauSupport::Simulateur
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
/// use nos_testkit::conformite::ControleKit;
/// assert_eq!(ControleKit::Kit06.code(), "KIT-06");
/// assert!(ControleKit::Kit13.obligatoire());
/// assert!(!ControleKit::Kit14.obligatoire());
/// assert_eq!(ControleKit::tous().len(), 14);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ControleKit {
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

impl ControleKit {
    /// Les 14 contrôles, dans l'ordre d'exécution.
    pub fn tous() -> [ControleKit; 14] {
        [
            ControleKit::Kit01,
            ControleKit::Kit02,
            ControleKit::Kit03,
            ControleKit::Kit04,
            ControleKit::Kit05,
            ControleKit::Kit06,
            ControleKit::Kit07,
            ControleKit::Kit08,
            ControleKit::Kit09,
            ControleKit::Kit10,
            ControleKit::Kit11,
            ControleKit::Kit12,
            ControleKit::Kit13,
            ControleKit::Kit14,
        ]
    }

    /// Numéro de 1 à 14.
    pub fn numero(&self) -> u8 {
        match self {
            ControleKit::Kit01 => 1,
            ControleKit::Kit02 => 2,
            ControleKit::Kit03 => 3,
            ControleKit::Kit04 => 4,
            ControleKit::Kit05 => 5,
            ControleKit::Kit06 => 6,
            ControleKit::Kit07 => 7,
            ControleKit::Kit08 => 8,
            ControleKit::Kit09 => 9,
            ControleKit::Kit10 => 10,
            ControleKit::Kit11 => 11,
            ControleKit::Kit12 => 12,
            ControleKit::Kit13 => 13,
            ControleKit::Kit14 => 14,
        }
    }

    /// Code écrit dans les rapports : `KIT-01` à `KIT-14`.
    pub fn code(&self) -> String {
        format!("KIT-{:02}", self.numero())
    }

    /// Lit un code `KIT-nn` ; `None` pour tout autre texte.
    pub fn depuis_code(code: &str) -> Option<ControleKit> {
        ControleKit::tous().into_iter().find(|c| c.code() == code)
    }

    /// Vrai pour `KIT-01` à `KIT-13`. Un échec obligatoire donne un code de sortie non nul.
    pub fn obligatoire(&self) -> bool {
        self.numero() <= 13
    }

    /// Titre court, en français, pour le rapport Markdown.
    pub fn titre(&self) -> &'static str {
        match self {
            ControleKit::Kit01 => "structure du profil",
            ControleKit::Kit02 => "propreté (secrets, modèles, licence)",
            ControleKit::Kit03 => "négociation TLS ou SSH et capacités",
            ControleKit::Kit04 => "source et compilation des modèles",
            ControleKit::Kit05 => "lecture idempotente",
            ControleKit::Kit06 => "plan affiché égal à la requête reçue",
            ControleKit::Kit07 => "suppression et retour à vide",
            ControleKit::Kit08 => "atomicité en cas d'erreur",
            ControleKit::Kit09 => "commit confirmé",
            ControleKit::Kit10 => "détection d'un écart hors bande",
            ControleKit::Kit11 => "mode with-defaults",
            ControleKit::Kit12 => "résilience en cas de cible muette",
            ControleKit::Kit13 => "conformité OpenConfig",
            ControleKit::Kit14 => "temps de lecture complète (informatif)",
        }
    }
}

/// Verdict d'un contrôle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Le contrôle a été exécuté et passe.
    Reussi,
    /// Le contrôle a été exécuté et échoue (ou n'a pas pu s'exécuter alors qu'il le devait).
    Echoue,
    /// Le contrôle ne s'applique pas ; voir [`RaisonNonApplicable`].
    NonApplicable,
}

/// Pourquoi un contrôle est `NonApplicable`. Seule `FonctionNonDeclaree` garde le droit au niveau
/// `simulateur` ; les deux autres comptent comme « contrôle manquant » et ramènent à
/// `communautaire` (voir [`calculer_niveaux`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RaisonNonApplicable {
    /// Le profil ne déclare pas la fonction (pas de commit confirmé, pas d'OpenConfig, pas de
    /// `with-defaults` pour un profil gNMI).
    FonctionNonDeclaree,
    /// Le profil ne donne pas ce qu'il faut pour exécuter (pas de fragment, pas de
    /// `retour_a_vide`, pas d'`invalide`).
    DonneeProfilAbsente,
    /// La cible ne permet pas de faire le contrôle (pas de journal des requêtes sur du matériel,
    /// pas d'accès hors bande).
    CibleInadaptee,
}

/// Force d'une preuve de `KIT-06`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NiveauPreuve {
    /// Les **octets reçus** par la cible ont été comparés au plan affiché (simulateur du testkit,
    /// qui journalise). Preuve forte.
    OctetsRecus,
    /// Seul l'**effet** a été comparé (relecture de la cible après l'écriture) : l'cible externe
    /// ne donne pas ses requêtes reçues. Preuve plus faible, écrite comme telle dans le rapport.
    EffetRelu,
}

/// Sens d'un échange de preuve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensPreuve {
    /// Envoyé à la cible ou au serveur.
    Envoye,
    /// Reçu de la cible ou du serveur.
    Recu,
}

/// Protocole d'un échange de preuve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolePreuve {
    /// RESTCONF vers `nos-server`.
    Restconf,
    /// NETCONF vers l'équipement.
    Netconf,
    /// gNMI vers l'équipement.
    Gnmi,
    /// Lecture d'un fichier du profil.
    Fichier,
}

/// Preuve textuelle d'un échange réseau : un résumé **masqué** et borné, et l'empreinte du message
/// complet. Jamais le message entier (il contient de la configuration), jamais un secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreuveEchange {
    /// Sens.
    pub sens: SensPreuve,
    /// Protocole.
    pub protocole: ProtocolePreuve,
    /// Résumé lisible (au plus 2 048 caractères, secrets remplacés par `***`).
    pub resume: String,
    /// SHA-256 du message complet, 64 chiffres hexadécimaux minuscules.
    pub sha256: String,
}

/// Résultat d'un contrôle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatControle {
    /// Le contrôle.
    pub controle: ControleKit,
    /// Le verdict.
    pub verdict: Verdict,
    /// Raison si `NonApplicable`.
    pub raison_non_applicable: Option<RaisonNonApplicable>,
    /// Force de la preuve (`KIT-06` seulement).
    pub niveau_preuve: Option<NiveauPreuve>,
    /// Durée du contrôle, en millisecondes.
    pub duree_ms: u64,
    /// Diagnostic en une ou deux phrases (jamais de secret, jamais de configuration entière).
    pub diagnostic: String,
    /// Preuves des échanges réseau.
    pub preuves: Vec<PreuveEchange>,
}

// ---------------------------------------------------------------------------
// Cible, accès, options
// ---------------------------------------------------------------------------

/// Nature d'une cible : elle décide du niveau de support atteignable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatureCible {
    /// Simulateur de `nos-testkit` : niveau maximal `communautaire`.
    SimulateurTestkit,
    /// Image constructeur virtualisée (Containerlab : Junos, EOS, SR OS) : `simulateur`.
    ImageConstructeur,
    /// Matériel physique : `certifie` **proposé**, jamais attribué sans signature humaine.
    MaterielReel,
}

/// Transport direct vers l'équipement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportCible {
    /// gNMI sur TLS.
    Gnmi,
    /// NETCONF sur SSH.
    Netconf,
}

/// Comment joindre l'équipement. **Aucun secret** : le mot de passe est donné par le **nom d'une
/// variable d'environnement**, lu au moment de s'en servir.
///
/// ```
/// use nos_testkit::conformite::{AccesEquipement, TransportCible};
/// let a = AccesEquipement::nouveau("eos1", TransportCible::Gnmi, "127.0.0.1:6030");
/// assert!(a.variable_mot_de_passe.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccesEquipement {
    /// Nom de l'équipement dans l'inventaire de `nos-server`.
    pub nom: String,
    /// Transport direct.
    pub transport: TransportCible,
    /// Adresse `hôte:port`.
    pub adresse: String,
    /// Nom d'utilisateur.
    pub utilisateur: Option<String>,
    /// Nom de la variable d'environnement qui porte le mot de passe.
    pub variable_mot_de_passe: Option<String>,
    /// gNMI : vérification du certificat. `None` : le kit refuse de se connecter (pas de mode sans
    /// vérification).
    pub verification_tls: Option<VerificationTlsControle>,
    /// NETCONF : empreinte de la clé d'hôte `SHA256:<base64>`. `None` : refus de se connecter.
    pub empreinte_cle_hote: Option<String>,
    /// gNMI : nom TLS attendu (SNI et nom du certificat) quand `adresse` est celle d'un
    /// [`RelaisTcp`] et non celle de l'équipement. `None` : le nom de l'hôte de `adresse`. Inutile
    /// avec `VerificationTlsControle::Empreinte`, qui ne dépend ni du nom ni de l'adresse.
    pub nom_tls: Option<String>,
    /// Chemins complets de lecture venant du profil gNMI.
    pub chemins_lecture: Vec<String>,
}

impl AccesEquipement {
    /// Accès sans identifiants ni vérification (à compléter avant d'auditer).
    pub fn nouveau(nom: &str, transport: TransportCible, adresse: &str) -> AccesEquipement {
        AccesEquipement {
            nom: nom.to_string(),
            transport,
            adresse: adresse.to_string(),
            utilisateur: None,
            variable_mot_de_passe: None,
            verification_tls: None,
            empreinte_cle_hote: None,
            nom_tls: None,
            chemins_lecture: Vec::new(),
        }
    }
}

/// Cible d'un audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CibleVerification {
    /// Simulateur de `nos-testkit` (gNMI ou NETCONF) : niveau `communautaire` au mieux.
    SimulateurTestkit(AccesEquipement),
    /// Image constructeur virtualisée : niveau `simulateur` au mieux.
    ImageConstructeur {
        /// Image et version (texte libre : `eos:4.30`).
        image: String,
        /// Accès.
        acces: AccesEquipement,
    },
    /// Matériel physique : `certifie` proposé, bloqué sans signature humaine.
    MaterielReel {
        /// Référence du matériel (numéro d'inventaire, pas de numéro de série secret).
        reference: String,
        /// Accès.
        acces: AccesEquipement,
    },
}

impl CibleVerification {
    /// Nature de la cible.
    pub fn nature(&self) -> NatureCible {
        match self {
            CibleVerification::SimulateurTestkit(_) => NatureCible::SimulateurTestkit,
            CibleVerification::ImageConstructeur { .. } => NatureCible::ImageConstructeur,
            CibleVerification::MaterielReel { .. } => NatureCible::MaterielReel,
        }
    }

    /// Accès à l'équipement.
    pub fn acces(&self) -> &AccesEquipement {
        match self {
            CibleVerification::SimulateurTestkit(acces) => acces,
            CibleVerification::ImageConstructeur { acces, .. } => acces,
            CibleVerification::MaterielReel { acces, .. } => acces,
        }
    }
}

/// Chemin d'un dossier de profil (`profils/<nom>/`).
///
/// ```
/// use std::path::Path;
/// use nos_testkit::conformite::CheminProfil;
/// let p = CheminProfil::nouveau(Path::new("profils/arista-eos"));
/// assert_eq!(p.nom_dossier(), "arista-eos");
/// assert!(p.fichier_profil().ends_with("profil.yaml"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheminProfil(PathBuf);

impl CheminProfil {
    /// Enveloppe un chemin (rien n'est lu).
    pub fn nouveau(dossier: &Path) -> CheminProfil {
        CheminProfil(dossier.to_path_buf())
    }

    /// Le dossier du profil.
    pub fn dossier(&self) -> &Path {
        &self.0
    }

    /// `<dossier>/profil.yaml`.
    pub fn fichier_profil(&self) -> PathBuf {
        self.0.join("profil.yaml")
    }

    /// Nom du dossier (dernier élément du chemin), `""` si le chemin n'en a pas.
    pub fn nom_dossier(&self) -> String {
        self.0
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// Options d'un audit.
///
/// ```
/// use nos_testkit::conformite::OptionsAudit;
/// let o = OptionsAudit::par_defaut();
/// assert!(o.controles.is_none());
/// assert!(!o.arreter_au_premier_echec);
/// ```
#[derive(Debug, Clone)]
pub struct OptionsAudit {
    /// Contrôles à exécuter (`None` : les 14). Les autres sont absents du rapport : l'audit est
    /// **partiel**, il n'écrit rien au registre (un audit partiel ne prouve rien).
    pub controles: Option<Vec<ControleKit>>,
    /// Délai maximal d'un contrôle. Défaut : 60 s.
    pub delai_controle: Duration,
    /// Délai que `KIT-12` laisse à une cible muette avant de conclure à la panne. Défaut : 3 s.
    pub delai_muet: Duration,
    /// Horodatage imposé (RFC 3339, UTC), pour un rapport reproductible. `None` : l'horloge.
    pub horodatage: Option<String>,
    /// Valeurs secrètes connues (mots de passe et jetons) : elles sont **recherchées et masquées**
    /// dans tout ce que le kit écrit (`KIT-02` les cherche dans le profil).
    pub secrets_connus: Vec<SecretGnmi>,
    /// S'arrête après le premier contrôle obligatoire qui échoue (les suivants sont absents).
    pub arreter_au_premier_echec: bool,
}

impl OptionsAudit {
    /// Options par défaut : 14 contrôles, 60 s, muet 3 s, horloge, aucun secret connu.
    pub fn par_defaut() -> OptionsAudit {
        OptionsAudit {
            controles: None,
            delai_controle: Duration::from_secs(60),
            delai_muet: Duration::from_secs(3),
            horodatage: None,
            secrets_connus: Vec::new(),
            arreter_au_premier_echec: false,
        }
    }

    /// Contrôle les options : tout secret connu doit faire **au moins 6 octets** ;
    /// `delai_controle` et `delai_muet` non nuls ;
    /// `horodatage` au format RFC 3339 UTC s'il est donné. Erreur :
    /// [`ErreurTestkit::Configuration`] (sans citer le secret). `auditer` l'appelle d'abord.
    pub fn verifier(&self) -> Result<(), ErreurTestkit> {
        if self.delai_controle.is_zero() || self.delai_muet.is_zero() {
            return Err(ErreurTestkit::Configuration {
                raison: "les délais de contrôle doivent être positifs".into(),
            });
        }
        if self.secrets_connus.iter().any(|s| s.valeur().len() < 6) {
            return Err(ErreurTestkit::Configuration {
                raison: "un secret connu doit contenir au moins six octets".into(),
            });
        }
        if let Some(date) = &self.horodatage
            && (!date.ends_with('Z') || date.len() < 20 || !date.contains('T'))
        {
            return Err(ErreurTestkit::Configuration {
                raison: "l'horodatage doit être RFC 3339 en UTC".into(),
            });
        }
        if let Some(controles) = &self.controles {
            let mut vus = HashSet::new();
            if controles.iter().any(|c| !vus.insert(*c)) {
                return Err(ErreurTestkit::Configuration {
                    raison: "la sélection contient un contrôle répété".into(),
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
pub struct TransportVu {
    /// `netconf`, `gnmi` ou `cli`.
    pub type_transport: String,
    /// Port, si déclaré.
    pub port: Option<u16>,
    /// gNMI : origine (`openconfig`, `native`...), si déclarée.
    pub origine: Option<String>,
    /// gNMI : modèles requis.
    pub modeles_requis: Vec<String>,
    /// Chemins de lecture déclarés pour gNMI.
    pub chemins_lecture: Vec<String>,
}

/// Ce que le kit retient d'un profil. Lecture **indépendante** de celle de `nos-connect` : un
/// désaccord entre les deux est un défaut à signaler, pas à cacher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilVu {
    /// Nom du profil.
    pub nom: String,
    /// Marque.
    pub marque: String,
    /// Transports par priorité (vide : NETCONF 830 implicite, comme en J1).
    pub transports: Vec<TransportVu>,
    /// Niveau déclaré par le profil (`niveau_support`), s'il l'est.
    pub niveau_declare: Option<NiveauSupport>,
    /// Source des modèles : `get-schema`, `depot-git`, `capacites-gnmi`.
    pub source_modeles: Option<String>,
    /// Stratégie d'écriture (`candidate-commit`, `running-direct`, `set-gnmi`), si déclarée.
    pub strategie_ecriture: Option<String>,
    /// Le profil déclare un commit confirmé (`KIT-09`).
    pub commit_confirme: bool,
    /// Mode `with-defaults` déclaré (`mode_defauts`), s'il l'est (`KIT-11`).
    pub mode_defauts: Option<String>,
    /// Fonctions OpenConfig déclarées prises en charge (`KIT-13`).
    pub fonctions_openconfig: Vec<String>,
    /// Chemins relatifs des fragments (`kit_conformite.fragments`).
    pub fragments: Vec<String>,
}

impl ProfilVu {
    /// Lit `<dossier>/profil.yaml` : champs inconnus refusés (comme le profil de J1), fichier
    /// ordinaire de 1 Mio au plus, pas de lien symbolique. Rend [`ErreurTestkit::Profil`]. C'est
    /// l'objet de `KIT-01` : la lecture **est** la validation structurelle.
    pub fn lire(profil: &CheminProfil) -> Result<ProfilVu, ErreurTestkit> {
        let path = profil.fichier_profil();
        let meta = fs::symlink_metadata(&path).map_err(|e| erreur_profil(&path, e.to_string()))?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 1024 * 1024 {
            return Err(erreur_profil(
                &path,
                "fichier non ordinaire ou supérieur à 1 Mio",
            ));
        }
        let contenu = fs::read_to_string(&path).map_err(|e| erreur_profil(&path, e.to_string()))?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Brut {
            nom: String,
            marque: String,
            #[serde(default)]
            modele: Option<String>,
            #[serde(default)]
            famille: Option<String>,
            #[serde(default)]
            versions_logiciel: Vec<String>,
            #[serde(default)]
            reconnaissance: Vec<String>,
            #[serde(default)]
            verrouiller: Option<bool>,
            #[serde(default)]
            valider_avant_commit: Option<bool>,
            #[serde(default)]
            suppression: Option<String>,
            #[serde(default)]
            operation_par_defaut: Option<String>,
            #[serde(default)]
            filtres_lecture: Vec<String>,
            #[serde(default)]
            niveau_support: Option<String>,
            #[serde(default)]
            transport: Option<TransportBrut>,
            #[serde(default)]
            transports: Option<Vec<TransportBrut>>,
            #[serde(default)]
            modules: Option<ModulesBrut>,
            #[serde(default)]
            strategie_ecriture: Option<StrategieBrut>,
            #[serde(default)]
            datastore_cible: Option<String>,
            #[serde(default)]
            mode_defauts: Option<String>,
            #[serde(default)]
            fonctions_openconfig: Vec<String>,
            #[serde(default)]
            openconfig: Option<BTreeMap<String, bool>>,
            #[serde(default)]
            kit_conformite: Option<KitBrut>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TransportBrut {
            #[serde(rename = "type")]
            kind: String,
            #[serde(default)]
            port: Option<u16>,
            #[serde(default)]
            origine: Option<String>,
            #[serde(default)]
            modeles_requis: Vec<String>,
            #[serde(default)]
            chemins_lecture: Vec<String>,
            #[serde(default)]
            encodage: Option<String>,
            #[serde(default)]
            reconnaissance: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ModulesBrut {
            source: String,
            #[serde(default)]
            depart: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[serde(untagged)]
        enum StrategieBrut {
            Texte(String),
            Map(StrategieMap),
        }
        #[derive(Deserialize)]
        struct StrategieMap {
            #[serde(rename = "type")]
            kind: String,
            #[serde(default)]
            commit_confirme: Option<Value>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct KitBrut {
            #[serde(default)]
            fragments: Vec<String>,
        }
        let brut: Brut =
            yaml_serde::from_str(&contenu).map_err(|e| erreur_profil(&path, e.to_string()))?;
        if brut.nom != profil.nom_dossier() {
            return Err(erreur_profil(
                &path,
                "le nom déclaré doit correspondre au nom du dossier",
            ));
        }
        let _champs_de_structure = (
            &brut.modele,
            &brut.famille,
            &brut.versions_logiciel,
            &brut.reconnaissance,
            &brut.verrouiller,
            &brut.valider_avant_commit,
            &brut.suppression,
            &brut.operation_par_defaut,
            &brut.filtres_lecture,
        );
        let niveau_declare = match brut.niveau_support.as_deref() {
            Some(t) => Some(
                NiveauSupport::depuis_texte(t)
                    .ok_or_else(|| erreur_profil(&path, "niveau_support inconnu"))?,
            ),
            None => None,
        };
        if brut.transport.is_some() && brut.transports.is_some() {
            return Err(erreur_profil(
                &path,
                "transport et transports ne peuvent pas coexister",
            ));
        }
        let transports_bruts = brut
            .transports
            .unwrap_or_else(|| brut.transport.into_iter().collect());
        if transports_bruts.is_empty() {
            return Err(erreur_profil(&path, "au moins un transport est requis"));
        }
        let mut transports = Vec::with_capacity(transports_bruts.len());
        for t in transports_bruts {
            let _reconnaissance = &t.reconnaissance;
            if !matches!(t.kind.as_str(), "netconf" | "gnmi" | "cli") {
                return Err(erreur_profil(&path, "type de transport inconnu"));
            }
            if t.kind == "gnmi"
                && (t.chemins_lecture.is_empty()
                    || !matches!(t.encodage.as_deref(), Some("json_ietf" | "JSON_IETF")))
            {
                return Err(erreur_profil(
                    &path,
                    "transport gNMI sans chemins de lecture ou encodage JSON_IETF",
                ));
            }
            transports.push(TransportVu {
                type_transport: t.kind,
                port: t.port,
                origine: t.origine,
                modeles_requis: t.modeles_requis,
                chemins_lecture: t.chemins_lecture,
            });
        }
        let source_modeles = brut.modules.as_ref().map(|m| m.source.clone());
        if let Some(m) = &brut.modules
            && m.depart.is_empty()
        {
            return Err(erreur_profil(&path, "modules.depart ne peut pas être vide"));
        }
        let (strategie_ecriture, commit_confirme) = match brut.strategie_ecriture {
            Some(StrategieBrut::Texte(s)) => (Some(s), false),
            Some(StrategieBrut::Map(s)) => (Some(s.kind), s.commit_confirme.is_some()),
            None => (None, false),
        };
        if let Some(s) = &strategie_ecriture {
            let t = transports
                .first()
                .map(|x| x.type_transport.as_str())
                .unwrap_or("");
            if (t == "gnmi") != (s == "set-gnmi") {
                return Err(erreur_profil(
                    &path,
                    "stratégie incohérente avec le transport",
                ));
            }
        }
        let mut fonctions = brut.fonctions_openconfig;
        if let Some(map) = brut.openconfig {
            fonctions.extend(map.into_iter().filter_map(|(k, v)| v.then_some(k)));
        }
        if let Some(ds) = brut.datastore_cible.as_deref()
            && ds.is_empty()
        {
            return Err(erreur_profil(&path, "datastore_cible vide"));
        }
        let profil_vu = ProfilVu {
            nom: brut.nom,
            marque: brut.marque,
            transports,
            niveau_declare,
            source_modeles,
            strategie_ecriture,
            commit_confirme,
            mode_defauts: brut.mode_defauts,
            fonctions_openconfig: fonctions,
            fragments: brut.kit_conformite.map(|k| k.fragments).unwrap_or_default(),
        };
        for fragment in &profil_vu.fragments {
            FragmentKit::charger(profil, fragment)
                .map_err(|_| erreur_profil(&path, "fragment déclaré absent ou invalide"))?;
        }
        Ok(profil_vu)
    }
}

/// Empreinte SHA-256 d'un profil : somme, dans l'ordre alphabétique des chemins relatifs (séparateur
/// `/`), de `chemin NUL longueur NUL octets` pour chaque fichier **ordinaire** du dossier (liens
/// symboliques refusés, 256 fichiers et 1 Mio par fichier au plus). Octets lus tels quels (la fin de
/// ligne est fixée par `.gitattributes`). Le fichier `signature-certification.yaml`, s'il existe,
/// est **exclu** (il signe l'empreinte, il ne peut pas y entrer).
///
/// 64 chiffres hexadécimaux minuscules.
pub fn empreinte_profil(profil: &CheminProfil) -> Result<String, ErreurTestkit> {
    let mut fichiers = Vec::new();
    collecter_fichiers(profil.dossier(), profil.dossier(), &mut fichiers)?;
    fichiers.sort_by(|a, b| a.0.cmp(&b.0));
    if fichiers.len() > 256 {
        return Err(erreur_profil(profil.dossier(), "plus de 256 fichiers"));
    }
    let mut hash = Sha256::new();
    for (rel, path) in fichiers {
        if rel == "signature-certification.yaml" {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|e| erreur_profil(&path, e.to_string()))?;
        if meta.len() > 1024 * 1024 {
            return Err(erreur_profil(&path, "fichier supérieur à 1 Mio"));
        }
        let data = fs::read(&path).map_err(|e| erreur_profil(&path, e.to_string()))?;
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
pub struct ValeurAChemin {
    /// Chemin absolu `[origine:]/a/b[k=v]` (mêmes règles que `CheminControle`). Pas de joker.
    pub chemin: String,
    /// Valeur en JSON de la RFC 7951 (feuille : valeur nue ; conteneur : objet ; liste : tableau).
    pub valeur: Value,
}

/// Opérations d'un fragment, dans l'ordre canonique `delete`, `replace`, `update`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OperationsFragment {
    /// Chemins à supprimer.
    pub suppressions: Vec<String>,
    /// Remplacements.
    pub remplacements: Vec<ValeurAChemin>,
    /// Mises à jour.
    pub mises_a_jour: Vec<ValeurAChemin>,
}

/// Ce qu'une lecture doit trouver à un chemin après l'application d'un fragment.
#[derive(Debug, Clone, PartialEq)]
pub enum ValeurAttendue {
    /// Le chemin existe avec cette valeur.
    Presente(Value),
    /// Le chemin n'existe pas.
    Absente,
}

/// Un attendu : chemin et valeur.
#[derive(Debug, Clone, PartialEq)]
pub struct AttenduFragment {
    /// Chemin absolu.
    pub chemin: String,
    /// Valeur attendue.
    pub valeur: ValeurAttendue,
}

/// Fragment de test de configuration (`kit_conformite.fragments` d'un profil).
///
/// Format YAML, version 1 (champs inconnus refusés ; 1 Mio et 1 000 opérations au plus ; aucun
/// champ nommé `mot_de_passe`, `secret`, `cle_privee` ou `jeton`) :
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
/// Les champs d'une opération (`suppressions`, `remplacements`, `mises_a_jour`) sont facultatifs.
/// Un attendu porte `valeur:` **ou** `absent: true`, jamais les deux.
#[derive(Debug, Clone, PartialEq)]
pub struct FragmentKit {
    /// Nom du fragment.
    pub nom: String,
    /// Description libre.
    pub description: Option<String>,
    /// Origine gNMI des chemins.
    pub origine: Option<String>,
    /// Espaces de noms (NETCONF) : préfixe vers URI.
    pub espaces_de_noms: BTreeMap<String, String>,
    /// Opérations à appliquer en **une** transaction.
    pub appliquer: OperationsFragment,
    /// Ce que la lecture doit montrer ensuite.
    pub attendu: Vec<AttenduFragment>,
    /// Opérations qui ramènent l'équipement à l'état d'avant `appliquer`.
    pub retour_a_vide: Option<OperationsFragment>,
    /// Opérations que la cible doit **refuser** (ajoutées après `appliquer` dans une même
    /// transaction par `KIT-08`).
    pub invalide: Option<OperationsFragment>,
    /// Chemin relatif du fichier, pour les messages.
    pub fichier: String,
}

impl FragmentKit {
    /// Lit un fragment du dossier du profil : le chemin `relatif` est **canonicalisé** et refusé
    /// s'il sort du dossier du profil (lien symbolique, jonction), s'il est absent ou non ordinaire.
    /// Erreur : [`ErreurTestkit::Fragment`].
    pub fn charger(profil: &CheminProfil, relatif: &str) -> Result<FragmentKit, ErreurTestkit> {
        let rel = Path::new(relatif);
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(erreur_fragment(relatif, "chemin relatif invalide"));
        }
        let path = profil.dossier().join(rel);
        let canon_base = fs::canonicalize(profil.dossier())
            .map_err(|e| erreur_fragment(relatif, e.to_string()))?;
        let canon = fs::canonicalize(&path).map_err(|e| erreur_fragment(relatif, e.to_string()))?;
        let meta =
            fs::symlink_metadata(&path).map_err(|e| erreur_fragment(relatif, e.to_string()))?;
        if !canon.starts_with(&canon_base)
            || meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > 1024 * 1024
        {
            return Err(erreur_fragment(
                relatif,
                "fichier absent, non ordinaire, trop grand ou hors du profil",
            ));
        }
        let texte =
            fs::read_to_string(path).map_err(|e| erreur_fragment(relatif, e.to_string()))?;
        Self::depuis_yaml(&texte, relatif)
    }

    /// Analyse le texte YAML d'un fragment (pour les tests : pas de fichier). `fichier` ne sert
    /// qu'aux messages d'erreur.
    pub fn depuis_yaml(texte: &str, fichier: &str) -> Result<FragmentKit, ErreurTestkit> {
        parse_fragment(texte, fichier)
    }
}

// ---------------------------------------------------------------------------
// Plan affiché, requêtes reçues, comparaison (KIT-06)
// ---------------------------------------------------------------------------

/// Genre d'une opération d'un plan affiché.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreAffiche {
    /// `delete`.
    Suppression,
    /// `replace`.
    Remplacement,
    /// `update`.
    MiseAJour,
}

/// Valeur d'une opération affichée.
#[derive(Debug, Clone, PartialEq)]
pub enum ValeurAffichee {
    /// JSON lisible.
    Json(Value),
    /// Valeur masquée par le serveur (`***`). Elle **ne passe jamais sans comparaison** : le plan
    /// ne la montre pas, donc `plan_egal_requete` la compare **à la valeur du fragment** et la
    /// requête reçue doit porter cette même valeur ; sans fragment pour la contrôler, le
    /// verdict est `Echoue`.
    Masquee,
}

/// Une opération du plan affiché par le serveur.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationAffichee {
    /// Genre.
    pub genre: GenreAffiche,
    /// Chemin absolu, **analysé** : la comparaison est **structurelle**
    /// (`CheminControle::equivalent` : éléments et clés ; origine absente, vide ou `native`
    /// équivalentes), jamais sur le texte.
    pub chemin: CheminControle,
    /// Valeur (`None` pour une suppression).
    pub valeur: Option<ValeurAffichee>,
}

/// Plan que le serveur **affiche** avant d'écrire (`dry-run`).
///
/// Pour gNMI, une ligne par opération : `delete <chemin>`, `replace <chemin> <JSON>`,
/// `update <chemin> <JSON>`, dans l'ordre d'envoi. Pour NETCONF : la charge XML `edit-config`
/// (`xml`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PlanAffiche {
    /// Opérations (gNMI).
    pub operations: Vec<OperationAffichee>,
    /// Charge XML d'`edit-config` (NETCONF).
    pub xml: Option<String>,
}

impl PlanAffiche {
    /// Analyse le texte d'un plan gNMI (une ligne par opération ; chemins analysés par
    /// `CheminControle::analyser`). Ligne inconnue : erreur [`ErreurTestkit::Protocole`] ; ne
    /// panique jamais.
    pub fn depuis_texte_gnmi(texte: &str) -> Result<PlanAffiche, ErreurTestkit> {
        let mut operations = Vec::new();
        for ligne in texte.lines().filter(|l| !l.trim().is_empty()) {
            let mut it = ligne.splitn(3, ' ');
            let (genre, chemin) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            let genre = match genre {
                "delete" => GenreAffiche::Suppression,
                "replace" => GenreAffiche::Remplacement,
                "update" => GenreAffiche::MiseAJour,
                _ => return Err(protocole("genre de ligne inconnu")),
            };
            let valeur = if genre == GenreAffiche::Suppression {
                None
            } else {
                let raw = it
                    .next()
                    .ok_or_else(|| protocole("valeur absente du plan"))?;
                Some(ValeurAffichee::Json(serde_json::from_str(raw).map_err(
                    |_| protocole("valeur JSON invalide dans le plan"),
                )?))
            };
            operations.push(OperationAffichee {
                genre,
                chemin: analyser_chemin_local(chemin)?,
                valeur,
            });
        }
        Ok(PlanAffiche {
            operations,
            xml: None,
        })
    }
}

/// Ce que l'équipement a vraiment reçu, quand on peut l'observer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceRequetes {
    /// Journal du simulateur gNMI du testkit : octets protobuf exacts.
    Gnmi(Vec<RequeteCaptureeGnmi>),
    /// Journal du simulateur NETCONF du testkit.
    Netconf(Vec<MessageJournal>),
}

/// Compare un plan gNMI affiché à la requête `Set` reçue **et** aux opérations du fragment
/// (`BRIEF-SIG-1`) : mêmes opérations, **même ordre** (`delete`, `replace`, `update`), mêmes chemins
/// (comparaison structurelle), mêmes valeurs **en JSON décodé** (l'ordre des clés d'objet ne
/// compte pas, celui des éléments d'un tableau compte). Une valeur `Masquee` est comparée à celle du
/// fragment (et la requête doit l'égaler) ; elle ne passe jamais sans comparaison. Rend
/// `Err(diagnostic)` au premier écart, avec le rang de l'opération, son genre et son chemin,
/// **sans valeur**.
///
/// ```no_run
/// # fn f(plan: &nos_testkit::conformite::PlanAffiche, recu: &nos_testkit::sim_gnmi::DemandeSet,
/// #      fragment: &nos_testkit::conformite::OperationsFragment) {
/// if let Err(diagnostic) = nos_testkit::conformite::plan_egal_requete(plan, recu, fragment, None) {
///     eprintln!("{diagnostic}");
/// }
/// # }
/// ```
pub fn plan_egal_requete(
    plan: &PlanAffiche,
    recu: &DemandeSet,
    fragment: &OperationsFragment,
    origine_defaut: Option<&str>,
) -> Result<(), String> {
    let attendu = ops_a_demande(fragment, origine_defaut).map_err(|e| e.to_string())?;
    let recu_ops = demande_a_ops(recu);
    if attendu != recu_ops {
        let mismatch = attendu
            .iter()
            .zip(&recu_ops)
            .position(|(a, b)| a != b)
            .or_else(|| Some(attendu.len().min(recu_ops.len())));
        if let Some(i) = mismatch
            && let Some((_, chemin, _)) = recu_ops.get(i).or_else(|| attendu.get(i))
        {
            return Err(format!(
                "opération {} : requête différente au chemin {}",
                i + 1,
                chemin
            ));
        }
        return Err("la requête reçue diffère du fragment".into());
    }
    if plan.operations.len() != recu_ops.len() {
        return Err("le plan et la requête n'ont pas le même nombre d'opérations".into());
    }
    for (i, ((genre, chemin, valeur), affiche)) in recu_ops.iter().zip(&plan.operations).enumerate()
    {
        if genre != &affiche.genre || !chemin.equivalent(&affiche.chemin) {
            return Err(format!("opération {} : genre ou chemin différent", i + 1));
        }
        let affiche_val = match (&affiche.valeur, valeur) {
            (None, None) => true,
            (Some(ValeurAffichee::Json(v)), Some(attendu)) => v == attendu,
            (Some(ValeurAffichee::Masquee), Some(_)) => true,
            _ => false,
        };
        if !affiche_val {
            return Err(format!(
                "opération {} : valeur différente au chemin {}",
                i + 1,
                chemin
            ));
        }
    }
    Ok(())
}

/// Compare la requête `Set` reçue aux opérations du **fragment** (sans passer par le plan) : un
/// serveur dont le plan affiché et la requête envoyée sont faux **de la même façon** est ainsi
/// vu. Mêmes règles de comparaison que `plan_egal_requete`. Les chemins du fragment sont absolus :
/// l'origine du fragment (à défaut `origine_defaut`) est ajoutée à ceux qui n'en ont pas.
pub fn requete_egale_fragment(
    recu: &DemandeSet,
    fragment: &OperationsFragment,
    origine_defaut: Option<&str>,
) -> Result<(), String> {
    if ops_a_demande(fragment, origine_defaut).map_err(|e| e.to_string())? == demande_a_ops(recu) {
        Ok(())
    } else {
        Err("la requête reçue diffère des opérations du fragment".into())
    }
}

/// Forme canonique d'un document XML pour comparer deux `edit-config` : espaces entre balises
/// retirés, attributs triés, espaces de noms résolus. Rend [`ErreurTestkit::Protocole`] si le XML
/// est mal formé.
pub fn canonique_xml(xml: &str) -> Result<String, ErreurTestkit> {
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut writer = quick_xml::Writer::new(Vec::new());
    let mut noms: Vec<String> = Vec::new();
    let mut espaces: Vec<BTreeMap<String, String>> = Vec::new();
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Eof) => {
                if !noms.is_empty() {
                    return Err(protocole("balise XML non refermée"));
                }
                break;
            }
            Ok(quick_xml::events::Event::Start(e)) => {
                let attrs = e
                    .attributes()
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| protocole("attribut XML invalide"))?;
                let mut ns = espaces.last().cloned().unwrap_or_default();
                for a in &attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        let prefixe = k.strip_prefix("xmlns:").unwrap_or("");
                        ns.insert(prefixe.to_string(), a.value.as_ref().to_string());
                    }
                }
                let nom = nom_xml_etendu(e.name().as_ref(), &ns, false)?;
                noms.push(nom.clone());
                espaces.push(ns.clone());
                let mut attrs_etendus = Vec::new();
                for a in attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        continue;
                    }
                    attrs_etendus.push((
                        nom_xml_etendu(a.key.as_ref(), &ns, true)?,
                        a.value.into_owned(),
                    ));
                }
                attrs_etendus.sort_by(|a, b| a.0.cmp(&b.0));
                let mut start = quick_xml::events::BytesStart::new(nom);
                for (k, v) in attrs_etendus {
                    start.push_attribute((k.as_str(), v.as_str()));
                }
                writer
                    .write_event(quick_xml::events::Event::Start(start))
                    .map_err(|_| protocole("écriture XML impossible"))?;
            }
            Ok(quick_xml::events::Event::End(e)) => {
                let nom = nom_xml_etendu(
                    e.name().as_ref(),
                    espaces
                        .last()
                        .ok_or_else(|| protocole("fermeture XML inattendue"))?,
                    false,
                )?;
                if noms.pop().as_deref() != Some(nom.as_str()) {
                    return Err(protocole("balises XML non correspondantes"));
                }
                espaces.pop();
                writer
                    .write_event(quick_xml::events::Event::End(
                        quick_xml::events::BytesEnd::new(nom),
                    ))
                    .map_err(|_| protocole("écriture XML impossible"))?;
            }
            Ok(quick_xml::events::Event::Empty(e)) => {
                let attrs = e
                    .attributes()
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| protocole("attribut XML invalide"))?;
                let mut ns = espaces.last().cloned().unwrap_or_default();
                for a in &attrs {
                    let k = a.key.as_ref();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        let prefixe = k.strip_prefix("xmlns:").unwrap_or("");
                        ns.insert(prefixe.to_string(), a.value.as_ref().to_string());
                    }
                }
                let nom = nom_xml_etendu(e.name().as_ref(), &ns, false)?;
                let mut attrs_etendus = Vec::new();
                for a in attrs {
                    let k = a.key.as_ref();
                    if k != "xmlns" && !k.starts_with("xmlns:") {
                        attrs_etendus.push((
                            nom_xml_etendu(a.key.as_ref(), &ns, true)?,
                            a.value.into_owned(),
                        ));
                    }
                }
                attrs_etendus.sort_by(|a, b| a.0.cmp(&b.0));
                let mut empty = quick_xml::events::BytesStart::new(nom);
                for (k, v) in attrs_etendus {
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

fn nom_xml_etendu(
    nom: &str,
    espaces: &BTreeMap<String, String>,
    attribut: bool,
) -> Result<String, ErreurTestkit> {
    let (prefixe, local) = nom.split_once(':').unwrap_or(("", nom));
    let uri = if prefixe.is_empty() && attribut {
        None
    } else {
        espaces.get(prefixe).map(String::as_str)
    };
    match (prefixe.is_empty(), uri) {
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
pub struct ResultatApplication {
    /// Plan que le serveur a affiché pour cette écriture.
    pub plan: PlanAffiche,
    /// Vrai si le serveur annonce un succès.
    pub succes: bool,
    /// Message du serveur (borné, masqué).
    pub message: String,
}

/// État de synchronisation d'un équipement vu par le serveur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatSynchro {
    /// La copie du serveur est égale à l'équipement.
    EnSynchro,
    /// Écarts détectés (chemins, sans valeur).
    HorsSynchro {
        /// Chemins en écart.
        ecarts: Vec<String>,
    },
}

/// Pilote de `nos-server` **par RESTCONF seulement** (jamais par appel de code). Trait objet-sûr :
/// les tests de WP515T le remplacent par un faux serveur qui affiche un plan faux, perd une
/// écriture, envoie deux `Set` ou ne répond plus.
///
/// Le mapping exact des URL RESTCONF (inventaire, plan, application, comparaison) est une question
/// ouverte du contrat (WP502, question 1) : il est caché derrière ce trait, **dans
/// `PiloteRestconf`**, et fixé par WP515.
pub trait PiloteServeur: Send + Sync {
    /// Variable d'environnement du jeton RESTCONF, si le pilote l'utilise.
    fn variable_jeton(&self) -> Option<&str> {
        None
    }
    /// Synchronise la copie du serveur depuis l'équipement.
    fn synchroniser_depuis<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, ()>;
    /// Demande le plan **sans rien envoyer à l'équipement** : le kit vérifie qu'**aucun** `Set` n'a
    /// été reçu pendant cet appel (`KIT-06`).
    fn afficher_plan<'a>(
        &'a self,
        equipement: &'a str,
        operations: &'a OperationsFragment,
        origine: Option<&'a str>,
    ) -> FuturKit<'a, PlanAffiche>;
    /// Applique un jeu d'opérations en une transaction : **exactement un** `Set` doit arriver à
    /// l'équipement (`KIT-06`).
    fn appliquer<'a>(
        &'a self,
        equipement: &'a str,
        operations: &'a OperationsFragment,
        origine: Option<&'a str>,
    ) -> FuturKit<'a, ResultatApplication>;
    /// Lit la configuration de l'équipement vue par le serveur (JSON RFC 7951).
    fn lire_config<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, Value>;
    /// Compare la copie du serveur à l'équipement.
    fn verifier_synchro<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, EtatSynchro>;
    /// Vrai si le serveur répond (utilisé par `KIT-12` pendant que la cible est muette).
    fn disponible<'a>(&'a self) -> FuturKit<'a, bool>;
}

/// Capacités observées sur l'équipement, en texte (gNMI : `modele:version`, `encodage:JSON_IETF` ;
/// NETCONF : URN de capacité).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapacitesObservees {
    /// Capacités, triées.
    pub capacites: Vec<String>,
    /// Modes `with-defaults` annoncés par la cible (`report-all`, `trim`, `explicit`,
    /// `report-all-tagged`) ; vide pour gNMI.
    pub modes_defauts: Vec<String>,
}

/// Un module de schéma observé sur l'équipement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleObserve {
    /// Nom du module.
    pub nom: String,
    /// Révision ou version, si l'équipement la donne.
    pub revision: Option<String>,
}

/// Schéma observé sur l'équipement (`KIT-04`) : NETCONF `get-schema` et YANG library, gNMI
/// `Capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SchemaObserve {
    /// Modules, triés par nom.
    pub modules: Vec<ModuleObserve>,
}

/// Résultat d'un essai de commit confirmé (`KIT-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultatCommitConfirme {
    /// La cible annonce `:confirmed-commit`.
    pub annonce: bool,
    /// Le commit confirmé, **non confirmé**, a été défait seul dans le délai (config relue égale à
    /// celle d'avant). Faux si `annonce` est faux (rien n'a alors été écrit).
    pub defait_seul: bool,
}

/// Accès direct à l'équipement, en boîte noire. Un faux de WP515T implémente ce trait pour
/// fabriquer chaque défaut : schéma incomplet (`KIT-04`), commit confirmé annoncé mais pas défait
/// (`KIT-09`), mode `with-defaults` faux (`KIT-11`), cible muette (`KIT-12`).
pub trait SondeEquipement: Send + Sync {
    /// Nature de la cible **imposée par la sonde** (pas par l'appelant) : `SondeGnmi::simulateur`
    /// rend `SimulateurTestkit`. `auditer` refuse (`Configuration`) une `CibleVerification` dont la
    /// nature diffère : on ne peut pas faire passer un simulateur pour une image.
    fn nature(&self) -> NatureCible;
    /// Négocie TLS ou SSH puis lit les capacités (`KIT-03`). Le certificat ou la clé d'hôte sont
    /// **toujours** vérifiés.
    fn capacites<'a>(&'a self) -> FuturKit<'a, CapacitesObservees>;
    /// Lit la configuration aux chemins donnés (JSON RFC 7951 ; chemins vides : toute la
    /// configuration).
    fn lire<'a>(&'a self, chemins: &'a [String]) -> FuturKit<'a, Value>;
    /// Lit le schéma que l'équipement sert (`KIT-04`).
    fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve>;
    /// Lit toute la configuration avec un mode `with-defaults` (`KIT-11`) : `report-all`, `trim`,
    /// `explicit`, `report-all-tagged`. gNMI : refuse (`Configuration`).
    fn lire_avec_defauts<'a>(&'a self, mode: &'a str) -> FuturKit<'a, Value>;
    /// Essaie un commit confirmé d'un changement inoffensif avec ce délai (secondes), ne le confirme
    /// pas, attend le délai plus une marge et relit (`KIT-09`). Cible sans `:confirmed-commit` :
    /// n'écrit rien et rend `annonce: false`.
    fn commit_confirme<'a>(&'a self, delai_s: u32) -> FuturKit<'a, ResultatCommitConfirme>;
    /// Diagnostic auxiliaire du dernier essai KIT-09, s'il a dû restaurer manuellement la cible.
    fn diagnostic_commit_confirme(&self) -> Option<String> {
        None
    }
    /// Variante qui permet aux sondes NETCONF de prendre le chemin et l'espace de noms depuis le
    /// profil. Les sondes de test gardent leur implémentation historique par défaut.
    fn commit_confirme_profil<'a>(
        &'a self,
        delai_s: u32,
        _profil: &'a CheminProfil,
    ) -> FuturKit<'a, ResultatCommitConfirme> {
        self.commit_confirme(delai_s)
    }
    /// Requêtes que l'équipement a reçues, si on peut les observer (`None` : image ou matériel qui
    /// ne les montre pas ; `KIT-06` se rabat sur l'effet, `NiveauPreuve::EffetRelu`). Le kit
    /// l'appelle **avant** et **après** chaque appel au serveur et compare les journaux ; un
    /// journal **vide** là où une requête est attendue est un échec.
    fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>>;
    /// Change une valeur **hors bande** par un `Set` (gNMI) ou un `edit-config` (NETCONF)
    /// envoyé **directement par la sonde à l'équipement**, sans passer par `nos-server` : c'est
    /// ce qui rend `KIT-10` possible sur une vraie image ou un vrai matériel.
    fn modifier_hors_bande<'a>(&'a self, chemin: &'a str, valeur: &'a Value) -> FuturKit<'a, ()>;
    /// Rend la cible **muette** (`true`) ou la rétablit (`false`) pour `KIT-12`. Simulateur du
    /// testkit : panne `Muet`. Image ou matériel : le [`RelaisTcp`] du testkit (la connexion reste
    /// ouverte, plus aucun octet ne passe). Sans relais ni simulateur : `Configuration`, et
    /// `KIT-12` est `NonApplicable(CibleInadaptee)`.
    fn rendre_muet<'a>(&'a self, muet: bool) -> FuturKit<'a, ()>;
}

/// Petit relais TCP du testkit, posé **entre `nos-server` et l'équipement** pour rendre une vraie
/// cible muette (`KIT-12`) sans toucher à l'équipement. Il copie les octets dans les deux sens sans
/// les lire : TLS et SSH restent de bout en bout (rien n'est déchiffré). Écoute **sur loopback
/// seulement** ; l'inventaire du serveur doit pointer sur son adresse pour que le contrôle ait un
/// sens, **mais garder le nom TLS de l'équipement** ([`AccesEquipement::nom_tls`]) pour le SNI et
/// la vérification du certificat : sinon une vraie image échouerait à tort. Avec la vérification par
/// empreinte, ni nom ni adresse n'entrent en jeu.
pub struct RelaisTcp {
    adresse: std::net::SocketAddr,
    muet: std::sync::Arc<std::sync::atomic::AtomicBool>,
    tache: tokio::task::JoinHandle<()>,
}

impl RelaisTcp {
    /// Démarre un relais vers `cible` sur un port libre de loopback.
    pub async fn demarrer(cible: std::net::SocketAddr) -> Result<RelaisTcp, ErreurTestkit> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| ErreurTestkit::Configuration {
                raison: format!("écoute relais impossible : {e}"),
            })?;
        let adresse = listener
            .local_addr()
            .map_err(|e| ErreurTestkit::Configuration {
                raison: format!("adresse relais impossible : {e}"),
            })?;
        let muet = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let etat = muet.clone();
        let tache = tokio::spawn(async move {
            let mut connexions = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    acceptee = listener.accept() => {
                        let Ok((client, _)) = acceptee else { break };
                        let Ok(Ok(cible)) = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(cible)).await else { continue };
                        let muet = etat.clone();
                        connexions.spawn(async move { relayer_connexion(client, cible, muet).await; });
                    }
                    Some(_) = connexions.join_next(), if !connexions.is_empty() => {}
                }
            }
        });
        Ok(RelaisTcp {
            adresse,
            muet,
            tache,
        })
    }

    /// Adresse d'écoute du relais.
    pub fn adresse(&self) -> std::net::SocketAddr {
        self.adresse
    }

    /// `true` : plus aucun octet ne passe, les connexions restent ouvertes (mutisme). `false` : le
    /// trafic reprend.
    pub fn rendre_muet(&self, muet: bool) {
        self.muet.store(muet, std::sync::atomic::Ordering::SeqCst);
    }

    /// Coupe toutes les connexions en cours (sans fermeture propre).
    pub fn couper(&self) {
        self.tache.abort();
    }

    /// Arrête le relais.
    pub async fn arreter(self) {
        self.tache.abort();
        let _ = self.tache.await;
    }
}

async fn relayer_connexion(
    client: tokio::net::TcpStream,
    cible: tokio::net::TcpStream,
    muet: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let (client_lire, client_ecrire) = client.into_split();
    let (cible_lire, cible_ecrire) = cible.into_split();
    let vers_cible = pomper_octets(client_lire, cible_ecrire, muet.clone());
    let vers_client = pomper_octets(cible_lire, client_ecrire, muet);
    let _ = tokio::join!(vers_cible, vers_client);
}

async fn pomper_octets<R, W>(
    mut lire: R,
    mut ecrire: W,
    muet: std::sync::Arc<std::sync::atomic::AtomicBool>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tampon = [0u8; 16 * 1024];
    loop {
        let n = match lire.read(&mut tampon).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if !muet.load(std::sync::atomic::Ordering::SeqCst)
            && (ecrire.write_all(&tampon[..n]).await.is_err() || ecrire.flush().await.is_err())
        {
            break;
        }
    }
    let _ = ecrire.shutdown().await;
}

/// Pilote RESTCONF de `nos-server` (réalisation de [`PiloteServeur`]).
pub struct PiloteRestconf {
    url_base: String,
    variable_jeton: String,
}

impl PiloteRestconf {
    /// Prépare un pilote. `url_base` : `https://hôte:port` ; `http://` est **refusé** à l'usage
    /// (`BRIEF-SEC-1`). L'autorité de confiance et les identifiants viennent de l'environnement :
    /// `variable_jeton` est le **nom** de la variable qui porte le jeton ou le mot de passe.
    pub fn nouveau(url_base: &str, autorite_pem: &str, variable_jeton: &str) -> PiloteRestconf {
        let _ = autorite_pem;
        PiloteRestconf {
            url_base: url_base.to_string(),
            variable_jeton: variable_jeton.to_string(),
        }
    }

    /// L'URL de base donnée.
    pub fn url_base(&self) -> &str {
        &self.url_base
    }

    /// Nom de variable d'environnement qui porte le jeton Restconf.
    pub fn variable_jeton(&self) -> &str {
        &self.variable_jeton
    }
}

impl PiloteServeur for PiloteRestconf {
    fn variable_jeton(&self) -> Option<&str> {
        (!self.variable_jeton.is_empty()).then_some(self.variable_jeton.as_str())
    }
    fn synchroniser_depuis<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, ()> {
        let _ = equipement;
        Box::pin(async {
            Err(ErreurTestkit::Transport {
                raison: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn afficher_plan<'a>(
        &'a self,
        equipement: &'a str,
        operations: &'a OperationsFragment,
        origine: Option<&'a str>,
    ) -> FuturKit<'a, PlanAffiche> {
        let _ = (equipement, operations, origine);
        Box::pin(async {
            Err(ErreurTestkit::Transport {
                raison: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn appliquer<'a>(
        &'a self,
        equipement: &'a str,
        operations: &'a OperationsFragment,
        origine: Option<&'a str>,
    ) -> FuturKit<'a, ResultatApplication> {
        let _ = (equipement, operations, origine);
        Box::pin(async {
            Err(ErreurTestkit::Transport {
                raison: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn lire_config<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, Value> {
        let _ = equipement;
        Box::pin(async {
            Err(ErreurTestkit::Transport {
                raison: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn verifier_synchro<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, EtatSynchro> {
        let _ = equipement;
        Box::pin(async {
            Err(ErreurTestkit::Transport {
                raison: "pilote RESTCONF indisponible".into(),
            })
        })
    }
    fn disponible<'a>(&'a self) -> FuturKit<'a, bool> {
        Box::pin(async { Ok(false) })
    }
}

/// Refuse `SimulateurTestkit` pour une sonde externe : seule une sonde de simulateur le porte.
fn verifier_nature_externe(nature: NatureCible) -> Result<(), ErreurTestkit> {
    match nature {
        NatureCible::ImageConstructeur | NatureCible::MaterielReel => Ok(()),
        NatureCible::SimulateurTestkit => Err(ErreurTestkit::Configuration {
            raison: "une sonde externe vise une image ou un materiel ; un simulateur passe par SondeGnmi::simulateur".to_string(),
        }),
    }
}

/// Sonde gNMI (sur `ClientControleGnmi`). Pour un simulateur du testkit, la sonde sait lire son
/// journal, le rendre muet et écrire hors bande ; pour une image ou un matériel, elle écrit hors
/// bande par un `Set` direct et rend muet par un [`RelaisTcp`].
pub struct SondeGnmi {
    acces: AccesEquipement,
    nature: NatureCible,
    simulateur: Option<std::sync::Arc<crate::sim_gnmi::PoigneeSimulateurGnmi>>,
    relais: Option<std::sync::Arc<RelaisTcp>>,
}

impl SondeGnmi {
    /// Sonde vers une image constructeur ou un matériel. `nature` doit être `ImageConstructeur` ou
    /// `MaterielReel` ; `SimulateurTestkit` est **refusé ici** ([`ErreurTestkit::Configuration`]) :
    /// un simulateur passe par [`SondeGnmi::simulateur`]. Pas de journal des requêtes
    /// (`requetes_recues` rend `None`). `relais` : le relais posé devant l'équipement, s'il y en a
    /// un (`KIT-12`).
    pub fn externe(
        acces: AccesEquipement,
        nature: NatureCible,
        relais: Option<std::sync::Arc<RelaisTcp>>,
    ) -> Result<SondeGnmi, ErreurTestkit> {
        verifier_nature_externe(nature)?;
        Ok(SondeGnmi {
            acces,
            nature,
            simulateur: None,
            relais,
        })
    }

    /// Sonde vers un simulateur du testkit en processus : nature `SimulateurTestkit` (fixée ici, non
    /// modifiable), journal des requêtes, mutisme et écriture hors bande par l'interface du
    /// simulateur.
    pub fn simulateur(
        acces: AccesEquipement,
        simulateur: std::sync::Arc<crate::sim_gnmi::PoigneeSimulateurGnmi>,
    ) -> SondeGnmi {
        SondeGnmi {
            acces,
            nature: NatureCible::SimulateurTestkit,
            simulateur: Some(simulateur),
            relais: None,
        }
    }

    /// L'accès utilisé.
    pub fn acces(&self) -> &AccesEquipement {
        &self.acces
    }
}

impl SondeEquipement for SondeGnmi {
    fn nature(&self) -> NatureCible {
        self.nature
    }
    fn capacites<'a>(&'a self) -> FuturKit<'a, CapacitesObservees> {
        Box::pin(async move {
            let client = connecter_gnmi(&self.acces, self.simulateur.as_deref()).await?;
            let caps = client.capacites().await?;
            let mut capacites = Vec::new();
            if caps
                .encodages
                .contains(&crate::sim_gnmi::EncodageControle::JsonIetf)
            {
                capacites.push("encodage:JSON_IETF".to_string());
            }
            capacites.extend(caps.modeles.into_iter().map(|m| m.nom));
            capacites.sort();
            capacites.dedup();
            Ok(CapacitesObservees {
                capacites,
                modes_defauts: Vec::new(),
            })
        })
    }
    fn lire<'a>(&'a self, chemins: &'a [String]) -> FuturKit<'a, Value> {
        Box::pin(async move {
            let client = connecter_gnmi(&self.acces, self.simulateur.as_deref()).await?;
            let chemins_effectifs = if chemins.is_empty() {
                &self.acces.chemins_lecture
            } else {
                chemins
            };
            if chemins_effectifs.is_empty() {
                return Err(ErreurTestkit::Configuration {
                    raison: "le profil gNMI ne déclare aucun chemin de lecture".into(),
                });
            }
            let paths = chemins_effectifs
                .iter()
                .map(|p| analyser_chemin_local(p))
                .collect::<Result<Vec<_>, _>>()?;
            let reponse = client
                .lire(&crate::sim_gnmi::DemandeGet {
                    chemins: paths,
                    type_donnees: crate::sim_gnmi::TypeDonneesControle::Tout,
                    encodage: crate::sim_gnmi::EncodageControle::JsonIetf,
                    ..Default::default()
                })
                .await?;
            let mut resultat = serde_json::Map::new();
            for notification in reponse.notifications {
                for update in notification.mises_a_jour {
                    let key = update.chemin.to_string();
                    let value = update.valeur.vers_json()?;
                    resultat.insert(key, value);
                }
            }
            if resultat.is_empty() {
                Ok(Value::Null)
            } else {
                Ok(Value::Object(resultat))
            }
        })
    }
    fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve> {
        Box::pin(async move {
            let client = connecter_gnmi(&self.acces, self.simulateur.as_deref()).await?;
            let caps = client.capacites().await?;
            let modules = caps
                .modeles
                .into_iter()
                .map(|m| ModuleObserve {
                    nom: m.nom,
                    revision: Some(m.version),
                })
                .collect();
            Ok(SchemaObserve { modules })
        })
    }
    fn lire_avec_defauts<'a>(&'a self, mode: &'a str) -> FuturKit<'a, Value> {
        let _ = mode;
        let _ = mode;
        Box::pin(async {
            Err(ErreurTestkit::Configuration {
                raison: "with-defaults ne s'applique pas à gNMI".into(),
            })
        })
    }
    fn commit_confirme<'a>(&'a self, delai_s: u32) -> FuturKit<'a, ResultatCommitConfirme> {
        let _ = delai_s;
        let _ = delai_s;
        Box::pin(async {
            Err(ErreurTestkit::Configuration {
                raison: "commit confirmé indisponible sur gNMI".into(),
            })
        })
    }
    fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>> {
        Box::pin(async move {
            Ok(self
                .simulateur
                .as_ref()
                .map(|s| SourceRequetes::Gnmi(s.journal_requetes())))
        })
    }
    fn modifier_hors_bande<'a>(&'a self, chemin: &'a str, valeur: &'a Value) -> FuturKit<'a, ()> {
        Box::pin(async move {
            if let Some(sim) = &self.simulateur {
                return sim.ecrire_hors_bande(&analyser_chemin_local(chemin)?, valeur.clone());
            }
            let client = connecter_gnmi(&self.acces, None).await?;
            let demande = crate::sim_gnmi::DemandeSet {
                mises_a_jour: vec![crate::sim_gnmi::MiseAJourControle {
                    chemin: analyser_chemin_local(chemin)?,
                    valeur: crate::sim_gnmi::ValeurControle::json_ietf(valeur),
                }],
                ..Default::default()
            };
            client.ecrire(&demande).await?;
            Ok(())
        })
    }
    fn rendre_muet<'a>(&'a self, muet: bool) -> FuturKit<'a, ()> {
        Box::pin(async move {
            if let Some(relais) = &self.relais {
                relais.rendre_muet(muet);
                return Ok(());
            }
            Err(ErreurTestkit::Configuration {
                raison: "mutisme gNMI indisponible sans relais".into(),
            })
        })
    }
}

async fn connecter_gnmi(
    acces: &AccesEquipement,
    simulateur: Option<&crate::sim_gnmi::PoigneeSimulateurGnmi>,
) -> Result<crate::sim_gnmi::ClientControleGnmi, ErreurTestkit> {
    let adresse = acces
        .adresse
        .parse()
        .map_err(|_| ErreurTestkit::Configuration {
            raison: "adresse gNMI invalide".into(),
        })?;
    let verification = if let Some(sim) = simulateur {
        VerificationTlsControle::Empreinte(sim.empreinte_certificat())
    } else {
        acces
            .verification_tls
            .clone()
            .ok_or_else(|| ErreurTestkit::Configuration {
                raison: "vérification TLS gNMI requise".into(),
            })?
    };
    let mut params = crate::sim_gnmi::ParametresControleGnmi::nouveau(
        adresse,
        acces.nom_tls.as_deref().unwrap_or("localhost"),
        verification,
    );
    if let (Some(user), Some(var)) = (&acces.utilisateur, &acces.variable_mot_de_passe) {
        let password = std::env::var(var).map_err(|_| ErreurTestkit::Configuration {
            raison: "variable d'environnement d'authentification absente".into(),
        })?;
        params = params.avec_identifiants(user, SecretGnmi::nouveau(&password));
    }
    crate::sim_gnmi::ClientControleGnmi::connecter(params).await
}

async fn connecter_netconf(
    acces: &AccesEquipement,
) -> Result<crate::client_netconf::SessionNetconf, ErreurTestkit> {
    let user = acces
        .utilisateur
        .as_deref()
        .ok_or_else(|| ErreurTestkit::Configuration {
            raison: "nom d'utilisateur NETCONF requis".into(),
        })?;
    let variable =
        acces
            .variable_mot_de_passe
            .as_deref()
            .ok_or_else(|| ErreurTestkit::Configuration {
                raison: "variable du mot de passe NETCONF requise".into(),
            })?;
    let secret = std::env::var(variable).map_err(|_| ErreurTestkit::Configuration {
        raison: "variable d'environnement NETCONF absente".into(),
    })?;
    let (hote, port) =
        acces
            .adresse
            .rsplit_once(':')
            .ok_or_else(|| ErreurTestkit::Configuration {
                raison: "adresse NETCONF attend hôte:port".into(),
            })?;
    let port = port
        .parse::<u16>()
        .map_err(|_| ErreurTestkit::Configuration {
            raison: "port NETCONF invalide".into(),
        })?;
    let empreinte =
        acces
            .empreinte_cle_hote
            .clone()
            .ok_or_else(|| ErreurTestkit::Configuration {
                raison: "empreinte de clé d'hôte SSH requise".into(),
            })?;
    crate::client_netconf::ClientNetconf::connecter(crate::client_netconf::ParametresConnexion {
        hote: hote
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        port,
        utilisateur: user.to_string(),
        secret: crate::client_netconf::Secret::MotDePasse(secret),
        cle_hote: crate::client_netconf::PolitiqueCleHote::Empreinte(empreinte),
        delai: Duration::from_secs(10),
        versions: vec![
            crate::sim_netconf::VersionBase::V1_0,
            crate::sim_netconf::VersionBase::V1_1,
        ],
    })
    .await
    .map_err(|e| ErreurTestkit::Transport {
        raison: format!("connexion NETCONF : {e}"),
    })
}

fn noeud_xml_en_json(noeud: &crate::sim_store::NoeudXml) -> Value {
    if noeud.enfants.is_empty() {
        if let Some(texte) = &noeud.texte {
            return serde_json::from_str(texte).unwrap_or_else(|_| Value::String(texte.clone()));
        }
        return Value::Null;
    }
    let mut objet = serde_json::Map::new();
    for enfant in &noeud.enfants {
        let valeur = noeud_xml_en_json(enfant);
        match objet.entry(enfant.nom.clone()) {
            serde_json::map::Entry::Vacant(e) => {
                e.insert(valeur);
            }
            serde_json::map::Entry::Occupied(mut e) => {
                if let Value::Array(items) = e.get_mut() {
                    items.push(valeur);
                } else {
                    let ancienne = e.insert(Value::Null);
                    *e.get_mut() = Value::Array(vec![ancienne, valeur]);
                }
            }
        }
    }
    Value::Object(objet)
}

fn donnees_reponse_netconf(reponse: &crate::client_netconf::ReponseRpc) -> Option<Value> {
    if let Some(donnees) = &reponse.donnees {
        return Some(noeud_xml_en_json(donnees));
    }
    let racine = crate::sim_store::NoeudXml::analyser(&reponse.brut).ok()?;
    racine
        .enfants
        .iter()
        .find(|enfant| enfant.nom == "data")
        .map(noeud_xml_en_json)
}

fn rpc_edit_config_feuille(chemin: &str, valeur: &str, espace_noms: &str) -> String {
    let elements: Vec<_> = chemin
        .split('/')
        .filter(|element| !element.is_empty())
        .collect();
    let mut contenu = valeur.to_owned();
    for (rang, element) in elements.iter().enumerate().rev() {
        let namespace = if rang == 0 {
            format!(" xmlns=\"{}\"", echapper_xml_attribut(espace_noms))
        } else {
            String::new()
        };
        contenu = format!("<{element}{namespace}>{contenu}</{element}>");
    }
    format!("<edit-config><target><candidate/></target><config>{contenu}</config></edit-config>")
}

fn echapper_xml_attribut(texte: &str) -> String {
    texte
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn restaurer_hostname(
    session: &mut crate::client_netconf::SessionNetconf,
    chemin: &str,
    valeur: &str,
    espace_noms: &str,
) -> Result<String, ErreurTestkit> {
    // RFC 6241 §8.4 : après expiration, le commit confirmé peut déjà être définitif et
    // `cancel-commit` est alors refusé. Conserver l'issue pour le diagnostic, mais tenter tout de
    // même la restauration manuelle.
    let diagnostic_annulation = match session.rpc("<cancel-commit/>").await {
        Ok(reponse) if reponse.ok => "cancel-commit accepté".to_string(),
        Ok(_) => "cancel-commit refusé".to_string(),
        Err(_) => "cancel-commit impossible (erreur de transport)".to_string(),
    };
    let erreur_restauration = |operation: &str| {
        protocole(format!(
            "{operation} NETCONF impossible après {diagnostic_annulation}"
        ))
    };
    let copie = session
        .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
        .await
        .map_err(|_| erreur_restauration("copy-config"))?;
    if !copie.ok {
        return Err(erreur_restauration("copy-config"));
    }
    let valeur = valeur
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;");
    let edition = rpc_edit_config_feuille(chemin, &valeur, espace_noms);
    let reponse = session
        .rpc(&edition)
        .await
        .map_err(|_| erreur_restauration("edit-config"))?;
    if !reponse.ok {
        return Err(erreur_restauration("edit-config"));
    }
    let reponse = session
        .rpc("<commit/>")
        .await
        .map_err(|_| erreur_restauration("commit"))?;
    if !reponse.ok {
        return Err(erreur_restauration("commit"));
    }
    Ok(diagnostic_annulation)
}

/// Sonde NETCONF (sur `client_netconf`). Elle ne vise qu'une image ou un matériel dans ce contrat ;
/// un simulateur NETCONF du testkit se pilotera par un constructeur `simulateur` que WP515 ajoutera
/// au besoin (même règle : nature `SimulateurTestkit` fixée par la sonde).
pub struct SondeNetconf {
    acces: AccesEquipement,
    nature: NatureCible,
    relais: Option<std::sync::Arc<RelaisTcp>>,
    hostname_profil: Option<(String, String)>,
    diagnostic_restoration: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl SondeNetconf {
    /// Sonde vers un équipement NETCONF ; `relais` : relais posé devant l'équipement (`KIT-12`).
    /// `nature` : `ImageConstructeur` ou `MaterielReel` seulement, sinon
    /// [`ErreurTestkit::Configuration`].
    pub fn nouvelle(
        acces: AccesEquipement,
        nature: NatureCible,
        relais: Option<std::sync::Arc<RelaisTcp>>,
    ) -> Result<SondeNetconf, ErreurTestkit> {
        verifier_nature_externe(nature)?;
        Ok(SondeNetconf {
            acces,
            nature,
            relais,
            hostname_profil: None,
            diagnostic_restoration: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Sonde liée au profil pour utiliser son chemin et son espace de noms hostname dans KIT-09.
    pub fn nouvelle_pour_profil(
        acces: AccesEquipement,
        nature: NatureCible,
        relais: Option<std::sync::Arc<RelaisTcp>>,
        profil: &CheminProfil,
    ) -> Result<SondeNetconf, ErreurTestkit> {
        let mut sonde = Self::nouvelle(acces, nature, relais)?;
        sonde.hostname_profil = configuration_hostname_profil(profil)?;
        Ok(sonde)
    }

    /// L'accès utilisé.
    pub fn acces(&self) -> &AccesEquipement {
        &self.acces
    }
}

fn configuration_hostname_profil(
    profil: &CheminProfil,
) -> Result<Option<(String, String)>, ErreurTestkit> {
    let chemin_fichier = profil.fichier_profil();
    let contenu = fs::read_to_string(&chemin_fichier).map_err(|e| ErreurTestkit::Profil {
        chemin: chemin_fichier.display().to_string(),
        raison: e.to_string(),
    })?;
    let yaml: Value = yaml_serde::from_str(&contenu).map_err(|e| ErreurTestkit::Profil {
        chemin: chemin_fichier.display().to_string(),
        raison: e.to_string(),
    })?;
    let Some(parametres) = yaml
        .pointer("/strategie_ecriture/commit_confirme")
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };
    let chemin = parametres
        .get("chemin_hostname")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let espace_noms = parametres
        .get("namespace_hostname")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if chemin.is_empty() || espace_noms.is_empty() {
        return Ok(None);
    }
    let segments: Vec<_> = chemin.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty()
        || segments.iter().any(|s| {
            !s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(ErreurTestkit::Configuration {
            raison: "chemin hostname invalide dans le profil".into(),
        });
    }
    Ok(Some((
        format!("/{}", segments.join("/")),
        espace_noms.to_string(),
    )))
}

impl SondeEquipement for SondeNetconf {
    fn nature(&self) -> NatureCible {
        self.nature
    }
    fn diagnostic_commit_confirme(&self) -> Option<String> {
        self.diagnostic_restoration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn capacites<'a>(&'a self) -> FuturKit<'a, CapacitesObservees> {
        Box::pin(async move {
            let session = connecter_netconf(&self.acces).await?;
            let caps = session.capacites_serveur();
            let mut modes = Vec::new();
            for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
                if caps
                    .iter()
                    .any(|c| c.contains("with-defaults") && c.contains(mode))
                {
                    modes.push(mode.to_string());
                }
            }
            Ok(CapacitesObservees {
                capacites: caps.to_vec(),
                modes_defauts: modes,
            })
        })
    }
    fn lire<'a>(&'a self, chemins: &'a [String]) -> FuturKit<'a, Value> {
        Box::pin(async move {
            let _ = chemins;
            let mut session = connecter_netconf(&self.acces).await?;
            let reponse = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .map_err(|e| ErreurTestkit::Transport {
                    raison: format!("lecture NETCONF : {e}"),
                })?;
            let valeur = donnees_reponse_netconf(&reponse).unwrap_or(Value::Null);
            let _ = session.close_session().await;
            Ok(valeur)
        })
    }
    fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve> {
        Box::pin(async move {
            let session = connecter_netconf(&self.acces).await?;
            let mut modules = Vec::new();
            for cap in session.capacites_serveur() {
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
                    modules.push(ModuleObserve {
                        nom: module.to_string(),
                        revision,
                    });
                }
            }
            modules.sort_by(|a, b| a.nom.cmp(&b.nom));
            modules.dedup_by(|a, b| a.nom == b.nom);
            Ok(SchemaObserve { modules })
        })
    }
    fn lire_avec_defauts<'a>(&'a self, mode: &'a str) -> FuturKit<'a, Value> {
        Box::pin(async move {
            if !matches!(
                mode,
                "trim" | "report-all" | "explicit" | "report-all-tagged"
            ) {
                return Err(ErreurTestkit::Configuration {
                    raison: "mode with-defaults inconnu".into(),
                });
            }
            let mut session = connecter_netconf(&self.acces).await?;
            let rpc = format!(
                "<get-config><source><running/></source><with-defaults xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults\">{mode}</with-defaults></get-config>"
            );
            let reponse = session
                .rpc(&rpc)
                .await
                .map_err(|e| ErreurTestkit::Transport {
                    raison: format!("lecture with-defaults : {e}"),
                })?;
            let valeur = donnees_reponse_netconf(&reponse).unwrap_or(Value::Null);
            let _ = session.close_session().await;
            Ok(valeur)
        })
    }
    fn commit_confirme<'a>(&'a self, delai_s: u32) -> FuturKit<'a, ResultatCommitConfirme> {
        *self
            .diagnostic_restoration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let diagnostic_restoration = std::sync::Arc::clone(&self.diagnostic_restoration);
        Box::pin(async move {
            if delai_s == 0 {
                return Err(ErreurTestkit::Configuration {
                    raison: "délai de commit confirmé nul".into(),
                });
            }
            if delai_s > 60 {
                return Err(ErreurTestkit::Configuration {
                    raison: "délai de commit confirmé supérieur à la limite de 60 secondes".into(),
                });
            }
            let mut session = connecter_netconf(&self.acces).await?;
            let capacites = session.capacites_serveur().to_vec();
            let annonce = capacites.iter().any(|c| c.contains(":confirmed-commit"));
            if !annonce {
                return Ok(ResultatCommitConfirme {
                    annonce: false,
                    defait_seul: false,
                });
            }
            let candidate = capacites.iter().any(|c| c.contains(":candidate:"));
            if !candidate {
                return Ok(ResultatCommitConfirme {
                    annonce: true,
                    defait_seul: false,
                });
            }
            let reponse_avant = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .map_err(|e| ErreurTestkit::Transport {
                    raison: format!("lecture avant commit confirmé : {e}"),
                })?;
            let avant = donnees_reponse_netconf(&reponse_avant).ok_or_else(|| {
                ErreurTestkit::Protocole {
                    raison: "configuration absente avant commit confirmé".into(),
                }
            })?;
            let Some((chemin_hostname, espace_noms)) = self.hostname_profil.clone() else {
                return Ok(ResultatCommitConfirme {
                    annonce: true,
                    defait_seul: false,
                });
            };
            let Some(hostname) = valeur_chemin(&avant, &chemin_hostname).and_then(Value::as_str)
            else {
                return Ok(ResultatCommitConfirme {
                    annonce: true,
                    defait_seul: false,
                });
            };
            let hostname = hostname.to_string();
            let probe = format!("{hostname}-nos-kit-probe");
            if probe.len() > 255 {
                return Ok(ResultatCommitConfirme {
                    annonce: true,
                    defait_seul: false,
                });
            }
            let copie = session
                .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                .await;
            if !copie.as_ref().is_ok_and(|r| r.ok) {
                return Ok(ResultatCommitConfirme {
                    annonce: true,
                    defait_seul: false,
                });
            }
            let echappe = probe
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&apos;");
            let edition = rpc_edit_config_feuille(&chemin_hostname, &echappe, &espace_noms);
            let resultat_edition = session.rpc(&edition).await;
            if !resultat_edition.as_ref().is_ok_and(|r| r.ok) {
                let _ = session
                    .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                    .await;
                return Ok(ResultatCommitConfirme {
                    annonce: true,
                    defait_seul: false,
                });
            }
            let commit = format!(
                "<commit><confirmed/><confirm-timeout>{delai_s}</confirm-timeout></commit>"
            );
            let resultat_commit = session.rpc(&commit).await;
            if !resultat_commit.as_ref().is_ok_and(|r| r.ok) {
                let _ = session
                    .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
                    .await;
                return Ok(ResultatCommitConfirme {
                    annonce: true,
                    defait_seul: false,
                });
            }
            let immediat = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .ok()
                .and_then(|r| donnees_reponse_netconf(&r));
            let effet_confirme = immediat
                .as_ref()
                .is_some_and(|v| hostname_probe_visible(v, &chemin_hostname, &probe));
            tokio::time::sleep(Duration::from_secs(u64::from(delai_s) + 1)).await;
            let apres = session
                .get_config(crate::sim_store::Datastore::Running, None)
                .await
                .ok()
                .and_then(|r| donnees_reponse_netconf(&r));
            let defait = effet_confirme && apres.as_ref() == Some(&avant);
            if apres.as_ref() != Some(&avant) {
                match restaurer_hostname(&mut session, &chemin_hostname, &hostname, &espace_noms)
                    .await
                {
                    Ok(diagnostic) => {
                        *diagnostic_restoration
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(diagnostic);
                    }
                    Err(erreur) => {
                        let _ = session.close_session().await;
                        return Err(erreur);
                    }
                }
            }
            let _ = session.close_session().await;
            Ok(ResultatCommitConfirme {
                annonce: true,
                defait_seul: defait,
            })
        })
    }
    fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>> {
        Box::pin(async { Ok(None) })
    }
    fn modifier_hors_bande<'a>(&'a self, chemin: &'a str, valeur: &'a Value) -> FuturKit<'a, ()> {
        Box::pin(async move {
            let _ = (chemin, valeur);
            Err(ErreurTestkit::Configuration { raison: "écriture NETCONF hors bande exige un fragment XML avec espaces de noms explicites".into() })
        })
    }
    fn rendre_muet<'a>(&'a self, muet: bool) -> FuturKit<'a, ()> {
        Box::pin(async move {
            if let Some(relais) = &self.relais {
                relais.rendre_muet(muet);
                Ok(())
            } else {
                Err(ErreurTestkit::Configuration {
                    raison: "mutisme indisponible sans relais".into(),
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
pub struct IdentiteProfil {
    /// Nom (`nom` du profil, à défaut nom du dossier).
    pub nom: String,
    /// Chemin du dossier tel qu'il a été donné.
    pub chemin: String,
    /// Empreinte SHA-256 du profil ([`empreinte_profil`]).
    pub empreinte_sha256: String,
}

/// Résumé de la cible : jamais de secret, jamais de chemin de clé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeCible {
    /// Nature.
    pub nature: NatureCible,
    /// Transport direct.
    pub transport: TransportCible,
    /// Adresse `hôte:port`.
    pub adresse: String,
    /// Image ou référence du matériel, si donnée.
    pub reference: Option<String>,
}

/// Signature humaine d'une certification. Le kit **ne signe jamais** et ne crée jamais ce fichier :
/// c'est une personne qui le rédige après avoir lu le rapport proposé.
///
/// Fichier YAML `profils/<nom>/signature-certification.yaml` :
///
/// ```yaml
/// signataire: "Prénom Nom"
/// date: "2026-11-13T09:00:00Z"
/// empreinte_profil: "<SHA-256 du profil audité>"
/// empreinte_rapport: "<empreinte de la forme proposée du rapport>"
/// ```
///
/// **En J5, `certifie` reste manuel** : le kit vérifie la cohérence (empreintes, signataire dans
/// une liste fournie par l'appelant) mais **pas la cryptographie** (pas de signature numérique ;
/// SSHSIG est prévu en J6, voir contrat, question 3). Le dépôt Git garde la trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureHumaine {
    /// Nom du signataire.
    pub signataire: String,
    /// Date RFC 3339.
    pub date: String,
    /// Empreinte du profil signé.
    pub empreinte_profil: String,
    /// Empreinte de la forme proposée du rapport (`RapportConformite::empreinte_proposee`).
    pub empreinte_rapport: String,
}

impl SignatureHumaine {
    /// Lit le YAML ci-dessus (champs inconnus refusés, quatre champs non vides, empreintes de 64
    /// chiffres hexadécimaux). Erreur : [`ErreurTestkit::Signature`].
    pub fn depuis_yaml(texte: &str) -> Result<SignatureHumaine, ErreurTestkit> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Brut {
            signataire: String,
            date: String,
            empreinte_profil: String,
            empreinte_rapport: String,
        }
        if texte.len() > 8192 {
            return Err(ErreurTestkit::Signature {
                raison: "signature trop volumineuse".into(),
            });
        }
        let b: Brut = yaml_serde::from_str(texte).map_err(|_| ErreurTestkit::Signature {
            raison: "YAML de signature invalide".into(),
        })?;
        if b.signataire.trim().is_empty()
            || b.date.trim().is_empty()
            || !sha_valide(&b.empreinte_profil)
            || !sha_valide(&b.empreinte_rapport)
        {
            return Err(ErreurTestkit::Signature {
                raison: "champs de signature incomplets ou empreinte invalide".into(),
            });
        }
        Ok(SignatureHumaine {
            signataire: b.signataire,
            date: b.date,
            empreinte_profil: b.empreinte_profil,
            empreinte_rapport: b.empreinte_rapport,
        })
    }
}

/// État de la certification dans un rapport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtatCertification {
    /// Pas de matériel réel, ou audit partiel, ou un contrôle obligatoire a échoué : rien à
    /// certifier.
    Aucune,
    /// Matériel réel, tous les contrôles obligatoires passent : `certifie` est **proposé** et
    /// **bloqué** tant qu'un humain n'a pas signé. Le rapport ne porte **jamais** de signature.
    Proposee,
}

/// Mesures informatives (`KIT-14`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MesuresInformatives {
    /// Temps de lecture complète de la configuration, en millisecondes.
    pub lecture_complete_ms: Option<u64>,
}

/// Ce qu'un audit fournit pour construire un rapport. Les **niveaux ne sont pas dans l'entrée** :
/// `RapportConformite::construire` les calcule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntreeRapport {
    /// Horodatage RFC 3339, UTC.
    pub horodatage: String,
    /// Profil audité.
    pub profil: IdentiteProfil,
    /// Cible.
    pub cible: ResumeCible,
    /// Résultats, dans l'ordre des contrôles exécutés.
    pub controles: Vec<ResultatControle>,
    /// Niveau que le profil déclare (`niveau_support`).
    pub niveau_declare: Option<NiveauSupport>,
    /// Mesures informatives.
    pub mesures: MesuresInformatives,
    /// Audit partiel (`OptionsAudit::controles` ou arrêt au premier échec) : les 14 contrôles ne
    /// sont pas tous présents.
    pub partiel: bool,
}

/// Rapport d'un audit. Sérialisé en JSON (`vers_json`) et en Markdown (`vers_markdown`).
///
/// **Les champs ne sont pas publics** : `niveau_atteint`, `niveau_attribue` et `certification` ne
/// se choisissent pas, ils se **calculent** à la construction ([`RapportConformite::construire`])
/// par [`calculer_niveaux`], et `depuis_json` **recalcule** et refuse un rapport incohérent (un
/// JSON retouché à la main pour afficher `simulateur` ou `certifie` est refusé). Le rapport n'est
/// pas une preuve cryptographique : il est la sortie du kit, relue et recontrôlée.
///
/// **Aucun secret** : mot de passe, clé, jeton, valeur de configuration entière n'y entrent jamais ;
/// les secrets connus (`OptionsAudit::secrets_connus`) et les mots de [`MOTS_SECRETS`] sont masqués
/// en `***` ([`masquer_secrets`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RapportConformite {
    version_format: u32,
    version_kit: String,
    entree: EntreeRapport,
    niveau_atteint: NiveauSupport,
    niveau_attribue: Option<NiveauSupport>,
    certification: EtatCertification,
}

impl RapportConformite {
    /// Construit le rapport : vérifie l'entrée (contrôles sans doublon, dans l'ordre, au plus un
    /// par code ; `partiel` vrai si les 14 ne sont pas là ; diagnostics sans secret) et **calcule**
    /// les niveaux avec [`calculer_niveaux`]. Erreur : [`ErreurTestkit::Configuration`].
    pub fn construire(entree: EntreeRapport) -> Result<RapportConformite, ErreurTestkit> {
        if entree
            .controles
            .iter()
            .any(|c| diagnostic_contient_champ_sensible_non_masque(&c.diagnostic))
        {
            return Err(ErreurTestkit::Configuration {
                raison: "un diagnostic contient un champ sensible".into(),
            });
        }
        if entree.controles.len() > 14
            || entree
                .controles
                .windows(2)
                .any(|w| w[0].controle >= w[1].controle)
        {
            return Err(ErreurTestkit::Configuration {
                raison: "contrôles répétés ou dans un ordre invalide".into(),
            });
        }
        if entree.controles.iter().any(|c| {
            c.diagnostic.len() > 4096
                || c.preuves.len() > 256
                || c.preuves
                    .iter()
                    .any(|p| p.resume.len() > 2048 || !sha_valide(&p.sha256))
        }) {
            return Err(ErreurTestkit::Configuration {
                raison: "diagnostic ou preuve hors limites".into(),
            });
        }
        let (niveau_atteint, niveau_attribue, certification) =
            calculer_niveaux(entree.cible.nature, &entree.controles, entree.partiel);
        Ok(RapportConformite {
            version_format: VERSION_FORMAT_RAPPORT,
            version_kit: VERSION_KIT.into(),
            entree,
            niveau_atteint,
            niveau_attribue,
            certification,
        })
    }

    /// Version du format (`VERSION_FORMAT_RAPPORT`).
    pub fn version_format(&self) -> u32 {
        self.version_format
    }

    /// Version du kit (`VERSION_KIT`).
    pub fn version_kit(&self) -> &str {
        &self.version_kit
    }

    /// Horodatage RFC 3339, UTC.
    pub fn horodatage(&self) -> &str {
        &self.entree.horodatage
    }

    /// Profil audité.
    pub fn profil(&self) -> &IdentiteProfil {
        &self.entree.profil
    }

    /// Cible.
    pub fn cible(&self) -> &ResumeCible {
        &self.entree.cible
    }

    /// Résultats des contrôles.
    pub fn controles(&self) -> &[ResultatControle] {
        &self.entree.controles
    }

    /// Niveau déclaré par le profil, pour signaler un écart avec le résultat.
    pub fn niveau_declare(&self) -> Option<NiveauSupport> {
        self.entree.niveau_declare
    }

    /// Niveau que les preuves permettent (peut être `Certifie` sur matériel réel).
    pub fn niveau_atteint(&self) -> NiveauSupport {
        self.niveau_atteint
    }

    /// Niveau que le kit peut **inscrire** : `None` : ne pas toucher au registre (audit partiel,
    /// matériel réel sans signature) ; jamais `Certifie`.
    pub fn niveau_attribue(&self) -> Option<NiveauSupport> {
        self.niveau_attribue
    }

    /// État de la certification.
    pub fn certification(&self) -> EtatCertification {
        self.certification
    }

    /// Mesures informatives.
    pub fn mesures(&self) -> &MesuresInformatives {
        &self.entree.mesures
    }

    /// Audit partiel (voir `EntreeRapport::partiel`).
    pub fn partiel(&self) -> bool {
        self.entree.partiel
    }

    fn as_json_value(&self) -> Value {
        serde_json::json!({
            "version_format":self.version_format,"version_kit":self.version_kit,"horodatage":self.entree.horodatage,
            "profil":{"nom":self.entree.profil.nom,"chemin":self.entree.profil.chemin,"empreinte_sha256":self.entree.profil.empreinte_sha256},
            "cible":{"nature":nature_texte(self.entree.cible.nature),"transport":transport_texte(self.entree.cible.transport),"adresse":self.entree.cible.adresse,"reference":self.entree.cible.reference},
            "controles":self.entree.controles.iter().map(|c| serde_json::json!({"controle":c.controle.code(),"verdict":verdict_texte(c.verdict),"raison_non_applicable":c.raison_non_applicable.map(raison_texte),"niveau_preuve":c.niveau_preuve.map(preuve_texte),"duree_ms":c.duree_ms,"diagnostic":c.diagnostic,"preuves":c.preuves.iter().map(|p|serde_json::json!({"sens":match p.sens{SensPreuve::Envoye=>"envoye",SensPreuve::Recu=>"recu"},"protocole":match p.protocole{ProtocolePreuve::Restconf=>"restconf",ProtocolePreuve::Netconf=>"netconf",ProtocolePreuve::Gnmi=>"gnmi",ProtocolePreuve::Fichier=>"fichier"},"resume":p.resume,"sha256":p.sha256})).collect::<Vec<_>>() })).collect::<Vec<_>>(),
            "niveau_declare":self.entree.niveau_declare.map(|n|n.texte()),"niveau_atteint":self.niveau_atteint.texte(),"niveau_attribue":self.niveau_attribue.map(|n|n.texte()),"certification":{"etat":certification_texte(self.certification)},
            "mesures": {"lecture_complete_ms":self.entree.mesures.lecture_complete_ms},"partiel":self.entree.partiel
        })
    }

    /// Rapport JSON (indenté, clés dans l'ordre des champs, `NaN` impossible). Aucun secret.
    pub fn vers_json(&self) -> Result<String, ErreurTestkit> {
        serde_json::to_string_pretty(&self.as_json_value())
            .map_err(|_| protocole("sérialisation du rapport impossible"))
    }

    /// Relit un rapport JSON (limite 16 Mio ; version de format inconnue refusée) puis le **fait
    /// passer par `construire`** : niveaux, certification et ordre sont recalculés et doivent
    /// égaler ceux du texte, sinon [`ErreurTestkit::Protocole`].
    pub fn depuis_json(texte: &str) -> Result<RapportConformite, ErreurTestkit> {
        if texte.len() > 16 * 1024 * 1024 {
            return Err(protocole("rapport supérieur à 16 Mio"));
        }
        let v: Value =
            serde_json::from_str(texte).map_err(|_| protocole("JSON de rapport invalide"))?;
        if v.get("version_format").and_then(Value::as_u64)
            != Some(u64::from(VERSION_FORMAT_RAPPORT))
        {
            return Err(protocole("version de rapport inconnue"));
        }
        let e = entree_depuis_json(&v)?;
        let r = Self::construire(e)?;
        if v.get("niveau_atteint").and_then(Value::as_str) != Some(r.niveau_atteint.texte())
            || v.get("niveau_attribue").and_then(Value::as_str)
                != r.niveau_attribue.map(|n| n.texte())
            || v.get("certification")
                .and_then(|c| c.get("etat"))
                .and_then(Value::as_str)
                != Some(certification_texte(r.certification))
        {
            return Err(protocole("niveaux ou certification du rapport incohérents"));
        }
        Ok(r)
    }

    /// Rapport Markdown : titre, tableau des 14 contrôles (code, titre, verdict, diagnostic), niveau
    /// atteint et attribué, état de la certification, preuves. Aucun secret.
    pub fn vers_markdown(&self) -> String {
        let mut s = format!(
            "# Rapport de conformité — {}\n\n- Horodatage : {}\n- Cible : {}\n- Niveau atteint : {}\n- Niveau attribué : {}\n\n| Contrôle | Verdict | Diagnostic |\n|---|---|---|\n",
            self.entree.profil.nom,
            self.entree.horodatage,
            nature_texte(self.entree.cible.nature),
            self.niveau_atteint.texte(),
            self.niveau_attribue.map(|n| n.texte()).unwrap_or("aucun")
        );
        for c in &self.entree.controles {
            s.push_str(&format!(
                "| {} {} | {} | {} |\n",
                c.controle.code(),
                c.controle.titre(),
                verdict_texte(c.verdict),
                c.diagnostic.replace('|', "\\|")
            ));
        }
        s
    }

    /// SHA-256 de la **forme proposée** du rapport (64 chiffres hexadécimaux) : le JSON **sans**
    /// l'horodatage (mis à `""`), **sans** les durées (mises à 0), sans mesures. C'est elle que la
    /// signature humaine signe : deux audits identiques à l'horodatage près donnent la même
    /// empreinte, et la signature ne peut pas s'y mettre elle-même.
    pub fn empreinte_proposee(&self) -> Result<String, ErreurTestkit> {
        let mut v = self.as_json_value();
        if let Some(o) = v.as_object_mut() {
            o.insert("horodatage".into(), Value::String(String::new()));
            o.insert("mesures".into(), serde_json::json!({}));
            if let Some(cs) = o.get_mut("controles").and_then(Value::as_array_mut) {
                for c in cs {
                    if let Some(co) = c.as_object_mut() {
                        co.insert("duree_ms".into(), Value::from(0));
                    }
                }
            }
        }
        let b = serde_json::to_vec(&v).map_err(|_| protocole("empreinte du rapport impossible"))?;
        Ok(hex(&Sha256::digest(b)))
    }

    /// Code de sortie de `nos-conformite` : 0 si **tous les contrôles obligatoires exécutés**
    /// réussissent ou sont non applicables, 1 sinon. `KIT-14` n'y entre pas. Un audit partiel ne
    /// fait pas de 0 un « tout va bien » : voir `partiel`.
    pub fn code_sortie(&self) -> i32 {
        let echec = self
            .entree
            .controles
            .iter()
            .any(|c| c.controle.obligatoire() && c.verdict == Verdict::Echoue);
        i32::from(echec)
    }

    /// Vérifie que ni le JSON ni le Markdown ne contiennent un des `secrets` (sous toutes ses
    /// formes : brute, échappée JSON `\"` `\\` `\uXXXX`, encodée en pourcentage) ni un mot de
    /// [`MOTS_SECRETS`] suivi d'une valeur non masquée. Rend [`ErreurTestkit::Interne`] (sans
    /// citer le secret) au premier trouvé.
    pub fn verifier_sans_secret(&self, secrets: &[SecretGnmi]) -> Result<(), ErreurTestkit> {
        let texte = format!("{}\n{}", self.vers_json()?, self.vers_markdown());
        if secrets.iter().any(|s| {
            let valeur = s.valeur();
            valeur.len() >= 6
                && [
                    valeur.to_string(),
                    serde_json::to_string(valeur)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_string(),
                    percent_encode(valeur),
                ]
                .iter()
                .any(|forme| texte.contains(forme))
        }) {
            return Err(ErreurTestkit::Interne {
                raison: "un secret connu est présent dans le rapport".into(),
            });
        }
        if MOTS_SECRETS.iter().any(|m| {
            texte
                .to_ascii_lowercase()
                .contains(&format!("{m}:").to_ascii_lowercase())
        }) {
            return Err(ErreurTestkit::Interne {
                raison: "un champ sensible est présent dans le rapport".into(),
            });
        }
        Ok(())
    }
}

/// Mots qui déclenchent le masquage **et** que `KIT-02` cherche comme noms de champ dans un profil
/// (une seule liste pour les deux : ce que le kit masque est ce qu'il refuse de trouver). Casse
/// ignorée.
pub const MOTS_SECRETS: [&str; 8] = [
    "password",
    "passwd",
    "secret",
    "key",
    "community",
    "token",
    "api_key",
    "jeton",
];

fn diagnostic_contient_champ_sensible_non_masque(texte: &str) -> bool {
    let lower = texte.to_ascii_lowercase();
    MOTS_SECRETS.iter().any(|mot| {
        [format!("{mot}="), format!("{mot}:")]
            .iter()
            .any(|marqueur| {
                let mut debut = 0;
                while let Some(rel) = lower[debut..].find(marqueur) {
                    let valeur = debut + rel + marqueur.len();
                    let fin = texte[valeur..]
                        .find('\n')
                        .map(|n| valeur + n)
                        .unwrap_or(texte.len());
                    if !texte[valeur..fin].trim_start().starts_with("***") {
                        return true;
                    }
                    debut = fin.saturating_add(1);
                    if debut >= lower.len() {
                        break;
                    }
                }
                false
            })
    })
}

/// Remplace dans `texte` chaque valeur de `secrets` **sous ses formes brute, échappée JSON et
/// encodée en pourcentage**, et tout ce qui suit un des mots de [`MOTS_SECRETS`] jusqu'à la fin de
/// la ligne, par `***`. Fonction pure, ne panique jamais. Un secret vide ou de moins de 6 octets
/// n'est pas cherché (il masquerait trop facilement du texte banal).
///
/// ```no_run
/// use nos_testkit::conformite::masquer_secrets;
/// use nos_testkit::sim_gnmi::SecretGnmi;
/// let s = masquer_secrets("user=a password=xyz-secret", &[SecretGnmi::nouveau("xyz-secret")]);
/// assert!(!s.contains("xyz-secret"));
/// ```
pub fn masquer_secrets(texte: &str, secrets: &[SecretGnmi]) -> String {
    let mut s = texte.to_string();
    for secret in secrets {
        let v = secret.valeur();
        if v.len() >= 6 {
            let enc = serde_json::to_string(v).unwrap_or_default();
            let percent = percent_encode(v);
            for form in [v.to_string(), enc.trim_matches('"').to_string(), percent] {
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
        let next = MOTS_SECRETS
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
/// Vérifie d'abord `options.verifier()` et que `sonde.nature() == cible.nature()` (sinon
/// [`ErreurTestkit::Configuration`]). Ordre : `KIT-01` (lecture du profil ; son échec arrête tout,
/// les autres sont absents), puis `KIT-02` à `KIT-14`. Chaque contrôle est borné par
/// `OptionsAudit::delai_controle` ; un contrôle qui dépasse est `Echoue`. Le rapport est construit
/// même si des contrôles échouent : `Err` n'est rendu que pour une erreur du kit lui-même (profil
/// introuvable, `ErreurTestkit::Interne`).
///
/// Règles par contrôle (détail en section 3.3 du contrat) : un contrôle dont la fonction n'est pas
/// déclarée par le profil est `NonApplicable(FonctionNonDeclaree)` ; dont la donnée manque dans le
/// profil, `NonApplicable(DonneeProfilAbsente)` ; que la cible ne permet pas,
/// `NonApplicable(CibleInadaptee)`.
///
/// **Aucune écriture de configuration n'est laissée** : chaque fragment appliqué est suivi de son
/// `retour_a_vide` ; si le retour échoue, le rapport le dit (`KIT-07` échoue) et le kit ne retente
/// pas.
pub async fn auditer(
    profil: &CheminProfil,
    cible: &CibleVerification,
    sonde: &dyn SondeEquipement,
    serveur: &dyn PiloteServeur,
    options: &OptionsAudit,
) -> Result<RapportConformite, ErreurTestkit> {
    let mut options_effectives = options.clone();
    for variable in [
        cible.acces().variable_mot_de_passe.as_deref(),
        serveur.variable_jeton(),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(secret) = std::env::var(variable)
            && secret.len() >= 6
            && !options_effectives
                .secrets_connus
                .iter()
                .any(|s| s.valeur() == secret)
        {
            options_effectives
                .secrets_connus
                .push(SecretGnmi::nouveau(secret));
        }
    }
    let options = &options_effectives;
    options.verifier()?;
    if sonde.nature() != cible.nature() {
        return Err(ErreurTestkit::Configuration {
            raison: "la nature déclarée ne correspond pas à la sonde".into(),
        });
    }
    let meta_dossier =
        fs::symlink_metadata(profil.dossier()).map_err(|e| ErreurTestkit::Profil {
            chemin: profil.dossier().display().to_string(),
            raison: e.to_string(),
        })?;
    if !meta_dossier.is_dir() || meta_dossier.file_type().is_symlink() {
        return Err(ErreurTestkit::Profil {
            chemin: profil.dossier().display().to_string(),
            raison: "dossier de profil absent ou non ordinaire".into(),
        });
    }
    let debut = Instant::now();
    let vu = match ProfilVu::lire(profil) {
        Ok(v) => v,
        Err(_e) => {
            let c = resultat_simple(
                ControleKit::Kit01,
                Verdict::Echoue,
                None,
                "profil refusé : structure ou contenu du profil invalide".to_string(),
                debut.elapsed(),
            );
            let entree = EntreeRapport {
                horodatage: options.horodatage.clone().unwrap_or_else(horodatage_utc),
                profil: IdentiteProfil {
                    nom: profil.nom_dossier(),
                    chemin: profil.dossier().display().to_string(),
                    empreinte_sha256: String::new(),
                },
                cible: resume_cible(cible),
                controles: vec![c],
                niveau_declare: None,
                mesures: MesuresInformatives::default(),
                partiel: false,
            };
            return RapportConformite::construire(entree);
        }
    };
    let mut controles = Vec::new();
    let selection = options
        .controles
        .clone()
        .unwrap_or_else(|| ControleKit::tous().to_vec());
    for controle in selection {
        let r = tokio::time::timeout(
            options.delai_controle,
            executer_controle(controle, profil, &vu, cible, sonde, serveur, options),
        )
        .await;
        let resultat = match r {
            Ok(Ok(x)) => x,
            Ok(Err(e)) => resultat_simple(
                controle,
                Verdict::Echoue,
                None,
                masquer_secrets(&e.to_string(), &options.secrets_connus),
                Duration::ZERO,
            ),
            Err(_) => resultat_simple(
                controle,
                Verdict::Echoue,
                None,
                "délai du contrôle dépassé".into(),
                options.delai_controle,
            ),
        };
        let stop = options.arreter_au_premier_echec
            && controle.obligatoire()
            && resultat.verdict == Verdict::Echoue;
        controles.push(resultat);
        if stop {
            break;
        }
    }
    let partiel = controles.len() != 14 || options.controles.is_some();
    let mesure = controles
        .iter()
        .find(|c| c.controle == ControleKit::Kit14 && c.verdict == Verdict::Reussi)
        .map(|c| c.duree_ms);
    let rapport = RapportConformite::construire(EntreeRapport {
        horodatage: options.horodatage.clone().unwrap_or_else(horodatage_utc),
        profil: IdentiteProfil {
            nom: vu.nom.clone(),
            chemin: profil.dossier().display().to_string(),
            empreinte_sha256: empreinte_profil(profil)?,
        },
        cible: resume_cible(cible),
        controles,
        niveau_declare: vu.niveau_declare,
        mesures: MesuresInformatives {
            lecture_complete_ms: mesure,
        },
        partiel,
    })?;
    rapport.verifier_sans_secret(&options.secrets_connus)?;
    let _ = debut;
    Ok(rapport)
}

/// Exécute **un** contrôle sur un profil déjà relu (pour les tests unitaires du kit et les
/// scénarios `type: kit`). Même règles que `auditer`.
pub async fn executer_controle(
    controle: ControleKit,
    profil: &CheminProfil,
    vu: &ProfilVu,
    cible: &CibleVerification,
    sonde: &dyn SondeEquipement,
    serveur: &dyn PiloteServeur,
    options: &OptionsAudit,
) -> Result<ResultatControle, ErreurTestkit> {
    let debut = Instant::now();
    let no = |r| {
        Ok(resultat_simple(
            controle,
            Verdict::NonApplicable,
            Some(r),
            "contrôle non applicable selon le profil ou la cible".into(),
            debut.elapsed(),
        ))
    };
    let ok = |d: String| {
        Ok(resultat_simple(
            controle,
            Verdict::Reussi,
            None,
            d,
            debut.elapsed(),
        ))
    };
    let fail = |d: String| {
        Ok(resultat_simple(
            controle,
            Verdict::Echoue,
            None,
            masquer_secrets(&d, &options.secrets_connus),
            debut.elapsed(),
        ))
    };
    let acces = cible.acces();
    match controle {
        ControleKit::Kit01 => ok("structure du profil valide".into()),
        ControleKit::Kit02 => {
            let mut files = Vec::new();
            if collecter_fichiers(profil.dossier(), profil.dossier(), &mut files).is_err() {
                return fail("fichier de profil inaccessible ou lien symbolique".into());
            }
            if files.len() > 256 {
                return fail("profil supérieur à 256 fichiers".into());
            }
            for (name, path) in files {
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
                    .secrets_connus
                    .iter()
                    .any(|s| s.valeur().len() >= 6 && t.contains(s.valeur()));
                let field = contient_champ_secret(&lower);
                if pem || known || field {
                    return fail("secret, clé privée ou champ sensible détecté".into());
                }
            }
            ok("aucun secret ni modèle interdit détecté".into())
        }
        ControleKit::Kit03 => {
            let caps = match limite(sonde.capacites(), options.delai_controle, "capacités").await {
                Ok(x) => x,
                Err(e) => return fail(e.to_string()),
            };
            let t = vu.transports.first();
            let besoin = if t.is_some_and(|t| t.type_transport == "gnmi") {
                t.map(|x| x.modeles_requis.clone()).unwrap_or_default()
            } else {
                vec![]
            };
            let transport = t.map(|x| x.type_transport.as_str()).unwrap_or("");
            let coh = if transport == "gnmi" {
                caps.capacites.iter().any(|x| x == "encodage:JSON_IETF")
                    && besoin
                        .iter()
                        .all(|m| caps.capacites.iter().any(|x| x.starts_with(m)))
            } else {
                let attendu = reconnaissance_requise(profil);
                !attendu.is_empty()
                    && attendu
                        .iter()
                        .all(|x| caps.capacites.iter().any(|c| c.contains(x)))
            };
            if coh {
                ok("capacités observées conformes".into())
            } else {
                fail("une capacité déclarée est absente de la cible".into())
            }
        }
        ControleKit::Kit04 => {
            let Some(source) = vu.source_modeles.as_deref() else {
                return no(RaisonNonApplicable::DonneeProfilAbsente);
            };
            if source == "depot-git" {
                return no(RaisonNonApplicable::CibleInadaptee);
            }
            let schema = match limite(
                sonde.lire_schema(),
                options.delai_controle,
                "lecture du schéma",
            )
            .await
            {
                Ok(x) => x,
                Err(e) => return fail(e.to_string()),
            };
            let depart = modules_requis(profil).unwrap_or_default();
            if !depart.is_empty()
                && depart
                    .iter()
                    .all(|n| schema.modules.iter().any(|m| &m.nom == n))
            {
                ok("source de modèles joignable".into())
            } else {
                fail("module demandé absent du schéma".into())
            }
        }
        ControleKit::Kit05 => {
            let a = match limite(sonde.lire(&[]), options.delai_controle, "première lecture").await
            {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            let b = match limite(sonde.lire(&[]), options.delai_controle, "seconde lecture").await {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            if a.is_null() || a == serde_json::json!({}) || a != b {
                fail("les deux lectures complètes sont vides ou différentes".into())
            } else {
                ok("les deux lectures complètes sont identiques".into())
            }
        }
        ControleKit::Kit06 | ControleKit::Kit07 | ControleKit::Kit08 | ControleKit::Kit13 => {
            let fragments = charger_fragments(profil, vu)?;
            if fragments.is_empty() {
                return no(RaisonNonApplicable::DonneeProfilAbsente);
            }
            let mut preuve = None;
            let mut preuves = Vec::new();
            let mut fonctions_verifiees = Vec::new();
            for f in fragments {
                let origine = f
                    .origine
                    .as_deref()
                    .or_else(|| vu.transports.first().and_then(|x| x.origine.as_deref()));
                if controle == ControleKit::Kit13 {
                    if vu.fonctions_openconfig.is_empty() {
                        return no(RaisonNonApplicable::FonctionNonDeclaree);
                    }
                    let fonctions_touchees = fonctions_openconfig_touchees(&f);
                    if !fonctions_touchees.is_empty() {
                        fonctions_verifiees.extend(fonctions_touchees);
                    }
                    if f.attendu.is_empty() {
                        return fail("fragment OpenConfig sans attendu vérifiable".into());
                    }
                }
                if matches!(
                    controle,
                    ControleKit::Kit06 | ControleKit::Kit07 | ControleKit::Kit08
                ) && f.attendu.is_empty()
                    && (cible.nature() != NatureCible::SimulateurTestkit
                        || controle == ControleKit::Kit07
                        || controle == ControleKit::Kit08)
                {
                    return fail(format!(
                        "{} : fragment sans attendu, aucune preuve de l'effet sur la cible",
                        controle.code()
                    ));
                }
                if matches!(
                    controle,
                    ControleKit::Kit06
                        | ControleKit::Kit07
                        | ControleKit::Kit08
                        | ControleKit::Kit13
                ) && cible.nature() != NatureCible::SimulateurTestkit
                    && f.retour_a_vide.is_none()
                {
                    return no(RaisonNonApplicable::DonneeProfilAbsente);
                }
                if controle == ControleKit::Kit07 && f.retour_a_vide.is_none() {
                    return no(RaisonNonApplicable::DonneeProfilAbsente);
                }
                if controle == ControleKit::Kit08 && f.invalide.is_none() {
                    return no(RaisonNonApplicable::DonneeProfilAbsente);
                }
                let avant =
                    match limite(sonde.lire(&[]), options.delai_controle, "lecture initiale").await
                    {
                        Ok(v) => v,
                        Err(e) => return fail(e.to_string()),
                    };
                let before = match limite(
                    sonde.requetes_recues(),
                    options.delai_controle,
                    "journal",
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => return fail(e.to_string()),
                };
                if controle == ControleKit::Kit06
                    || controle == ControleKit::Kit07
                    || controle == ControleKit::Kit08
                    || controle == ControleKit::Kit13
                {
                    let plan = match limite(
                        serveur.afficher_plan(&acces.nom, &f.appliquer, origine),
                        options.delai_controle,
                        "plan",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return fail(e.to_string()),
                    };
                    let during =
                        match limite(sonde.requetes_recues(), options.delai_controle, "journal")
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => return fail(e.to_string()),
                        };
                    if journal_count(&during) > journal_count(&before) {
                        return fail("l'affichage du plan a envoyé une écriture".into());
                    }
                    macro_rules! fail_apres_application {
                        ($message:expr) => {{
                            let nettoyage = nettoyer_apres_echec(
                                serveur,
                                &acces.nom,
                                f.retour_a_vide.as_ref(),
                                origine,
                                options.delai_controle,
                            )
                            .await;
                            let diagnostic = match nettoyage {
                                Some(erreur) => format!("{} ; {}", $message, erreur),
                                None => ($message).to_string(),
                            };
                            return fail(diagnostic);
                        }};
                    }
                    let applied = match limite(
                        serveur.appliquer(&acces.nom, &f.appliquer, origine),
                        options.delai_controle,
                        "application",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => fail_apres_application!(e.to_string()),
                    };
                    if !applied.succes {
                        fail_apres_application!(
                            "le serveur a refusé le fragment d'application".to_string()
                        );
                    }
                    if applied.plan != plan {
                        fail_apres_application!(
                            "le plan utilisé diffère du plan affiché".to_string()
                        );
                    }
                    let after =
                        match limite(sonde.requetes_recues(), options.delai_controle, "journal")
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => fail_apres_application!(e.to_string()),
                        };
                    if let (Some(SourceRequetes::Gnmi(_)), Some(SourceRequetes::Gnmi(_))) =
                        (&before, &after)
                    {
                        if journal_count(&after).saturating_sub(journal_count(&before)) != 1 {
                            fail_apres_application!(
                                "l'application doit envoyer exactement un Set".to_string()
                            );
                        }
                        let Some(SourceRequetes::Gnmi(j)) = after.as_ref() else {
                            fail_apres_application!("journal de requêtes absent".to_string());
                        };
                        if let Some(last) = j.last() {
                            let req = crate::sim_gnmi::decoder_demande_set(&last.octets);
                            if let Ok(req) = req {
                                if let Err(diagnostic) =
                                    plan_egal_requete(&plan, &req, &f.appliquer, origine)
                                {
                                    fail_apres_application!(diagnostic);
                                }
                                if let Err(diagnostic) =
                                    requete_egale_fragment(&req, &f.appliquer, origine)
                                {
                                    fail_apres_application!(diagnostic);
                                }
                                preuves.push(PreuveEchange {
                                    sens: SensPreuve::Envoye,
                                    protocole: ProtocolePreuve::Gnmi,
                                    resume: format!(
                                        "Set reçu : {} opération(s)",
                                        demande_a_ops(&req).len()
                                    ),
                                    sha256: hex(&Sha256::digest(&last.octets)),
                                });
                            } else {
                                fail_apres_application!("requête reçue illisible".to_string());
                            }
                        } else {
                            fail_apres_application!("journal de requêtes vide".to_string());
                        }
                        preuve = Some(NiveauPreuve::OctetsRecus);
                    } else {
                        preuve = Some(NiveauPreuve::EffetRelu);
                    }
                    let lu = match limite(
                        sonde.lire(&[]),
                        options.delai_controle,
                        "relecture après application",
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => fail_apres_application!(e.to_string()),
                    };
                    if !attendus_conformes(&f.attendu, &lu) {
                        fail_apres_application!("effet observé différent du plan".to_string());
                    }
                    if controle == ControleKit::Kit07
                        && let Some(ret) = &f.retour_a_vide
                    {
                        let r = limite(
                            serveur.appliquer(&acces.nom, ret, origine),
                            options.delai_controle,
                            "retour à vide KIT-07",
                        )
                        .await;
                        if r.as_ref().map(|x| !x.succes).unwrap_or(true) {
                            fail_apres_application!("retour à vide refusé".to_string());
                        }
                        let relu = limite(
                            sonde.lire(&[]),
                            options.delai_controle,
                            "relecture après KIT-07",
                        )
                        .await;
                        if relu.as_ref().map(|v| v != &avant).unwrap_or(true) {
                            fail_apres_application!("la suppression laisse un résidu".to_string());
                        }
                    }
                    if controle == ControleKit::Kit08 {
                        if let Some(inv) = &f.invalide {
                            // Le premier `appliquer` est une preuve indépendante que le
                            // fragment est valable. On remet la cible dans son état initial
                            // avant d'envoyer la transaction volontairement invalide.
                            let Some(ret) = &f.retour_a_vide else {
                                fail_apres_application!(
                                    "retour à vide absent pour KIT-08".to_string()
                                );
                            };
                            let annulation = limite(
                                serveur.appliquer(&acces.nom, ret, origine),
                                options.delai_controle,
                                "annulation avant KIT-08",
                            )
                            .await;
                            if annulation.as_ref().map(|x| !x.succes).unwrap_or(true) {
                                fail_apres_application!(
                                    "le fragment valide n'a pas pu être défait avant KIT-08"
                                        .to_string()
                                );
                            }
                            let relu_avant = limite(
                                sonde.lire(&[]),
                                options.delai_controle,
                                "relecture avant KIT-08",
                            )
                            .await;
                            if relu_avant.as_ref().map(|v| v != &avant).unwrap_or(true) {
                                fail_apres_application!(
                                    "l'état initial n'a pas été restauré avant KIT-08".to_string()
                                );
                            }
                            let mut combo = f.appliquer.clone();
                            combo.remplacements.extend(inv.remplacements.clone());
                            combo.mises_a_jour.extend(inv.mises_a_jour.clone());
                            combo.suppressions.extend(inv.suppressions.clone());
                            let chemin_invalide = inv
                                .suppressions
                                .first()
                                .cloned()
                                .or_else(|| inv.remplacements.first().map(|x| x.chemin.clone()))
                                .or_else(|| inv.mises_a_jour.first().map(|x| x.chemin.clone()));
                            let journal_avant_combo = limite(
                                sonde.requetes_recues(),
                                options.delai_controle,
                                "journal avant KIT-08",
                            )
                            .await
                            .ok()
                            .flatten();
                            let r = limite(
                                serveur.appliquer(&acces.nom, &combo, origine),
                                options.delai_controle,
                                "transaction invalide KIT-08",
                            )
                            .await;
                            let j = limite(
                                sonde.requetes_recues(),
                                options.delai_controle,
                                "journal après KIT-08",
                            )
                            .await
                            .ok()
                            .flatten();
                            let state = limite(
                                sonde.lire(&[]),
                                options.delai_controle,
                                "relecture après KIT-08",
                            )
                            .await;
                            if r.as_ref()
                                .map(|x| {
                                    x.succes
                                        || chemin_invalide
                                            .as_ref()
                                            .map(|chemin| !x.message.contains(chemin))
                                            .unwrap_or(true)
                                })
                                .unwrap_or(true)
                                || (cible.nature() == NatureCible::SimulateurTestkit
                                    && journal_count(&j) <= journal_count(&journal_avant_combo))
                                || state.as_ref().map(|v| v != &avant).unwrap_or(true)
                            {
                                fail_apres_application!(
                                    "échec atomique non démontré ou modification résiduelle"
                                        .to_string()
                                );
                            }
                        }
                        if let Some(ret) = &f.retour_a_vide {
                            let nettoyage = limite(
                                serveur.appliquer(&acces.nom, ret, origine),
                                options.delai_controle,
                                "retour à vide KIT-08",
                            )
                            .await;
                            if nettoyage.as_ref().map(|r| !r.succes).unwrap_or(true) {
                                let detail = match nettoyage {
                                    Err(e) => format!(": {e}"),
                                    Ok(r) => format!(": {}", r.message),
                                };
                                fail_apres_application!(format!(
                                    "retour à vide KIT-08 impossible{detail}"
                                ));
                            }
                        }
                    }
                    if (controle == ControleKit::Kit06 || controle == ControleKit::Kit13)
                        && let Some(ret) = &f.retour_a_vide
                    {
                        let r = limite(
                            serveur.appliquer(&acces.nom, ret, origine),
                            options.delai_controle,
                            "nettoyage du fragment",
                        )
                        .await;
                        if r.as_ref().map(|x| !x.succes).unwrap_or(true) {
                            fail_apres_application!("nettoyage du fragment impossible".to_string());
                        }
                    }
                }
            }
            let mut r = resultat_simple(
                controle,
                Verdict::Reussi,
                None,
                "contrôle des fragments réussi".into(),
                debut.elapsed(),
            );
            r.niveau_preuve = preuve;
            if controle == ControleKit::Kit06 {
                r.preuves = preuves;
            }
            if controle == ControleKit::Kit13
                && !vu
                    .fonctions_openconfig
                    .iter()
                    .all(|f| fonctions_verifiees.contains(&f.as_str()))
            {
                return fail(
                    "une fonction OpenConfig déclarée n'est couverte par aucun fragment".into(),
                );
            }
            Ok(r)
        }
        ControleKit::Kit09 => {
            if !vu.commit_confirme {
                return no(RaisonNonApplicable::FonctionNonDeclaree);
            }
            let x = match sonde.commit_confirme_profil(30, profil).await {
                Ok(v) => v,
                Err(e) => return fail(e.to_string()),
            };
            if x.annonce && x.defait_seul {
                ok("commit confirmé annulé automatiquement".into())
            } else if acces.transport == TransportCible::Netconf
                && matches!(configuration_hostname_profil(profil), Ok(None))
            {
                fail("profil incomplet : chemin_hostname et namespace_hostname requis".into())
            } else {
                let diagnostic = sonde
                    .diagnostic_commit_confirme()
                    .map(|d| format!("; restauration manuelle: {d}"))
                    .unwrap_or_default();
                fail(format!(
                    "commit confirmé absent ou non défait par l'équipement{diagnostic}"
                ))
            }
        }
        ControleKit::Kit10 => {
            if vu.fragments.is_empty() {
                return no(RaisonNonApplicable::DonneeProfilAbsente);
            }
            let sync = serveur.verifier_synchro(&acces.nom).await;
            if !matches!(sync, Ok(EtatSynchro::EnSynchro)) {
                return fail("serveur déjà hors synchronisation avant l'essai".into());
            }
            let fragments = match charger_fragments(profil, vu) {
                Ok(f) => f,
                Err(e) => return fail(e.to_string()),
            };
            let avant =
                match limite(sonde.lire(&[]), options.delai_controle, "lecture KIT-10").await {
                    Ok(v) => v,
                    Err(e) => return fail(e.to_string()),
                };
            let Some(chemin) = fragments
                .iter()
                .flat_map(|f| &f.attendu)
                .find_map(|a| chemin_present(&avant, &a.chemin))
            else {
                return fail("aucun chemin de fragment présent sur la cible pour KIT-10".into());
            };
            let Some(valeur_initiale) = valeur_chemin(&avant, &chemin).cloned() else {
                return fail("chemin de test absent avant l'écart hors bande".into());
            };
            let valeur_test = match &valeur_initiale {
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
            if limite(
                sonde.modifier_hors_bande(&chemin, &valeur_test),
                options.delai_controle,
                "écriture hors bande",
            )
            .await
            .is_err()
            {
                let _ = limite(
                    sonde.modifier_hors_bande(&chemin, &valeur_initiale),
                    options.delai_controle,
                    "restauration après échec KIT-10",
                )
                .await;
                return fail("écriture hors bande impossible".into());
            }
            let detecte = matches!(
                limite(
                    serveur.verifier_synchro(&acces.nom),
                    options.delai_controle,
                    "vérification de synchronisation",
                )
                .await,
                Ok(EtatSynchro::HorsSynchro { ref ecarts }) if ecarts.iter().any(|c| c == &chemin)
            );
            let restauration = limite(
                sonde.modifier_hors_bande(&chemin, &valeur_initiale),
                options.delai_controle,
                "restauration KIT-10",
            )
            .await;
            if restauration.is_err() {
                return fail("restauration de l'état après KIT-10 impossible".into());
            }
            if detecte {
                ok("écart hors bande détecté et valeur restaurée".into())
            } else {
                fail("écart hors bande non détecté".into())
            }
        }
        ControleKit::Kit11 => {
            let Some(mode) = vu.mode_defauts.as_deref() else {
                return no(RaisonNonApplicable::FonctionNonDeclaree);
            };
            if acces.transport == TransportCible::Gnmi {
                return no(RaisonNonApplicable::FonctionNonDeclaree);
            }
            let caps = sonde.capacites().await;
            if caps
                .as_ref()
                .map(|c| !c.modes_defauts.iter().any(|m| m == mode))
                .unwrap_or(true)
            {
                return fail("mode with-defaults non annoncé par la cible".into());
            }
            let rendu = match sonde.lire_avec_defauts(mode).await {
                Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                _ => return fail("lecture with-defaults vide ou impossible".into()),
            };
            let report_all = if matches!(mode, "report-all" | "report-all-tagged") {
                rendu.clone()
            } else {
                match sonde.lire_avec_defauts("report-all").await {
                    Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                    _ => return fail("lecture report-all vide ou impossible".into()),
                }
            };
            let trim = if mode == "trim" {
                rendu.clone()
            } else {
                match sonde.lire_avec_defauts("trim").await {
                    Ok(v) if !v.is_null() && v != serde_json::json!({}) => v,
                    _ => return fail("lecture trim vide ou impossible".into()),
                }
            };
            fn contient_tout(complet: &Value, reduit: &Value) -> bool {
                match (complet, reduit) {
                    (Value::Object(a), Value::Object(b)) => b
                        .iter()
                        .all(|(k, v)| a.get(k).is_some_and(|x| contient_tout(x, v))),
                    (Value::Array(a), Value::Array(b)) => {
                        b.len() <= a.len() && b.iter().zip(a).all(|(x, y)| contient_tout(y, x))
                    }
                    (a, b) => a == b,
                }
            }
            let defaults_exposes = report_all != trim && contient_tout(&report_all, &trim);
            let conforme = match mode {
                "trim" => rendu == trim && defaults_exposes,
                "report-all" | "report-all-tagged" => rendu == report_all && defaults_exposes,
                "explicit" => {
                    contient_tout(&rendu, &trim)
                        && contient_tout(&report_all, &rendu)
                        && defaults_exposes
                }
                _ => false,
            };
            if conforme {
                ok("mode with-defaults conforme".into())
            } else {
                fail("mode with-defaults déclaré différent du comportement".into())
            }
        }
        ControleKit::Kit12 => {
            if sonde.rendre_muet(true).await.is_err() {
                return no(RaisonNonApplicable::CibleInadaptee);
            }
            let debut_muet = Instant::now();
            let reponse =
                tokio::time::timeout(options.delai_muet, serveur.synchroniser_depuis(&acces.nom))
                    .await;
            let dispo = serveur.disponible().await;
            let restaure = sonde.rendre_muet(false).await;
            let expire =
                matches!(reponse, Ok(Err(ErreurTestkit::DelaiDepasse { .. }))) || reponse.is_err();
            if restaure.is_err()
                || !expire
                || debut_muet.elapsed() > options.delai_muet
                || dispo != Ok(true)
            {
                fail("le délai ou la disponibilité du serveur n'est pas respecté".into())
            } else {
                ok("la cible muette expire dans le délai et le serveur reste disponible".into())
            }
        }
        ControleKit::Kit14 => {
            let t = Instant::now();
            let lecture = sonde.lire(&[]).await;
            let duree = t.elapsed();
            let mut r = resultat_simple(
                controle,
                Verdict::Reussi,
                None,
                "mesure informative de lecture complète".into(),
                duree,
            );
            if let Ok(valeur) = lecture {
                let octets = serde_json::to_vec(&valeur).unwrap_or_default();
                r.preuves.push(PreuveEchange {
                    sens: SensPreuve::Recu,
                    protocole: match acces.transport {
                        TransportCible::Gnmi => ProtocolePreuve::Gnmi,
                        TransportCible::Netconf => ProtocolePreuve::Netconf,
                    },
                    resume: format!("lecture complète : {} ms", duree.as_millis()),
                    sha256: hex(&Sha256::digest(octets)),
                });
            }
            Ok(r)
        }
    }
}

fn contient_champ_secret(texte: &str) -> bool {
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
    for morceau in texte.split(['\n', ',', '{', '}']) {
        let morceau = morceau.trim().trim_start_matches('-').trim();
        let Some((cle, _)) = morceau.split_once(':').or_else(|| morceau.split_once('=')) else {
            continue;
        };
        let cle = cle.trim().trim_matches(['"', '\'', ' ']);
        let compacte = cle
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect::<String>();
        let mut tokens = Vec::new();
        let mut token = String::new();
        for (index, c) in cle.chars().enumerate() {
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
            || ["motdepasse", "cleprivee", "apikey"].contains(&compacte.as_str())
            || compacte.starts_with("secret")
        {
            return true;
        }
    }
    false
}

fn resultat_simple(
    controle: ControleKit,
    verdict: Verdict,
    raison_non_applicable: Option<RaisonNonApplicable>,
    diagnostic: String,
    duree: Duration,
) -> ResultatControle {
    ResultatControle {
        controle,
        verdict,
        raison_non_applicable,
        niveau_preuve: None,
        duree_ms: u64::try_from(duree.as_millis()).unwrap_or(u64::MAX),
        diagnostic: diagnostic.chars().take(4096).collect(),
        preuves: Vec::new(),
    }
}
async fn nettoyer_apres_echec(
    serveur: &dyn PiloteServeur,
    equipement: &str,
    retour: Option<&OperationsFragment>,
    origine: Option<&str>,
    delai: Duration,
) -> Option<String> {
    let retour = retour?;
    match limite(
        serveur.appliquer(equipement, retour, origine),
        delai,
        "retour à vide après erreur",
    )
    .await
    {
        Ok(resultat) if resultat.succes => None,
        Ok(_) => Some("retour à vide refusé".to_string()),
        Err(erreur) => Some(format!("retour à vide impossible : {erreur}")),
    }
}

async fn limite<F, T>(f: F, d: Duration, operation: &str) -> Result<T, ErreurTestkit>
where
    F: std::future::Future<Output = Result<T, ErreurTestkit>>,
{
    match tokio::time::timeout(d, f).await {
        Ok(r) => r,
        Err(_) => Err(ErreurTestkit::DelaiDepasse {
            operation: operation.to_string(),
        }),
    }
}
fn resume_cible(c: &CibleVerification) -> ResumeCible {
    let a = c.acces();
    let (nature, reference) = match c {
        CibleVerification::SimulateurTestkit(_) => (NatureCible::SimulateurTestkit, None),
        CibleVerification::ImageConstructeur { image, .. } => {
            (NatureCible::ImageConstructeur, Some(image.clone()))
        }
        CibleVerification::MaterielReel { reference, .. } => {
            (NatureCible::MaterielReel, Some(reference.clone()))
        }
    };
    ResumeCible {
        nature,
        transport: a.transport,
        adresse: a.adresse.clone(),
        reference,
    }
}
fn horodatage_utc() -> String {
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
fn charger_fragments(
    profil: &CheminProfil,
    vu: &ProfilVu,
) -> Result<Vec<FragmentKit>, ErreurTestkit> {
    vu.fragments
        .iter()
        .map(|f| FragmentKit::charger(profil, f))
        .collect()
}

fn fonctions_openconfig_touchees(fragment: &FragmentKit) -> Vec<&'static str> {
    let chemins = fragment
        .appliquer
        .suppressions
        .iter()
        .chain(fragment.appliquer.remplacements.iter().map(|x| &x.chemin))
        .chain(fragment.appliquer.mises_a_jour.iter().map(|x| &x.chemin))
        .chain(fragment.attendu.iter().map(|x| &x.chemin));
    let mut fonctions = Vec::new();
    for chemin in chemins {
        let c = chemin.to_ascii_lowercase();
        let fonction = if c.contains("/interfaces/") {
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
        if let Some(fonction) = fonction
            && !fonctions.contains(&fonction)
        {
            fonctions.push(fonction);
        }
    }
    fonctions
}

fn modules_requis(profil: &CheminProfil) -> Result<Vec<String>, ErreurTestkit> {
    let text = fs::read_to_string(profil.fichier_profil())
        .map_err(|e| erreur_profil(&profil.fichier_profil(), e.to_string()))?;
    let v: Value = yaml_serde::from_str(&text)
        .map_err(|_| erreur_profil(&profil.fichier_profil(), "YAML invalide"))?;
    Ok(v.get("modules")
        .and_then(|m| m.get("depart"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default())
}
fn reconnaissance_requise(profil: &CheminProfil) -> Vec<String> {
    let text = fs::read_to_string(profil.fichier_profil()).unwrap_or_default();
    let Ok(v) = yaml_serde::from_str::<Value>(&text) else {
        return Vec::new();
    };
    v.get("reconnaissance")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
fn journal_count(j: &Option<SourceRequetes>) -> usize {
    match j {
        Some(SourceRequetes::Gnmi(v)) => v.len(),
        Some(SourceRequetes::Netconf(v)) => v.len(),
        None => 0,
    }
}
fn attendus_conformes(attendus: &[AttenduFragment], v: &Value) -> bool {
    attendus.iter().all(|a| match &a.valeur {
        ValeurAttendue::Presente(x) => valeur_chemin(v, &a.chemin) == Some(x),
        ValeurAttendue::Absente => valeur_chemin(v, &a.chemin).is_none(),
    })
}
fn valeur_chemin<'a>(v: &'a Value, chemin: &str) -> Option<&'a Value> {
    if let Some(value) = v.get(chemin) {
        return Some(value);
    }
    let c = analyser_chemin_local(chemin).ok()?;
    let mut cur = v;
    for e in c.elements {
        let mut next = cur.get(&e.nom);
        if let Some(keys) = cur.get(&e.nom).and_then(Value::as_array) {
            next = keys.iter().find(|item| {
                e.cles.iter().all(|(k, x)| {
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

fn hostname_probe_visible(configuration: &Value, chemin: &str, probe: &str) -> bool {
    valeur_chemin(configuration, chemin) == Some(&Value::String(probe.to_string()))
}

fn chemin_present(v: &Value, chemin: &str) -> Option<String> {
    if v.get(chemin).is_some() {
        return Some(chemin.to_string());
    }
    let parsed = analyser_chemin_local(chemin).ok()?;
    let mut cur = v;
    let mut rendu = String::new();
    for element in parsed.elements {
        let child = cur.get(&element.nom)?;
        rendu.push('/');
        rendu.push_str(&element.nom);
        if let Some(items) = child.as_array() {
            let item = items
                .iter()
                .find(|item| {
                    element.cles.iter().all(|(k, expected)| {
                        item.get(k).map(|x| {
                            x.as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| x.to_string())
                        }) == Some(expected.clone())
                    })
                })
                .or_else(|| items.first())?;
            let object = item.as_object()?;
            for key in element.cles.keys() {
                let value = object.get(key)?;
                let value = value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string());
                rendu.push('[');
                rendu.push_str(key);
                rendu.push('=');
                for ch in value.chars() {
                    if ch == ']' || ch == '\\' {
                        rendu.push('\\');
                    }
                    rendu.push(ch);
                }
                rendu.push(']');
            }
            cur = item;
        } else {
            if !element.cles.is_empty() {
                return None;
            }
            cur = child;
        }
    }
    Some(rendu)
}

/// Calcule `(niveau_atteint, niveau_attribue, certification)` à partir de la nature de la cible,
/// des résultats et du caractère partiel de l'audit. Fonction pure, **sans signature en entrée** :
/// le kit n'attribue jamais `certifie`.
///
/// Règles, dans cet ordre :
///
/// 1. Audit **partiel** : `(Communautaire, None, Aucune)` : on ne touche pas au registre.
/// 2. Un contrôle **obligatoire** (`KIT-01` à `KIT-13`) `Echoue` : `(Communautaire,
///    Some(Communautaire), Aucune)` (`n04`).
/// 3. Un contrôle obligatoire absent ou `NonApplicable` pour une raison autre que
///    `FonctionNonDeclaree` (contrôle manquant) : même résultat qu'en 2.
/// 4. Tout passe. `SimulateurTestkit` : `(Communautaire, Some(Communautaire), Aucune)` (`n01`).
/// 5. `ImageConstructeur` : `(Simulateur, Some(Simulateur), Aucune)` (`n02`).
/// 6. `MaterielReel` : `(Certifie, None, Proposee)` : `certifie` est **proposé**, le registre garde
///    son niveau (`n03`).
pub fn calculer_niveaux(
    nature: NatureCible,
    controles: &[ResultatControle],
    partiel: bool,
) -> (NiveauSupport, Option<NiveauSupport>, EtatCertification) {
    if partiel {
        return (
            NiveauSupport::Communautaire,
            None,
            EtatCertification::Aucune,
        );
    }
    for c in ControleKit::tous()
        .into_iter()
        .filter(ControleKit::obligatoire)
    {
        match controles.iter().find(|r| r.controle == c) {
            Some(r) if r.verdict == Verdict::Echoue => {
                return (
                    NiveauSupport::Communautaire,
                    Some(NiveauSupport::Communautaire),
                    EtatCertification::Aucune,
                );
            }
            Some(r)
                if r.verdict == Verdict::NonApplicable
                    && r.raison_non_applicable
                        != Some(RaisonNonApplicable::FonctionNonDeclaree) =>
            {
                return (
                    NiveauSupport::Communautaire,
                    Some(NiveauSupport::Communautaire),
                    EtatCertification::Aucune,
                );
            }
            None => {
                return (
                    NiveauSupport::Communautaire,
                    Some(NiveauSupport::Communautaire),
                    EtatCertification::Aucune,
                );
            }
            _ => {}
        }
    }
    match nature {
        NatureCible::SimulateurTestkit => (
            NiveauSupport::Communautaire,
            Some(NiveauSupport::Communautaire),
            EtatCertification::Aucune,
        ),
        NatureCible::ImageConstructeur => (
            NiveauSupport::Simulateur,
            Some(NiveauSupport::Simulateur),
            EtatCertification::Aucune,
        ),
        NatureCible::MaterielReel => (NiveauSupport::Certifie, None, EtatCertification::Proposee),
    }
}

// ---------------------------------------------------------------------------
// Registre
// ---------------------------------------------------------------------------

/// État d'un profil dans le registre, comparé à l'empreinte actuelle du dossier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatProfilRegistre {
    /// Le profil n'est pas inscrit.
    Absent,
    /// Inscrit, empreinte identique : le niveau tient.
    AJour {
        /// Niveau inscrit.
        niveau: NiveauSupport,
    },
    /// Inscrit, mais le dossier a changé depuis l'audit : **à revalider**. Le niveau inscrit n'est
    /// plus une preuve.
    ARevalider {
        /// Niveau inscrit avant le changement.
        niveau_precedent: NiveauSupport,
    },
    /// Entrée incohérente : `certifie` sans signature, ou dont la signature ne porte pas l'empreinte
    /// du profil inscrite, ou dont le signataire manque. **Le niveau n'est pas une preuve.**
    Incoherent {
        /// Pourquoi (sans secret).
        raison: String,
    },
}

/// Inscrit le résultat d'un audit dans `profils/registre.yaml` (créé s'il n'existe pas).
///
/// Format (version 1) : une entrée par profil sous `profils:` ; le détail est en section 3.6 du
/// contrat. Règles :
///
/// - **n'altère que l'entrée du profil** : les autres entrées gardent leur contenu et leur ordre
///   (les **commentaires** du fichier sont perdus : limite connue) ;
/// - écriture **atomique** (fichier temporaire dans le même dossier, puis renommage) ; pas de
///   verrou entre processus (les paquets qui l'écrivent sont en série) ;
/// - **audit partiel** (`rapport.partiel()`) : **n'écrit rien** (un audit partiel ne dégrade pas un
///   niveau supérieur et n'en donne pas) ;
/// - **audit sur `SimulateurTestkit`** : ne baisse **jamais** un niveau existant (`simulateur` ou
///   `certifie`), même en cas d'échec : l'entrée existante reste telle quelle (niveau, empreinte,
///   signature) ; sans entrée, elle est créée avec `communautaire` ;
/// - **échec obligatoire** (image ou matériel) : le niveau devient `communautaire` ; la signature
///   humaine éventuelle est **retirée** ;
/// - sinon le niveau inscrit est `niveau_attribue`, **jamais plus haut** ; **sauf** un `certifie`
///   déjà inscrit avec la **même empreinte de profil**, qui reste (avec sa signature) ; toute autre
///   modification de niveau ou d'empreinte **retire la signature** ;
/// - `MaterielReel` sans signature (`niveau_attribue` est `None`) : le niveau déjà inscrit **ne
///   change pas** ; une `proposition` (`niveau: certifie`, `rapport_sha256` = empreinte proposée,
///   `en_attente_signature: true`) est écrite ;
/// - `a_revalider` est mis à `false` ; la date et l'empreinte du profil sont celles du rapport.
///
/// Erreur : [`ErreurTestkit::Registre`] (YAML illisible, `version_format` inconnue, écriture
/// impossible). Le fichier n'est **pas** modifié en cas d'erreur.
pub fn mettre_a_jour_registre(
    chemin_registre: &Path,
    rapport: &RapportConformite,
) -> Result<(), ErreurTestkit> {
    if rapport.partiel() {
        return Ok(());
    }
    if !sha_valide(&rapport.profil().empreinte_sha256) {
        return Err(erreur_registre(
            chemin_registre,
            "empreinte de profil absente ou invalide",
        ));
    }
    let mut root = lire_registre(chemin_registre)?;
    let profiles = root
        .get_mut("profils")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| erreur_registre(chemin_registre, "profils doit être un objet"))?;
    let nom = &rapport.profil().nom;
    let existing = profiles.get(nom).cloned();
    if rapport.cible().nature == NatureCible::SimulateurTestkit {
        if existing.is_none() {
            profiles.insert(
                nom.clone(),
                entree_registre_json(rapport, NiveauSupport::Communautaire, None),
            );
        }
        return if existing.is_none() {
            ecrire_registre_atomique(chemin_registre, &root)
        } else {
            Ok(())
        };
    }
    if matches!(
        rapport.niveau_atteint(),
        NiveauSupport::Simulateur | NiveauSupport::Certifie
    ) && let Some(entry) = existing.as_ref()
        && entry.get("niveau").and_then(Value::as_str) == Some("certifie")
        && entry.get("empreinte_profil").and_then(Value::as_str)
            == Some(&rapport.profil().empreinte_sha256)
        && entry.get("signature_humaine").is_some()
    {
        return Ok(());
    }
    if rapport.certification() == EtatCertification::Proposee
        && rapport.niveau_atteint() == NiveauSupport::Certifie
    {
        let rapport_hash = rapport.empreinte_proposee()?;
        let mut entry = existing
            .unwrap_or_else(|| entree_registre_json(rapport, NiveauSupport::Communautaire, None));
        if let Some(o) = entry.as_object_mut() {
            o.insert(
                "empreinte_profil".into(),
                Value::String(rapport.profil().empreinte_sha256.clone()),
            );
            if o.get("signature_humaine")
                .and_then(|s| s.get("empreinte_profil"))
                .and_then(Value::as_str)
                != Some(&rapport.profil().empreinte_sha256)
            {
                o.remove("signature_humaine");
                if o.get("niveau").and_then(Value::as_str) == Some("certifie") {
                    o.insert("niveau".into(), Value::String("communautaire".into()));
                }
            }
            o.insert("proposition".into(),serde_json::json!({"niveau":"certifie","rapport_sha256":rapport_hash,"en_attente_signature":true}));
        }
        profiles.insert(nom.clone(), entry);
    } else {
        let level = rapport
            .niveau_attribue()
            .unwrap_or(NiveauSupport::Communautaire);
        let rapport_json = masquer_secrets(&rapport.vers_json()?, &[]);
        let mut entry = entree_registre_json(rapport, level, Some(rapport_json));
        if matches!(
            rapport.niveau_atteint(),
            NiveauSupport::Simulateur | NiveauSupport::Certifie
        ) && let Some(old) = existing
            && old.get("niveau").and_then(Value::as_str) == Some("certifie")
            && old.get("empreinte_profil").and_then(Value::as_str)
                == Some(&rapport.profil().empreinte_sha256)
            && let Some(sig) = old.get("signature_humaine")
            && let Some(o) = entry.as_object_mut()
        {
            o.insert("niveau".into(), Value::String("certifie".into()));
            o.insert("signature_humaine".into(), sig.clone());
        }
        profiles.insert(nom.clone(), entry);
    }
    ecrire_registre_atomique(chemin_registre, &root)
}

/// Applique une signature humaine à une **proposition** du registre. Vérifie : la proposition
/// existe ; `signature.empreinte_rapport` égale celle de la proposition ; `signature.empreinte_profil`
/// égale l'empreinte inscrite **et l'empreinte courante du dossier** (`profil`) ; le signataire est
/// dans `signataires_autorises` (**liste vide : refus** : en J5 la liste n'existe pas encore, donc
/// `certifie` reste manuel). Puis inscrit `niveau: certifie` et le bloc `signature_humaine`, et
/// retire la proposition. Toute violation : [`ErreurTestkit::Signature`], rien n'est écrit.
pub fn appliquer_signature_humaine(
    chemin_registre: &Path,
    profil: &CheminProfil,
    signature: &SignatureHumaine,
    signataires_autorises: &[String],
) -> Result<(), ErreurTestkit> {
    if signataires_autorises.is_empty()
        || !signataires_autorises
            .iter()
            .any(|s| s == &signature.signataire)
    {
        return Err(ErreurTestkit::Signature {
            raison: "signataire non autorisé".into(),
        });
    }
    if !sha_valide(&signature.empreinte_profil) || !sha_valide(&signature.empreinte_rapport) {
        return Err(ErreurTestkit::Signature {
            raison: "empreinte invalide".into(),
        });
    }
    let current = empreinte_profil(profil).map_err(|_| ErreurTestkit::Signature {
        raison: "empreinte courante du profil illisible".into(),
    })?;
    let mut root = lire_registre(chemin_registre)?;
    let profiles = root
        .get_mut("profils")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| ErreurTestkit::Signature {
            raison: "registre sans profils".into(),
        })?;
    let entry =
        profiles
            .get_mut(&profil.nom_dossier())
            .ok_or_else(|| ErreurTestkit::Signature {
                raison: "profil absent du registre".into(),
            })?;
    let prop = entry
        .get("proposition")
        .ok_or_else(|| ErreurTestkit::Signature {
            raison: "proposition absente".into(),
        })?;
    if prop.get("niveau").and_then(Value::as_str) != Some("certifie")
        || prop.get("rapport_sha256").and_then(Value::as_str) != Some(&signature.empreinte_rapport)
        || entry.get("empreinte_profil").and_then(Value::as_str)
            != Some(&signature.empreinte_profil)
        || current != signature.empreinte_profil
    {
        return Err(ErreurTestkit::Signature {
            raison: "la signature ne correspond pas à la proposition et au profil courant".into(),
        });
    }
    let o = entry
        .as_object_mut()
        .ok_or_else(|| ErreurTestkit::Signature {
            raison: "entrée de registre invalide".into(),
        })?;
    o.insert("niveau".into(), Value::String("certifie".into()));
    o.insert("signature_humaine".into(),serde_json::json!({"signataire":signature.signataire,"date":signature.date,"empreinte_profil":signature.empreinte_profil,"empreinte_rapport":signature.empreinte_rapport}));
    o.remove("proposition");
    ecrire_registre_atomique(chemin_registre, &root)
}

/// Lit l'état d'un profil dans le registre et le compare à l'empreinte actuelle du dossier. Un
/// registre absent donne `Absent` ; un registre illisible une erreur. **Contrôle la signature** :
/// une entrée `certifie` dont le bloc `signature_humaine` manque ou ne porte pas l'empreinte
/// inscrite est `Incoherent`. N'écrit rien.
pub fn etat_profil_registre(
    chemin_registre: &Path,
    nom_profil: &str,
    empreinte_actuelle: &str,
) -> Result<EtatProfilRegistre, ErreurTestkit> {
    if !chemin_registre.exists() {
        return Ok(EtatProfilRegistre::Absent);
    }
    let root = lire_registre(chemin_registre)?;
    let Some(entry) = root.get("profils").and_then(|p| p.get(nom_profil)) else {
        return Ok(EtatProfilRegistre::Absent);
    };
    let niveau = entry
        .get("niveau")
        .and_then(Value::as_str)
        .and_then(NiveauSupport::depuis_texte)
        .ok_or_else(|| erreur_registre(chemin_registre, "niveau absent ou invalide"))?;
    if niveau == NiveauSupport::Certifie {
        let Some(sig) = entry.get("signature_humaine") else {
            return Ok(EtatProfilRegistre::Incoherent {
                raison: "niveau certifie sans signature humaine".into(),
            });
        };
        if sig.get("empreinte_profil").and_then(Value::as_str)
            != entry.get("empreinte_profil").and_then(Value::as_str)
            || sig
                .get("signataire")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
        {
            return Ok(EtatProfilRegistre::Incoherent {
                raison: "signature humaine incohérente".into(),
            });
        }
    }
    if entry.get("empreinte_profil").and_then(Value::as_str) != Some(empreinte_actuelle) {
        return Ok(EtatProfilRegistre::ARevalider {
            niveau_precedent: niveau,
        });
    }
    Ok(EtatProfilRegistre::AJour { niveau })
}

fn erreur_profil(path: &Path, raison: impl Into<String>) -> ErreurTestkit {
    ErreurTestkit::Profil {
        chemin: path.display().to_string(),
        raison: raison.into(),
    }
}
fn erreur_fragment(fichier: &str, raison: impl Into<String>) -> ErreurTestkit {
    ErreurTestkit::Fragment {
        fichier: fichier.to_string(),
        raison: raison.into(),
    }
}
fn protocole(raison: impl Into<String>) -> ErreurTestkit {
    ErreurTestkit::Protocole {
        raison: raison.into(),
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn collecter_fichiers(
    base: &Path,
    dossier: &Path,
    resultat: &mut Vec<(String, PathBuf)>,
) -> Result<(), ErreurTestkit> {
    let entries = fs::read_dir(dossier).map_err(|e| erreur_profil(dossier, e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| erreur_profil(dossier, e.to_string()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| erreur_profil(&path, e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(erreur_profil(&path, "lien symbolique interdit"));
        }
        if meta.is_dir() {
            collecter_fichiers(base, &path, resultat)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|_| erreur_profil(&path, "chemin hors profil"))?
                .to_string_lossy()
                .replace('\\', "/");
            resultat.push((rel, path));
        } else {
            return Err(erreur_profil(&path, "type de fichier interdit"));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FragmentBrut {
    format: u32,
    nom: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    origine: Option<String>,
    #[serde(default)]
    espaces_de_noms: BTreeMap<String, String>,
    appliquer: Option<OpsBrut>,
    #[serde(default)]
    attendu: Vec<AttenduBrut>,
    #[serde(default)]
    retour_a_vide: Option<OpsBrut>,
    #[serde(default)]
    invalide: Option<OpsBrut>,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OpsBrut {
    #[serde(default)]
    suppressions: Vec<String>,
    #[serde(default)]
    remplacements: Vec<ValeurBrute>,
    #[serde(default)]
    mises_a_jour: Vec<ValeurBrute>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValeurBrute {
    chemin: String,
    valeur: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttenduBrut {
    chemin: String,
    #[serde(default)]
    valeur: Option<Value>,
    #[serde(default)]
    absent: Option<bool>,
}
fn ops_convertir(x: OpsBrut) -> OperationsFragment {
    OperationsFragment {
        suppressions: x.suppressions,
        remplacements: x
            .remplacements
            .into_iter()
            .map(|v| ValeurAChemin {
                chemin: v.chemin,
                valeur: v.valeur,
            })
            .collect(),
        mises_a_jour: x
            .mises_a_jour
            .into_iter()
            .map(|v| ValeurAChemin {
                chemin: v.chemin,
                valeur: v.valeur,
            })
            .collect(),
    }
}
fn parse_fragment(texte: &str, fichier: &str) -> Result<FragmentKit, ErreurTestkit> {
    if texte.len() > 1024 * 1024 {
        return Err(erreur_fragment(fichier, "fragment supérieur à 1 Mio"));
    }
    let low = texte.to_ascii_lowercase();
    if ["mot_de_passe:", "secret:", "cle_privee:", "jeton:"]
        .iter()
        .any(|m| low.contains(m))
    {
        return Err(erreur_fragment(fichier, "champ sensible interdit"));
    }
    let b: FragmentBrut =
        yaml_serde::from_str(texte).map_err(|e| erreur_fragment(fichier, e.to_string()))?;
    if b.format != 1 || b.nom.is_empty() {
        return Err(erreur_fragment(fichier, "format ou nom invalide"));
    }
    let mut total = 0usize;
    let apply = ops_convertir(
        b.appliquer
            .ok_or_else(|| erreur_fragment(fichier, "appliquer absent"))?,
    );
    total = total.saturating_add(
        apply.suppressions.len() + apply.remplacements.len() + apply.mises_a_jour.len(),
    );
    let ret = b.retour_a_vide.map(ops_convertir);
    let inv = b.invalide.map(ops_convertir);
    total = total
        .saturating_add(ret.as_ref().map_or(0, |o| {
            o.suppressions.len() + o.remplacements.len() + o.mises_a_jour.len()
        }))
        .saturating_add(inv.as_ref().map_or(0, |o| {
            o.suppressions.len() + o.remplacements.len() + o.mises_a_jour.len()
        }))
        .saturating_add(b.attendu.len());
    if total > 1000 {
        return Err(erreur_fragment(fichier, "plus de 1 000 opérations"));
    }
    let mut attendus = Vec::new();
    for a in b.attendu {
        match (a.valeur, a.absent) {
            (Some(v), None | Some(false)) => attendus.push(AttenduFragment {
                chemin: a.chemin,
                valeur: ValeurAttendue::Presente(v),
            }),
            (None, Some(true)) => attendus.push(AttenduFragment {
                chemin: a.chemin,
                valeur: ValeurAttendue::Absente,
            }),
            _ => {
                return Err(erreur_fragment(
                    fichier,
                    "attendu doit avoir valeur ou absent: true",
                ));
            }
        }
    }
    for op in apply
        .remplacements
        .iter()
        .chain(&apply.mises_a_jour)
        .chain(
            ret.iter()
                .flat_map(|o| o.remplacements.iter().chain(&o.mises_a_jour)),
        )
        .chain(
            inv.iter()
                .flat_map(|o| o.remplacements.iter().chain(&o.mises_a_jour)),
        )
    {
        analyser_chemin_local(&op.chemin)
            .map_err(|_| erreur_fragment(fichier, "chemin d'opération invalide"))?;
    }
    Ok(FragmentKit {
        nom: b.nom,
        description: b.description,
        origine: b.origine,
        espaces_de_noms: b.espaces_de_noms,
        appliquer: apply,
        attendu: attendus,
        retour_a_vide: ret,
        invalide: inv,
        fichier: fichier.to_string(),
    })
}

fn ops_a_demande(
    ops: &OperationsFragment,
    origine: Option<&str>,
) -> Result<Vec<(GenreAffiche, CheminControle, Option<Value>)>, ErreurTestkit> {
    let mut out = Vec::new();
    for c in &ops.suppressions {
        let mut p = analyser_chemin_local(c)?;
        if p.origine.is_none() {
            p.origine = origine.map(str::to_string);
        }
        out.push((GenreAffiche::Suppression, p, None));
    }
    for (items, g) in [
        (&ops.remplacements, GenreAffiche::Remplacement),
        (&ops.mises_a_jour, GenreAffiche::MiseAJour),
    ] {
        for v in items {
            let mut p = analyser_chemin_local(&v.chemin)?;
            if p.origine.is_none() {
                p.origine = origine.map(str::to_string);
            }
            out.push((g, p, Some(v.valeur.clone())));
        }
    }
    Ok(out)
}
fn demande_a_ops(d: &DemandeSet) -> Vec<(GenreAffiche, CheminControle, Option<Value>)> {
    let mut o = Vec::new();
    for p in &d.suppressions {
        o.push((GenreAffiche::Suppression, p.clone(), None));
    }
    for (vs, g) in [
        (&d.remplacements, GenreAffiche::Remplacement),
        (&d.mises_a_jour, GenreAffiche::MiseAJour),
    ] {
        for v in vs {
            o.push((g, v.chemin.clone(), v.valeur.vers_json().ok()));
        }
    }
    o
}

fn analyser_chemin_local(texte: &str) -> Result<CheminControle, ErreurTestkit> {
    let (origine, corps) = if let Some(i) = texte.find(':').filter(|_| !texte.starts_with('/')) {
        (Some(texte[..i].to_string()), &texte[i + 1..])
    } else {
        (None, texte)
    };
    if !corps.starts_with('/') || corps.len() > 8192 {
        return Err(protocole("chemin absolu invalide"));
    }
    if corps == "/" {
        return Ok(CheminControle {
            origine,
            elements: Vec::new(),
        });
    }
    let mut elements = Vec::new();
    for segment in corps.split('/').skip(1) {
        if segment.is_empty() {
            return Err(protocole("segment de chemin vide"));
        }
        let mut chars = segment.chars().peekable();
        let mut nom = String::new();
        let mut cles = BTreeMap::new();
        for c in chars.by_ref() {
            if c == '[' {
                break;
            }
            nom.push(c);
        }
        if nom.is_empty() {
            return Err(protocole("nom d'élément absent"));
        }
        while chars.peek().is_some() {
            let mut cle = String::new();
            let mut egal = false;
            for c in chars.by_ref() {
                if c == '=' {
                    egal = true;
                    break;
                }
                if c == ']' {
                    return Err(protocole("prédicat invalide"));
                }
                cle.push(c);
            }
            if !egal || cle.is_empty() {
                return Err(protocole("clé de prédicat invalide"));
            }
            let mut valeur = String::new();
            let mut ferme = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    valeur.push(
                        chars
                            .next()
                            .ok_or_else(|| protocole("échappement final dans le chemin"))?,
                    );
                } else if c == ']' {
                    ferme = true;
                    break;
                } else {
                    valeur.push(c);
                }
            }
            if !ferme || cles.insert(cle, valeur).is_some() {
                return Err(protocole("prédicat invalide ou dupliqué"));
            }
            if chars.peek() == Some(&'[') {
                chars.next();
            } else if chars.peek().is_some() {
                return Err(protocole("texte après prédicat"));
            }
        }
        elements.push(crate::sim_gnmi::ElementControle { nom, cles });
    }
    Ok(CheminControle { origine, elements })
}

fn erreur_registre(path: &Path, raison: impl Into<String>) -> ErreurTestkit {
    ErreurTestkit::Registre {
        chemin: path.display().to_string(),
        raison: raison.into(),
    }
}
fn lire_registre(path: &Path) -> Result<Value, ErreurTestkit> {
    if !path.exists() {
        return Ok(serde_json::json!({"version_format":1,"profils":{}}));
    }
    let meta = fs::metadata(path).map_err(|e| erreur_registre(path, e.to_string()))?;
    if meta.len() > 4 * 1024 * 1024 {
        return Err(erreur_registre(path, "registre supérieur à 4 Mio"));
    }
    let content = fs::read_to_string(path).map_err(|e| erreur_registre(path, e.to_string()))?;
    let v: Value =
        yaml_serde::from_str(&content).map_err(|_| erreur_registre(path, "YAML illisible"))?;
    if v.get("version_format").and_then(Value::as_u64) != Some(1) {
        return Err(erreur_registre(path, "version_format inconnue"));
    }
    if !v.get("profils").is_some_and(Value::is_object) {
        return Err(erreur_registre(path, "profils doit être un objet"));
    }
    Ok(v)
}
fn entree_registre_json(
    r: &RapportConformite,
    niveau: NiveauSupport,
    json: Option<String>,
) -> Value {
    let succes = r
        .controles()
        .iter()
        .filter(|c| c.verdict == Verdict::Reussi)
        .count();
    let echoues = r
        .controles()
        .iter()
        .filter(|c| c.verdict == Verdict::Echoue)
        .count();
    let na = r
        .controles()
        .iter()
        .filter(|c| c.verdict == Verdict::NonApplicable)
        .count();
    let e = serde_json::json!({"niveau":niveau.texte(),"empreinte_profil":r.profil().empreinte_sha256,"version_kit":VERSION_KIT,"date":r.horodatage(),"cible":nature_texte(r.cible().nature),"rapport_sha256":json.as_ref().map(|s|hex(&Sha256::digest(s.as_bytes()))).unwrap_or_default(),"controles":{"reussis":succes,"echoues":echoues,"non_applicables":na},"a_revalider":false});
    e
}
fn ecrire_registre_atomique(path: &Path, value: &Value) -> Result<(), ErreurTestkit> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| erreur_registre(path, e.to_string()))?;
    }
    let text = yaml_serde::to_string(value)
        .map_err(|_| erreur_registre(path, "sérialisation YAML impossible"))?;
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
    result.map_err(|e| erreur_registre(path, e.to_string()))
}
fn sha_valide(s: &str) -> bool {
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
fn nature_texte(n: NatureCible) -> &'static str {
    match n {
        NatureCible::SimulateurTestkit => "simulateur-testkit",
        NatureCible::ImageConstructeur => "image-constructeur",
        NatureCible::MaterielReel => "materiel-reel",
    }
}
fn nature_parse(s: &str) -> Option<NatureCible> {
    match s {
        "simulateur-testkit" => Some(NatureCible::SimulateurTestkit),
        "image-constructeur" => Some(NatureCible::ImageConstructeur),
        "materiel-reel" => Some(NatureCible::MaterielReel),
        _ => None,
    }
}
fn transport_texte(t: TransportCible) -> &'static str {
    match t {
        TransportCible::Gnmi => "gnmi",
        TransportCible::Netconf => "netconf",
    }
}
fn verdict_texte(v: Verdict) -> &'static str {
    match v {
        Verdict::Reussi => "reussi",
        Verdict::Echoue => "echoue",
        Verdict::NonApplicable => "non_applicable",
    }
}
fn preuve_texte(v: NiveauPreuve) -> &'static str {
    match v {
        NiveauPreuve::OctetsRecus => "octets_recus",
        NiveauPreuve::EffetRelu => "effet_relu",
    }
}
fn raison_texte(v: RaisonNonApplicable) -> &'static str {
    match v {
        RaisonNonApplicable::FonctionNonDeclaree => "fonction_non_declaree",
        RaisonNonApplicable::DonneeProfilAbsente => "donnee_profil_absente",
        RaisonNonApplicable::CibleInadaptee => "cible_inadaptee",
    }
}
fn certification_texte(v: EtatCertification) -> &'static str {
    match v {
        EtatCertification::Aucune => "aucune",
        EtatCertification::Proposee => "proposee",
    }
}
fn entree_depuis_json(v: &Value) -> Result<EntreeRapport, ErreurTestkit> {
    fn obj<'a>(x: &'a Value, k: &str) -> Result<&'a Value, ErreurTestkit> {
        x.get(k)
            .ok_or_else(|| protocole(format!("champ {k} absent")))
    }
    let strf = |x: &Value, k: &str| {
        obj(x, k)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| protocole(format!("champ {k} invalide")))
    };
    let p = obj(v, "profil")?;
    let c = obj(v, "cible")?;
    let profil = IdentiteProfil {
        nom: strf(p, "nom")?,
        chemin: strf(p, "chemin")?,
        empreinte_sha256: strf(p, "empreinte_sha256")?,
    };
    let nature = nature_parse(&strf(c, "nature")?).ok_or_else(|| protocole("nature inconnue"))?;
    let transport = match strf(c, "transport")?.as_str() {
        "gnmi" => TransportCible::Gnmi,
        "netconf" => TransportCible::Netconf,
        _ => return Err(protocole("transport inconnu")),
    };
    let reference = c
        .get("reference")
        .and_then(Value::as_str)
        .map(str::to_string);
    let cible = ResumeCible {
        nature,
        transport,
        adresse: strf(c, "adresse")?,
        reference,
    };
    let arr = obj(v, "controles")?
        .as_array()
        .ok_or_else(|| protocole("controles doit être une liste"))?;
    if arr.len() > 14 {
        return Err(protocole("trop de contrôles"));
    }
    let mut controles = Vec::with_capacity(arr.len());
    for x in arr {
        let ctrl = ControleKit::depuis_code(&strf(x, "controle")?)
            .ok_or_else(|| protocole("code de contrôle inconnu"))?;
        let verdict = match strf(x, "verdict")?.as_str() {
            "reussi" => Verdict::Reussi,
            "echoue" => Verdict::Echoue,
            "non_applicable" => Verdict::NonApplicable,
            _ => return Err(protocole("verdict inconnu")),
        };
        let enum_opt = |key: &str| x.get(key).and_then(Value::as_str);
        let raison = match enum_opt("raison_non_applicable") {
            None => None,
            Some("fonction_non_declaree") => Some(RaisonNonApplicable::FonctionNonDeclaree),
            Some("donnee_profil_absente") => Some(RaisonNonApplicable::DonneeProfilAbsente),
            Some("cible_inadaptee") => Some(RaisonNonApplicable::CibleInadaptee),
            _ => return Err(protocole("raison non applicable inconnue")),
        };
        let preuve = match enum_opt("niveau_preuve") {
            None => None,
            Some("octets_recus") => Some(NiveauPreuve::OctetsRecus),
            Some("effet_relu") => Some(NiveauPreuve::EffetRelu),
            _ => return Err(protocole("niveau de preuve inconnu")),
        };
        let d = x
            .get("duree_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| protocole("durée invalide"))?;
        let diagnostic = strf(x, "diagnostic")?;
        controles.push(ResultatControle {
            controle: ctrl,
            verdict,
            raison_non_applicable: raison,
            niveau_preuve: preuve,
            duree_ms: d,
            diagnostic,
            preuves: x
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
                    let sens = match s("sens")? {
                        "envoye" => SensPreuve::Envoye,
                        "recu" => SensPreuve::Recu,
                        _ => return Err(protocole("sens de preuve inconnu")),
                    };
                    let protocole_echange = match s("protocole")? {
                        "restconf" => ProtocolePreuve::Restconf,
                        "netconf" => ProtocolePreuve::Netconf,
                        "gnmi" => ProtocolePreuve::Gnmi,
                        "fichier" => ProtocolePreuve::Fichier,
                        _ => return Err(protocole("protocole de preuve inconnu")),
                    };
                    let sha256 = s("sha256")?.to_string();
                    if !sha_valide(&sha256) {
                        return Err(protocole("empreinte de preuve invalide"));
                    }
                    Ok(PreuveEchange {
                        sens,
                        protocole: protocole_echange,
                        resume: s("resume")?.to_string(),
                        sha256,
                    })
                })
                .collect::<Result<Vec<_>, ErreurTestkit>>()?,
        });
    }
    let nd = match v.get("niveau_declare").and_then(Value::as_str) {
        None => None,
        Some(s) => Some(
            NiveauSupport::depuis_texte(s).ok_or_else(|| protocole("niveau déclaré invalide"))?,
        ),
    };
    let mesures = MesuresInformatives {
        lecture_complete_ms: v
            .get("mesures")
            .and_then(|m| m.get("lecture_complete_ms"))
            .and_then(Value::as_u64),
    };
    Ok(EntreeRapport {
        horodatage: strf(v, "horodatage")?,
        profil,
        cible,
        controles,
        niveau_declare: nd,
        mesures,
        partiel: v
            .get("partiel")
            .and_then(Value::as_bool)
            .ok_or_else(|| protocole("champ partiel invalide"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ServeurInerte;
    struct ServeurRetour {
        applications: std::sync::atomic::AtomicUsize,
    }
    struct ServeurRepondant {
        plans: std::sync::atomic::AtomicUsize,
        applications: std::sync::atomic::AtomicUsize,
    }
    struct ServeurNettoyageKit08 {
        applications: std::sync::atomic::AtomicUsize,
    }
    struct SondeInerte {
        nature: NatureCible,
    }
    struct SondeFragmentKit08 {
        lectures: std::sync::atomic::AtomicUsize,
    }

    fn erreur_inerte<'a, T: Send + 'a>() -> FuturKit<'a, T> {
        Box::pin(async {
            Err(ErreurTestkit::Configuration {
                raison: "opération non utilisée par KIT-02".into(),
            })
        })
    }

    impl PiloteServeur for ServeurInerte {
        fn synchroniser_depuis<'a>(&'a self, _: &'a str) -> FuturKit<'a, ()> {
            erreur_inerte()
        }
        fn afficher_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FuturKit<'a, PlanAffiche> {
            erreur_inerte()
        }
        fn appliquer<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FuturKit<'a, ResultatApplication> {
            erreur_inerte()
        }
        fn lire_config<'a>(&'a self, _: &'a str) -> FuturKit<'a, Value> {
            erreur_inerte()
        }
        fn verifier_synchro<'a>(&'a self, _: &'a str) -> FuturKit<'a, EtatSynchro> {
            erreur_inerte()
        }
        fn disponible<'a>(&'a self) -> FuturKit<'a, bool> {
            Box::pin(async { Ok(false) })
        }
    }

    impl PiloteServeur for ServeurRetour {
        fn synchroniser_depuis<'a>(&'a self, _: &'a str) -> FuturKit<'a, ()> {
            erreur_inerte()
        }
        fn afficher_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FuturKit<'a, PlanAffiche> {
            erreur_inerte()
        }
        fn appliquer<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FuturKit<'a, ResultatApplication> {
            self.applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(ResultatApplication {
                    plan: PlanAffiche::default(),
                    succes: true,
                    message: "retour appliqué".into(),
                })
            })
        }
        fn lire_config<'a>(&'a self, _: &'a str) -> FuturKit<'a, Value> {
            erreur_inerte()
        }
        fn verifier_synchro<'a>(&'a self, _: &'a str) -> FuturKit<'a, EtatSynchro> {
            erreur_inerte()
        }
        fn disponible<'a>(&'a self) -> FuturKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl PiloteServeur for ServeurRepondant {
        fn synchroniser_depuis<'a>(&'a self, _: &'a str) -> FuturKit<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn afficher_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FuturKit<'a, PlanAffiche> {
            self.plans.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(PlanAffiche::default()) })
        }
        fn appliquer<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FuturKit<'a, ResultatApplication> {
            self.applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(ResultatApplication {
                    plan: PlanAffiche::default(),
                    succes: true,
                    message: "application réussie".into(),
                })
            })
        }
        fn lire_config<'a>(&'a self, _: &'a str) -> FuturKit<'a, Value> {
            Box::pin(async { Ok(Value::Null) })
        }
        fn verifier_synchro<'a>(&'a self, _: &'a str) -> FuturKit<'a, EtatSynchro> {
            Box::pin(async { Ok(EtatSynchro::EnSynchro) })
        }
        fn disponible<'a>(&'a self) -> FuturKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl PiloteServeur for ServeurNettoyageKit08 {
        fn synchroniser_depuis<'a>(&'a self, _: &'a str) -> FuturKit<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn afficher_plan<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FuturKit<'a, PlanAffiche> {
            Box::pin(async { Ok(PlanAffiche::default()) })
        }
        fn appliquer<'a>(
            &'a self,
            _: &'a str,
            _: &'a OperationsFragment,
            _: Option<&'a str>,
        ) -> FuturKit<'a, ResultatApplication> {
            let appel = self
                .applications
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                Ok(match appel {
                    0 | 1 => ResultatApplication {
                        plan: PlanAffiche::default(),
                        succes: true,
                        message: "application réussie".into(),
                    },
                    2 => ResultatApplication {
                        plan: PlanAffiche::default(),
                        succes: false,
                        message: "/interfaces/interface[name=Ethernet1]/config/mtu refusé".into(),
                    },
                    _ => ResultatApplication {
                        plan: PlanAffiche::default(),
                        succes: false,
                        message: "retour à vide refusé".into(),
                    },
                })
            })
        }
        fn lire_config<'a>(&'a self, _: &'a str) -> FuturKit<'a, Value> {
            Box::pin(async { Ok(Value::Null) })
        }
        fn verifier_synchro<'a>(&'a self, _: &'a str) -> FuturKit<'a, EtatSynchro> {
            Box::pin(async { Ok(EtatSynchro::EnSynchro) })
        }
        fn disponible<'a>(&'a self) -> FuturKit<'a, bool> {
            Box::pin(async { Ok(true) })
        }
    }

    impl SondeEquipement for SondeInerte {
        fn nature(&self) -> NatureCible {
            self.nature
        }
        fn capacites<'a>(&'a self) -> FuturKit<'a, CapacitesObservees> {
            erreur_inerte()
        }
        fn lire<'a>(&'a self, _: &'a [String]) -> FuturKit<'a, Value> {
            erreur_inerte()
        }
        fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve> {
            erreur_inerte()
        }
        fn lire_avec_defauts<'a>(&'a self, _: &'a str) -> FuturKit<'a, Value> {
            erreur_inerte()
        }
        fn commit_confirme<'a>(&'a self, _: u32) -> FuturKit<'a, ResultatCommitConfirme> {
            Box::pin(async {
                Err(ErreurTestkit::Protocole {
                    raison: "restauration NETCONF impossible".into(),
                })
            })
        }
        fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>> {
            erreur_inerte()
        }
        fn modifier_hors_bande<'a>(&'a self, _: &'a str, _: &'a Value) -> FuturKit<'a, ()> {
            erreur_inerte()
        }
        fn rendre_muet<'a>(&'a self, _: bool) -> FuturKit<'a, ()> {
            erreur_inerte()
        }
    }

    impl SondeEquipement for SondeFragmentKit08 {
        fn nature(&self) -> NatureCible {
            NatureCible::ImageConstructeur
        }
        fn capacites<'a>(&'a self) -> FuturKit<'a, CapacitesObservees> {
            Box::pin(async {
                Ok(CapacitesObservees {
                    capacites: Vec::new(),
                    modes_defauts: Vec::new(),
                })
            })
        }
        fn lire<'a>(&'a self, _: &'a [String]) -> FuturKit<'a, Value> {
            let lecture = self
                .lectures
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                let mtu = if lecture == 1 { 9000 } else { 1500 };
                Ok(
                    serde_json::json!({"interfaces":{"interface":[{"name":"Ethernet1","config":{"mtu":mtu}}]}}),
                )
            })
        }
        fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve> {
            erreur_inerte()
        }
        fn lire_avec_defauts<'a>(&'a self, _: &'a str) -> FuturKit<'a, Value> {
            erreur_inerte()
        }
        fn commit_confirme<'a>(&'a self, _: u32) -> FuturKit<'a, ResultatCommitConfirme> {
            erreur_inerte()
        }
        fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>> {
            Box::pin(async { Ok(None) })
        }
        fn modifier_hors_bande<'a>(&'a self, _: &'a str, _: &'a Value) -> FuturKit<'a, ()> {
            erreur_inerte()
        }
        fn rendre_muet<'a>(&'a self, _: bool) -> FuturKit<'a, ()> {
            erreur_inerte()
        }
    }

    struct SondeWithDefaults {
        rendu_trim: Value,
    }

    impl SondeEquipement for SondeWithDefaults {
        fn nature(&self) -> NatureCible {
            NatureCible::ImageConstructeur
        }
        fn capacites<'a>(&'a self) -> FuturKit<'a, CapacitesObservees> {
            Box::pin(async {
                Ok(CapacitesObservees {
                    capacites: Vec::new(),
                    modes_defauts: vec!["trim".into(), "report-all".into()],
                })
            })
        }
        fn lire<'a>(&'a self, _: &'a [String]) -> FuturKit<'a, Value> {
            erreur_inerte()
        }
        fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve> {
            erreur_inerte()
        }
        fn lire_avec_defauts<'a>(&'a self, mode: &'a str) -> FuturKit<'a, Value> {
            Box::pin(async move {
                Ok(if mode == "trim" {
                    self.rendu_trim.clone()
                } else {
                    serde_json::json!({"system":{"config":{"hostname":"edge"},"state":{"uptime":1}}})
                })
            })
        }
        fn commit_confirme<'a>(&'a self, _: u32) -> FuturKit<'a, ResultatCommitConfirme> {
            erreur_inerte()
        }
        fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>> {
            erreur_inerte()
        }
        fn modifier_hors_bande<'a>(&'a self, _: &'a str, _: &'a Value) -> FuturKit<'a, ()> {
            erreur_inerte()
        }
        fn rendre_muet<'a>(&'a self, _: bool) -> FuturKit<'a, ()> {
            erreur_inerte()
        }
    }

    #[tokio::test]
    async fn kit11_valide_et_refuse_selon_le_rendu_trim_reel() {
        let dossier = std::env::temp_dir().join(format!(
            "kit11-modes-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dossier).expect("dossier temporaire");
        let nom = dossier.file_name().and_then(|x| x.to_str()).expect("nom");
        std::fs::write(
            dossier.join("profil.yaml"),
            format!(
                "nom: {nom}\nmarque: test\ntransport: {{ type: netconf }}\nmode_defauts: trim\n"
            ),
        )
        .expect("profil");
        let cible = CibleVerification::ImageConstructeur {
            image: "image-test".into(),
            acces: AccesEquipement::nouveau("edge", TransportCible::Netconf, "127.0.0.1:830"),
        };
        let mut options = OptionsAudit::par_defaut();
        options.controles = Some(vec![ControleKit::Kit11]);
        let trim = serde_json::json!({"system":{"config":{"hostname":"edge"}}});
        let conforme = auditer(
            &CheminProfil::nouveau(&dossier),
            &cible,
            &SondeWithDefaults {
                rendu_trim: trim.clone(),
            },
            &ServeurInerte,
            &options,
        )
        .await
        .expect("audit KIT-11 conforme");
        assert_eq!(conforme.controles()[0].verdict, Verdict::Reussi);
        let invalide = auditer(
            &CheminProfil::nouveau(&dossier),
            &cible,
            &SondeWithDefaults {
                rendu_trim: serde_json::json!({"system":{"config":{"hostname":"edge"},"state":{"uptime":1}}}),
            },
            &ServeurInerte,
            &options,
        )
        .await
        .expect("audit KIT-11 invalide");
        assert_eq!(invalide.controles()[0].verdict, Verdict::Echoue);
        std::fs::remove_dir_all(dossier).expect("nettoyage");
    }

    #[tokio::test]
    async fn retour_a_vide_est_applique_apres_un_echec_de_comparaison() {
        let serveur = ServeurRetour {
            applications: std::sync::atomic::AtomicUsize::new(0),
        };
        let retour = OperationsFragment {
            suppressions: vec!["/interfaces/interface[name=Ethernet1]".into()],
            ..OperationsFragment::default()
        };
        let diagnostic = nettoyer_apres_echec(
            &serveur,
            "routeur-test",
            Some(&retour),
            Some("openconfig"),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(diagnostic, None);
        assert_eq!(
            serveur
                .applications
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn kit09_rapporte_une_erreur_de_restauration_dans_le_verdict() {
        const VARIABLE: &str = "NOS_TESTKIT_KIT09_RESTAURATION_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let sortie = std::process::Command::new(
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
                sortie.status.success(),
                "test enfant NETCONF échoué: {}",
                String::from_utf8_lossy(&sortie.stderr)
            );
            return;
        }
        use crate::sim_comportements::{Declencheur, Effet, Panne, Repetition};
        use crate::sim_netconf::{Authentification, ConfigSimulateur, ModuleYang, Simulateur};
        use crate::sim_store::{NoeudXml, TagErreur};

        let mut config = ConfigSimulateur::nouvelle_j2(
            "kit09-restauration-erreur",
            Authentification::MotDePasse {
                utilisateur: "testeur".into(),
                mot_de_passe: "mot-de-passe-test".into(),
            },
        )
        .avec_commit_confirme(crate::sim_netconf::VersionCommitConfirme::V1_0);
        config.ignorer_minuteur = true;
        config.comportements.pannes.push(Panne {
            // Le chemin réseau envoie huit RPC avant l'edit-config de restauration.
            declencheur: Declencheur::ApresMessages(8),
            effet: Effet::ErreurRpc {
                tag: TagErreur::OperationFailed,
                message: "édition de restauration refusée".into(),
            },
            repetition: Repetition::UneFois,
        });
        config.modules.push(ModuleYang {
            nom: "ietf-system".into(),
            revision: "2014-08-06".into(),
            espace_noms: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            texte: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initiale = Some(std::sync::Arc::new(
            NoeudXml::analyser(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration hostname"),
        ));
        let sim = Simulateur::demarrer(config)
            .await
            .expect("simulateur NETCONF");
        let mut acces = AccesEquipement::nouveau(
            "fixture",
            TransportCible::Netconf,
            &sim.adresse().to_string(),
        );
        acces.utilisateur = Some("testeur".into());
        acces.variable_mot_de_passe = Some(VARIABLE.into());
        acces.empreinte_cle_hote = Some(sim.empreinte_cle_hote());
        let dossier = std::env::temp_dir().join(format!(
            "kit09-restauration-erreur-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dossier).expect("dossier profil");
        let nom_profil = dossier
            .file_name()
            .and_then(|x| x.to_str())
            .expect("nom dossier");
        std::fs::write(
            dossier.join("profil.yaml"),
            format!("nom: {nom_profil}\nmarque: test\ntransport: {{ type: netconf }}\nstrategie_ecriture:\n  type: candidate-commit\n  commit_confirme:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n"),
        )
        .expect("profil KIT-09");
        let profil = CheminProfil::nouveau(&dossier);
        let vu = ProfilVu::lire(&profil).expect("profil lu");
        let sonde = SondeNetconf::nouvelle_pour_profil(
            acces,
            NatureCible::ImageConstructeur,
            None,
            &profil,
        )
        .expect("sonde NETCONF");
        let cible = CibleVerification::ImageConstructeur {
            image: "fixture".into(),
            acces: sonde.acces().clone(),
        };
        let resultat = executer_controle(
            ControleKit::Kit09,
            &profil,
            &vu,
            &cible,
            &sonde,
            &ServeurInerte,
            &OptionsAudit::par_defaut(),
        )
        .await
        .expect("contrôle KIT-09");
        assert_eq!(resultat.verdict, Verdict::Echoue);
        assert!(
            resultat
                .diagnostic
                .contains("edit-config NETCONF impossible")
        );
        assert!(resultat.diagnostic.contains("cancel-commit refusé"));
        sim.arreter().await;
        std::fs::remove_dir_all(dossier).expect("nettoyage");
    }

    #[tokio::test]
    async fn kit06_07_08_simulateur_sans_attendu_ne_reussissent_pas_sans_preuve() {
        let dossier = std::env::temp_dir().join(format!(
            "kit-sans-attendu-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(dossier.join("fragments")).expect("dossier profil");
        std::fs::write(
            dossier.join("profil.yaml"),
            format!(
                "nom: {}\nmarque: test\ntransport: {{ type: gnmi, encodage: json_ietf, chemins_lecture: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, depart: [openconfig-interfaces] }}\nstrategie_ecriture: {{ type: set-gnmi }}\nkit_conformite: {{ fragments: [fragments/test.yaml] }}\n",
                dossier.file_name().and_then(|x| x.to_str()).expect("nom dossier")
            ),
        )
        .expect("profil fixture");
        std::fs::write(
            dossier.join("fragments/test.yaml"),
            "format: 1\nnom: test\nappliquer:\n  mises_a_jour:\n    - chemin: /interfaces/interface[name=Ethernet1]/config/mtu\n      valeur: 9000\nretour_a_vide:\n  suppressions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalide:\n  mises_a_jour:\n    - chemin: /interfaces/interface[name=Ethernet1]/config/mtu\n      valeur: faux\n",
        )
        .expect("fragment fixture");
        let profil = CheminProfil::nouveau(&dossier);
        let cible = CibleVerification::SimulateurTestkit(AccesEquipement::nouveau(
            "sim",
            TransportCible::Gnmi,
            "127.0.0.1:9339",
        ));
        for controle in [ControleKit::Kit06, ControleKit::Kit07, ControleKit::Kit08] {
            let mut options = OptionsAudit::par_defaut();
            options.controles = Some(vec![controle]);
            let rapport = auditer(
                &profil,
                &cible,
                &SondeInerte {
                    nature: NatureCible::SimulateurTestkit,
                },
                &ServeurInerte,
                &options,
            )
            .await
            .expect("audit simulé");
            assert_ne!(rapport.controles()[0].verdict, Verdict::Reussi);
        }
        std::fs::remove_dir_all(dossier).expect("nettoyage");
    }

    #[tokio::test]
    async fn restauration_hostname_continue_apres_refus_cancel_commit() {
        const VARIABLE: &str = "NOS_TESTKIT_CANCEL_REFUSE_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let sortie = std::process::Command::new(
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
                sortie.status.success(),
                "test enfant NETCONF échoué: {}",
                String::from_utf8_lossy(&sortie.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentification, ConfigSimulateur, ModuleYang, Simulateur};
        use crate::sim_store::NoeudXml;

        let mut config = ConfigSimulateur::nouvelle_j2(
            "cancel-refuse-restauration",
            Authentification::MotDePasse {
                utilisateur: "testeur".into(),
                mot_de_passe: "mot-de-passe-test".into(),
            },
        )
        .avec_commit_confirme(crate::sim_netconf::VersionCommitConfirme::V1_0);
        config.modules.push(ModuleYang {
            nom: "ietf-system".into(),
            revision: "2014-08-06".into(),
            espace_noms: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            texte: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initiale = Some(std::sync::Arc::new(
            NoeudXml::analyser(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration hostname"),
        ));
        let sim = Simulateur::demarrer(config)
            .await
            .expect("simulateur NETCONF");
        let mut acces = AccesEquipement::nouveau(
            "fixture",
            TransportCible::Netconf,
            &sim.adresse().to_string(),
        );
        acces.utilisateur = Some("testeur".into());
        acces.variable_mot_de_passe = Some(VARIABLE.into());
        acces.empreinte_cle_hote = Some(sim.empreinte_cle_hote());
        let mut session = connecter_netconf(&acces).await.expect("session NETCONF");
        let avant = session
            .get_config(crate::sim_store::Datastore::Running, None)
            .await
            .expect("lecture initiale");
        assert!(avant.ok);
        let copie = session
            .copy_config(crate::sim_store::Datastore::Candidate, "<running/>")
            .await
            .expect("copie candidate");
        assert!(copie.ok);
        let probe = rpc_edit_config_feuille(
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
        let diagnostic = restaurer_hostname(
            &mut session,
            "/system/config/hostname",
            "router-original",
            "urn:ietf:params:xml:ns:yang:ietf-system",
        )
        .await
        .expect("restauration malgré le refus cancel-commit");
        assert_eq!(diagnostic, "cancel-commit refusé");
        let apres = session
            .get_config(crate::sim_store::Datastore::Running, None)
            .await
            .expect("lecture après restauration");
        assert_eq!(
            valeur_chemin(
                &donnees_reponse_netconf(&apres).expect("configuration relue"),
                "/system/config/hostname"
            ),
            Some(&Value::String("router-original".into()))
        );
        let _ = session.close_session().await;
        sim.arreter().await;
    }

    #[tokio::test]
    async fn kit07_08_simulateur_sans_attendu_echouent_pour_absence_attendu_serveur_repondant() {
        let dossier = std::env::temp_dir().join(format!(
            "kit-sans-attendu-repondant-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(dossier.join("fragments")).expect("dossier profil");
        std::fs::write(
            dossier.join("profil.yaml"),
            format!(
                "nom: {}\nmarque: test\ntransport: {{ type: gnmi, encodage: json_ietf, chemins_lecture: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, depart: [openconfig-interfaces] }}\nstrategie_ecriture: {{ type: set-gnmi }}\nkit_conformite: {{ fragments: [fragments/test.yaml] }}\n",
                dossier.file_name().and_then(|x| x.to_str()).expect("nom dossier")
            ),
        )
        .expect("profil fixture");
        std::fs::write(
            dossier.join("fragments/test.yaml"),
            "format: 1\nnom: test\nappliquer:\n  mises_a_jour:\n    - chemin: /interfaces/interface[name=Ethernet1]/config/mtu\n      valeur: 9000\nretour_a_vide:\n  suppressions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalide:\n  mises_a_jour:\n    - chemin: /interfaces/interface[name=Ethernet1]/config/mtu\n      valeur: faux\n",
        )
        .expect("fragment sans attendu");
        let profil = CheminProfil::nouveau(&dossier);
        parse_fragment(
            &std::fs::read_to_string(dossier.join("fragments/test.yaml")).expect("fragment"),
            "fragments/test.yaml",
        )
        .expect("fragment valide");
        ProfilVu::lire(&profil).expect("profil fixture valide");
        let cible = CibleVerification::SimulateurTestkit(AccesEquipement::nouveau(
            "sim",
            TransportCible::Gnmi,
            "127.0.0.1:9339",
        ));
        let serveur = ServeurRepondant {
            plans: std::sync::atomic::AtomicUsize::new(0),
            applications: std::sync::atomic::AtomicUsize::new(0),
        };
        for controle in [ControleKit::Kit07, ControleKit::Kit08] {
            let mut options = OptionsAudit::par_defaut();
            options.controles = Some(vec![controle]);
            let rapport = auditer(
                &profil,
                &cible,
                &SondeInerte {
                    nature: NatureCible::SimulateurTestkit,
                },
                &serveur,
                &options,
            )
            .await
            .expect("audit simulé");
            let resultat = &rapport.controles()[0];
            assert_eq!(resultat.verdict, Verdict::Echoue);
            assert!(
                resultat
                    .diagnostic
                    .contains(&format!("{} : fragment sans attendu", controle.code())),
                "diagnostic inattendu pour {}: {}",
                controle.code(),
                resultat.diagnostic
            );
        }
        assert_eq!(serveur.plans.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            serveur
                .applications
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        std::fs::remove_dir_all(dossier).expect("nettoyage");
    }

    #[tokio::test]
    async fn kit08_echoue_si_nettoyage_final_retour_a_vide_refuse() {
        let dossier = std::env::temp_dir().join(format!(
            "kit08-nettoyage-refuse-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(dossier.join("fragments")).expect("dossier profil");
        let nom = dossier
            .file_name()
            .and_then(|x| x.to_str())
            .expect("nom dossier");
        std::fs::write(
            dossier.join("profil.yaml"),
            format!(
                "nom: {nom}\nmarque: test\ntransport: {{ type: gnmi, encodage: json_ietf, chemins_lecture: [/interfaces] }}\nmodules: {{ source: capacites-gnmi, depart: [openconfig-interfaces] }}\nstrategie_ecriture: {{ type: set-gnmi }}\nkit_conformite: {{ fragments: [fragments/test.yaml] }}\n"
            ),
        )
        .expect("profil fixture");
        std::fs::write(
            dossier.join("fragments/test.yaml"),
            "format: 1\nnom: test\nappliquer:\n  mises_a_jour:\n    - chemin: /interfaces/interface[name=Ethernet1]/config/mtu\n      valeur: 9000\nattendu:\n  - chemin: /interfaces/interface[name=Ethernet1]/config/mtu\n    valeur: 9000\nretour_a_vide:\n  suppressions: [\"/interfaces/interface[name=Ethernet1]\"]\ninvalide:\n  mises_a_jour:\n    - chemin: /interfaces/interface[name=Ethernet1]/config/mtu\n      valeur: faux\n",
        )
        .expect("fragment KIT-08");
        let profil = CheminProfil::nouveau(&dossier);
        let cible = CibleVerification::ImageConstructeur {
            image: "fixture".into(),
            acces: AccesEquipement::nouveau("sim", TransportCible::Gnmi, "127.0.0.1:9339"),
        };
        let mut options = OptionsAudit::par_defaut();
        options.controles = Some(vec![ControleKit::Kit08]);
        let rapport = auditer(
            &profil,
            &cible,
            &SondeFragmentKit08 {
                lectures: std::sync::atomic::AtomicUsize::new(0),
            },
            &ServeurNettoyageKit08 {
                applications: std::sync::atomic::AtomicUsize::new(0),
            },
            &options,
        )
        .await
        .expect("audit KIT-08");
        let resultat = &rapport.controles()[0];
        assert_eq!(resultat.verdict, Verdict::Echoue);
        assert!(
            resultat
                .diagnostic
                .contains("retour à vide KIT-08 impossible"),
            "diagnostic inattendu: {}",
            resultat.diagnostic
        );
        assert!(resultat.diagnostic.contains("retour à vide refusé"));
        std::fs::remove_dir_all(dossier).expect("nettoyage");
    }

    #[test]
    fn profil_rejette_nom_different_du_dossier() {
        let dossier = std::env::temp_dir().join(format!(
            "profil-conformite-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&dossier).expect("dossier fixture");
        fs::write(dossier.join("profil.yaml"), "nom: nokia-sros\nmarque: nokia\ntransport: { type: gnmi, encodage: json_ietf, chemins_lecture: [/interfaces] }\n").expect("profil fixture");
        let result = ProfilVu::lire(&CheminProfil::nouveau(&dossier));
        assert!(matches!(result, Err(ErreurTestkit::Profil { .. })));
        fs::remove_dir_all(dossier).expect("nettoyage fixture");
    }

    #[test]
    fn les_niveaux_sont_stables() {
        assert_eq!(
            NiveauSupport::depuis_texte("simulateur"),
            Some(NiveauSupport::Simulateur)
        );
        assert_eq!(ControleKit::tous().len(), 14);
    }

    #[test]
    fn chemin_local_accepte_les_cles_echappees_et_refuse_les_segments_vides() {
        let c = analyser_chemin_local("openconfig:/interfaces/interface[name=Ethernet\\]1]/config")
            .expect("chemin de fixture valide");
        assert_eq!(c.origine.as_deref(), Some("openconfig"));
        assert_eq!(c.elements.len(), 3);
        assert!(analyser_chemin_local("/interfaces//config").is_err());
    }

    #[test]
    fn le_masquage_traite_cles_et_valeurs_connues() {
        let secret = SecretGnmi::nouveau("mot-passe-test-6");
        let text = masquer_secrets("api_key=abc\npassword=visible mot-passe-test-6", &[secret]);
        assert!(!text.contains("abc"));
        assert!(!text.contains("visible"));
        assert!(!text.contains("mot-passe-test-6"));
    }

    #[test]
    fn le_masquage_couvre_aussi_les_mots_de_passe_courts_connus() {
        assert_eq!(masquer_secrets("password=abc", &[]), "password=***");
    }

    #[test]
    fn chemin_et_namespace_hostname_viennent_du_profil() {
        let dossier = std::env::temp_dir().join(format!(
            "hostname-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dossier).expect("dossier profil");
        std::fs::write(
            dossier.join("profil.yaml"),
            "nom: hostname-profil\nmarque: test\ntransport: { type: netconf }\nstrategie_ecriture:\n  type: candidate-commit\n  commit_confirme:\n    chemin_hostname: /constructeur/systeme/config/hostname\n    namespace_hostname: urn:vendor:test\n",
        )
        .expect("profil fixture");
        let profil = CheminProfil::nouveau(&dossier);
        let (chemin, namespace) = configuration_hostname_profil(&profil)
            .expect("profil lu")
            .expect("hostname déclaré");
        assert_eq!(chemin, "/constructeur/systeme/config/hostname");
        assert_eq!(namespace, "urn:vendor:test");
        assert!(
            rpc_edit_config_feuille(&chemin, "edge-1", &namespace)
                .contains("<constructeur xmlns=\"urn:vendor:test\"")
        );
        std::fs::remove_dir_all(dossier).expect("nettoyage");
    }

    #[test]
    fn kit09_ne_valide_pas_un_commit_accepte_sans_effet() {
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

    fn rapport_avec_nature_et_echec(nature: NatureCible, echec: bool) -> RapportConformite {
        let controles = ControleKit::tous()
            .into_iter()
            .map(|controle| ResultatControle {
                controle,
                verdict: if echec && controle == ControleKit::Kit01 {
                    Verdict::Echoue
                } else {
                    Verdict::Reussi
                },
                raison_non_applicable: None,
                niveau_preuve: None,
                duree_ms: 1,
                diagnostic: "test".into(),
                preuves: Vec::new(),
            })
            .collect();
        RapportConformite::construire(EntreeRapport {
            horodatage: "2026-11-13T09:00:00Z".into(),
            profil: IdentiteProfil {
                nom: "fixture".into(),
                chemin: "profils/fixture".into(),
                empreinte_sha256: "a".repeat(64),
            },
            cible: ResumeCible {
                nature,
                transport: TransportCible::Gnmi,
                adresse: "127.0.0.1:9339".into(),
                reference: Some("image:1".into()),
            },
            controles,
            niveau_declare: None,
            mesures: MesuresInformatives::default(),
            partiel: false,
        })
        .expect("rapport de test valide")
    }

    #[test]
    fn registre_conserve_certifie_uniquement_si_niveau_atteint_le_permet() {
        for (echec, niveau_attendu, signature_attendue) in
            [(false, "certifie", true), (true, "communautaire", false)]
        {
            let dossier = std::env::temp_dir().join(format!(
                "registre-niveau-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("horloge")
                    .as_nanos(),
                echec
            ));
            std::fs::create_dir_all(&dossier).expect("dossier temporaire");
            let chemin = dossier.join("registre.yaml");
            std::fs::write(
                &chemin,
                format!(
                    "version_format: 1\nprofils:\n  fixture:\n    niveau: certifie\n    empreinte_profil: {}\n    signature_humaine: {{ signataire: humain, empreinte_profil: {} }}\n",
                    "a".repeat(64),
                    "a".repeat(64)
                ),
            )
            .expect("registre initial");
            let rapport = rapport_avec_nature_et_echec(NatureCible::ImageConstructeur, echec);
            mettre_a_jour_registre(&chemin, &rapport).expect("mise à jour du registre");
            let registre: Value =
                yaml_serde::from_str(&std::fs::read_to_string(&chemin).expect("registre relu"))
                    .expect("YAML valide");
            let entree = &registre["profils"]["fixture"];
            assert_eq!(entree["niveau"], niveau_attendu);
            assert_eq!(
                entree.get("signature_humaine").is_some(),
                signature_attendue
            );
            std::fs::remove_dir_all(dossier).expect("nettoyage");
        }
    }

    #[test]
    fn proposition_apres_changement_empreinte_ne_garde_pas_certifie_sans_signature() {
        let dossier = std::env::temp_dir().join(format!(
            "registre-proposition-sans-signature-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dossier).expect("dossier temporaire");
        let chemin = dossier.join("registre.yaml");
        std::fs::write(
            &chemin,
            format!(
                "version_format: 1\nprofils:\n  fixture:\n    niveau: certifie\n    empreinte_profil: {}\n    signature_humaine: {{ signataire: humain, empreinte_profil: {} }}\n",
                "b".repeat(64), "b".repeat(64)
            ),
        )
        .expect("registre signé initial");
        let rapport = rapport_avec_nature_et_echec(NatureCible::MaterielReel, false);
        mettre_a_jour_registre(&chemin, &rapport).expect("proposition mise à jour");
        let registre: Value =
            yaml_serde::from_str(&std::fs::read_to_string(&chemin).expect("registre relu"))
                .expect("YAML valide");
        let entree = &registre["profils"]["fixture"];
        assert_eq!(entree["niveau"], "communautaire");
        assert!(entree.get("signature_humaine").is_none());
        assert_eq!(entree["proposition"]["niveau"], "certifie");
        std::fs::remove_dir_all(dossier).expect("nettoyage");
    }

    #[test]
    fn empreinte_de_proposition_est_recalculee_depuis_le_rapport_a_jour() {
        let dossier = std::env::temp_dir().join(format!(
            "registre-proposition-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dossier).expect("dossier temporaire");
        let chemin = dossier.join("registre.yaml");
        std::fs::write(&chemin, "version_format: 1\nprofils: {}\n").expect("registre vide");
        let rapport = rapport_avec_nature_et_echec(NatureCible::MaterielReel, false);
        mettre_a_jour_registre(&chemin, &rapport).expect("proposition inscrite");
        let registre: Value =
            yaml_serde::from_str(&std::fs::read_to_string(&chemin).expect("registre relu"))
                .expect("YAML valide");
        assert_eq!(
            registre["profils"]["fixture"]["proposition"]["rapport_sha256"],
            rapport.empreinte_proposee().expect("empreinte actuelle")
        );
        std::fs::remove_dir_all(dossier).expect("nettoyage");
    }

    #[test]
    fn rapport_json_recalcule_ses_niveaux() {
        let controles = ControleKit::tous()
            .into_iter()
            .map(|controle| ResultatControle {
                controle,
                verdict: Verdict::Reussi,
                raison_non_applicable: None,
                niveau_preuve: None,
                duree_ms: 1,
                diagnostic: "ok".into(),
                preuves: if controle == ControleKit::Kit01 {
                    vec![PreuveEchange {
                        sens: SensPreuve::Recu,
                        protocole: ProtocolePreuve::Gnmi,
                        resume: "preuve test".into(),
                        sha256: "b".repeat(64),
                    }]
                } else {
                    Vec::new()
                },
            })
            .collect();
        let rapport = RapportConformite::construire(EntreeRapport {
            horodatage: "2026-11-13T09:00:00Z".into(),
            profil: IdentiteProfil {
                nom: "fixture".into(),
                chemin: "profils/fixture".into(),
                empreinte_sha256: "a".repeat(64),
            },
            cible: ResumeCible {
                nature: NatureCible::ImageConstructeur,
                transport: TransportCible::Gnmi,
                adresse: "127.0.0.1:9339".into(),
                reference: Some("image:1".into()),
            },
            controles,
            niveau_declare: None,
            mesures: MesuresInformatives::default(),
            partiel: false,
        })
        .expect("rapport valide");
        let json = rapport.vers_json().expect("JSON du rapport");
        assert_eq!(RapportConformite::depuis_json(&json), Ok(rapport));
    }

    #[test]
    fn kit02_detecte_les_noms_de_champs_secrets_yaml_json_et_flux() {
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
                contient_champ_secret(&input.to_ascii_lowercase()),
                "champ non détecté: {input}"
            );
        }
    }

    #[tokio::test]
    async fn auditer_masque_un_secret_de_la_variable_environnement() {
        const MARQUEUR: &str = "NOS_TESTKIT_AUDIT_SECRET_ENFANT";
        const VARIABLE_SECRET: &str = "NOS_TESTKIT_AUDIT_SECRET";
        const VALEUR_SECRET: &str = "Secret-env-2026-long";
        if std::env::var_os(MARQUEUR).is_none() {
            let sortie = std::process::Command::new(
                std::env::current_exe().expect("binaire de test courant"),
            )
            .args([
                "--exact",
                "conformite::tests::auditer_masque_un_secret_de_la_variable_environnement",
                "--nocapture",
            ])
            .env(MARQUEUR, "1")
            .env(VARIABLE_SECRET, VALEUR_SECRET)
            .output()
            .expect("lancer le sous-processus de test isolé");
            assert!(
                sortie.status.success(),
                "test enfant de masquage échoué: {}",
                String::from_utf8_lossy(&sortie.stderr)
            );
            return;
        }
        let dossier = std::env::temp_dir().join(format!(
            "nos-conformite-secret-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge monotone")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dossier).expect("dossier profil");
        let nom_profil = dossier
            .file_name()
            .and_then(|nom| nom.to_str())
            .expect("nom de dossier UTF-8");
        std::fs::write(
            dossier.join("profil.yaml"),
            format!("nom: {nom_profil}\nmarque: test\nmodele: test\nfamille: test\ntransport: {{ type: gnmi, encodage: json_ietf, chemins_lecture: [/interfaces] }}\n"),
        )
        .expect("profil minimal");
        std::fs::write(
            dossier.join("LISEZMOI.md"),
            format!("secret temporaire: {VALEUR_SECRET}"),
        )
        .expect("fichier contenant le secret d'environnement");
        let mut options = OptionsAudit::par_defaut();
        options.controles = Some(vec![ControleKit::Kit02]);
        let mut acces = AccesEquipement::nouveau("cible", TransportCible::Gnmi, "127.0.0.1:6030");
        acces.variable_mot_de_passe = Some(VARIABLE_SECRET.into());
        let cible = CibleVerification::ImageConstructeur {
            image: "image-test".into(),
            acces,
        };
        let rapport = auditer(
            &CheminProfil::nouveau(&dossier),
            &cible,
            &SondeInerte {
                nature: NatureCible::ImageConstructeur,
            },
            &ServeurInerte,
            &options,
        )
        .await
        .expect("audit partiel KIT-02");
        let kit02 = rapport
            .controles()
            .iter()
            .find(|c| c.controle == ControleKit::Kit02)
            .expect("résultat KIT-02");
        assert_eq!(kit02.verdict, Verdict::Echoue);
        assert!(!kit02.diagnostic.contains(VALEUR_SECRET));
        std::fs::remove_dir_all(dossier).expect("nettoyage profil");
    }

    #[tokio::test]
    async fn audit_image_refuse_les_fragments_sans_retour_ou_sans_attendu() {
        let dossier = std::env::temp_dir().join(format!(
            "nos-conformite-fragment-incomplet-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge monotone")
                .as_nanos()
        ));
        std::fs::create_dir_all(dossier.join("fragments")).expect("dossier fragments");
        let nom_profil = dossier
            .file_name()
            .and_then(|nom| nom.to_str())
            .expect("nom de dossier UTF-8");
        std::fs::write(
            dossier.join("profil.yaml"),
            format!(
                "nom: {nom_profil}\nmarque: test\nmodele: test\nfamille: test\ntransport: {{ type: gnmi, encodage: json_ietf, chemins_lecture: [/interfaces] }}\nfonctions_openconfig: [interfaces]\nkit_conformite: {{ fragments: [fragments/interface.yaml] }}\n"
            ),
        )
        .expect("profil nominal");
        let fragment_base = "format: 1\nnom: interface-test\norigine: openconfig\nappliquer:\n  mises_a_jour:\n    - chemin: /interfaces/interface[name=Ethernet1]/config\n      valeur: { name: Ethernet1, mtu: 9000 }\n";
        let fragment_avec_attendu = format!(
            "{fragment_base}attendu:\n  - chemin: /interfaces/interface[name=Ethernet1]/config/mtu\n    valeur: 9000\n"
        );
        let cible = CibleVerification::ImageConstructeur {
            image: "image-test".into(),
            acces: AccesEquipement::nouveau("cible", TransportCible::Gnmi, "127.0.0.1:6030"),
        };
        for controle in [
            ControleKit::Kit06,
            ControleKit::Kit07,
            ControleKit::Kit08,
            ControleKit::Kit13,
        ] {
            let chemin_fragment = dossier.join("fragments/interface.yaml");
            std::fs::write(&chemin_fragment, &fragment_avec_attendu).expect("fragment sans retour");
            let mut options = OptionsAudit::par_defaut();
            options.controles = Some(vec![controle]);
            let rapport = auditer(
                &CheminProfil::nouveau(&dossier),
                &cible,
                &SondeInerte {
                    nature: NatureCible::ImageConstructeur,
                },
                &ServeurInerte,
                &options,
            )
            .await
            .expect("audit fragment sans retour");
            let resultat = rapport.controles().first().expect("résultat du contrôle");
            assert_eq!(resultat.controle, controle);
            assert_eq!(
                resultat.verdict,
                Verdict::NonApplicable,
                "{controle:?}: {}",
                resultat.diagnostic
            );

            if controle != ControleKit::Kit13 {
                std::fs::write(&chemin_fragment, fragment_base).expect("fragment sans attendu");
                let rapport = auditer(
                    &CheminProfil::nouveau(&dossier),
                    &cible,
                    &SondeInerte {
                        nature: NatureCible::ImageConstructeur,
                    },
                    &ServeurInerte,
                    &options,
                )
                .await
                .expect("audit fragment sans attendu");
                let resultat = rapport.controles().first().expect("résultat du contrôle");
                assert_eq!(resultat.verdict, Verdict::Echoue, "{controle:?}");
            }
        }
        std::fs::remove_dir_all(dossier).expect("nettoyage profil");
    }

    #[tokio::test]
    async fn sonde_gnmi_externe_interroge_le_simulateur_reel() {
        use crate::sim_gnmi::{
            ConfigSimulateurGnmi, FixtureTls, OptionsFixtureTls, SimulateurGnmi,
        };

        let fixture =
            FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS générée");
        let config = ConfigSimulateurGnmi::nouvelle("sonde-conformite", fixture.identite_serveur());
        let sim = SimulateurGnmi::demarrer(config)
            .await
            .expect("simulateur gNMI");
        let mut acces = AccesEquipement::nouveau(
            "sonde-conformite",
            TransportCible::Gnmi,
            &sim.adresse().to_string(),
        );
        acces.verification_tls = Some(VerificationTlsControle::Empreinte(
            sim.empreinte_certificat(),
        ));
        let sonde = SondeGnmi::externe(acces, NatureCible::ImageConstructeur, None)
            .expect("sonde gNMI externe");
        let caps = sonde.capacites().await.expect("Capabilities gNMI");
        assert!(caps.capacites.iter().any(|c| c == "encodage:JSON_IETF"));
        sim.arreter().await;
    }

    #[tokio::test]
    async fn sonde_netconf_interroge_le_simulateur_reel() {
        const ENFANT: &str = "NOS_TESTKIT_SONDE_NETCONF_ENFANT";
        if std::env::var_os(ENFANT).is_none() {
            let sortie = std::process::Command::new(
                std::env::current_exe().expect("binaire de test courant"),
            )
            .args([
                "--exact",
                "conformite::tests::sonde_netconf_interroge_le_simulateur_reel",
                "--nocapture",
            ])
            .env(ENFANT, "1")
            .env("NOS_TESTKIT_SONDE_NETCONF_MDP", "mot-de-passe-test")
            .output()
            .expect("lancer le sous-processus de test isolé");
            assert!(
                sortie.status.success(),
                "test enfant NETCONF échoué: {}",
                String::from_utf8_lossy(&sortie.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentification, ConfigSimulateur, ModuleYang, Simulateur};
        use crate::sim_store::NoeudXml;

        let mut config = ConfigSimulateur::nouvelle_j2(
            "sonde-conformite-netconf",
            Authentification::MotDePasse {
                utilisateur: "testeur".into(),
                mot_de_passe: "mot-de-passe-test".into(),
            },
        );
        config.modules.push(ModuleYang {
            nom: "ietf-system".into(),
            revision: "2014-08-06".into(),
            espace_noms: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            texte: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initiale = Some(std::sync::Arc::new(
            NoeudXml::analyser(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>test-router</hostname></config></system></data>",
            )
            .expect("configuration avec hostname"),
        ));
        let sim = Simulateur::demarrer(config)
            .await
            .expect("simulateur NETCONF");
        let mut acces = AccesEquipement::nouveau(
            "sonde-conformite-netconf",
            TransportCible::Netconf,
            &sim.adresse().to_string(),
        );
        acces.utilisateur = Some("testeur".into());
        acces.variable_mot_de_passe = Some("NOS_TESTKIT_SONDE_NETCONF_MDP".into());
        acces.empreinte_cle_hote = Some(sim.empreinte_cle_hote());
        let dossier_profil = std::env::temp_dir().join(format!(
            "sonde-netconf-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dossier_profil).expect("dossier profil");
        std::fs::write(
            dossier_profil.join("profil.yaml"),
            "nom: sonde-netconf-profil\nmarque: test\ntransport: { type: netconf }\nstrategie_ecriture:\n  type: candidate-commit\n  commit_confirme:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n",
        )
        .expect("profil KIT-09");
        let chemin_profil = CheminProfil::nouveau(&dossier_profil);
        let sonde = SondeNetconf::nouvelle_pour_profil(
            acces,
            NatureCible::ImageConstructeur,
            None,
            &chemin_profil,
        )
        .expect("sonde NETCONF externe");
        let caps = sonde.capacites().await.expect("hello NETCONF");
        assert!(
            caps.capacites
                .iter()
                .any(|c| c.contains(":confirmed-commit:1.1"))
        );
        let lue = sonde.lire(&[]).await.expect("lecture gNMI de contrôle");
        assert_eq!(
            lue.pointer("/system/config/hostname"),
            Some(&serde_json::json!("test-router"))
        );
        let commit = sonde
            .commit_confirme(1)
            .await
            .expect("sonde du commit confirmé");
        assert!(commit.annonce && commit.defait_seul, "{commit:?}");
        sim.arreter().await;
        std::fs::remove_dir_all(dossier_profil).expect("nettoyage profil");
    }

    #[tokio::test]
    async fn kit09_recrit_hostname_initial_si_le_commit_confirme_ne_revertit_pas() {
        const VARIABLE: &str = "NOS_TESTKIT_RESTAURATION_MDP";
        if std::env::var_os(VARIABLE).is_none() {
            let sortie = std::process::Command::new(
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
                sortie.status.success(),
                "test enfant NETCONF échoué: {}",
                String::from_utf8_lossy(&sortie.stderr)
            );
            return;
        }
        use crate::sim_netconf::{Authentification, ConfigSimulateur, ModuleYang, Simulateur};
        use crate::sim_store::NoeudXml;

        let mut config = ConfigSimulateur::nouvelle_j2(
            "hostname-restauration",
            Authentification::MotDePasse {
                utilisateur: "testeur".into(),
                mot_de_passe: "mot-de-passe-test".into(),
            },
        );
        config.ignorer_minuteur = true;
        config.modules.push(ModuleYang {
            nom: "ietf-system".into(),
            revision: "2014-08-06".into(),
            espace_noms: "urn:ietf:params:xml:ns:yang:ietf-system".into(),
            texte: "module ietf-system { namespace \"urn:ietf:params:xml:ns:yang:ietf-system\"; prefix sys; }".into(),
        });
        config.config_initiale = Some(std::sync::Arc::new(
            NoeudXml::analyser(
                "<data xmlns=\"urn:ietf:params:netconf:base:1.0\"><system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><config><hostname>router-original</hostname></config></system></data>",
            )
            .expect("configuration avec hostname"),
        ));
        let sim = Simulateur::demarrer(config)
            .await
            .expect("simulateur NETCONF");
        let mut acces = AccesEquipement::nouveau(
            "hostname-restauration",
            TransportCible::Netconf,
            &sim.adresse().to_string(),
        );
        acces.utilisateur = Some("testeur".into());
        acces.empreinte_cle_hote = Some(sim.empreinte_cle_hote());
        acces.variable_mot_de_passe = Some("NOS_TESTKIT_RESTAURATION_MDP".into());
        let dossier = std::env::temp_dir().join(format!(
            "hostname-restauration-profil-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dossier).expect("dossier profil");
        let nom_profil = dossier
            .file_name()
            .and_then(|x| x.to_str())
            .expect("nom dossier");
        std::fs::write(
            dossier.join("profil.yaml"),
            format!("nom: {nom_profil}\nmarque: test\ntransport: {{ type: netconf }}\nstrategie_ecriture:\n  type: candidate-commit\n  commit_confirme:\n    chemin_hostname: /system/config/hostname\n    namespace_hostname: urn:ietf:params:xml:ns:yang:ietf-system\n"),
        )
        .expect("profil KIT-09");
        let profil = CheminProfil::nouveau(&dossier);
        let sonde = SondeNetconf::nouvelle_pour_profil(
            acces,
            NatureCible::ImageConstructeur,
            None,
            &profil,
        )
        .expect("sonde NETCONF");
        let vu = ProfilVu::lire(&profil).expect("profil lu");
        let cible = CibleVerification::ImageConstructeur {
            image: "fixture".into(),
            acces: sonde.acces().clone(),
        };
        let resultat = executer_controle(
            ControleKit::Kit09,
            &profil,
            &vu,
            &cible,
            &sonde,
            &ServeurInerte,
            &OptionsAudit::par_defaut(),
        )
        .await
        .expect("contrôle après commit confirmé");
        assert_eq!(resultat.verdict, Verdict::Echoue);
        assert!(resultat.diagnostic.contains("non défait par l'équipement"));
        assert!(resultat.diagnostic.contains("cancel-commit accepté"));
        let configuration = sonde.lire(&[]).await.expect("lecture après restauration");
        assert_eq!(
            valeur_chemin(&configuration, "/system/config/hostname"),
            Some(&Value::String("router-original".into()))
        );
        sim.arreter().await;
        std::fs::remove_dir_all(dossier).expect("nettoyage profil");
    }

    #[test]
    fn chemin_kit10_est_derive_du_fragment_et_relie_aux_donnees_lues() {
        let config = serde_json::json!({"interfaces":{"interface":[{"name":"Ethernet2","config":{"mtu":1500}}]}});
        let actual = chemin_present(&config, "/interfaces/interface[name=Ethernet1]/config/mtu");
        assert_eq!(
            actual.as_deref(),
            Some("/interfaces/interface[name=Ethernet2]/config/mtu")
        );
        assert_eq!(
            valeur_chemin(&config, actual.as_deref().unwrap_or_default()),
            Some(&serde_json::json!(1500))
        );
        let plat = serde_json::json!({"/interfaces/interface[name=Ethernet2]/config/mtu":1500});
        assert_eq!(
            valeur_chemin(&plat, "/interfaces/interface[name=Ethernet2]/config/mtu"),
            Some(&serde_json::json!(1500))
        );
    }

    #[test]
    fn conversion_netconf_preserve_les_valeurs_et_les_listes() {
        let feuille = |texte: &str| crate::sim_store::NoeudXml {
            espace_noms: None,
            nom: "name".into(),
            attributs: Vec::new(),
            enfants: Vec::new(),
            texte: Some(texte.into()),
        };
        let item = |texte: &str| crate::sim_store::NoeudXml {
            espace_noms: None,
            nom: "interface".into(),
            attributs: Vec::new(),
            enfants: vec![feuille(texte)],
            texte: None,
        };
        let root = crate::sim_store::NoeudXml {
            espace_noms: None,
            nom: "data".into(),
            attributs: Vec::new(),
            enfants: vec![item("eth0"), item("eth1")],
            texte: None,
        };
        assert_eq!(
            noeud_xml_en_json(&root),
            serde_json::json!({"interface":[{"name":"eth0"},{"name":"eth1"}]})
        );
        let mut scalaire = feuille("1500");
        scalaire.nom = "mtu".into();
        assert_eq!(noeud_xml_en_json(&scalaire), serde_json::json!(1500));
        scalaire.texte = Some("enabled".into());
        assert_eq!(noeud_xml_en_json(&scalaire), serde_json::json!("enabled"));
        scalaire.texte = None;
        assert_eq!(noeud_xml_en_json(&scalaire), Value::Null);
    }

    #[tokio::test]
    async fn sonde_netconf_refuse_chaque_operation_sans_identite_verifiee() {
        let access = AccesEquipement::nouveau("edge", TransportCible::Netconf, "127.0.0.1:830");
        let sonde = SondeNetconf::nouvelle(access, NatureCible::ImageConstructeur, None)
            .expect("sonde externe");
        assert!(sonde.capacites().await.is_err());
        assert!(sonde.lire(&[]).await.is_err());
        assert!(sonde.lire_schema().await.is_err());
        assert!(sonde.lire_avec_defauts("trim").await.is_err());
        assert!(sonde.commit_confirme(30).await.is_err());
        assert!(sonde.commit_confirme(0).await.is_err());
        assert!(
            sonde
                .modifier_hors_bande(
                    "/interfaces/interface[name=eth0]/mtu",
                    &serde_json::json!(1500)
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn relais_tcp_transmet_puis_bloque_et_reprend_sans_fermer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let serveur = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("serveur echo");
        let adresse_serveur = serveur.local_addr().expect("adresse serveur");
        let tache_serveur = tokio::spawn(async move {
            let Ok((mut flux, _)) = serveur.accept().await else {
                return;
            };
            let mut octets = [0u8; 32];
            while let Ok(n) = flux.read(&mut octets).await {
                if n == 0 || flux.write_all(&octets[..n]).await.is_err() {
                    break;
                }
            }
        });
        let relais = RelaisTcp::demarrer(adresse_serveur)
            .await
            .expect("relais démarré");
        let mut client = tokio::net::TcpStream::connect(relais.adresse())
            .await
            .expect("connexion relais");
        client.write_all(b"ping").await.expect("écriture initiale");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut buf))
            .await
            .expect("réponse initiale à temps")
            .expect("réponse initiale");
        assert_eq!(&buf, b"ping");
        relais.rendre_muet(true);
        client
            .write_all(b"drop")
            .await
            .expect("écriture pendant mutisme");
        assert!(
            tokio::time::timeout(Duration::from_millis(40), client.read_exact(&mut buf))
                .await
                .is_err()
        );
        relais.rendre_muet(false);
        client
            .write_all(b"pong")
            .await
            .expect("écriture après rétablissement");
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut buf))
            .await
            .expect("reprise à temps")
            .expect("réponse après reprise");
        assert_eq!(&buf, b"pong");
        relais.arreter().await;
        tache_serveur.abort();
    }

    #[test]
    fn xml_canonique_refuse_un_document_mal_forme() {
        assert_eq!(
            canonique_xml("<a z=\"1\" a=\"2\">  <b/> </a>").expect("XML valide"),
            "<a a=\"2\" z=\"1\"><b/></a>"
        );
        assert!(canonique_xml("<a>").is_err());
    }
}
