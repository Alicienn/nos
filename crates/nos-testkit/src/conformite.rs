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
//! `unimplemented!("WP515")` sauf constructeurs, tables et accesseurs.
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

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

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
    /// Valeurs secrètes connues (mots de passe de test) : elles sont **recherchées et masquées**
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

    /// Contrôle les options : tout secret connu doit faire **au moins 6 octets** (un secret vide ou
    /// très court masquerait n'importe quoi) ; `delai_controle` et `delai_muet` non nuls ;
    /// `horodatage` au format RFC 3339 UTC s'il est donné. Erreur :
    /// [`ErreurTestkit::Configuration`] (sans citer le secret). `auditer` l'appelle d'abord.
    pub fn verifier(&self) -> Result<(), ErreurTestkit> {
        unimplemented!("WP515")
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
        let _ = profil;
        unimplemented!("WP515")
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
    let _ = profil;
    unimplemented!("WP515")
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
        let _ = (profil, relatif);
        unimplemented!("WP515")
    }

    /// Analyse le texte YAML d'un fragment (pour les tests : pas de fichier). `fichier` ne sert
    /// qu'aux messages d'erreur.
    pub fn depuis_yaml(texte: &str, fichier: &str) -> Result<FragmentKit, ErreurTestkit> {
        let _ = (texte, fichier);
        unimplemented!("WP515")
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
        let _ = texte;
        unimplemented!("WP515")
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
    let _ = (plan, recu, fragment, origine_defaut);
    unimplemented!("WP515")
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
    let _ = (recu, fragment, origine_defaut);
    unimplemented!("WP515")
}

/// Forme canonique d'un document XML pour comparer deux `edit-config` : espaces entre balises
/// retirés, attributs triés, espaces de noms résolus. Rend [`ErreurTestkit::Protocole`] si le XML
/// est mal formé.
pub fn canonique_xml(xml: &str) -> Result<String, ErreurTestkit> {
    let _ = xml;
    unimplemented!("WP515")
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
}

impl RelaisTcp {
    /// Démarre un relais vers `cible` sur un port libre de loopback.
    pub async fn demarrer(cible: std::net::SocketAddr) -> Result<RelaisTcp, ErreurTestkit> {
        let _ = cible;
        unimplemented!("WP515")
    }

    /// Adresse d'écoute du relais.
    pub fn adresse(&self) -> std::net::SocketAddr {
        self.adresse
    }

    /// `true` : plus aucun octet ne passe, les connexions restent ouvertes (mutisme). `false` : le
    /// trafic reprend.
    pub fn rendre_muet(&self, muet: bool) {
        let _ = muet;
        unimplemented!("WP515")
    }

    /// Coupe toutes les connexions en cours (sans fermeture propre).
    pub fn couper(&self) {
        unimplemented!("WP515")
    }

    /// Arrête le relais.
    pub async fn arreter(self) {
        unimplemented!("WP515")
    }
}

/// Pilote RESTCONF de `nos-server` (réalisation de [`PiloteServeur`]).
pub struct PiloteRestconf {
    url_base: String,
}

impl PiloteRestconf {
    /// Prépare un pilote. `url_base` : `https://hôte:port` ; `http://` est **refusé** à l'usage
    /// (`BRIEF-SEC-1`). L'autorité de confiance et les identifiants viennent de l'environnement :
    /// `variable_jeton` est le **nom** de la variable qui porte le jeton ou le mot de passe.
    pub fn nouveau(url_base: &str, autorite_pem: &str, variable_jeton: &str) -> PiloteRestconf {
        let _ = (autorite_pem, variable_jeton);
        PiloteRestconf {
            url_base: url_base.to_string(),
        }
    }

    /// L'URL de base donnée.
    pub fn url_base(&self) -> &str {
        &self.url_base
    }
}

impl PiloteServeur for PiloteRestconf {
    fn synchroniser_depuis<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, ()> {
        let _ = equipement;
        unimplemented!("WP515")
    }
    fn afficher_plan<'a>(
        &'a self,
        equipement: &'a str,
        operations: &'a OperationsFragment,
        origine: Option<&'a str>,
    ) -> FuturKit<'a, PlanAffiche> {
        let _ = (equipement, operations, origine);
        unimplemented!("WP515")
    }
    fn appliquer<'a>(
        &'a self,
        equipement: &'a str,
        operations: &'a OperationsFragment,
        origine: Option<&'a str>,
    ) -> FuturKit<'a, ResultatApplication> {
        let _ = (equipement, operations, origine);
        unimplemented!("WP515")
    }
    fn lire_config<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, Value> {
        let _ = equipement;
        unimplemented!("WP515")
    }
    fn verifier_synchro<'a>(&'a self, equipement: &'a str) -> FuturKit<'a, EtatSynchro> {
        let _ = equipement;
        unimplemented!("WP515")
    }
    fn disponible<'a>(&'a self) -> FuturKit<'a, bool> {
        unimplemented!("WP515")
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
        let _ = relais;
        verifier_nature_externe(nature)?;
        Ok(SondeGnmi { acces, nature })
    }

    /// Sonde vers un simulateur du testkit en processus : nature `SimulateurTestkit` (fixée ici, non
    /// modifiable), journal des requêtes, mutisme et écriture hors bande par l'interface du
    /// simulateur.
    pub fn simulateur(
        acces: AccesEquipement,
        simulateur: std::sync::Arc<crate::sim_gnmi::PoigneeSimulateurGnmi>,
    ) -> SondeGnmi {
        let _ = simulateur;
        SondeGnmi {
            acces,
            nature: NatureCible::SimulateurTestkit,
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
        unimplemented!("WP515")
    }
    fn lire<'a>(&'a self, chemins: &'a [String]) -> FuturKit<'a, Value> {
        let _ = chemins;
        unimplemented!("WP515")
    }
    fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve> {
        unimplemented!("WP515")
    }
    fn lire_avec_defauts<'a>(&'a self, mode: &'a str) -> FuturKit<'a, Value> {
        let _ = mode;
        unimplemented!("WP515")
    }
    fn commit_confirme<'a>(&'a self, delai_s: u32) -> FuturKit<'a, ResultatCommitConfirme> {
        let _ = delai_s;
        unimplemented!("WP515")
    }
    fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>> {
        unimplemented!("WP515")
    }
    fn modifier_hors_bande<'a>(&'a self, chemin: &'a str, valeur: &'a Value) -> FuturKit<'a, ()> {
        let _ = (chemin, valeur);
        unimplemented!("WP515")
    }
    fn rendre_muet<'a>(&'a self, muet: bool) -> FuturKit<'a, ()> {
        let _ = muet;
        unimplemented!("WP515")
    }
}

/// Sonde NETCONF (sur `client_netconf`). Elle ne vise qu'une image ou un matériel dans ce contrat ;
/// un simulateur NETCONF du testkit se pilotera par un constructeur `simulateur` que WP515 ajoutera
/// au besoin (même règle : nature `SimulateurTestkit` fixée par la sonde).
pub struct SondeNetconf {
    acces: AccesEquipement,
    nature: NatureCible,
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
        let _ = relais;
        verifier_nature_externe(nature)?;
        Ok(SondeNetconf { acces, nature })
    }

    /// L'accès utilisé.
    pub fn acces(&self) -> &AccesEquipement {
        &self.acces
    }
}

impl SondeEquipement for SondeNetconf {
    fn nature(&self) -> NatureCible {
        self.nature
    }
    fn capacites<'a>(&'a self) -> FuturKit<'a, CapacitesObservees> {
        unimplemented!("WP515")
    }
    fn lire<'a>(&'a self, chemins: &'a [String]) -> FuturKit<'a, Value> {
        let _ = chemins;
        unimplemented!("WP515")
    }
    fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve> {
        unimplemented!("WP515")
    }
    fn lire_avec_defauts<'a>(&'a self, mode: &'a str) -> FuturKit<'a, Value> {
        let _ = mode;
        unimplemented!("WP515")
    }
    fn commit_confirme<'a>(&'a self, delai_s: u32) -> FuturKit<'a, ResultatCommitConfirme> {
        let _ = delai_s;
        unimplemented!("WP515")
    }
    fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>> {
        unimplemented!("WP515")
    }
    fn modifier_hors_bande<'a>(&'a self, chemin: &'a str, valeur: &'a Value) -> FuturKit<'a, ()> {
        let _ = (chemin, valeur);
        unimplemented!("WP515")
    }
    fn rendre_muet<'a>(&'a self, muet: bool) -> FuturKit<'a, ()> {
        let _ = muet;
        unimplemented!("WP515")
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
        let _ = texte;
        unimplemented!("WP515")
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
        let _ = entree;
        unimplemented!("WP515")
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

    /// Rapport JSON (indenté, clés dans l'ordre des champs, `NaN` impossible). Aucun secret.
    pub fn vers_json(&self) -> Result<String, ErreurTestkit> {
        unimplemented!("WP515")
    }

    /// Relit un rapport JSON (limite 16 Mio ; version de format inconnue refusée) puis le **fait
    /// passer par `construire`** : niveaux, certification et ordre sont recalculés et doivent
    /// égaler ceux du texte, sinon [`ErreurTestkit::Protocole`].
    pub fn depuis_json(texte: &str) -> Result<RapportConformite, ErreurTestkit> {
        let _ = texte;
        unimplemented!("WP515")
    }

    /// Rapport Markdown : titre, tableau des 14 contrôles (code, titre, verdict, diagnostic), niveau
    /// atteint et attribué, état de la certification, preuves. Aucun secret.
    pub fn vers_markdown(&self) -> String {
        unimplemented!("WP515")
    }

    /// SHA-256 de la **forme proposée** du rapport (64 chiffres hexadécimaux) : le JSON **sans**
    /// l'horodatage (mis à `""`), **sans** les durées (mises à 0), sans mesures. C'est elle que la
    /// signature humaine signe : deux audits identiques à l'horodatage près donnent la même
    /// empreinte, et la signature ne peut pas s'y mettre elle-même.
    pub fn empreinte_proposee(&self) -> Result<String, ErreurTestkit> {
        unimplemented!("WP515")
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
        let _ = secrets;
        unimplemented!("WP515")
    }
}

/// Mots qui déclenchent le masquage **et** que `KIT-02` cherche comme noms de champ dans un profil
/// (une seule liste pour les deux : ce que le kit masque est ce qu'il refuse de trouver). Casse
/// ignorée.
pub const MOTS_SECRETS: [&str; 7] = [
    "password",
    "passwd",
    "secret",
    "key",
    "community",
    "token",
    "api_key",
];

/// Remplace dans `texte` chaque valeur de `secrets` **sous ses formes brute, échappée JSON et
/// encodée en pourcentage**, et tout ce qui suit un des mots de [`MOTS_SECRETS`] jusqu'à la fin de
/// la ligne, par `***`. Fonction pure, ne panique jamais. Un secret **vide** ou de **moins de 6
/// octets** n'est pas cherché (il masquerait n'importe quoi) : `OptionsAudit::verifier` le refuse
/// avant.
///
/// ```no_run
/// use nos_testkit::conformite::masquer_secrets;
/// use nos_testkit::sim_gnmi::SecretGnmi;
/// let s = masquer_secrets("user=a password=xyz-secret", &[SecretGnmi::nouveau("xyz-secret")]);
/// assert!(!s.contains("xyz-secret"));
/// ```
pub fn masquer_secrets(texte: &str, secrets: &[SecretGnmi]) -> String {
    let _ = (texte, secrets);
    unimplemented!("WP515")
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
    let _ = (profil, cible, sonde, serveur, options);
    unimplemented!("WP515")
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
    let _ = (controle, profil, vu, cible, sonde, serveur, options);
    unimplemented!("WP515")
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
    let _ = (nature, controles, partiel);
    unimplemented!("WP515")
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
    let _ = (chemin_registre, rapport);
    unimplemented!("WP515")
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
    let _ = (chemin_registre, profil, signature, signataires_autorises);
    unimplemented!("WP515")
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
    let _ = (chemin_registre, nom_profil, empreinte_actuelle);
    unimplemented!("WP515")
}
