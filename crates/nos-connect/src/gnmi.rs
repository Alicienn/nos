//! Client gNMI (contrat de WP501, réalisation WP510).
//!
//! gNMI (spécification OpenConfig) est le protocole de gestion d'Arista EOS en J5. Ce module donne
//! un client qui parle **gRPC sur TLS** (`tonic`) et rend uniquement des types du projet : les types
//! générés par `tonic` et `prost` restent **privés** à la crate (`BRIEF-TECH-6`).
//!
//! # Ce que le client fait en J5
//!
//! | RPC | Méthode | Exigences |
//! |---|---|---|
//! | `Capabilities` | [`ClientGnmi::connecter`] (au démarrage), [`ClientGnmi::capacites`] | `gNMI-spec-3.2-MUST-1` |
//! | `Get` | [`ClientGnmi::lire`], [`ClientGnmi::lire_notifications`] | `gNMI-spec-3.3-MUST-1`, `gNMI-spec-2.4.1-MUST-1` |
//! | `Set` | [`ClientGnmi::appliquer`] | `gNMI-spec-3.4-MUST-1`, `BRIEF-SIG-1` |
//! | `Subscribe` | **absent** (J7, WP713) | types réservés : [`OperationGnmi`] et [`MessageGnmi`] sont `non_exhaustive` |
//!
//! # Sécurité (`BRIEF-SEC-1`, `gNMI-spec-3.1-MUST-1`)
//!
//! - **TLS obligatoire**, version 1.2 au minimum. Il n'existe **aucune** option qui désactive TLS ou
//!   la vérification du certificat : [`VerificationTls`] n'a que deux familles (autorité, empreinte
//!   SHA-256). Le « mode de test explicite » du paquet est TLS avec un certificat de test (`rcgen`),
//!   pas un canal en clair.
//! - Le certificat du serveur est vérifié **avant** toute authentification ; refus : toujours
//!   [`ErreurConnexion::CertificatInvalide`], jamais de repli en clair.
//! - Identifiants : nom d'utilisateur et mot de passe dans les **métadonnées gRPC** de chaque appel
//!   (`gNMI-spec-3.1-MUST-3`), seulement sur le canal TLS établi. Le mot de passe est un
//!   [`Secret`] ; il n'apparaît dans aucun `Debug`, `Display`, message d'erreur ni événement
//!   `tracing` (les tests de WP510T capturent les traces).
//! - Les métadonnées d'authentification sont marquées **sensibles** (`MetadataValue::set_sensitive`) :
//!   `tonic` et `hyper` ne les affichent pas dans leurs traces. Aucun intercepteur du client ne les
//!   journalise ; l'observateur ne les reçoit jamais.
//! - Mode `Empreinte` : l'empreinte du certificat feuille est comparée **d'abord** ; la vérification
//!   des **signatures** de la poignée de main est déléguée au fournisseur cryptographique de `rustls`
//!   (`aws-lc-rs`) ; les **dates** de validité sont vérifiées (`x509-parser`). **Pas de CRL ni d'OCSP en
//!   J5** : un certificat révoqué mais valide en date et de la bonne empreinte est accepté ; le dire
//!   dans la documentation utilisateur.
//! - Certificat client (TLS mutuel) : **facultatif**, choix à valider par l'humain.
//! - Limites **avant allocation** : [`LimitesGnmi::message_recu_max`] est donné à `tonic`
//!   (`max_decoding_message_size`) et la taille envoyée à `max_encoding_message_size` ; la **compression
//!   gRPC est désactivée** (aucun encodage annoncé : pas de bombe de décompression). Après le
//!   décodage : éléments par chemin, longueur des noms et des clés, nombre de chemins, de
//!   notifications et de nœuds JSON sont bornés par [`LimitesGnmi`]. Un message refusé ne modifie
//!   rien. Aucune entrée ne fait paniquer le décodeur (`BRIEF-TEST-7`, fuzzing de WP517).
//! - Tout texte rendu par un équipement dans une erreur passe par
//!   [`crate::erreurs::borner_message`] (nettoyé et borné à 512 caractères).
//!
//! # Erreurs (spécification 2.5)
//!
//! - Toute erreur des méthodes de [`ClientGnmi`] est enveloppée dans [`ErreurConnexion::Operation`]
//!   (`operation` : `connexion`, `capabilities`, `get`, `set`) ; tester avec
//!   [`ErreurConnexion::cause`].
//! - Statut gRPC d'erreur de l'équipement : [`ErreurConnexion::GnmiStatut`], code conservé tel quel
//!   (`UNAUTHENTICATED` 16, `NOT_FOUND` 5 pour un chemin absent, `INVALID_ARGUMENT` 3...).
//! - Délai dépassé côté client : [`ErreurConnexion::DelaiDepasse`] (`operation` : `capabilities`,
//!   `get`, `set`), jamais un gel du processus.
//! - Réponse illisible ou hors limites : [`ErreurConnexion::ReponseGnmiInvalide`]. Elle ne modifie
//!   rien.
//! - **Aucun nouvel essai automatique**, nulle part. Après une coupure ou un délai pendant un `Set`,
//!   le résultat est **incertain** : l'erreur le dit dans `details`, [`ClientGnmi::est_utilisable`]
//!   devient `false`, et l'appelant (M4) relit l'équipement avant toute autre écriture.
//!
//! # Chemins, préfixes, origine (`gNMI-spec-2.2.2-MUST-1`, `2.4.1-MUST-1`, `2.7`)
//!
//! Un chemin est une liste d'éléments, pas un texte ([`CheminGnmi`]). Le client écrit toujours des
//! chemins **absolus**, avec l'`origin` dans **chaque** chemin et **sans** préfixe, sauf `target`
//! (seul champ du préfixe, jamais dans un chemin ordinaire : `2.2.2.1-MUST-1`). Il sait **lire** un
//! préfixe reçu : [`NotificationGnmi::chemins_absolus`] le concatène devant chaque chemin.
//!
//! # Valeurs et encodages (`gNMI-spec-2.3.1-MUST-2`, `-MUST-4`)
//!
//! La spécification n'impose que `JSON` (`2.3.1-MUST-4`) ; **écart voulu** : le client **exige
//! `JSON_IETF`** (RFC 7951), seul encodage écrit et lu en J5, et le vérifie dans `Capabilities` à la
//! connexion : absent, la connexion échoue avec [`ErreurConnexion::FonctionNonSupportee`]. `Json` et
//! `JsonIetf` sont **deux encodages distincts** : le client ne bascule jamais de l'un à l'autre, ne
//! les mélange pas (`2.3.1-MUST-3`) et refuse une valeur `Json` reçue (`ReponseGnmiInvalide`). Choix à
//! valider par l'humain. Une réponse peut porter des valeurs
//! scalaires typées ([`ScalaireGnmi`]) : le client les convertit en JSON RFC 7951 avant de les passer
//! au codec de M2 (`int64`, `uint64`, `decimal64` en chaîne).
//!
//! # Projection d'un plan en `Set` (`BRIEF-SIG-1`)
//!
//! Voir [`PlanSet::depuis_edition`] : **un seul** `SetRequest` par plan et par équipement, dans
//! l'ordre `delete`, `replace`, `update` ; un plan vide n'envoie **rien**.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::gnmi::{
//!     ClientGnmi, OrigineGnmi, ParametresGnmi, PlanSet, OptionsProjection, TypeDonneesGnmi,
//!     VerificationTls, CheminGnmi, ElementCheminGnmi,
//! };
//! use nos_connect::netconf_transport::Secret;
//! # async fn exemple(
//! #     contexte: Arc<nos_yang::contexte::ContexteYang>,
//! #     edition: nos_data::fusion::Edition,
//! # ) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let params = ParametresGnmi::nouveau(
//!     "eos1", "198.51.100.8", "eos1.exemple.test",
//!     VerificationTls::Empreinte("ab".repeat(32)),
//!     "admin", Secret::depuis_env("NOS_MDP_EOS1")?,
//! );
//! let mut client = ClientGnmi::connecter(params).await?.avec_schema(contexte);
//! let racine = CheminGnmi::racine(OrigineGnmi::Openconfig)
//!     .joindre(ElementCheminGnmi::nouveau("interfaces"));
//! let arbre = client.lire(&[racine], TypeDonneesGnmi::Config).await?;
//! let plan = PlanSet::depuis_edition(&edition, &OptionsProjection::nouvelles(OrigineGnmi::Openconfig))?;
//! if !plan.est_vide() {
//!     client.appliquer(&plan).await?;
//! }
//! # let _ = arbre;
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::fusion::Edition;
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurConnexion;
use crate::netconf_transport::{DelaisTransport, Secret};
use crate::profil::correspond_motif;

/// Port gNMI par défaut (IANA, 9339). Arista EOS écoute sur 6030 : le profil le dit.
///
/// ```
/// assert_eq!(nos_connect::gnmi::PORT_GNMI_DEFAUT, 9339);
/// ```
pub const PORT_GNMI_DEFAUT: u16 = 9339;

// ---------------------------------------------------------------------------------------------
// Chemins
// ---------------------------------------------------------------------------------------------

/// Origine (`origin`) d'un chemin gNMI : dit dans quel ensemble de modèles le chemin se lit
/// (spécification 2.7). Texte vide = modèles natifs de l'équipement.
///
/// Règles d'écriture des noms de nœud, selon l'origine : `Openconfig` et `Native` : **nom local**
/// sans préfixe de module (`interfaces`, `interface`) ; `Rfc7951` : nom qualifié par le **nom du
/// module** au premier pas et à chaque changement de module (`ex-reseau:reseau`), comme en RFC 7951.
///
/// ```
/// use nos_connect::gnmi::OrigineGnmi;
/// assert_eq!(OrigineGnmi::Openconfig.comme_texte(), "openconfig");
/// assert_eq!(OrigineGnmi::depuis_texte(""), OrigineGnmi::Native);
/// assert_eq!(OrigineGnmi::depuis_texte("eos_native"), OrigineGnmi::Autre("eos_native".to_owned()));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OrigineGnmi {
    /// Champ `origin` absent ou vide : modèles natifs (valeur par défaut de la cible).
    #[default]
    Native,
    /// `openconfig`.
    Openconfig,
    /// `rfc7951` : arbre YANG de l'équipement, noms qualifiés par le module.
    Rfc7951,
    /// Toute autre origine annoncée par un constructeur (`eos_native`...). Invariant : texte non
    /// vide et différent de `openconfig` et `rfc7951` ([`OrigineGnmi::depuis_texte`] le garantit).
    Autre(String),
}

impl OrigineGnmi {
    /// Texte du champ `origin` : `""`, `openconfig`, `rfc7951` ou le texte de `Autre`.
    ///
    /// ```
    /// use nos_connect::gnmi::OrigineGnmi;
    /// assert_eq!(OrigineGnmi::Native.comme_texte(), "");
    /// ```
    pub fn comme_texte(&self) -> &str {
        match self {
            OrigineGnmi::Native => "",
            OrigineGnmi::Openconfig => "openconfig",
            OrigineGnmi::Rfc7951 => "rfc7951",
            OrigineGnmi::Autre(texte) => texte,
        }
    }

    /// Lit le texte du champ `origin` (sensible à la casse, comme la spécification).
    ///
    /// ```
    /// use nos_connect::gnmi::OrigineGnmi;
    /// assert_eq!(OrigineGnmi::depuis_texte("rfc7951"), OrigineGnmi::Rfc7951);
    /// ```
    pub fn depuis_texte(texte: &str) -> OrigineGnmi {
        match texte {
            "" => OrigineGnmi::Native,
            "openconfig" => OrigineGnmi::Openconfig,
            "rfc7951" => OrigineGnmi::Rfc7951,
            autre => OrigineGnmi::Autre(autre.to_owned()),
        }
    }
}

/// Un élément de chemin gNMI (`PathElem`) : nom et clés de liste (`gNMI-spec-2.2.2-MUST-1`).
///
/// Les clés sont dans une table nom vers valeur **en forme canonique de M2** (texte), triée par nom
/// (`BTreeMap`) : l'ordre des clés n'a pas de sens sur le fil. Les jokers `*` (nom ou valeur) et
/// `...` (nom) sont permis dans un chemin de **lecture** ; jamais dans un chemin d'écriture.
///
/// ```
/// use nos_connect::gnmi::ElementCheminGnmi;
/// let e = ElementCheminGnmi::nouveau("interface").avec_cle("name", "Ethernet1");
/// assert_eq!(e.cles.get("name").map(String::as_str), Some("Ethernet1"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ElementCheminGnmi {
    /// Nom du nœud (non vide).
    pub nom: String,
    /// Clés de l'entrée de liste ; vide pour un conteneur ou une feuille.
    pub cles: BTreeMap<String, String>,
}

impl ElementCheminGnmi {
    /// Élément sans clé.
    ///
    /// ```
    /// use nos_connect::gnmi::ElementCheminGnmi;
    /// assert!(ElementCheminGnmi::nouveau("config").cles.is_empty());
    /// ```
    pub fn nouveau(nom: &str) -> ElementCheminGnmi {
        ElementCheminGnmi {
            nom: nom.to_owned(),
            cles: BTreeMap::new(),
        }
    }

    /// Ajoute une clé (remplace une clé de même nom).
    ///
    /// ```
    /// use nos_connect::gnmi::ElementCheminGnmi;
    /// let e = ElementCheminGnmi::nouveau("vlan").avec_cle("vlan-id", "100");
    /// assert_eq!(e.cles.len(), 1);
    /// ```
    pub fn avec_cle(mut self, nom: &str, valeur: &str) -> ElementCheminGnmi {
        self.cles.insert(nom.to_owned(), valeur.to_owned());
        self
    }
}

/// Chemin gNMI : origine et liste d'éléments, **de la racine** au nœud (`gNMI-spec-2.2.2-MUST-1`,
/// `2.2.2-MUST-2` : toujours absolu). La liste vide est la racine.
///
/// `Display` donne la forme texte des conventions gNMI : `/interfaces/interface[name=Ethernet1]/config`
/// (`\` protège `\`, `]` et `/` dans une valeur), **précédée de l'origine** quand elle n'est pas
/// `Native` (`openconfig:/interfaces/...`) : deux chemins d'origines différentes ne s'affichent jamais
/// pareil, donc le plan affiché ne ment pas.
///
/// ```
/// use nos_connect::gnmi::{CheminGnmi, ElementCheminGnmi, OrigineGnmi};
/// let c = CheminGnmi::racine(OrigineGnmi::Openconfig)
///     .joindre(ElementCheminGnmi::nouveau("interfaces"))
///     .joindre(ElementCheminGnmi::nouveau("interface").avec_cle("name", "Ethernet1"));
/// assert_eq!(c.to_string(), "openconfig:/interfaces/interface[name=Ethernet1]");
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheminGnmi {
    /// Origine du chemin.
    pub origine: OrigineGnmi,
    /// Éléments, de la racine au nœud.
    pub elements: Vec<ElementCheminGnmi>,
}

impl CheminGnmi {
    /// La racine de cette origine.
    ///
    /// ```
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi};
    /// assert_eq!(CheminGnmi::racine(OrigineGnmi::Native).to_string(), "/");
    /// ```
    pub fn racine(origine: OrigineGnmi) -> CheminGnmi {
        CheminGnmi {
            origine,
            elements: Vec::new(),
        }
    }

    /// Ajoute un élément à la fin.
    ///
    /// ```
    /// use nos_connect::gnmi::{CheminGnmi, ElementCheminGnmi, OrigineGnmi};
    /// let c = CheminGnmi::racine(OrigineGnmi::Native).joindre(ElementCheminGnmi::nouveau("a"));
    /// assert_eq!(c.elements.len(), 1);
    /// ```
    pub fn joindre(mut self, element: ElementCheminGnmi) -> CheminGnmi {
        self.elements.push(element);
        self
    }

    /// Vrai si un élément est un joker (`*` ou `...` en nom, `*` en valeur de clé).
    ///
    /// ```
    /// use nos_connect::gnmi::{CheminGnmi, ElementCheminGnmi, OrigineGnmi};
    /// let c = CheminGnmi::racine(OrigineGnmi::Native).joindre(ElementCheminGnmi::nouveau("*"));
    /// assert!(c.a_joker());
    /// ```
    pub fn a_joker(&self) -> bool {
        self.elements
            .iter()
            .any(|e| e.nom == "*" || e.nom == "..." || e.cles.values().any(|valeur| valeur == "*"))
    }

    /// Lit un chemin en texte (`[origine:]/a/b[k=v][k2=v2]/c`), avec l'origine donnée. Si le texte
    /// commence par `origine:` (forme de `Display`), cette origine doit être celle donnée, sinon refus.
    ///
    /// Règles : commence par `/` (après l'origine éventuelle) ; `/` seul est la racine ; pas de `//` ;
    /// nom non vide ; valeur de clé protégée par `\` ; clé en double : refus ; texte de plus de 4096
    /// octets, plus de 64 éléments, nom de plus de 256 octets ou valeur de clé de plus de 1 024 octets :
    /// refus (bornes de [`LimitesGnmi`]).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::CheminGnmiInvalide`] (chemin tel que reçu, raison précise). Ne panique
    /// jamais.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi};
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let c = CheminGnmi::analyser("/interfaces/interface[name=Ethernet1]/config", OrigineGnmi::Openconfig)?;
    /// assert_eq!(c.elements.len(), 3);
    /// # Ok(()) }
    /// ```
    pub fn analyser(texte: &str, origine: OrigineGnmi) -> Result<CheminGnmi, ErreurConnexion> {
        let _ = (texte, origine);
        unimplemented!("WP510")
    }

    /// Convertit un chemin de M2 en chemin gNMI (`gNMI-spec-2.2.2-MUST-1`).
    ///
    /// Règles : un pas de M2 devient un élément ; les clés (`Predicat::Cles`) deviennent la table
    /// de clés ; une entrée de liste de feuilles (`Predicat::Valeur`) devient l'élément avec la clé
    /// spéciale de nom `.` (convention gNMI pour `[.=valeur]`). Nom du nœud : voir [`OrigineGnmi`]
    /// (local pour `Openconfig` et `Native`, qualifié par le module pour `Rfc7951`). La conversion
    /// aller-retour avec [`CheminGnmi::vers_chemin_donnees`] ne perd rien (`v01`).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::CheminGnmiInvalide`] si un pas n'a pas de module et que l'origine est
    /// `Rfc7951` (chemin M2 non normalisé).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi};
    /// use nos_data::chemin::CheminDonnees;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let m2 = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
    /// let g = CheminGnmi::depuis_chemin_donnees(&m2, OrigineGnmi::Openconfig)?;
    /// assert_eq!(g.to_string(), "openconfig:/reseau/interface[nom=eth0]/mtu");
    /// # Ok(()) }
    /// ```
    pub fn depuis_chemin_donnees(
        chemin: &CheminDonnees,
        origine: OrigineGnmi,
    ) -> Result<CheminGnmi, ErreurConnexion> {
        let _ = (chemin, origine);
        unimplemented!("WP510")
    }

    /// Convertit un chemin gNMI en chemin de M2, **résolu** contre le schéma (le résultat est normalisé :
    /// chaque pas porte son module).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::CheminGnmiInvalide`] si le chemin a un joker ou ne se résout pas dans le
    /// schéma (nœud inconnu, clé manquante) ; la raison reprend l'erreur de M2.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi};
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let g = CheminGnmi::analyser("/reseau/interface[nom=eth0]", OrigineGnmi::Openconfig)?;
    /// let m2 = g.vers_chemin_donnees(ctx)?;
    /// println!("{m2}");
    /// # Ok(()) }
    /// ```
    pub fn vers_chemin_donnees(
        &self,
        contexte: &ContexteYang,
    ) -> Result<CheminDonnees, ErreurConnexion> {
        let _ = contexte;
        unimplemented!("WP510")
    }
}

fn ecrire_valeur_protegee(f: &mut fmt::Formatter<'_>, valeur: &str) -> fmt::Result {
    for caractere in valeur.chars() {
        if matches!(caractere, '\\' | ']' | '/') {
            write!(f, "\\")?;
        }
        write!(f, "{caractere}")?;
    }
    Ok(())
}

impl fmt::Display for CheminGnmi {
    /// Forme texte `[origine:]/a/b[k=v]` ; la racine s'écrit `/`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.origine != OrigineGnmi::Native {
            write!(f, "{}:", self.origine.comme_texte())?;
        }
        if self.elements.is_empty() {
            return write!(f, "/");
        }
        for element in &self.elements {
            write!(f, "/{}", element.nom)?;
            for (cle, valeur) in &element.cles {
                write!(f, "[{cle}=")?;
                ecrire_valeur_protegee(f, valeur)?;
                write!(f, "]")?;
            }
        }
        Ok(())
    }
}

/// Préfixe d'un message (`gNMI-spec-2.4.1-MUST-1`) : `target` éventuel et chemin commun.
///
/// Le client n'écrit de préfixe que pour `target` ; il comprend tout préfixe reçu.
///
/// ```
/// use nos_connect::gnmi::PrefixeGnmi;
/// assert!(PrefixeGnmi::default().cible.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrefixeGnmi {
    /// `target` : nom logique de l'équipement visé (`gNMI-spec-2.2.2.1-MUST-1`) ; seulement ici.
    pub cible: Option<String>,
    /// Chemin commun.
    pub chemin: CheminGnmi,
}

// ---------------------------------------------------------------------------------------------
// Valeurs
// ---------------------------------------------------------------------------------------------

/// Encodage d'une valeur (`Encoding` de gNMI, spécification 2.3).
///
/// ```
/// use nos_connect::gnmi::EncodageGnmi;
/// assert_eq!(EncodageGnmi::JsonIetf.nom(), "JSON_IETF");
/// assert_eq!(EncodageGnmi::depuis_numero(4), Some(EncodageGnmi::JsonIetf));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncodageGnmi {
    /// `JSON` (0) : JSON valide, sans les règles de la RFC 7951 ; seul encodage imposé par la
    /// spécification (`gNMI-spec-2.3.1-MUST-4`). **Non pris en charge par le client en J5** (écart
    /// voulu : il exige `JSON_IETF`) ; reconnu seulement dans `Capabilities`.
    Json,
    /// `BYTES` (1) : reconnu dans `Capabilities`, pas utilisé par le client.
    Octets,
    /// `PROTO` (2) : reconnu, pas utilisé.
    Proto,
    /// `ASCII` (3) : reconnu, pas utilisé.
    Ascii,
    /// `JSON_IETF` (4) : JSON de la RFC 7951 (`gNMI-spec-2.3.1-MUST-2`).
    JsonIetf,
}

impl EncodageGnmi {
    /// Nom dans le protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::EncodageGnmi;
    /// assert_eq!(EncodageGnmi::Json.nom(), "JSON");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            EncodageGnmi::Json => "JSON",
            EncodageGnmi::Octets => "BYTES",
            EncodageGnmi::Proto => "PROTO",
            EncodageGnmi::Ascii => "ASCII",
            EncodageGnmi::JsonIetf => "JSON_IETF",
        }
    }

    /// Valeur numérique du protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::EncodageGnmi;
    /// assert_eq!(EncodageGnmi::JsonIetf.numero(), 4);
    /// ```
    pub fn numero(&self) -> i32 {
        match self {
            EncodageGnmi::Json => 0,
            EncodageGnmi::Octets => 1,
            EncodageGnmi::Proto => 2,
            EncodageGnmi::Ascii => 3,
            EncodageGnmi::JsonIetf => 4,
        }
    }

    /// Lit la valeur numérique ; `None` hors de 0 à 4 (une valeur inconnue annoncée par un
    /// équipement est ignorée dans [`CapacitesGnmi::encodages`]).
    ///
    /// ```
    /// use nos_connect::gnmi::EncodageGnmi;
    /// assert_eq!(EncodageGnmi::depuis_numero(9), None);
    /// ```
    pub fn depuis_numero(numero: i32) -> Option<EncodageGnmi> {
        match numero {
            0 => Some(EncodageGnmi::Json),
            1 => Some(EncodageGnmi::Octets),
            2 => Some(EncodageGnmi::Proto),
            3 => Some(EncodageGnmi::Ascii),
            4 => Some(EncodageGnmi::JsonIetf),
            _ => None,
        }
    }
}

/// Valeur scalaire typée (`TypedValue` non JSON, `gNMI-spec-2.2.3-MUST-2`).
///
/// ```
/// use nos_connect::gnmi::ScalaireGnmi;
/// assert_eq!(ScalaireGnmi::Entier(-1), ScalaireGnmi::Entier(-1));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum ScalaireGnmi {
    /// `string_val`.
    Texte(String),
    /// `int_val`.
    Entier(i64),
    /// `uint_val`.
    EntierNonSigne(u64),
    /// `bool_val`.
    Booleen(bool),
    /// `float_val`. **`NaN` et les infinis sont refusés au décodage** (`ReponseGnmiInvalide`) : sans
    /// cela `PartialEq` ne serait pas réflexive et les propriétés d'aller-retour de WP510T seraient
    /// fausses (`NaN != NaN`). `-0.0` et `0.0` sont distingués par leurs bits dans la comparaison de
    /// WP510T.
    Flottant(f64),
    /// `bytes_val`.
    Octets(Vec<u8>),
}

/// Valeur d'un nœud (`TypedValue`) : exactement une forme (`gNMI-spec-2.2.3-MUST-2`).
///
/// Le client écrit seulement `JsonIetf` et `Json`. À la lecture, il accepte aussi les scalaires et
/// `Tableau` (`leaflist_val`, éléments **scalaires** : `gNMI-spec-2.2.3-MUST-1`) ; `NonSupportee`
/// garde le nom de l'encodage reçu (`PROTO`, `ASCII`, `any_val`...) et la conversion vers M2 le
/// refuse par [`ErreurConnexion::ReponseGnmiInvalide`].
///
/// `Debug` ne montre **que la forme et la taille**, jamais le contenu (une configuration peut
/// contenir des secrets).
///
/// ```
/// use nos_connect::gnmi::ValeurGnmi;
/// let v = ValeurGnmi::JsonIetf(br#"{"mtu":1500}"#.to_vec());
/// assert_eq!(v.taille(), 12);
/// assert!(!format!("{v:?}").contains("1500"));
/// ```
#[derive(Clone, PartialEq)]
pub enum ValeurGnmi {
    /// `json_ietf_val` : JSON de la RFC 7951.
    JsonIetf(Vec<u8>),
    /// `json_val` : JSON valide.
    Json(Vec<u8>),
    /// Un scalaire typé.
    Scalaire(ScalaireGnmi),
    /// `leaflist_val` : tableau de scalaires.
    Tableau(Vec<ScalaireGnmi>),
    /// Forme que le client ne sait pas lire ; porte le nom de l'encodage.
    NonSupportee(String),
}

impl ValeurGnmi {
    /// Taille en octets du contenu (JSON : longueur du texte ; tableau : nombre d'éléments ;
    /// scalaire et non supportée : 0).
    ///
    /// ```
    /// use nos_connect::gnmi::ValeurGnmi;
    /// assert_eq!(ValeurGnmi::Json(b"1".to_vec()).taille(), 1);
    /// ```
    pub fn taille(&self) -> usize {
        match self {
            ValeurGnmi::JsonIetf(octets) | ValeurGnmi::Json(octets) => octets.len(),
            ValeurGnmi::Tableau(elements) => elements.len(),
            ValeurGnmi::Scalaire(_) | ValeurGnmi::NonSupportee(_) => 0,
        }
    }
}

impl fmt::Debug for ValeurGnmi {
    /// Forme et taille seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let forme = match self {
            ValeurGnmi::JsonIetf(_) => "JsonIetf",
            ValeurGnmi::Json(_) => "Json",
            ValeurGnmi::Scalaire(_) => "Scalaire",
            ValeurGnmi::Tableau(_) => "Tableau",
            ValeurGnmi::NonSupportee(_) => "NonSupportee",
        };
        write!(
            f,
            "ValeurGnmi::{forme}({} octets ou éléments)",
            self.taille()
        )
    }
}

/// Chemin et valeur : un `Update` gNMI.
///
/// ```
/// use nos_connect::gnmi::{CheminGnmi, MiseAJourGnmi, OrigineGnmi, ValeurGnmi};
/// let m = MiseAJourGnmi { chemin: CheminGnmi::racine(OrigineGnmi::Native), valeur: ValeurGnmi::Json(b"{}".to_vec()) };
/// assert_eq!(m.chemin.elements.len(), 0);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct MiseAJourGnmi {
    /// Chemin (relatif au préfixe de la notification, s'il y en a un).
    pub chemin: CheminGnmi,
    /// Valeur.
    pub valeur: ValeurGnmi,
}

/// Une `Notification` (`gNMI-spec-2.1`) : mises à jour et suppressions avec horodatage.
///
/// ```
/// use nos_connect::gnmi::NotificationGnmi;
/// let n = NotificationGnmi::default();
/// assert!(n.mises_a_jour.is_empty() && n.suppressions.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NotificationGnmi {
    /// Horodatage en nanosecondes depuis l'époque Unix (`int64`, `gNMI-spec-2.2.1-MUST-1` et `-2`).
    pub horodatage_ns: i64,
    /// Préfixe commun.
    pub prefixe: PrefixeGnmi,
    /// Valeurs, dans l'ordre reçu.
    pub mises_a_jour: Vec<MiseAJourGnmi>,
    /// Chemins supprimés.
    pub suppressions: Vec<CheminGnmi>,
}

impl NotificationGnmi {
    /// Mises à jour avec **chemin absolu** : le préfixe puis le chemin (`gNMI-spec-2.4.1-MUST-1`,
    /// test `v03`). Une origine donnée à la fois par le préfixe et par un chemin est refusée
    /// (`gNMI-spec-2.7-MUST-2`). Si un chemin complet est cité deux fois, **la dernière** mise à
    /// jour l'emporte et la première est retirée (`gNMI-spec-2.1-MUST-2`). Ordre de sortie : celui
    /// des dernières apparitions.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::ReponseGnmiInvalide`] (double origine).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::NotificationGnmi;
    /// # fn exemple(n: &NotificationGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// for m in n.chemins_absolus()? {
    ///     println!("{}", m.chemin);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn chemins_absolus(&self) -> Result<Vec<MiseAJourGnmi>, ErreurConnexion> {
        unimplemented!("WP510")
    }
}

// ---------------------------------------------------------------------------------------------
// Capacités
// ---------------------------------------------------------------------------------------------

/// Un modèle annoncé par `Capabilities` (`ModelData`).
///
/// ```
/// use nos_connect::gnmi::ModeleGnmi;
/// let m = ModeleGnmi { nom: "openconfig-interfaces".to_owned(), organisation: "OpenConfig working group".to_owned(), version: "2.3.0".to_owned() };
/// assert_eq!(m.nom, "openconfig-interfaces");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeleGnmi {
    /// Nom du module YANG.
    pub nom: String,
    /// Organisation (peut être vide).
    pub organisation: String,
    /// Version ou révision (peut être vide).
    pub version: String,
}

/// Réponse de `Capabilities` (`gNMI-spec-3.2.2-MUST-1`), en types du projet.
///
/// ```
/// use nos_connect::gnmi::{CapacitesGnmi, EncodageGnmi};
/// let c = CapacitesGnmi { version_gnmi: "0.10.0".to_owned(), encodages: vec![EncodageGnmi::Json], modeles: Vec::new() };
/// assert!(c.prend_en_charge(EncodageGnmi::Json));
/// assert!(!c.prend_en_charge(EncodageGnmi::JsonIetf));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapacitesGnmi {
    /// `gNMI_version` (version sémantique, texte).
    pub version_gnmi: String,
    /// `supported_encodings` (valeurs inconnues ignorées), dans l'ordre reçu.
    pub encodages: Vec<EncodageGnmi>,
    /// `supported_models`, dans l'ordre reçu.
    pub modeles: Vec<ModeleGnmi>,
}

impl CapacitesGnmi {
    /// L'équipement annonce cet encodage.
    ///
    /// ```
    /// use nos_connect::gnmi::{CapacitesGnmi, EncodageGnmi};
    /// assert!(!CapacitesGnmi::default().prend_en_charge(EncodageGnmi::Json));
    /// ```
    pub fn prend_en_charge(&self, encodage: EncodageGnmi) -> bool {
        self.encodages.contains(&encodage)
    }

    /// Au moins un modèle annoncé a un nom qui correspond au motif (`*` = toute suite de
    /// caractères, voir `correspond_motif`).
    ///
    /// ```
    /// use nos_connect::gnmi::CapacitesGnmi;
    /// assert!(!CapacitesGnmi::default().a_modele("openconfig-*"));
    /// ```
    pub fn a_modele(&self, motif: &str) -> bool {
        self.modeles.iter().any(|m| correspond_motif(motif, &m.nom))
    }

    /// Exige un encodage.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::FonctionNonSupportee`] avec `fonction` = `encodage <NOM>` (test `p02`).
    ///
    /// ```
    /// use nos_connect::gnmi::{CapacitesGnmi, EncodageGnmi};
    /// let e = CapacitesGnmi::default().exiger_encodage("arista-eos", EncodageGnmi::JsonIetf);
    /// assert!(e.is_err());
    /// ```
    pub fn exiger_encodage(
        &self,
        profil: &str,
        encodage: EncodageGnmi,
    ) -> Result<(), ErreurConnexion> {
        if self.prend_en_charge(encodage) {
            Ok(())
        } else {
            Err(ErreurConnexion::FonctionNonSupportee {
                profil: profil.to_owned(),
                fonction: format!("encodage {}", encodage.nom()),
            })
        }
    }

    /// Exige que chaque motif corresponde à au moins un modèle annoncé (test `p02` de WP513T).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::ModeleAbsent`] pour le **premier** motif sans correspondance, dans l'ordre
    /// donné.
    ///
    /// ```
    /// use nos_connect::gnmi::CapacitesGnmi;
    /// let e = CapacitesGnmi::default().exiger_modeles("arista-eos", &["openconfig-interfaces".to_owned()]);
    /// assert!(e.is_err());
    /// ```
    pub fn exiger_modeles(&self, profil: &str, motifs: &[String]) -> Result<(), ErreurConnexion> {
        match motifs.iter().find(|motif| !self.a_modele(motif)) {
            None => Ok(()),
            Some(motif) => Err(ErreurConnexion::ModeleAbsent {
                profil: profil.to_owned(),
                module: motif.clone(),
            }),
        }
    }
}

/// Ce que `Get` demande (`DataType` de gNMI, spécification 3.3.1).
///
/// ```
/// use nos_connect::gnmi::TypeDonneesGnmi;
/// assert_eq!(TypeDonneesGnmi::Config.numero(), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeDonneesGnmi {
    /// `ALL` (0) : configuration, état et opérationnel (`gNMI-spec-3.3.1-MUST-5`).
    Tout,
    /// `CONFIG` (1).
    Config,
    /// `STATE` (2).
    Etat,
    /// `OPERATIONAL` (3).
    Operationnel,
}

impl TypeDonneesGnmi {
    /// Valeur numérique du protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::TypeDonneesGnmi;
    /// assert_eq!(TypeDonneesGnmi::Operationnel.numero(), 3);
    /// ```
    pub fn numero(&self) -> i32 {
        match self {
            TypeDonneesGnmi::Tout => 0,
            TypeDonneesGnmi::Config => 1,
            TypeDonneesGnmi::Etat => 2,
            TypeDonneesGnmi::Operationnel => 3,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Plan et Set
// ---------------------------------------------------------------------------------------------

/// Genre d'une opération de `Set`, dans l'ordre canonique d'application
/// (`gNMI-spec-3.4-MUST-1`).
///
/// ```
/// use nos_connect::gnmi::GenreOperationSet;
/// assert!(GenreOperationSet::Suppression < GenreOperationSet::Remplacement);
/// assert!(GenreOperationSet::Remplacement < GenreOperationSet::MiseAJour);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GenreOperationSet {
    /// `delete`.
    Suppression,
    /// `replace`.
    Remplacement,
    /// `update`.
    MiseAJour,
}

/// Réglages de la projection d'une édition de M4 en `Set`.
///
/// ```
/// use nos_connect::gnmi::{EncodageGnmi, OptionsProjection, OrigineGnmi};
/// let o = OptionsProjection::nouvelles(OrigineGnmi::Openconfig);
/// assert_eq!(o.encodage, EncodageGnmi::JsonIetf);
/// assert!(o.cible.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsProjection {
    /// Origine écrite dans chaque chemin (du profil : `openconfig` pour Arista).
    pub origine: OrigineGnmi,
    /// Encodage des valeurs : `JsonIetf` seulement en J5. Tout autre encodage est refusé par
    /// `depuis_edition` (`FonctionNonSupportee`).
    pub encodage: EncodageGnmi,
    /// `target` du préfixe, ou `None` (défaut).
    pub cible: Option<String>,
}

impl OptionsProjection {
    /// Options par défaut pour une origine : `JsonIetf`, sans `target`.
    ///
    /// ```
    /// use nos_connect::gnmi::{OptionsProjection, OrigineGnmi};
    /// assert_eq!(OptionsProjection::nouvelles(OrigineGnmi::Native).origine, OrigineGnmi::Native);
    /// ```
    pub fn nouvelles(origine: OrigineGnmi) -> OptionsProjection {
        OptionsProjection {
            origine,
            encodage: EncodageGnmi::JsonIetf,
            cible: None,
        }
    }
}

/// Ce que le client envoie dans **un** `SetRequest` : suppressions, remplacements, mises à jour.
///
/// L'ordre `delete` puis `replace` puis `update` est celui des **champs** (`gNMI-spec-3.4-MUST-1`) ;
/// dans chaque liste, l'ordre est celui de l'édition (`3.4-MUST-3` : il compte). Un `PlanSet` est
/// **exactement** ce qui part sur le fil : le décodage du `SetRequest` capturé
/// ([`decoder_message_gnmi`]) redonne un `PlanSet` égal (`BRIEF-SIG-1`, tests `s01`, `p04`).
///
/// ```
/// use nos_connect::gnmi::PlanSet;
/// let p = PlanSet::default();
/// assert!(p.est_vide());
/// assert_eq!(p.nombre_operations(), 0);
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PlanSet {
    /// `target` du préfixe, ou `None`.
    pub cible: Option<String>,
    /// Chemins de `delete` (récursifs ; supprimer l'absent réussit : `gNMI-spec-3.4.6-MUST-3`).
    pub suppressions: Vec<CheminGnmi>,
    /// `replace`.
    pub remplacements: Vec<MiseAJourGnmi>,
    /// `update`.
    pub mises_a_jour: Vec<MiseAJourGnmi>,
}

impl PlanSet {
    /// Aucune opération : le client n'envoie **rien** (test `s02`).
    ///
    /// ```
    /// use nos_connect::gnmi::PlanSet;
    /// assert!(PlanSet::default().est_vide());
    /// ```
    pub fn est_vide(&self) -> bool {
        self.nombre_operations() == 0
    }

    /// Nombre total d'opérations.
    ///
    /// ```
    /// use nos_connect::gnmi::PlanSet;
    /// assert_eq!(PlanSet::default().nombre_operations(), 0);
    /// ```
    pub fn nombre_operations(&self) -> usize {
        self.suppressions.len() + self.remplacements.len() + self.mises_a_jour.len()
    }

    /// Projette l'édition de M4 (`Plan::edition_envoyee`) en un `PlanSet` (`BRIEF-SIG-1`).
    ///
    /// Fonction **pure** et déterministe : mêmes entrées, mêmes opérations, dans le même ordre. Règles
    /// complètes dans la proposition de contrat (section 2.4) ; l'essentiel :
    ///
    /// 1. Parcours en profondeur, dans l'ordre de l'édition. L'opération d'un nœud est la sienne, sinon
    ///    celle de l'ancêtre le plus proche, sinon `Fusion`.
    /// 2. `Effacement` et `Retrait` donnent un `delete` du chemin du nœud (les enfants sont ignorés).
    /// 3. `Remplacement` donne un `replace` du nœud avec tout son sous-arbre en valeur.
    /// 4. `Creation` et `Fusion` donnent un `update`. On descend tant que le nœud est sans valeur, sans
    ///    opération propre et n'a qu'**un** enfant **hors clés** : les feuilles clés d'une entrée de liste
    ///    sont déjà dans les prédicats du chemin, elles ne comptent pas comme enfants. Une entrée de
    ///    liste **créée** (`Creation`) n'est jamais descendue : elle est écrite entière, clés comprises,
    ///    pour qu'elle existe au complet. Un nœud qui porte une valeur (feuille) ou plusieurs enfants
    ///    est écrit **entier**.
    /// 5. Les valeurs sont encodées par le codec JSON de M2 (RFC 7951) ; une feuille s'écrit en valeur
    ///    nue (`gNMI-spec-2.3.1-MUST-1`).
    /// 6. Refus : une entrée `ordered-by user` avec position (`insertion`) n'a pas d'équivalent gNMI :
    ///    [`ErreurConnexion::FonctionNonSupportee`] (`fonction` : `insertion ordered-by user`).
    ///
    /// 7. **Chevauchement refusé** : un chemin qui est ancêtre ou descendant d'un autre chemin du plan,
    ///    qu'ils soient dans la même liste ou dans deux listes différentes (`delete /a` avec
    ///    `update /a/b`, `replace /a` avec `update /a/b`) : [`ErreurConnexion::OperationRefusee`].
    ///    Un chemin cité deux fois est refusé de la même façon. Le résultat serait indépendant de
    ///    l'ordre canonique seulement si les chemins sont disjoints.
    /// 8. **Origine** : toutes les opérations ont la même origine, sinon `OperationRefusee`. Si
    ///    `options.cible` est donnée, l'origine est écrite **dans le préfixe** (avec `target`) et dans
    ///    aucun chemin (`gNMI-spec-2.7-MUST-2`) ; en mémoire, les chemins du `PlanSet` gardent
    ///    leur `origine` (l'encodeur la remonte dans le préfixe, le décodeur la redescend : l'aller-retour
    ///    est égal). Sans cible, l'origine est dans chaque chemin et il n'y a pas de préfixe.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{OptionsProjection, OrigineGnmi, PlanSet};
    /// # fn exemple(edition: &nos_data::fusion::Edition) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let plan = PlanSet::depuis_edition(edition, &OptionsProjection::nouvelles(OrigineGnmi::Openconfig))?;
    /// println!("{} opération(s)", plan.nombre_operations());
    /// # Ok(()) }
    /// ```
    pub fn depuis_edition(
        edition: &Edition,
        options: &OptionsProjection,
    ) -> Result<PlanSet, ErreurConnexion> {
        let _ = (edition, options);
        unimplemented!("WP510")
    }

    /// Texte du plan pour l'affichage : une ligne par opération, dans l'ordre d'envoi
    /// (`delete <chemin>`, `replace <chemin> <JSON>`, `update <chemin> <JSON>`).
    ///
    /// Les valeurs **sensibles** sont remplacées par `***` : feuille dont le type YANG est
    /// `crypt-hash` (RFC 7317) ou dont l'extension `nacm:default-deny-all` est posée (le schéma de
    /// `contexte` le dit ; sans `contexte`, seuls les motifs jouent), et tout nœud dont le chemin
    /// correspond à un motif de [`MasqueValeurs`] (motifs du profil, `particularites.motifs_sensibles`).
    /// Le texte reste malgré cela à traiter comme de la configuration : jamais dans un journal.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::MasqueValeurs;
    /// # fn exemple(plan: &nos_connect::gnmi::PlanSet) {
    /// println!("{}", plan.decrire(None, &MasqueValeurs::par_defaut()));
    /// # }
    /// ```
    pub fn decrire(&self, contexte: Option<&ContexteYang>, masque: &MasqueValeurs) -> String {
        let _ = (contexte, masque);
        unimplemented!("WP510")
    }
}

/// Motifs qui désignent des valeurs sensibles, pour l'affichage d'un plan.
///
/// ```
/// use nos_connect::gnmi::MasqueValeurs;
/// let m = MasqueValeurs::par_defaut();
/// assert!(m.motifs_chemins.is_empty());
/// assert!(m.mots_cles.iter().any(|mot| mot == "password"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueValeurs {
    /// Motifs de chemin (`*` = toute suite de caractères, sur le texte `Display` sans l'origine) :
    /// la valeur du nœud est masquée. Vient du profil (`particularites.motifs_sensibles`).
    pub motifs_chemins: Vec<String>,
    /// Mots (insensibles à la casse) qui, dans un **nom de nœud**, rendent la valeur sensible.
    pub mots_cles: Vec<String>,
}

impl MasqueValeurs {
    /// Masque par défaut : aucun motif de chemin, mots `password`, `secret`, `key`, `community`,
    /// `token`.
    ///
    /// ```
    /// use nos_connect::gnmi::MasqueValeurs;
    /// assert_eq!(MasqueValeurs::par_defaut().mots_cles.len(), 5);
    /// ```
    pub fn par_defaut() -> MasqueValeurs {
        MasqueValeurs {
            motifs_chemins: Vec::new(),
            mots_cles: ["password", "secret", "key", "community", "token"]
                .iter()
                .map(|m| (*m).to_owned())
                .collect(),
        }
    }

    /// Ajoute des motifs de chemin (ceux du profil).
    ///
    /// ```
    /// use nos_connect::gnmi::MasqueValeurs;
    /// let m = MasqueValeurs::par_defaut().avec_motifs(&["/system/*/auth".to_owned()]);
    /// assert_eq!(m.motifs_chemins.len(), 1);
    /// ```
    pub fn avec_motifs(mut self, motifs: &[String]) -> MasqueValeurs {
        self.motifs_chemins.extend(motifs.iter().cloned());
        self
    }
}

/// Une opération réussie d'un `Set` (`UpdateResult`, `gNMI-spec-3.4.2-MUST-2`).
///
/// ```
/// use nos_connect::gnmi::{CheminGnmi, GenreOperationSet, OrigineGnmi, ResultatOperationSet};
/// let r = ResultatOperationSet { genre: GenreOperationSet::MiseAJour, chemin: CheminGnmi::racine(OrigineGnmi::Native) };
/// assert_eq!(r.genre, GenreOperationSet::MiseAJour);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatOperationSet {
    /// `op` : `DELETE`, `REPLACE` ou `UPDATE`.
    pub genre: GenreOperationSet,
    /// Chemin de l'opération, tel que rendu par l'équipement.
    pub chemin: CheminGnmi,
}

/// Résultat d'un `Set` **réussi** (toute erreur est une [`ErreurConnexion`]).
///
/// ```
/// use nos_connect::gnmi::SetResultat;
/// assert!(SetResultat::vide().operations.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetResultat {
    /// Horodatage du `SetResponse`, en nanosecondes depuis l'époque Unix ; `0` pour un plan vide.
    pub horodatage_ns: i64,
    /// Un résultat par opération, dans l'ordre de la requête (`gNMI-spec-3.4-MUST-5`).
    pub operations: Vec<ResultatOperationSet>,
}

impl SetResultat {
    /// Résultat d'un plan vide : rien n'a été envoyé.
    ///
    /// ```
    /// use nos_connect::gnmi::SetResultat;
    /// assert_eq!(SetResultat::vide().horodatage_ns, 0);
    /// ```
    pub fn vide() -> SetResultat {
        SetResultat::default()
    }

    /// Effet du succès : `Inchange` pour un plan vide (rien n'est parti), `Modifie` sinon.
    ///
    /// ```
    /// use nos_connect::erreurs::EffetEcriture;
    /// use nos_connect::gnmi::SetResultat;
    /// assert_eq!(SetResultat::vide().effet(), EffetEcriture::Inchange);
    /// ```
    pub fn effet(&self) -> crate::erreurs::EffetEcriture {
        if self.operations.is_empty() {
            crate::erreurs::EffetEcriture::Inchange
        } else {
            crate::erreurs::EffetEcriture::Modifie
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Conversion M2 <-> gNMI
// ---------------------------------------------------------------------------------------------

/// Encode le nœud désigné de l'arbre de M2 en valeur gNMI (`gNMI-spec-2.3.1-MUST-2`, `RFC7951-6.8`,
/// `RFC7951-6.10`).
///
/// `JsonIetf` : RFC 7951 (`int64`, `uint64`, `decimal64` en chaîne ; `empty` en `[null]` ;
/// `identityref` qualifié par le **nom du module** ; union selon le type retenu). `Json` n'est **pas**
/// pris en charge en J5 : [`ErreurConnexion::FonctionNonSupportee`]. Une feuille s'écrit en valeur
/// nue, un conteneur ou une entrée de liste en objet, une liste en tableau.
///
/// # Erreurs
///
/// [`ErreurConnexion::Donnees`] (chemin absent de l'arbre) ; [`ErreurConnexion::FonctionNonSupportee`]
/// pour tout encodage autre que `JsonIetf`.
///
/// ```no_run
/// use nos_connect::gnmi::{encoder_valeur_gnmi, EncodageGnmi};
/// use nos_data::chemin::CheminDonnees;
/// # fn exemple(arbre: &nos_data::arbre::ArbreDonnees) -> Result<(), Box<dyn std::error::Error>> {
/// let chemin = CheminDonnees::analyser("/ex-reseau:reseau/description")?;
/// let valeur = encoder_valeur_gnmi(arbre, &chemin, EncodageGnmi::JsonIetf)?;
/// assert!(valeur.taille() > 0);
/// # Ok(()) }
/// ```
pub fn encoder_valeur_gnmi(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
    encodage: EncodageGnmi,
) -> Result<ValeurGnmi, ErreurConnexion> {
    let _ = (arbre, chemin, encodage);
    unimplemented!("WP510")
}

/// Décode la valeur gNMI du nœud désigné en arbre de M2 (arbre **complet depuis la racine** : les
/// ancêtres et les clés sont tirés du chemin, comme `ContexteDecodageJson::Ressource`).
///
/// Une feuille en valeur nue est enveloppée sous le nom qualifié du nœud avant d'appeler le codec de M2.
/// Les scalaires typés sont d'abord convertis en JSON RFC 7951 ; une valeur `Json` est refusée. Le
/// décodage est **strict** (membre inconnu refusé) et borné par [`LimitesGnmi`] (taille, profondeur,
/// nombre de nœuds, avant d'allouer l'arbre). Rien n'est modifié si une
/// erreur est rendue.
///
/// # Erreurs
///
/// [`ErreurConnexion::ReponseGnmiInvalide`] (JSON invalide, taille ou profondeur excessive, forme non
/// supportée, valeur incompatible avec le schéma : la raison reprend l'erreur de M2).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::gnmi::{decoder_valeur_gnmi, ValeurGnmi};
/// use nos_data::chemin::CheminDonnees;
/// # fn exemple(ctx: &Arc<nos_yang::contexte::ContexteYang>) -> Result<(), Box<dyn std::error::Error>> {
/// let chemin = CheminDonnees::analyser("/ex-reseau:reseau/description")?;
/// let arbre = decoder_valeur_gnmi(ctx, &chemin, &ValeurGnmi::JsonIetf(br#""coeur""#.to_vec()))?;
/// assert_eq!(arbre.taille(), 2);
/// # Ok(()) }
/// ```
pub fn decoder_valeur_gnmi(
    contexte: &Arc<ContexteYang>,
    chemin: &CheminDonnees,
    valeur: &ValeurGnmi,
) -> Result<ArbreDonnees, ErreurConnexion> {
    let _ = (contexte, chemin, valeur);
    unimplemented!("WP510")
}

/// Assemble les notifications d'un `Get` en **un** arbre de M2 (`gNMI-spec-3.3.2-MUST-1`).
///
/// Pour chaque notification : chemins absolus ([`NotificationGnmi::chemins_absolus`]), conversion
/// ([`CheminGnmi::vers_chemin_donnees`]), décodage ([`decoder_valeur_gnmi`]), fusion dans l'arbre
/// résultat. Une suppression dans une notification d'un `Get` est ignorée. Un nœud rendu deux fois :
/// **la dernière valeur l'emporte**. Tout-ou-rien : au premier échec, aucun arbre n'est rendu.
///
/// # Erreurs
///
/// [`ErreurConnexion::ReponseGnmiInvalide`], [`ErreurConnexion::CheminGnmiInvalide`].
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::gnmi::{notifications_vers_arbre, NotificationGnmi};
/// # fn exemple(ctx: &Arc<nos_yang::contexte::ContexteYang>, n: Vec<NotificationGnmi>) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let arbre = notifications_vers_arbre(ctx, &n)?;
/// println!("{} nœuds", arbre.taille());
/// # Ok(()) }
/// ```
pub fn notifications_vers_arbre(
    contexte: &Arc<ContexteYang>,
    notifications: &[NotificationGnmi],
) -> Result<ArbreDonnees, ErreurConnexion> {
    let _ = (contexte, notifications);
    unimplemented!("WP510")
}

// ---------------------------------------------------------------------------------------------
// Messages : seule porte d'accès au décodage protobuf
// ---------------------------------------------------------------------------------------------

/// Genre de message gNMI à décoder (toujours connu de l'appelant : le protobuf ne l'annonce pas).
///
/// `non_exhaustive` : `Subscribe` s'ajoutera en J7 (WP713).
///
/// ```
/// use nos_connect::gnmi::GenreMessageGnmi;
/// assert_ne!(GenreMessageGnmi::RequeteLecture, GenreMessageGnmi::ReponseLecture);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GenreMessageGnmi {
    /// `CapabilityResponse`.
    ReponseCapacites,
    /// `GetRequest`.
    RequeteLecture,
    /// `GetResponse`.
    ReponseLecture,
    /// `SetRequest`.
    RequeteEcriture,
    /// `SetResponse`.
    ReponseEcriture,
}

/// Un `GetRequest` en types du projet.
///
/// ```
/// use nos_connect::gnmi::{EncodageGnmi, PrefixeGnmi, RequeteLecture, TypeDonneesGnmi};
/// let r = RequeteLecture { prefixe: PrefixeGnmi::default(), chemins: Vec::new(), type_donnees: TypeDonneesGnmi::Config, encodage: EncodageGnmi::JsonIetf };
/// assert!(r.chemins.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct RequeteLecture {
    /// Préfixe (`target`).
    pub prefixe: PrefixeGnmi,
    /// Chemins demandés ; au moins un (la racine est le chemin vide).
    pub chemins: Vec<CheminGnmi>,
    /// Type de données.
    pub type_donnees: TypeDonneesGnmi,
    /// Encodage demandé.
    pub encodage: EncodageGnmi,
}

/// Message gNMI décodé. `non_exhaustive` : `Subscribe` en J7.
///
/// ```
/// use nos_connect::gnmi::{MessageGnmi, PlanSet};
/// let m = MessageGnmi::RequeteEcriture(PlanSet::default());
/// assert!(matches!(m, MessageGnmi::RequeteEcriture(_)));
/// ```
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum MessageGnmi {
    /// `CapabilityResponse`.
    ReponseCapacites(CapacitesGnmi),
    /// `GetRequest`.
    RequeteLecture(RequeteLecture),
    /// `GetResponse` : une notification par chemin demandé (`gNMI-spec-3.3.2-MUST-1`).
    ReponseLecture(Vec<NotificationGnmi>),
    /// `SetRequest` : exactement ce que le client envoie.
    RequeteEcriture(PlanSet),
    /// `SetResponse` réussi ; un `SetResponse` en échec est une erreur (voir [`ClientGnmi::appliquer`]).
    ReponseEcriture(SetResultat),
}

/// Décode des octets protobuf en message gNMI du projet : **seule porte d'accès** au décodage de
/// `prost`, pour WP517 (fuzzing), les tests et le client.
///
/// Garanties : ne panique jamais, quelle que soit l'entrée ; refuse tout message de plus de
/// [`LimitesGnmi::par_defaut`]`().message_recu_max` octets (avant tout décodage) ; refuse plus de
/// `notifications_max` notifications ou de `chemins_max` chemins ; ne lit **pas** le contenu JSON des
/// valeurs (c'est [`decoder_valeur_gnmi`]) ; ne rend jamais un type de `tonic` ou de `prost`.
///
/// # Erreurs
///
/// [`ErreurConnexion::ReponseGnmiInvalide`] : protobuf mal formé, UTF-8 invalide, limite dépassée.
///
/// ```no_run
/// use nos_connect::gnmi::{decoder_message_gnmi, GenreMessageGnmi, MessageGnmi};
/// # fn exemple(octets: &[u8]) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// if let MessageGnmi::ReponseLecture(notifications) = decoder_message_gnmi(octets, GenreMessageGnmi::ReponseLecture)? {
///     println!("{} notification(s)", notifications.len());
/// }
/// # Ok(()) }
/// ```
pub fn decoder_message_gnmi(
    octets: &[u8],
    genre: GenreMessageGnmi,
) -> Result<MessageGnmi, ErreurConnexion> {
    let _ = (octets, genre);
    unimplemented!("WP510")
}

/// Encode un message du projet en protobuf (propriétés `décoder(encoder(m)) == m` de WP510T ;
/// graines du corpus de WP517).
///
/// # Erreurs
///
/// [`ErreurConnexion::ReponseGnmiInvalide`] si le message dépasse [`LimitesGnmi::message_envoye_max`]
/// ou n'est pas représentable (forme `NonSupportee`).
///
/// ```no_run
/// use nos_connect::gnmi::{encoder_message_gnmi, MessageGnmi, PlanSet};
/// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let octets = encoder_message_gnmi(&MessageGnmi::RequeteEcriture(PlanSet::default()))?;
/// assert!(octets.len() < 16);
/// # Ok(()) }
/// ```
pub fn encoder_message_gnmi(message: &MessageGnmi) -> Result<Vec<u8>, ErreurConnexion> {
    let _ = message;
    unimplemented!("WP510")
}

// ---------------------------------------------------------------------------------------------
// Paramètres et session
// ---------------------------------------------------------------------------------------------

/// Comment vérifier le certificat du serveur. **Il n'existe aucune option « ne pas vérifier »**
/// (`BRIEF-SEC-1`, `gNMI-spec-3.1-MUST-1`).
///
/// ```
/// use nos_connect::gnmi::VerificationTls;
/// let v = VerificationTls::Empreinte("00".repeat(32));
/// assert!(matches!(v, VerificationTls::Empreinte(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationTls {
    /// Autorité(s) de certification de confiance, en PEM (une ou plusieurs). Le certificat du
    /// serveur doit se chaîner à l'une d'elles, être valide en date, et **correspondre au nom**
    /// ([`ParametresGnmi::nom_tls`]). Aucune autre racine n'est approuvée (ni celles du système).
    Autorite(String),
    /// Comme `Autorite`, le PEM étant lu dans ce fichier à la connexion (erreur : `Io`).
    FichierAutorite(PathBuf),
    /// Empreinte SHA-256 du certificat **feuille** du serveur (DER) : 64 chiffres hexadécimaux, casse
    /// libre, séparateurs `:` permis. Pour les équipements à certificat auto-signé. Le certificat
    /// doit être **valide en date** ; le nom n'est pas contrôlé (un certificat auto-signé porte
    /// rarement le bon nom) : l'empreinte tient lieu d'identité. Empreinte mal formée : refus
    /// **avant** toute connexion réseau ([`ErreurConnexion::CertificatInvalide`]).
    Empreinte(String),
}

/// Certificat client pour TLS mutuel (`gNMI-spec-3.1-MUST-2`), facultatif.
///
/// La clé privée est un [`Secret`] : jamais dans un `Debug`.
///
/// ```
/// use nos_connect::gnmi::IdentiteClientTls;
/// use nos_connect::netconf_transport::Secret;
/// let i = IdentiteClientTls { certificat_pem: "-----BEGIN CERTIFICATE-----".to_owned(), cle_privee_pem: Secret::nouveau("cle".to_owned()) };
/// assert!(!format!("{i:?}").contains("cle\""));
/// ```
#[derive(Debug, Clone)]
pub struct IdentiteClientTls {
    /// Chaîne de certificats du client, en PEM.
    pub certificat_pem: String,
    /// Clé privée, en PEM.
    pub cle_privee_pem: Secret,
}

/// Limites contre une réponse démesurée ou piégée (équipement distant, donc non fiable).
///
/// ```
/// use nos_connect::gnmi::LimitesGnmi;
/// let l = LimitesGnmi::par_defaut();
/// assert_eq!(l.message_recu_max, 64 * 1024 * 1024);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitesGnmi {
    /// Taille maximale d'un message **reçu**, en octets (64 Mio) ; au-delà : `ReponseGnmiInvalide`.
    pub message_recu_max: usize,
    /// Taille maximale d'un message **envoyé** (16 Mio) ; au-delà : refus avant tout envoi.
    pub message_envoye_max: usize,
    /// Nombre maximal de chemins dans une requête (1 024).
    pub chemins_max: usize,
    /// Nombre maximal de notifications dans une réponse (100 000).
    pub notifications_max: usize,
    /// Profondeur JSON maximale (256, valeur de M2).
    pub profondeur_json_max: usize,
    /// Nombre maximal de nœuds JSON dans une valeur (1 000 000) ; au-delà : `ReponseGnmiInvalide`
    /// (contrôlé en flux, avant d'allouer l'arbre).
    pub noeuds_json_max: usize,
    /// Nombre maximal d'éléments dans un chemin (64).
    pub elements_par_chemin_max: usize,
    /// Longueur maximale d'un nom d'élément, en octets (256).
    pub nom_max: usize,
    /// Longueur maximale d'une valeur de clé, en octets (1 024), et nombre maximal de clés par élément (16).
    pub cle_max: usize,
}

impl LimitesGnmi {
    /// Valeurs de départ.
    ///
    /// ```
    /// use nos_connect::gnmi::LimitesGnmi;
    /// assert_eq!(LimitesGnmi::par_defaut().chemins_max, 1024);
    /// ```
    pub fn par_defaut() -> LimitesGnmi {
        LimitesGnmi {
            message_recu_max: 64 * 1024 * 1024,
            message_envoye_max: 16 * 1024 * 1024,
            chemins_max: 1024,
            notifications_max: 100_000,
            profondeur_json_max: 256,
            noeuds_json_max: 1_000_000,
            elements_par_chemin_max: 64,
            nom_max: 256,
            cle_max: 1024,
        }
    }
}

/// Où et comment se connecter à un équipement gNMI. `Debug` ne montre aucun secret.
///
/// ```
/// use nos_connect::gnmi::{ParametresGnmi, VerificationTls, EncodageGnmi, PORT_GNMI_DEFAUT};
/// use nos_connect::netconf_transport::Secret;
/// let p = ParametresGnmi::nouveau(
///     "eos1", "198.51.100.8", "eos1.exemple.test",
///     VerificationTls::Empreinte("ab".repeat(32)),
///     "admin", Secret::nouveau("tres-secret".to_owned()),
/// )
/// .avec_port(6030);
/// assert_eq!(p.port, 6030);
/// assert_eq!(p.encodage_requis, EncodageGnmi::JsonIetf);
/// assert!(!format!("{p:?}").contains("tres-secret"));
/// let _ = PORT_GNMI_DEFAUT;
/// ```
#[derive(Debug, Clone)]
pub struct ParametresGnmi {
    /// Nom de l'équipement dans les erreurs et les traces.
    pub nom_equipement: String,
    /// Adresse ou nom d'hôte.
    pub hote: String,
    /// Port TCP ([`PORT_GNMI_DEFAUT`] par défaut).
    pub port: u16,
    /// Nom attendu dans le certificat (mode `Autorite`) et nom envoyé en SNI.
    pub nom_tls: String,
    /// Vérification du certificat du serveur.
    pub verification: VerificationTls,
    /// Nom d'utilisateur des métadonnées gRPC (`gNMI-spec-3.1-MUST-4`).
    pub utilisateur: String,
    /// Mot de passe des métadonnées, ou `None` (seul le nom est alors envoyé).
    pub mot_de_passe: Option<Secret>,
    /// Certificat client (TLS mutuel), ou `None`.
    pub identite_client: Option<IdentiteClientTls>,
    /// Délais. `connexion` borne TCP, TLS et le premier `Capabilities` ; `reponse` est l'**échéance
    /// totale** de chaque appel RPC unaire (`Get`, `Set`, `Capabilities`). Défauts : 10 s et 60 s.
    pub delais: DelaisTransport,
    /// Limites de taille.
    pub limites: LimitesGnmi,
    /// Encodage que l'équipement doit annoncer à la connexion : `JsonIetf` (seule valeur acceptée par
    /// `verifier` en J5 ; écart voulu à `gNMI-spec-2.3.1-MUST-4`, à valider par l'humain).
    pub encodage_requis: EncodageGnmi,
}

impl ParametresGnmi {
    /// Paramètres avec les valeurs par défaut (port 9339, délais 10 s et 60 s, limites par défaut,
    /// `JSON_IETF` exigé, pas de certificat client).
    ///
    /// ```
    /// use nos_connect::gnmi::{ParametresGnmi, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = ParametresGnmi::nouveau("r1", "h", "h", VerificationTls::Empreinte("00".repeat(32)), "u", Secret::nouveau("m".to_owned()));
    /// assert_eq!(p.port, 9339);
    /// ```
    pub fn nouveau(
        nom_equipement: &str,
        hote: &str,
        nom_tls: &str,
        verification: VerificationTls,
        utilisateur: &str,
        mot_de_passe: Secret,
    ) -> ParametresGnmi {
        ParametresGnmi {
            nom_equipement: nom_equipement.to_owned(),
            hote: hote.to_owned(),
            port: PORT_GNMI_DEFAUT,
            nom_tls: nom_tls.to_owned(),
            verification,
            utilisateur: utilisateur.to_owned(),
            mot_de_passe: Some(mot_de_passe),
            identite_client: None,
            delais: DelaisTransport::default(),
            limites: LimitesGnmi::par_defaut(),
            encodage_requis: EncodageGnmi::JsonIetf,
        }
    }

    /// Change le port.
    ///
    /// ```
    /// use nos_connect::gnmi::{ParametresGnmi, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = ParametresGnmi::nouveau("r1", "h", "h", VerificationTls::Empreinte("00".repeat(32)), "u", Secret::nouveau("m".to_owned())).avec_port(6030);
    /// assert_eq!(p.port, 6030);
    /// ```
    pub fn avec_port(mut self, port: u16) -> ParametresGnmi {
        self.port = port;
        self
    }

    /// Change les délais.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_connect::gnmi::{ParametresGnmi, VerificationTls};
    /// use nos_connect::netconf_transport::{DelaisTransport, Secret};
    /// let delais = DelaisTransport { connexion: Duration::from_secs(2), reponse: Duration::from_secs(5) };
    /// let p = ParametresGnmi::nouveau("r1", "h", "h", VerificationTls::Empreinte("00".repeat(32)), "u", Secret::nouveau("m".to_owned())).avec_delais(delais);
    /// assert_eq!(p.delais.reponse, Duration::from_secs(5));
    /// ```
    pub fn avec_delais(mut self, delais: DelaisTransport) -> ParametresGnmi {
        self.delais = delais;
        self
    }

    /// Change l'encodage exigé à la connexion.
    ///
    /// ```
    /// use nos_connect::gnmi::{EncodageGnmi, ParametresGnmi, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = ParametresGnmi::nouveau("r1", "h", "h", VerificationTls::Empreinte("00".repeat(32)), "u", Secret::nouveau("m".to_owned())).avec_encodage_requis(EncodageGnmi::Json);
    /// assert_eq!(p.encodage_requis, EncodageGnmi::Json);
    /// ```
    pub fn avec_encodage_requis(mut self, encodage: EncodageGnmi) -> ParametresGnmi {
        self.encodage_requis = encodage;
        self
    }

    /// Contrôle statique, **sans réseau** : hôte et nom TLS non vides, port non nul, délais de 1 ms
    /// à 1 heure, limites non nulles, empreinte bien formée (64 chiffres hexadécimaux),
    /// encodage exigé `JsonIetf`. [`ClientGnmi::connecter`] l'appelle d'abord.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::CertificatInvalide`] (empreinte), [`ErreurConnexion::OperationRefusee`]
    /// (autre champ), toujours avant toute connexion.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::gnmi::ParametresGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// p.verifier()?;
    /// # Ok(()) }
    /// ```
    pub fn verifier(&self) -> Result<(), ErreurConnexion> {
        unimplemented!("WP510")
    }
}

/// Opération gNMI, pour l'observateur et le suivi. `non_exhaustive` : `Subscribe` en J7.
///
/// ```
/// use nos_connect::gnmi::OperationGnmi;
/// assert_eq!(OperationGnmi::Set.nom(), "set");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OperationGnmi {
    /// `Capabilities`.
    Capacites,
    /// `Get`.
    Get,
    /// `Set`.
    Set,
}

impl OperationGnmi {
    /// Nom employé dans [`ErreurConnexion::Operation`] : `capabilities`, `get`, `set`.
    ///
    /// ```
    /// use nos_connect::gnmi::OperationGnmi;
    /// assert_eq!(OperationGnmi::Capacites.nom(), "capabilities");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            OperationGnmi::Capacites => "capabilities",
            OperationGnmi::Get => "get",
            OperationGnmi::Set => "set",
        }
    }
}

/// Observe les messages **protobuf exacts** envoyés et reçus (preuve de `BRIEF-SIG-1` : le test
/// décode l'octet envoyé avec [`decoder_message_gnmi`] et le compare au plan). Les octets
/// contiennent la configuration : un observateur ne doit pas les journaliser. Les métadonnées gRPC
/// (identifiants) ne sont **jamais** transmises à l'observateur.
///
/// ```
/// use nos_connect::gnmi::{ObservateurGnmi, OperationGnmi};
/// struct Compteur;
/// impl ObservateurGnmi for Compteur {
///     fn envoye(&self, _operation: OperationGnmi, _message: &[u8]) {}
///     fn recu(&self, _operation: OperationGnmi, _message: &[u8]) {}
/// }
/// let _o: &dyn ObservateurGnmi = &Compteur;
/// ```
pub trait ObservateurGnmi: Send + Sync {
    /// Un message de requête vient d'être écrit.
    fn envoye(&self, operation: OperationGnmi, message: &[u8]);
    /// Un message de réponse vient d'être lu.
    fn recu(&self, operation: OperationGnmi, message: &[u8]);
}

/// Session gNMI vers un équipement (`Send + Sync`). Un client = un canal gRPC TLS ; les appels
/// demandent `&mut self` (un appel à la fois par session, comme `ClientNetconf`).
///
/// Cycle de vie : [`ClientGnmi::connecter`] (TCP, TLS, vérification du certificat, `Capabilities`),
/// puis `lire` / `appliquer` autant de fois que voulu, puis [`ClientGnmi::fermer`]. Après une erreur
/// qui laisse le canal ou le résultat incertain, [`ClientGnmi::est_utilisable`] vaut `false` et tout
/// appel rend [`ErreurConnexion::SessionFermee`] (enveloppée).
///
/// ```no_run
/// use nos_connect::gnmi::{ClientGnmi, ParametresGnmi};
/// # async fn exemple(params: ParametresGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let client = ClientGnmi::connecter(params).await?;
/// println!("{} : gNMI {}", client.nom(), client.capacites_negociees().version_gnmi);
/// client.fermer().await?;
/// # Ok(()) }
/// ```
pub struct ClientGnmi {
    nom: String,
    capacites: CapacitesGnmi,
    utilisable: bool,
    schema: Option<Arc<ContexteYang>>,
    observateur: Option<Arc<dyn ObservateurGnmi>>,
}

impl fmt::Debug for ClientGnmi {
    /// Nom et état seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientGnmi")
            .field("nom", &self.nom)
            .field("utilisable", &self.utilisable)
            .finish_non_exhaustive()
    }
}

impl ClientGnmi {
    /// Ouvre la session : [`ParametresGnmi::verifier`], TCP, TLS 1.2 ou plus avec vérification du
    /// certificat, puis `Capabilities` (qui prouve aussi les identifiants).
    ///
    /// Ordre et erreurs (toutes enveloppées dans `Operation { operation: "connexion" }`) :
    /// paramètres invalides, puis réseau ([`ErreurConnexion::Reseau`]), puis certificat
    /// ([`ErreurConnexion::CertificatInvalide`], **sans** envoi d'identifiants), puis identifiants
    /// ([`ErreurConnexion::GnmiStatut`] code 16, test `n05`), puis encodage exigé absent
    /// ([`ErreurConnexion::FonctionNonSupportee`], test `p02`). Délai de `delais.connexion` :
    /// [`ErreurConnexion::DelaiDepasse`]. Aucun nouvel essai.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{ClientGnmi, ParametresGnmi};
    /// # async fn exemple(params: ParametresGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let _client = ClientGnmi::connecter(params).await?;
    /// # Ok(()) }
    /// ```
    pub async fn connecter(params: ParametresGnmi) -> Result<ClientGnmi, ErreurConnexion> {
        let _ = params;
        unimplemented!("WP510")
    }

    /// Joint le schéma de M1 de l'équipement ; nécessaire à [`ClientGnmi::lire`] (qui construit un
    /// arbre).
    ///
    /// ```no_run
    /// # fn exemple(client: nos_connect::gnmi::ClientGnmi, ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>) {
    /// let client = client.avec_schema(ctx);
    /// assert!(client.schema().is_some());
    /// # }
    /// ```
    pub fn avec_schema(mut self, schema: Arc<ContexteYang>) -> ClientGnmi {
        self.schema = Some(schema);
        self
    }

    /// Joint un observateur des messages protobuf.
    ///
    /// ```no_run
    /// # fn exemple(client: nos_connect::gnmi::ClientGnmi, o: std::sync::Arc<dyn nos_connect::gnmi::ObservateurGnmi>) {
    /// let client = client.avec_observateur(o);
    /// assert!(client.observateur().is_some());
    /// # }
    /// ```
    pub fn avec_observateur(mut self, observateur: Arc<dyn ObservateurGnmi>) -> ClientGnmi {
        self.observateur = Some(observateur);
        self
    }

    /// Schéma joint, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.schema().is_some() }
    /// ```
    pub fn schema(&self) -> Option<&Arc<ContexteYang>> {
        self.schema.as_ref()
    }

    /// Observateur joint, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.observateur().is_some() }
    /// ```
    pub fn observateur(&self) -> Option<&Arc<dyn ObservateurGnmi>> {
        self.observateur.as_ref()
    }

    /// Nom de l'équipement (celui de [`ParametresGnmi::nom_equipement`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> &str { client.nom() }
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Capacités obtenues à la connexion (ou au dernier appel de [`ClientGnmi::capacites`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> usize { client.capacites_negociees().modeles.len() }
    /// ```
    pub fn capacites_negociees(&self) -> &CapacitesGnmi {
        &self.capacites
    }

    /// `false` quand la session est inutilisable (après un résultat incertain, une coupure ou
    /// [`ClientGnmi::fermer`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.est_utilisable() }
    /// ```
    pub fn est_utilisable(&self) -> bool {
        self.utilisable
    }

    /// `Capabilities`, **demandées de nouveau** à l'équipement (`gNMI-spec-3.2-MUST-1`) ; met à jour
    /// [`ClientGnmi::capacites_negociees`]. Erreurs : voir le module ; `operation` = `capabilities`.
    ///
    /// ```no_run
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let c = client.capacites().await?;
    /// println!("{} modèle(s)", c.modeles.len());
    /// # Ok(()) }
    /// ```
    pub async fn capacites(&mut self) -> Result<CapacitesGnmi, ErreurConnexion> {
        unimplemented!("WP510")
    }

    /// `Get` : lit les chemins et rend **un** arbre de M2 (`gNMI-spec-3.3-MUST-1`, `r01`).
    ///
    /// Une seule requête `GetRequest` avec tous les chemins, l'encodage exigé à la connexion
    /// (`JSON_IETF` en général) et le `type_donnees` demandé ; puis
    /// [`notifications_vers_arbre`]. Refus **avant** tout envoi : aucun schéma joint
    /// ([`ErreurConnexion::OperationRefusee`]), liste de chemins vide ou plus grande que
    /// [`LimitesGnmi::chemins_max`]. Chemin absent de l'équipement : [`ErreurConnexion::GnmiStatut`]
    /// code 5 (`r02`). Charge JSON invalide : [`ErreurConnexion::ReponseGnmiInvalide`] ; l'arbre
    /// local n'est pas touché (`r03`).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi, TypeDonneesGnmi};
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let arbre = client.lire(&[CheminGnmi::racine(OrigineGnmi::Openconfig)], TypeDonneesGnmi::Config).await?;
    /// println!("{} nœuds", arbre.taille());
    /// # Ok(()) }
    /// ```
    pub async fn lire(
        &mut self,
        chemins: &[CheminGnmi],
        type_donnees: TypeDonneesGnmi,
    ) -> Result<ArbreDonnees, ErreurConnexion> {
        let _ = (chemins, type_donnees);
        unimplemented!("WP510")
    }

    /// Comme [`ClientGnmi::lire`], sans schéma : rend les notifications brutes (une par chemin).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi, TypeDonneesGnmi};
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let n = client.lire_notifications(&[CheminGnmi::racine(OrigineGnmi::Native)], TypeDonneesGnmi::Tout).await?;
    /// println!("{}", n.len());
    /// # Ok(()) }
    /// ```
    pub async fn lire_notifications(
        &mut self,
        chemins: &[CheminGnmi],
        type_donnees: TypeDonneesGnmi,
    ) -> Result<Vec<NotificationGnmi>, ErreurConnexion> {
        let _ = (chemins, type_donnees);
        unimplemented!("WP510")
    }

    /// `Set` : envoie le plan en **un seul** `SetRequest` (`gNMI-spec-3.4.3-MUST-3`, `BRIEF-SIG-1`).
    ///
    /// - Plan vide : **aucun** envoi, résultat [`SetResultat::vide`] (`s02`).
    /// - Sinon un `SetRequest` : `delete`, `replace`, `update` dans l'ordre du plan, rien d'autre
    ///   (pas de `union_replace`, pas d'extension). Les octets envoyés sont ceux de
    ///   `encoder_message_gnmi(RequeteEcriture(plan))`.
    /// - Réponse : un résultat par opération, dans l'ordre. Si le statut global ou une opération est en
    ///   erreur : aucune partie n'est appliquée (transaction, `gNMI-spec-3.4.3-MUST-1`) et l'erreur est
    ///   un [`ErreurConnexion::GnmiStatut`] **de l'opération fautive** : la première dont le code n'est
    ///   ni `OK` (0) ni `ABORTED` (10) ; sinon celui du statut global ; `details` donne le rang et le
    ///   chemin (`opération 2/5 : update /interfaces/...`) **quand les résultats les portent**, sinon
    ///   seulement ce qui est connu (jamais un rang inventé) (`s03`, `3.4.7-MUST-2` et `-MUST-3`).
    ///   Un nombre de résultats différent du nombre d'opérations, un ordre incohérent ou un protobuf
    ///   illisible : [`ErreurConnexion::ReponseSetInvalide`] (effet incertain).
    /// - **Effet** de toute erreur : [`ErreurConnexion::effet_ecriture`] (table du contrat, section 3) ;
    ///   un succès : [`SetResultat::effet`].
    /// - Tout statut dont le code est classé **`Incertain`** (1, 2, 4, 8, 13, 14, 15 et tout code
    ///   inconnu : coupure, délai, ressources, erreur interne, perte de données) reçu **après l'envoi** :
    ///   `details` contient `résultat incertain` et la session devient **inutilisable** (même règle
    ///   pour tous ces codes), **aucun nouvel essai** (`f02`). Un code classé `Inchange` (3, 5, 6, 7, 9,
    ///   10, 11, 12, 16) est un refus définitif de la transaction : `details` n'a pas cette phrase et la
    ///   session reste utilisable. Une coupure TCP ou TLS pendant le `Set` arrive de `tonic` comme un
    ///   statut (`UNAVAILABLE`) : le client ne rend jamais `Reseau` ni `SessionFermee` après l'envoi.
    ///   Un délai écoulé côté client est [`ErreurConnexion::DelaiDepasse`] (`operation` = `set`).
    /// - La réponse du `Set` est décodée : toute erreur de décodage (protobuf illisible, taille,
    ///   limite) est **convertie** en [`ErreurConnexion::ReponseSetInvalide`], jamais rendue en
    ///   `ReponseGnmiInvalide`.
    /// - Refus avant envoi : plan plus grand que [`LimitesGnmi::message_envoye_max`], chemin à joker.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::PlanSet;
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi, plan: PlanSet) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let r = client.appliquer(&plan).await?;
    /// println!("{} opération(s)", r.operations.len());
    /// # Ok(()) }
    /// ```
    pub async fn appliquer(&mut self, plan: &PlanSet) -> Result<SetResultat, ErreurConnexion> {
        let _ = plan;
        unimplemented!("WP510")
    }

    /// Ferme le canal gRPC. Ne rend d'erreur que si la fermeture échoue ; une session déjà
    /// inutilisable se ferme sans erreur.
    ///
    /// ```no_run
    /// # async fn exemple(client: nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// client.fermer().await?;
    /// # Ok(()) }
    /// ```
    pub async fn fermer(self) -> Result<(), ErreurConnexion> {
        unimplemented!("WP510")
    }
}
