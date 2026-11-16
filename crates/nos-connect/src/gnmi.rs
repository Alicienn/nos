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
//! | `Capabilities` | [`ClientGnmi::connect`] (au démarrage), [`ClientGnmi::capabilities`] | `gNMI-spec-3.2-MUST-1` |
//! | `Get` | [`ClientGnmi::read`], [`ClientGnmi::read_notifications`] | `gNMI-spec-3.3-MUST-1`, `gNMI-spec-2.4.1-MUST-1` |
//! | `Set` | [`ClientGnmi::apply`] | `gNMI-spec-3.4-MUST-1`, `BRIEF-SIG-1` |
//! | `Subscribe` | **absent** (J7, WP713) | types réservés : [`OperationGnmi`] et [`MessageGnmi`] sont `non_exhaustive` |
//!
//! # Sécurité (`BRIEF-SEC-1`, `gNMI-spec-3.1-MUST-1`)
//!
//! - **TLS obligatoire**, version 1.2 au minimum. Il n'existe **aucune** option qui désactive TLS ou
//!   la vérification du certificat : [`VerificationTls`] n'a que deux familles (autorité, empreinte
//!   SHA-256). Le « mode de test explicite » du paquet est TLS avec un certificat de test (`rcgen`),
//!   pas un canal en clair.
//! - Le certificat du serveur est vérifié **avant** toute authentification ; refus : toujours
//!   [`ConnectionError::InvalidCertificate`], jamais de repli en clair.
//! - Identifiants : nom d'utilisateur et mot de passe dans les **métadonnées gRPC** de chaque appel
//!   (`gNMI-spec-3.1-MUST-3`), seulement sur le canal TLS établi. Le mot de passe est un
//!   [`Secret`] ; il n'apparaît dans aucun `Debug`, `Display`, message d'erreur ni événement
//!   `tracing` (les tests de WP510T capturent les traces).
//! - Les métadonnées d'authentification sont marquées **sensibles** (`MetadataValue::set_sensitive`) :
//!   `tonic` et `hyper` ne les affichent pas dans leurs traces. Aucun intercepteur du client ne les
//!   journalise ; l'observateur ne les reçoit jamais.
//! - Mode `Fingerprint` : l'empreinte du certificat feuille est comparée **d'abord** ; la vérification
//!   des **signatures** de la poignée de main est déléguée au fournisseur cryptographique de `rustls`
//!   (`aws-lc-rs`) ; les **dates** de validité sont vérifiées (`x509-parser`). **Pas de CRL ni d'OCSP en
//!   J5** : un certificat révoqué mais valide en date et de la bonne empreinte est accepté ; le dire
//!   dans la documentation utilisateur.
//! - Certificat client (TLS mutuel) : **facultatif**, choix à valider par l'humain.
//! - Limites **avant allocation** : `tonic` refuse toute réponse supérieure au plus petit de
//!   [`GnmiLimits::max_received_message`] et 4 Mio (`max_decoding_message_size`) ; la taille envoyée est
//!   donnée à `max_encoding_message_size` ; la **compression
//!   gRPC est désactivée** (aucun encodage annoncé : pas de bombe de décompression). Après le
//!   décodage : éléments par chemin, longueur des noms et des clés, nombre de chemins, de
//!   notifications et de nœuds JSON sont bornés par [`GnmiLimits`]. Un message refusé ne modifie
//!   rien. Aucune entrée ne fait paniquer le décodeur (`BRIEF-TEST-7`, fuzzing de WP517).
//! - Tout texte rendu par un équipement dans une erreur passe par
//!   [`crate::errors::cap_message`] (nettoyé et borné à 512 caractères).
//!
//! # Erreurs (spécification 2.5)
//!
//! - Toute erreur des méthodes de [`ClientGnmi`] est enveloppée dans [`ConnectionError::Operation`]
//!   (`operation` : `connection`, `capabilities`, `get`, `set`) ; tester avec
//!   [`ConnectionError::cause`].
//! - Statut gRPC d'erreur de l'équipement : [`ConnectionError::GnmiStatus`], code conservé tel quel
//!   (`UNAUTHENTICATED` 16, `NOT_FOUND` 5 pour un chemin absent, `INVALID_ARGUMENT` 3...).
//! - Délai dépassé côté client : [`ConnectionError::TimeoutExceeded`] (`operation` : `capabilities`,
//!   `get`, `set`), jamais un gel du processus.
//! - Réponse illisible ou hors limites : [`ConnectionError::InvalidGnmiResponse`]. Elle ne modifie
//!   rien.
//! - **Aucun nouvel essai automatique**, nulle part. Après une coupure ou un délai pendant un `Set`,
//!   le résultat est **incertain** : l'erreur le dit dans `details`, [`ClientGnmi::is_usable`]
//!   devient `false`, et l'appelant (M4) relit l'équipement avant toute autre écriture.
//!
//! # Chemins, préfixes, origine (`gNMI-spec-2.2.2-MUST-1`, `2.4.1-MUST-1`, `2.7`)
//!
//! Un chemin est une liste d'éléments, pas un texte ([`GnmiPath`]). Le client écrit toujours des
//! chemins **absolus**, avec l'`origin` dans **chaque** chemin et **sans** préfixe, sauf `target`
//! (seul champ du préfixe, jamais dans un chemin ordinaire : `2.2.2.1-MUST-1`). Il sait **lire** un
//! préfixe reçu : [`NotificationGnmi::absolute_paths`] le concatène devant chaque chemin.
//!
//! # Valeurs et encodages (`gNMI-spec-2.3.1-MUST-2`, `-MUST-4`)
//!
//! La spécification n'impose que `JSON` (`2.3.1-MUST-4`) ; **écart voulu** : le client **exige
//! `JSON_IETF`** (RFC 7951), seul encodage écrit et lu en J5, et le vérifie dans `Capabilities` à la
//! connexion : absent, la connexion échoue avec [`ConnectionError::UnsupportedFunction`]. `Json` et
//! `JsonIetf` sont **deux encodages distincts** : le client ne bascule jamais de l'un à l'autre, ne
//! les mélange pas (`2.3.1-MUST-3`) et refuse une valeur `Json` reçue (`InvalidGnmiResponse`). Choix à
//! valider par l'humain. Une réponse peut porter des valeurs
//! scalaires typées ([`GnmiScalar`]) : le client les convertit en JSON RFC 7951 avant de les passer
//! au codec de M2 (`int64`, `uint64`, `decimal64` en chaîne).
//!
//! # Projection d'un plan en `Set` (`BRIEF-SIG-1`)
//!
//! Voir [`PlanSet::from_edition`] : **un seul** `SetRequest` par plan et par équipement, dans
//! l'ordre `delete`, `replace`, `update` ; un plan vide n'envoie **rien**.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::gnmi::{
//!     ClientGnmi, GnmiOrigin, GnmiParameters, PlanSet, OptionsProjection, GnmiDataType,
//!     VerificationTls, GnmiPath, GnmiPathItem,
//! };
//! use nos_connect::netconf_transport::Secret;
//! # async fn exemple(
//! #     context: Arc<nos_yang::context::YangContext>,
//! #     edition: nos_data::merge::Edition,
//! # ) -> Result<(), nos_connect::errors::ConnectionError> {
//! let params = GnmiParameters::new(
//!     "eos1", "198.51.100.8", "eos1.exemple.test",
//!     VerificationTls::Fingerprint("ab".repeat(32)),
//!     "admin", Secret::from_env("NOS_MDP_EOS1")?,
//! );
//! let mut client = ClientGnmi::connect(params).await?.with_schema(context);
//! let root = GnmiPath::root(GnmiOrigin::Openconfig)
//!     .join(GnmiPathItem::new("interfaces"));
//! let tree = client.read(&[root], GnmiDataType::Config).await?;
//! let plan = PlanSet::from_edition(&edition, &OptionsProjection::new_items(GnmiOrigin::Openconfig))?;
//! if !plan.is_empty() {
//!     client.apply(&plan).await?;
//! }
//! # let _ = tree;
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use nos_data::tree::DataTree;
use nos_data::path::{DataPath, Step, Predicate};
use nos_data::merge::{Edition, OperationKind, NodeEdition};
use nos_yang::context::YangContext;

use crate::errors::ConnectionError;
use crate::netconf_transport::{TransportTimeouts, Secret};
use crate::profile::matches_pattern;

/// Port gNMI par défaut (IANA, 9339). Arista EOS écoute sur 6030 : le profil le dit.
///
/// ```
/// assert_eq!(nos_connect::gnmi::GNMI_DEFAULT_PORT, 9339);
/// ```
pub const GNMI_DEFAULT_PORT: u16 = 9339;

// ---------------------------------------------------------------------------------------------
// Chemins
// ---------------------------------------------------------------------------------------------

/// Origine (`origin`) d'un chemin gNMI : dit dans quel ensemble de modèles le chemin se lit
/// (spécification 2.7). Texte vide = modèles natifs de l'équipement.
///
/// Règles d'écriture des noms de nœud, selon l'origine : `Openconfig` et `Native` : **nom local**
/// sans préfixe de module (`interfaces`, `interface`) ; `Rfc7951` : nom qualifié par le **nom du
/// module** au premier pas et à chaque changement de module (`example-network:network`), comme en RFC 7951.
///
/// ```
/// use nos_connect::gnmi::GnmiOrigin;
/// assert_eq!(GnmiOrigin::Openconfig.as_text(), "openconfig");
/// assert_eq!(GnmiOrigin::from_text(""), GnmiOrigin::Native);
/// assert_eq!(GnmiOrigin::from_text("eos_native"), GnmiOrigin::Other("eos_native".to_owned()));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GnmiOrigin {
    /// Champ `origin` absent ou vide : modèles natifs (valeur par défaut de la cible).
    #[default]
    Native,
    /// `openconfig`.
    Openconfig,
    /// `rfc7951` : arbre YANG de l'équipement, noms qualifiés par le module.
    Rfc7951,
    /// Toute autre origine annoncée par un constructeur (`eos_native`...). Invariant : texte non
    /// vide et différent de `openconfig` et `rfc7951` ([`GnmiOrigin::from_text`] le garantit).
    Other(String),
}

impl GnmiOrigin {
    /// Texte du champ `origin` : `""`, `openconfig`, `rfc7951` ou le texte de `Other`.
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiOrigin;
    /// assert_eq!(GnmiOrigin::Native.as_text(), "");
    /// ```
    pub fn as_text(&self) -> &str {
        match self {
            GnmiOrigin::Native => "",
            GnmiOrigin::Openconfig => "openconfig",
            GnmiOrigin::Rfc7951 => "rfc7951",
            GnmiOrigin::Other(text) => text,
        }
    }

    /// Lit le texte du champ `origin` (sensible à la casse, comme la spécification).
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiOrigin;
    /// assert_eq!(GnmiOrigin::from_text("rfc7951"), GnmiOrigin::Rfc7951);
    /// ```
    pub fn from_text(text: &str) -> GnmiOrigin {
        match text {
            "" => GnmiOrigin::Native,
            "openconfig" => GnmiOrigin::Openconfig,
            "rfc7951" => GnmiOrigin::Rfc7951,
            other => GnmiOrigin::Other(other.to_owned()),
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
/// use nos_connect::gnmi::GnmiPathItem;
/// let e = GnmiPathItem::new("interface").with_key("name", "Ethernet1");
/// assert_eq!(e.keys.get("name").map(String::as_str), Some("Ethernet1"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GnmiPathItem {
    /// Nom du nœud (non vide).
    pub name: String,
    /// Clés de l'entrée de liste ; vide pour un conteneur ou une feuille.
    pub keys: BTreeMap<String, String>,
}

impl GnmiPathItem {
    /// Élément sans clé.
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiPathItem;
    /// assert!(GnmiPathItem::new("config").keys.is_empty());
    /// ```
    pub fn new(name: &str) -> GnmiPathItem {
        GnmiPathItem {
            name: name.to_owned(),
            keys: BTreeMap::new(),
        }
    }

    /// Ajoute une clé (remplace une clé de même nom).
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiPathItem;
    /// let e = GnmiPathItem::new("vlan").with_key("vlan-id", "100");
    /// assert_eq!(e.keys.len(), 1);
    /// ```
    pub fn with_key(mut self, name: &str, value: &str) -> GnmiPathItem {
        self.keys.insert(name.to_owned(), value.to_owned());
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
/// use nos_connect::gnmi::{GnmiPath, GnmiPathItem, GnmiOrigin};
/// let c = GnmiPath::root(GnmiOrigin::Openconfig)
///     .join(GnmiPathItem::new("interfaces"))
///     .join(GnmiPathItem::new("interface").with_key("name", "Ethernet1"));
/// assert_eq!(c.to_string(), "openconfig:/interfaces/interface[name=Ethernet1]");
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GnmiPath {
    /// Origine du chemin.
    pub origin: GnmiOrigin,
    /// Éléments, de la racine au nœud.
    pub elements: Vec<GnmiPathItem>,
}

impl GnmiPath {
    /// La racine de cette origine.
    ///
    /// ```
    /// use nos_connect::gnmi::{GnmiPath, GnmiOrigin};
    /// assert_eq!(GnmiPath::root(GnmiOrigin::Native).to_string(), "/");
    /// ```
    pub fn root(origin: GnmiOrigin) -> GnmiPath {
        GnmiPath {
            origin,
            elements: Vec::new(),
        }
    }

    /// Ajoute un élément à la fin.
    ///
    /// ```
    /// use nos_connect::gnmi::{GnmiPath, GnmiPathItem, GnmiOrigin};
    /// let c = GnmiPath::root(GnmiOrigin::Native).join(GnmiPathItem::new("a"));
    /// assert_eq!(c.elements.len(), 1);
    /// ```
    pub fn join(mut self, element: GnmiPathItem) -> GnmiPath {
        self.elements.push(element);
        self
    }

    /// Vrai si un élément est un joker (`*` ou `...` en nom, `*` en valeur de clé).
    ///
    /// ```
    /// use nos_connect::gnmi::{GnmiPath, GnmiPathItem, GnmiOrigin};
    /// let c = GnmiPath::root(GnmiOrigin::Native).join(GnmiPathItem::new("*"));
    /// assert!(c.has_wildcard());
    /// ```
    pub fn has_wildcard(&self) -> bool {
        self.elements
            .iter()
            .any(|e| e.name == "*" || e.name == "..." || e.keys.values().any(|value| value == "*"))
    }

    /// Lit un chemin en texte (`[origin:]/a/b[k=v][k2=v2]/c`), avec l'origine donnée. Si le texte
    /// commence par `origin:` (forme de `Display`), cette origine doit être celle donnée, sinon refus.
    ///
    /// Règles : commence par `/` (après l'origine éventuelle) ; `/` seul est la racine ; pas de `//` ;
    /// nom non vide ; valeur de clé protégée par `\` ; clé en double : refus ; texte de plus de 4096
    /// octets, plus de 64 éléments, nom de plus de 256 octets ou valeur de clé de plus de 1 024 octets :
    /// refus (bornes de [`GnmiLimits`]).
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::InvalidGnmiPath`] (chemin tel que reçu, raison précise). Ne panique
    /// jamais.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{GnmiPath, GnmiOrigin};
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let c = GnmiPath::parse("/interfaces/interface[name=Ethernet1]/config", GnmiOrigin::Openconfig)?;
    /// assert_eq!(c.elements.len(), 3);
    /// # Ok(()) }
    /// ```
    pub fn parse(text: &str, origin: GnmiOrigin) -> Result<GnmiPath, ConnectionError> {
        let invalid = |reason: &str| ConnectionError::InvalidGnmiPath {
            path: text.to_owned(),
            reason: reason.to_owned(),
        };
        if text.len() > 4096 {
            return Err(invalid("le chemin dépasse 4096 octets"));
        }
        let mut remains = text;
        if let Some((path_prefix, path)) = text.split_once(":/") {
            if path_prefix != origin.as_text() {
                return Err(invalid(
                    "l'origine du texte ne correspond pas à l'origine fournie",
                ));
            }
            remains = &text[path_prefix.len() + 1..];
            let _ = path;
        }
        if !remains.starts_with('/') {
            return Err(invalid("un chemin absolu doit commencer par /"));
        }
        if remains == "/" {
            return Ok(GnmiPath::root(origin));
        }
        let mut result = GnmiPath::root(origin);
        let mut segments = Vec::new();
        let mut start = 1usize;
        let mut escaped = false;
        for (i, b) in remains.bytes().enumerate().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == b'/' {
                segments.push(&remains[start..i]);
                start = i + 1;
            }
        }
        segments.push(&remains[start..]);
        for segment in segments {
            if segment.is_empty() {
                return Err(invalid("segment vide"));
            }
            let name_end = segment.find('[').unwrap_or(segment.len());
            let name = &segment[..name_end];
            if name.is_empty() || name.len() > 256 {
                return Err(invalid("nom vide ou trop long"));
            }
            let mut elem = GnmiPathItem::new(name);
            let mut pos = name_end;
            while pos < segment.len() {
                if segment.as_bytes().get(pos) != Some(&b'[') {
                    return Err(invalid("prédicat mal formé"));
                }
                let mut end = None;
                let mut esc = false;
                for (j, b) in segment.bytes().enumerate().skip(pos + 1) {
                    if esc {
                        esc = false;
                        continue;
                    }
                    if b == b'\\' {
                        esc = true;
                        continue;
                    }
                    if b == b']' {
                        end = Some(j);
                        break;
                    }
                }
                let end = end.ok_or_else(|| invalid("crochet fermant absent"))?;
                let pair = &segment[pos + 1..end];
                let mut eq = None;
                let mut esc = false;
                for (j, b) in pair.bytes().enumerate() {
                    if esc {
                        esc = false;
                        continue;
                    }
                    if b == b'\\' {
                        esc = true;
                        continue;
                    }
                    if b == b'=' {
                        eq = Some(j);
                        break;
                    }
                }
                let eq = eq.ok_or_else(|| invalid("clé sans valeur"))?;
                let (key, value) = (&pair[..eq], &pair[eq + 1..]);
                if key.is_empty()
                    || key.len() > 256
                    || value.len() > 1024
                    || elem.keys.len() >= 16
                    || elem.keys.contains_key(key)
                {
                    return Err(invalid("clé vide, dupliquée ou trop longue"));
                }
                let mut decoded = String::new();
                let mut chars = value.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next() {
                            Some(escaped @ ('\\' | ']' | '/')) => decoded.push(escaped),
                            _ => return Err(invalid("échappement invalide")),
                        }
                    } else {
                        decoded.push(c);
                    }
                }
                elem.keys.insert(key.to_owned(), decoded);
                pos = end + 1;
            }
            result.elements.push(elem);
            if result.elements.len() > 64 {
                return Err(invalid("plus de 64 éléments"));
            }
        }
        Ok(result)
    }

    /// Convertit un chemin de M2 en chemin gNMI (`gNMI-spec-2.2.2-MUST-1`).
    ///
    /// Règles : un pas de M2 devient un élément ; les clés (`Predicate::Keys`) deviennent la table
    /// de clés ; une entrée de liste de feuilles (`Predicate::DataValue`) devient l'élément avec la clé
    /// spéciale de nom `.` (convention gNMI pour `[.=value]`). Nom du nœud : voir [`GnmiOrigin`]
    /// (local pour `Openconfig` et `Native`, qualifié par le module pour `Rfc7951`). La conversion
    /// aller-retour avec [`GnmiPath::to_data_path`] ne perd rien (`v01`).
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::InvalidGnmiPath`] si un pas n'a pas de module et que l'origine est
    /// `Rfc7951` (chemin M2 non normalisé).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{GnmiPath, GnmiOrigin};
    /// use nos_data::path::DataPath;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let m2 = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']/mtu")?;
    /// let g = GnmiPath::from_data_path(&m2, GnmiOrigin::Openconfig)?;
    /// assert_eq!(g.to_string(), "openconfig:/reseau/interface[name=eth0]/mtu");
    /// # Ok(()) }
    /// ```
    pub fn from_data_path(
        path: &DataPath,
        origin: GnmiOrigin,
    ) -> Result<GnmiPath, ConnectionError> {
        let mut elements = Vec::new();
        let mut previous_module: Option<&str> = None;
        for e in path.steps() {
            let name = match origin {
                GnmiOrigin::Rfc7951 => match &e.module {
                    Some(m) => {
                        let q = if previous_module != Some(m.as_str()) {
                            format!("{m}:{}", e.name)
                        } else {
                            e.name.clone()
                        };
                        previous_module = Some(m);
                        q
                    }
                    None => {
                        return Err(ConnectionError::InvalidGnmiPath {
                            path: path.to_string(),
                            reason: "module absent du chemin M2".into(),
                        });
                    }
                },
                _ => e.name.clone(),
            };
            let mut item = GnmiPathItem::new(&name);
            match &e.predicate {
                Predicate::NoneValue => {}
                Predicate::Keys(keys) => {
                    for (k, v) in keys {
                        item.keys.insert(k.clone(), v.clone());
                    }
                }
                Predicate::DataValue(v) => {
                    item.keys.insert(".".into(), v.clone());
                }
            }
            elements.push(item);
        }
        Ok(GnmiPath { origin, elements })
    }

    /// Convertit un chemin gNMI en chemin de M2, **résolu** contre le schéma (le résultat est normalisé :
    /// chaque pas porte son module).
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::InvalidGnmiPath`] si le chemin a un joker ou ne se résout pas dans le
    /// schéma (nœud inconnu, clé manquante) ; la raison reprend l'erreur de M2.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{GnmiPath, GnmiOrigin};
    /// # fn exemple(ctx: &nos_yang::context::YangContext) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let g = GnmiPath::parse("/reseau/interface[name=eth0]", GnmiOrigin::Openconfig)?;
    /// let m2 = g.to_data_path(ctx)?;
    /// println!("{m2}");
    /// # Ok(()) }
    /// ```
    pub fn to_data_path(
        &self,
        context: &YangContext,
    ) -> Result<DataPath, ConnectionError> {
        if self.has_wildcard() {
            return Err(ConnectionError::InvalidGnmiPath {
                path: self.to_string(),
                reason: "les jokers ne sont pas convertibles en chemin de données".into(),
            });
        }
        let mut steps = Vec::new();
        for e in &self.elements {
            let (module, name) = if self.origin == GnmiOrigin::Rfc7951 {
                e.name
                    .split_once(':')
                    .map(|(m, n)| (Some(m.to_owned()), n.to_owned()))
                    .unwrap_or((None, e.name.clone()))
            } else {
                (None, e.name.clone())
            };
            let predicate = if let Some(v) = e.keys.get(".") {
                Predicate::DataValue(v.clone())
            } else if e.keys.is_empty() {
                Predicate::NoneValue
            } else {
                Predicate::Keys(e.keys.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            };
            steps.push(Step {
                module,
                name,
                predicate,
            });
        }
        let mut c = DataPath::from_steps(steps);
        if self.origin != GnmiOrigin::Rfc7951
            && c.steps().first().is_some_and(|e| e.module.is_none())
        {
            let mut found = None;
            for module in context.modules() {
                let mut candidate = c.steps().to_vec();
                if let Some(root) = candidate.first_mut() {
                    root.module = Some(module.name.clone());
                }
                let p = DataPath::from_steps(candidate);
                if let Ok((normalized, _)) = p.resolve(context) {
                    found = Some(normalized);
                    break;
                }
                if let Ok(node) = context.node(&p.to_string())
                    && matches!(node.kind(), nos_yang::schema::NodeKind::List)
                {
                    found = Some(p);
                    break;
                }
            }
            if let Some(p) = found {
                c = p;
            } else {
                return Err(ConnectionError::InvalidGnmiPath {
                    path: self.to_string(),
                    reason: "aucun module du schéma ne résout le chemin".into(),
                });
            }
        }
        match c.resolve(context) {
            Ok((normalized, _)) => Ok(normalized),
            Err(_)
                if c.steps()
                    .last()
                    .is_some_and(|e| e.predicate == Predicate::NoneValue)
                    && context.node(&c.to_string()).is_ok_and(|n| {
                        matches!(n.kind(), nos_yang::schema::NodeKind::List)
                    }) =>
            {
                Ok(c)
            }
            Err(e) => Err(ConnectionError::InvalidGnmiPath {
                path: self.to_string(),
                reason: e.to_string(),
            }),
        }
    }
}

fn write_protected_value(f: &mut fmt::Formatter<'_>, value: &str) -> fmt::Result {
    for character in value.chars() {
        if matches!(character, '\\' | ']' | '/') {
            write!(f, "\\")?;
        }
        write!(f, "{character}")?;
    }
    Ok(())
}

impl fmt::Display for GnmiPath {
    /// Forme texte `[origin:]/a/b[k=v]` ; la racine s'écrit `/`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.origin != GnmiOrigin::Native {
            write!(f, "{}:", self.origin.as_text())?;
        }
        if self.elements.is_empty() {
            return write!(f, "/");
        }
        for element in &self.elements {
            write!(f, "/{}", element.name)?;
            for (key, value) in &element.keys {
                write!(f, "[{key}=")?;
                write_protected_value(f, value)?;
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
/// use nos_connect::gnmi::GnmiPrefix;
/// assert!(GnmiPrefix::default().target.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GnmiPrefix {
    /// `target` : nom logique de l'équipement visé (`gNMI-spec-2.2.2.1-MUST-1`) ; seulement ici.
    pub target: Option<String>,
    /// Chemin commun.
    pub path: GnmiPath,
}

// ---------------------------------------------------------------------------------------------
// Valeurs
// ---------------------------------------------------------------------------------------------

/// Encodage d'une valeur (`Encoding` de gNMI, spécification 2.3).
///
/// ```
/// use nos_connect::gnmi::GnmiEncoding;
/// assert_eq!(GnmiEncoding::JsonIetf.name(), "JSON_IETF");
/// assert_eq!(GnmiEncoding::from_number(4), Some(GnmiEncoding::JsonIetf));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GnmiEncoding {
    /// `JSON` (0) : JSON valide, sans les règles de la RFC 7951 ; seul encodage imposé par la
    /// spécification (`gNMI-spec-2.3.1-MUST-4`). **Non pris en charge par le client en J5** (écart
    /// voulu : il exige `JSON_IETF`) ; reconnu seulement dans `Capabilities`.
    Json,
    /// `BYTES` (1) : reconnu dans `Capabilities`, pas utilisé par le client.
    Bytes,
    /// `PROTO` (2) : reconnu, pas utilisé.
    Proto,
    /// `ASCII` (3) : reconnu, pas utilisé.
    Ascii,
    /// `JSON_IETF` (4) : JSON de la RFC 7951 (`gNMI-spec-2.3.1-MUST-2`).
    JsonIetf,
}

impl GnmiEncoding {
    /// Nom dans le protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiEncoding;
    /// assert_eq!(GnmiEncoding::Json.name(), "JSON");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            GnmiEncoding::Json => "JSON",
            GnmiEncoding::Bytes => "BYTES",
            GnmiEncoding::Proto => "PROTO",
            GnmiEncoding::Ascii => "ASCII",
            GnmiEncoding::JsonIetf => "JSON_IETF",
        }
    }

    /// Valeur numérique du protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiEncoding;
    /// assert_eq!(GnmiEncoding::JsonIetf.number_value(), 4);
    /// ```
    pub fn number_value(&self) -> i32 {
        match self {
            GnmiEncoding::Json => 0,
            GnmiEncoding::Bytes => 1,
            GnmiEncoding::Proto => 2,
            GnmiEncoding::Ascii => 3,
            GnmiEncoding::JsonIetf => 4,
        }
    }

    /// Lit la valeur numérique ; `None` hors de 0 à 4 (une valeur inconnue annoncée par un
    /// équipement est ignorée dans [`GnmiCapabilities::encodings`]).
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiEncoding;
    /// assert_eq!(GnmiEncoding::from_number(9), None);
    /// ```
    pub fn from_number(number_value: i32) -> Option<GnmiEncoding> {
        match number_value {
            0 => Some(GnmiEncoding::Json),
            1 => Some(GnmiEncoding::Bytes),
            2 => Some(GnmiEncoding::Proto),
            3 => Some(GnmiEncoding::Ascii),
            4 => Some(GnmiEncoding::JsonIetf),
            _ => None,
        }
    }
}

/// Valeur scalaire typée (`TypedValue` non JSON, `gNMI-spec-2.2.3-MUST-2`).
///
/// ```
/// use nos_connect::gnmi::GnmiScalar;
/// assert_eq!(GnmiScalar::Integer(-1), GnmiScalar::Integer(-1));
/// ```
#[derive(Clone, PartialEq)]
pub enum GnmiScalar {
    /// `string_val`.
    Text(String),
    /// `int_val`.
    Integer(i64),
    /// `uint_val`.
    UnsignedInteger(u64),
    /// `bool_val`.
    Boolean(bool),
    /// `float_val`. **`NaN` et les infinis sont refusés au décodage** (`InvalidGnmiResponse`) : sans
    /// cela `PartialEq` ne serait pas réflexive et les propriétés d'aller-retour de WP510T seraient
    /// fausses (`NaN != NaN`). `-0.0` et `0.0` sont distingués par leurs bits dans la comparaison de
    /// WP510T.
    Floating(f64),
    /// `bytes_val`.
    Bytes(Vec<u8>),
}

impl fmt::Debug for GnmiScalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Texte([masqué])"),
            Self::Integer(value) => f.debug_tuple("Entier").field(value).finish(),
            Self::UnsignedInteger(value) => f.debug_tuple("EntierNonSigne").field(value).finish(),
            Self::Boolean(value) => f.debug_tuple("Booleen").field(value).finish(),
            Self::Floating(value) => f.debug_tuple("Flottant").field(value).finish(),
            Self::Bytes(value) => f.debug_tuple("Octets").field(&value.len()).finish(),
        }
    }
}

/// Valeur d'un nœud (`TypedValue`) : exactement une forme (`gNMI-spec-2.2.3-MUST-2`).
///
/// Le client écrit seulement `JsonIetf` et `Json`. À la lecture, il accepte aussi les scalaires et
/// `Array` (`leaflist_val`, éléments **scalaires** : `gNMI-spec-2.2.3-MUST-1`) ; `Unsupported`
/// garde le nom de l'encodage reçu (`PROTO`, `ASCII`, `any_val`...) et la conversion vers M2 le
/// refuse par [`ConnectionError::InvalidGnmiResponse`].
///
/// `Debug` ne montre **que la forme et la taille**, jamais le contenu (une configuration peut
/// contenir des secrets).
///
/// ```
/// use nos_connect::gnmi::GnmiValue;
/// let v = GnmiValue::JsonIetf(br#"{"mtu":1500}"#.to_vec());
/// assert_eq!(v.size(), 12);
/// assert!(!format!("{v:?}").contains("1500"));
/// ```
#[derive(Clone, PartialEq)]
pub enum GnmiValue {
    /// `json_ietf_val` : JSON de la RFC 7951.
    JsonIetf(Vec<u8>),
    /// `json_val` : JSON valide.
    Json(Vec<u8>),
    /// Un scalaire typé.
    Scalar(GnmiScalar),
    /// `leaflist_val` : tableau de scalaires.
    Array(Vec<GnmiScalar>),
    /// Forme que le client ne sait pas lire ; porte le nom de l'encodage.
    Unsupported(String),
}

impl GnmiValue {
    /// Taille en octets du contenu (JSON : longueur du texte ; tableau : nombre d'éléments ;
    /// scalaire et non supportée : 0).
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiValue;
    /// assert_eq!(GnmiValue::Json(b"1".to_vec()).size(), 1);
    /// ```
    pub fn size(&self) -> usize {
        match self {
            GnmiValue::JsonIetf(bytes) | GnmiValue::Json(bytes) => bytes.len(),
            GnmiValue::Array(elements) => elements.len(),
            GnmiValue::Scalar(_) | GnmiValue::Unsupported(_) => 0,
        }
    }
}

impl fmt::Debug for GnmiValue {
    /// Forme et taille seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let form = match self {
            GnmiValue::JsonIetf(_) => "JsonIetf",
            GnmiValue::Json(_) => "Json",
            GnmiValue::Scalar(_) => "Scalaire",
            GnmiValue::Array(_) => "Tableau",
            GnmiValue::Unsupported(_) => "NonSupportee",
        };
        write!(
            f,
            "ValeurGnmi::{form}({} octets ou éléments)",
            self.size()
        )
    }
}

/// Chemin et valeur : un `Update` gNMI.
///
/// ```
/// use nos_connect::gnmi::{GnmiPath, GnmiUpdate, GnmiOrigin, GnmiValue};
/// let m = GnmiUpdate { path: GnmiPath::root(GnmiOrigin::Native), value: GnmiValue::Json(b"{}".to_vec()) };
/// assert_eq!(m.path.elements.len(), 0);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct GnmiUpdate {
    /// Chemin (relatif au préfixe de la notification, s'il y en a un).
    pub path: GnmiPath,
    /// Valeur.
    pub value: GnmiValue,
}

/// Une `Notification` (`gNMI-spec-2.1`) : mises à jour et suppressions avec horodatage.
///
/// ```
/// use nos_connect::gnmi::NotificationGnmi;
/// let n = NotificationGnmi::default();
/// assert!(n.updates.is_empty() && n.deletions.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NotificationGnmi {
    /// Horodatage en nanosecondes depuis l'époque Unix (`int64`, `gNMI-spec-2.2.1-MUST-1` et `-2`).
    pub timestamp_ns: i64,
    /// Préfixe commun.
    pub path_prefix: GnmiPrefix,
    /// Valeurs, dans l'ordre reçu.
    pub updates: Vec<GnmiUpdate>,
    /// Chemins supprimés.
    pub deletions: Vec<GnmiPath>,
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
    /// [`ConnectionError::InvalidGnmiResponse`] (double origine).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::NotificationGnmi;
    /// # fn exemple(n: &NotificationGnmi) -> Result<(), nos_connect::errors::ConnectionError> {
    /// for m in n.absolute_paths()? {
    ///     println!("{}", m.path);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn absolute_paths(&self) -> Result<Vec<GnmiUpdate>, ConnectionError> {
        let mut outputs: Vec<GnmiUpdate> = Vec::new();
        for update in &self.updates {
            if self.path_prefix.path.origin != GnmiOrigin::Native
                && update.path.origin != GnmiOrigin::Native
            {
                return Err(ConnectionError::InvalidGnmiResponse {
                    reason: "origine présente à la fois dans le préfixe et le chemin".into(),
                });
            }
            let mut path = self.path_prefix.path.clone();
            path.elements.extend(update.path.elements.clone());
            if update.path.origin != GnmiOrigin::Native {
                path.origin = update.path.origin.clone();
            }
            if let Some(i) = outputs.iter().position(|u| u.path == path) {
                outputs.remove(i);
            }
            outputs.push(GnmiUpdate {
                path,
                value: update.value.clone(),
            });
        }
        Ok(outputs)
    }
}

// ---------------------------------------------------------------------------------------------
// Capacités
// ---------------------------------------------------------------------------------------------

/// Un modèle annoncé par `Capabilities` (`ModelData`).
///
/// ```
/// use nos_connect::gnmi::GnmiModel;
/// let m = GnmiModel { name: "openconfig-interfaces".to_owned(), organization: "OpenConfig working group".to_owned(), version: "2.3.0".to_owned() };
/// assert_eq!(m.name, "openconfig-interfaces");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnmiModel {
    /// Nom du module YANG.
    pub name: String,
    /// Organisation (peut être vide).
    pub organization: String,
    /// Version ou révision (peut être vide).
    pub version: String,
}

/// Réponse de `Capabilities` (`gNMI-spec-3.2.2-MUST-1`), en types du projet.
///
/// ```
/// use nos_connect::gnmi::{GnmiCapabilities, GnmiEncoding};
/// let c = GnmiCapabilities { version_gnmi: "0.10.0".to_owned(), encodings: vec![GnmiEncoding::Json], models: Vec::new() };
/// assert!(c.takes_charge(GnmiEncoding::Json));
/// assert!(!c.takes_charge(GnmiEncoding::JsonIetf));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GnmiCapabilities {
    /// `gNMI_version` (version sémantique, texte).
    pub version_gnmi: String,
    /// `supported_encodings` (valeurs inconnues ignorées), dans l'ordre reçu.
    pub encodings: Vec<GnmiEncoding>,
    /// `supported_models`, dans l'ordre reçu.
    pub models: Vec<GnmiModel>,
}

impl GnmiCapabilities {
    /// L'équipement annonce cet encodage.
    ///
    /// ```
    /// use nos_connect::gnmi::{GnmiCapabilities, GnmiEncoding};
    /// assert!(!GnmiCapabilities::default().takes_charge(GnmiEncoding::Json));
    /// ```
    pub fn takes_charge(&self, encoding: GnmiEncoding) -> bool {
        self.encodings.contains(&encoding)
    }

    /// Au moins un modèle annoncé a un nom qui correspond au motif (`*` = toute suite de
    /// caractères, voir `matches_pattern`).
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiCapabilities;
    /// assert!(!GnmiCapabilities::default().has_model("openconfig-*"));
    /// ```
    pub fn has_model(&self, pattern: &str) -> bool {
        self.models.iter().any(|m| matches_pattern(pattern, &m.name))
    }

    /// Exige un encodage.
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::UnsupportedFunction`] avec `function` = `encoding <NAME>` (test `p02`).
    ///
    /// ```
    /// use nos_connect::gnmi::{GnmiCapabilities, GnmiEncoding};
    /// let e = GnmiCapabilities::default().require_encoding("arista-eos", GnmiEncoding::JsonIetf);
    /// assert!(e.is_err());
    /// ```
    pub fn require_encoding(
        &self,
        profile: &str,
        encoding: GnmiEncoding,
    ) -> Result<(), ConnectionError> {
        if self.takes_charge(encoding) {
            Ok(())
        } else {
            Err(ConnectionError::UnsupportedFunction {
                profile: profile.to_owned(),
                function: format!("encodage {}", encoding.name()),
            })
        }
    }

    /// Exige que chaque motif corresponde à au moins un modèle annoncé (test `p02` de WP513T).
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::ModelAbsent`] pour le **premier** motif sans correspondance, dans l'ordre
    /// donné.
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiCapabilities;
    /// let e = GnmiCapabilities::default().require_models("arista-eos", &["openconfig-interfaces".to_owned()]);
    /// assert!(e.is_err());
    /// ```
    pub fn require_models(&self, profile: &str, patterns: &[String]) -> Result<(), ConnectionError> {
        match patterns.iter().find(|pattern| !self.has_model(pattern)) {
            None => Ok(()),
            Some(pattern) => Err(ConnectionError::ModelAbsent {
                profile: profile.to_owned(),
                module: pattern.clone(),
            }),
        }
    }
}

/// Ce que `Get` demande (`DataType` de gNMI, spécification 3.3.1).
///
/// ```
/// use nos_connect::gnmi::GnmiDataType;
/// assert_eq!(GnmiDataType::Config.number_value(), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GnmiDataType {
    /// `ALL` (0) : configuration, état et opérationnel (`gNMI-spec-3.3.1-MUST-5`).
    All,
    /// `CONFIG` (1).
    Config,
    /// `STATE` (2).
    State,
    /// `OPERATIONAL` (3).
    Operational,
}

impl GnmiDataType {
    /// Valeur numérique du protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiDataType;
    /// assert_eq!(GnmiDataType::Operational.number_value(), 3);
    /// ```
    pub fn number_value(&self) -> i32 {
        match self {
            GnmiDataType::All => 0,
            GnmiDataType::Config => 1,
            GnmiDataType::State => 2,
            GnmiDataType::Operational => 3,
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
/// use nos_connect::gnmi::OperationSetKind;
/// assert!(OperationSetKind::Deletion < OperationSetKind::Replacement);
/// assert!(OperationSetKind::Replacement < OperationSetKind::Update);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationSetKind {
    /// `delete`.
    Deletion,
    /// `replace`.
    Replacement,
    /// `update`.
    Update,
}

/// Réglages de la projection d'une édition de M4 en `Set`.
///
/// ```
/// use nos_connect::gnmi::{GnmiEncoding, OptionsProjection, GnmiOrigin};
/// let o = OptionsProjection::new_items(GnmiOrigin::Openconfig);
/// assert_eq!(o.encoding, GnmiEncoding::JsonIetf);
/// assert!(o.target.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsProjection {
    /// Origine écrite dans chaque chemin (du profil : `openconfig` pour Arista).
    pub origin: GnmiOrigin,
    /// Encodage des valeurs : `JsonIetf` seulement en J5. Tout autre encodage est refusé par
    /// `from_edition` (`UnsupportedFunction`).
    pub encoding: GnmiEncoding,
    /// `target` du préfixe, ou `None` (défaut).
    pub target: Option<String>,
}

impl OptionsProjection {
    /// Options par défaut pour une origine : `JsonIetf`, sans `target`.
    ///
    /// ```
    /// use nos_connect::gnmi::{OptionsProjection, GnmiOrigin};
    /// assert_eq!(OptionsProjection::new_items(GnmiOrigin::Native).origin, GnmiOrigin::Native);
    /// ```
    pub fn new_items(origin: GnmiOrigin) -> OptionsProjection {
        OptionsProjection {
            origin,
            encoding: GnmiEncoding::JsonIetf,
            target: None,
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
/// assert!(p.is_empty());
/// assert_eq!(p.operation_count(), 0);
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PlanSet {
    /// `target` du préfixe, ou `None`.
    pub target: Option<String>,
    /// Chemins de `delete` (récursifs ; supprimer l'absent réussit : `gNMI-spec-3.4.6-MUST-3`).
    pub deletions: Vec<GnmiPath>,
    /// `replace`.
    pub replacements: Vec<GnmiUpdate>,
    /// `update`.
    pub updates: Vec<GnmiUpdate>,
}

impl PlanSet {
    /// Aucune opération : le client n'envoie **rien** (test `s02`).
    ///
    /// ```
    /// use nos_connect::gnmi::PlanSet;
    /// assert!(PlanSet::default().is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.operation_count() == 0
    }

    /// Nombre total d'opérations.
    ///
    /// ```
    /// use nos_connect::gnmi::PlanSet;
    /// assert_eq!(PlanSet::default().operation_count(), 0);
    /// ```
    pub fn operation_count(&self) -> usize {
        self.deletions
            .len()
            .saturating_add(self.replacements.len())
            .saturating_add(self.updates.len())
    }

    /// Projette l'édition de M4 (`Plan::revision_sent`) en un `PlanSet` (`BRIEF-SIG-1`).
    ///
    /// Fonction **pure** et déterministe : mêmes entrées, mêmes opérations, dans le même ordre. Règles
    /// complètes dans la proposition de contrat (section 2.4) ; l'essentiel :
    ///
    /// 1. Parcours en profondeur, dans l'ordre de l'édition. L'opération d'un nœud est la sienne, sinon
    ///    celle de l'ancêtre le plus proche, sinon `Merge`.
    /// 2. `Erasure` et `Removal` donnent un `delete` du chemin du nœud (les enfants sont ignorés).
    /// 3. `Replacement` donne un `replace` du nœud avec tout son sous-arbre en valeur.
    /// 4. `Creation` et `Merge` donnent un `update`. On descend tant que le nœud est sans valeur, sans
    ///    opération propre et n'a qu'**un** enfant **hors clés** : les feuilles clés d'une entrée de liste
    ///    sont déjà dans les prédicats du chemin, elles ne comptent pas comme enfants. Une entrée de
    ///    liste **créée** (`Creation`) n'est jamais descendue : elle est écrite entière, clés comprises,
    ///    pour qu'elle existe au complet. Un nœud qui porte une valeur (feuille) ou plusieurs enfants
    ///    est écrit **entier**.
    /// 5. Les valeurs sont encodées par le codec JSON de M2 (RFC 7951) ; une feuille s'écrit en valeur
    ///    nue (`gNMI-spec-2.3.1-MUST-1`).
    /// 6. Refus : une entrée `ordered-by user` avec position (`insertion`) n'a pas d'équivalent gNMI :
    ///    [`ConnectionError::UnsupportedFunction`] (`function` : `insertion ordered-by user`).
    ///
    /// 7. **Chevauchement refusé** : un chemin qui est ancêtre ou descendant d'un autre chemin du plan,
    ///    qu'ils soient dans la même liste ou dans deux listes différentes (`delete /a` avec
    ///    `update /a/b`, `replace /a` avec `update /a/b`) : [`ConnectionError::DeniedOperation`].
    ///    Un chemin cité deux fois est refusé de la même façon. Le résultat serait indépendant de
    ///    l'ordre canonique seulement si les chemins sont disjoints.
    /// 8. **Origine** : toutes les opérations ont la même origine, sinon `DeniedOperation`. Si
    ///    `options.target` est donnée, l'origine est écrite **dans le préfixe** (avec `target`) et dans
    ///    aucun chemin (`gNMI-spec-2.7-MUST-2`) ; en mémoire, les chemins du `PlanSet` gardent
    ///    leur `origin` (l'encodeur la remonte dans le préfixe, le décodeur la redescend : l'aller-retour
    ///    est égal). Sans cible, l'origine est dans chaque chemin et il n'y a pas de préfixe.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{OptionsProjection, GnmiOrigin, PlanSet};
    /// # fn exemple(edition: &nos_data::merge::Edition) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let plan = PlanSet::from_edition(edition, &OptionsProjection::new_items(GnmiOrigin::Openconfig))?;
    /// println!("{} opération(s)", plan.operation_count());
    /// # Ok(()) }
    /// ```
    pub fn from_edition(
        edition: &Edition,
        options: &OptionsProjection,
    ) -> Result<PlanSet, ConnectionError> {
        if options.encoding != GnmiEncoding::JsonIetf {
            return Err(ConnectionError::UnsupportedFunction {
                profile: String::new(),
                function: format!("encodage {}", options.encoding.name()),
            });
        }
        fn verify_operations(
            n: &NodeEdition,
            parent: Option<OperationKind>,
        ) -> Result<(), ConnectionError> {
            if parent == Some(OperationKind::Replacement)
                && n.operation
                    .is_some_and(|op| op != OperationKind::Replacement)
            {
                return Err(ConnectionError::DeniedOperation {
                    reason: "opération enfant contradictoire avec un remplacement parent".into(),
                });
            }
            let current = n.operation.or(parent);
            for child in &n.children {
                verify_operations(child, current)?;
            }
            Ok(())
        }
        for n in &edition.roots {
            verify_operations(n, None)?;
        }
        let mut tree = DataTree::new(edition.schema.clone());
        {
            let mut builder = tree.builder();
            fn fill(
                c: &mut nos_data::tree::TreeBuilder<'_>,
                n: &NodeEdition,
                schema: &YangContext,
            ) -> Result<(), ConnectionError> {
                let kind = n.path.resolve(schema).ok().map(|(_, n)| n.kind());
                let presence = matches!(
                    kind,
                    Some(nos_yang::schema::NodeKind::Container { presence: true })
                );
                let list = matches!(
                    n.path.steps().last().map(|e| &e.predicate),
                    Some(Predicate::Keys(_))
                );
                if n.value.is_some() || presence || list {
                    c.insert(
                        &n.path.to_string(),
                        n.value.as_ref().map(|v| v.canonical_form()).as_deref(),
                    )
                    .map_err(ConnectionError::Data)?;
                }
                for x in &n.children {
                    fill(c, x, schema)?;
                }
                Ok(())
            }
            for n in &edition.roots {
                fill(&mut builder, n, &edition.schema)?;
            }
        }
        let mut plan = PlanSet {
            target: options.target.clone(),
            ..Default::default()
        };
        fn traverse(
            n: &NodeEdition,
            inherits: OperationKind,
            tree: &DataTree,
            options: &OptionsProjection,
            plan: &mut PlanSet,
        ) -> Result<(), ConnectionError> {
            if n.insertion.is_some() {
                return Err(ConnectionError::UnsupportedFunction {
                    profile: String::new(),
                    function: "insertion ordered-by user".into(),
                });
            }
            let op = n.operation.unwrap_or(inherits);
            let list_creation = op == OperationKind::Creation
                && matches!(
                    n.path.steps().last().map(|e| &e.predicate),
                    Some(Predicate::Keys(_))
                );
            if matches!(op, OperationKind::Erasure | OperationKind::Removal) {
                plan.deletions.push(GnmiPath::from_data_path(
                    &n.path,
                    options.origin.clone(),
                )?);
                return Ok(());
            }
            let key_names = n
                .path
                .steps()
                .last()
                .and_then(|e| match &e.predicate {
                    Predicate::Keys(keys) => {
                        Some(keys.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>())
                    }
                    _ => None,
                })
                .unwrap_or_default();
            let children: Vec<&NodeEdition> = n
                .children
                .iter()
                .filter(|child| {
                    !child
                        .path
                        .steps()
                        .last()
                        .is_some_and(|e| key_names.contains(&e.name.as_str()))
                })
                .collect();
            let descend = op != OperationKind::Replacement
                && !list_creation
                && n.value.is_none()
                && children.len() == 1
                && n.operation.is_none();
            if descend {
                return traverse(children[0], op, tree, options, plan);
            }
            let path = GnmiPath::from_data_path(&n.path, options.origin.clone())?;
            let value = encode_gnmi_value(tree, &n.path, options.encoding)?;
            let item = GnmiUpdate { path, value };
            if op == OperationKind::Replacement {
                plan.replacements.push(item)
            } else {
                plan.updates.push(item)
            }
            Ok(())
        }
        for n in &edition.roots {
            traverse(n, OperationKind::Merge, &tree, options, &mut plan)?;
        }
        let all: Vec<&GnmiPath> = plan
            .deletions
            .iter()
            .chain(plan.replacements.iter().map(|u| &u.path))
            .chain(plan.updates.iter().map(|u| &u.path))
            .collect();
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                let a = &all[i].elements;
                let b = &all[j].elements;
                let common = a.iter().zip(b).take_while(|(x, y)| x == y).count();
                if common == a.len() || common == b.len() {
                    return Err(ConnectionError::DeniedOperation {
                        reason: "opérations gNMI sur des chemins qui se chevauchent".into(),
                    });
                }
            }
        }
        Ok(plan)
    }

    /// Texte du plan pour l'affichage : une ligne par opération, dans l'ordre d'envoi
    /// (`delete <path>`, `replace <path> <JSON>`, `update <path> <JSON>`).
    ///
    /// Les valeurs **sensibles** sont remplacées par `***` : feuille dont le type YANG est
    /// `crypt-hash` (RFC 7317) ou dont l'extension `nacm:default-deny-all` est posée (le schéma de
    /// `context` le dit ; sans `context`, seuls les motifs jouent), et tout nœud dont le chemin
    /// correspond à un motif de [`MaskedValues`] (motifs du profil, `quirks.sensitive_patterns`).
    /// Le texte reste malgré cela à traiter comme de la configuration : jamais dans un journal.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::MaskedValues;
    /// # fn exemple(plan: &nos_connect::gnmi::PlanSet) {
    /// println!("{}", plan.describe(None, &MaskedValues::by_default()));
    /// # }
    /// ```
    pub fn describe(&self, context: Option<&YangContext>, masked: &MaskedValues) -> String {
        let mut lines = Vec::new();
        for c in &self.deletions {
            lines.push(format!("delete {}", c));
        }
        for (kind, items) in [
            ("replace", &self.replacements),
            ("update", &self.updates),
        ] {
            for item in items {
                let path = item.path.to_string();
                let masked_path = path
                    .strip_prefix("openconfig:")
                    .or_else(|| path.strip_prefix("rfc7951:"))
                    .unwrap_or(&path);
                let name = item
                    .path
                    .elements
                    .last()
                    .map(|e| e.name.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let schema_secret = context
                    .and_then(|ctx| item.path.to_data_path(ctx).ok())
                    .and_then(|path| context.and_then(|ctx| ctx.node(&path.to_string()).ok()))
                    .is_some_and(|node| {
                        node.leaf_type()
                            .and_then(|t| t.typedef_name())
                            .is_some_and(|name| name.ends_with("crypt-hash"))
                            || node.extension("nacm", "default-deny-all").is_some()
                    });
                let secret = schema_secret
                    || masked
                        .keywords
                        .iter()
                        .any(|m| !m.is_empty() && name.contains(&m.to_ascii_lowercase()))
                    || masked
                        .path_patterns
                        .iter()
                        .any(|m| matches_pattern(m, masked_path));
                let value = if secret {
                    "***".to_owned()
                } else {
                    match &item.value {
                        GnmiValue::JsonIetf(v) | GnmiValue::Json(v) => {
                            String::from_utf8_lossy(v).into_owned()
                        }
                        _ => format!("{:?}", item.value),
                    }
                };
                lines.push(format!("{kind} {path} {value}"));
            }
        }
        lines.join("\n")
    }
}

/// Motifs qui désignent des valeurs sensibles, pour l'affichage d'un plan.
///
/// ```
/// use nos_connect::gnmi::MaskedValues;
/// let m = MaskedValues::by_default();
/// assert!(m.path_patterns.is_empty());
/// assert!(m.keywords.iter().any(|word| word == "password"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedValues {
    /// Motifs de chemin (`*` = toute suite de caractères, sur le texte `Display` sans l'origine) :
    /// la valeur du nœud est masquée. Vient du profil (`quirks.sensitive_patterns`).
    pub path_patterns: Vec<String>,
    /// Mots (insensibles à la casse) qui, dans un **nom de nœud**, rendent la valeur sensible.
    pub keywords: Vec<String>,
}

impl MaskedValues {
    /// Masque par défaut : aucun motif de chemin, mots `password`, `secret`, `key`, `community`,
    /// `token`.
    ///
    /// ```
    /// use nos_connect::gnmi::MaskedValues;
    /// assert_eq!(MaskedValues::by_default().keywords.len(), 5);
    /// ```
    pub fn by_default() -> MaskedValues {
        MaskedValues {
            path_patterns: Vec::new(),
            keywords: ["password", "secret", "key", "community", "token"]
                .iter()
                .map(|m| (*m).to_owned())
                .collect(),
        }
    }

    /// Ajoute des motifs de chemin (ceux du profil).
    ///
    /// ```
    /// use nos_connect::gnmi::MaskedValues;
    /// let m = MaskedValues::by_default().with_patterns(&["/system/*/auth".to_owned()]);
    /// assert_eq!(m.path_patterns.len(), 1);
    /// ```
    pub fn with_patterns(mut self, patterns: &[String]) -> MaskedValues {
        self.path_patterns.extend(patterns.iter().cloned());
        self
    }
}

/// Une opération réussie d'un `Set` (`UpdateResult`, `gNMI-spec-3.4.2-MUST-2`).
///
/// ```
/// use nos_connect::gnmi::{GnmiPath, OperationSetKind, GnmiOrigin, SetOperationResult};
/// let r = SetOperationResult { kind: OperationSetKind::Update, path: GnmiPath::root(GnmiOrigin::Native) };
/// assert_eq!(r.kind, OperationSetKind::Update);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetOperationResult {
    /// `op` : `DELETE`, `REPLACE` ou `UPDATE`.
    pub kind: OperationSetKind,
    /// Chemin de l'opération, tel que rendu par l'équipement.
    pub path: GnmiPath,
}

/// Résultat d'un `Set` **réussi** (toute erreur est une [`ConnectionError`]).
///
/// ```
/// use nos_connect::gnmi::SetResult;
/// assert!(SetResult::empty().operations.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetResult {
    /// Horodatage du `SetResponse`, en nanosecondes depuis l'époque Unix ; `0` pour un plan vide.
    pub timestamp_ns: i64,
    /// Un résultat par opération, dans l'ordre de la requête (`gNMI-spec-3.4-MUST-5`).
    pub operations: Vec<SetOperationResult>,
}

impl SetResult {
    /// Résultat d'un plan vide : rien n'a été envoyé.
    ///
    /// ```
    /// use nos_connect::gnmi::SetResult;
    /// assert_eq!(SetResult::empty().timestamp_ns, 0);
    /// ```
    pub fn empty() -> SetResult {
        SetResult::default()
    }

    /// Effet du succès : `Unchanged` pour un plan vide (rien n'est parti), `Modified` sinon.
    ///
    /// ```
    /// use nos_connect::errors::WriteEffect;
    /// use nos_connect::gnmi::SetResult;
    /// assert_eq!(SetResult::empty().effect(), WriteEffect::Unchanged);
    /// ```
    pub fn effect(&self) -> crate::errors::WriteEffect {
        if self.operations.is_empty() {
            crate::errors::WriteEffect::Unchanged
        } else {
            crate::errors::WriteEffect::Modified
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
/// pris en charge en J5 : [`ConnectionError::UnsupportedFunction`]. Une feuille s'écrit en valeur
/// nue, un conteneur ou une entrée de liste en objet, une liste en tableau.
///
/// # Erreurs
///
/// [`ConnectionError::Data`] (chemin absent de l'arbre) ; [`ConnectionError::UnsupportedFunction`]
/// pour tout encodage autre que `JsonIetf`.
///
/// ```no_run
/// use nos_connect::gnmi::{encode_gnmi_value, GnmiEncoding};
/// use nos_data::path::DataPath;
/// # fn exemple(tree: &nos_data::tree::DataTree) -> Result<(), Box<dyn std::error::Error>> {
/// let path = DataPath::parse("/ex-reseau:reseau/description")?;
/// let value = encode_gnmi_value(tree, &path, GnmiEncoding::JsonIetf)?;
/// assert!(value.size() > 0);
/// # Ok(()) }
/// ```
pub fn encode_gnmi_value(
    tree: &DataTree,
    path: &DataPath,
    encoding: GnmiEncoding,
) -> Result<GnmiValue, ConnectionError> {
    if encoding != GnmiEncoding::JsonIetf {
        return Err(ConnectionError::UnsupportedFunction {
            profile: String::new(),
            function: format!("encodage {}", encoding.name()),
        });
    }
    let json = nos_data::codec_json::encode_json_target(
        tree,
        path,
        &nos_data::codec_json::JsonEncodingOptions {
            scope: nos_data::validation::Scope::All,
            ..Default::default()
        },
    )
    .map_err(ConnectionError::Data)?;
    let raw = json.as_bytes();
    let kind_type = path
        .resolve(tree.schema())
        .ok()
        .and_then(|(_, node)| node.leaf_type().map(|type_| type_.kind()));
    if raw.first() != Some(&b'{') || raw.get(1) != Some(&b'"') {
        return Err(invalid("sortie JSON M2 sans membre"));
    }
    let mut key_end = 2usize;
    let mut escaped = false;
    while key_end < raw.len() {
        let byte = raw[key_end];
        key_end += 1;
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            break;
        }
    }
    if raw.get(key_end) != Some(&b':') {
        return Err(invalid("sortie JSON M2 sans membre"));
    }
    let mut value_start = key_end + 1;
    while raw.get(value_start).is_some_and(u8::is_ascii_whitespace) {
        value_start += 1;
    }
    let mut value = raw[value_start..]
        .strip_suffix(b"}")
        .unwrap_or(&raw[value_start..]);
    if path
        .steps()
        .last()
        .is_some_and(|e| matches!(e.predicate, Predicate::Keys(_)))
    {
        let trimmed = trim_ascii(value);
        if trimmed.first() == Some(&b'[') && trimmed.last() == Some(&b']') {
            let body = trim_ascii(&trimmed[1..trimmed.len() - 1]);
            if body.first() == Some(&b'{') {
                value = body;
            }
        }
    }
    let encoded = value.to_vec();
    let mut decimals = Vec::new();
    for (chemin_valeur, view) in tree.browse() {
        if !chemin_valeur.to_string().starts_with(&format!("{path}/")) {
            continue;
        }
        if let Some(nos_data::value::DataValue::Decimal64 { mantissa, digits }) = view.value() {
            let precision = 10_i128.pow(u32::from(*digits));
            let value = i128::from(*mantissa);
            let signed = if value < 0 { "-" } else { "" };
            let magnitude = value.abs();
            let lexical = format!(
                "{signed}{}.{:0width$}",
                magnitude / precision,
                magnitude % precision,
                width = usize::from(*digits)
            );
            if let Some(value) = view.value() {
                decimals.push((value.canonical_form(), lexical));
            }
        }
    }
    if let Some(nos_yang::schema::TypeKind::Decimal64 { digits }) = kind_type
        && let GnmiJsonValue::Text(decimal) =
            parse_json_complete(&encoded, GnmiLimits::by_default())?
    {
        decimals.push((decimal.clone(), decimal_formatted(&decimal, digits)));
    }
    let mut text = String::from_utf8(encoded).map_err(|_| invalid("JSON produit non UTF-8"))?;
    for (source, target) in decimals {
        text = text.replace(&format!("\"{source}\""), &format!("\"{target}\""));
    }
    Ok(GnmiValue::JsonIetf(text.into_bytes()))
}

fn decimal_formatted(decimal: &str, digits: u8) -> String {
    let (signed, magnitude) = decimal
        .strip_prefix('-')
        .map_or(("", decimal), |m| ("-", m));
    let (integer, fraction) = magnitude.split_once('.').unwrap_or((magnitude, ""));
    let mut fraction = fraction.to_owned();
    fraction.truncate(digits as usize);
    fraction.extend(std::iter::repeat_n(
        '0',
        (digits as usize).saturating_sub(fraction.len()),
    ));
    format!("{signed}{integer}.{fraction}")
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

/// Décode la valeur gNMI du nœud désigné en arbre de M2 (arbre **complet depuis la racine** : les
/// ancêtres et les clés sont tirés du chemin, comme `JsonDecodingContext::Resource`).
///
/// Une feuille en valeur nue est enveloppée sous le nom qualifié du nœud avant d'appeler le codec de M2.
/// Les scalaires typés sont d'abord convertis en JSON RFC 7951 ; une valeur `Json` est refusée. Le
/// décodage est **strict** (membre inconnu refusé) et borné par [`GnmiLimits`] (taille, profondeur,
/// nombre de nœuds, avant d'allouer l'arbre). Rien n'est modifié si une
/// erreur est rendue.
///
/// # Erreurs
///
/// [`ConnectionError::InvalidGnmiResponse`] (JSON invalide, taille ou profondeur excessive, forme non
/// supportée, valeur incompatible avec le schéma : la raison reprend l'erreur de M2).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::gnmi::{decode_gnmi_value, GnmiValue};
/// use nos_data::path::DataPath;
/// # fn exemple(ctx: &Arc<nos_yang::context::YangContext>) -> Result<(), Box<dyn std::error::Error>> {
/// let path = DataPath::parse("/ex-reseau:reseau/description")?;
/// let tree = decode_gnmi_value(ctx, &path, &GnmiValue::JsonIetf(br#""core""#.to_vec()))?;
/// assert_eq!(tree.size(), 2);
/// # Ok(()) }
/// ```
pub fn decode_gnmi_value(
    context: &Arc<YangContext>,
    path: &DataPath,
    value: &GnmiValue,
) -> Result<DataTree, ConnectionError> {
    if let GnmiValue::Json(_) = value {
        return Err(invalid("JSON classique non accepté; JSON_IETF requis"));
    }
    let resolved = path
        .resolve(context)
        .ok()
        .map(|(_, n)| n)
        .or_else(|| context.node(&path.to_string()).ok());
    let node_kind = resolved.as_ref().map(|n| n.kind());
    let kind_type = resolved.and_then(|n| n.leaf_type().map(|t| t.kind()));
    if let (GnmiValue::JsonIetf(raw), Some(nos_yang::schema::NodeKind::List)) =
        (value, node_kind)
        && path.steps().len() == 1
        && path.steps()[0].predicate == Predicate::NoneValue
    {
        if raw.len() > GnmiLimits::by_default().max_received_message {
            return Err(invalid("valeur JSON trop grande"));
        }
        check_json_limits(raw, GnmiLimits::by_default())?;
        let step = &path.steps()[0];
        let value_json = parse_json_complete(raw, GnmiLimits::by_default())?;
        if !matches!(
            value_json,
            GnmiJsonValue::Array(_) | GnmiJsonValue::Object
        ) {
            return Err(invalid("une liste JSON doit être un tableau ou un objet"));
        }
        let module = step
            .module
            .as_deref()
            .ok_or_else(|| invalid("module manquant au chemin de liste"))?;
        let wrapped = format!(
            "{{\"{module}:{}\":{}}}",
            step.name,
            std::str::from_utf8(raw).map_err(|_| invalid("JSON non UTF-8"))?
        );
        let options = nos_data::codec_json::JsonDecodingOptions {
            scope: nos_data::validation::Scope::All,
            max_depth: GnmiLimits::by_default().json_max_depth,
            max_size: GnmiLimits::by_default().max_received_message,
            ..Default::default()
        };
        return nos_data::codec_json::decoder_json(
            context,
            wrapped.as_bytes(),
            &nos_data::codec_json::JsonDecodingContext::Data,
            &options,
        )
        .map_err(|e| invalid(&e.to_string()));
    }
    if let (GnmiValue::JsonIetf(raw), Some(nos_yang::schema::NodeKind::LeavesList)) =
        (value, node_kind)
    {
        if raw.len() > GnmiLimits::by_default().max_received_message {
            return Err(invalid("valeur JSON trop grande"));
        }
        let scalars = parse_json_leaflist(raw, GnmiLimits::by_default().json_max_nodes)?;
        return decode_gnmi_value(context, path, &GnmiValue::Array(scalars));
    }
    if let (GnmiValue::Array(values), Some(nos_yang::schema::NodeKind::LeavesList)) =
        (value, node_kind)
    {
        if values.len() > GnmiLimits::by_default().json_max_nodes {
            return Err(invalid("trop de valeurs dans la leaf-list"));
        }
        let Some(_) = path.steps().last() else {
            return Err(invalid("leaf-list sans chemin"));
        };
        let mut tree = DataTree::new(context.clone());
        for value in values {
            let text = match value {
                GnmiScalar::Text(v) => v.clone(),
                GnmiScalar::Integer(v) => v.to_string(),
                GnmiScalar::UnsignedInteger(v) => v.to_string(),
                GnmiScalar::Boolean(v) => v.to_string(),
                GnmiScalar::Floating(v) if v.is_finite() => v.to_string(),
                GnmiScalar::Floating(_) => return Err(invalid("nombre flottant non fini")),
                GnmiScalar::Bytes(v) => encode_base64(v),
            };
            let mut steps = path.steps().to_vec();
            if let Some(last) = steps.last_mut() {
                last.predicate = Predicate::DataValue(text.clone());
            }
            let item = DataPath::from_steps(steps);
            tree
                .define_text(&item, &text)
                .map_err(|e| invalid(&e.to_string()))?;
        }
        return Ok(tree);
    }
    let mut raw = match value {
        GnmiValue::JsonIetf(v) => {
            if v.len() > GnmiLimits::by_default().max_received_message {
                return Err(invalid("valeur JSON trop grande"));
            }
            v.clone()
        }
        GnmiValue::Json(_) => return Err(invalid("JSON classique non accepté")),
        GnmiValue::Scalar(GnmiScalar::Text(v)) => {
            format!("\"{}\"", json_quote(v)).into_bytes()
        }
        GnmiValue::Scalar(GnmiScalar::Integer(v)) => {
            if matches!(kind_type, Some(nos_yang::schema::TypeKind::Int64)) {
                format!("\"{v}\"").into_bytes()
            } else {
                v.to_string().into_bytes()
            }
        }
        GnmiValue::Scalar(GnmiScalar::UnsignedInteger(v)) => {
            if matches!(kind_type, Some(nos_yang::schema::TypeKind::Uint64)) {
                format!("\"{v}\"").into_bytes()
            } else {
                v.to_string().into_bytes()
            }
        }
        GnmiValue::Scalar(GnmiScalar::Boolean(v)) => v.to_string().into_bytes(),
        GnmiValue::Scalar(GnmiScalar::Floating(v)) if v.is_finite() => {
            v.to_string().into_bytes()
        }
        GnmiValue::Scalar(GnmiScalar::Floating(_)) => {
            return Err(invalid("nombre flottant non fini"));
        }
        GnmiValue::Scalar(GnmiScalar::Bytes(v)) => {
            format!("\"{}\"", encode_base64(v)).into_bytes()
        }
        GnmiValue::Array(values) => {
            let mut items = Vec::with_capacity(values.len());
            for v in values {
                items.push(match v {
                    GnmiScalar::Text(s) => format!("\"{}\"", json_quote(s)),
                    GnmiScalar::Integer(n)
                        if matches!(kind_type, Some(nos_yang::schema::TypeKind::Int64)) =>
                    {
                        format!("\"{n}\"")
                    }
                    GnmiScalar::Integer(n) => n.to_string(),
                    GnmiScalar::UnsignedInteger(n)
                        if matches!(kind_type, Some(nos_yang::schema::TypeKind::Uint64)) =>
                    {
                        format!("\"{n}\"")
                    }
                    GnmiScalar::UnsignedInteger(n) => n.to_string(),
                    GnmiScalar::Boolean(b) => b.to_string(),
                    GnmiScalar::Floating(n) if n.is_finite() => n.to_string(),
                    GnmiScalar::Floating(_) => return Err(invalid("nombre flottant non fini")),
                    GnmiScalar::Bytes(v) => format!("\"{}\"", encode_base64(v)),
                });
            }
            format!("[{}]", items.join(",")).into_bytes()
        }
        GnmiValue::Unsupported(n) => {
            return Err(invalid(&format!("valeur {n} non prise en charge")));
        }
    };
    if matches!(node_kind, Some(nos_yang::schema::NodeKind::List))
        && path
            .steps()
            .last()
            .is_some_and(|step| matches!(step.predicate, Predicate::Keys(_)))
        && matches!(
            parse_json_complete(&raw, GnmiLimits::by_default())?,
            GnmiJsonValue::Object
        )
    {
        let mut array = Vec::with_capacity(raw.len().saturating_add(2));
        array.push(b'[');
        array.extend_from_slice(&raw);
        array.push(b']');
        raw = array;
    }
    if raw.len() > GnmiLimits::by_default().max_received_message {
        return Err(invalid("valeur JSON trop grande"));
    }
    check_json_limits(&raw, GnmiLimits::by_default())?;
    let last = path
        .steps()
        .last()
        .ok_or_else(|| invalid("valeur associée à la racine"))?;
    let module = last
        .module
        .as_deref()
        .ok_or_else(|| invalid("module manquant au chemin"))?;
    let _ = parse_json_complete(&raw, GnmiLimits::by_default())?;
    let raw_json = std::str::from_utf8(&raw).map_err(|_| invalid("JSON non UTF-8"))?;
    let json = format!("{{\"{}:{}\":{}}}", module, last.name, raw_json);
    let opts = nos_data::codec_json::JsonDecodingOptions {
        scope: nos_data::validation::Scope::All,
        max_depth: GnmiLimits::by_default().json_max_depth,
        max_size: GnmiLimits::by_default().max_received_message,
        ..Default::default()
    };
    nos_data::codec_json::decoder_json(
        context,
        json.as_bytes(),
        &nos_data::codec_json::JsonDecodingContext::Resource(path.clone()),
        &opts,
    )
    .map_err(|e| invalid(&e.to_string()))
}

/// Assemble les notifications d'un `Get` en **un** arbre de M2 (`gNMI-spec-3.3.2-MUST-1`).
///
/// Pour chaque notification : chemins absolus ([`NotificationGnmi::absolute_paths`]), conversion
/// ([`GnmiPath::to_data_path`]), décodage ([`decode_gnmi_value`]), fusion dans l'arbre
/// résultat. Une suppression dans une notification d'un `Get` est ignorée. Un nœud rendu deux fois :
/// **la dernière valeur l'emporte**. Tout-ou-rien : au premier échec, aucun arbre n'est rendu.
///
/// # Erreurs
///
/// [`ConnectionError::InvalidGnmiResponse`], [`ConnectionError::InvalidGnmiPath`].
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::gnmi::{notifications_to_tree, NotificationGnmi};
/// # fn exemple(ctx: &Arc<nos_yang::context::YangContext>, n: Vec<NotificationGnmi>) -> Result<(), nos_connect::errors::ConnectionError> {
/// let tree = notifications_to_tree(ctx, &n)?;
/// println!("{} nœuds", tree.size());
/// # Ok(()) }
/// ```
pub fn notifications_to_tree(
    context: &Arc<YangContext>,
    notifications: &[NotificationGnmi],
) -> Result<DataTree, ConnectionError> {
    if notifications.len() > GnmiLimits::by_default().notifications_max {
        return Err(invalid("trop de notifications"));
    }
    let mut values = BTreeMap::new();
    for notification in notifications {
        for update in notification.absolute_paths()? {
            let path = update.path.to_data_path(context)?;
            values.insert(path, update.value);
        }
    }
    let mut result = DataTree::new(context.clone());
    for (path, value) in values {
        if let GnmiValue::JsonIetf(raw) = &value
            && matches!(
                parse_json_complete(raw, GnmiLimits::by_default())?,
                GnmiJsonValue::Object | GnmiJsonValue::Array(_)
            )
        {
            let subtree = decode_gnmi_value(context, &path, &GnmiValue::JsonIetf(raw.clone()))?;
            for (subpath, view) in subtree.browse() {
                if let Some(value) = view.value() {
                    result
                        .define_text(&subpath, &value.canonical_form())
                        .map_err(|e| invalid(&e.to_string()))?;
                }
            }
            continue;
        }
        let lexical = match value {
            GnmiValue::Scalar(GnmiScalar::Text(s)) => s,
            GnmiValue::Scalar(GnmiScalar::Integer(n)) => n.to_string(),
            GnmiValue::Scalar(GnmiScalar::UnsignedInteger(n)) => n.to_string(),
            GnmiValue::Scalar(GnmiScalar::Boolean(b)) => b.to_string(),
            GnmiValue::Scalar(GnmiScalar::Floating(n)) if n.is_finite() => n.to_string(),
            GnmiValue::Scalar(GnmiScalar::Floating(_)) => {
                return Err(invalid("valeur flottante non finie"));
            }
            GnmiValue::Scalar(GnmiScalar::Bytes(_)) => {
                return Err(invalid("valeur binaire non prise en charge dans Get"));
            }
            GnmiValue::JsonIetf(raw) => {
                match parse_json_complete(&raw, GnmiLimits::by_default())? {
                    GnmiJsonValue::Object | GnmiJsonValue::Array(_) => {
                        return Err(invalid(
                            "valeur objet ou tableau inattendue dans un scalaire",
                        ));
                    }
                    GnmiJsonValue::Text(s) => s,
                    GnmiJsonValue::Count(s) => s,
                    GnmiJsonValue::Boolean(b) => b.to_string(),
                    GnmiJsonValue::Null => "null".into(),
                }
            }
            GnmiValue::Json(_) => return Err(invalid("JSON classique non pris en charge")),
            GnmiValue::Array(_) => {
                return Err(invalid("tableau de scalaires non pris en charge dans Get"));
            }
            GnmiValue::Unsupported(n) => {
                return Err(invalid(&format!("valeur {n} non prise en charge")));
            }
        };
        result
            .define_text(&path, &lexical)
            .map_err(|e| invalid(&e.to_string()))?;
    }
    Ok(result)
}

fn json_quote(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c < ' ' => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

#[derive(Debug, PartialEq)]
enum GnmiJsonValue {
    Null,
    Boolean(bool),
    Count(String),
    Text(String),
    Array(Vec<GnmiJsonValue>),
    Object,
}

struct GnmiJsonParser<'a> {
    bytes: &'a [u8],
    position: usize,
    nodes: usize,
    limits: GnmiLimits,
}

impl<'a> GnmiJsonParser<'a> {
    fn new(bytes: &'a [u8], limits: GnmiLimits) -> Result<Self, ConnectionError> {
        std::str::from_utf8(bytes).map_err(|_| invalid("JSON non UTF-8"))?;
        Ok(Self {
            bytes,
            position: 0,
            nodes: 0,
            limits,
        })
    }
    fn spaces(&mut self) {
        while matches!(
            self.bytes.get(self.position),
            Some(b' ' | b'\t' | b'\r' | b'\n')
        ) {
            self.position += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Result<GnmiJsonValue, ConnectionError> {
        self.spaces();
        self.nodes = self.nodes.saturating_add(1);
        if depth > self.limits.json_max_depth
            || self.nodes > self.limits.json_max_nodes
        {
            return Err(invalid("limite de profondeur ou de nœuds JSON dépassée"));
        }
        match self.bytes.get(self.position).copied() {
            Some(b'"') => self.chain().map(GnmiJsonValue::Text),
            Some(b'[') => {
                self.position += 1;
                let mut values = Vec::new();
                self.spaces();
                if self.bytes.get(self.position) == Some(&b']') {
                    self.position += 1;
                    return Ok(GnmiJsonValue::Array(values));
                }
                loop {
                    values.push(self.value(depth + 1)?);
                    self.spaces();
                    match self.bytes.get(self.position) {
                        Some(b',') => self.position += 1,
                        Some(b']') => {
                            self.position += 1;
                            break;
                        }
                        _ => return Err(invalid("tableau JSON invalide")),
                    }
                }
                Ok(GnmiJsonValue::Array(values))
            }
            Some(b'{') => {
                self.position += 1;
                self.spaces();
                if self.bytes.get(self.position) == Some(&b'}') {
                    self.position += 1;
                    return Ok(GnmiJsonValue::Object);
                }
                loop {
                    self.spaces();
                    if self.bytes.get(self.position) != Some(&b'"') {
                        return Err(invalid("clé JSON invalide"));
                    }
                    self.chain()?;
                    self.spaces();
                    if self.bytes.get(self.position) != Some(&b':') {
                        return Err(invalid("membre JSON invalide"));
                    }
                    self.position += 1;
                    self.value(depth + 1)?;
                    self.spaces();
                    match self.bytes.get(self.position) {
                        Some(b',') => self.position += 1,
                        Some(b'}') => {
                            self.position += 1;
                            break;
                        }
                        _ => return Err(invalid("objet JSON invalide")),
                    }
                }
                Ok(GnmiJsonValue::Object)
            }
            Some(b't') if self.literal(b"true") => Ok(GnmiJsonValue::Boolean(true)),
            Some(b'f') if self.literal(b"false") => Ok(GnmiJsonValue::Boolean(false)),
            Some(b'n') if self.literal(b"null") => Ok(GnmiJsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.count().map(GnmiJsonValue::Count),
            _ => Err(invalid("valeur JSON invalide")),
        }
    }
    fn literal(&mut self, expected: &[u8]) -> bool {
        if self
            .bytes
            .get(self.position..self.position.saturating_add(expected.len()))
            == Some(expected)
        {
            self.position += expected.len();
            true
        } else {
            false
        }
    }
    fn chain(&mut self) -> Result<String, ConnectionError> {
        if self.bytes.get(self.position) != Some(&b'"') {
            return Err(invalid("chaîne JSON invalide"));
        }
        self.position += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.position) {
            self.position += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = *self
                        .bytes
                        .get(self.position)
                        .ok_or_else(|| invalid("échappement JSON incomplet"))?;
                    self.position += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex_quad()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&first) {
                                if self.bytes.get(self.position..self.position + 2) != Some(b"\\u")
                                {
                                    return Err(invalid("paire de substitution JSON incomplète"));
                                }
                                self.position += 2;
                                let second = self.hex_quad()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(invalid("paire de substitution JSON invalide"));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(invalid("substitution JSON isolée"));
                            } else {
                                first
                            };
                            out.push(
                                char::from_u32(scalar)
                                    .ok_or_else(|| invalid("point Unicode invalide"))?,
                            );
                        }
                        _ => return Err(invalid("échappement JSON invalide")),
                    }
                }
                0..=0x1f => return Err(invalid("contrôle interdit dans une chaîne JSON")),
                0x20..=0x7f => out.push(char::from(b)),
                _ => {
                    let length = match b {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf4 => 4,
                        _ => return Err(invalid("JSON non UTF-8")),
                    };
                    let start = self.position - 1;
                    let end = start
                        .checked_add(length)
                        .ok_or_else(|| invalid("JSON non UTF-8"))?;
                    let character = std::str::from_utf8(
                        self.bytes
                            .get(start..end)
                            .ok_or_else(|| invalid("JSON non UTF-8"))?,
                    )
                    .map_err(|_| invalid("JSON non UTF-8"))?
                    .chars()
                    .next()
                    .ok_or_else(|| invalid("UTF-8 invalide"))?;
                    self.position = end;
                    out.push(character);
                }
            }
        }
        Err(invalid("chaîne JSON non terminée"))
    }
    fn hex_quad(&mut self) -> Result<u32, ConnectionError> {
        let bytes = self
            .bytes
            .get(self.position..self.position.saturating_add(4))
            .ok_or_else(|| invalid("échappement Unicode incomplet"))?;
        // `from_str_radix` accepterait un `+` en tête (`\u+041`) : exactement 4 chiffres hexadécimaux.
        if !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid("échappement Unicode invalide"));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| invalid("échappement Unicode invalide"))?;
        let value =
            u32::from_str_radix(text, 16).map_err(|_| invalid("échappement Unicode invalide"))?;
        self.position += 4;
        Ok(value)
    }
    fn count(&mut self) -> Result<String, ConnectionError> {
        let start = self.position;
        if self.bytes.get(self.position) == Some(&b'-') {
            self.position += 1;
        }
        match self.bytes.get(self.position) {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                self.position += 1;
                while self
                    .bytes
                    .get(self.position)
                    .is_some_and(u8::is_ascii_digit)
                {
                    self.position += 1;
                }
            }
            _ => return Err(invalid("nombre JSON invalide")),
        }
        if self.bytes.get(self.position) == Some(&b'.') {
            self.position += 1;
            let before = self.position;
            while self
                .bytes
                .get(self.position)
                .is_some_and(u8::is_ascii_digit)
            {
                self.position += 1;
            }
            if before == self.position {
                return Err(invalid("fraction JSON invalide"));
            }
        }
        if self
            .bytes
            .get(self.position)
            .is_some_and(|b| matches!(b, b'e' | b'E'))
        {
            self.position += 1;
            if self
                .bytes
                .get(self.position)
                .is_some_and(|b| matches!(b, b'+' | b'-'))
            {
                self.position += 1;
            }
            let before = self.position;
            while self
                .bytes
                .get(self.position)
                .is_some_and(u8::is_ascii_digit)
            {
                self.position += 1;
            }
            if before == self.position {
                return Err(invalid("exposant JSON invalide"));
            }
        }
        Ok(std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| invalid("nombre JSON non ASCII"))?
            .to_owned())
    }
}

fn parse_json_complete(
    raw: &[u8],
    limits: GnmiLimits,
) -> Result<GnmiJsonValue, ConnectionError> {
    if raw.len() > limits.max_received_message {
        return Err(invalid("valeur JSON trop grande"));
    }
    let mut parser = GnmiJsonParser::new(raw, limits)?;
    let value = parser.value(0)?;
    parser.spaces();
    if parser.position != raw.len() {
        return Err(invalid("données après la valeur JSON"));
    }
    Ok(value)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().saturating_add(2) / 3 * 4);
    for chunk in input.chunks(3) {
        let a = chunk.first().copied().unwrap_or(0);
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(a >> 2) as usize] as char);
        output.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        output.push(if chunk.len() > 1 {
            TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            TABLE[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    output
}

fn parse_json_leaflist(raw: &[u8], max: usize) -> Result<Vec<GnmiScalar>, ConnectionError> {
    let mut limits = GnmiLimits::by_default();
    limits.json_max_nodes = max;
    let GnmiJsonValue::Array(values) = parse_json_complete(raw, limits)? else {
        return Err(invalid("JSON leaf-list doit être un tableau"));
    };
    values
        .into_iter()
        .map(|v| match v {
            GnmiJsonValue::Text(s) => Ok(GnmiScalar::Text(s)),
            GnmiJsonValue::Boolean(b) => Ok(GnmiScalar::Boolean(b)),
            GnmiJsonValue::Count(n) if !n.contains(['.', 'e', 'E']) => n
                .parse::<i64>()
                .map(GnmiScalar::Integer)
                .or_else(|_| n.parse::<u64>().map(GnmiScalar::UnsignedInteger))
                .map_err(|_| invalid("entier JSON leaf-list hors limites")),
            GnmiJsonValue::Count(n) => n
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite())
                .map(GnmiScalar::Floating)
                .ok_or_else(|| invalid("nombre JSON leaf-list invalide")),
            _ => Err(invalid("valeur non scalaire dans JSON leaf-list")),
        })
        .collect()
}

fn check_json_limits(bytes: &[u8], limits: GnmiLimits) -> Result<(), ConnectionError> {
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut nodes = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\n' | b'\r' | b'\t' | b',' | b':' | b']' | b'}' => i += 1,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                nodes = nodes.saturating_add(1);
                if depth > limits.json_max_depth || nodes > limits.json_max_nodes {
                    return Err(invalid("limite de profondeur ou de nœuds JSON dépassée"));
                }
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut escape = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    i += 1;
                    if escape {
                        escape = false;
                    } else if c == b'\\' {
                        escape = true;
                    } else if c == b'"' {
                        break;
                    }
                }
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes.get(j) != Some(&b':') {
                    nodes = nodes.saturating_add(1);
                    if nodes > limits.json_max_nodes {
                        return Err(invalid("limite de nœuds JSON dépassée"));
                    }
                }
            }
            _ => {
                nodes = nodes.saturating_add(1);
                if nodes > limits.json_max_nodes {
                    return Err(invalid("limite de nœuds JSON dépassée"));
                }
                while i < bytes.len()
                    && !matches!(bytes[i], b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}')
                {
                    i += 1;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Messages : seule porte d'accès au décodage protobuf
// ---------------------------------------------------------------------------------------------

pub(crate) mod protocole {
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct Any {
        #[prost(string, tag = "1")]
        pub type_url: String,
        #[prost(bytes = "vec", tag = "2")]
        pub value: Vec<u8>,
    }
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct GoogleRpcStatus {
        #[prost(int32, tag = "1")]
        pub code: i32,
        #[prost(string, tag = "2")]
        pub message: String,
        #[prost(message, repeated, tag = "3")]
        pub details: Vec<Any>,
    }
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct DetailsSetProto {
        #[prost(message, repeated, tag = "1")]
        pub operations: Vec<DetailOperationProto>,
    }
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct DetailOperationProto {
        #[prost(int32, tag = "1")]
        pub operation: i32,
        #[prost(message, optional, tag = "2")]
        pub path: Option<Path>,
        #[prost(int32, tag = "3")]
        pub code: i32,
        #[prost(string, tag = "4")]
        pub message: String,
    }
    tonic::include_proto!("gnmi");
}

#[derive(Debug)]
struct FingerprintVerifier {
    expected_value: [u8; 32],
    rejection: Arc<std::sync::atomic::AtomicBool>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}
impl rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        cert: &rustls_pki_types::CertificateDer<'_>,
        _: &[rustls_pki_types::CertificateDer<'_>],
        _: &rustls_pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(cert.as_ref());
        if digest.as_slice() != self.expected_value {
            self.rejection.store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !parsed.validity().is_valid() {
            self.rejection.store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        s: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, s, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        s: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, s, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

async fn connect_fingerprint(
    params: &GnmiParameters,
) -> Result<tonic::transport::Channel, ConnectionError> {
    let text = match &params.verification {
        VerificationTls::Fingerprint(v) => v,
        _ => return Err(invalid("mode empreinte attendu")),
    };
    let normalized: Vec<u8> = text.bytes().filter(|b| *b != b':').collect();
    let (pairs, remains) = normalized.as_chunks::<2>();
    if !remains.is_empty() || pairs.len() != 32 {
        return Err(ConnectionError::InvalidCertificate {
            reason: "empreinte mal formée".into(),
        });
    }
    let mut expected = [0u8; 32];
    for (i, pair) in pairs.iter().enumerate() {
        let hex = std::str::from_utf8(pair).map_err(|_| ConnectionError::InvalidCertificate {
            reason: "empreinte mal formée".into(),
        })?;
        expected[i] =
            u8::from_str_radix(hex, 16).map_err(|_| ConnectionError::InvalidCertificate {
                reason: "empreinte mal formée".into(),
            })?;
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verify = Arc::new(FingerprintVerifier {
        expected_value: expected,
        rejection: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        algorithms: provider.signature_verification_algorithms,
    });
    let rejection = verify.rejection.clone();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| ConnectionError::DeniedOperation {
            reason: e.to_string(),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verify)
        .with_no_client_auth();
    let mut config = config;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    let host = params.host.clone();
    let name = params.tls_name.clone();
    let port = params.port;
    let connector = tower::service_fn(move |_uri: tonic::codegen::http::Uri| {
        let tls = tls.clone();
        let host = host.clone();
        let name = name.clone();
        async move {
            let socket = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
            // Sans TCP_NODELAY, l'algorithme de Nagle et l'ACK retardé ajoutent ~40 ms par échange
            // HTTP/2 (mesuré par WP527/WP530 : 174 ms au lieu de 2 ms pour un Set + Get).
            socket.set_nodelay(true)?;
            let server_name = rustls_pki_types::ServerName::try_from(name).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
            })?;
            let flow = tls
                .connect(server_name, socket)
                .await
                .map_err(std::io::Error::other)?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(flow))
        }
    });
    let endpoint =
        tonic::transport::Endpoint::from_shared(format!("http://{}:{}", params.host, params.port))
            .map_err(|e| ConnectionError::DeniedOperation {
                reason: e.to_string(),
            })?
            .connect_timeout(params.timeouts.connection);
    match tokio::time::timeout(
        params.timeouts.connection,
        endpoint.connect_with_connector(connector),
    )
    .await
    {
        Err(_) => Err(ConnectionError::TimeoutExceeded {
            operation: "connexion".into(),
            duration: params.timeouts.connection,
        }),
        Ok(Ok(channel)) => Ok(channel),
        Ok(Err(_)) if rejection.load(std::sync::atomic::Ordering::Relaxed) => {
            Err(ConnectionError::InvalidCertificate {
                reason: "empreinte SHA-256 ou validité du certificat refusée".into(),
            })
        }
        Ok(Err(e)) if cause_rustls_certificate_invalid(&e) => {
            Err(ConnectionError::InvalidCertificate {
                reason: "certificat TLS refusé".into(),
            })
        }
        Ok(Err(e)) => Err(ConnectionError::Network {
            host: format!("{}:{}", params.host, params.port),
            message: crate::errors::cap_message(&e.to_string()),
        }),
    }
}

fn cause_rustls_certificate_invalid(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(cause) = current {
        if matches!(
            cause.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(_))
        ) {
            return true;
        }
        let message = cause.to_string().to_ascii_lowercase();
        if message.contains("invalid peer certificate")
            || message.contains("unknownissuer")
            || message.contains("certificate expired")
            || message.contains("certificate not valid")
            || message.contains("certificate is not valid")
        {
            return true;
        }
        current = cause.source();
    }
    false
}

fn invalid(reason: &str) -> ConnectionError {
    ConnectionError::InvalidGnmiResponse {
        reason: reason.to_owned(),
    }
}
fn to_path(c: &GnmiPath) -> protocole::Path {
    protocole::Path {
        elem: c
            .elements
            .iter()
            .map(|e| protocole::PathElem {
                name: e.name.clone(),
                key: e.keys.clone().into_iter().collect(),
            })
            .collect(),
        origin: c.origin.as_text().into(),
        target: String::new(),
    }
}
fn to_prefix(p: &GnmiPrefix) -> protocole::Path {
    let mut c = to_path(&p.path);
    c.target = p.target.clone().unwrap_or_default();
    c
}
fn from_path(p: protocole::Path) -> Result<GnmiPath, ConnectionError> {
    from_path_with_limits(p, GnmiLimits::by_default())
}
fn from_path_with_limits(
    p: protocole::Path,
    limits: GnmiLimits,
) -> Result<GnmiPath, ConnectionError> {
    if p.elem.len() > limits.elements_by_path_max {
        return Err(invalid("trop d'éléments dans le chemin"));
    }
    let origin = GnmiOrigin::from_text(&p.origin);
    let mut elements = Vec::with_capacity(p.elem.len());
    for e in p.elem {
        if e.name.is_empty()
            || e.name.len() > limits.max_name
            || e.key.len() > 16
            || e.key.iter().any(|(k, v)| {
                k.is_empty() || k.len() > limits.max_name || v.len() > limits.max_key
            })
        {
            return Err(invalid("nom ou clé de chemin hors limites"));
        }
        elements.push(GnmiPathItem {
            name: e.name,
            keys: e.key.into_iter().collect(),
        });
    }
    Ok(GnmiPath { origin, elements })
}
fn to_typed(v: &GnmiValue) -> Result<protocole::TypedValue, ConnectionError> {
    use protocole::typed_value::Value;
    let value = match v {
        GnmiValue::JsonIetf(v) => Value::JsonIetfVal(v.clone()),
        GnmiValue::Json(v) => Value::JsonVal(v.clone()),
        GnmiValue::Scalar(s) => match s {
            GnmiScalar::Text(x) => Value::StringVal(x.clone()),
            GnmiScalar::Integer(x) => Value::IntVal(*x),
            GnmiScalar::UnsignedInteger(x) => Value::UintVal(*x),
            GnmiScalar::Boolean(x) => Value::BoolVal(*x),
            GnmiScalar::Floating(x) => Value::FloatVal(*x as f32),
            GnmiScalar::Bytes(x) => Value::BytesVal(x.clone()),
        },
        GnmiValue::Array(xs) => Value::LeaflistVal(protocole::ScalarArray {
            element: xs
                .iter()
                .map(|x| {
                    let scalar = match x {
                        GnmiScalar::Text(v) => Value::StringVal(v.clone()),
                        GnmiScalar::Integer(v) => Value::IntVal(*v),
                        GnmiScalar::UnsignedInteger(v) => Value::UintVal(*v),
                        GnmiScalar::Boolean(v) => Value::BoolVal(*v),
                        GnmiScalar::Floating(v) => Value::FloatVal(*v as f32),
                        GnmiScalar::Bytes(v) => Value::BytesVal(v.clone()),
                    };
                    protocole::TypedValue {
                        value: Some(scalar),
                    }
                })
                .collect(),
        }),
        GnmiValue::Unsupported(_) => return Err(invalid("valeur non représentable")),
    };
    Ok(protocole::TypedValue { value: Some(value) })
}
fn from_typed(v: protocole::TypedValue) -> Result<GnmiValue, ConnectionError> {
    use protocole::typed_value::Value;
    Ok(match v.value.ok_or_else(|| invalid("TypedValue vide"))? {
        Value::JsonIetfVal(x) => GnmiValue::JsonIetf(x),
        Value::JsonVal(x) => GnmiValue::Json(x),
        Value::StringVal(x) => GnmiValue::Scalar(GnmiScalar::Text(x)),
        Value::IntVal(x) => GnmiValue::Scalar(GnmiScalar::Integer(x)),
        Value::UintVal(x) => GnmiValue::Scalar(GnmiScalar::UnsignedInteger(x)),
        Value::BoolVal(x) => GnmiValue::Scalar(GnmiScalar::Boolean(x)),
        Value::FloatVal(x) if x.is_finite() => {
            GnmiValue::Scalar(GnmiScalar::Floating(f64::from(x)))
        }
        Value::FloatVal(_) => return Err(invalid("valeur flottante non finie")),
        Value::DoubleVal(x) if x.is_finite() => GnmiValue::Scalar(GnmiScalar::Floating(x)),
        Value::DoubleVal(_) => return Err(invalid("valeur flottante non finie")),
        Value::BytesVal(x) => GnmiValue::Scalar(GnmiScalar::Bytes(x)),
        Value::LeaflistVal(a) => GnmiValue::Array(
            a.element
                .into_iter()
                .map(|v| match v.value {
                    Some(Value::StringVal(x)) => Ok(GnmiScalar::Text(x)),
                    Some(Value::IntVal(x)) => Ok(GnmiScalar::Integer(x)),
                    Some(Value::UintVal(x)) => Ok(GnmiScalar::UnsignedInteger(x)),
                    Some(Value::BoolVal(x)) => Ok(GnmiScalar::Boolean(x)),
                    Some(Value::FloatVal(x)) if x.is_finite() => {
                        Ok(GnmiScalar::Floating(f64::from(x)))
                    }
                    Some(Value::DoubleVal(x)) if x.is_finite() => Ok(GnmiScalar::Floating(x)),
                    Some(Value::BytesVal(x)) => Ok(GnmiScalar::Bytes(x)),
                    _ => Err(invalid("élément de leaf-list non scalaire")),
                })
                .collect::<Result<_, _>>()?,
        ),
        _ => GnmiValue::Unsupported("encodage inconnu".into()),
    })
}

/// Genre de message gNMI à décoder (toujours connu de l'appelant : le protobuf ne l'annonce pas).
///
/// `non_exhaustive` : `Subscribe` s'ajoutera en J7 (WP713).
///
/// ```
/// use nos_connect::gnmi::GnmiMessageKind;
/// assert_ne!(GnmiMessageKind::ReadRequest, GnmiMessageKind::ReadResponse);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GnmiMessageKind {
    /// `CapabilityResponse`.
    CapacitiesResponse,
    /// `GetRequest`.
    ReadRequest,
    /// `GetResponse`.
    ReadResponse,
    /// `SetRequest`.
    WriteRequest,
    /// `SetResponse`.
    WriteResponse,
}

/// Un `GetRequest` en types du projet.
///
/// ```
/// use nos_connect::gnmi::{GnmiEncoding, GnmiPrefix, ReadRequest, GnmiDataType};
/// let r = ReadRequest { path_prefix: GnmiPrefix::default(), paths: Vec::new(), data_type: GnmiDataType::Config, encoding: GnmiEncoding::JsonIetf };
/// assert!(r.paths.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ReadRequest {
    /// Préfixe (`target`).
    pub path_prefix: GnmiPrefix,
    /// Chemins demandés ; au moins un (la racine est le chemin vide).
    pub paths: Vec<GnmiPath>,
    /// Type de données.
    pub data_type: GnmiDataType,
    /// Encodage demandé.
    pub encoding: GnmiEncoding,
}

/// Message gNMI décodé. `non_exhaustive` : `Subscribe` en J7.
///
/// ```
/// use nos_connect::gnmi::{MessageGnmi, PlanSet};
/// let m = MessageGnmi::WriteRequest(PlanSet::default());
/// assert!(matches!(m, MessageGnmi::WriteRequest(_)));
/// ```
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum MessageGnmi {
    /// `CapabilityResponse`.
    CapacitiesResponse(GnmiCapabilities),
    /// `GetRequest`.
    ReadRequest(ReadRequest),
    /// `GetResponse` : une notification par chemin demandé (`gNMI-spec-3.3.2-MUST-1`).
    ReadResponse(Vec<NotificationGnmi>),
    /// `SetRequest` : exactement ce que le client envoie.
    WriteRequest(PlanSet),
    /// `SetResponse` réussi ; un `SetResponse` en échec est une erreur (voir [`ClientGnmi::apply`]).
    WriteResponse(SetResult),
}

/// Flux `Subscribe` interne : le transport, les types protobuf et les bornes restent crate-private.
pub(crate) struct GnmiFlow {
    stream: tonic::Streaming<protocole::SubscribeResponse>,
    limit_bytes: usize,
}

impl GnmiFlow {
    pub(crate) async fn receive(
        &mut self,
    ) -> Result<Option<protocole::SubscribeResponse>, ConnectionError> {
        self.stream
            .message()
            .await
            .map_err(|s| ConnectionError::GnmiStatus {
                code: s.code() as i32,
                message: crate::errors::cap_message(s.message()),
                details: String::new(),
            })
    }

    pub(crate) fn limit_bytes(&self) -> usize {
        self.limit_bytes
    }
}

/// Décode des octets protobuf en message gNMI du projet : **seule porte d'accès** au décodage de
/// `prost`, pour WP517 (fuzzing), les tests et le client.
///
/// Garanties : ne panique jamais, quelle que soit l'entrée ; refuse tout message de plus de
/// [`GnmiLimits::by_default`]`().max_received_message` octets (avant tout décodage) ; refuse plus de
/// `notifications_max` notifications ou de `max_paths` chemins ; ne lit **pas** le contenu JSON des
/// valeurs (c'est [`decode_gnmi_value`]) ; ne rend jamais un type de `tonic` ou de `prost`.
///
/// # Erreurs
///
/// [`ConnectionError::InvalidGnmiResponse`] : protobuf mal formé, UTF-8 invalide, limite dépassée.
///
/// ```no_run
/// use nos_connect::gnmi::{decoder_message_gnmi, GnmiMessageKind, MessageGnmi};
/// # fn exemple(bytes: &[u8]) -> Result<(), nos_connect::errors::ConnectionError> {
/// if let MessageGnmi::ReadResponse(notifications) = decoder_message_gnmi(bytes, GnmiMessageKind::ReadResponse)? {
///     println!("{} notification(s)", notifications.len());
/// }
/// # Ok(()) }
/// ```
pub fn decoder_message_gnmi(
    bytes: &[u8],
    kind: GnmiMessageKind,
) -> Result<MessageGnmi, ConnectionError> {
    use prost::Message;
    if bytes.len() > GnmiLimits::by_default().max_received_message {
        return Err(invalid("message protobuf trop grand"));
    }
    use protocole as p;
    let result = match kind {
        GnmiMessageKind::CapacitiesResponse => {
            let m = p::CapabilityResponse::decode(bytes)
                .map_err(|e| invalid(&format!("protobuf Capabilities invalide: {e}")))?;
            MessageGnmi::CapacitiesResponse(convert_capabilities(m))
        }
        GnmiMessageKind::ReadRequest => {
            let m = p::GetRequest::decode(bytes)
                .map_err(|e| invalid(&format!("protobuf GetRequest invalide: {e}")))?;
            if m.path.len() > GnmiLimits::by_default().max_paths {
                return Err(invalid("trop de chemins dans GetRequest"));
            }
            let target = m.prefix.as_ref().and_then(|p| {
                if p.target.is_empty() {
                    None
                } else {
                    Some(p.target.clone())
                }
            });
            let prefix = from_path(m.prefix.unwrap_or_default())?;
            MessageGnmi::ReadRequest(ReadRequest {
                path_prefix: GnmiPrefix {
                    target: target,
                    path: prefix,
                },
                paths: m
                    .path
                    .into_iter()
                    .map(from_path)
                    .collect::<Result<_, _>>()?,
                data_type: match m.r#type {
                    0 => GnmiDataType::All,
                    1 => GnmiDataType::Config,
                    2 => GnmiDataType::State,
                    _ => GnmiDataType::Operational,
                },
                encoding: GnmiEncoding::from_number(m.encoding).unwrap_or(GnmiEncoding::Json),
            })
        }
        GnmiMessageKind::ReadResponse => {
            let m = p::GetResponse::decode(bytes)
                .map_err(|e| invalid(&format!("protobuf GetResponse invalide: {e}")))?;
            MessageGnmi::ReadResponse(convert_get_response(m, GnmiLimits::by_default())?)
        }
        GnmiMessageKind::WriteRequest => {
            let m = p::SetRequest::decode(bytes)
                .map_err(|e| invalid(&format!("protobuf SetRequest invalide: {e}")))?;
            if m.delete
                .len()
                .saturating_add(m.replace.len())
                .saturating_add(m.update.len())
                .saturating_add(m.union_replace.len())
                > GnmiLimits::by_default().max_paths
            {
                return Err(invalid("trop d'opérations dans SetRequest"));
            }
            if !m.union_replace.is_empty() {
                return Err(invalid("union_replace non pris en charge en J5"));
            }
            let prefix = m.prefix.unwrap_or_default();
            let origin = GnmiOrigin::from_text(&prefix.origin);
            let mut plan = PlanSet {
                target: if prefix.target.is_empty() {
                    None
                } else {
                    Some(prefix.target)
                },
                deletions: Vec::new(),
                replacements: Vec::new(),
                updates: Vec::new(),
            };
            for path in m.delete {
                let mut c = from_path(path)?;
                if c.origin == GnmiOrigin::Native {
                    c.origin = origin.clone()
                }
                plan.deletions.push(c);
            }
            for (items, replace) in [(m.replace, true), (m.update, false)] {
                for u in items {
                    let mut c = from_path(u.path.unwrap_or_default())?;
                    if c.origin == GnmiOrigin::Native {
                        c.origin = origin.clone()
                    }
                    let v = from_typed(u.val.ok_or_else(|| invalid("valeur absente"))?)?;
                    let item = GnmiUpdate {
                        path: c,
                        value: v,
                    };
                    if replace {
                        plan.replacements.push(item)
                    } else {
                        plan.updates.push(item)
                    }
                }
            }
            MessageGnmi::WriteRequest(plan)
        }
        GnmiMessageKind::WriteResponse => {
            let m = p::SetResponse::decode(bytes)
                .map_err(|e| invalid(&format!("protobuf SetResponse invalide: {e}")))?;
            MessageGnmi::WriteResponse(SetResult {
                timestamp_ns: m.timestamp,
                operations: m
                    .response
                    .into_iter()
                    .map(|r| {
                        Ok(SetOperationResult {
                            kind: match r.op {
                                1 => OperationSetKind::Deletion,
                                2 => OperationSetKind::Replacement,
                                3 => OperationSetKind::Update,
                                _ => return Err(invalid("opération UpdateResult inconnue")),
                            },
                            path: from_path(r.path.unwrap_or_default())?,
                        })
                    })
                    .collect::<Result<_, ConnectionError>>()?,
            })
        }
    };
    Ok(result)
}

fn convert_capabilities(m: protocole::CapabilityResponse) -> GnmiCapabilities {
    GnmiCapabilities {
        version_gnmi: m.g_nmi_version,
        encodings: m
            .supported_encodings
            .into_iter()
            .filter_map(GnmiEncoding::from_number)
            .collect(),
        models: m
            .supported_models
            .into_iter()
            .map(|m| GnmiModel {
                name: m.name,
                organization: m.organization,
                version: m.version,
            })
            .collect(),
    }
}

fn convert_get_response(
    m: protocole::GetResponse,
    limits: GnmiLimits,
) -> Result<Vec<NotificationGnmi>, ConnectionError> {
    if m.notification.len() > limits.notifications_max {
        return Err(invalid("trop de notifications"));
    }
    let paths = m.notification.iter().fold(0usize, |n, x| {
        n.saturating_add(x.update.len())
            .saturating_add(x.delete.len())
    });
    if paths > limits.max_paths {
        return Err(invalid("trop de chemins dans la réponse"));
    }
    m.notification
        .into_iter()
        .map(|n| {
            Ok(NotificationGnmi {
                timestamp_ns: n.timestamp,
                path_prefix: GnmiPrefix {
                    target: n
                        .prefix
                        .as_ref()
                        .and_then(|p| (!p.target.is_empty()).then(|| p.target.clone())),
                    path: from_path_with_limits(n.prefix.unwrap_or_default(), limits)?,
                },
                updates: n
                    .update
                    .into_iter()
                    .map(|u| {
                        Ok(GnmiUpdate {
                            path: from_path_with_limits(u.path.unwrap_or_default(), limits)?,
                            value: from_typed(u.val.ok_or_else(|| invalid("valeur absente"))?)?,
                        })
                    })
                    .collect::<Result<_, ConnectionError>>()?,
                deletions: n
                    .delete
                    .into_iter()
                    .map(|p| from_path_with_limits(p, limits))
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
}

pub(crate) fn decoder_notification_subscribe(
    notification: protocole::Notification,
) -> Result<NotificationGnmi, ConnectionError> {
    convert_get_response(
        protocole::GetResponse {
            notification: vec![notification],
            error: None,
            extension: Vec::new(),
        },
        GnmiLimits::by_default(),
    )?
    .pop()
    .ok_or_else(|| invalid("SubscribeResponse sans notification"))
}

/// Encode un message du projet en protobuf (propriétés `décoder(encoder(m)) == m` de WP510T ;
/// graines du corpus de WP517).
///
/// # Erreurs
///
/// [`ConnectionError::InvalidGnmiResponse`] si le message dépasse [`GnmiLimits::max_sent_message`]
/// ou n'est pas représentable (forme `Unsupported`).
///
/// ```no_run
/// use nos_connect::gnmi::{encoder_message_gnmi, MessageGnmi, PlanSet};
/// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
/// let bytes = encoder_message_gnmi(&MessageGnmi::WriteRequest(PlanSet::default()))?;
/// assert!(bytes.len() < 16);
/// # Ok(()) }
/// ```
pub fn encoder_message_gnmi(message: &MessageGnmi) -> Result<Vec<u8>, ConnectionError> {
    use prost::Message;
    use protocole as p;
    macro_rules! enc_short {
        ($m:expr) => {{
            let m = $m;
            let mut out = Vec::with_capacity(m.encoded_len());
            m.encode(&mut out)
                .map_err(|e| invalid(&format!("encodage protobuf impossible: {e}")))?;
            out
        }};
    }
    let out = match message {
        MessageGnmi::CapacitiesResponse(c) => enc_short!(p::CapabilityResponse {
            supported_models: c
                .models
                .iter()
                .map(|m| p::ModelData {
                    name: m.name.clone(),
                    organization: m.organization.clone(),
                    version: m.version.clone()
                })
                .collect(),
            supported_encodings: c.encodings.iter().map(|e| e.number_value()).collect(),
            g_nmi_version: c.version_gnmi.clone(),
            extension: vec![],
        }),
        MessageGnmi::ReadRequest(r) => enc_short!(p::GetRequest {
            prefix: Some(to_prefix(&r.path_prefix)),
            path: r.paths.iter().map(to_path).collect(),
            r#type: r.data_type.number_value(),
            encoding: r.encoding.number_value(),
            use_models: vec![],
            extension: vec![],
        }),
        MessageGnmi::ReadResponse(ns) => enc_short!(p::GetResponse {
            notification: ns
                .iter()
                .map(|n| p::Notification {
                    timestamp: n.timestamp_ns,
                    prefix: Some(to_prefix(&n.path_prefix)),
                    update: n
                        .updates
                        .iter()
                        .map(|u| p::Update {
                            path: Some(to_path(&u.path)),
                            val: to_typed(&u.value).ok(),
                            duplicates: 0
                        })
                        .collect(),
                    delete: n.deletions.iter().map(to_path).collect(),
                    atomic: false
                })
                .collect(),
            error: None,
            extension: vec![],
        }),
        MessageGnmi::WriteRequest(plan) => {
            let origin = plan
                .deletions
                .first()
                .map(|c| c.origin.clone())
                .or_else(|| plan.replacements.first().map(|u| u.path.origin.clone()))
                .or_else(|| plan.updates.first().map(|u| u.path.origin.clone()))
                .unwrap_or(GnmiOrigin::Native);
            let prefix = p::Path {
                elem: vec![],
                origin: if plan.target.is_some() {
                    origin.as_text().into()
                } else {
                    String::new()
                },
                target: plan.target.clone().unwrap_or_default(),
            };
            let path = |c: &GnmiPath| {
                let mut x = to_path(c);
                if plan.target.is_some() {
                    x.origin.clear();
                }
                x
            };
            let deletes = plan.deletions.iter().map(path).collect();
            let convert = |u: &GnmiUpdate| {
                Ok(p::Update {
                    path: Some(path(&u.path)),
                    val: Some(to_typed(&u.value)?),
                    duplicates: 0,
                })
            };
            enc_short!(p::SetRequest {
                prefix: Some(prefix),
                delete: deletes,
                replace: plan
                    .replacements
                    .iter()
                    .map(convert)
                    .collect::<Result<_, ConnectionError>>()?,
                update: plan
                    .updates
                    .iter()
                    .map(convert)
                    .collect::<Result<_, ConnectionError>>()?,
                union_replace: vec![],
                extension: vec![],
            })
        }
        MessageGnmi::WriteResponse(r) => enc_short!(p::SetResponse {
            timestamp: r.timestamp_ns,
            response: r
                .operations
                .iter()
                .map(|o| p::UpdateResult {
                    timestamp: 0,
                    path: Some(to_path(&o.path)),
                    op: match o.kind {
                        OperationSetKind::Deletion => 1,
                        OperationSetKind::Replacement => 2,
                        OperationSetKind::Update => 3,
                    },
                    message: None,
                })
                .collect(),
            prefix: None,
            extension: vec![],
            message: None
        }),
    };
    if out.len() > GnmiLimits::by_default().max_sent_message {
        return Err(invalid("message protobuf trop grand"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Paramètres et session
// ---------------------------------------------------------------------------------------------

/// Comment vérifier le certificat du serveur. **Il n'existe aucune option « ne pas vérifier »**
/// (`BRIEF-SEC-1`, `gNMI-spec-3.1-MUST-1`).
///
/// ```
/// use nos_connect::gnmi::VerificationTls;
/// let v = VerificationTls::Fingerprint("00".repeat(32));
/// assert!(matches!(v, VerificationTls::Fingerprint(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationTls {
    /// Autorité(s) de certification de confiance, en PEM (une ou plusieurs). Le certificat du
    /// serveur doit se chaîner à l'une d'elles, être valide en date, et **correspondre au nom**
    /// ([`GnmiParameters::tls_name`]). Aucune autre racine n'est approuvée (ni celles du système).
    Authority(String),
    /// Comme `Authority`, le PEM étant lu dans ce fichier à la connexion (erreur : `Io`).
    AuthorityFile(PathBuf),
    /// Empreinte SHA-256 du certificat **feuille** du serveur (DER) : 64 chiffres hexadécimaux, casse
    /// libre, séparateurs `:` permis. Pour les équipements à certificat auto-signé. Le certificat
    /// doit être **valide en date** ; le nom n'est pas contrôlé (un certificat auto-signé porte
    /// rarement le bon nom) : l'empreinte tient lieu d'identité. Empreinte mal formée : refus
    /// **avant** toute connexion réseau ([`ConnectionError::InvalidCertificate`]).
    Fingerprint(String),
}

/// Certificat client pour TLS mutuel (`gNMI-spec-3.1-MUST-2`), facultatif.
///
/// La clé privée est un [`Secret`] : jamais dans un `Debug`.
///
/// ```
/// use nos_connect::gnmi::ClientTlsIdentity;
/// use nos_connect::netconf_transport::Secret;
/// let i = ClientTlsIdentity { certificate_pem: "-----BEGIN CERTIFICATE-----".to_owned(), private_key_pem: Secret::new("cle".to_owned()) };
/// assert!(!format!("{i:?}").contains("cle\""));
/// ```
#[derive(Debug, Clone)]
pub struct ClientTlsIdentity {
    /// Chaîne de certificats du client, en PEM.
    pub certificate_pem: String,
    /// Clé privée, en PEM.
    pub private_key_pem: Secret,
}

/// Limites contre une réponse démesurée ou piégée (équipement distant, donc non fiable).
///
/// ```
/// use nos_connect::gnmi::GnmiLimits;
/// let l = GnmiLimits::by_default();
/// assert_eq!(l.max_received_message, 64 * 1024 * 1024);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnmiLimits {
    /// Taille maximale d'un message **reçu**, en octets (64 Mio par défaut), configurable à la baisse.
    /// Le transport impose aussi un plafond dur de 4 Mio pour limiter l'amplification mémoire ;
    /// la taille effective est `min(max_received_message, 4 Mio)`.
    pub max_received_message: usize,
    /// Taille maximale d'un message **envoyé** (16 Mio) ; au-delà : refus avant tout envoi.
    pub max_sent_message: usize,
    /// Nombre maximal de chemins dans une requête (1 024).
    pub max_paths: usize,
    /// Nombre maximal de notifications dans une réponse (100 000).
    pub notifications_max: usize,
    /// Profondeur JSON maximale (256, valeur de M2).
    pub json_max_depth: usize,
    /// Nombre maximal de nœuds JSON dans une valeur (1 000 000) ; au-delà : `InvalidGnmiResponse`
    /// (contrôlé en flux, avant d'allouer l'arbre).
    pub json_max_nodes: usize,
    /// Nombre maximal d'éléments dans un chemin (64).
    pub elements_by_path_max: usize,
    /// Longueur maximale d'un nom d'élément, en octets (256).
    pub max_name: usize,
    /// Longueur maximale d'une valeur de clé, en octets (1 024), et nombre maximal de clés par élément (16).
    pub max_key: usize,
}

impl GnmiLimits {
    /// Valeurs de départ.
    ///
    /// ```
    /// use nos_connect::gnmi::GnmiLimits;
    /// assert_eq!(GnmiLimits::by_default().max_paths, 1024);
    /// ```
    pub fn by_default() -> GnmiLimits {
        GnmiLimits {
            max_received_message: 64 * 1024 * 1024,
            max_sent_message: 16 * 1024 * 1024,
            max_paths: 1024,
            notifications_max: 100_000,
            json_max_depth: 256,
            json_max_nodes: 1_000_000,
            elements_by_path_max: 64,
            max_name: 256,
            max_key: 1024,
        }
    }
}

/// Où et comment se connecter à un équipement gNMI. `Debug` ne montre aucun secret.
///
/// ```
/// use nos_connect::gnmi::{GnmiParameters, VerificationTls, GnmiEncoding, GNMI_DEFAULT_PORT};
/// use nos_connect::netconf_transport::Secret;
/// let p = GnmiParameters::new(
///     "eos1", "198.51.100.8", "eos1.exemple.test",
///     VerificationTls::Fingerprint("ab".repeat(32)),
///     "admin", Secret::new("tres-secret".to_owned()),
/// )
/// .with_port(6030);
/// assert_eq!(p.port, 6030);
/// assert_eq!(p.encoding_required, GnmiEncoding::JsonIetf);
/// assert!(!format!("{p:?}").contains("tres-secret"));
/// let _ = GNMI_DEFAULT_PORT;
/// ```
#[derive(Debug, Clone)]
pub struct GnmiParameters {
    /// Nom de l'équipement dans les erreurs et les traces.
    pub device_name: String,
    /// Adresse ou nom d'hôte.
    pub host: String,
    /// Port TCP ([`GNMI_DEFAULT_PORT`] par défaut).
    pub port: u16,
    /// Nom attendu dans le certificat (mode `Authority`) et nom envoyé en SNI.
    pub tls_name: String,
    /// Vérification du certificat du serveur.
    pub verification: VerificationTls,
    /// Nom d'utilisateur des métadonnées gRPC (`gNMI-spec-3.1-MUST-4`).
    pub user: String,
    /// Mot de passe des métadonnées, ou `None` (seul le nom est alors envoyé).
    pub password: Option<Secret>,
    /// Certificat client (TLS mutuel), ou `None`.
    pub identity_client: Option<ClientTlsIdentity>,
    /// Délais. `connection` borne TCP, TLS et le premier `Capabilities` ; `response` est l'**échéance
    /// totale** de chaque appel RPC unaire (`Get`, `Set`, `Capabilities`). Défauts : 10 s et 60 s.
    pub timeouts: TransportTimeouts,
    /// Limites de taille.
    pub limits: GnmiLimits,
    /// Encodage que l'équipement doit annoncer à la connexion : `JsonIetf` (seule valeur acceptée par
    /// `verify` en J5 ; écart voulu à `gNMI-spec-2.3.1-MUST-4`, à valider par l'humain).
    pub encoding_required: GnmiEncoding,
}

impl GnmiParameters {
    /// Paramètres avec les valeurs par défaut (port 9339, délais 10 s et 60 s, limites par défaut,
    /// `JSON_IETF` exigé, pas de certificat client).
    ///
    /// ```
    /// use nos_connect::gnmi::{GnmiParameters, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = GnmiParameters::new("r1", "h", "h", VerificationTls::Fingerprint("00".repeat(32)), "u", Secret::new("m".to_owned()));
    /// assert_eq!(p.port, 9339);
    /// ```
    pub fn new(
        device_name: &str,
        host: &str,
        tls_name: &str,
        verification: VerificationTls,
        user: &str,
        password: Secret,
    ) -> GnmiParameters {
        GnmiParameters {
            device_name: device_name.to_owned(),
            host: host.to_owned(),
            port: GNMI_DEFAULT_PORT,
            tls_name: tls_name.to_owned(),
            verification,
            user: user.to_owned(),
            password: Some(password),
            identity_client: None,
            timeouts: TransportTimeouts::default(),
            limits: GnmiLimits::by_default(),
            encoding_required: GnmiEncoding::JsonIetf,
        }
    }

    /// Change le port.
    ///
    /// ```
    /// use nos_connect::gnmi::{GnmiParameters, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = GnmiParameters::new("r1", "h", "h", VerificationTls::Fingerprint("00".repeat(32)), "u", Secret::new("m".to_owned())).with_port(6030);
    /// assert_eq!(p.port, 6030);
    /// ```
    pub fn with_port(mut self, port: u16) -> GnmiParameters {
        self.port = port;
        self
    }

    /// Change les délais.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_connect::gnmi::{GnmiParameters, VerificationTls};
    /// use nos_connect::netconf_transport::{TransportTimeouts, Secret};
    /// let timeouts = TransportTimeouts { connection: Duration::from_secs(2), response: Duration::from_secs(5) };
    /// let p = GnmiParameters::new("r1", "h", "h", VerificationTls::Fingerprint("00".repeat(32)), "u", Secret::new("m".to_owned())).with_timeouts(timeouts);
    /// assert_eq!(p.timeouts.response, Duration::from_secs(5));
    /// ```
    pub fn with_timeouts(mut self, timeouts: TransportTimeouts) -> GnmiParameters {
        self.timeouts = timeouts;
        self
    }

    /// Change l'encodage exigé à la connexion.
    ///
    /// ```
    /// use nos_connect::gnmi::{GnmiEncoding, GnmiParameters, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = GnmiParameters::new("r1", "h", "h", VerificationTls::Fingerprint("00".repeat(32)), "u", Secret::new("m".to_owned())).with_required_encoding(GnmiEncoding::Json);
    /// assert_eq!(p.encoding_required, GnmiEncoding::Json);
    /// ```
    pub fn with_required_encoding(mut self, encoding: GnmiEncoding) -> GnmiParameters {
        self.encoding_required = encoding;
        self
    }

    /// Contrôle statique, **sans réseau** : hôte et nom TLS non vides, port non nul, délais de 1 ms
    /// à 1 heure, limites non nulles, empreinte bien formée (64 chiffres hexadécimaux),
    /// encodage exigé `JsonIetf`. [`ClientGnmi::connect`] l'appelle d'abord.
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::InvalidCertificate`] (empreinte), [`ConnectionError::DeniedOperation`]
    /// (autre champ), toujours avant toute connexion.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::gnmi::GnmiParameters) -> Result<(), nos_connect::errors::ConnectionError> {
    /// p.verify()?;
    /// # Ok(()) }
    /// ```
    pub fn verify(&self) -> Result<(), ConnectionError> {
        let refused = |reason: &str| ConnectionError::DeniedOperation {
            reason: reason.to_owned(),
        };
        if self.device_name.is_empty()
            || self.host.is_empty()
            || self.tls_name.is_empty()
            || self.user.is_empty()
            || self.device_name.len() > 256
            || self.host.len() > 253
            || self.tls_name.len() > 253
            || self.user.len() > 256
        {
            return Err(refused(
                "nom d'équipement, hôte, nom TLS et utilisateur doivent être renseignés",
            ));
        }
        if self.port == 0 {
            return Err(refused("le port TCP doit être non nul"));
        }
        let min = std::time::Duration::from_millis(1);
        let max = std::time::Duration::from_secs(3600);
        if self.timeouts.connection < min
            || self.timeouts.connection > max
            || self.timeouts.response < min
            || self.timeouts.response > max
        {
            return Err(refused(
                "les délais doivent être compris entre 1 ms et une heure",
            ));
        }
        let l = self.limits;
        if [
            l.max_received_message,
            l.max_sent_message,
            l.max_paths,
            l.notifications_max,
            l.json_max_depth,
            l.json_max_nodes,
            l.elements_by_path_max,
            l.max_name,
            l.max_key,
        ]
        .contains(&0)
        {
            return Err(refused("les limites gNMI doivent être non nulles"));
        }
        if self.encoding_required != GnmiEncoding::JsonIetf {
            return Err(refused("seul l'encodage JSON_IETF est pris en charge"));
        }
        if matches!(self.verification, VerificationTls::Fingerprint(_))
            && self.identity_client.is_some()
        {
            return Err(refused("mTLS n'est pas pris en charge avec une empreinte"));
        }
        if self
            .user
            .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
            .is_err()
            || self.password.as_ref().is_some_and(|s| {
                s.expose()
                    .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
                    .is_err()
            })
        {
            return Err(refused(
                "identifiants incompatibles avec les métadonnées gRPC",
            ));
        }
        if matches!(&self.verification,VerificationTls::Authority(pem) if pem.len()>1024*1024) {
            return Err(refused("PEM d'autorité supérieur à 1 Mio"));
        }
        if let VerificationTls::Fingerprint(fp) = &self.verification {
            let normalized: String = fp.chars().filter(|c| *c != ':').collect();
            if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ConnectionError::InvalidCertificate {
                    reason: "empreinte SHA-256 mal formée".into(),
                });
            }
        }
        Ok(())
    }
}

/// Opération gNMI, pour l'observateur et le suivi. `non_exhaustive` : `Subscribe` en J7.
///
/// ```
/// use nos_connect::gnmi::OperationGnmi;
/// assert_eq!(OperationGnmi::Set.name(), "set");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OperationGnmi {
    /// `Capabilities`.
    Capabilities,
    /// `Get`.
    Get,
    /// `Set`.
    Set,
}

impl OperationGnmi {
    /// Nom employé dans [`ConnectionError::Operation`] : `capabilities`, `get`, `set`.
    ///
    /// ```
    /// use nos_connect::gnmi::OperationGnmi;
    /// assert_eq!(OperationGnmi::Capabilities.name(), "capabilities");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            OperationGnmi::Capabilities => "capabilities",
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
/// use nos_connect::gnmi::{GnmiObserver, OperationGnmi};
/// struct Compteur;
/// impl GnmiObserver for Compteur {
///     fn sent(&self, _operation: OperationGnmi, _message: &[u8]) {}
///     fn received(&self, _operation: OperationGnmi, _message: &[u8]) {}
/// }
/// let _o: &dyn GnmiObserver = &Compteur;
/// ```
pub trait GnmiObserver: Send + Sync {
    /// Un message de requête vient d'être écrit.
    fn sent(&self, operation: OperationGnmi, message: &[u8]);
    /// Un message de réponse vient d'être lu.
    fn received(&self, operation: OperationGnmi, message: &[u8]);
}

/// Session gNMI vers un équipement (`Send + Sync`). Un client = un canal gRPC TLS ; les appels
/// demandent `&mut self` (un appel à la fois par session, comme `ClientNetconf`).
///
/// Cycle de vie : [`ClientGnmi::connect`] (TCP, TLS, vérification du certificat, `Capabilities`),
/// puis `read` / `apply` autant de fois que voulu, puis [`ClientGnmi::close`]. Après une erreur
/// qui laisse le canal ou le résultat incertain, [`ClientGnmi::is_usable`] vaut `false` et tout
/// appel rend [`ConnectionError::ClosedSession`] (enveloppée).
///
/// ```no_run
/// use nos_connect::gnmi::{ClientGnmi, GnmiParameters};
/// # async fn exemple(params: GnmiParameters) -> Result<(), nos_connect::errors::ConnectionError> {
/// let client = ClientGnmi::connect(params).await?;
/// println!("{} : gNMI {}", client.name(), client.capabilities_negotiated().version_gnmi);
/// client.close().await?;
/// # Ok(()) }
/// ```
pub struct ClientGnmi {
    name: String,
    capabilities: GnmiCapabilities,
    usable: bool,
    schema: Option<Arc<YangContext>>,
    observer: Option<Arc<dyn GnmiObserver>>,
    pub(crate) channel: tonic::transport::Channel,
    params: GnmiParameters,
}

impl fmt::Debug for ClientGnmi {
    /// Nom et état seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientGnmi")
            .field("nom", &self.name)
            .field("utilisable", &self.usable)
            .finish_non_exhaustive()
    }
}

impl ClientGnmi {
    /// Ouvre la session : [`GnmiParameters::verify`], TCP, TLS 1.2 ou plus avec vérification du
    /// certificat, puis `Capabilities` (qui prouve aussi les identifiants).
    ///
    /// Ordre et erreurs (toutes enveloppées dans `Operation { operation: "connection" }`) :
    /// paramètres invalides, puis réseau ([`ConnectionError::Network`]), puis certificat
    /// ([`ConnectionError::InvalidCertificate`], **sans** envoi d'identifiants), puis identifiants
    /// ([`ConnectionError::GnmiStatus`] code 16, test `n05`), puis encodage exigé absent
    /// ([`ConnectionError::UnsupportedFunction`], test `p02`). Délai de `timeouts.connection` :
    /// [`ConnectionError::TimeoutExceeded`]. Aucun nouvel essai.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{ClientGnmi, GnmiParameters};
    /// # async fn exemple(params: GnmiParameters) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _client = ClientGnmi::connect(params).await?;
    /// # Ok(()) }
    /// ```
    pub async fn connect(params: GnmiParameters) -> Result<ClientGnmi, ConnectionError> {
        params
            .verify()
            .map_err(|e| wrap(&params.device_name, "connexion", e))?;
        if matches!(params.verification, VerificationTls::Fingerprint(_)) {
            let channel = connect_fingerprint(&params)
                .await
                .map_err(|e| wrap(&params.device_name, "connexion", e))?;
            let mut client = ClientGnmi {
                name: params.device_name.clone(),
                capabilities: GnmiCapabilities::default(),
                usable: true,
                schema: None,
                observer: None,
                channel,
                params,
            };
            let response_timeout = client.params.timeouts.response;
            client.params.timeouts.response = client.params.timeouts.connection;
            let result = client.capabilities().await;
            client.params.timeouts.response = response_timeout;
            let caps =
                result.map_err(|e| wrap(&client.name, "connexion", e.cause().clone()))?;
            caps.require_encoding(&client.name, client.params.encoding_required)
                .map_err(|e| wrap(&client.name, "connexion", e))?;
            return Ok(client);
        }
        const PEM_MAX: u64 = 1024 * 1024;
        let ca = match &params.verification {
            VerificationTls::Authority(pem) if pem.len() as u64 <= PEM_MAX => pem.clone(),
            VerificationTls::Authority(_) => {
                return Err(wrap(
                    &params.device_name,
                    "connexion",
                    ConnectionError::InvalidCertificate {
                        reason: "fichier d'autorité supérieur à 1 Mio".into(),
                    },
                ));
            }
            VerificationTls::AuthorityFile(path) => {
                let metadata = tokio::fs::metadata(path).await.map_err(|e| {
                    wrap(
                        &params.device_name,
                        "connexion",
                        ConnectionError::Io {
                            path: path.clone(),
                            message: e.to_string(),
                        },
                    )
                })?;
                if metadata.len() > PEM_MAX {
                    return Err(wrap(
                        &params.device_name,
                        "connexion",
                        ConnectionError::InvalidCertificate {
                            reason: "fichier d'autorité supérieur à 1 Mio".into(),
                        },
                    ));
                }
                use tokio::io::AsyncReadExt;
                let file = tokio::fs::File::open(path).await.map_err(|e| {
                    wrap(
                        &params.device_name,
                        "connexion",
                        ConnectionError::Io {
                            path: path.clone(),
                            message: e.to_string(),
                        },
                    )
                })?;
                let mut bytes = Vec::new();
                file
                    .take(PEM_MAX + 1)
                    .read_to_end(&mut bytes)
                    .await
                    .map_err(|e| {
                        wrap(
                            &params.device_name,
                            "connexion",
                            ConnectionError::Io {
                                path: path.clone(),
                                message: e.to_string(),
                            },
                        )
                    })?;
                if bytes.len() as u64 > PEM_MAX {
                    return Err(wrap(
                        &params.device_name,
                        "connexion",
                        ConnectionError::InvalidCertificate {
                            reason: "fichier d'autorité supérieur à 1 Mio".into(),
                        },
                    ));
                }
                String::from_utf8(bytes).map_err(|_| {
                    wrap(
                        &params.device_name,
                        "connexion",
                        ConnectionError::InvalidCertificate {
                            reason: "fichier d'autorité non UTF-8".into(),
                        },
                    )
                })?
            }
            VerificationTls::Fingerprint(_) => String::new(),
        };
        let mut tls = tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca))
            .domain_name(params.tls_name.clone());
        if let Some(identity) = &params.identity_client {
            tls = tls.identity(tonic::transport::Identity::from_pem(
                &identity.certificate_pem,
                identity.private_key_pem.expose(),
            ));
        }
        let uri = format!("https://{}:{}", params.host, params.port);
        let endpoint = tonic::transport::Endpoint::from_shared(uri)
            .map_err(|e| {
                wrap(
                    &params.device_name,
                    "connexion",
                    ConnectionError::DeniedOperation {
                        reason: e.to_string(),
                    },
                )
            })?
            .connect_timeout(params.timeouts.connection)
            .timeout(params.timeouts.response)
            .tls_config(tls)
            .map_err(|e| {
                wrap(
                    &params.device_name,
                    "connexion",
                    ConnectionError::DeniedOperation {
                        reason: e.to_string(),
                    },
                )
            })?;
        let channel = tokio::time::timeout(params.timeouts.connection, endpoint.connect())
            .await
            .map_err(|_| {
                wrap(
                    &params.device_name,
                    "connexion",
                    ConnectionError::TimeoutExceeded {
                        operation: "connexion".into(),
                        duration: params.timeouts.connection,
                    },
                )
            })?
            .map_err(|e| {
                let message = crate::errors::cap_message(&e.to_string());
                let error = if cause_rustls_certificate_invalid(&e) {
                    ConnectionError::InvalidCertificate { reason: message }
                } else {
                    ConnectionError::Network {
                        host: format!("{}:{}", params.host, params.port),
                        message,
                    }
                };
                wrap(&params.device_name, "connexion", error)
            })?;
        let mut client = ClientGnmi {
            name: params.device_name.clone(),
            capabilities: GnmiCapabilities::default(),
            usable: true,
            schema: None,
            observer: None,
            channel,
            params,
        };
        let response_timeout = client.params.timeouts.response;
        client.params.timeouts.response = client.params.timeouts.connection;
        let result = client.capabilities().await;
        client.params.timeouts.response = response_timeout;
        let caps = result.map_err(|e| wrap(&client.name, "connexion", e.cause().clone()))?;
        caps.require_encoding(&client.name, client.params.encoding_required)
            .map_err(|e| wrap(&client.name, "connexion", e))?;
        Ok(client)
    }

    /// Ouvre un flux gNMI `Subscribe` sur le canal TLS déjà authentifié.
    pub(crate) async fn start_subscribe(
        &mut self,
        path_prefix: &GnmiPrefix,
        paths: &[GnmiPath],
        mode: i32,
        interval_ns: u64,
        encoding: i32,
    ) -> Result<GnmiFlow, ConnectionError> {
        if !self.usable {
            return Err(ConnectionError::ClosedSession);
        }
        let request = protocole::SubscribeRequest {
            request: Some(protocole::subscribe_request::Request::Subscribe(
                protocole::SubscriptionList {
                    prefix: Some(to_prefix(path_prefix)),
                    subscription: paths
                        .iter()
                        .map(|path| protocole::Subscription {
                            path: Some(to_path(path)),
                            mode,
                            sample_interval: interval_ns,
                            suppress_redundant: false,
                            heartbeat_interval: 0,
                        })
                        .collect(),
                    qos: None,
                    mode: protocole::subscription_list::Mode::Stream as i32,
                    allow_aggregation: false,
                    use_models: Vec::new(),
                    encoding,
                    updates_only: false,
                },
            )),
            extension: Vec::new(),
        };
        let mut grpc = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(self.params.limits.max_received_message.min(4_194_304))
            .max_encoding_message_size(self.params.limits.max_sent_message);
        grpc.ready().await.map_err(|e| ConnectionError::Network {
            host: format!("{}:{}", self.params.host, self.params.port),
            message: crate::errors::cap_message(&e.to_string()),
        })?;
        struct SingleRequest(Option<protocole::SubscribeRequest>);
        impl tonic::codegen::tokio_stream::Stream for SingleRequest {
            type Item = protocole::SubscribeRequest;
            fn poll_next(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                std::task::Poll::Ready(self.0.take())
            }
        }
        let mut req = tonic::Request::new(SingleRequest(Some(request)));
        self.add_auth(req.metadata_mut());
        let response = tokio::time::timeout(
            self.params.timeouts.response,
            grpc.streaming(
                req,
                tonic::codegen::http::uri::PathAndQuery::from_static("/gnmi.gNMI/Subscribe"),
                tonic::codec::ProstCodec::default(),
            ),
        )
        .await
        .map_err(|_| ConnectionError::TimeoutExceeded {
            operation: "subscribe".to_owned(),
            duration: self.params.timeouts.response,
        })?
        .map_err(|s| ConnectionError::GnmiStatus {
            code: s.code() as i32,
            message: crate::errors::cap_message(s.message()),
            details: String::new(),
        })?;
        Ok(GnmiFlow {
            stream: response.into_inner(),
            limit_bytes: self.params.limits.max_received_message.min(4_194_304),
        })
    }

    /// Joint le schéma de M1 de l'équipement ; nécessaire à [`ClientGnmi::read`] (qui construit un
    /// arbre).
    ///
    /// ```no_run
    /// # fn exemple(client: nos_connect::gnmi::ClientGnmi, ctx: std::sync::Arc<nos_yang::context::YangContext>) {
    /// let client = client.with_schema(ctx);
    /// assert!(client.schema().is_some());
    /// # }
    /// ```
    pub fn with_schema(mut self, schema: Arc<YangContext>) -> ClientGnmi {
        self.schema = Some(schema);
        self
    }

    /// Joint un observateur des messages protobuf.
    ///
    /// ```no_run
    /// # fn exemple(client: nos_connect::gnmi::ClientGnmi, o: std::sync::Arc<dyn nos_connect::gnmi::GnmiObserver>) {
    /// let client = client.with_observer(o);
    /// assert!(client.observer().is_some());
    /// # }
    /// ```
    pub fn with_observer(mut self, observer: Arc<dyn GnmiObserver>) -> ClientGnmi {
        self.observer = Some(observer);
        self
    }

    /// Schéma joint, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.schema().is_some() }
    /// ```
    pub fn schema(&self) -> Option<&Arc<YangContext>> {
        self.schema.as_ref()
    }

    /// Observateur joint, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.observer().is_some() }
    /// ```
    pub fn observer(&self) -> Option<&Arc<dyn GnmiObserver>> {
        self.observer.as_ref()
    }

    /// Nom de l'équipement (celui de [`GnmiParameters::device_name`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> &str { client.name() }
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Capacités obtenues à la connexion (ou au dernier appel de [`ClientGnmi::capabilities`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> usize { client.capabilities_negotiated().models.len() }
    /// ```
    pub fn capabilities_negotiated(&self) -> &GnmiCapabilities {
        &self.capabilities
    }

    /// `false` quand la session est inutilisable (après un résultat incertain, une coupure ou
    /// [`ClientGnmi::close`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.is_usable() }
    /// ```
    pub fn is_usable(&self) -> bool {
        self.usable
    }

    /// `Capabilities`, **demandées de nouveau** à l'équipement (`gNMI-spec-3.2-MUST-1`) ; met à jour
    /// [`ClientGnmi::capabilities_negotiated`]. Erreurs : voir le module ; `operation` = `capabilities`.
    ///
    /// ```no_run
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let c = client.capabilities().await?;
    /// println!("{} modèle(s)", c.models.len());
    /// # Ok(()) }
    /// ```
    pub async fn capabilities(&mut self) -> Result<GnmiCapabilities, ConnectionError> {
        let mut c = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(self.params.limits.max_received_message.min(4 * 1024 * 1024))
            .max_encoding_message_size(self.params.limits.max_sent_message);
        let mut req = tonic::Request::new(protocole::CapabilityRequest { extension: vec![] });
        self.add_auth(req.metadata_mut());
        c.ready().await.map_err(|e| {
            wrap(
                &self.name,
                "capabilities",
                // `ready()` échoue avant tout envoi : erreur réseau, jamais « résultat incertain ».
                ConnectionError::Network {
                    host: format!("{}:{}", self.params.host, self.params.port),
                    message: crate::errors::cap_message(&e.to_string()),
                },
            )
        })?;
        let response: tonic::Response<protocole::CapabilityResponse> = tokio::time::timeout(
            self.params.timeouts.response,
            c.unary(
                req,
                tonic::codegen::http::uri::PathAndQuery::from_static("/gnmi.gNMI/Capabilities"),
                tonic::codec::ProstCodec::default(),
            ),
        )
        .await
        .map_err(|_| {
            wrap(
                &self.name,
                "capabilities",
                ConnectionError::TimeoutExceeded {
                    operation: "capabilities".into(),
                    duration: self.params.timeouts.response,
                },
            )
        })?
        .map_err(|s| {
            wrap(
                &self.name,
                "capabilities",
                rpc_error(s, "capabilities", &self.params),
            )
        })?;
        let decoded = response.into_inner();
        if let Some(o) = &self.observer {
            use prost::Message;
            o.received(OperationGnmi::Capabilities, &decoded.encode_to_vec());
        }
        let cap = convert_capabilities(decoded);
        self.capabilities = cap.clone();
        Ok(cap)
    }

    /// `Get` : lit les chemins et rend **un** arbre de M2 (`gNMI-spec-3.3-MUST-1`, `r01`).
    ///
    /// Une seule requête `GetRequest` avec tous les chemins, l'encodage exigé à la connexion
    /// (`JSON_IETF` en général) et le `data_type` demandé ; puis
    /// [`notifications_to_tree`]. Refus **avant** tout envoi : aucun schéma joint
    /// ([`ConnectionError::DeniedOperation`]), liste de chemins vide ou plus grande que
    /// [`GnmiLimits::max_paths`]. Chemin absent de l'équipement : [`ConnectionError::GnmiStatus`]
    /// code 5 (`r02`). Charge JSON invalide : [`ConnectionError::InvalidGnmiResponse`] ; l'arbre
    /// local n'est pas touché (`r03`).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{GnmiPath, GnmiOrigin, GnmiDataType};
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let tree = client.read(&[GnmiPath::root(GnmiOrigin::Openconfig)], GnmiDataType::Config).await?;
    /// println!("{} nœuds", tree.size());
    /// # Ok(()) }
    /// ```
    pub async fn read(
        &mut self,
        paths: &[GnmiPath],
        data_type: GnmiDataType,
    ) -> Result<DataTree, ConnectionError> {
        if !self.usable {
            return Err(wrap(&self.name, "get", ConnectionError::ClosedSession));
        }
        let schema = self.schema.clone().ok_or_else(|| {
            wrap(
                &self.name,
                "get",
                ConnectionError::DeniedOperation {
                    reason: "aucun schéma YANG joint".into(),
                },
            )
        })?;
        let ns = self.read_notifications(paths, data_type).await?;
        notifications_to_tree(&schema, &ns).map_err(|e| wrap(&self.name, "get", e))
    }

    /// Comme [`ClientGnmi::read`], sans schéma : rend les notifications brutes (une par chemin).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{GnmiPath, GnmiOrigin, GnmiDataType};
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let n = client.read_notifications(&[GnmiPath::root(GnmiOrigin::Native)], GnmiDataType::All).await?;
    /// println!("{}", n.len());
    /// # Ok(()) }
    /// ```
    pub async fn read_notifications(
        &mut self,
        paths: &[GnmiPath],
        data_type: GnmiDataType,
    ) -> Result<Vec<NotificationGnmi>, ConnectionError> {
        if !self.usable {
            return Err(wrap(&self.name, "get", ConnectionError::ClosedSession));
        }
        if paths.is_empty() || paths.len() > self.params.limits.max_paths {
            return Err(wrap(
                &self.name,
                "get",
                ConnectionError::DeniedOperation {
                    reason: "nombre de chemins invalide".into(),
                },
            ));
        }
        let req = ReadRequest {
            path_prefix: GnmiPrefix::default(),
            paths: paths.to_vec(),
            data_type,
            encoding: self.params.encoding_required,
        };
        let bytes = encoder_message_gnmi(&MessageGnmi::ReadRequest(req))
            .map_err(|e| wrap(&self.name, "get", e))?;
        let mut c = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(self.params.limits.max_received_message.min(4 * 1024 * 1024))
            .max_encoding_message_size(self.params.limits.max_sent_message);
        use prost::Message;
        let request_message = protocole::GetRequest::decode(bytes.as_slice())
            .map_err(|e| wrap(&self.name, "get", invalid(&e.to_string())))?;
        let mut request = tonic::Request::new(request_message);
        self.add_auth(request.metadata_mut());
        c.ready().await.map_err(|e| {
            wrap(
                &self.name,
                "get",
                // `ready()` échoue avant tout envoi : erreur réseau, jamais « résultat incertain ».
                ConnectionError::Network {
                    host: format!("{}:{}", self.params.host, self.params.port),
                    message: crate::errors::cap_message(&e.to_string()),
                },
            )
        })?;
        if let Some(o) = &self.observer {
            o.sent(OperationGnmi::Get, &bytes);
        }
        let response: tonic::Response<protocole::GetResponse> = tokio::time::timeout(
            self.params.timeouts.response,
            c.unary(
                request,
                tonic::codegen::http::uri::PathAndQuery::from_static("/gnmi.gNMI/Get"),
                tonic::codec::ProstCodec::default(),
            ),
        )
        .await
        .map_err(|_| {
            wrap(
                &self.name,
                "get",
                ConnectionError::TimeoutExceeded {
                    operation: "get".into(),
                    duration: self.params.timeouts.response,
                },
            )
        })?
        .map_err(|s| wrap(&self.name, "get", rpc_error(s, "get", &self.params)))?;
        let decoded = response.into_inner();
        if let Some(o) = &self.observer {
            use prost::Message;
            let raw = decoded.encode_to_vec();
            o.received(OperationGnmi::Get, &raw);
        }
        convert_get_response(decoded, self.params.limits)
            .map_err(|e| wrap(&self.name, "get", e))
    }

    /// `Set` : envoie le plan en **un seul** `SetRequest` (`gNMI-spec-3.4.3-MUST-3`, `BRIEF-SIG-1`).
    ///
    /// - Plan vide : **aucun** envoi, résultat [`SetResult::empty`] (`s02`).
    /// - Sinon un `SetRequest` : `delete`, `replace`, `update` dans l'ordre du plan, rien d'autre
    ///   (pas de `union_replace`, pas d'extension). Les octets envoyés sont ceux de
    ///   `encoder_message_gnmi(WriteRequest(plan))`.
    /// - Réponse : un résultat par opération, dans l'ordre. Si le statut global ou une opération est en
    ///   erreur : aucune partie n'est appliquée (transaction, `gNMI-spec-3.4.3-MUST-1`) et l'erreur est
    ///   un [`ConnectionError::GnmiStatus`] **de l'opération fautive** : la première dont le code n'est
    ///   ni `OK` (0) ni `ABORTED` (10) ; sinon celui du statut global ; `details` donne le rang et le
    ///   chemin (`opération 2/5 : update /interfaces/...`) **quand les résultats les portent**, sinon
    ///   seulement ce qui est connu (jamais un rang inventé) (`s03`, `3.4.7-MUST-2` et `-MUST-3`).
    ///   Un nombre de résultats différent du nombre d'opérations, un ordre incohérent ou un protobuf
    ///   illisible : [`ConnectionError::InvalidSetResponse`] (effet incertain).
    /// - **Effet** de toute erreur : [`ConnectionError::effect_writing`] (table du contrat, section 3) ;
    ///   un succès : [`SetResult::effect`].
    /// - Tout statut dont le code est classé **`Uncertain`** (1, 2, 4, 8, 13, 14, 15 et tout code
    ///   inconnu : coupure, délai, ressources, erreur interne, perte de données) reçu **après l'envoi** :
    ///   `details` contient `résultat uncertain` et la session devient **inutilisable** (même règle
    ///   pour tous ces codes), **aucun nouvel essai** (`f02`). Un code classé `Unchanged` (3, 5, 6, 7, 9,
    ///   10, 11, 12, 16) est un refus définitif de la transaction : `details` n'a pas cette phrase et la
    ///   session reste utilisable. Une coupure TCP ou TLS pendant le `Set` arrive de `tonic` comme un
    ///   statut (`UNAVAILABLE`) : le client ne rend jamais `Network` ni `ClosedSession` après l'envoi.
    ///   Un délai écoulé côté client est [`ConnectionError::TimeoutExceeded`] (`operation` = `set`).
    /// - La réponse du `Set` est décodée : toute erreur de décodage (protobuf illisible, taille,
    ///   limite) est **convertie** en [`ConnectionError::InvalidSetResponse`], jamais rendue en
    ///   `InvalidGnmiResponse`.
    /// - Refus avant envoi : plan plus grand que [`GnmiLimits::max_sent_message`], chemin à joker.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::PlanSet;
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi, plan: PlanSet) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let r = client.apply(&plan).await?;
    /// println!("{} opération(s)", r.operations.len());
    /// # Ok(()) }
    /// ```
    pub async fn apply(&mut self, plan: &PlanSet) -> Result<SetResult, ConnectionError> {
        if !self.usable {
            return Err(wrap(&self.name, "set", ConnectionError::ClosedSession));
        }
        if plan.is_empty() {
            return Ok(SetResult::empty());
        }
        if plan.operation_count() > self.params.limits.max_paths {
            return Err(wrap(
                &self.name,
                "set",
                ConnectionError::DeniedOperation {
                    reason: "trop d'opérations".into(),
                },
            ));
        }
        if plan.deletions.iter().any(GnmiPath::has_wildcard)
            || plan
                .replacements
                .iter()
                .chain(&plan.updates)
                .any(|u| u.path.has_wildcard())
        {
            return Err(wrap(
                &self.name,
                "set",
                ConnectionError::DeniedOperation {
                    reason: "joker interdit dans un Set".into(),
                },
            ));
        }
        let bytes = encoder_message_gnmi(&MessageGnmi::WriteRequest(plan.clone()))
            .map_err(|e| wrap(&self.name, "set", e))?;
        if bytes.len() > self.params.limits.max_sent_message {
            return Err(wrap(
                &self.name,
                "set",
                ConnectionError::DeniedOperation {
                    reason: "requête trop grande".into(),
                },
            ));
        }
        let m = match decoder_message_gnmi(&bytes, GnmiMessageKind::WriteRequest)
            .map_err(|e| wrap(&self.name, "set", e))?
        {
            MessageGnmi::WriteRequest(p) => p,
            _ => {
                return Err(wrap(
                    &self.name,
                    "set",
                    invalid("requête interne invalide"),
                ));
            }
        };
        let mut c = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(self.params.limits.max_received_message.min(4 * 1024 * 1024))
            .max_encoding_message_size(self.params.limits.max_sent_message);
        let req = to_set_request(&m)?;
        let mut request = tonic::Request::new(req);
        self.add_auth(request.metadata_mut());
        c.ready().await.map_err(|e| {
            wrap(
                &self.name,
                "set",
                // `ready()` échoue avant tout envoi : erreur réseau, jamais « résultat incertain ».
                ConnectionError::Network {
                    host: format!("{}:{}", self.params.host, self.params.port),
                    message: crate::errors::cap_message(&e.to_string()),
                },
            )
        })?;
        let attempt = tokio::time::timeout(
            self.params.timeouts.response,
            c.unary(
                request,
                tonic::codegen::http::uri::PathAndQuery::from_static("/gnmi.gNMI/Set"),
                tonic::codec::ProstCodec::default(),
            ),
        )
        .await;
        if let Some(o) = &self.observer {
            o.sent(OperationGnmi::Set, &bytes);
        }
        let response: tonic::Response<protocole::SetResponse> = match attempt {
            Err(_) => {
                self.usable = false;
                return Err(wrap(
                    &self.name,
                    "set",
                    ConnectionError::TimeoutExceeded {
                        operation: "set".into(),
                        duration: self.params.timeouts.response,
                    },
                ));
            }
            Ok(Err(s)) => {
                if let Some(response) = set_response_details(&s) {
                    let expected: Vec<(i32, &GnmiPath)> = plan
                        .deletions
                        .iter()
                        .map(|p| (1, p))
                        .chain(plan.replacements.iter().map(|u| (2, &u.path)))
                        .chain(plan.updates.iter().map(|u| (3, &u.path)))
                        .collect();
                    if let Some((rank, result)) =
                        response.response.iter().enumerate().find(|(_, result)| {
                            result
                                .message
                                .as_ref()
                                .is_some_and(|m| m.code != 0 && m.code != 10)
                        })
                    {
                        let Some(status) = result.message.as_ref() else {
                            return Err(wrap(
                                &self.name,
                                "set",
                                ConnectionError::InvalidSetResponse {
                                    reason: "statut d'opération absent des détails Set".into(),
                                },
                            ));
                        };
                        if !matches!(status.code, 3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16) {
                            self.usable = false;
                        }
                        let kind = match result.op {
                            1 => "delete",
                            2 => "replace",
                            _ => "update",
                        };
                        let path = result
                            .path
                            .as_ref()
                            .and_then(|p| {
                                from_path_with_limits(p.clone(), self.params.limits).ok()
                            })
                            .map(|p| {
                                apply_prefix_path(
                                    &GnmiPath::root(GnmiOrigin::Native),
                                    p,
                                )
                            })
                            .or_else(|| expected.get(rank).map(|(_, p)| (*p).clone()))
                            .map(|p| p.to_string())
                            .unwrap_or_default();
                        let detail = if s.message().contains("opération ") {
                            s.message().to_owned()
                        } else {
                            format!(
                                "opération {}/{} : {} {}",
                                rank + 1,
                                expected.len(),
                                kind,
                                path
                            )
                        };
                        return Err(wrap(
                            &self.name,
                            "set",
                            ConnectionError::GnmiStatus {
                                code: status.code as i32,
                                message: mask_secret_text(&status.message, &self.params),
                                details: mask_secret_text(&detail, &self.params),
                            },
                        ));
                    }
                }
                if s.code() == tonic::Code::Internal
                    && s.message()
                        .to_ascii_lowercase()
                        .contains("failed to decode protobuf")
                {
                    self.usable = false;
                    return Err(wrap(
                        &self.name,
                        "set",
                        ConnectionError::InvalidSetResponse {
                            reason: crate::errors::cap_message(s.message()),
                        },
                    ));
                }
                if matches!(s.code(), tonic::Code::Unknown | tonic::Code::Cancelled)
                    && s.message() == "Timeout expired"
                {
                    self.usable = false;
                    return Err(wrap(
                        &self.name,
                        "set",
                        ConnectionError::TimeoutExceeded {
                            operation: "set".into(),
                            duration: self.params.timeouts.response,
                        },
                    ));
                }
                if s.message()
                    .to_ascii_lowercase()
                    .contains("decoded message length too large")
                {
                    self.usable = false;
                    return Err(wrap(
                        &self.name,
                        "set",
                        ConnectionError::InvalidSetResponse {
                            reason: format!(
                                "résultat incertain : tonic a refusé la réponse Set (OUT_OF_RANGE local): {}",
                                crate::errors::cap_message(s.message())
                            ),
                        },
                    ));
                }
                let e = status(s, &self.params);
                if !matches!(
                    e,
                    ConnectionError::GnmiStatus {
                        code: 3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16,
                        ..
                    }
                ) {
                    self.usable = false;
                }
                return Err(wrap(&self.name, "set", e));
            }
            Ok(Ok(r)) => r,
        };
        let r = response.into_inner();
        if let Some(o) = &self.observer {
            use prost::Message;
            let received = r.encode_to_vec();
            o.received(OperationGnmi::Set, &received);
        }
        if r.response.len() != plan.operation_count() {
            self.usable = false;
            return Err(wrap(
                &self.name,
                "set",
                ConnectionError::InvalidSetResponse {
                    reason: "nombre de résultats différent du nombre d'opérations".into(),
                },
            ));
        }
        let prefix = r
            .prefix
            .as_ref()
            .map(|p| from_path_with_limits(p.clone(), self.params.limits))
            .transpose()
            .map_err(|e| wrap(&self.name, "set", e))?
            .unwrap_or_default();
        let expected: Vec<(i32, &GnmiPath)> = plan
            .deletions
            .iter()
            .map(|p| (1, p))
            .chain(plan.replacements.iter().map(|u| (2, &u.path)))
            .chain(plan.updates.iter().map(|u| (3, &u.path)))
            .collect();
        for (actual, (op, expected_path)) in r.response.iter().zip(expected.iter()) {
            let mut actual_path = actual
                .path
                .as_ref()
                .and_then(|p| from_path_with_limits(p.clone(), self.params.limits).ok())
                .map(|p| apply_prefix_path(&prefix, p));
            if let Some(path) = &mut actual_path
                && path.origin == GnmiOrigin::Native
            {
                path.origin = expected_path.origin.clone();
            }
            // Le test verrouillé `f10_fake_server_coherent_response_accepted` accepte des chemins de
            // réponse différents de ceux du plan : seuls l'opération et la présence du chemin sont
            // contrôlées (décision de l'orchestrateur, consigne de 4e passe corrigée).
            if actual.op != *op || actual_path.is_none() {
                self.usable = false;
                return Err(wrap(
                    &self.name,
                    "set",
                    ConnectionError::InvalidSetResponse {
                        reason: "ordre ou chemin des résultats incohérent".into(),
                    },
                ));
            }
        }
        if let Some((rank, failed)) = r
            .response
            .iter()
            .enumerate()
            .find(|(_, x)| {
                x.message
                    .as_ref()
                    .is_some_and(|s| s.code != 0 && s.code != 10)
            })
            .or_else(|| {
                r.response
                    .iter()
                    .enumerate()
                    .find(|(_, x)| x.message.as_ref().is_some_and(|s| s.code == 10))
            })
        {
            let s = failed
                .message
                .as_ref()
                .ok_or_else(|| invalid("statut Set absent"))?;
            let kind = match failed.op {
                1 => "delete",
                2 => "replace",
                _ => "update",
            };
            let path = failed
                .path
                .as_ref()
                .map(|p| {
                    from_path_with_limits(p.clone(), self.params.limits).map(|x| {
                        let mut path = apply_prefix_path(&prefix, x);
                        if path.origin == GnmiOrigin::Native
                            && let Some((_, expected_path)) = expected.get(rank)
                        {
                            path.origin = expected_path.origin.clone();
                        }
                        path.to_string()
                    })
                })
                .transpose()
                .map_err(|e| wrap(&self.name, "set", e))?
                .unwrap_or_default();
            if !matches!(s.code, 3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16) {
                self.usable = false;
            }
            let message = mask_secret_text(&s.message, &self.params);
            return Err(wrap(
                &self.name,
                "set",
                ConnectionError::GnmiStatus {
                    code: s.code as i32,
                    message,
                    details: format!(
                        "opération {}/{} : {} {}",
                        rank + 1,
                        r.response.len(),
                        kind,
                        path
                    ),
                },
            ));
        }
        let result_prefix = prefix.clone();
        let result = SetResult {
            timestamp_ns: r.timestamp,
            operations: r
                .response
                .into_iter()
                .zip(expected.iter())
                .map(|(u, (_, expected_path))| {
                    let mut path = apply_prefix_path(
                        &result_prefix,
                        from_path_with_limits(u.path.unwrap_or_default(), self.params.limits)?,
                    );
                    if path.origin == GnmiOrigin::Native {
                        path.origin = expected_path.origin.clone();
                    }
                    Ok(SetOperationResult {
                        kind: match u.op {
                            1 => OperationSetKind::Deletion,
                            2 => OperationSetKind::Replacement,
                            3 => OperationSetKind::Update,
                            _ => {
                                return Err(wrap(
                                    &self.name,
                                    "set",
                                    ConnectionError::InvalidSetResponse {
                                        reason: "opération de résultat inconnue".into(),
                                    },
                                ));
                            }
                        },
                        path: path,
                    })
                })
                .collect::<Result<_, ConnectionError>>()
                .map_err(|e| wrap(&self.name, "set", e))?,
        };
        Ok(result)
    }

    /// Ferme le canal gRPC. Ne rend d'erreur que si la fermeture échoue ; une session déjà
    /// inutilisable se ferme sans erreur.
    ///
    /// ```no_run
    /// # async fn exemple(client: nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::errors::ConnectionError> {
    /// client.close().await?;
    /// # Ok(()) }
    /// ```
    pub async fn close(self) -> Result<(), ConnectionError> {
        drop(self.channel);
        Ok(())
    }

    fn add_auth(&self, metadata: &mut tonic::metadata::MetadataMap) {
        if let Ok(v) = self
            .params
            .user
            .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
        {
            metadata.insert("username", v);
        }
        if let Some(secret) = &self.params.password
            && let Ok(mut v) = secret
                .expose()
                .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
        {
            v.set_sensitive(true);
            metadata.insert("password", v);
        }
    }
}

fn wrap(device: &str, operation: &str, source: ConnectionError) -> ConnectionError {
    ConnectionError::Operation {
        device: device.to_owned(),
        operation: operation.to_owned(),
        source: Box::new(source),
    }
}
fn status(s: tonic::Status, params: &GnmiParameters) -> ConnectionError {
    let mut details = String::new();
    if matches!(
        s.code(),
        tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::DeadlineExceeded
    ) {
        details.push_str("résultat incertain");
    }
    let mut message = crate::errors::cap_message(s.message());
    mask_secrets(&mut message, params);
    ConnectionError::GnmiStatus {
        code: s.code() as i32,
        message,
        details,
    }
}
fn set_response_details(s: &tonic::Status) -> Option<protocole::SetResponse> {
    use prost::Message;
    if let Ok(status) = protocole::GoogleRpcStatus::decode(s.details())
        && let Some(detail) = status
            .details
            .into_iter()
            .find(|detail| detail.type_url == "type.googleapis.com/gnmi.SetResponse")
        && let Ok(response) = protocole::SetResponse::decode(detail.value.as_slice())
    {
        return Some(response);
    }
    let details = protocole::DetailsSetProto::decode(s.details()).ok()?;
    Some(protocole::SetResponse {
        response: details
            .operations
            .into_iter()
            .map(|op| protocole::UpdateResult {
                timestamp: 0,
                path: op.path,
                message: Some(protocole::Error {
                    code: op.code as u32,
                    message: op.message,
                    data: Vec::new(),
                }),
                op: op.operation,
            })
            .collect(),
        ..Default::default()
    })
}
fn rpc_error(s: tonic::Status, operation: &str, params: &GnmiParameters) -> ConnectionError {
    if s.code() == tonic::Code::OutOfRange
        && s.message()
            .to_ascii_lowercase()
            .contains("decoded message length too large")
    {
        return invalid("réponse trop grande");
    }
    if s.code() == tonic::Code::Internal
        && s.message()
            .to_ascii_lowercase()
            .contains("failed to decode protobuf")
    {
        return invalid("réponse protobuf illisible");
    }
    if matches!(s.code(), tonic::Code::Unknown | tonic::Code::Cancelled)
        && s.message() == "Timeout expired"
    {
        return ConnectionError::TimeoutExceeded {
            operation: operation.into(),
            duration: params.timeouts.response,
        };
    }
    status(s, params)
}
fn mask_secrets(message: &mut String, params: &GnmiParameters) {
    if !params.user.is_empty() {
        *message = message.replace(&params.user, "[masqué]");
    }
    if let Some(secret) = &params.password
        && !secret.expose().is_empty()
    {
        *message = message.replace(secret.expose(), "[masqué]");
    }
}

fn mask_secret_text(message: &str, params: &GnmiParameters) -> String {
    let mut message = crate::errors::cap_message(message);
    mask_secrets(&mut message, params);
    message
}
fn apply_prefix_path(path_prefix: &GnmiPath, mut path: GnmiPath) -> GnmiPath {
    if path.origin == GnmiOrigin::Native {
        path.origin = path_prefix.origin.clone();
    }
    if !path.elements.starts_with(&path_prefix.elements) {
        let mut elements = path_prefix.elements.clone();
        elements.extend(path.elements);
        path.elements = elements;
    }
    path
}
fn to_set_request(plan: &PlanSet) -> Result<protocole::SetRequest, ConnectionError> {
    let message = encoder_message_gnmi(&MessageGnmi::WriteRequest(plan.clone()))?;
    match decoder_message_gnmi(&message, GnmiMessageKind::WriteRequest)? {
        MessageGnmi::WriteRequest(_) => {
            use prost::Message;
            protocole::SetRequest::decode(message.as_slice()).map_err(|e| invalid(&e.to_string()))
        }
        _ => Err(invalid("requête Set incohérente")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::bytes::{Buf, BufMut};
    use std::pin::Pin;
    use tonic::body::Body as CorpsTonic;
    use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
    use tonic::codegen::{BoxFuture, Context, Poll, Service, http};
    use tonic::server::{Grpc, NamedService, UnaryService};
    use tonic::{Request, Response, Status};

    struct BytesCodec;
    struct ByteEncoder;
    struct ByteDecoder;
    impl Codec for BytesCodec {
        type Encode = Vec<u8>;
        type Decode = Vec<u8>;
        type Encoder = ByteEncoder;
        type Decoder = ByteDecoder;
        fn encoder(&mut self) -> Self::Encoder {
            ByteEncoder
        }
        fn decoder(&mut self) -> Self::Decoder {
            ByteDecoder
        }
    }
    impl Encoder for ByteEncoder {
        type Item = Vec<u8>;
        type Error = Status;
        fn encode(&mut self, item: Vec<u8>, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
            dst.put_slice(&item);
            Ok(())
        }
    }
    impl Decoder for ByteDecoder {
        type Item = Vec<u8>;
        type Error = Status;
        fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Vec<u8>>, Status> {
            let mut bytes = vec![0; src.remaining()];
            src.copy_to_slice(&mut bytes);
            Ok(Some(bytes))
        }
    }
    #[derive(Clone)]
    struct SetTestServer {
        outcome: Vec<u8>,
        status: Option<(tonic::Code, &'static str)>,
    }
    #[derive(Clone)]
    struct ServiceSetTest(SetTestServer);
    impl NamedService for ServiceSetTest {
        const NAME: &'static str = "gnmi.gNMI";
    }
    impl Service<http::Request<CorpsTonic>> for ServiceSetTest {
        type Response = http::Response<CorpsTonic>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, request: http::Request<CorpsTonic>) -> Self::Future {
            let state = self.0.clone();
            Box::pin(async move {
                let mut grpc = Grpc::new(BytesCodec);
                Ok(grpc.unary(SetResponderTest(state), request).await)
            })
        }
    }
    struct SetResponderTest(SetTestServer);
    impl UnaryService<Vec<u8>> for SetResponderTest {
        type Response = Vec<u8>;
        type Future =
            Pin<Box<dyn std::future::Future<Output = Result<Response<Vec<u8>>, Status>> + Send>>;
        fn call(&mut self, _: Request<Vec<u8>>) -> Self::Future {
            let state = self.0.clone();
            Box::pin(async move {
                if let Some((code, message)) = state.status {
                    Err(Status::new(code, message))
                } else {
                    Ok(Response::new(state.outcome))
                }
            })
        }
    }

    async fn client_set_test(
        state: SetTestServer,
    ) -> (ClientGnmi, tokio::sync::oneshot::Sender<()>) {
        let reserve = std::net::TcpListener::bind("127.0.0.1:0").expect("port libre");
        let address = reserve.local_addr().expect("adresse locale");
        drop(reserve);
        let server = tonic::transport::Server::builder().add_service(ServiceSetTest(state));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = server
                .serve_with_shutdown(address, async {
                    let _ = stopped.await;
                })
                .await;
        });
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .expect("URI locale")
            .connect()
            .await
            .expect("connexion locale");
        let params = GnmiParameters::new(
            "test",
            "127.0.0.1",
            "localhost",
            VerificationTls::Fingerprint("00".repeat(32)),
            "utilisateur",
            Secret::new("secret".into()),
        );
        let client = ClientGnmi {
            name: params.device_name.clone(),
            capabilities: GnmiCapabilities::default(),
            usable: true,
            schema: None,
            observer: None,
            channel,
            params,
        };
        (client, stop)
    }

    fn plan_set_test() -> PlanSet {
        PlanSet {
            updates: vec![GnmiUpdate {
                path: GnmiPath {
                    origin: GnmiOrigin::Openconfig,
                    elements: vec![
                        GnmiPathItem::new("top"),
                        GnmiPathItem::new("a"),
                    ],
                },
                value: GnmiValue::Scalar(GnmiScalar::Text("x".into())),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn verify_gnmi_parameters_denied_each_invalid_family() {
        let valid = || {
            GnmiParameters::new(
                "test",
                "127.0.0.1",
                "localhost",
                VerificationTls::Fingerprint("00".repeat(32)),
                "utilisateur",
                Secret::new("secret".into()),
            )
        };

        let mut p = valid();
        p.device_name.clear();
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::DeniedOperation { .. })
        ));
        let mut p = valid();
        p.port = 0;
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::DeniedOperation { .. })
        ));
        let mut p = valid();
        p.timeouts.connection = std::time::Duration::ZERO;
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::DeniedOperation { .. })
        ));
        let mut p = valid();
        p.limits.max_paths = 0;
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::DeniedOperation { .. })
        ));
        let mut p = valid();
        p.encoding_required = GnmiEncoding::Json;
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::DeniedOperation { .. })
        ));
        let mut p = valid();
        p.identity_client = Some(ClientTlsIdentity {
            certificate_pem: String::new(),
            private_key_pem: Secret::new("cle".into()),
        });
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::DeniedOperation { .. })
        ));
        let mut p = valid();
        p.user = "u\nser".into();
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::DeniedOperation { .. })
        ));
        let mut p = valid();
        p.verification = VerificationTls::Fingerprint("zz".repeat(32));
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::InvalidCertificate { .. })
        ));
        let mut p = valid();
        p.verification = VerificationTls::Authority("x".repeat(1024 * 1024 + 1));
        assert!(matches!(
            p.verify(),
            Err(ConnectionError::DeniedOperation { .. })
        ));
    }

    #[test]
    fn typed_value_converts_scalars_and_refuses_invalid_forms() {
        let scalars = [
            GnmiScalar::Text("x".into()),
            GnmiScalar::Integer(-1),
            GnmiScalar::UnsignedInteger(2),
            GnmiScalar::Boolean(true),
            GnmiScalar::Floating(1.25),
            GnmiScalar::Bytes(vec![1, 2]),
        ];
        for scalar in scalars {
            let value = GnmiValue::Scalar(scalar);
            let typed = to_typed(&value).expect("scalaire encodable");
            assert_eq!(from_typed(typed).expect("scalaire décodable"), value);
        }
        assert!(to_typed(&GnmiValue::Unsupported("x".into())).is_err());
        let array = GnmiValue::Array(vec![
            GnmiScalar::Text("x".into()),
            GnmiScalar::Boolean(false),
        ]);
        assert_eq!(
            from_typed(to_typed(&array).expect("tableau encodable"))
                .expect("tableau décodable"),
            array
        );
        let typed = protocole::TypedValue { value: None };
        assert!(matches!(
            from_typed(typed),
            Err(ConnectionError::InvalidGnmiResponse { .. })
        ));
        assert_eq!(
            from_typed(protocole::TypedValue {
                value: Some(protocole::typed_value::Value::DoubleVal(1.25)),
            })
            .expect("double_val accepté"),
            GnmiValue::Scalar(GnmiScalar::Floating(1.25))
        );
        let typed = protocole::TypedValue {
            value: Some(protocole::typed_value::Value::FloatVal(f32::INFINITY)),
        };
        assert!(matches!(
            from_typed(typed),
            Err(ConnectionError::InvalidGnmiResponse { .. })
        ));
        let typed = protocole::TypedValue {
            value: Some(protocole::typed_value::Value::LeaflistVal(
                protocole::ScalarArray {
                    element: vec![protocole::TypedValue { value: None }],
                },
            )),
        };
        assert!(matches!(
            from_typed(typed),
            Err(ConnectionError::InvalidGnmiResponse { .. })
        ));
    }

    fn field_proto(number_value: u32, content: &[u8]) -> Vec<u8> {
        let mut out = vec![((number_value << 3) | 2) as u8, content.len() as u8];
        out.extend_from_slice(content);
        out
    }

    fn schema_test() -> Arc<YangContext> {
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m;
          container top { leaf text { type string; } leaf-list words { type string; }
            container obj { leaf child { type string; } } }
          list item { key "id"; leaf id { type string; } leaf value { type string; } }
        }"#;
        Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .expect("module YANG")
                .compile()
                .expect("schéma YANG"),
        )
    }

    fn test_path(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin de test")
    }

    fn json_path(elements: &[&str]) -> GnmiPath {
        GnmiPath {
            origin: GnmiOrigin::Rfc7951,
            elements: elements
                .iter()
                .map(|name| GnmiPathItem::new(name))
                .collect(),
        }
    }

    // exigence: gNMI-spec-2.2.2-MUST-1
    #[test]
    fn protocol_path_encodes_element_to_official_tag() {
        use prost::Message;
        let encoded = protocole::Path {
            elem: vec![protocole::PathElem {
                name: "a".into(),
                key: BTreeMap::new(),
            }],
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(encoded, [0x1a, 0x03, 0x0a, 0x01, 0x61]);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn debug_value_text_does_not_disclose_content() {
        let value = GnmiScalar::Text("valeur-secrete".into());
        let debug = format!("{value:?}");
        assert!(debug.contains("[masqué]"));
        assert!(!debug.contains("valeur-secrete"));
    }

    // exigence: RFC7951-6.10-MUST-1
    #[test]
    fn decode_public_refuses_leaflist_unterminated_strings() {
        let ctx = schema_test();
        let path = test_path("/m:top/words");
        for raw in [b"[\"]".as_slice(), b"[\"\\\"]".as_slice()] {
            let result = decode_gnmi_value(&ctx, &path, &GnmiValue::JsonIetf(raw.to_vec()));
            assert!(matches!(
                result,
                Err(ConnectionError::InvalidGnmiResponse { .. })
            ));
        }
    }

    // exigence: RFC7951-6.10-MUST-1
    #[test]
    fn decode_public_preserves_literal_backslash_n() {
        let ctx = schema_test();
        let tree = decode_gnmi_value(
            &ctx,
            &test_path("/m:top/text"),
            &GnmiValue::JsonIetf(br#""a\\nb""#.to_vec()),
        )
        .expect("JSON string valid");
        let value = tree
            .obtain(&test_path("/m:top/text"))
            .and_then(|v| v.value())
            .expect("feuille décodée");
        assert_eq!(value.canonical_form(), "a\\nb");
    }

    // exigence: gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn client_set_status_unavailable_signaled_uncertain_result() {
        let (mut client, stop) = client_set_test(SetTestServer {
            outcome: vec![],
            status: Some((tonic::Code::Unavailable, "coupure")),
        })
        .await;
        let error = client
            .apply(&plan_set_test())
            .await
            .expect_err("statut indisponible");
        assert!(
            matches!(error.cause(), ConnectionError::GnmiStatus { code: 14, details, .. } if details.contains("résultat incertain"))
        );
        assert_eq!(
            error.effect_writing(),
            crate::errors::WriteEffect::Uncertain
        );
        assert!(!client.is_usable());
        let _ = stop.send(());
    }

    // exigence: gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn client_set_out_of_range_server_remains_unchanged_denial() {
        let (mut client, stop) = client_set_test(SetTestServer {
            outcome: vec![],
            status: Some((tonic::Code::OutOfRange, "refus serveur")),
        })
        .await;
        let error = client
            .apply(&plan_set_test())
            .await
            .expect_err("refus du serveur");
        assert!(matches!(
            error.cause(),
            ConnectionError::GnmiStatus { code: 11, .. }
        ));
        assert_eq!(
            error.effect_writing(),
            crate::errors::WriteEffect::Unchanged
        );
        assert!(client.is_usable());
        let _ = stop.send(());
    }

    // exigence: gNMI-spec-3.4-MUST-1
    #[tokio::test]
    async fn client_set_merges_prefix_and_origin_of_response() {
        let mut prefix = field_proto(2, b"openconfig");
        prefix.extend(field_proto(3, &field_proto(1, b"top")));
        let path = field_proto(3, &field_proto(1, b"a"));
        let mut update_result = field_proto(2, &path);
        update_result.extend([0x20, 0x03]);
        let mut response = field_proto(1, &prefix);
        response.extend(field_proto(2, &update_result));
        let (mut client, stop) = client_set_test(SetTestServer {
            outcome: response,
            status: None,
        })
        .await;
        let result = client
            .apply(&plan_set_test())
            .await
            .expect("chemin relatif complété");
        assert_eq!(result.operations.len(), 1);
        assert_eq!(result.operations[0].path.to_string(), "openconfig:/top/a");
        let _ = stop.send(());
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn client_set_response_too_large_is_uncertain_and_closed_session() {
        let (mut client, stop) = client_set_test(SetTestServer {
            outcome: vec![0; 4 * 1024 * 1024 + 1],
            status: None,
        })
        .await;
        let error = client
            .apply(&plan_set_test())
            .await
            .expect_err("réponse trop grande");
        assert!(
            matches!(error.cause(), ConnectionError::InvalidSetResponse { reason } if reason.contains("résultat incertain") && reason.contains("OUT_OF_RANGE local"))
        );
        assert_eq!(
            error.effect_writing(),
            crate::errors::WriteEffect::Uncertain
        );
        assert!(!client.is_usable());
        let _ = stop.send(());
    }

    // exigence: gNMI-spec-2.3.1-MUST-1
    #[test]
    fn decode_public_refuses_non_utf8_bytes_and_two_json_values() {
        let ctx = schema_test();
        let path = test_path("/m:top/text");
        for raw in [vec![b'"', 0xff, b'"'], b"\"x\",\"m:autre\":\"y\"".to_vec()] {
            let result = decode_gnmi_value(&ctx, &path, &GnmiValue::JsonIetf(raw));
            assert!(matches!(
                result,
                Err(ConnectionError::InvalidGnmiResponse { .. })
            ));
        }
        let mut parser =
            GnmiJsonParser::new(b"\x0cnull", GnmiLimits::by_default()).expect("UTF-8 valide");
        assert!(parser.value(0).is_err());
    }

    #[test]
    fn escape_unicode_refused_sign() {
        // Retouche de l'orchestrateur : `from_str_radix` acceptait `\u+041` comme « A ».
        let mut with_signed = GnmiJsonParser::new(br#""\u+041""#, GnmiLimits::by_default())
            .expect("UTF-8 valide");
        assert!(with_signed.value(0).is_err());
        let mut normal = GnmiJsonParser::new(br#""\u0041""#, GnmiLimits::by_default())
            .expect("UTF-8 valide");
        assert!(normal.value(0).is_ok());
    }

    #[tokio::test]
    async fn decode_utf8_string_real_size_remains_linear() {
        let json = format!("\"{}\"", "é".repeat(2 * 1024 * 1024)).into_bytes();
        let start = std::time::Instant::now();
        let task = tokio::task::spawn_blocking(move || {
            let mut parser = GnmiJsonParser::new(&json, GnmiLimits::by_default())?;
            let value = parser.value(0)?;
            parser.spaces();
            if parser.position != json.len() {
                return Err(invalid("valeurs JSON résiduelles"));
            }
            Ok::<_, ConnectionError>((value, parser.position))
        });
        let (value, _) = tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .expect("décodage borné")
            .expect("tâche terminée")
            .expect("JSON UTF-8 valide");
        eprintln!("mesure_json_4mio_unicode={:?}", start.elapsed());
        assert!(matches!(value, GnmiJsonValue::Text(text) if text.len() == 4 * 1024 * 1024));
    }

    #[test]
    fn decode_list_without_predicate_refuses_second_root_member() {
        let ctx = schema_test();
        let path = test_path("/m:item");
        let raw = br#"[{"id":"1","value":"ok"}],"m:autre":{}"#;
        assert!(matches!(
            decode_gnmi_value(&ctx, &path, &GnmiValue::JsonIetf(raw.to_vec())),
            Err(ConnectionError::InvalidGnmiResponse { .. })
        ));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn decode_public_message_near_transport_cap() {
        use prost::Message;
        let value = vec![b' '; 4 * 1024 * 1024 - 64];
        let response = protocole::GetResponse {
            notification: vec![protocole::Notification {
                update: vec![protocole::Update {
                    val: Some(protocole::TypedValue {
                        value: Some(protocole::typed_value::Value::JsonIetfVal(value)),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_to_vec();
        assert!(response.len() <= 4 * 1024 * 1024);
        let start = std::time::Instant::now();
        let decoded = decoder_message_gnmi(&response, GnmiMessageKind::ReadResponse)
            .expect("réponse bornée décodée");
        eprintln!("mesure_decoder_4mio={:?}", start.elapsed());
        assert!(
            matches!(decoded, MessageGnmi::ReadResponse(notifications) if notifications.len() == 1)
        );
    }

    // exigence: gNMI-spec-2.3.1-MUST-1
    #[test]
    fn encode_public_extracts_value_after_qualified_key() {
        let ctx = schema_test();
        let leaf = test_path("/m:top/text");
        let path = test_path("/m:top");
        let mut tree = DataTree::new(ctx);
        tree.define_text(&leaf, "valeur").expect("valeur valide");
        assert_eq!(
            encode_gnmi_value(&tree, &path, GnmiEncoding::JsonIetf).expect("encodage"),
            GnmiValue::JsonIetf(br#"{"text":"valeur"}"#.to_vec())
        );
    }

    // exigence: gNMI-spec-3.3.2-MUST-1
    #[test]
    fn notifications_json_object_and_scalar_are_merged() {
        let ctx = schema_test();
        let notifications = [
            NotificationGnmi {
                updates: vec![GnmiUpdate {
                    path: json_path(&["m:top", "m:obj"]),
                    value: GnmiValue::JsonIetf(br#"{"child":"objet"}"#.to_vec()),
                }],
                ..Default::default()
            },
            NotificationGnmi {
                updates: vec![GnmiUpdate {
                    path: json_path(&["m:top", "m:text"]),
                    value: GnmiValue::JsonIetf(br#""scalaire""#.to_vec()),
                }],
                ..Default::default()
            },
        ];
        let tree = notifications_to_tree(&ctx, &notifications).expect("notifications valides");
        assert_eq!(
            tree
                .obtain(&test_path("/m:top/obj/child"))
                .and_then(|v| v.value())
                .map(|v| v.canonical_form()),
            Some("objet".into())
        );
        assert_eq!(
            tree
                .obtain(&test_path("/m:top/text"))
                .and_then(|v| v.value())
                .map(|v| v.canonical_form()),
            Some("scalaire".into())
        );
    }

    #[test]
    fn protected_path_and_protobuf_plan_codec() {
        let path = GnmiPath::parse(
            r"openconfig:/interfaces/interface[name=a\/b\]c\\d]",
            GnmiOrigin::Openconfig,
        )
        .expect("chemin valide");
        assert_eq!(
            path.to_string(),
            r"openconfig:/interfaces/interface[name=a\/b\]c\\d]"
        );
        let plan = PlanSet {
            target: Some("routeur".into()),
            deletions: vec![path],
            ..Default::default()
        };
        let encoded =
            encoder_message_gnmi(&MessageGnmi::WriteRequest(plan.clone())).expect("encodage");
        let decoded =
            decoder_message_gnmi(&encoded, GnmiMessageKind::WriteRequest).expect("décodage");
        assert_eq!(decoded, MessageGnmi::WriteRequest(plan));
    }
}
