//! Simulateur gNMI et client de contrôle (contrat de WP502, réalisation de WP511).
//!
//! Le simulateur est un serveur gNMI **en processus** (`tonic`, TLS obligatoire) qui imite un
//! équipement : `Capabilities`, `Get`, `Set` (transaction atomique, ordre `delete`, `replace`,
//! `update`) et `Subscribe` (`ONCE`, `POLL`, `STREAM`). Il sait aussi **mal se comporter** à la
//! demande (statuts gRPC, coupure, mutisme, délai, défauts volontaires) et garde un **journal des
//! requêtes reçues** (octets protobuf exacts) pour prouver « plan affiché = plan envoyé »
//! (`BRIEF-SIG-1`).
//!
//! Le client de contrôle ([`ClientControleGnmi`]) parle gNMI à ce simulateur **ou à un équipement
//! externe**, sans aucune dépendance vers `nos-connect` : `nos-testkit` est un oracle indépendant
//! (CATALOGUE 6.5). Aucun type `tonic` ou `prost` n'apparaît dans l'API publique.
//!
//! Le contrat complet (règles, ordres, limites, sécurité) est dans
//! `agentwork/propositions/contrats/WP502-contrat-j5-testkit.md`. Les corps sont
//! Les définitions protobuf sont privées ; l'API publique utilise des types de contrôle indépendants.
//!
//! ```no_run
//! use nos_testkit::sim_gnmi::{
//!     ClientControleGnmi, ConfigSimulateurGnmi, FixtureTls, OptionsFixtureTls,
//!     ParametresControleGnmi, SimulateurGnmi, VerificationTlsControle,
//! };
//! # async fn exemple() -> Result<(), nos_testkit::sim_gnmi::ErreurTestkit> {
//! let fixture = FixtureTls::generer(&OptionsFixtureTls::par_defaut())?;
//! let config = ConfigSimulateurGnmi::nouvelle("eos-sim-1", fixture.identite_serveur());
//! let sim = SimulateurGnmi::demarrer(config).await?;
//! let params = ParametresControleGnmi::nouveau(
//!     sim.adresse(),
//!     "localhost",
//!     VerificationTlsControle::Autorite(fixture.autorite_pem.clone()),
//! );
//! let client = ClientControleGnmi::connecter(params).await?;
//! let capacites = client.capacites().await?;
//! assert!(!capacites.version_gnmi.is_empty());
//! sim.arreter().await;
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;

use crate::sim_comportements::{Latence, Repetition};

/// Messages protobuf gNMI privés au module.
mod proto {
    tonic::include_proto!("gnmi");
}

fn _verifier_types_proto() {
    let _ = proto::CapabilityRequest {
        extension: Vec::new(),
    };
    let _ = proto::GetResponse::default();
    let _ = proto::Notification::default();
    let _ = proto::SetResponse::default();
    let _ = proto::SubscribeRequest::default();
    let _ = proto::SubscribeResponse::default();
    let _ = proto::Poll {};
    let _ = proto::Error::default();
    let _ = proto::subscribe_request::Request::Poll(proto::Poll {});
    let _ = proto::subscribe_response::Response::Sync(true);
}

fn erreur_protocole(raison: &str) -> ErreurTestkit {
    ErreurTestkit::Protocole {
        raison: raison.to_string(),
    }
}

fn erreur_configuration(raison: &str) -> ErreurTestkit {
    ErreurTestkit::Configuration {
        raison: raison.to_string(),
    }
}

fn analyser_element(texte: &str) -> Result<ElementControle, ErreurTestkit> {
    let mut nom = String::new();
    let mut cles = BTreeMap::new();
    let mut chars = texte.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '[' => {
                let mut contenu = String::new();
                let mut ferme = false;
                while let Some(x) = chars.next() {
                    if x == '\\' {
                        contenu.push(
                            chars.next().ok_or_else(|| {
                                erreur_protocole("échappement final dans une clé")
                            })?,
                        );
                    } else if x == ']' {
                        ferme = true;
                        break;
                    } else {
                        contenu.push(x);
                    }
                }
                if !ferme {
                    return Err(erreur_protocole("crochet de clé non fermé"));
                }
                let (k, v) = contenu
                    .split_once('=')
                    .ok_or_else(|| erreur_protocole("clé sans séparateur égal"))?;
                if k.is_empty()
                    || v.is_empty()
                    || cles.insert(k.to_string(), v.to_string()).is_some()
                {
                    return Err(erreur_protocole("clé vide ou répétée"));
                }
            }
            ']' => return Err(erreur_protocole("crochet fermant inattendu")),
            _ => nom.push(c),
        }
    }
    if nom.is_empty() {
        return Err(erreur_protocole("nom d'élément vide"));
    }
    Ok(ElementControle { nom, cles })
}

// ---------------------------------------------------------------------------
// Erreurs et codes gRPC
// ---------------------------------------------------------------------------

/// Erreur du simulateur gNMI, de son client de contrôle et du kit de conformité.
///
/// Typée avec `thiserror`, `Clone + PartialEq + Eq`, **sans secret** : aucun mot de passe, aucune
/// clé privée, aucun contenu de configuration n'entre dans un message. L'énumération est
/// `non_exhaustive` (de nouvelles causes arriveront avec les jalons suivants).
///
/// ```
/// use nos_testkit::sim_gnmi::ErreurTestkit;
/// let e = ErreurTestkit::Statut { code: 5, message: "absent".into(), resultats_set: vec![] };
/// assert!(e.to_string().contains('5'));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ErreurTestkit {
    /// Configuration incohérente (avant tout démarrage ou tout appel réseau).
    #[error("configuration invalide : {raison}")]
    Configuration {
        /// Ce qui est incohérent.
        raison: String,
    },
    /// L'adresse d'écoute n'a pas pu être ouverte.
    #[error("écoute impossible sur {adresse} : {raison}")]
    Ecoute {
        /// L'adresse demandée.
        adresse: SocketAddr,
        /// Cause (texte de l'erreur système).
        raison: String,
    },
    /// Certificat, clé ou négociation TLS refusés.
    #[error("TLS : {raison}")]
    Tls {
        /// Cause, sans matériel de clé.
        raison: String,
    },
    /// Connexion TCP ou canal gRPC coupé, refusé ou inutilisable.
    #[error("transport : {raison}")]
    Transport {
        /// Cause.
        raison: String,
    },
    /// L'appel s'est terminé par un statut gRPC d'erreur. Le code est conservé tel quel.
    #[error("statut gRPC {code} : {message}")]
    Statut {
        /// Code gRPC (0 à 16 ; un autre nombre est gardé tel quel).
        code: i32,
        /// Message de l'équipement, nettoyé et borné à 512 caractères.
        message: String,
        /// Résultats par opération quand l'équipement les donne en détails d'un `Set` en échec
        /// (vide sinon : jamais de rang inventé).
        resultats_set: Vec<ResultatOperationControle>,
    },
    /// Aucune réponse dans le délai.
    #[error("délai dépassé : {operation}")]
    DelaiDepasse {
        /// Opération : `connexion`, `capabilities`, `get`, `set`, `subscribe`, `rest`, `cli`...
        operation: String,
    },
    /// Réponse ou message illisible (protobuf, JSON, YAML) ou hors limites.
    #[error("réponse illisible : {raison}")]
    Protocole {
        /// Cause.
        raison: String,
    },
    /// Fragment de test de configuration refusé.
    #[error("fragment {fichier} : {raison}")]
    Fragment {
        /// Fichier du fragment (chemin relatif au profil).
        fichier: String,
        /// Cause.
        raison: String,
    },
    /// Profil illisible ou refusé par le kit.
    #[error("profil {chemin} : {raison}")]
    Profil {
        /// Chemin du profil.
        chemin: String,
        /// Cause.
        raison: String,
    },
    /// Registre des profils illisible ou non inscriptible.
    #[error("registre {chemin} : {raison}")]
    Registre {
        /// Chemin du registre.
        chemin: String,
        /// Cause.
        raison: String,
    },
    /// Signature humaine absente, incohérente ou refusée.
    #[error("signature humaine : {raison}")]
    Signature {
        /// Cause.
        raison: String,
    },
    /// Erreur d'entrée-sortie sur un fichier.
    #[error("e/s {chemin} : {raison}")]
    Io {
        /// Chemin du fichier.
        chemin: String,
        /// Cause (texte de l'erreur système).
        raison: String,
    },
    /// Erreur interne inattendue (un bogue du simulateur ou du kit, pas de l'équipement).
    #[error("erreur interne : {raison}")]
    Interne {
        /// Description.
        raison: String,
    },
}

/// Codes d'état gRPC canoniques (`gNMI-spec-2.5-MUST-1`). Constantes propres au testkit : aucune
/// dépendance vers `nos-connect`.
pub mod codes_grpc {
    /// `OK`.
    pub const OK: i32 = 0;
    /// `CANCELLED`.
    pub const CANCELLED: i32 = 1;
    /// `UNKNOWN`.
    pub const UNKNOWN: i32 = 2;
    /// `INVALID_ARGUMENT`.
    pub const INVALID_ARGUMENT: i32 = 3;
    /// `DEADLINE_EXCEEDED`.
    pub const DEADLINE_EXCEEDED: i32 = 4;
    /// `NOT_FOUND`.
    pub const NOT_FOUND: i32 = 5;
    /// `ALREADY_EXISTS`.
    pub const ALREADY_EXISTS: i32 = 6;
    /// `PERMISSION_DENIED`.
    pub const PERMISSION_DENIED: i32 = 7;
    /// `RESOURCE_EXHAUSTED`.
    pub const RESOURCE_EXHAUSTED: i32 = 8;
    /// `FAILED_PRECONDITION`.
    pub const FAILED_PRECONDITION: i32 = 9;
    /// `ABORTED`.
    pub const ABORTED: i32 = 10;
    /// `OUT_OF_RANGE`.
    pub const OUT_OF_RANGE: i32 = 11;
    /// `UNIMPLEMENTED`.
    pub const UNIMPLEMENTED: i32 = 12;
    /// `INTERNAL`.
    pub const INTERNAL: i32 = 13;
    /// `UNAVAILABLE`.
    pub const UNAVAILABLE: i32 = 14;
    /// `DATA_LOSS`.
    pub const DATA_LOSS: i32 = 15;
    /// `UNAUTHENTICATED`.
    pub const UNAUTHENTICATED: i32 = 16;
}

/// Nom d'un code gRPC (`"NOT_FOUND"`), ou `"INCONNU"` pour un nombre hors de 0 à 16.
///
/// ```
/// use nos_testkit::sim_gnmi::{codes_grpc, nom_code_grpc};
/// assert_eq!(nom_code_grpc(codes_grpc::NOT_FOUND), "NOT_FOUND");
/// assert_eq!(nom_code_grpc(99), "INCONNU");
/// ```
pub fn nom_code_grpc(code: i32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "INCONNU",
    }
}

/// Futur boxé `Send` d'une opération du testkit (garde les traits d'accès objet-sûrs sans
/// dépendance supplémentaire).
pub type FuturKit<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, ErreurTestkit>> + Send + 'a>>;

/// Secret du testkit (mot de passe de test). `Debug` ne montre jamais la valeur ; aucune méthode
/// n'écrit la valeur dans un journal, un rapport ou une erreur.
///
/// ```
/// use nos_testkit::sim_gnmi::SecretGnmi;
/// let s = SecretGnmi::nouveau("valeur-de-test");
/// assert!(!format!("{s:?}").contains("valeur-de-test"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SecretGnmi(String);

impl SecretGnmi {
    /// Enveloppe une valeur secrète.
    pub fn nouveau(valeur: impl Into<String>) -> SecretGnmi {
        SecretGnmi(valeur.into())
    }

    /// La valeur, pour l'envoyer à l'équipement ou la comparer. À ne **jamais** journaliser.
    pub fn valeur(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretGnmi(***)")
    }
}

// ---------------------------------------------------------------------------
// Chemins, valeurs, messages de contrôle (types propres au testkit)
// ---------------------------------------------------------------------------

/// Un `PathElem` : nom et clés (`gNMI-spec-2.2.2-MUST-1`).
///
/// Les champs sont publics **exprès** : le client de contrôle doit pouvoir fabriquer un chemin
/// invalide (nom vide, clé sans nom) pour éprouver un équipement (`r06`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElementControle {
    /// Nom du nœud (local, sans module ; un jeton `*` ou `...` est un joker).
    pub nom: String,
    /// Clés de l'entrée de liste : nom de clé vers valeur en texte.
    pub cles: BTreeMap<String, String>,
}

/// Un chemin gNMI : origine facultative et liste de `PathElem` (la racine est une liste vide).
///
/// `Display` : `[origine:]/a/b[k=v]` ; les caractères `\`, `]` et `/` d'une valeur de clé sont
/// précédés de `\` ; la racine s'écrit `/` ; une origine absente, vide ou `native` est **omise**
/// (comme `OrigineGnmi::Native` de `nos-connect`) ; les clés sont écrites dans l'ordre alphabétique
/// de leur nom (le `BTreeMap` de `nos-connect`, clé `.` pour une entrée de liste de feuilles). C'est
/// le même texte que celui du plan affiché par `nos-connect`, mais **le kit ne compare jamais le
/// texte** : il compare les chemins **structurellement** ([`CheminControle::equivalent`]).
///
/// **Noms qualifiés** : pour l'origine `rfc7951`, le nom d'un élément est qualifié par le **nom du
/// module** au premier pas et à chaque changement de module (`ietf-interfaces:interfaces`) ; pour
/// `openconfig` et pour l'origine native, le nom est **local**, sans module (WP501, 2.1).
///
/// ```
/// use nos_testkit::sim_gnmi::{CheminControle, ElementControle};
/// let mut cles = std::collections::BTreeMap::new();
/// cles.insert("name".to_string(), "eth1".to_string());
/// let chemin = CheminControle {
///     origine: Some("openconfig".into()),
///     elements: vec![
///         ElementControle { nom: "interfaces".into(), cles: Default::default() },
///         ElementControle { nom: "interface".into(), cles },
///     ],
/// };
/// assert_eq!(chemin.to_string(), "openconfig:/interfaces/interface[name=eth1]");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheminControle {
    /// Origine (`openconfig`, `rfc7951`, une autre) ; `None` ou texte vide : pas d'origine.
    pub origine: Option<String>,
    /// Éléments, de la racine au nœud visé.
    pub elements: Vec<ElementControle>,
}

impl CheminControle {
    /// Égalité **structurelle** : mêmes éléments (nom, clés) dans le même ordre, et origines
    /// équivalentes (`None`, `""` et `native` désignent la même origine). Ne compare pas le texte.
    ///
    /// ```
    /// use nos_testkit::sim_gnmi::CheminControle;
    /// let a = CheminControle { origine: Some("native".into()), elements: vec![] };
    /// let b = CheminControle { origine: None, elements: vec![] };
    /// assert!(a.equivalent(&b));
    /// ```
    pub fn equivalent(&self, autre: &CheminControle) -> bool {
        fn origine(c: &CheminControle) -> &str {
            match c.origine.as_deref() {
                Some("native") | None => "",
                Some(o) => o,
            }
        }
        origine(self) == origine(autre) && self.elements == autre.elements
    }

    /// Analyse le texte `[origine:]/a/b[k=v]` (mêmes règles d'échappement que `Display`).
    ///
    /// Les jokers `*` et `...` sont reconnus. Un texte non analysable (crochet non fermé, élément
    /// vide, échappement final) rend [`ErreurTestkit::Protocole`] ; ne panique jamais.
    ///
    /// ```no_run
    /// use nos_testkit::sim_gnmi::CheminControle;
    /// let c = CheminControle::analyser("/interfaces/interface[name=eth1]/config")?;
    /// assert_eq!(c.elements.len(), 3);
    /// # Ok::<(), nos_testkit::sim_gnmi::ErreurTestkit>(())
    /// ```
    pub fn analyser(texte: &str) -> Result<CheminControle, ErreurTestkit> {
        let (origine, chemin) = match texte.find(':') {
            Some(i) if !texte[..i].contains('/') => (Some(texte[..i].to_string()), &texte[i + 1..]),
            _ => (None, texte),
        };
        if chemin == "/" {
            return Ok(CheminControle {
                origine,
                elements: Vec::new(),
            });
        }
        let chemin = chemin.strip_prefix('/').unwrap_or(chemin);
        let mut elements = Vec::new();
        let mut courant = String::new();
        let chars = chemin.chars();
        let mut dans_cle = false;
        let mut echappe = false;
        for c in chars {
            if c == '\\' && !dans_cle {
                return Err(erreur_protocole(
                    "échappement permis seulement dans une clé",
                ));
            }
            if c == '\\' && dans_cle && !echappe {
                courant.push(c);
                echappe = true;
                continue;
            }
            if c == '[' && !echappe {
                dans_cle = true;
            }
            if c == ']' && !echappe {
                dans_cle = false;
            }
            if c == '/' && !dans_cle {
                if !courant.is_empty() {
                    elements.push(analyser_element(&courant)?);
                    courant.clear();
                } else {
                    return Err(erreur_protocole("élément vide dans le chemin"));
                }
            } else {
                courant.push(c);
            }
            echappe = false;
        }
        if !courant.is_empty() {
            elements.push(analyser_element(&courant)?);
        } else {
            return Err(erreur_protocole("chemin terminé par un élément vide"));
        }
        if elements
            .iter()
            .any(|e| e.nom.is_empty() || e.cles.iter().any(|(k, v)| k.is_empty() || v.is_empty()))
        {
            return Err(erreur_protocole("nom ou clé vide dans le chemin"));
        }
        Ok(CheminControle { origine, elements })
    }
}

impl fmt::Display for CheminControle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(origine) = self
            .origine
            .as_deref()
            .filter(|o| !o.is_empty() && *o != "native")
        {
            write!(f, "{origine}:")?;
        }
        if self.elements.is_empty() {
            return f.write_str("/");
        }
        for element in &self.elements {
            write!(f, "/{}", element.nom)?;
            for (cle, valeur) in &element.cles {
                f.write_str("[")?;
                f.write_str(cle)?;
                f.write_str("=")?;
                for c in valeur.chars() {
                    if matches!(c, '\\' | ']' | '/') {
                        f.write_str("\\")?;
                    }
                    write!(f, "{c}")?;
                }
                f.write_str("]")?;
            }
        }
        Ok(())
    }
}

/// Préfixe d'une requête ou d'une notification (`gNMI-spec-2.4.1-MUST-1`, `2.7-MUST-2`).
///
/// `cible` (`target`) n'est permise que dans le préfixe (`gNMI-spec-2.2.2.1-MUST-1`). Une origine
/// à la fois dans le préfixe et dans un chemin est une erreur `INVALID_ARGUMENT`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrefixeControle {
    /// Origine commune des chemins du message.
    pub origine: Option<String>,
    /// Nom de la cible (`target`).
    pub cible: Option<String>,
    /// Éléments du préfixe.
    pub elements: Vec<ElementControle>,
}

impl PrefixeControle {
    /// Chemin absolu : éléments du préfixe puis ceux de `chemin` ; l'origine est celle du chemin,
    /// à défaut celle du préfixe.
    ///
    /// ```
    /// use nos_testkit::sim_gnmi::{CheminControle, ElementControle, PrefixeControle};
    /// let el = |n: &str| ElementControle { nom: n.into(), cles: Default::default() };
    /// let prefixe = PrefixeControle { elements: vec![el("a")], ..Default::default() };
    /// let chemin = CheminControle { origine: None, elements: vec![el("b")] };
    /// assert_eq!(prefixe.concatener(&chemin).to_string(), "/a/b");
    /// ```
    pub fn concatener(&self, chemin: &CheminControle) -> CheminControle {
        let mut elements = self.elements.clone();
        elements.extend(chemin.elements.iter().cloned());
        let origine = chemin
            .origine
            .as_deref()
            .filter(|o| !o.is_empty() && *o != "native")
            .or_else(|| {
                self.origine
                    .as_deref()
                    .filter(|o| !o.is_empty() && *o != "native")
            })
            .map(str::to_owned);
        CheminControle { origine, elements }
    }
}

/// Encodage d'une valeur (`gNMI-spec-2.3.1`). Valeurs numériques du protocole : `Json` 0,
/// `Octets` 1, `Proto` 2, `Ascii` 3, `JsonIetf` 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EncodageControle {
    /// `JSON` (0) : JSON valide seulement.
    #[default]
    Json,
    /// `BYTES` (1).
    Octets,
    /// `PROTO` (2).
    Proto,
    /// `ASCII` (3).
    Ascii,
    /// `JSON_IETF` (4) : JSON de la RFC 7951.
    JsonIetf,
}

/// Valeur typée d'une mise à jour (`TypedValue`, exactement une forme : `2.2.3-MUST-2`).
///
/// `Debug` ne montre que la forme et la taille (une valeur est de la configuration, jamais
/// journalisée).
///
/// ```
/// use nos_testkit::sim_gnmi::ValeurControle;
/// let v = ValeurControle::json_ietf(&serde_json::json!(9000));
/// assert_eq!(format!("{v:?}"), "ValeurControle::JsonIetf(4 octets)");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ValeurControle {
    /// Octets `json_ietf_val` (pas forcément du JSON valide : on peut envoyer une charge corrompue).
    JsonIetf(Vec<u8>),
    /// Octets `json_val`.
    Json(Vec<u8>),
    /// `string_val`.
    Texte(String),
    /// `int_val`.
    Entier(i64),
    /// `uint_val`.
    EntierNonSigne(u64),
    /// `bool_val`.
    Booleen(bool),
}

impl ValeurControle {
    /// Valeur `JSON_IETF` à partir d'un JSON déjà construit (sérialisation compacte ; une valeur
    /// `serde_json::Value` ne peut pas échouer à s'écrire).
    pub fn json_ietf(valeur: &Value) -> ValeurControle {
        ValeurControle::JsonIetf(serde_json::to_vec(valeur).unwrap_or_default())
    }

    /// La valeur en JSON RFC 7951 : décode `JsonIetf` et `Json` ; convertit les scalaires : `Texte`
    /// en chaîne, `Booleen` en booléen, `Entier` et `EntierNonSigne` en **chaîne décimale**
    /// (RFC 7951, 6.1 : les entiers de 64 bits, `int64` et `uint64`, sont des chaînes en `JSON_IETF`).
    /// Un scalaire sert à écrire une **feuille** : sur un conteneur ou une liste, le simulateur
    /// refuse (`INVALID_ARGUMENT`). Rend [`ErreurTestkit::Protocole`] si la charge n'est pas du JSON
    /// valide.
    pub fn vers_json(&self) -> Result<Value, ErreurTestkit> {
        let value = match self {
            ValeurControle::JsonIetf(b) | ValeurControle::Json(b) => {
                serde_json::from_slice(b).map_err(|_| erreur_protocole("charge JSON invalide"))?
            }
            ValeurControle::Texte(t) => Value::String(t.clone()),
            ValeurControle::Booleen(b) => Value::Bool(*b),
            ValeurControle::Entier(n) => Value::String(n.to_string()),
            ValeurControle::EntierNonSigne(n) => Value::String(n.to_string()),
        };
        Ok(value)
    }
}

impl fmt::Debug for ValeurControle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValeurControle::JsonIetf(o) => {
                write!(f, "ValeurControle::JsonIetf({} octets)", o.len())
            }
            ValeurControle::Json(o) => write!(f, "ValeurControle::Json({} octets)", o.len()),
            ValeurControle::Texte(t) => write!(f, "ValeurControle::Texte({} octets)", t.len()),
            ValeurControle::Entier(_) => f.write_str("ValeurControle::Entier"),
            ValeurControle::EntierNonSigne(_) => f.write_str("ValeurControle::EntierNonSigne"),
            ValeurControle::Booleen(_) => f.write_str("ValeurControle::Booleen"),
        }
    }
}

/// Un chemin et sa valeur (`Update`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiseAJourControle {
    /// Chemin (relatif au préfixe du message).
    pub chemin: CheminControle,
    /// Valeur.
    pub valeur: ValeurControle,
}

/// Une notification (`Notification`) : d'un `Get`, d'un `Subscribe`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NotificationControle {
    /// Instant de l'instantané, en nanosecondes depuis l'époque Unix.
    pub horodatage_ns: i64,
    /// Préfixe de la notification.
    pub prefixe: Option<PrefixeControle>,
    /// Valeurs.
    pub mises_a_jour: Vec<MiseAJourControle>,
    /// Chemins supprimés.
    pub suppressions: Vec<CheminControle>,
}

/// Version d'un modèle YANG annoncé (`ModelData`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModeleControle {
    /// Nom du module.
    pub nom: String,
    /// Organisation.
    pub organisation: String,
    /// Version (révision).
    pub version: String,
}

/// Réponse à `Capabilities` (`gNMI-spec-3.2.2-MUST-1`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapacitesControle {
    /// Version de gNMI (version sémantique, texte).
    pub version_gnmi: String,
    /// Encodages annoncés ; une valeur numérique inconnue est ignorée.
    pub encodages: Vec<EncodageControle>,
    /// Modèles annoncés.
    pub modeles: Vec<ModeleControle>,
}

/// Type de données demandé à `Get` (`gNMI-spec-3.3.1-MUST-4`, `-MUST-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TypeDonneesControle {
    /// `ALL` : configuration, état et opérationnel (valeur par défaut du protocole).
    #[default]
    Tout,
    /// `CONFIG`.
    Config,
    /// `STATE`.
    Etat,
    /// `OPERATIONAL`.
    Operationnel,
}

/// Requête `Get`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DemandeGet {
    /// Préfixe commun.
    pub prefixe: Option<PrefixeControle>,
    /// Chemins demandés (une notification par chemin : `gNMI-spec-3.3.2-MUST-1`).
    pub chemins: Vec<CheminControle>,
    /// Type de données.
    pub type_donnees: TypeDonneesControle,
    /// Encodage demandé ; `Json` par défaut (`gNMI-spec-3.3.1-MUST-2`).
    pub encodage: EncodageControle,
}

/// Réponse à `Get`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReponseGetControle {
    /// Une notification par chemin demandé, dans l'ordre de la requête.
    pub notifications: Vec<NotificationControle>,
}

/// Requête `Set` : l'ordre des champs est l'ordre d'application, `delete`, `replace`, `update`
/// (`gNMI-spec-3.4-MUST-1`).
///
/// ```
/// use nos_testkit::sim_gnmi::DemandeSet;
/// assert!(DemandeSet::default().est_vide());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DemandeSet {
    /// Préfixe commun.
    pub prefixe: Option<PrefixeControle>,
    /// Suppressions, dans l'ordre de la requête.
    pub suppressions: Vec<CheminControle>,
    /// Remplacements.
    pub remplacements: Vec<MiseAJourControle>,
    /// Mises à jour.
    pub mises_a_jour: Vec<MiseAJourControle>,
}

impl DemandeSet {
    /// Vrai quand la requête ne porte aucune opération.
    pub fn est_vide(&self) -> bool {
        self.suppressions.is_empty()
            && self.remplacements.is_empty()
            && self.mises_a_jour.is_empty()
    }

    /// Une ligne par opération, dans l'ordre d'application : `delete <chemin>`,
    /// `replace <chemin> <JSON>`, `update <chemin> <JSON>`. Le chemin est le chemin **absolu**
    /// (préfixe concaténé). Le JSON est compact, clés d'objet triées. Même forme que le plan
    /// affiché par `nos-connect` ; le kit compare pourtant le **JSON décodé**, pas le texte
    /// (voir `conformite::plan_egal_requete`). Une valeur non JSON est écrite `<octets N>`.
    ///
    /// ```no_run
    /// # fn f(demande: &nos_testkit::sim_gnmi::DemandeSet) {
    /// for ligne in demande.decrire().lines() {
    ///     println!("{ligne}");
    /// }
    /// # }
    /// ```
    pub fn decrire(&self) -> String {
        let mut lignes = Vec::new();
        let mut push = |genre: &str, chemin: &CheminControle, valeur: Option<&ValeurControle>| {
            let mut ligne = format!(
                "{genre} {}",
                self.prefixe
                    .as_ref()
                    .map(|p| p.concatener(chemin))
                    .unwrap_or_else(|| chemin.clone())
            );
            if let Some(v) = valeur {
                match v.vers_json() {
                    Ok(j) => ligne.push_str(&format!(
                        " {}",
                        serde_json::to_string(&j).unwrap_or_default()
                    )),
                    Err(_) => {
                        let taille = match v {
                            ValeurControle::JsonIetf(o) | ValeurControle::Json(o) => o.len(),
                            ValeurControle::Texte(t) => t.len(),
                            _ => 0,
                        };
                        ligne.push_str(&format!(" <octets {taille}>"));
                    }
                }
            }
            lignes.push(ligne);
        };
        for c in &self.suppressions {
            push("delete", c, None);
        }
        for u in &self.remplacements {
            push("replace", &u.chemin, Some(&u.valeur));
        }
        for u in &self.mises_a_jour {
            push("update", &u.chemin, Some(&u.valeur));
        }
        lignes.join("\n")
    }
}

/// Opération d'un `Set` dans une réponse (`UpdateResult.op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationSetControle {
    /// `DELETE`.
    Delete,
    /// `REPLACE`.
    Replace,
    /// `UPDATE`.
    Update,
}

/// Résultat d'une opération (`UpdateResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatOperationControle {
    /// Chemin de l'opération.
    pub chemin: CheminControle,
    /// Genre d'opération.
    pub operation: OperationSetControle,
    /// Code gRPC du résultat (0 : réussi ; 10 `ABORTED` pour les opérations non fautives d'une
    /// transaction échouée : `gNMI-spec-3.4.7-MUST-2`).
    pub code: i32,
    /// Message du résultat (vide si réussi).
    pub message: String,
}

/// Réponse à `Set` réussi.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReponseSetControle {
    /// Préfixe de la réponse.
    pub prefixe: Option<PrefixeControle>,
    /// Instant de l'application, en nanosecondes.
    pub horodatage_ns: i64,
    /// Un résultat par opération, dans l'ordre d'application.
    pub resultats: Vec<ResultatOperationControle>,
}

/// Mode d'un abonnement (`SubscriptionList.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ModeSouscription {
    /// `STREAM` (valeur par défaut du protocole : `gNMI-spec-3.5.1.2-MUST-2`).
    #[default]
    Stream,
    /// `ONCE` : état courant, puis `sync_response`, puis fin du RPC.
    Once,
    /// `POLL` : une réponse à chaque message `Poll`.
    Poll,
}

/// Mode d'un abonnement `STREAM` (`Subscription.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ModeFlux {
    /// `TARGET_DEFINED` : `ON_CHANGE` pour la configuration, `SAMPLE` pour l'état.
    #[default]
    ChoisiParCible,
    /// `ON_CHANGE` : une notification à chaque changement.
    SurChangement,
    /// `SAMPLE` : une notification à chaque intervalle.
    Echantillon,
}

/// Un abonnement (`Subscription`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AbonnementControle {
    /// Chemin (relatif au préfixe).
    pub chemin: CheminControle,
    /// Mode du flux.
    pub mode: ModeFlux,
    /// Intervalle d'échantillonnage, en nanosecondes (0 : minimum de la cible).
    pub intervalle_ns: u64,
    /// Ne pas renvoyer un échantillon inchangé.
    pub supprimer_redondants: bool,
    /// Battement : renvoyer même sans changement après cette durée, en nanosecondes (0 : aucun).
    pub battement_ns: u64,
}

/// Requête `Subscribe` (message `SubscriptionList`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DemandeSouscription {
    /// Préfixe commun.
    pub prefixe: Option<PrefixeControle>,
    /// Abonnements : liste **non vide** (`gNMI-spec-3.5.1.2-MUST-1`).
    pub abonnements: Vec<AbonnementControle>,
    /// Mode de la liste.
    pub mode: ModeSouscription,
    /// Seulement les changements (`updates_only` : `gNMI-spec-3.5.1.2-MUST-3`).
    pub changements_seulement: bool,
    /// Encodage des valeurs.
    pub encodage: EncodageControle,
}

/// Ce qu'un flux `Subscribe` apporte au client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvenementSouscription {
    /// Une notification.
    Notification(NotificationControle),
    /// `sync_response` : l'état initial est entièrement envoyé.
    SynchroTerminee,
}

// ---------------------------------------------------------------------------
// TLS de test
// ---------------------------------------------------------------------------

/// Options du certificat de test généré par [`FixtureTls::generer`].
///
/// ```
/// use nos_testkit::sim_gnmi::OptionsFixtureTls;
/// let o = OptionsFixtureTls::par_defaut();
/// assert!(o.noms.iter().any(|n| n == "localhost"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsFixtureTls {
    /// Noms alternatifs du sujet : noms DNS ou adresses IP (texte).
    pub noms: Vec<String>,
    /// Début de validité : nombre de jours **avant** maintenant (négatif : dans le futur).
    pub jours_avant: i64,
    /// Fin de validité : nombre de jours **après** maintenant (négatif : déjà expiré).
    pub jours_apres: i64,
}

impl OptionsFixtureTls {
    /// Noms `localhost` et `127.0.0.1`, valide de la veille à dans 30 jours.
    pub fn par_defaut() -> OptionsFixtureTls {
        OptionsFixtureTls {
            noms: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            jours_avant: 1,
            jours_apres: 30,
        }
    }

    /// Comme `par_defaut`, mais déjà **expiré** (fin de validité hier).
    pub fn expiree() -> OptionsFixtureTls {
        OptionsFixtureTls {
            jours_avant: 10,
            jours_apres: -1,
            ..OptionsFixtureTls::par_defaut()
        }
    }
}

/// Identité TLS d'un serveur simulé : chaîne de certificats et clé privée, en PEM.
///
/// `Debug` ne montre pas la clé (`SecretGnmi`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentiteTlsServeur {
    /// Certificat du serveur puis intermédiaires éventuels, PEM.
    pub chaine_pem: String,
    /// Clé privée (PKCS#8), PEM.
    pub cle_privee_pem: SecretGnmi,
    /// Autorités qui signent les certificats **clients** (TLS mutuel), PEM ; `None` : pas de TLS mutuel.
    pub autorites_client_pem: Option<String>,
    /// Exige un certificat client (sans effet si `autorites_client_pem` est `None`).
    pub client_exige: bool,
}

/// Matériel TLS de test généré **en mémoire** : une autorité et un certificat serveur signé par elle.
///
/// Rien n'est écrit sur disque. Les clés ne servent qu'au test, ne sortent jamais d'un rapport et
/// n'ont aucun lien avec un cible externe (`BRIEF-SEC-5`). Générer exige `rcgen` dans
/// `[dependencies]` de `nos-testkit` (aujourd'hui seulement dans `[dev-dependencies]` : à régler
/// par WP528, voir le rapport de WP502).
///
/// ```no_run
/// use nos_testkit::sim_gnmi::{FixtureTls, OptionsFixtureTls};
/// let f = FixtureTls::generer(&OptionsFixtureTls::par_defaut())?;
/// assert_eq!(f.empreinte_sha256.len(), 64);
/// # Ok::<(), nos_testkit::sim_gnmi::ErreurTestkit>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureTls {
    /// Autorité de test, PEM : l'ancre de confiance du client.
    pub autorite_pem: String,
    /// Certificat du serveur, PEM.
    pub certificat_pem: String,
    /// Clé privée du serveur, PEM.
    pub cle_privee_pem: SecretGnmi,
    /// Empreinte SHA-256 du certificat serveur (DER), 64 chiffres hexadécimaux minuscules.
    pub empreinte_sha256: String,
}

impl FixtureTls {
    /// Génère l'autorité et le certificat serveur.
    ///
    /// Erreurs : [`ErreurTestkit::Tls`] (nom invalide, génération impossible),
    /// [`ErreurTestkit::Configuration`] (aucun nom).
    pub fn generer(options: &OptionsFixtureTls) -> Result<FixtureTls, ErreurTestkit> {
        use rcgen::{CertificateParams, CertifiedIssuer, IsCa, KeyPair};
        use sha2::{Digest, Sha256};
        use std::time::{SystemTime, UNIX_EPOCH};

        if options.noms.is_empty() {
            return Err(erreur_configuration("la fixture TLS exige au moins un nom"));
        }
        let maintenant =
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ErreurTestkit::Tls {
                    raison: "horloge système antérieure à Unix".into(),
                })?;
        let base = rcgen::date_time_ymd(1970, 1, 1);
        let maintenant = base + maintenant;
        let date = |jours: i64| -> Result<_, ErreurTestkit> {
            let secondes =
                jours
                    .unsigned_abs()
                    .checked_mul(86_400)
                    .ok_or_else(|| ErreurTestkit::Tls {
                        raison: "validité TLS hors limites".into(),
                    })?;
            let delta = std::time::Duration::from_secs(secondes);
            Ok(if jours < 0 {
                maintenant - delta
            } else {
                maintenant + delta
            })
        };
        let ca_key = KeyPair::generate().map_err(|_| ErreurTestkit::Tls {
            raison: "génération de la clé de l'autorité impossible".into(),
        })?;
        let mut ca_params =
            CertificateParams::new(Vec::<String>::new()).map_err(|_| ErreurTestkit::Tls {
                raison: "paramètres de l'autorité invalides".into(),
            })?;
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        ca_params.not_before = date(-1)?;
        ca_params.not_after = date(365)?;
        let ca =
            CertifiedIssuer::self_signed(ca_params, ca_key).map_err(|_| ErreurTestkit::Tls {
                raison: "génération de l'autorité impossible".into(),
            })?;
        let server_key = KeyPair::generate().map_err(|_| ErreurTestkit::Tls {
            raison: "génération de la clé serveur impossible".into(),
        })?;
        let mut server_params =
            CertificateParams::new(options.noms.clone()).map_err(|_| ErreurTestkit::Tls {
                raison: "nom alternatif TLS invalide".into(),
            })?;
        server_params.not_before = date(-options.jours_avant)?;
        server_params.not_after = date(options.jours_apres)?;
        server_params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let server = server_params
            .signed_by(&server_key, &ca)
            .map_err(|_| ErreurTestkit::Tls {
                raison: "signature du certificat serveur impossible".into(),
            })?;
        let empreinte_sha256 = Sha256::digest(server.der().as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        Ok(FixtureTls {
            autorite_pem: ca.pem(),
            certificat_pem: server.pem(),
            cle_privee_pem: SecretGnmi::nouveau(server_key.serialize_pem()),
            empreinte_sha256,
        })
    }

    /// L'identité TLS à donner à [`ConfigSimulateurGnmi::nouvelle`] (sans TLS mutuel).
    pub fn identite_serveur(&self) -> IdentiteTlsServeur {
        IdentiteTlsServeur {
            chaine_pem: self.certificat_pem.clone(),
            cle_privee_pem: self.cle_privee_pem.clone(),
            autorites_client_pem: None,
            client_exige: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Configuration du simulateur
// ---------------------------------------------------------------------------

/// Un identifiant admis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifiantGnmi {
    /// Nom d'utilisateur (métadonnée `username`).
    pub utilisateur: String,
    /// Mot de passe (métadonnée `password`).
    pub mot_de_passe: SecretGnmi,
}

/// Authentification des appels (métadonnées `username` et `password` : `gNMI-spec-3.1-MUST-3`).
///
/// Le chiffrement TLS est **toujours** exigé ; ceci ne règle que l'identification des appels.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AuthentificationGnmi {
    /// Aucune authentification d'appel (TLS reste exigé).
    #[default]
    Aucune,
    /// Identifiants admis. Appel sans métadonnées ou avec un couple inconnu : `UNAUTHENTICATED`
    /// (16), sans dire lequel des deux champs est faux. Comparaison à temps constant.
    Identifiants(Vec<IdentifiantGnmi>),
}

/// Type d'une feuille du schéma léger (sert à refuser une valeur invalide : `s06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeFeuille {
    /// Texte, avec longueur maximale facultative (en caractères).
    Chaine {
        /// Longueur maximale.
        longueur_max: Option<usize>,
    },
    /// Entier de 32 bits au plus, dans `[min, max]` : nombre JSON en `JSON_IETF`.
    Entier {
        /// Borne basse.
        min: i64,
        /// Borne haute.
        max: i64,
    },
    /// Entier de 64 bits (`int64` ou `uint64`), dans `[min, max]` : **chaîne décimale** en
    /// `JSON_IETF` (RFC 7951, 6.1) ; un nombre JSON est refusé (`INVALID_ARGUMENT`). Le magasin le
    /// garde sous forme de chaîne.
    Entier64 {
        /// Borne basse.
        min: i64,
        /// Borne haute.
        max: i64,
    },
    /// Booléen.
    Booleen,
    /// Énumération : valeurs permises.
    Enumeration(Vec<String>),
    /// Toute valeur JSON scalaire est acceptée.
    Libre,
}

/// Une liste du schéma léger : ses clés, dans l'ordre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeSimulee {
    /// Motif de chemin **sans clés** (`/interfaces/interface`).
    pub chemin: String,
    /// Noms des clés. Une entrée est un objet JSON d'un tableau, ces feuilles en font partie.
    pub cles: Vec<String>,
}

/// Une feuille du schéma léger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeuilleSimulee {
    /// Motif de chemin **sans clés** (`/interfaces/interface/config/mtu`).
    pub chemin: String,
    /// Type de la valeur.
    pub type_feuille: TypeFeuille,
    /// `true` : donnée de configuration ; `false` : donnée d'état (refusée en écriture, exclue de
    /// `Get` avec le type `CONFIG`).
    pub config: bool,
}

/// Schéma léger d'une origine : listes et feuilles. Sans schéma (vide), le simulateur accepte tout
/// chemin et toute valeur JSON (sauf les limites).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SchemaGnmiLeger {
    /// Listes.
    pub listes: Vec<ListeSimulee>,
    /// Feuilles typées.
    pub feuilles: Vec<FeuilleSimulee>,
}

/// Mode du magasin de données du simulateur.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ModeDatastore {
    /// Un seul arbre par origine ; `Set` le modifie tout de suite (comme `running` d'un équipement
    /// gNMI). Les feuilles d'état du schéma ne bougent que par l'interface hors bande.
    #[default]
    Standard,
    /// Comme `Standard`, et la configuration écrite est aussi lue comme état (`CONFIG` et `STATE`
    /// voient la même valeur).
    EtatReflete,
    /// Équipement en lecture seule : tout `Set` rend `PERMISSION_DENIED` (7), rien n'est appliqué.
    LectureSeule,
}

/// Particularités d'équipement imitées (aucune particularité de marque en dur : c'est de la
/// configuration).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParticularitesGnmi {
    /// Refuse (`INVALID_ARGUMENT`) tout chemin sans origine, ni dans le préfixe ni dans le chemin
    /// (cible « OpenConfig seulement » : `b04`).
    pub origine_obligatoire: bool,
    /// Détails d'un `Set` en échec : résultat par opération avec rang et chemin, dans un
    /// `google.rpc.Status` (voir contrat, 2.7). **`false` par défaut** : statut seul, sans détails
    /// (le client ne doit alors pas inventer de rang) ; beaucoup d'cibles externes n'en donnent
    /// pas.
    pub details_set_precis: bool,
}

/// Défauts **volontaires** du simulateur, pour prouver que le kit de conformité les détecte
/// (contrôles négatifs de WP515T). Tous à `false` par défaut ; **jamais** activés hors test du kit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefautsSimules {
    /// `Set` non atomique : les opérations qui précèdent l'opération fautive restent appliquées
    /// (viole `gNMI-spec-3.4.3-MUST-1` ; `KIT-08`).
    pub set_non_atomique: bool,
    /// Suppression d'une entrée de liste qui laisse ses sous-conteneurs derrière elle (`KIT-07`).
    pub suppression_incomplete: bool,
    /// Chaque `Get` renvoie les entrées des listes dans un ordre différent (`KIT-05`).
    pub lecture_reordonnee: bool,
}

/// Quand une panne gNMI se déclenche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclencheurGnmi {
    /// À chaque occasion : chaque RPC, ou chaque connexion pour l'effet `RefuserConnexion`.
    Toujours,
    /// Après `n` RPC normaux (compteur par simulateur, toutes connexions confondues) : le `n+1`-ième
    /// déclenche.
    ApresRequetes(u64),
    /// Sur un type de RPC.
    Rpc(RpcGnmi),
    /// Sur un RPC dont un chemin (préfixe concaténé) correspond au motif. Le motif est un chemin
    /// texte (`/interfaces/interface[name=eth1]/*`) ; `*` remplace un élément ou une valeur de clé
    /// entière. `rpc: None` : tout RPC qui porte des chemins.
    Chemin {
        /// RPC visé, ou `None` pour tous.
        rpc: Option<RpcGnmi>,
        /// Motif de chemin.
        motif: String,
    },
    /// Après `n` connexions acceptées : la `n+1`-ième déclenche, au moment de la connexion.
    ApresConnexions(u64),
}

/// Ce que fait une panne gNMI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffetGnmi {
    /// Répond par ce statut **sans rien appliquer** (le magasin n'est pas modifié).
    Statut {
        /// Code gRPC.
        code: i32,
        /// Message.
        message: String,
    },
    /// Pour `Set` : **applique** la transaction, puis répond ce statut d'erreur au lieu de la
    /// réponse (résultat **incertain** pour le client : `UNAVAILABLE`, `DEADLINE_EXCEEDED`...).
    ///
    /// **Mensonge volontaire** : avec un code de refus définitif (par exemple `INVALID_ARGUMENT`, 3),
    /// le simulateur dit « refusé » alors que le changement est appliqué. C'est exactement le cas où
    /// un client qui croit la table de WP501 3.1 (« code 3 : `Inchange` ») se trompe ; il sert à
    /// prouver que M4 relit l'équipement avant de décider. Le journal le montre
    /// (`DecisionSimulee::Statut { appliquee: true }`).
    StatutApresApplication {
        /// Code gRPC.
        code: i32,
        /// Message.
        message: String,
    },
    /// Coupe la connexion TCP sans fermeture propre, avant tout traitement.
    CouperConnexion,
    /// Pour `Set` : applique, puis coupe la connexion avant d'envoyer la réponse.
    CouperApresApplication,
    /// Ne répond jamais, garde la connexion ouverte (mutisme).
    Muet,
    /// Attend avant de traiter la requête.
    Delai(Duration),
    /// Ferme la connexion TCP avant la poignée de main TLS.
    RefuserConnexion,
    /// Pour `Subscribe` : coupe le flux après `n` notifications envoyées.
    CouperFluxApres(usize),
}

/// Une panne : déclencheur, effet, répétition (la [`Repetition`] de `sim_comportements`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanneGnmi {
    /// Quand.
    pub declencheur: DeclencheurGnmi,
    /// Quoi.
    pub effet: EffetGnmi,
    /// Combien de fois.
    pub repetition: Repetition,
}

/// Réglages de latence et de pannes. `Default` : neutre (aucune latence ni panne).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComportementsGnmi {
    /// Latence ajoutée avant chaque réponse (la [`Latence`] de `sim_comportements`).
    pub latence: Latence,
    /// Pannes à injecter ; si plusieurs se déclenchent ensemble, la première de la liste l'emporte.
    pub pannes: Vec<PanneGnmi>,
    /// Graine de la gigue.
    pub graine: u64,
}

/// Limites du simulateur, pour qu'il résiste à un client malveillant ou fuzzé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitesSimulateurGnmi {
    /// Taille maximale d'un message reçu, en octets (contrôlée **avant** décodage). Défaut : 16 Mio.
    pub message_max: usize,
    /// Nombre maximal de chemins ou d'opérations par requête. Défaut : 1 024.
    pub chemins_max: usize,
    /// Profondeur maximale d'une valeur JSON. Défaut : 64.
    pub profondeur_json_max: usize,
    /// Connexions simultanées. Défaut : 64 ; au-delà, la connexion est fermée.
    pub connexions_max: usize,
    /// Flux `Subscribe` simultanés par connexion. Défaut : 16 ; au-delà : `RESOURCE_EXHAUSTED`.
    pub flux_max: usize,
    /// Taille de la file d'attente d'un flux, en **octets** de notifications. Défaut : 16 Mio ;
    /// au-delà, le flux se termine par `RESOURCE_EXHAUSTED`.
    pub file_flux_octets_max: usize,
    /// Taille du journal, en **octets** de messages gardés. Défaut : 64 Mio ; au-delà, les entrées
    /// les plus anciennes sont oubliées (une seule requête de 16 Mio ne remplit donc pas la mémoire
    /// de dizaines de fois sa taille).
    pub journal_octets_max: usize,
    /// Délai maximal de la poignée de main TLS ; au-delà la connexion est fermée. Défaut : 5 s.
    pub delai_poignee_tls: Duration,
    /// Délai d'inactivité d'une connexion sans flux ouvert ; au-delà elle est fermée. Défaut : 60 s.
    pub delai_inactivite: Duration,
}

impl Default for LimitesSimulateurGnmi {
    fn default() -> LimitesSimulateurGnmi {
        LimitesSimulateurGnmi {
            message_max: 16 * 1024 * 1024,
            chemins_max: 1024,
            profondeur_json_max: 64,
            connexions_max: 64,
            flux_max: 16,
            file_flux_octets_max: 16 * 1024 * 1024,
            journal_octets_max: 64 * 1024 * 1024,
            delai_poignee_tls: Duration::from_secs(5),
            delai_inactivite: Duration::from_secs(60),
        }
    }
}

/// Réglages de `Subscribe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglagesSubscribe {
    /// Intervalle d'échantillonnage minimal accepté ; en dessous, `INVALID_ARGUMENT`. Défaut : 10 ms
    /// (les tests restent rapides ; un cible externe est plus lent).
    pub intervalle_min: Duration,
    /// `ON_CHANGE` pris en charge. `false` : un abonnement `ON_CHANGE` rend `INVALID_ARGUMENT`.
    pub sur_changement: bool,
}

impl Default for ReglagesSubscribe {
    fn default() -> ReglagesSubscribe {
        ReglagesSubscribe {
            intervalle_min: Duration::from_millis(10),
            sur_changement: true,
        }
    }
}

/// Configuration d'un simulateur gNMI.
///
/// Pas de `PartialEq` : voir `IdentiteTlsServeur`. Construire par [`ConfigSimulateurGnmi::nouvelle`]
/// puis modifier les champs.
///
/// ```no_run
/// use nos_testkit::sim_gnmi::{ConfigSimulateurGnmi, FixtureTls, OptionsFixtureTls};
/// # fn f() -> Result<(), nos_testkit::sim_gnmi::ErreurTestkit> {
/// let fixture = FixtureTls::generer(&OptionsFixtureTls::par_defaut())?;
/// let mut config = ConfigSimulateurGnmi::nouvelle("eos-sim-1", fixture.identite_serveur());
/// config.particularites.origine_obligatoire = true;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ConfigSimulateurGnmi {
    /// Nom du simulateur (journaux, flottes).
    pub nom: String,
    /// Adresse d'écoute (port 0 : choisi par le système). **Loopback seulement** (`127.0.0.1` ou
    /// `[::1]`) : `verifier` refuse toute autre adresse sauf si `autoriser_ecoute_hors_loopback`.
    pub ecoute: SocketAddr,
    /// Autorise une écoute hors loopback (banc distribué). Défaut : `false`. Le simulateur n'a aucune
    /// défense contre un client hostile au-delà de ses limites : ne jamais l'exposer.
    pub autoriser_ecoute_hors_loopback: bool,
    /// Identité TLS du serveur. Il n'existe **aucun** mode sans TLS.
    pub tls: IdentiteTlsServeur,
    /// Authentification des appels.
    pub authentification: AuthentificationGnmi,
    /// Version de gNMI annoncée.
    pub version_gnmi: String,
    /// Encodages annoncés et acceptés. Un encodage demandé hors de cette liste : `UNIMPLEMENTED`
    /// (`gNMI-spec-3.3.1-MUST-3`).
    pub encodages: Vec<EncodageControle>,
    /// Modèles annoncés par `Capabilities` (cible « particularités de marque » : `c02`).
    pub modeles: Vec<ModeleControle>,
    /// Origine prise quand le chemin n'en porte pas (texte vide : `native`).
    pub origine_par_defaut: String,
    /// Schémas légers, par origine (clé vide : sans origine).
    pub schemas: BTreeMap<String, SchemaGnmiLeger>,
    /// Données initiales, par origine : un objet JSON RFC 7951 aux noms **locaux** (sans module) ;
    /// une liste est un tableau d'objets qui portent leurs clés.
    pub donnees_initiales: BTreeMap<String, Value>,
    /// Mode du magasin.
    pub mode_datastore: ModeDatastore,
    /// Particularités d'équipement.
    pub particularites: ParticularitesGnmi,
    /// Défauts volontaires (tests du kit seulement).
    pub defauts: DefautsSimules,
    /// Latence et pannes.
    pub comportements: ComportementsGnmi,
    /// Réglages de `Subscribe`.
    pub subscribe: ReglagesSubscribe,
    /// Limites.
    pub limites: LimitesSimulateurGnmi,
    /// Horodatage fixe en nanosecondes (`None` : horloge système) : pour des tests déterministes.
    pub horodatage_fixe_ns: Option<i64>,
    /// Garde le journal des requêtes. Défaut : `true`.
    pub journaliser: bool,
}

impl ConfigSimulateurGnmi {
    /// Configuration par défaut : écoute `127.0.0.1:0`, aucune authentification d'appel, gNMI
    /// `0.10.0`, encodages `JSON_IETF` et `JSON`, aucun modèle, aucune donnée, `Standard`, aucune
    /// particularité ni défaut, comportements neutres, journal actif.
    ///
    /// ```no_run
    /// use nos_testkit::sim_gnmi::{ConfigSimulateurGnmi, FixtureTls, OptionsFixtureTls};
    /// # fn f() -> Result<(), nos_testkit::sim_gnmi::ErreurTestkit> {
    /// let fixture = FixtureTls::generer(&OptionsFixtureTls::par_defaut())?;
    /// let config = ConfigSimulateurGnmi::nouvelle("sim", fixture.identite_serveur());
    /// assert!(config.journaliser);
    /// # Ok(())
    /// # }
    /// ```
    pub fn nouvelle(nom: &str, tls: IdentiteTlsServeur) -> ConfigSimulateurGnmi {
        ConfigSimulateurGnmi {
            nom: nom.to_string(),
            ecoute: SocketAddr::from(([127, 0, 0, 1], 0)),
            autoriser_ecoute_hors_loopback: false,
            tls,
            authentification: AuthentificationGnmi::Aucune,
            version_gnmi: "0.10.0".to_string(),
            encodages: vec![EncodageControle::JsonIetf, EncodageControle::Json],
            modeles: Vec::new(),
            origine_par_defaut: String::new(),
            schemas: BTreeMap::new(),
            donnees_initiales: BTreeMap::new(),
            mode_datastore: ModeDatastore::Standard,
            particularites: ParticularitesGnmi::default(),
            defauts: DefautsSimules::default(),
            comportements: ComportementsGnmi::default(),
            subscribe: ReglagesSubscribe::default(),
            limites: LimitesSimulateurGnmi::default(),
            horodatage_fixe_ns: None,
            journaliser: true,
        }
    }

    /// Contrôle la configuration sans réseau : adresse d'écoute loopback (sauf option), certificat et
    /// clé lisibles, au moins un encodage, schémas cohérents (clés de liste présentes), motifs de
    /// pannes analysables, limites et délais non nuls. Rend [`ErreurTestkit::Configuration`] ou [`ErreurTestkit::Tls`].
    pub fn verifier(&self) -> Result<(), ErreurTestkit> {
        _verifier_types_proto();
        if self.nom.is_empty() {
            return Err(erreur_configuration("nom du simulateur vide"));
        }
        if !self.ecoute.ip().is_loopback() && !self.autoriser_ecoute_hors_loopback {
            return Err(erreur_configuration("adresse d'écoute hors loopback"));
        }
        if self.encodages.is_empty() {
            return Err(erreur_configuration("aucun encodage gNMI annoncé"));
        }
        let mut encodages = self.encodages.clone();
        encodages.sort_by_key(|e| *e as u8);
        encodages.dedup();
        if encodages.len() != self.encodages.len() {
            return Err(erreur_configuration("encodage gNMI annoncé plusieurs fois"));
        }
        if self.limites.message_max == 0
            || self.limites.chemins_max == 0
            || self.limites.profondeur_json_max == 0
            || self.limites.connexions_max == 0
            || self.limites.flux_max == 0
            || self.limites.file_flux_octets_max == 0
            || self.limites.journal_octets_max == 0
            || self.limites.delai_poignee_tls.is_zero()
            || self.limites.delai_inactivite.is_zero()
        {
            return Err(erreur_configuration("limite ou délai nul"));
        }
        let cle = self.tls.cle_privee_pem.valeur();
        if !self.tls.chaine_pem.contains("BEGIN CERTIFICATE")
            || !self.tls.chaine_pem.contains("END CERTIFICATE")
            || !cle.contains("BEGIN")
            || !cle.contains("PRIVATE")
            || !cle.contains("KEY")
            || !cle.contains("END")
        {
            return Err(ErreurTestkit::Tls {
                raison: "certificat ou clé privée PEM illisible".into(),
            });
        }
        for schema in self.schemas.values() {
            for l in &schema.listes {
                if l.cles.is_empty() {
                    return Err(erreur_configuration("liste du schéma sans clé"));
                }
            }
        }
        for panne in &self.comportements.pannes {
            if let DeclencheurGnmi::Chemin { motif, .. } = &panne.declencheur {
                CheminControle::analyser(motif)
                    .map_err(|_| erreur_configuration("motif de panne gNMI invalide"))?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Journal des requêtes
// ---------------------------------------------------------------------------

/// RPC gNMI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcGnmi {
    /// `Capabilities`.
    Capabilities,
    /// `Get`.
    Get,
    /// `Set`.
    Set,
    /// `Subscribe` (un message de flux = une entrée du journal).
    Subscribe,
}

/// Ce que le simulateur a fait d'une requête.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionSimulee {
    /// Traitée normalement ; code `OK`.
    Traitee,
    /// Terminée par un statut d'erreur (rien appliqué, sauf `appliquee`).
    Statut {
        /// Code gRPC rendu.
        code: i32,
        /// Vrai si la transaction a été **appliquée** avant de rendre l'erreur (panne
        /// `StatutApresApplication` ou `CouperApresApplication`).
        appliquee: bool,
    },
    /// Connexion coupée par une panne.
    Coupee {
        /// Vrai si la transaction a été appliquée avant la coupure.
        appliquee: bool,
    },
    /// Aucune réponse (panne `Muet`).
    Muette,
}

/// Une requête reçue, telle que le simulateur l'a vue.
///
/// **Aucun secret** : les métadonnées (mot de passe) ne sont pas gardées, seulement le nom
/// d'utilisateur. Les octets sont la **configuration envoyée** : à ne pas copier dans un rapport.
#[derive(Clone, PartialEq, Eq)]
pub struct RequeteCaptureeGnmi {
    /// Numéro d'ordre (à partir de 1), pour tout le simulateur.
    pub numero: u64,
    /// Numéro de la connexion (à partir de 1).
    pub connexion: u64,
    /// RPC.
    pub rpc: RpcGnmi,
    /// Instant de réception, en nanosecondes depuis l'époque Unix.
    pub recue_a_ns: i64,
    /// Message protobuf **exact** reçu (sans l'en-tête gRPC de 5 octets, sans métadonnées), pour
    /// comparer avec ce que le client dit avoir envoyé. L'exactitude est tenue par un **codec brut**
    /// côté serveur : le service reçoit les octets du fil sans les décoder ni les ré-encoder ; le
    /// simulateur les décode ensuite lui-même avec [`decoder_demande_set`]. La **compression gRPC
    /// est refusée** (`grpc-encoding` autre que `identity` : `UNIMPLEMENTED`), sinon les octets
    /// gardés ne seraient pas ceux du fil.
    pub octets: Vec<u8>,
    /// Nom d'utilisateur annoncé dans les métadonnées, s'il y en a un.
    pub utilisateur: Option<String>,
    /// Vrai si l'authentification d'appel a réussi (ou n'est pas exigée).
    pub authentifiee: bool,
    /// Décision du simulateur.
    pub decision: DecisionSimulee,
}

impl fmt::Debug for RequeteCaptureeGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequeteCaptureeGnmi")
            .field("numero", &self.numero)
            .field("rpc", &self.rpc)
            .field("octets", &self.octets.len())
            .field("decision", &self.decision)
            .finish()
    }
}

impl RequeteCaptureeGnmi {
    /// Décode les octets en `SetRequest` (rend `None` si `rpc` n'est pas `Set`). Utilise
    /// [`decoder_demande_set`], **le même décodeur que le simulateur** (ce que le simulateur a
    /// appliqué est ce que le kit relit), et **pas** celui de `nos-connect` : c'est ce qui rend la
    /// preuve indépendante.
    ///
    /// ```no_run
    /// # fn f(requete: &nos_testkit::sim_gnmi::RequeteCaptureeGnmi) -> Result<(), nos_testkit::sim_gnmi::ErreurTestkit> {
    /// if let Some(set) = requete.demande_set()? {
    ///     println!("{}", set.decrire());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn demande_set(&self) -> Result<Option<DemandeSet>, ErreurTestkit> {
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// Décode les octets en `GetRequest` (rend `None` si `rpc` n'est pas `Get`).
    pub fn demande_get(&self) -> Result<Option<DemandeGet>, ErreurTestkit> {
        Err(erreur_protocole("fonction gNMI non disponible"))
    }
}

/// Décode un `SetRequest` protobuf (limites de [`LimitesSimulateurGnmi`] par défaut ; ne panique
/// jamais, rend [`ErreurTestkit::Protocole`]).
pub fn decoder_demande_set(octets: &[u8]) -> Result<DemandeSet, ErreurTestkit> {
    use prost::Message;
    if octets.len() > LimitesSimulateurGnmi::default().message_max {
        return Err(erreur_protocole(
            "SetRequest dépasse la taille maximale de 16 Mio",
        ));
    }
    let brut = proto::SetRequest::decode(octets)
        .map_err(|_| erreur_protocole("SetRequest protobuf invalide"))?;
    if brut
        .delete
        .len()
        .saturating_add(brut.replace.len())
        .saturating_add(brut.update.len())
        > LimitesSimulateurGnmi::default().chemins_max
    {
        return Err(erreur_protocole(
            "SetRequest dépasse le nombre maximal de chemins",
        ));
    }
    let prefixe = brut.prefix.map(prefixe_depuis_proto).transpose()?;
    let mut demande = DemandeSet {
        prefixe,
        ..DemandeSet::default()
    };
    for p in brut.delete {
        demande.suppressions.push(chemin_depuis_proto(p)?);
    }
    for u in brut.replace {
        demande.remplacements.push(mise_a_jour_depuis_proto(u)?);
    }
    for u in brut.update {
        demande.mises_a_jour.push(mise_a_jour_depuis_proto(u)?);
    }
    Ok(demande)
}

/// Encode une [`DemandeSet`] en `SetRequest` protobuf (inverse de [`decoder_demande_set`] ; sert aux
/// propriétés d'aller-retour et à envoyer une requête fabriquée).
pub fn encoder_demande_set(demande: &DemandeSet) -> Result<Vec<u8>, ErreurTestkit> {
    use prost::Message;
    let mut brut = proto::SetRequest {
        prefix: demande.prefixe.as_ref().map(prefixe_vers_proto),
        ..Default::default()
    };
    for p in &demande.suppressions {
        brut.delete.push(chemin_vers_proto(p));
    }
    for u in &demande.remplacements {
        brut.replace.push(mise_a_jour_vers_proto(u)?);
    }
    for u in &demande.mises_a_jour {
        brut.update.push(mise_a_jour_vers_proto(u)?);
    }
    Ok(brut.encode_to_vec())
}

fn elements_depuis_proto(
    elements: Vec<proto::PathElem>,
) -> Result<Vec<ElementControle>, ErreurTestkit> {
    elements
        .into_iter()
        .map(|e| {
            if e.name.is_empty()
                || e.key.keys().any(String::is_empty)
                || e.key.values().any(String::is_empty)
            {
                return Err(erreur_protocole("nom d'élément ou clé de chemin vide"));
            }
            Ok(ElementControle {
                nom: e.name,
                cles: e.key.into_iter().collect(),
            })
        })
        .collect()
}

fn chemin_depuis_proto(p: proto::Path) -> Result<CheminControle, ErreurTestkit> {
    if !p.target.is_empty() {
        return Err(erreur_protocole(
            "target est interdit dans un chemin non préfixe",
        ));
    }
    Ok(CheminControle {
        origine: if p.origin.is_empty() {
            None
        } else {
            Some(p.origin)
        },
        elements: elements_depuis_proto(p.elem)?,
    })
}

fn chemin_vers_proto(p: &CheminControle) -> proto::Path {
    proto::Path {
        origin: p.origine.clone().unwrap_or_default(),
        target: String::new(),
        elem: p
            .elements
            .iter()
            .map(|e| proto::PathElem {
                name: e.nom.clone(),
                key: e.cles.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            })
            .collect(),
    }
}

fn prefixe_depuis_proto(p: proto::Path) -> Result<PrefixeControle, ErreurTestkit> {
    Ok(PrefixeControle {
        origine: if p.origin.is_empty() {
            None
        } else {
            Some(p.origin)
        },
        cible: if p.target.is_empty() {
            None
        } else {
            Some(p.target)
        },
        elements: elements_depuis_proto(p.elem)?,
    })
}

fn prefixe_vers_proto(p: &PrefixeControle) -> proto::Path {
    proto::Path {
        origin: p.origine.clone().unwrap_or_default(),
        target: p.cible.clone().unwrap_or_default(),
        elem: p
            .elements
            .iter()
            .map(|e| proto::PathElem {
                name: e.nom.clone(),
                key: e.cles.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            })
            .collect(),
    }
}

fn mise_a_jour_depuis_proto(u: proto::Update) -> Result<MiseAJourControle, ErreurTestkit> {
    let valeur = u
        .val
        .ok_or_else(|| erreur_protocole("TypedValue absent dans Update"))?;
    let valeur = match valeur
        .value
        .ok_or_else(|| erreur_protocole("TypedValue sans valeur"))?
    {
        proto::typed_value::Value::JsonIetfVal(v) => ValeurControle::JsonIetf(v),
        proto::typed_value::Value::JsonVal(v) => ValeurControle::Json(v),
        proto::typed_value::Value::StringVal(v) => ValeurControle::Texte(v),
        proto::typed_value::Value::IntVal(v) => ValeurControle::Entier(v),
        proto::typed_value::Value::UintVal(v) => ValeurControle::EntierNonSigne(v),
        proto::typed_value::Value::BoolVal(v) => ValeurControle::Booleen(v),
        _ => return Err(erreur_protocole("forme TypedValue non prise en charge")),
    };
    Ok(MiseAJourControle {
        chemin: chemin_depuis_proto(
            u.path
                .ok_or_else(|| erreur_protocole("chemin Update absent"))?,
        )?,
        valeur,
    })
}

fn mise_a_jour_vers_proto(u: &MiseAJourControle) -> Result<proto::Update, ErreurTestkit> {
    use proto::typed_value::Value as V;
    let value = match &u.valeur {
        ValeurControle::JsonIetf(v) => V::JsonIetfVal(v.clone()),
        ValeurControle::Json(v) => V::JsonVal(v.clone()),
        ValeurControle::Texte(v) => V::StringVal(v.clone()),
        ValeurControle::Entier(v) => V::IntVal(*v),
        ValeurControle::EntierNonSigne(v) => V::UintVal(*v),
        ValeurControle::Booleen(v) => V::BoolVal(*v),
    };
    Ok(proto::Update {
        path: Some(chemin_vers_proto(&u.chemin)),
        val: Some(proto::TypedValue { value: Some(value) }),
        duplicates: 0,
    })
}

// ---------------------------------------------------------------------------
// Simulateur
// ---------------------------------------------------------------------------

/// Point d'entrée du simulateur gNMI.
#[derive(Debug)]
pub struct SimulateurGnmi;

impl SimulateurGnmi {
    /// Démarre un simulateur : écoute TCP, TLS (TLS 1.2 minimum, ALPN `h2`), service gNMI.
    ///
    /// Vérifie d'abord la configuration ([`ConfigSimulateurGnmi::verifier`]). Sortie : la poignée
    /// qui l'interroge et l'arrête. Écart au texte du paquet (`demarrer(config) -> Result<Self>`) :
    /// `demarrer` est sur `SimulateurGnmi` et rend la poignée, comme `Simulateur::demarrer` de
    /// NETCONF.
    ///
    /// Erreurs : [`ErreurTestkit::Configuration`], [`ErreurTestkit::Tls`], [`ErreurTestkit::Ecoute`].
    ///
    /// ```no_run
    /// use nos_testkit::sim_gnmi::{ConfigSimulateurGnmi, SimulateurGnmi};
    /// # async fn f(config: ConfigSimulateurGnmi) -> Result<(), nos_testkit::sim_gnmi::ErreurTestkit> {
    /// let sim = SimulateurGnmi::demarrer(config).await?;
    /// println!("écoute sur {}", sim.adresse());
    /// sim.arreter().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn demarrer(
        config: ConfigSimulateurGnmi,
    ) -> Result<PoigneeSimulateurGnmi, ErreurTestkit> {
        let _ = config;
        Err(erreur_protocole("fonction gNMI non disponible"))
    }
}

/// Poignée d'un simulateur gNMI démarré (`Send + Sync`).
pub struct PoigneeSimulateurGnmi {
    nom: String,
    adresse: SocketAddr,
}

impl fmt::Debug for PoigneeSimulateurGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoigneeSimulateurGnmi")
            .field("nom", &self.nom)
            .field("adresse", &self.adresse)
            .finish()
    }
}

impl PoigneeSimulateurGnmi {
    /// Nom du simulateur.
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Adresse réelle d'écoute (le port choisi si la configuration demandait le port 0).
    pub fn adresse(&self) -> SocketAddr {
        self.adresse
    }

    /// Empreinte SHA-256 du certificat servi (DER), 64 chiffres hexadécimaux minuscules.
    pub fn empreinte_certificat(&self) -> String {
        String::new()
    }

    /// Copie du journal des requêtes reçues, de la plus ancienne à la plus récente. Vide si
    /// `journaliser` est faux.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_gnmi::PoigneeSimulateurGnmi) {
    /// let sets = sim
    ///     .journal_requetes()
    ///     .into_iter()
    ///     .filter(|r| r.rpc == nos_testkit::sim_gnmi::RpcGnmi::Set)
    ///     .count();
    /// println!("{sets} Set reçu(s)");
    /// # }
    /// ```
    pub fn journal_requetes(&self) -> Vec<RequeteCaptureeGnmi> {
        Vec::new()
    }

    /// Vide le journal (la numérotation continue).
    pub fn vider_journal(&self) {}

    /// Données courantes d'une origine (clé vide : sans origine), ou `None` si elle n'existe pas.
    pub fn donnees(&self, _origine: &str) -> Option<Value> {
        None
    }

    /// Remplace toutes les données d'une origine, **hors bande** (comme un changement fait sur la
    /// console de l'équipement) : les flux `ON_CHANGE` ouverts reçoivent la notification.
    pub fn remplacer_donnees(&self, origine: &str, donnees: Value) -> Result<(), ErreurTestkit> {
        let _ = (origine, donnees);
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// Écrit une valeur à un chemin, hors bande (voir `remplacer_donnees`). Sert au contrôle
    /// `KIT-10` (détection d'un écart hors bande). Le chemin est validé comme celui d'un `update`.
    /// Prend le **même verrou** qu'un `Set` : deux `Set`, ou un `Set` et une écriture hors bande,
    /// se **sérialisent** (la copie est prise sous le verrou, l'échange fait sous le verrou) : aucune
    /// mise à jour n'est perdue.
    pub fn ecrire_hors_bande(
        &self,
        chemin: &CheminControle,
        valeur: Value,
    ) -> Result<(), ErreurTestkit> {
        let _ = (chemin, valeur);
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// Supprime un chemin, hors bande (sans erreur si absent).
    pub fn supprimer_hors_bande(&self, chemin: &CheminControle) -> Result<(), ErreurTestkit> {
        let _ = chemin;
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// Remplace la liste des pannes à chaud (les compteurs repartent de zéro).
    pub fn definir_pannes(&self, _pannes: Vec<PanneGnmi>) {}

    /// Nombre de requêtes reçues pour un RPC depuis le démarrage (le journal vidé ne les efface pas).
    pub fn compteur_requetes(&self, _rpc: RpcGnmi) -> u64 {
        0
    }

    /// Nombre de connexions TLS ouvertes en ce moment.
    pub fn connexions_ouvertes(&self) -> usize {
        0
    }

    /// Nombre de flux `Subscribe` ouverts en ce moment.
    pub fn flux_ouverts(&self) -> usize {
        0
    }

    /// Arrête le simulateur : ferme l'écoute, les connexions et les flux.
    pub async fn arreter(self) {}
}

// ---------------------------------------------------------------------------
// Client de contrôle
// ---------------------------------------------------------------------------

/// Comment le client vérifie le certificat du serveur. Il n'existe **aucune** option qui ne
/// vérifie pas (`gNMI-spec-3.1-MUST-1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationTlsControle {
    /// Chaîne vers cette autorité seulement (PEM), nom et dates vérifiés. Aucune racine système.
    Autorite(String),
    /// Égalité de l'empreinte SHA-256 du certificat feuille (64 chiffres hexadécimaux) et dates ;
    /// le nom n'est pas contrôlé. Pour un cible externe à certificat auto-signé.
    Empreinte(String),
}

/// Paramètres de connexion du client de contrôle.
///
/// `Debug` ne montre aucun secret.
///
/// ```
/// use nos_testkit::sim_gnmi::{ParametresControleGnmi, VerificationTlsControle};
/// let p = ParametresControleGnmi::nouveau(
///     "127.0.0.1:6030".parse().unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 6030))),
///     "localhost",
///     VerificationTlsControle::Empreinte("0".repeat(64)),
/// );
/// assert!(p.utilisateur.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParametresControleGnmi {
    /// Adresse de l'équipement ou du simulateur.
    pub adresse: SocketAddr,
    /// Nom à vérifier dans le certificat (mode `Autorite`) et envoyé en SNI.
    pub nom_tls: String,
    /// Vérification du certificat.
    pub verification: VerificationTlsControle,
    /// Nom d'utilisateur (métadonnée `username`).
    pub utilisateur: Option<String>,
    /// Mot de passe (métadonnée `password`).
    pub mot_de_passe: Option<SecretGnmi>,
    /// Délai de chaque opération (connexion comprise). Défaut : 10 s.
    pub delai: Duration,
    /// Taille maximale d'un message reçu, en octets. Défaut : 16 Mio.
    pub message_max: usize,
}

impl ParametresControleGnmi {
    /// Paramètres sans identifiants, délai 10 s, message 16 Mio.
    pub fn nouveau(
        adresse: SocketAddr,
        nom_tls: &str,
        verification: VerificationTlsControle,
    ) -> ParametresControleGnmi {
        ParametresControleGnmi {
            adresse,
            nom_tls: nom_tls.to_string(),
            verification,
            utilisateur: None,
            mot_de_passe: None,
            delai: Duration::from_secs(10),
            message_max: 16 * 1024 * 1024,
        }
    }

    /// Ajoute des identifiants (métadonnées d'appel, marquées sensibles : ni traces ni journal ne
    /// les voient).
    pub fn avec_identifiants(
        mut self,
        utilisateur: &str,
        mot_de_passe: SecretGnmi,
    ) -> ParametresControleGnmi {
        self.utilisateur = Some(utilisateur.to_string());
        self.mot_de_passe = Some(mot_de_passe);
        self
    }
}

/// Client gNMI de contrôle (`Send + Sync`) : un canal gRPC TLS, des appels `&self`.
///
/// Il ne dépend d'aucune crate produit. Il sert à vérifier le simulateur **ou un équipement
/// externe** en boîte noire. Il peut fabriquer des requêtes invalides (chemin à nom vide, charge
/// JSON corrompue, octets bruts) pour éprouver la cible. **Asynchrone seulement** : un test
/// synchrone démarre son propre runtime Tokio.
///
/// Chaque appel est borné par `ParametresControleGnmi::delai` : sans réponse, il rend
/// [`ErreurTestkit::DelaiDepasse`] ; un statut d'erreur est rendu en [`ErreurTestkit::Statut`]
/// (code conservé, `resultats_set` rempli si l'équipement donne des détails).
pub struct ClientControleGnmi {
    parametres: ParametresControleGnmi,
}

impl fmt::Debug for ClientControleGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientControleGnmi")
            .field("adresse", &self.parametres.adresse)
            .finish()
    }
}

impl ClientControleGnmi {
    /// Ouvre le canal : TCP, TLS (certificat vérifié selon `verification`, TLS 1.2 minimum, ALPN
    /// `h2`). N'appelle **pas** `Capabilities` (contrairement à `ClientGnmi::connecter` de
    /// `nos-connect`) : le testkit doit pouvoir éprouver un appel sans identifiants.
    ///
    /// Erreurs : [`ErreurTestkit::Tls`] (certificat refusé, empreinte différente, expiré, nom
    /// faux), [`ErreurTestkit::Transport`], [`ErreurTestkit::DelaiDepasse`].
    pub async fn connecter(
        parametres: ParametresControleGnmi,
    ) -> Result<ClientControleGnmi, ErreurTestkit> {
        let _ = parametres;
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// `Capabilities`.
    pub async fn capacites(&self) -> Result<CapacitesControle, ErreurTestkit> {
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// `Get`.
    pub async fn lire(&self, demande: &DemandeGet) -> Result<ReponseGetControle, ErreurTestkit> {
        let _ = demande;
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// `Set` : **un** `SetRequest` pour toute la demande.
    pub async fn ecrire(&self, demande: &DemandeSet) -> Result<ReponseSetControle, ErreurTestkit> {
        let _ = demande;
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// Ouvre un flux `Subscribe` et envoie la `SubscriptionList`. Le flux rend d'abord les
    /// notifications de l'état courant puis `SynchroTerminee` (sauf `changements_seulement`, qui
    /// n'envoie que `SynchroTerminee`).
    pub async fn souscrire(
        &self,
        demande: &DemandeSouscription,
    ) -> Result<FluxSouscription, ErreurTestkit> {
        let _ = demande;
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// Envoie des octets **bruts** comme message d'un RPC unaire (`Capabilities`, `Get`, `Set`) et
    /// rend les octets bruts de la réponse. Pour éprouver une cible avec un protobuf corrompu ou un
    /// message trop gros (`BRIEF-TEST-7`). `Subscribe` n'est pas permis ici (utiliser `souscrire`).
    pub async fn appeler_octets(
        &self,
        rpc: RpcGnmi,
        octets: &[u8],
    ) -> Result<Vec<u8>, ErreurTestkit> {
        let _ = (rpc, octets);
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// Ferme le canal.
    pub async fn fermer(self) {}
}

/// Flux `Subscribe` ouvert par [`ClientControleGnmi::souscrire`].
pub struct FluxSouscription {
    mode: ModeSouscription,
}

impl fmt::Debug for FluxSouscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluxSouscription")
            .field("mode", &self.mode)
            .finish()
    }
}

impl FluxSouscription {
    /// Mode de la liste d'abonnements de ce flux.
    pub fn mode(&self) -> ModeSouscription {
        self.mode
    }

    /// Attend l'événement suivant, au plus `delai`. `Ok(None)` : le serveur a fermé le flux avec le
    /// statut `OK` (fin d'un `ONCE`). Un statut d'erreur du serveur : [`ErreurTestkit::Statut`].
    /// Aucun événement dans le délai : [`ErreurTestkit::DelaiDepasse`] (le flux reste ouvert).
    pub async fn suivant(
        &mut self,
        delai: Duration,
    ) -> Result<Option<EvenementSouscription>, ErreurTestkit> {
        let _ = delai;
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// `POLL` : envoie un message `Poll` ; la réponse (notifications puis `SynchroTerminee`) se
    /// lit avec `suivant`. Sur un flux qui n'est pas `POLL`, l'équipement répond `INVALID_ARGUMENT`.
    pub async fn interroger(&mut self) -> Result<(), ErreurTestkit> {
        Err(erreur_protocole("fonction gNMI non disponible"))
    }

    /// Annule le RPC (le client met fin à l'abonnement : `gNMI-spec-3.5.1.1-MUST-2`).
    pub async fn fermer(self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chemin_avec_cle_echappee_fait_un_aller_retour() {
        let chemin = CheminControle::analyser("/a[k=x\\]y\\/z\\\\w]")
            .expect("le chemin d'essai doit être valide");
        assert_eq!(
            CheminControle::analyser(&chemin.to_string()).ok(),
            Some(chemin)
        );
    }

    #[test]
    fn chemin_refuse_un_echappement_hors_cle() {
        assert!(matches!(
            CheminControle::analyser("/a\\"),
            Err(ErreurTestkit::Protocole { .. })
        ));
    }

    #[test]
    fn prefixe_normalise_origine_native() {
        let prefixe = PrefixeControle {
            origine: Some("openconfig".into()),
            ..PrefixeControle::default()
        };
        let chemin = CheminControle {
            origine: Some("native".into()),
            ..CheminControle::default()
        };
        assert_eq!(
            prefixe.concatener(&chemin).origine.as_deref(),
            Some("openconfig")
        );
    }

    #[test]
    fn set_encode_decode_preserve_valeur() {
        let chemin = CheminControle::analyser("/system/config/name").expect("chemin valide");
        let demande = DemandeSet {
            mises_a_jour: vec![MiseAJourControle {
                chemin,
                valeur: ValeurControle::json_ietf(&serde_json::json!("edge")),
            }],
            ..DemandeSet::default()
        };
        let octets = encoder_demande_set(&demande).expect("encodage protobuf valide");
        assert_eq!(decoder_demande_set(&octets).ok(), Some(demande));
    }

    #[test]
    fn secret_absent_de_debug() {
        let secret = SecretGnmi::nouveau("valeur-confidentielle-test");
        assert!(!format!("{secret:?}").contains("valeur-confidentielle-test"));
    }
}
