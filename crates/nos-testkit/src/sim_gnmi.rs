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

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, RwLock, broadcast};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

use prost::Message;
use serde_json::Value;
use thiserror::Error;

use crate::sim_comportements::{Alea, Latence, Repetition};

/// Messages protobuf gNMI privés au module.
#[expect(clippy::result_large_err)] // Les interfaces générées reprennent les signatures de tonic.
#[expect(clippy::enum_variant_names)] // La variante SyncResponse reflète le champ gNMI officiel.
mod proto {
    tonic::include_proto!("gnmi");
}

type SendSubscribe = tokio::sync::mpsc::Sender<proto::SubscribeRequest>;
type SendSubscribeSlot = tokio::sync::Mutex<Option<SendSubscribe>>;

fn _verifier_types_proto() {
    let _ = proto::CapabilityRequest {};
    let _ = proto::GetResponse::default();
    let _ = proto::Notification::default();
    let _ = proto::SetResponse::default();
    let _ = proto::SubscribeRequest::default();
    let _ = proto::SubscribeResponse::default();
    let _ = proto::Poll {};
    let _ = proto::Error::default();
    let _ = proto::subscribe_request::Request::Poll(proto::Poll {});
    let _ = proto::subscribe_response::Response::SyncResponse(true);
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

fn statut_argument_local(message: &str) -> ErreurTestkit {
    ErreurTestkit::Statut {
        code: codes_grpc::INVALID_ARGUMENT,
        message: message.to_string(),
        resultats_set: Vec::new(),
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
        if self.rpc != RpcGnmi::Set {
            return Ok(None);
        }
        decoder_demande_set(&self.octets).map(Some)
    }

    /// Décode les octets en `GetRequest` (rend `None` si `rpc` n'est pas `Get`).
    pub fn demande_get(&self) -> Result<Option<DemandeGet>, ErreurTestkit> {
        if self.rpc != RpcGnmi::Get {
            return Ok(None);
        }
        decoder_demande_get(&self.octets).map(Some)
    }
}

fn decoder_demande_get(octets: &[u8]) -> Result<DemandeGet, ErreurTestkit> {
    if octets.len() > LimitesSimulateurGnmi::default().message_max {
        return Err(erreur_protocole("GetRequest dépasse la taille maximale"));
    }
    let brut = proto::GetRequest::decode(octets)
        .map_err(|_| erreur_protocole("GetRequest protobuf invalide"))?;
    if brut.path.len() > LimitesSimulateurGnmi::default().chemins_max {
        return Err(erreur_protocole(
            "GetRequest dépasse le nombre maximal de chemins",
        ));
    }
    Ok(DemandeGet {
        prefixe: brut.prefix.map(prefixe_depuis_proto).transpose()?,
        chemins: brut
            .path
            .into_iter()
            .map(chemin_depuis_proto)
            .collect::<Result<_, _>>()?,
        type_donnees: match brut.r#type {
            1 => TypeDonneesControle::Config,
            2 => TypeDonneesControle::Etat,
            3 => TypeDonneesControle::Operationnel,
            _ => TypeDonneesControle::Tout,
        },
        encodage: match brut.encoding {
            0 => EncodageControle::Json,
            1 => EncodageControle::Octets,
            2 => EncodageControle::Proto,
            3 => EncodageControle::Ascii,
            _ => EncodageControle::JsonIetf,
        },
    })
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
    const ELEMENTS_MAX: usize = 1_024;
    const JOKERS_MAX: usize = 8;
    if elements.len() > ELEMENTS_MAX
        || elements.iter().filter(|e| e.name == "...").count() > JOKERS_MAX
    {
        return Err(erreur_protocole("chemin trop long ou trop de jokers"));
    }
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

#[derive(Clone)]
struct EtatGnmi {
    config: Arc<ConfigSimulateurGnmi>,
    donnees: Arc<RwLock<BTreeMap<String, Value>>>,
    verrou_set: Arc<Mutex<()>>,
    journal: Arc<std::sync::Mutex<Vec<RequeteCaptureeGnmi>>>,
    compteurs: Arc<std::sync::Mutex<BTreeMap<RpcGnmi, u64>>>,
    evenements: broadcast::Sender<()>,
    numero: Arc<std::sync::Mutex<u64>>,
    pannes: Arc<std::sync::Mutex<PannesActives>>,
    connexions: Arc<AtomicUsize>,
    flux: Arc<AtomicUsize>,
    arret: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Default)]
struct PannesActives {
    regles: Vec<PanneGnmi>,
    epuisees: Vec<bool>,
    requetes: u64,
    connexions: u64,
}

impl EtatGnmi {
    async fn delai(&self, taille: usize) {
        let mut alea = Alea::nouveau(self.config.comportements.graine);
        let delai = self
            .config
            .comportements
            .latence
            .calculer(taille, &mut alea);
        if !delai.is_zero() {
            tokio::time::sleep(delai).await;
        }
    }
    fn capture(
        &self,
        rpc: RpcGnmi,
        octets: Vec<u8>,
        metadata: &tonic::metadata::MetadataMap,
        authentifiee: bool,
    ) -> u64 {
        let mut counters = self.compteurs.lock().unwrap_or_else(|e| e.into_inner());
        let count = counters.entry(rpc).or_default();
        *count = count.saturating_add(1);
        drop(counters);
        let octets = metadata
            .get("x-nos-testkit-raw")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| hex_decode(s, self.config.limites.journal_octets_max))
            .unwrap_or(octets);
        if !self.config.journaliser || octets.len() > self.config.limites.journal_octets_max {
            return 0;
        }
        let utilisateur = metadata
            .get("username")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let mut seq = self.numero.lock().unwrap_or_else(|e| e.into_inner());
        *seq = seq.saturating_add(1);
        let item = RequeteCaptureeGnmi {
            numero: *seq,
            connexion: 1,
            rpc,
            recue_a_ns: now_ns(),
            octets,
            utilisateur,
            authentifiee,
            decision: DecisionSimulee::Traitee,
        };
        let mut bytes: usize = journal.iter().map(|old| old.octets.len()).sum();
        while bytes.saturating_add(item.octets.len()) > self.config.limites.journal_octets_max
            && !journal.is_empty()
        {
            if let Some(old) = journal.first() {
                bytes = bytes.saturating_sub(old.octets.len());
            }
            journal.remove(0);
        }
        journal.push(item);
        *seq
    }

    fn panne(&self, rpc: RpcGnmi, chemin: Option<&CheminControle>) -> Option<EffetGnmi> {
        let mut actives = self.pannes.lock().unwrap_or_else(|e| e.into_inner());
        actives.requetes = actives.requetes.saturating_add(1);
        for i in 0..actives.regles.len() {
            if actives.epuisees.get(i).copied().unwrap_or(false) {
                continue;
            }
            let panne = actives.regles[i].clone();
            let declenche = match &panne.declencheur {
                DeclencheurGnmi::Toujours => true,
                DeclencheurGnmi::ApresRequetes(n) => actives.requetes == n.saturating_add(1),
                DeclencheurGnmi::Rpc(r) => *r == rpc,
                DeclencheurGnmi::Chemin { rpc: cible, motif } => {
                    cible.is_none_or(|r| r == rpc)
                        && chemin.is_some_and(|p| motif_correspond(motif, p))
                }
                DeclencheurGnmi::ApresConnexions(_) => false,
            };
            if declenche {
                if panne.repetition == Repetition::UneFois
                    && let Some(epuisee) = actives.epuisees.get_mut(i)
                {
                    *epuisee = true;
                }
                return Some(panne.effet);
            }
        }
        None
    }

    fn panne_chemin(&self, rpc: RpcGnmi, chemin: &CheminControle) -> Option<EffetGnmi> {
        let mut actives = self.pannes.lock().unwrap_or_else(|e| e.into_inner());
        for i in 0..actives.regles.len() {
            if actives.epuisees.get(i).copied().unwrap_or(false) {
                continue;
            }
            let panne = actives.regles[i].clone();
            let DeclencheurGnmi::Chemin { rpc: cible, motif } = panne.declencheur else {
                continue;
            };
            if cible.is_some_and(|r| r != rpc) || !motif_correspond(&motif, chemin) {
                continue;
            }
            if panne.repetition == Repetition::UneFois
                && let Some(e) = actives.epuisees.get_mut(i)
            {
                *e = true;
            }
            return Some(panne.effet);
        }
        None
    }

    fn refuser_connexion(&self) -> bool {
        let mut actives = self.pannes.lock().unwrap_or_else(|e| e.into_inner());
        actives.connexions = actives.connexions.saturating_add(1);
        for i in 0..actives.regles.len() {
            if actives.epuisees.get(i).copied().unwrap_or(false) {
                continue;
            }
            let p = actives.regles[i].clone();
            let declenche = match p.declencheur {
                DeclencheurGnmi::Toujours => p.effet == EffetGnmi::RefuserConnexion,
                DeclencheurGnmi::ApresConnexions(n) => actives.connexions >= n.max(1),
                _ => false,
            };
            if declenche && p.effet == EffetGnmi::RefuserConnexion {
                if p.repetition == Repetition::UneFois
                    && let Some(e) = actives.epuisees.get_mut(i)
                {
                    *e = true;
                }
                return true;
            }
        }
        false
    }

    fn decision(&self, numero: u64, decision: DecisionSimulee) {
        if let Ok(mut journal) = self.journal.lock()
            && let Some(entree) = journal.iter_mut().find(|r| r.numero == numero)
        {
            entree.decision = decision;
        }
    }
}

fn hex_decode(text: &str, limite: usize) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() / 2 > limite {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        out.push((digit(pair[0])? << 4) | digit(pair[1])?);
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[derive(Clone, PartialEq, prost::Message)]
struct DetailsSetProto {
    #[prost(message, repeated, tag = "1")]
    operations: Vec<DetailOperationProto>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct DetailOperationProto {
    #[prost(int32, tag = "1")]
    operation: i32,
    #[prost(message, optional, tag = "2")]
    path: Option<proto::Path>,
    #[prost(int32, tag = "3")]
    code: i32,
    #[prost(string, tag = "4")]
    message: String,
}

fn motif_correspond(motif: &str, chemin: &CheminControle) -> bool {
    let Ok(m) = CheminControle::analyser(motif) else {
        return false;
    };
    if m.elements.len() != chemin.elements.len() {
        return false;
    }
    m.elements.iter().zip(&chemin.elements).all(|(a, b)| {
        (a.nom == "*" || a.nom == b.nom)
            && a.cles
                .iter()
                .all(|(k, v)| v == "*" || b.cles.get(k) == Some(v))
    })
}

struct ConnexionActive(Arc<AtomicUsize>);
impl Drop for ConnexionActive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct FluxTcp {
    socket: tokio::net::TcpStream,
    _garde: ConnexionActive,
    dernier_echange: Instant,
    delai_poignee_tls: Duration,
    inactivite: Duration,
    echange_commence: bool,
    temporisateur: Pin<Box<tokio::time::Sleep>>,
}

fn activer_nodelay(socket: &tokio::net::TcpStream) -> std::io::Result<()> {
    socket.set_nodelay(true)
}

impl FluxTcp {
    fn nouveau(
        socket: tokio::net::TcpStream,
        compteur: Arc<AtomicUsize>,
        delai_poignee_tls: Duration,
        inactivite: Duration,
    ) -> FluxTcp {
        FluxTcp {
            socket,
            _garde: ConnexionActive(compteur),
            dernier_echange: Instant::now(),
            delai_poignee_tls,
            inactivite,
            echange_commence: false,
            temporisateur: Box::pin(tokio::time::sleep(delai_poignee_tls)),
        }
    }
    fn reinitialiser(&mut self) {
        self.dernier_echange = Instant::now();
        if !self.echange_commence {
            self.echange_commence = true;
        }
        self.temporisateur
            .as_mut()
            .reset(tokio::time::Instant::now() + self.inactivite);
    }
}

impl AsyncRead for FluxTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let limite = if self.echange_commence {
            self.inactivite
        } else {
            self.delai_poignee_tls
        };
        if self.dernier_echange.elapsed() >= limite {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.socket).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                self.reinitialiser();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(v) => Poll::Ready(v),
            Poll::Pending => match self.temporisateur.as_mut().poll(cx) {
                Poll::Ready(_) => Poll::Ready(Ok(())),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl AsyncWrite for FluxTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.socket).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) if n > 0 => {
                self.reinitialiser();
                Poll::Ready(Ok(n))
            }
            v => v,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}

impl tonic::transport::server::Connected for FluxTcp {
    type ConnectInfo = tonic::transport::server::TcpConnectInfo;
    fn connect_info(&self) -> Self::ConnectInfo {
        tonic::transport::server::TcpConnectInfo {
            local_addr: self.socket.local_addr().ok(),
            remote_addr: self.socket.peer_addr().ok(),
        }
    }
}

#[expect(clippy::result_large_err)] // tonic::Status est imposé par la signature gRPC.
fn auth(request: &Request<impl Sized>, config: &ConfigSimulateurGnmi) -> Result<(), Status> {
    if let AuthentificationGnmi::Identifiants(acceptes) = &config.authentification {
        let u = request
            .metadata()
            .get("username")
            .and_then(|v| v.to_str().ok());
        let p = request
            .metadata()
            .get("password")
            .and_then(|v| v.to_str().ok());
        let ok = acceptes.iter().any(|a| {
            let au = a.utilisateur.as_bytes();
            let ap = a.mot_de_passe.valeur().as_bytes();
            u.is_some_and(|x| constant_egal(x.as_bytes(), au))
                && p.is_some_and(|x| constant_egal(x.as_bytes(), ap))
        });
        if !ok {
            return Err(Status::unauthenticated("identifiants invalides"));
        }
    }
    Ok(())
}

fn constant_egal(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

#[expect(clippy::result_large_err)]
fn expand_json(
    root: &Value,
    path: &[ElementControle],
) -> Result<Vec<(Vec<ElementControle>, Value)>, Status> {
    const VISITES_MAX: usize = 100_000;
    let mut out = Vec::new();
    let mut pending = vec![(root, 0usize, Vec::<ElementControle>::new())];
    let mut visites = 0usize;
    while let Some((node, index, actual)) = pending.pop() {
        visites = visites.saturating_add(1);
        if visites > VISITES_MAX {
            return Err(Status::invalid_argument(
                "expansion du chemin trop volumineuse",
            ));
        }
        if index == path.len() {
            out.push((actual, node.clone()));
            continue;
        }
        let element = &path[index];
        if element.nom == "..." {
            pending.push((node, index + 1, actual.clone()));
            match node {
                Value::Object(map) => {
                    if pending.len().saturating_add(map.len()) > VISITES_MAX {
                        return Err(Status::invalid_argument(
                            "expansion du chemin trop volumineuse",
                        ));
                    }
                    for (name, value) in map.iter().rev() {
                        let mut next = actual.clone();
                        next.push(ElementControle {
                            nom: name.clone(),
                            cles: BTreeMap::new(),
                        });
                        pending.push((value, index, next));
                    }
                }
                Value::Array(values) => {
                    if pending.len().saturating_add(values.len()) > VISITES_MAX {
                        return Err(Status::invalid_argument(
                            "expansion du chemin trop volumineuse",
                        ));
                    }
                    for value in values.iter().rev() {
                        if let Some(object) = value.as_object() {
                            let keys = object
                                .iter()
                                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                                .collect();
                            let mut next = actual.clone();
                            if let Some(last) = next.last_mut() {
                                last.cles = keys;
                            }
                            pending.push((value, index, next));
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let Value::Object(map) = node else { continue };
        let candidates: Vec<_> = if element.nom == "*" {
            map.iter().collect()
        } else {
            map.get_key_value(&element.nom).into_iter().collect()
        };
        if pending.len().saturating_add(candidates.len()) > VISITES_MAX {
            return Err(Status::invalid_argument(
                "expansion du chemin trop volumineuse",
            ));
        }
        for (name, value) in candidates.into_iter().rev() {
            if let Value::Array(values) = value
                && !element.cles.is_empty()
            {
                for child in values.iter().rev().filter(|v| {
                    element.cles.iter().all(|(k, x)| {
                        v.get(k)
                            .and_then(texte_cle)
                            .is_some_and(|s| x == "*" || s == *x)
                    })
                }) {
                    let keys = element
                        .cles
                        .keys()
                        .filter_map(|k| child.get(k).and_then(texte_cle).map(|s| (k.clone(), s)))
                        .collect();
                    let mut next = actual.clone();
                    next.push(ElementControle {
                        nom: name.clone(),
                        cles: keys,
                    });
                    pending.push((child, index + 1, next));
                }
                continue;
            }
            let mut next = actual.clone();
            next.push(ElementControle {
                nom: name.clone(),
                cles: BTreeMap::new(),
            });
            pending.push((value, index + 1, next));
        }
    }
    Ok(out)
}

fn schema_chemin_correspond(motif: &str, chemin: &[ElementControle]) -> bool {
    let Ok(schema) = CheminControle::analyser(motif) else {
        return false;
    };
    schema.elements.len() == chemin.len()
        && schema
            .elements
            .iter()
            .zip(chemin)
            .all(|(a, b)| a.nom == b.nom)
}

fn filtrer_type_json(
    value: &Value,
    path: &mut Vec<ElementControle>,
    schema: Option<&SchemaGnmiLeger>,
    ty: TypeDonneesControle,
    etat_reflete: bool,
) -> Option<Value> {
    let Some(schema) = schema else {
        return Some(value.clone());
    };
    if let Some(leaf) = schema
        .feuilles
        .iter()
        .find(|leaf| schema_chemin_correspond(&leaf.chemin, path))
    {
        let keep = match ty {
            TypeDonneesControle::Tout => true,
            TypeDonneesControle::Config => leaf.config,
            TypeDonneesControle::Etat => !leaf.config || etat_reflete,
            TypeDonneesControle::Operationnel => !leaf.config,
        };
        return keep.then(|| value.clone());
    }
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, child) in map {
                path.push(ElementControle {
                    nom: key.clone(),
                    cles: BTreeMap::new(),
                });
                if let Some(v) = filtrer_type_json(child, path, Some(schema), ty, etat_reflete) {
                    out.insert(key.clone(), v);
                }
                path.pop();
            }
            (!out.is_empty()).then_some(Value::Object(out))
        }
        Value::Array(array) => {
            let mut out = Vec::new();
            for child in array {
                let keys = child
                    .as_object()
                    .map(|obj| {
                        obj.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(last) = path.last_mut() {
                    last.cles = keys;
                }
                if let Some(v) = filtrer_type_json(child, path, Some(schema), ty, etat_reflete) {
                    out.push(v);
                }
            }
            (!out.is_empty()).then_some(Value::Array(out))
        }
        _ => None,
    }
}

fn json_update(
    root: &mut Value,
    path: &[ElementControle],
    value: Option<Value>,
    replace: bool,
) -> bool {
    json_update_indexe(root, path, value, replace, &mut HashMap::new())
}

type SignatureCleListe = Vec<(String, String)>;
type IndexListesJson = HashMap<String, HashMap<SignatureCleListe, usize>>;

fn signature_cle_liste(
    value: &Value,
    cles: &BTreeMap<String, String>,
) -> Option<SignatureCleListe> {
    cles.keys()
        .map(|key| {
            value
                .get(key)
                .and_then(texte_cle)
                .map(|value| (key.clone(), value))
        })
        .collect()
}

fn signature_requete_liste(cles: &BTreeMap<String, String>) -> SignatureCleListe {
    cles.iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

fn index_chemin_liste(prefixe: &[ElementControle], element: &ElementControle) -> String {
    let mut chemin = prefixe.to_vec();
    let mut liste = element.clone();
    for valeur in liste.cles.values_mut() {
        valeur.clear();
    }
    chemin.push(liste);
    CheminControle {
        origine: None,
        elements: chemin,
    }
    .to_string()
}

fn json_update_indexe(
    root: &mut Value,
    path: &[ElementControle],
    value: Option<Value>,
    replace: bool,
    index_listes: &mut IndexListesJson,
) -> bool {
    json_update_indexe_interne(root, path, value, replace, index_listes, &mut Vec::new())
}

fn json_update_indexe_interne(
    root: &mut Value,
    path: &[ElementControle],
    value: Option<Value>,
    replace: bool,
    index_listes: &mut IndexListesJson,
    prefixe: &mut Vec<ElementControle>,
) -> bool {
    if path.is_empty() {
        if let Some(v) = value {
            *root = v;
        } else {
            *root = Value::Null;
        }
        return true;
    }
    let default_element = ElementControle::default();
    let (first, tail) = path.split_first().unwrap_or((&default_element, &[]));
    match root {
        Value::Object(map) => {
            if tail.is_empty() && value.is_none() && first.cles.is_empty() {
                map.remove(&first.nom);
                return true;
            }
            if first.cles.is_empty() {
                if tail.is_empty() {
                    if let Some(v) = value {
                        if replace {
                            map.insert(first.nom.clone(), v);
                        } else if let Some(existing) = map.get_mut(&first.nom) {
                            fusionner_json(existing, v);
                        } else {
                            map.insert(first.nom.clone(), v);
                        }
                    }
                } else {
                    if value.is_none() && !map.contains_key(&first.nom) {
                        return true;
                    }
                    let child = map
                        .entry(first.nom.clone())
                        .or_insert(Value::Object(Default::default()));
                    prefixe.push(first.clone());
                    let resultat = json_update_indexe_interne(
                        child,
                        tail,
                        value,
                        replace,
                        index_listes,
                        prefixe,
                    );
                    prefixe.pop();
                    return resultat;
                }
                true
            } else if let Some(Value::Array(a)) = map.get_mut(&first.nom) {
                if tail.is_empty() && value.is_none() {
                    let idx = a.iter().position(|v| {
                        first
                            .cles
                            .iter()
                            .all(|(k, x)| v.get(k).and_then(texte_cle).is_some_and(|s| s == *x))
                    });
                    if let Some(i) = idx {
                        a.remove(i);
                    }
                    return true;
                }
                let index_path =
                    (!first.cles.is_empty()).then(|| index_chemin_liste(prefixe, first));
                let cle_requete =
                    (!first.cles.is_empty()).then(|| signature_requete_liste(&first.cles));
                let idx = match (index_path.as_ref(), cle_requete.as_ref()) {
                    (Some(index_path), Some(cle_requete)) => {
                        let index = index_listes.entry(index_path.clone()).or_insert_with(|| {
                            let mut index = HashMap::new();
                            for (position, item) in a.iter().enumerate() {
                                if let Some(signature) = signature_cle_liste(item, &first.cles) {
                                    index.entry(signature).or_insert(position);
                                }
                            }
                            index
                        });
                        index
                            .get(cle_requete)
                            .copied()
                            .filter(|position| {
                                a.get(*position)
                                    .and_then(|item| signature_cle_liste(item, &first.cles))
                                    .as_ref()
                                    == Some(cle_requete)
                            })
                            .or_else(|| {
                                a.iter().position(|v| {
                                    first.cles.iter().all(|(k, x)| {
                                        v.get(k).and_then(texte_cle).is_some_and(|s| s == *x)
                                    })
                                })
                            })
                    }
                    _ => a.iter().position(|v| {
                        first
                            .cles
                            .iter()
                            .all(|(k, x)| v.get(k).and_then(texte_cle).is_some_and(|s| s == *x))
                    }),
                };
                let i = idx.unwrap_or_else(|| {
                    let mut o = serde_json::Map::new();
                    for (k, v) in &first.cles {
                        o.insert(k.clone(), Value::String(v.clone()));
                    }
                    a.push(Value::Object(o));
                    let position = a.len() - 1;
                    if let Some(index_path) = index_path.as_ref()
                        && let Some(signature) = signature_cle_liste(&a[position], &first.cles)
                    {
                        index_listes
                            .entry(index_path.clone())
                            .or_default()
                            .entry(signature)
                            .or_insert(position);
                    }
                    position
                });
                if tail.is_empty() {
                    if let Some(v) = value {
                        if replace {
                            a[i] = v;
                        } else {
                            fusionner_json(&mut a[i], v);
                        }
                    }
                    if let (Some(index_path), Some(cle_requete)) = (index_path, cle_requete)
                        && let Some(index) = index_listes.get_mut(&index_path)
                    {
                        index.remove(&cle_requete);
                        if let Some(signature) = signature_cle_liste(&a[i], &first.cles) {
                            index.insert(signature, i);
                        }
                    }
                    true
                } else {
                    prefixe.push(first.clone());
                    let resultat = json_update_indexe_interne(
                        &mut a[i],
                        tail,
                        value,
                        replace,
                        index_listes,
                        prefixe,
                    );
                    prefixe.pop();
                    if let (Some(index_path), Some(cle_requete)) = (index_path, cle_requete)
                        && let Some(index) = index_listes.get_mut(&index_path)
                    {
                        index.remove(&cle_requete);
                        if let Some(signature) = signature_cle_liste(&a[i], &first.cles) {
                            index.insert(signature, i);
                        }
                    }
                    resultat
                }
            } else if !map.contains_key(&first.nom) {
                // Liste encore absente : une écriture la crée avec son premier élément.
                if value.is_none() {
                    return true;
                }
                let mut o = serde_json::Map::new();
                for (k, v) in &first.cles {
                    o.insert(k.clone(), Value::String(v.clone()));
                }
                let mut element = Value::Object(o);
                let ok = if tail.is_empty() {
                    if let Some(v) = value {
                        if replace {
                            element = v;
                        } else {
                            fusionner_json(&mut element, v);
                        }
                    }
                    true
                } else {
                    prefixe.push(first.clone());
                    let resultat = json_update_indexe_interne(
                        &mut element,
                        tail,
                        value,
                        replace,
                        index_listes,
                        prefixe,
                    );
                    prefixe.pop();
                    resultat
                };
                if ok {
                    map.insert(first.nom.clone(), Value::Array(vec![element]));
                }
                ok
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Texte d'une valeur de clé de liste : une clé de chemin gNMI est du texte, la valeur JSON
/// correspondante peut être une chaîne, un nombre ou un booléen (`vlan-id`, `prefix-length`…).
fn texte_cle(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn fusionner_json(cible: &mut Value, apport: Value) {
    match (cible, apport) {
        (Value::Object(cible), Value::Object(apport)) => {
            for (k, v) in apport {
                if let Some(existant) = cible.get_mut(&k) {
                    fusionner_json(existant, v);
                } else {
                    cible.insert(k, v);
                }
            }
        }
        (cible, apport) => *cible = apport,
    }
}

fn chemin_elements(chemin: &[ElementControle]) -> Vec<String> {
    chemin.iter().map(|e| e.nom.clone()).collect()
}

fn schema_feuille<'a>(
    schema: &'a SchemaGnmiLeger,
    chemin: &[ElementControle],
) -> Option<&'a FeuilleSimulee> {
    schema
        .feuilles
        .iter()
        .find(|f| schema_chemin_correspond(&f.chemin, chemin))
}

fn valider_profondeur(value: &Value, max: usize, depth: usize) -> bool {
    if depth > max {
        return false;
    }
    match value {
        Value::Array(a) => a.iter().all(|v| valider_profondeur(v, max, depth + 1)),
        Value::Object(o) => o.values().all(|v| valider_profondeur(v, max, depth + 1)),
        _ => true,
    }
}

#[expect(clippy::result_large_err)] // Les erreurs gRPC gardent leur statut et leur message.
fn valider_valeur(
    schema: &SchemaGnmiLeger,
    chemin: &[ElementControle],
    valeur: &Value,
) -> Result<(), Status> {
    if let Some(feuille) = schema_feuille(schema, chemin) {
        if !feuille.config {
            return Err(Status::invalid_argument(format!(
                "{} est une feuille d'état",
                CheminControle {
                    origine: None,
                    elements: chemin.to_vec()
                }
            )));
        }
        let ok = match &feuille.type_feuille {
            TypeFeuille::Libre => {
                valeur.is_string() || valeur.is_number() || valeur.is_boolean() || valeur.is_null()
            }
            TypeFeuille::Chaine { longueur_max } => valeur
                .as_str()
                .is_some_and(|s| longueur_max.is_none_or(|m| s.chars().count() <= m)),
            TypeFeuille::Entier { min, max } => {
                valeur.as_i64().is_some_and(|n| n >= *min && n <= *max)
            }
            TypeFeuille::Entier64 { min, max } => valeur
                .as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .is_some_and(|n| n >= *min && n <= *max),
            TypeFeuille::Booleen => valeur.is_boolean(),
            TypeFeuille::Enumeration(valeurs) => valeur
                .as_str()
                .is_some_and(|s| valeurs.iter().any(|v| v == s)),
        };
        return if ok {
            Ok(())
        } else {
            Err(Status::invalid_argument(format!(
                "valeur invalide pour {}",
                CheminControle {
                    origine: None,
                    elements: chemin.to_vec()
                }
            )))
        };
    }
    let prefix = chemin_elements(chemin);
    let has_descendant = schema.feuilles.iter().any(|f| {
        CheminControle::analyser(&f.chemin).ok().is_some_and(|p| {
            p.elements.len() > prefix.len()
                && p.elements.iter().zip(&prefix).all(|(a, b)| a.nom == *b)
        })
    });
    if !has_descendant {
        return Err(Status::not_found(format!(
            "chemin hors schéma : {}",
            CheminControle {
                origine: None,
                elements: chemin.to_vec()
            }
        )));
    }
    match valeur {
        Value::Object(obj) => {
            for (key, child) in obj {
                let mut descendant = chemin.to_vec();
                descendant.push(ElementControle {
                    nom: key.clone(),
                    cles: BTreeMap::new(),
                });
                valider_valeur(schema, &descendant, child)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                let keys = item
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                            .collect::<BTreeMap<_, _>>()
                    })
                    .unwrap_or_default();
                let mut descendant = chemin.to_vec();
                if let Some(element) = descendant.last_mut() {
                    element.cles = keys;
                }
                valider_valeur(schema, &descendant, item)?;
            }
            Ok(())
        }
        _ => Err(Status::invalid_argument(format!(
            "conteneur invalide pour {}",
            CheminControle {
                origine: None,
                elements: chemin.to_vec()
            }
        ))),
    }
}

#[expect(clippy::result_large_err)] // Les erreurs gRPC gardent leur statut et leur message.
fn valider_cles_listes(schema: &SchemaGnmiLeger, chemin: &[ElementControle]) -> Result<(), Status> {
    for liste in &schema.listes {
        let Ok(pattern) = CheminControle::analyser(&liste.chemin) else {
            continue;
        };
        let n = pattern.elements.len();
        if chemin.len() > n
            && chemin
                .iter()
                .zip(&pattern.elements)
                .all(|(a, b)| a.nom == b.nom)
            && chemin[n - 1].cles.len() != liste.cles.len()
        {
            return Err(Status::invalid_argument(format!(
                "clés de liste incomplètes pour {}",
                CheminControle {
                    origine: None,
                    elements: chemin.to_vec()
                }
            )));
        }
    }
    if chemin.iter().any(|e| e.nom == "*" || e.nom == "...")
        || chemin.iter().any(|e| e.cles.values().any(|v| v == "*"))
    {
        return Err(Status::invalid_argument("joker interdit dans une écriture"));
    }
    Ok(())
}

fn aplatir_notification(
    value: &Value,
    chemin: &mut Vec<ElementControle>,
    out: &mut Vec<proto::Update>,
) {
    match value {
        Value::Object(map) => {
            for (name, child) in map {
                chemin.push(ElementControle {
                    nom: name.clone(),
                    cles: BTreeMap::new(),
                });
                aplatir_notification(child, chemin, out);
                chemin.pop();
            }
        }
        Value::Array(items) => {
            for item in items {
                let keys = item
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(last) = chemin.last_mut() {
                    last.cles = keys;
                }
                aplatir_notification(item, chemin, out);
                if let Some(last) = chemin.last_mut() {
                    last.cles.clear();
                }
            }
        }
        _ => {
            if let Ok(bytes) = serde_json::to_vec(value) {
                out.push(proto::Update {
                    path: Some(chemin_vers_proto(&CheminControle {
                        origine: None,
                        elements: chemin.clone(),
                    })),
                    val: Some(proto::TypedValue {
                        value: Some(proto::typed_value::Value::JsonIetfVal(bytes)),
                    }),
                    duplicates: 0,
                });
            }
        }
    }
}

#[expect(clippy::result_large_err)]
async fn valeurs_souscription(
    state: &EtatGnmi,
    list: &proto::SubscriptionList,
) -> Result<Vec<proto::Notification>, Status> {
    let data = state.donnees.read().await;
    let prefix = list.prefix.clone().unwrap_or_default();
    let prefixe = prefixe_depuis_proto(prefix.clone()).ok();
    let mut notifications = Vec::with_capacity(list.subscription.len());
    for sub in &list.subscription {
        let path = sub
            .path
            .clone()
            .and_then(|p| chemin_depuis_proto(p).ok())
            .unwrap_or_default();
        let full = prefixe
            .as_ref()
            .map(|p| p.concatener(&path))
            .unwrap_or_else(|| path.clone());
        let origin = full
            .origine
            .clone()
            .unwrap_or_else(|| state.config.origine_par_defaut.clone());
        let mut updates = Vec::new();
        if let Some(root) = data.get(&origin) {
            for (actual, value) in expand_json(root, &full.elements)? {
                let mut actual = actual;
                let n = prefixe.as_ref().map_or(0, |p| p.elements.len());
                if n <= actual.len() {
                    actual.drain(..n);
                }
                aplatir_notification(&value, &mut actual, &mut updates);
            }
        }
        notifications.push(proto::Notification {
            timestamp: state.config.horodatage_fixe_ns.unwrap_or_else(now_ns),
            prefix: Some(prefix.clone()),
            update: updates,
            delete: vec![],
            atomic: false,
        });
    }
    Ok(notifications)
}

fn filtrer_changements(
    previous: &proto::Notification,
    current: &proto::Notification,
) -> proto::Notification {
    let cle = |u: &proto::Update| {
        u.path
            .as_ref()
            .map(|p| p.encode_to_vec())
            .unwrap_or_default()
    };
    let avant: BTreeMap<Vec<u8>, proto::Update> = previous
        .update
        .iter()
        .cloned()
        .map(|u| (cle(&u), u))
        .collect();
    let apres: BTreeMap<Vec<u8>, proto::Update> = current
        .update
        .iter()
        .cloned()
        .map(|u| (cle(&u), u))
        .collect();
    let updates = apres
        .iter()
        .filter_map(|(k, u)| (avant.get(k) != Some(u)).then_some(u.clone()))
        .collect();
    let mut deletes: Vec<proto::Path> = avant
        .keys()
        .filter(|k| !apres.contains_key(*k))
        .filter_map(|k| avant.get(k).and_then(|u| u.path.clone()))
        .collect();
    if deletes.len() > 1 {
        let chemins: Vec<CheminControle> = deletes
            .iter()
            .filter_map(|p| chemin_depuis_proto(p.clone()).ok())
            .collect();
        if chemins.len() == deletes.len() {
            let keyed = chemins
                .iter()
                .filter_map(|c| {
                    c.elements
                        .iter()
                        .position(|e| !e.cles.is_empty())
                        .map(|i| i + 1)
                })
                .min();
            if let Some(n) = keyed {
                let prefix = &chemins[0].elements[..n];
                if chemins
                    .iter()
                    .all(|c| c.elements.len() >= n && c.elements[..n] == *prefix)
                {
                    deletes = vec![chemin_vers_proto(&CheminControle {
                        origine: None,
                        elements: prefix.to_vec(),
                    })];
                }
            }
        }
    }
    proto::Notification {
        timestamp: current.timestamp,
        prefix: current.prefix.clone(),
        update: updates,
        delete: deletes,
        atomic: false,
    }
}

#[tonic::async_trait]
impl proto::g_nmi_server::GNmi for EtatGnmi {
    async fn capabilities(
        &self,
        request: Request<proto::CapabilityRequest>,
    ) -> Result<Response<proto::CapabilityResponse>, Status> {
        if self.arret.load(Ordering::Relaxed) {
            return Err(Status::unavailable("simulateur arrêté"));
        }
        let authentifiee = auth(&request, &self.config);
        let numero = self.capture(
            RpcGnmi::Capabilities,
            request.get_ref().encode_to_vec(),
            request.metadata(),
            authentifiee.is_ok(),
        );
        if let Err(status) = authentifiee {
            self.decision(
                numero,
                DecisionSimulee::Statut {
                    code: status.code() as i32,
                    appliquee: false,
                },
            );
            return Err(status);
        }
        if let Some(effet) = self.panne(RpcGnmi::Capabilities, None) {
            match effet {
                EffetGnmi::Statut { code, message } => {
                    self.decision(
                        numero,
                        DecisionSimulee::Statut {
                            code,
                            appliquee: false,
                        },
                    );
                    return Err(Status::new(tonic::Code::from_i32(code), message));
                }
                EffetGnmi::Muet => {
                    self.decision(numero, DecisionSimulee::Muette);
                    std::future::pending::<()>().await;
                }
                EffetGnmi::Delai(d) => tokio::time::sleep(d).await,
                EffetGnmi::CouperConnexion | EffetGnmi::RefuserConnexion => {
                    self.decision(numero, DecisionSimulee::Coupee { appliquee: false });
                    return Err(Status::unavailable("connexion coupée"));
                }
                _ => {}
            }
        }
        self.delai(0).await;
        Ok(Response::new(proto::CapabilityResponse {
            supported_models: self
                .config
                .modeles
                .iter()
                .map(|m| proto::ModelData {
                    name: m.nom.clone(),
                    organization: m.organisation.clone(),
                    version: m.version.clone(),
                })
                .collect(),
            supported_encodings: self
                .config
                .encodages
                .iter()
                .map(|e| match e {
                    EncodageControle::Json => 0,
                    EncodageControle::Octets => 1,
                    EncodageControle::Proto => 2,
                    EncodageControle::Ascii => 3,
                    EncodageControle::JsonIetf => 4,
                })
                .collect(),
            g_nmi_version: self.config.version_gnmi.clone(),
        }))
    }
    async fn get(
        &self,
        request: Request<proto::GetRequest>,
    ) -> Result<Response<proto::GetResponse>, Status> {
        if self.arret.load(Ordering::Relaxed) {
            return Err(Status::unavailable("simulateur arrêté"));
        }
        let authentifiee = auth(&request, &self.config);
        let numero = self.capture(
            RpcGnmi::Get,
            request.get_ref().encode_to_vec(),
            request.metadata(),
            authentifiee.is_ok(),
        );
        if let Err(status) = authentifiee {
            self.decision(
                numero,
                DecisionSimulee::Statut {
                    code: status.code() as i32,
                    appliquee: false,
                },
            );
            return Err(status);
        }
        if request.get_ref().encoded_len() > self.config.limites.message_max {
            return Err(Status::resource_exhausted("message Get trop grand"));
        }
        if let Some(effet) = self.panne(RpcGnmi::Get, None) {
            match effet {
                EffetGnmi::Statut { code, message } => {
                    self.decision(
                        numero,
                        DecisionSimulee::Statut {
                            code,
                            appliquee: false,
                        },
                    );
                    return Err(Status::new(tonic::Code::from_i32(code), message));
                }
                EffetGnmi::Muet => {
                    self.decision(numero, DecisionSimulee::Muette);
                    std::future::pending::<()>().await;
                }
                EffetGnmi::Delai(d) => tokio::time::sleep(d).await,
                EffetGnmi::CouperConnexion | EffetGnmi::RefuserConnexion => {
                    self.decision(numero, DecisionSimulee::Coupee { appliquee: false });
                    return Err(Status::unavailable("connexion coupée"));
                }
                _ => {}
            }
        }
        self.delai(0).await;
        let r = request.into_inner();
        if r.path.len() > self.config.limites.chemins_max {
            return Err(Status::invalid_argument("trop de chemins dans Get"));
        }
        let enc = proto::Encoding::try_from(r.encoding)
            .map_err(|_| Status::unimplemented("encodage non pris en charge"))?;
        if !self
            .config
            .encodages
            .iter()
            .any(|e| *e as i32 == enc as i32)
        {
            return Err(Status::unimplemented("encodage non pris en charge"));
        }
        let prefix_proto = r.prefix.clone();
        let prefix = r
            .prefix
            .map(prefixe_depuis_proto)
            .transpose()
            .map_err(|_| Status::invalid_argument("préfixe invalide"))?;
        let data = self.donnees.read().await;
        let mut notifications = Vec::new();
        for p in r.path {
            let path =
                chemin_depuis_proto(p).map_err(|_| Status::invalid_argument("chemin invalide"))?;
            if prefix
                .as_ref()
                .is_some_and(|x| x.origine.as_ref().is_some_and(|o| !o.is_empty()))
                && path.origine.as_ref().is_some_and(|o| !o.is_empty())
            {
                return Err(Status::invalid_argument(
                    "origine présente dans le préfixe et le chemin",
                ));
            }
            if self.config.particularites.origine_obligatoire
                && prefix.as_ref().and_then(|p| p.origine.as_ref()).is_none()
                && path.origine.is_none()
            {
                return Err(Status::invalid_argument("origine obligatoire absente"));
            }
            let full = prefix
                .as_ref()
                .map(|x| x.concatener(&path))
                .unwrap_or_else(|| path.clone());
            if let Some(effet) = self.panne_chemin(RpcGnmi::Get, &full) {
                match effet {
                    EffetGnmi::Statut { code, message } => {
                        self.decision(
                            numero,
                            DecisionSimulee::Statut {
                                code,
                                appliquee: false,
                            },
                        );
                        return Err(Status::new(tonic::Code::from_i32(code), message));
                    }
                    EffetGnmi::Delai(d) => tokio::time::sleep(d).await,
                    EffetGnmi::Muet => {
                        self.decision(numero, DecisionSimulee::Muette);
                        std::future::pending::<()>().await;
                    }
                    EffetGnmi::CouperConnexion | EffetGnmi::RefuserConnexion => {
                        self.decision(numero, DecisionSimulee::Coupee { appliquee: false });
                        return Err(Status::unavailable("connexion coupée"));
                    }
                    _ => {}
                }
            }
            let origin = full
                .origine
                .clone()
                .unwrap_or_else(|| self.config.origine_par_defaut.clone());
            let root = data
                .get(&origin)
                .ok_or_else(|| Status::not_found("origine inconnue"))?;
            let expanded = expand_json(root, &full.elements)?;
            if expanded.is_empty() {
                return Err(Status::not_found("chemin inconnu"));
            }
            let schema = self.config.schemas.get(&origin);
            let mut updates = Vec::new();
            for (mut actual_path, mut value) in expanded {
                if self.config.defauts.lecture_reordonnee
                    && let Value::Array(items) = &mut value
                    && !items.is_empty()
                {
                    let compteur = self
                        .compteurs
                        .lock()
                        .ok()
                        .and_then(|c| c.get(&RpcGnmi::Get).copied())
                        .unwrap_or(0);
                    let rotation = compteur as usize % items.len();
                    items.rotate_left(rotation);
                }
                let mut filter_path = actual_path.clone();
                let prefix_len = prefix.as_ref().map_or(0, |p| p.elements.len());
                if prefix_len <= actual_path.len() {
                    actual_path.drain(..prefix_len);
                }
                let val = filtrer_type_json(
                    &value,
                    &mut filter_path,
                    schema,
                    match r.r#type {
                        1 => TypeDonneesControle::Config,
                        2 => TypeDonneesControle::Etat,
                        3 => TypeDonneesControle::Operationnel,
                        _ => TypeDonneesControle::Tout,
                    },
                    self.config.mode_datastore == ModeDatastore::EtatReflete,
                );
                let Some(val) = val else { continue };
                let bytes = serde_json::to_vec(&val)
                    .map_err(|_| Status::internal("sérialisation JSON impossible"))?;
                let typed = if enc == proto::Encoding::Json {
                    proto::typed_value::Value::JsonVal(bytes)
                } else {
                    proto::typed_value::Value::JsonIetfVal(bytes)
                };
                updates.push(proto::Update {
                    path: Some(chemin_vers_proto(&CheminControle {
                        origine: path.origine.clone(),
                        elements: actual_path,
                    })),
                    val: Some(proto::TypedValue { value: Some(typed) }),
                    duplicates: 0,
                });
            }
            if updates.is_empty() {
                return Err(Status::not_found(
                    "aucune feuille ne correspond au type demandé",
                ));
            }
            notifications.push(proto::Notification {
                timestamp: self.config.horodatage_fixe_ns.unwrap_or_else(now_ns),
                prefix: prefix_proto.clone(),
                update: updates,
                delete: vec![],
                atomic: false,
            });
        }
        Ok(Response::new(proto::GetResponse {
            notification: notifications,
            error: None,
        }))
    }
    async fn set(
        &self,
        request: Request<proto::SetRequest>,
    ) -> Result<Response<proto::SetResponse>, Status> {
        if self.arret.load(Ordering::Relaxed) {
            return Err(Status::unavailable("simulateur arrêté"));
        }
        let authentifiee = auth(&request, &self.config);
        let numero = self.capture(
            RpcGnmi::Set,
            request.get_ref().encode_to_vec(),
            request.metadata(),
            authentifiee.is_ok(),
        );
        if let Err(status) = authentifiee {
            self.decision(
                numero,
                DecisionSimulee::Statut {
                    code: status.code() as i32,
                    appliquee: false,
                },
            );
            return Err(status);
        }
        if request.get_ref().encoded_len() > self.config.limites.message_max {
            self.decision(
                numero,
                DecisionSimulee::Statut {
                    code: 8,
                    appliquee: false,
                },
            );
            return Err(Status::resource_exhausted("message Set trop grand"));
        }
        let mut apres_application = None;
        if let Some(effet) = self.panne(RpcGnmi::Set, None) {
            match effet {
                EffetGnmi::Statut { code, message } => {
                    self.decision(
                        numero,
                        DecisionSimulee::Statut {
                            code,
                            appliquee: false,
                        },
                    );
                    return Err(Status::new(tonic::Code::from_i32(code), message));
                }
                EffetGnmi::Muet => {
                    self.decision(numero, DecisionSimulee::Muette);
                    std::future::pending::<()>().await;
                }
                EffetGnmi::Delai(d) => tokio::time::sleep(d).await,
                EffetGnmi::CouperConnexion | EffetGnmi::RefuserConnexion => {
                    self.decision(numero, DecisionSimulee::Coupee { appliquee: false });
                    return Err(Status::unavailable("connexion coupée"));
                }
                post @ (EffetGnmi::StatutApresApplication { .. }
                | EffetGnmi::CouperApresApplication) => apres_application = Some(post),
                _ => {}
            }
        }
        self.delai(0).await;
        let r = request.into_inner();
        let nombre = r
            .delete
            .len()
            .saturating_add(r.replace.len())
            .saturating_add(r.update.len())
            .saturating_add(r.union_replace.len());
        if nombre > self.config.limites.chemins_max {
            self.decision(
                numero,
                DecisionSimulee::Statut {
                    code: 3,
                    appliquee: false,
                },
            );
            return Err(Status::invalid_argument("trop d'opérations dans Set"));
        }
        if self.config.mode_datastore == ModeDatastore::LectureSeule {
            self.decision(
                numero,
                DecisionSimulee::Statut {
                    code: 7,
                    appliquee: false,
                },
            );
            return Err(Status::permission_denied("magasin en lecture seule"));
        }
        let prefix = r
            .prefix
            .map(prefixe_depuis_proto)
            .transpose()
            .map_err(|_| {
                self.decision(
                    numero,
                    DecisionSimulee::Statut {
                        code: 3,
                        appliquee: false,
                    },
                );
                Status::invalid_argument("préfixe invalide")
            })?;
        if nombre == 0 {
            self.decision(numero, DecisionSimulee::Traitee);
            return Ok(Response::new(proto::SetResponse {
                prefix: prefix.as_ref().map(prefixe_vers_proto),
                response: vec![],
                message: None,
                timestamp: self.config.horodatage_fixe_ns.unwrap_or_else(now_ns),
            }));
        }
        let _guard = self.verrou_set.lock().await;
        let mut data = self.donnees.write().await;
        let mut working = data.clone();
        let mut results = Vec::new();
        let ops: Vec<_> = r
            .delete
            .into_iter()
            .map(|p| (0_i32, Some(p), None))
            .chain(r.replace.into_iter().map(|u| (1_i32, u.path, u.val)))
            .chain(r.update.into_iter().map(|u| (2_i32, u.path, u.val)))
            // Le magasin léger n'agrège pas les listes : UNION_REPLACE suit la sémantique UPDATE.
            .chain(r.union_replace.into_iter().map(|u| (3_i32, u.path, u.val)))
            .collect();
        let mut failure = None;
        let mut index_listes = IndexListesJson::new();
        for (rang, (op, p, raw_value)) in ops.iter().cloned().enumerate() {
            let chemin_brut = p.clone();
            let result = async {
                let path = chemin_depuis_proto(
                    p.ok_or_else(|| Status::invalid_argument("chemin Set absent"))?,
                )
                .map_err(|_| Status::invalid_argument("chemin invalide"))?;
                if prefix
                    .as_ref()
                    .and_then(|p| p.origine.as_ref())
                    .is_some_and(|o| !o.is_empty())
                    && path.origine.as_ref().is_some_and(|o| !o.is_empty())
                {
                    return Err(Status::invalid_argument(
                        "origine présente dans le préfixe et le chemin",
                    ));
                }
                if self.config.particularites.origine_obligatoire
                    && prefix.as_ref().and_then(|p| p.origine.as_ref()).is_none()
                    && path.origine.is_none()
                {
                    return Err(Status::invalid_argument("origine obligatoire absente"));
                }
                let full = prefix
                    .as_ref()
                    .map(|x| x.concatener(&path))
                    .unwrap_or_else(|| path.clone());
                if let Some(effet) = self.panne_chemin(RpcGnmi::Set, &full) {
                    match effet {
                        EffetGnmi::Statut { code, message } => {
                            return Err(Status::new(tonic::Code::from_i32(code), message));
                        }
                        EffetGnmi::Delai(d) => tokio::time::sleep(d).await,
                        EffetGnmi::Muet => std::future::pending::<()>().await,
                        _ => return Err(Status::unavailable("connexion coupée")),
                    }
                }
                if full.elements.is_empty() {
                    return Err(Status::invalid_argument("chemin vide"));
                }
                let origin = full
                    .origine
                    .clone()
                    .unwrap_or_else(|| self.config.origine_par_defaut.clone());
                let schema = self.config.schemas.get(&origin);
                if op != 0
                    && let Some(schema) = schema
                {
                    valider_cles_listes(schema, &full.elements)?;
                }
                let value = if op == 0 {
                    None
                } else {
                    let raw =
                        raw_value.ok_or_else(|| Status::invalid_argument("valeur absente"))?;
                    if let Some(proto::typed_value::Value::JsonIetfVal(_)) = raw.value.as_ref()
                        && !self.config.encodages.contains(&EncodageControle::JsonIetf)
                    {
                        return Err(Status::unimplemented(
                            "encodage JSON_IETF non pris en charge",
                        ));
                    }
                    let entier64 = schema.is_some_and(|s| {
                        schema_feuille(s, &full.elements)
                            .is_some_and(|f| matches!(f.type_feuille, TypeFeuille::Entier64 { .. }))
                    });
                    let scalaire_entier = matches!(
                        raw.value.as_ref(),
                        Some(
                            proto::typed_value::Value::IntVal(_)
                                | proto::typed_value::Value::UintVal(_)
                        )
                    );
                    let mut value = proto_value(raw)?;
                    if entier64 && scalaire_entier {
                        if let Some(n) = value.as_i64() {
                            value = Value::String(n.to_string());
                        } else if let Some(n) = value.as_u64() {
                            value = Value::String(n.to_string());
                        }
                    }
                    if !valider_profondeur(&value, self.config.limites.profondeur_json_max, 0) {
                        return Err(Status::resource_exhausted(
                            "profondeur JSON maximale dépassée",
                        ));
                    }
                    if let Some(schema) = schema {
                        valider_valeur(schema, &full.elements, &value)?;
                    }
                    if let Some(keys) = full.elements.last().map(|e| &e.cles) {
                        for (key, expected) in keys {
                            if value.get(key).and_then(texte_cle).as_deref()
                                != Some(expected.as_str())
                            {
                                return Err(Status::invalid_argument(format!(
                                    "clé {key} contredite dans {}",
                                    full
                                )));
                            }
                        }
                    }
                    Some(value)
                };
                let root = working
                    .entry(origin)
                    .or_insert(Value::Object(Default::default()));
                if op == 0
                    && full.elements.iter().any(|e| {
                        e.nom == "*" || e.nom == "..." || e.cles.values().any(|v| v == "*")
                    })
                {
                    let expanded = expand_json(root, &full.elements)?;
                    for (actual, _) in expanded {
                        let _ = json_update(root, &actual, None, false);
                    }
                    return Ok(proto::UpdateResult {
                        timestamp: 0,
                        path: Some(chemin_vers_proto(&path)),
                        message: None,
                        op: 1,
                    });
                }
                let mut effective_value = value;
                if op == 0
                    && self.config.defauts.suppression_incomplete
                    && schema.is_some_and(|s| {
                        s.listes.iter().any(|l| {
                            CheminControle::analyser(&l.chemin).ok().is_some_and(|p| {
                                p.elements.len() == full.elements.len()
                                    && p.elements
                                        .iter()
                                        .zip(&full.elements)
                                        .all(|(a, b)| a.nom == b.nom)
                            })
                        })
                    })
                {
                    let mut keys = serde_json::Map::new();
                    if let Some(last) = full.elements.last() {
                        for (k, v) in &last.cles {
                            keys.insert(k.clone(), Value::String(v.clone()));
                        }
                    }
                    effective_value = Some(Value::Object(keys));
                }
                if !json_update_indexe(
                    root,
                    &full.elements,
                    effective_value,
                    op == 1,
                    &mut index_listes,
                ) {
                    return Err(Status::invalid_argument(format!(
                        "chemin invalide : {full}"
                    )));
                }
                Ok(proto::UpdateResult {
                    timestamp: 0,
                    path: Some(chemin_vers_proto(&path)),
                    message: None,
                    op: match op {
                        0 => 1,
                        1 => 2,
                        2 => 3,
                        _ => 4,
                    },
                })
            }
            .await;
            match result {
                Ok(r) => results.push(r),
                Err(e) => {
                    failure = Some((e, rang, op, chemin_brut));
                    break;
                }
            }
        }
        if let Some((status, rang, op, chemin)) = failure {
            if self.config.defauts.set_non_atomique {
                *data = working;
                let _ = self.evenements.send(());
            }
            self.decision(
                numero,
                DecisionSimulee::Statut {
                    code: status.code() as i32,
                    appliquee: self.config.defauts.set_non_atomique,
                },
            );
            if self.config.particularites.details_set_precis {
                let code = status.code() as i32;
                let operations = ops
                    .iter()
                    .enumerate()
                    .map(|(i, (kind, path, _))| DetailOperationProto {
                        operation: match kind {
                            0 => 1,
                            1 => 2,
                            2 => 3,
                            _ => 4,
                        },
                        path: path.clone(),
                        code: if i == rang { code } else { 10 },
                        message: if i == rang {
                            status.message().to_owned()
                        } else {
                            "opération annulée".to_string()
                        },
                    })
                    .collect();
                let detail = DetailsSetProto { operations }.encode_to_vec();
                let kind = match op {
                    0 => "delete",
                    1 => "replace",
                    2 => "update",
                    _ => "union_replace",
                };
                let path = chemin
                    .and_then(|p| chemin_depuis_proto(p).ok())
                    .map(|p| p.to_string())
                    .unwrap_or_default();
                let message = format!(
                    "opération {}/{} : {kind} {path} : {}",
                    rang + 1,
                    ops.len(),
                    status.message()
                );
                return Err(Status::with_details(status.code(), message, detail.into()));
            }
            return Err(status);
        }
        *data = working;
        drop(data);
        let _ = self.evenements.send(());
        if let Some(effet) = apres_application {
            match effet {
                EffetGnmi::StatutApresApplication { code, message } => {
                    self.decision(
                        numero,
                        DecisionSimulee::Statut {
                            code,
                            appliquee: true,
                        },
                    );
                    return Err(Status::new(tonic::Code::from_i32(code), message));
                }
                EffetGnmi::CouperApresApplication => {
                    self.decision(numero, DecisionSimulee::Coupee { appliquee: true });
                    return Err(Status::unavailable("connexion coupée après application"));
                }
                _ => {}
            }
        }
        self.decision(numero, DecisionSimulee::Traitee);
        Ok(Response::new(proto::SetResponse {
            prefix: prefix.as_ref().map(prefixe_vers_proto),
            response: results,
            message: None,
            timestamp: self.config.horodatage_fixe_ns.unwrap_or_else(now_ns),
        }))
    }
    type SubscribeStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::SubscribeResponse, Status>>;
    async fn subscribe(
        &self,
        request: Request<tonic::Streaming<proto::SubscribeRequest>>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        if self.arret.load(Ordering::Relaxed) {
            return Err(Status::unavailable("simulateur arrêté"));
        }
        let authentifiee = auth(&request, &self.config);
        let numero = self.capture(
            RpcGnmi::Subscribe,
            Vec::new(),
            request.metadata(),
            authentifiee.is_ok(),
        );
        if let Err(status) = authentifiee {
            self.decision(
                numero,
                DecisionSimulee::Statut {
                    code: status.code() as i32,
                    appliquee: false,
                },
            );
            return Err(status);
        }
        let metadata = request.metadata().clone();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let state = self.clone();
        tokio::spawn(async move {
            let mut input = request.into_inner();
            let Ok(Some(first)) = input.message().await else {
                return;
            };
            if first.encoded_len() > state.config.limites.message_max {
                let _ = tx
                    .send(Err(Status::resource_exhausted(
                        "message Subscribe trop grand",
                    )))
                    .await;
                return;
            }
            let Some(proto::subscribe_request::Request::Subscribe(list)) = first.request else {
                let _ = tx
                    .send(Err(Status::invalid_argument("SubscriptionList attendue")))
                    .await;
                return;
            };
            let invalide = if list.subscription.is_empty() {
                Some("liste d'abonnements vide")
            } else if list.subscription.len() > state.config.limites.chemins_max {
                Some("trop d'abonnements")
            } else if !matches!(list.mode, 0..=2) {
                Some("mode Subscribe inconnu")
            } else if list
                .prefix
                .clone()
                .is_some_and(|p| prefixe_depuis_proto(p).is_err())
                || list.subscription.iter().any(|s| {
                    s.path
                        .clone()
                        .is_none_or(|p| chemin_depuis_proto(p).is_err())
                })
            {
                Some("chemin d'abonnement invalide")
            } else if list
                .subscription
                .iter()
                .any(|s| s.mode == proto::SubscriptionMode::OnChange as i32)
                && !state.config.subscribe.sur_changement
            {
                Some("ON_CHANGE non pris en charge")
            } else if list.subscription.iter().any(|s| {
                s.mode == proto::SubscriptionMode::Sample as i32
                    && s.sample_interval > 0
                    && s.sample_interval < state.config.subscribe.intervalle_min.as_nanos() as u64
            }) {
                Some("intervalle SAMPLE inférieur au minimum")
            } else if list.subscription.iter().any(|s| {
                s.heartbeat_interval > 0
                    && s.heartbeat_interval
                        < state.config.subscribe.intervalle_min.as_nanos() as u64
            }) {
                Some("heartbeat inférieur au minimum")
            } else if list.subscription.iter().any(|s| !matches!(s.mode, 0..=2)) {
                Some("mode d'abonnement inconnu")
            } else {
                None
            };
            if let Some(message) = invalide {
                let _ = tx.send(Err(Status::invalid_argument(message))).await;
                return;
            }
            if state.flux.fetch_add(1, Ordering::Relaxed) >= state.config.limites.flux_max {
                state.flux.fetch_sub(1, Ordering::Relaxed);
                let _ = tx
                    .send(Err(Status::resource_exhausted(
                        "nombre maximal de flux dépassé",
                    )))
                    .await;
                return;
            }
            let _garde_flux = ConnexionActive(state.flux.clone());
            let coupure_apres = state.panne(RpcGnmi::Subscribe, None).and_then(|e| match e {
                EffetGnmi::CouperFluxApres(n) => Some(n),
                EffetGnmi::Statut { code, message } => {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Err(Status::new(tonic::Code::from_i32(code), message)))
                            .await;
                    });
                    Some(0)
                }
                _ => None,
            });
            let mut precedentes = match valeurs_souscription(&state, &list).await {
                Ok(valeurs) => valeurs,
                Err(status) => {
                    let _ = tx.send(Err(status)).await;
                    return;
                }
            };
            let mut nb_notifications = 0usize;
            if list.mode != proto::subscription_list::Mode::Poll as i32 && !list.updates_only {
                for notification in precedentes.iter().cloned() {
                    if notification.encoded_len() > state.config.limites.file_flux_octets_max {
                        let _ = tx
                            .send(Err(Status::resource_exhausted(
                                "file Subscribe en octets dépassée",
                            )))
                            .await;
                        return;
                    }
                    if tx
                        .send(Ok(proto::SubscribeResponse {
                            response: Some(proto::subscribe_response::Response::Update(
                                notification,
                            )),
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    nb_notifications += 1;
                    if coupure_apres.is_some_and(|n| n > 0 && nb_notifications >= n) {
                        let _ = tx
                            .send(Err(Status::unavailable(
                                "flux coupé par une panne programmée",
                            )))
                            .await;
                        return;
                    }
                }
            }
            if list.mode != proto::subscription_list::Mode::Poll as i32
                && tx
                    .send(Ok(proto::SubscribeResponse {
                        response: Some(proto::subscribe_response::Response::SyncResponse(true)),
                    }))
                    .await
                    .is_err()
            {
                return;
            }
            if list.mode == proto::subscription_list::Mode::Once as i32 {
                return;
            }
            let mut events = state.evenements.subscribe();
            let mut intervalle = Duration::from_secs(60);
            for s in &list.subscription {
                if s.mode == proto::SubscriptionMode::Sample as i32 {
                    let d = if s.sample_interval == 0 {
                        state.config.subscribe.intervalle_min
                    } else {
                        Duration::from_nanos(s.sample_interval)
                    };
                    intervalle = intervalle.min(d);
                }
                if s.heartbeat_interval > 0 {
                    intervalle = intervalle.min(Duration::from_nanos(s.heartbeat_interval));
                }
            }
            let mut tick = tokio::time::interval(intervalle.max(Duration::from_millis(1)));
            tick.tick().await;
            loop {
                let declenchement = if list.mode == proto::subscription_list::Mode::Poll as i32 {
                    match input.message().await {
                        Ok(Some(m)) => {
                            if m.encoded_len() > state.config.limites.message_max {
                                let _ = tx
                                    .send(Err(Status::resource_exhausted(
                                        "message Subscribe trop grand",
                                    )))
                                    .await;
                                return;
                            }
                            state.capture(RpcGnmi::Subscribe, m.encode_to_vec(), &metadata, true);
                            match m.request {
                                Some(proto::subscribe_request::Request::Poll(_)) => true,
                                _ => {
                                    let _ = tx
                                        .send(Err(Status::invalid_argument(
                                            "Poll attendu sur ce flux",
                                        )))
                                        .await;
                                    return;
                                }
                            }
                        }
                        _ => return,
                    }
                } else {
                    tokio::select! {
                        msg=input.message()=>match msg {
                            Ok(Some(m)) => {
                                if m.encoded_len() > state.config.limites.message_max {
                                    let _ = tx.send(Err(Status::resource_exhausted("message Subscribe trop grand"))).await;
                                    return;
                                }
                                state.capture(RpcGnmi::Subscribe, m.encode_to_vec(), &metadata, true);
                                let _ = tx.send(Err(Status::invalid_argument("message Subscribe inattendu sur ce flux"))).await;
                                return;
                            },
                            _ => return,
                        },
                        event=events.recv()=>event.is_ok(),
                        _=tick.tick()=>true,
                    }
                };
                if !declenchement {
                    continue;
                }
                let courantes = match valeurs_souscription(&state, &list).await {
                    Ok(valeurs) => valeurs,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        return;
                    }
                };
                for (i, current) in courantes.iter().enumerate() {
                    let previous = precedentes.get(i).cloned().unwrap_or_default();
                    let sub = &list.subscription[i];
                    let mode = if sub.mode == proto::SubscriptionMode::TargetDefined as i32 {
                        let texte = sub
                            .path
                            .as_ref()
                            .and_then(|p| p.elem.last())
                            .map(|e| e.name.as_str())
                            .unwrap_or("");
                        if texte == "state" {
                            proto::SubscriptionMode::Sample as i32
                        } else {
                            proto::SubscriptionMode::OnChange as i32
                        }
                    } else {
                        sub.mode
                    };
                    let difference = filtrer_changements(&previous, current);
                    let change = !difference.update.is_empty() || !difference.delete.is_empty();
                    let notification = if list.mode == proto::subscription_list::Mode::Poll as i32 {
                        Some(current.clone())
                    } else if mode == proto::SubscriptionMode::OnChange as i32 {
                        change.then_some(difference)
                    } else if !sub.suppress_redundant || change || sub.heartbeat_interval > 0 {
                        Some(current.clone())
                    } else {
                        None
                    };
                    if let Some(notification) = notification {
                        if notification.update.is_empty() && notification.delete.is_empty() {
                            continue;
                        }
                        if notification.encoded_len() > state.config.limites.file_flux_octets_max {
                            let _ = tx
                                .send(Err(Status::resource_exhausted(
                                    "file Subscribe en octets dépassée",
                                )))
                                .await;
                            return;
                        }
                        if tx
                            .send(Ok(proto::SubscribeResponse {
                                response: Some(proto::subscribe_response::Response::Update(
                                    notification,
                                )),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        nb_notifications += 1;
                        if coupure_apres.is_some_and(|n| n > 0 && nb_notifications >= n) {
                            let _ = tx
                                .send(Err(Status::unavailable(
                                    "flux coupé par une panne programmée",
                                )))
                                .await;
                            return;
                        }
                    }
                }
                precedentes = courantes;
                if list.mode == proto::subscription_list::Mode::Poll as i32
                    && tx
                        .send(Ok(proto::SubscribeResponse {
                            response: Some(proto::subscribe_response::Response::SyncResponse(true)),
                        }))
                        .await
                        .is_err()
                {
                    return;
                }
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }
}

#[expect(clippy::result_large_err)] // Le decodeur fournit directement le statut gRPC.
fn proto_value(v: proto::TypedValue) -> Result<Value, Status> {
    use proto::typed_value::Value as V;
    match v
        .value
        .ok_or_else(|| Status::invalid_argument("TypedValue vide"))?
    {
        V::JsonIetfVal(b) | V::JsonVal(b) => {
            serde_json::from_slice(&b).map_err(|_| Status::invalid_argument("JSON invalide"))
        }
        V::StringVal(s) | V::AsciiVal(s) => Ok(Value::String(s)),
        V::IntVal(n) => Ok(Value::Number(n.into())),
        V::UintVal(n) => serde_json::Number::from_u128(n as u128)
            .map(Value::Number)
            .ok_or_else(|| Status::invalid_argument("entier hors limites")),
        V::BoolVal(b) => Ok(Value::Bool(b)),
        _ => Err(Status::invalid_argument("TypedValue non pris en charge")),
    }
}
fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn empreinte_pem(pem: &str) -> String {
    use sha2::{Digest, Sha256};
    let encoded: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let bytes = decoder_base64(&encoded).unwrap_or_default();
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn certificat_der_pem(pem: &str) -> Option<Vec<u8>> {
    if pem.len() > 1_000_000 {
        return None;
    }
    let mut sortie = Vec::with_capacity(pem.len().saturating_mul(3) / 4);
    let mut accumulateur = 0_u32;
    let mut bits = 0_u8;
    let mut padding = false;
    for octet in pem
        .lines()
        .filter(|ligne| !ligne.starts_with("-----"))
        .flat_map(str::bytes)
    {
        if octet.is_ascii_whitespace() {
            continue;
        }
        if octet == b'=' {
            padding = true;
            continue;
        }
        if padding {
            return None;
        }
        let valeur = match octet {
            b'A'..=b'Z' => octet - b'A',
            b'a'..=b'z' => octet - b'a' + 26,
            b'0'..=b'9' => octet - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        accumulateur = (accumulateur << 6) | u32::from(valeur);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            sortie.push((accumulateur >> bits) as u8);
            accumulateur &= (1_u32 << bits).saturating_sub(1);
        }
    }
    (!sortie.is_empty()).then_some(sortie)
}

fn decoder_base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u8;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 255) as u8);
        }
    }
    Some(out)
}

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
        config.verifier()?;
        let listener = tokio::net::TcpListener::bind(config.ecoute)
            .await
            .map_err(|e| ErreurTestkit::Ecoute {
                adresse: config.ecoute,
                raison: e.to_string(),
            })?;
        let adresse = listener.local_addr().map_err(|e| ErreurTestkit::Ecoute {
            adresse: config.ecoute,
            raison: e.to_string(),
        })?;
        let mut tls = tonic::transport::ServerTlsConfig::new().identity(
            tonic::transport::Identity::from_pem(
                config.tls.chaine_pem.as_bytes(),
                config.tls.cle_privee_pem.valeur().as_bytes(),
            ),
        );
        if let Some(ca) = &config.tls.autorites_client_pem {
            tls = tls
                .client_ca_root(tonic::transport::Certificate::from_pem(ca.as_bytes()))
                .client_auth_optional(!config.tls.client_exige);
        }
        let (events, _) = broadcast::channel(256);
        let pannes_initiales = config.comportements.pannes.clone();
        let state = EtatGnmi {
            donnees: Arc::new(RwLock::new(config.donnees_initiales.clone())),
            config: Arc::new(config.clone()),
            verrou_set: Arc::new(Mutex::new(())),
            journal: Arc::new(std::sync::Mutex::new(Vec::new())),
            compteurs: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            evenements: events,
            numero: Arc::new(std::sync::Mutex::new(0)),
            pannes: Arc::new(std::sync::Mutex::new(PannesActives {
                epuisees: vec![false; pannes_initiales.len()],
                regles: pannes_initiales,
                requetes: 0,
                connexions: 0,
            })),
            connexions: Arc::new(AtomicUsize::new(0)),
            flux: Arc::new(AtomicUsize::new(0)),
            arret: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving_state = state.clone();
        let max_connexions = config.limites.connexions_max;
        let message_max = config.limites.message_max;
        let delai_tls = config.limites.delai_poignee_tls;
        let delai_inactivite = config.limites.delai_inactivite;
        let tache = tokio::spawn(async move {
            let compte = serving_state.connexions.clone();
            let state_accept = serving_state.clone();
            let incoming = TcpListenerStream::new(listener)
                .then(move |socket| {
                    let compte = compte.clone();
                    let state_accept = state_accept.clone();
                    async move {
                        let Ok(socket) = socket else { return None };
                        if activer_nodelay(&socket).is_err() {
                            return None;
                        }
                        if state_accept.refuser_connexion() {
                            return None;
                        }
                        if compte.fetch_add(1, Ordering::Relaxed) >= max_connexions {
                            compte.fetch_sub(1, Ordering::Relaxed);
                            return None;
                        }
                        Some(Ok::<FluxTcp, std::io::Error>(FluxTcp::nouveau(
                            socket,
                            compte,
                            delai_tls,
                            delai_inactivite,
                        )))
                    }
                })
                .filter_map(|socket| socket);
            if let Ok(mut server) = tonic::transport::Server::builder().tls_config(tls) {
                let _ = server
                    .add_service(
                        proto::g_nmi_server::GNmiServer::new(serving_state)
                            // Tonic renvoie OUT_OF_RANGE avant d'entrer dans le service lorsque
                            // sa limite est plus basse que le message; garder sa limite au moins
                            // à 4 Mio permet au contrôle applicatif de rendre RESOURCE_EXHAUSTED.
                            .max_decoding_message_size(message_max.max(4 * 1024 * 1024)),
                    )
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = stopped.await;
                    })
                    .await;
            }
        });
        let empreinte = empreinte_pem(&config.tls.chaine_pem);
        Ok(PoigneeSimulateurGnmi {
            nom: config.nom.clone(),
            adresse,
            etat: state,
            empreinte,
            arret: Some(stop),
            tache: Some(tache),
        })
    }
}

/// Poignée d'un simulateur gNMI démarré (`Send + Sync`).
pub struct PoigneeSimulateurGnmi {
    nom: String,
    adresse: SocketAddr,
    etat: EtatGnmi,
    empreinte: String,
    arret: Option<tokio::sync::oneshot::Sender<()>>,
    tache: Option<tokio::task::JoinHandle<()>>,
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
        self.empreinte.clone()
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
        self.etat
            .journal
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Vide le journal (la numérotation continue).
    pub fn vider_journal(&self) {
        if let Ok(mut g) = self.etat.journal.lock() {
            g.clear();
        }
    }

    /// Données courantes d'une origine (clé vide : sans origine), ou `None` si elle n'existe pas.
    pub fn donnees(&self, origine: &str) -> Option<Value> {
        let debut = Instant::now();
        loop {
            if let Ok(garde) = self.etat.donnees.try_read() {
                return garde.get(origine).cloned();
            }
            if debut.elapsed() >= Duration::from_secs(5) {
                return None;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Remplace toutes les données d'une origine, **hors bande** (comme un changement fait sur la
    /// console de l'équipement) : les flux `ON_CHANGE` ouverts reçoivent la notification.
    pub fn remplacer_donnees(&self, origine: &str, donnees: Value) -> Result<(), ErreurTestkit> {
        let mut donnees_actuelles = self.verrouiller_ecriture()?;
        donnees_actuelles.insert(origine.to_owned(), donnees);
        let _ = self.etat.evenements.send(());
        Ok(())
    }

    /// Écrit une valeur à un chemin, hors bande (voir `remplacer_donnees`). Sert au contrôle
    /// `KIT-10` (détection d'un écart hors bande). Le chemin est validé comme celui d'un `update`.
    /// Prend le **même verrou** qu'un `Set` : deux `Set`, ou un `Set` et une écriture hors bande,
    /// se **sérialisent** (la copie est prise sous le verrou, l'échange fait sous le verrou) : aucune
    /// mise à jour n'est perdue.
    #[expect(clippy::result_large_err)] // La validation réutilise les erreurs gRPC du Set.
    pub fn ecrire_hors_bande(
        &self,
        chemin: &CheminControle,
        valeur: Value,
    ) -> Result<(), ErreurTestkit> {
        let origine = chemin
            .origine
            .as_deref()
            .unwrap_or(&self.etat.config.origine_par_defaut)
            .to_owned();
        if chemin.elements.is_empty() {
            return Err(erreur_protocole("chemin hors bande vide"));
        }
        if let Some(schema) = self.etat.config.schemas.get(&origine) {
            valider_cles_listes(schema, &chemin.elements)
                .and_then(|_| valider_valeur(schema, &chemin.elements, &valeur))
                .map_err(|e| erreur_protocole(e.message()))?;
        }
        let mut donnees = self.verrouiller_ecriture()?;
        let racine = donnees
            .entry(origine)
            .or_insert(Value::Object(Default::default()));
        if json_update(racine, &chemin.elements, Some(valeur), false) {
            let _ = self.etat.evenements.send(());
            Ok(())
        } else {
            Err(erreur_protocole("chemin hors bande invalide"))
        }
    }

    /// Supprime un chemin, hors bande (sans erreur si absent).
    pub fn supprimer_hors_bande(&self, chemin: &CheminControle) -> Result<(), ErreurTestkit> {
        let origine = chemin
            .origine
            .as_deref()
            .unwrap_or(&self.etat.config.origine_par_defaut)
            .to_owned();
        let mut donnees = self.verrouiller_ecriture()?;
        let racine = donnees
            .entry(origine)
            .or_insert(Value::Object(Default::default()));
        if json_update(racine, &chemin.elements, None, false) {
            let _ = self.etat.evenements.send(());
            Ok(())
        } else {
            Err(erreur_protocole("chemin hors bande invalide"))
        }
    }

    fn verrouiller_ecriture(
        &self,
    ) -> Result<tokio::sync::RwLockWriteGuard<'_, BTreeMap<String, Value>>, ErreurTestkit> {
        let debut = Instant::now();
        loop {
            if let Ok(garde) = self.etat.donnees.try_write() {
                return Ok(garde);
            }
            if debut.elapsed() >= Duration::from_secs(5) {
                return Err(erreur_protocole("délai d'attente du magasin dépassé"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Remplace la liste des pannes à chaud (les compteurs repartent de zéro).
    pub fn definir_pannes(&self, pannes: Vec<PanneGnmi>) {
        if let Ok(mut actives) = self.etat.pannes.lock() {
            actives.epuisees = vec![false; pannes.len()];
            actives.regles = pannes;
            actives.requetes = 0;
            actives.connexions = 0;
        }
    }

    /// Nombre de requêtes reçues pour un RPC depuis le démarrage (le journal vidé ne les efface pas).
    pub fn compteur_requetes(&self, rpc: RpcGnmi) -> u64 {
        self.etat
            .compteurs
            .lock()
            .ok()
            .and_then(|g| g.get(&rpc).copied())
            .unwrap_or(0)
    }

    /// Nombre de connexions TLS ouvertes en ce moment.
    pub fn connexions_ouvertes(&self) -> usize {
        self.etat.connexions.load(Ordering::Relaxed)
    }

    /// Nombre de flux `Subscribe` ouverts en ce moment.
    pub fn flux_ouverts(&self) -> usize {
        self.etat.flux.load(Ordering::Relaxed)
    }

    /// Arrête le simulateur : ferme l'écoute, les connexions et les flux.
    pub async fn arreter(mut self) {
        self.etat.arret.store(true, Ordering::Relaxed);
        if let Some(tx) = self.arret.take() {
            let _ = tx.send(());
        }
        if let Some(tache) = self.tache.take() {
            tache.abort();
            let _ = tache.await;
        }
    }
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
    client: tokio::sync::Mutex<proto::g_nmi_client::GNmiClient<tonic::transport::Channel>>,
    flux: Arc<std::sync::Mutex<Vec<std::sync::Weak<tokio::task::AbortHandle>>>>,
    senders: Arc<std::sync::Mutex<Vec<std::sync::Weak<SendSubscribeSlot>>>>,
}

impl fmt::Debug for ClientControleGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientControleGnmi")
            .field("adresse", &self.parametres.adresse)
            .finish()
    }
}

impl ClientControleGnmi {
    fn request<T>(&self, message: T) -> Result<Request<T>, ErreurTestkit> {
        let mut request = Request::new(message);
        if let Some(user) = &self.parametres.utilisateur {
            request.metadata_mut().insert(
                "username",
                user.parse()
                    .map_err(|_| erreur_configuration("nom utilisateur invalide"))?,
            );
        }
        if let Some(pass) = &self.parametres.mot_de_passe {
            request.metadata_mut().insert(
                "password",
                pass.valeur()
                    .parse()
                    .map_err(|_| erreur_configuration("secret de connexion invalide"))?,
            );
        }
        Ok(request)
    }
    fn request_brut<T>(&self, message: T, octets: &[u8]) -> Result<Request<T>, ErreurTestkit> {
        let mut request = self.request(message)?;
        if octets.len() <= 4_000 {
            let raw = hex_encode(octets)
                .parse()
                .map_err(|_| erreur_configuration("octets de requête invalides"))?;
            request.metadata_mut().insert("x-nos-testkit-raw", raw);
        }
        Ok(request)
    }
    /// Ouvre le canal : TCP, TLS (certificat vérifié selon `verification`, TLS 1.2 minimum, ALPN
    /// `h2`). N'appelle **pas** `Capabilities` (contrairement à `ClientGnmi::connecter` de
    /// `nos-connect`) : le testkit doit pouvoir éprouver un appel sans identifiants.
    ///
    /// Erreurs : [`ErreurTestkit::Tls`] (certificat refusé, empreinte différente, expiré, nom
    /// faux), [`ErreurTestkit::Transport`], [`ErreurTestkit::DelaiDepasse`].
    pub async fn connecter(
        parametres: ParametresControleGnmi,
    ) -> Result<ClientControleGnmi, ErreurTestkit> {
        if parametres.delai.is_zero() || parametres.message_max == 0 {
            return Err(erreur_configuration("délai ou taille client nul"));
        }
        let channel = match &parametres.verification {
            VerificationTlsControle::Autorite(ca) => {
                let der = certificat_der_pem(ca).ok_or_else(|| ErreurTestkit::Tls {
                    raison: "autorité PEM invalide".into(),
                })?;
                let mut racines = rustls::RootCertStore::empty();
                racines
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|_| ErreurTestkit::Tls {
                        raison: "autorité TLS invalide".into(),
                    })?;
                let mut configuration = rustls::ClientConfig::builder()
                    .with_root_certificates(racines)
                    .with_no_client_auth();
                configuration.alpn_protocols = vec![b"h2".to_vec()];
                let configuration = Arc::new(configuration);
                let nom = rustls::pki_types::ServerName::try_from(parametres.nom_tls.clone())
                    .map_err(|_| ErreurTestkit::Tls {
                        raison: "nom TLS invalide".into(),
                    })?;
                let socket = tokio::time::timeout(
                    parametres.delai,
                    tokio::net::TcpStream::connect(parametres.adresse),
                )
                .await
                .map_err(|_| ErreurTestkit::DelaiDepasse {
                    operation: "connexion".into(),
                })?
                .map_err(|e| ErreurTestkit::Transport {
                    raison: e.to_string(),
                })?;
                activer_nodelay(&socket).map_err(|e| ErreurTestkit::Transport {
                    raison: e.to_string(),
                })?;
                let flux = tokio::time::timeout(
                    parametres.delai,
                    tokio_rustls::TlsConnector::from(configuration.clone())
                        .connect(nom.clone(), socket),
                )
                .await
                .map_err(|_| ErreurTestkit::DelaiDepasse {
                    operation: "négociation TLS".into(),
                })?
                .map_err(|e| ErreurTestkit::Tls {
                    raison: format!("certificat refusé : {e}"),
                })?;
                let pret = Arc::new(tokio::sync::Mutex::new(Some(flux)));
                let pret_connecteur = pret.clone();
                let configuration_connecteur = configuration.clone();
                let adresse = parametres.adresse;
                let connecteur = tower::service_fn(move |_| {
                    let pret = pret_connecteur.clone();
                    let configuration = configuration_connecteur.clone();
                    let nom = nom.clone();
                    async move {
                        let flux = if let Some(flux) = pret.lock().await.take() {
                            flux
                        } else {
                            let socket = tokio::net::TcpStream::connect(adresse).await?;
                            activer_nodelay(&socket)?;
                            tokio_rustls::TlsConnector::from(configuration)
                                .connect(nom, socket)
                                .await
                                .map_err(|e| std::io::Error::other(e.to_string()))?
                        };
                        Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(flux))
                    }
                });
                let endpoint = tonic::transport::Endpoint::from_shared(format!(
                    "http://{}",
                    parametres.adresse
                ))
                .map_err(|_| erreur_configuration("adresse client invalide"))?
                .timeout(parametres.delai)
                .connect_timeout(parametres.delai);
                tokio::time::timeout(
                    parametres.delai,
                    endpoint.connect_with_connector(connecteur),
                )
                .await
                .map_err(|_| ErreurTestkit::DelaiDepasse {
                    operation: "connexion".into(),
                })?
                .map_err(|e| ErreurTestkit::Transport {
                    raison: e.to_string(),
                })?
            }
            VerificationTlsControle::Empreinte(attendue) => {
                let empreinte = empreinte_attendue(attendue)?;
                let provider = rustls::crypto::aws_lc_rs::default_provider();
                let verifier = VerificateurEmpreinte {
                    empreinte,
                    algorithmes: provider.signature_verification_algorithms,
                };
                let mut cfg = rustls::ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier))
                    .with_no_client_auth();
                cfg.alpn_protocols = vec![b"h2".to_vec()];
                let cfg = Arc::new(cfg);
                let preflight_socket = tokio::time::timeout(
                    parametres.delai,
                    tokio::net::TcpStream::connect(parametres.adresse),
                )
                .await
                .map_err(|_| ErreurTestkit::DelaiDepasse {
                    operation: "connexion TLS".into(),
                })?
                .map_err(|e| ErreurTestkit::Transport {
                    raison: e.to_string(),
                })?;
                activer_nodelay(&preflight_socket).map_err(|e| ErreurTestkit::Transport {
                    raison: e.to_string(),
                })?;
                let preflight_name = rustls::pki_types::ServerName::try_from(
                    parametres.nom_tls.clone(),
                )
                .map_err(|_| ErreurTestkit::Tls {
                    raison: "nom TLS invalide".into(),
                })?;
                tokio::time::timeout(
                    parametres.delai,
                    tokio_rustls::TlsConnector::from(cfg.clone())
                        .connect(preflight_name, preflight_socket),
                )
                .await
                .map_err(|_| ErreurTestkit::DelaiDepasse {
                    operation: "négociation TLS".into(),
                })?
                .map_err(|e| ErreurTestkit::Tls {
                    raison: format!("certificat refusé : {e}"),
                })?;
                let adresse = parametres.adresse;
                let nom = parametres.nom_tls.clone();
                let endpoint_pinner =
                    tonic::transport::Endpoint::from_shared(format!("http://{adresse}"))
                        .map_err(|_| erreur_configuration("adresse client invalide"))?
                        .timeout(parametres.delai)
                        .connect_timeout(parametres.delai);
                let connecteur = tower::service_fn(move |_| {
                    let cfg = cfg.clone();
                    let nom = nom.clone();
                    async move {
                        let socket = tokio::net::TcpStream::connect(adresse).await?;
                        activer_nodelay(&socket)?;
                        let nom = rustls::pki_types::ServerName::try_from(nom).map_err(|e| {
                            std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
                        })?;
                        let flux = tokio_rustls::TlsConnector::from(cfg)
                            .connect(nom, socket)
                            .await
                            .map_err(|e| std::io::Error::other(e.to_string()))?;
                        Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(flux))
                    }
                });
                tokio::time::timeout(
                    parametres.delai,
                    endpoint_pinner.connect_with_connector(connecteur),
                )
                .await
                .map_err(|_| ErreurTestkit::DelaiDepasse {
                    operation: "connexion TLS".into(),
                })?
                .map_err(|e| ErreurTestkit::Tls {
                    raison: format!("certificat serveur refusé : {e}"),
                })?
            }
        };
        let client = proto::g_nmi_client::GNmiClient::new(channel)
            .max_decoding_message_size(parametres.message_max);
        Ok(ClientControleGnmi {
            parametres,
            client: tokio::sync::Mutex::new(client),
            flux: Arc::new(std::sync::Mutex::new(Vec::new())),
            senders: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
    }

    /// `Capabilities`.
    pub async fn capacites(&self) -> Result<CapacitesControle, ErreurTestkit> {
        let mut c = self.client.lock().await;
        let response = c
            .capabilities(self.request(proto::CapabilityRequest::default())?)
            .await
            .map_err(|s| status_erreur_pour(s, "capabilities"))?
            .into_inner();
        Ok(CapacitesControle {
            version_gnmi: response.g_nmi_version,
            encodages: response
                .supported_encodings
                .into_iter()
                .filter_map(|e| match e {
                    0 => Some(EncodageControle::Json),
                    1 => Some(EncodageControle::Octets),
                    2 => Some(EncodageControle::Proto),
                    3 => Some(EncodageControle::Ascii),
                    4 => Some(EncodageControle::JsonIetf),
                    _ => None,
                })
                .collect(),
            modeles: response
                .supported_models
                .into_iter()
                .map(|m| ModeleControle {
                    nom: m.name,
                    organisation: m.organization,
                    version: m.version,
                })
                .collect(),
        })
    }

    /// `Get`.
    pub async fn lire(&self, demande: &DemandeGet) -> Result<ReponseGetControle, ErreurTestkit> {
        let req = proto::GetRequest {
            prefix: demande.prefixe.as_ref().map(prefixe_vers_proto),
            path: demande.chemins.iter().map(chemin_vers_proto).collect(),
            r#type: match demande.type_donnees {
                TypeDonneesControle::Tout => 0,
                TypeDonneesControle::Config => 1,
                TypeDonneesControle::Etat => 2,
                TypeDonneesControle::Operationnel => 3,
            },
            encoding: enc_code(demande.encodage),
        };
        let mut c = self.client.lock().await;
        let r = c
            .get(self.request(req)?)
            .await
            .map_err(|s| status_erreur_pour(s, "get"))?
            .into_inner();
        let notifications = r
            .notification
            .into_iter()
            .map(notification_depuis_proto)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ReponseGetControle { notifications })
    }

    /// `Set` : **un** `SetRequest` pour toute la demande.
    pub async fn ecrire(&self, demande: &DemandeSet) -> Result<ReponseSetControle, ErreurTestkit> {
        let mut raw = proto::SetRequest {
            prefix: demande.prefixe.as_ref().map(prefixe_vers_proto),
            ..Default::default()
        };
        for p in &demande.suppressions {
            raw.delete.push(chemin_vers_proto(p));
        }
        for u in &demande.remplacements {
            raw.replace.push(mise_a_jour_vers_proto(u)?);
        }
        for u in &demande.mises_a_jour {
            raw.update.push(mise_a_jour_vers_proto(u)?);
        }
        let mut c = self.client.lock().await;
        let r = c
            .set(self.request(raw)?)
            .await
            .map_err(|s| status_erreur_pour(s, "set"))?
            .into_inner();
        Ok(ReponseSetControle {
            prefixe: r.prefix.map(prefixe_depuis_proto).transpose()?,
            horodatage_ns: r.timestamp,
            resultats: r
                .response
                .into_iter()
                .filter_map(|x| {
                    Some(ResultatOperationControle {
                        chemin: chemin_depuis_proto(x.path?).ok()?,
                        operation: match x.op {
                            1 => OperationSetControle::Delete,
                            2 => OperationSetControle::Replace,
                            3 => OperationSetControle::Update,
                            _ => return None,
                        },
                        code: 0,
                        message: String::new(),
                    })
                })
                .collect(),
        })
    }

    /// Ouvre un flux `Subscribe` et envoie la `SubscriptionList`. Le flux rend d'abord les
    /// notifications de l'état courant puis `SynchroTerminee` (sauf `changements_seulement`, qui
    /// n'envoie que `SynchroTerminee`).
    pub async fn souscrire(
        &self,
        demande: &DemandeSouscription,
    ) -> Result<FluxSouscription, ErreurTestkit> {
        let list = proto::SubscriptionList {
            prefix: demande.prefixe.as_ref().map(prefixe_vers_proto),
            subscription: demande
                .abonnements
                .iter()
                .map(|a| proto::Subscription {
                    path: Some(chemin_vers_proto(&a.chemin)),
                    sample_interval: a.intervalle_ns,
                    suppress_redundant: a.supprimer_redondants,
                    heartbeat_interval: a.battement_ns,
                    mode: match a.mode {
                        ModeFlux::ChoisiParCible => 0,
                        ModeFlux::SurChangement => 1,
                        ModeFlux::Echantillon => 2,
                    },
                })
                .collect(),
            mode: match demande.mode {
                ModeSouscription::Stream => 0,
                ModeSouscription::Once => 1,
                ModeSouscription::Poll => 2,
            },
            updates_only: demande.changements_seulement,
            encoding: 4,
        };
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tx.send(proto::SubscribeRequest {
            request: Some(proto::subscribe_request::Request::Subscribe(list)),
        })
        .await
        .map_err(|_| ErreurTestkit::Transport {
            raison: "flux Subscribe fermé".into(),
        })?;
        let mut client = self.client.lock().await;
        let response = client
            .subscribe(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
            .map_err(status_erreur)?
            .into_inner();
        let (tx_reponse, rx_reponse) = tokio::sync::mpsc::channel(16);
        let tache = tokio::spawn(async move {
            let mut flux = response;
            loop {
                match flux.message().await {
                    Ok(Some(message)) => {
                        if tx_reponse.send(Ok(message)).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(status) => {
                        let _ = tx_reponse.send(Err(status)).await;
                        return;
                    }
                }
            }
        });
        let arret = Arc::new(tache.abort_handle());
        if let Ok(mut flux_ouverts) = self.flux.lock() {
            flux_ouverts.retain(|faible| faible.strong_count() > 0);
            flux_ouverts.push(Arc::downgrade(&arret));
        }
        let sender = Arc::new(tokio::sync::Mutex::new(Some(tx)));
        if let Ok(mut senders) = self.senders.lock() {
            senders.retain(|faible| faible.strong_count() > 0);
            senders.push(Arc::downgrade(&sender));
        }
        Ok(FluxSouscription {
            mode: demande.mode,
            sender,
            receiver: rx_reponse,
            arret,
        })
    }

    /// Envoie des octets **bruts** comme message d'un RPC unaire (`Capabilities`, `Get`, `Set`) et
    /// rend les octets bruts de la réponse. Pour éprouver une cible avec un protobuf corrompu ou un
    /// message trop gros (`BRIEF-TEST-7`). `Subscribe` n'est pas permis ici (utiliser `souscrire`).
    pub async fn appeler_octets(
        &self,
        rpc: RpcGnmi,
        octets: &[u8],
    ) -> Result<Vec<u8>, ErreurTestkit> {
        let mut c = self.client.lock().await;
        match rpc {
            RpcGnmi::Capabilities => {
                let r = proto::CapabilityRequest::decode(octets)
                    .map_err(|_| statut_argument_local("Capabilities protobuf invalide"))?;
                Ok(c.capabilities(self.request_brut(r, octets)?)
                    .await
                    .map_err(status_erreur)?
                    .into_inner()
                    .encode_to_vec())
            }
            RpcGnmi::Get => {
                let r = proto::GetRequest::decode(octets)
                    .map_err(|_| statut_argument_local("Get protobuf invalide"))?;
                Ok(c.get(self.request_brut(r, octets)?)
                    .await
                    .map_err(status_erreur)?
                    .into_inner()
                    .encode_to_vec())
            }
            RpcGnmi::Set => {
                let r = proto::SetRequest::decode(octets)
                    .map_err(|_| statut_argument_local("Set protobuf invalide"))?;
                Ok(c.set(self.request_brut(r, octets)?)
                    .await
                    .map_err(status_erreur)?
                    .into_inner()
                    .encode_to_vec())
            }
            RpcGnmi::Subscribe => Err(erreur_configuration("utiliser souscrire pour Subscribe")),
        }
    }

    /// Ferme le canal.
    pub async fn fermer(self) {
        let senders = self
            .senders
            .lock()
            .ok()
            .map(|liste| {
                liste
                    .iter()
                    .filter_map(std::sync::Weak::upgrade)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for sender in senders {
            sender.lock().await.take();
        }
        if let Ok(flux) = self.flux.lock() {
            for arret in flux.iter().filter_map(std::sync::Weak::upgrade) {
                arret.abort();
            }
        }
    }
}

impl Drop for ClientControleGnmi {
    fn drop(&mut self) {
        if let Ok(senders) = self.senders.lock() {
            for sender in senders.iter().filter_map(std::sync::Weak::upgrade) {
                if let Ok(mut sender) = sender.try_lock() {
                    sender.take();
                }
            }
        }
        if let Ok(flux) = self.flux.lock() {
            for arret in flux.iter().filter_map(std::sync::Weak::upgrade) {
                arret.abort();
            }
        }
    }
}

fn enc_code(e: EncodageControle) -> i32 {
    match e {
        EncodageControle::Json => 0,
        EncodageControle::Octets => 1,
        EncodageControle::Proto => 2,
        EncodageControle::Ascii => 3,
        EncodageControle::JsonIetf => 4,
    }
}
fn status_erreur(s: Status) -> ErreurTestkit {
    status_erreur_pour(s, "gNMI")
}

fn status_erreur_pour(s: Status, operation: &str) -> ErreurTestkit {
    if s.code() == tonic::Code::DeadlineExceeded
        || (s.code() == tonic::Code::Cancelled
            && s.message().to_ascii_lowercase().contains("timeout"))
    {
        return ErreurTestkit::DelaiDepasse {
            operation: operation.to_owned(),
        };
    }
    let resultats_set = DetailsSetProto::decode(s.details())
        .ok()
        .map(|d| {
            d.operations
                .into_iter()
                .filter_map(|x| {
                    Some(ResultatOperationControle {
                        chemin: chemin_depuis_proto(x.path?).ok()?,
                        operation: match x.operation {
                            1 => OperationSetControle::Delete,
                            2 => OperationSetControle::Replace,
                            3 => OperationSetControle::Update,
                            _ => return None,
                        },
                        code: x.code,
                        message: x.message.chars().take(512).collect(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    ErreurTestkit::Statut {
        code: s.code() as i32,
        message: s.message().chars().take(512).collect(),
        resultats_set,
    }
}

#[derive(Debug)]
struct VerificateurEmpreinte {
    empreinte: Vec<u8>,
    algorithmes: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for VerificateurEmpreinte {
    fn verify_server_cert(
        &self,
        cert: &rustls::pki_types::CertificateDer<'_>,
        _intermediaires: &[rustls::pki_types::CertificateDer<'_>],
        _nom: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        maintenant: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        if Sha256::digest(cert.as_ref()).as_slice() != self.empreinte.as_slice() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        let (debut, fin) = cert_validity(cert.as_ref()).ok_or(
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        let instant = maintenant.as_secs() as i64;
        if instant < debut {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if instant > fin {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(msg, cert, signature, &self.algorithmes)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(msg, cert, signature, &self.algorithmes)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithmes.supported_schemes()
    }
}

fn empreinte_attendue(hex: &str) -> Result<Vec<u8>, ErreurTestkit> {
    if hex.len() != 64 {
        return Err(ErreurTestkit::Tls {
            raison: "empreinte SHA-256 invalide".into(),
        });
    }
    let bytes = hex_decode(hex, 32)
        .filter(|v| v.len() == 32)
        .ok_or_else(|| ErreurTestkit::Tls {
            raison: "empreinte SHA-256 invalide".into(),
        })?;
    Ok(bytes)
}

fn der_element(input: &[u8], position: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *input.get(position)?;
    let first = *input.get(position.checked_add(1)?)?;
    let (length, start) = if first & 0x80 == 0 {
        (usize::from(first), position + 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let end = position.checked_add(2)?.checked_add(count)?;
        let mut n = 0usize;
        for b in input.get(position + 2..end)? {
            n = n.checked_mul(256)?.checked_add(usize::from(*b))?;
        }
        (n, end)
    };
    let end = start.checked_add(length)?;
    Some((tag, input.get(start..end)?, end))
}

fn asn1_instant(tag: u8, value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    let (year, offset) = if tag == 0x17 {
        let yy = text.get(..2)?.parse::<i64>().ok()?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
    } else if tag == 0x18 {
        (text.get(..4)?.parse::<i64>().ok()?, 4)
    } else {
        return None;
    };
    let number = |start: usize, len: usize| text.get(start..start + len)?.parse::<i64>().ok();
    let month = number(offset, 2)?;
    let day = number(offset + 2, 2)?;
    let hour = number(offset + 4, 2)?;
    let minute = number(offset + 6, 2)?;
    let second = number(offset + 8, 2)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468) * 86400 + hour * 3600 + minute * 60 + second)
}

fn cert_validity(cert: &[u8]) -> Option<(i64, i64)> {
    let (tag, outer, _) = der_element(cert, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = der_element(outer, 0)?;
    if tag != 0x30 {
        return None;
    }
    let mut p = 0;
    if der_element(tbs, p)?.0 == 0xa0 {
        p = der_element(tbs, p)?.2;
    }
    for _ in 0..3 {
        p = der_element(tbs, p)?.2;
    }
    let (tag, validity, _) = der_element(tbs, p)?;
    if tag != 0x30 {
        return None;
    }
    let (before_tag, before, next) = der_element(validity, 0)?;
    let (after_tag, after, _) = der_element(validity, next)?;
    Some((
        asn1_instant(before_tag, before)?,
        asn1_instant(after_tag, after)?,
    ))
}
fn notification_depuis_proto(
    n: proto::Notification,
) -> Result<NotificationControle, ErreurTestkit> {
    let prefixe = n.prefix.map(prefixe_depuis_proto).transpose()?;
    let mises_a_jour = n
        .update
        .into_iter()
        .map(mise_a_jour_depuis_proto)
        .collect::<Result<Vec<_>, _>>()?;
    let suppressions = n
        .delete
        .into_iter()
        .map(chemin_depuis_proto)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(NotificationControle {
        horodatage_ns: n.timestamp,
        prefixe,
        mises_a_jour,
        suppressions,
    })
}

/// Flux `Subscribe` ouvert par [`ClientControleGnmi::souscrire`].
pub struct FluxSouscription {
    mode: ModeSouscription,
    sender: Arc<SendSubscribeSlot>,
    receiver: tokio::sync::mpsc::Receiver<Result<proto::SubscribeResponse, Status>>,
    arret: Arc<tokio::task::AbortHandle>,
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
        let next = tokio::time::timeout(delai, self.receiver.recv())
            .await
            .map_err(|_| ErreurTestkit::DelaiDepasse {
                operation: "subscribe".into(),
            })?;
        let Some(next) = next else { return Ok(None) };
        let msg = next.map_err(status_erreur)?;
        match msg.response {
            Some(proto::subscribe_response::Response::SyncResponse(_)) => {
                Ok(Some(EvenementSouscription::SynchroTerminee))
            }
            Some(proto::subscribe_response::Response::Update(n)) => Ok(Some(
                EvenementSouscription::Notification(notification_depuis_proto(n)?),
            )),
            Some(proto::subscribe_response::Response::Error(e)) => Err(ErreurTestkit::Statut {
                code: e.code as i32,
                message: e.message.chars().take(512).collect(),
                resultats_set: vec![],
            }),
            None => Err(erreur_protocole("SubscribeResponse vide")),
        }
    }

    /// `POLL` : envoie un message `Poll` ; la réponse (notifications puis `SynchroTerminee`) se
    /// lit avec `suivant`. Sur un flux qui n'est pas `POLL`, l'équipement répond `INVALID_ARGUMENT`.
    pub async fn interroger(&mut self) -> Result<(), ErreurTestkit> {
        if self.mode != ModeSouscription::Poll {
            return Err(ErreurTestkit::Statut {
                code: 3,
                message: "Poll interdit hors du mode POLL".into(),
                resultats_set: vec![],
            });
        }
        let sender = self.sender.lock().await;
        sender
            .as_ref()
            .ok_or_else(|| erreur_protocole("flux fermé"))?
            .send(proto::SubscribeRequest {
                request: Some(proto::subscribe_request::Request::Poll(proto::Poll {})),
            })
            .await
            .map_err(|_| ErreurTestkit::Transport {
                raison: "flux Subscribe fermé".into(),
            })
    }

    /// Annule le RPC (le client met fin à l'abonnement : `gNMI-spec-3.5.1.1-MUST-2`).
    pub async fn fermer(self) {
        self.arret.abort();
    }
}

impl Drop for FluxSouscription {
    fn drop(&mut self) {
        self.arret.abort();
        if let Ok(mut sender) = self.sender.try_lock() {
            sender.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn flux_acceptes_activent_tcp_nodelay() {
        let ecouteur = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("écouteur local");
        let client = tokio::net::TcpStream::connect(ecouteur.local_addr().expect("adresse"));
        let (_, serveur) = tokio::join!(client, ecouteur.accept());
        let (socket, _) = serveur.expect("connexion acceptée");
        activer_nodelay(&socket).expect("TCP_NODELAY doit être activable");
        assert!(socket.nodelay().expect("lecture de TCP_NODELAY"));
    }

    fn champ_bytes(champ: u8, valeur: &[u8]) -> Vec<u8> {
        let mut resultat = vec![(champ << 3) | 2, valeur.len() as u8];
        resultat.extend_from_slice(valeur);
        resultat
    }

    fn liste_subscribe_fabrique(mode: u8) -> Vec<u8> {
        let abonnement = champ_bytes(1, &[]); // chemin racine, sérialisé comme sous-message vide
        let mut liste = champ_bytes(2, &abonnement);
        liste.extend([0x28, mode]); // field 5: SubscriptionList.mode (ONCE=1, POLL=2)
        champ_bytes(1, &liste)
    }

    #[tokio::test]
    async fn subscribe_lit_les_numeros_de_champ_officiels_depuis_des_octets_bruts() {
        for (mode, attend_sync_initiale) in [(1_u8, true), (2_u8, false)] {
            let fixture =
                FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS valide");
            let mut config =
                ConfigSimulateurGnmi::nouvelle("subscribe-wire", fixture.identite_serveur());
            config.donnees_initiales.insert(
                String::new(),
                serde_json::json!({"system":{"config":{"hostname":"routeur"}}}),
            );
            let simulateur = SimulateurGnmi::demarrer(config)
                .await
                .expect("serveur démarré");
            let client = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
                simulateur.adresse(),
                "localhost",
                VerificationTlsControle::Autorite(fixture.autorite_pem.clone()),
            ))
            .await
            .expect("client connecté");

            // Ces octets suivent les tags OpenConfig écrits ici, indépendamment du .proto généré.
            let raw = liste_subscribe_fabrique(mode);
            let list = match proto::SubscribeRequest::decode(raw.as_slice())
                .expect("octets protobuf valides")
                .request
            {
                Some(proto::subscribe_request::Request::Subscribe(list)) => list,
                _ => panic!("les octets bruts doivent porter une SubscriptionList"),
            };
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tx.send(proto::SubscribeRequest {
                request: Some(proto::subscribe_request::Request::Subscribe(list)),
            })
            .await
            .expect("requête envoyée");
            let mut rpc = client.client.lock().await;
            let mut stream = rpc
                .subscribe(tokio_stream::wrappers::ReceiverStream::new(rx))
                .await
                .expect("Subscribe accepté")
                .into_inner();
            if attend_sync_initiale {
                assert!(matches!(
                    stream
                        .message()
                        .await
                        .expect("notification reçue")
                        .and_then(|r| r.response),
                    Some(proto::subscribe_response::Response::Update(_))
                ));
                assert!(matches!(
                    stream
                        .message()
                        .await
                        .expect("sync reçu")
                        .and_then(|r| r.response),
                    Some(proto::subscribe_response::Response::SyncResponse(true))
                ));
                assert!(stream.message().await.expect("fin ONCE reçue").is_none());
            } else {
                assert!(
                    tokio::time::timeout(Duration::from_millis(40), stream.message())
                        .await
                        .is_err(),
                    "POLL ne doit rien émettre avant Poll"
                );
                tx.send(proto::SubscribeRequest {
                    request: Some(proto::subscribe_request::Request::Poll(proto::Poll {})),
                })
                .await
                .expect("Poll envoyé");
                let poll_update = stream.message().await.expect("notification POLL reçue");
                assert!(
                    matches!(
                        poll_update.as_ref().and_then(|r| r.response.as_ref()),
                        Some(proto::subscribe_response::Response::Update(_))
                    ),
                    "réponse POLL inattendue: {poll_update:?}"
                );
                assert!(matches!(
                    stream
                        .message()
                        .await
                        .expect("sync POLL reçu")
                        .and_then(|r| r.response),
                    Some(proto::subscribe_response::Response::SyncResponse(true))
                ));
            }
            drop(rpc);
            client.fermer().await;
            simulateur.arreter().await;
        }
    }

    #[tokio::test]
    async fn chemin_gnmi_trop_long_est_rejete_rapidement() {
        let fixture =
            FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS valide");
        let config = ConfigSimulateurGnmi::nouvelle("chemin-hostile", fixture.identite_serveur());
        let simulateur = SimulateurGnmi::demarrer(config)
            .await
            .expect("serveur démarré");
        let client = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
            simulateur.adresse(),
            "localhost",
            VerificationTlsControle::Autorite(fixture.autorite_pem.clone()),
        ))
        .await
        .expect("client connecté");
        let requete = proto::GetRequest {
            path: vec![proto::Path {
                elem: (0..1_025)
                    .map(|_| proto::PathElem {
                        name: "x".into(),
                        key: Default::default(),
                    })
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let debut = Instant::now();
        let resultat = tokio::time::timeout(Duration::from_millis(500), async {
            client.client.lock().await.get(Request::new(requete)).await
        })
        .await
        .expect("rejet borné");
        assert_eq!(
            resultat.expect_err("chemin hostile refusé").code(),
            tonic::Code::InvalidArgument
        );
        assert!(debut.elapsed() < Duration::from_millis(500));
        client.fermer().await;
        simulateur.arreter().await;
    }

    #[tokio::test]
    async fn subscribe_refuse_poll_et_deuxieme_liste_sur_flux_ouvert() {
        for envoie_poll in [true, false] {
            let fixture =
                FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS valide");
            let mut config =
                ConfigSimulateurGnmi::nouvelle("subscribe-invalid", fixture.identite_serveur());
            config
                .donnees_initiales
                .insert(String::new(), serde_json::json!({"leaf":"v"}));
            let simulateur = SimulateurGnmi::demarrer(config)
                .await
                .expect("serveur démarré");
            let client = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
                simulateur.adresse(),
                "localhost",
                VerificationTlsControle::Autorite(fixture.autorite_pem.clone()),
            ))
            .await
            .expect("client connecté");
            let raw = liste_subscribe_fabrique(0);
            let list = match proto::SubscribeRequest::decode(raw.as_slice())
                .expect("octets fabriqués")
                .request
            {
                Some(proto::subscribe_request::Request::Subscribe(list)) => list,
                _ => panic!("SubscriptionList attendue"),
            };
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tx.send(proto::SubscribeRequest {
                request: Some(proto::subscribe_request::Request::Subscribe(list.clone())),
            })
            .await
            .expect("première liste envoyée");
            let mut rpc = client.client.lock().await;
            let mut stream = rpc
                .subscribe(tokio_stream::wrappers::ReceiverStream::new(rx))
                .await
                .expect("flux ouvert")
                .into_inner();
            assert!(stream.message().await.expect("état initial").is_some());
            assert!(stream.message().await.expect("synchro initiale").is_some());
            let invalide = if envoie_poll {
                proto::SubscribeRequest {
                    request: Some(proto::subscribe_request::Request::Poll(proto::Poll {})),
                }
            } else {
                proto::SubscribeRequest {
                    request: Some(proto::subscribe_request::Request::Subscribe(list)),
                }
            };
            tx.send(invalide)
                .await
                .expect("message invalide transmis au serveur");
            let erreur = tokio::time::timeout(Duration::from_millis(500), stream.message())
                .await
                .expect("rejet rapide")
                .expect_err("serveur doit refuser le message");
            assert_eq!(erreur.code(), tonic::Code::InvalidArgument);
            drop(rpc);
            client.fermer().await;
            simulateur.arreter().await;
        }
    }

    #[tokio::test]
    async fn serveur_decode_un_message_superieur_au_defaut_tonic() {
        let fixture =
            FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS valide");
        let config = ConfigSimulateurGnmi::nouvelle("message-16-mio", fixture.identite_serveur());
        let simulateur = SimulateurGnmi::demarrer(config)
            .await
            .expect("serveur démarré");
        let client = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
            simulateur.adresse(),
            "localhost",
            VerificationTlsControle::Autorite(fixture.autorite_pem.clone()),
        ))
        .await
        .expect("client connecté");
        let payload = "x".repeat(5 * 1024 * 1024);
        let demande = DemandeSet {
            mises_a_jour: vec![MiseAJourControle {
                chemin: CheminControle::analyser("/system/config/hostname").expect("chemin valide"),
                valeur: ValeurControle::Texte(payload),
            }],
            ..Default::default()
        };
        let resultat = tokio::time::timeout(Duration::from_secs(5), client.ecrire(&demande))
            .await
            .expect("message 5 Mio traité sans dépasser le délai");
        assert!(
            resultat.is_ok(),
            "message inférieur à message_max refusé: {resultat:?}"
        );
        client.fermer().await;
        simulateur.arreter().await;
    }

    #[tokio::test]
    async fn set_rejete_avant_transaction_est_journalise_comme_statut() {
        let fixture =
            FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS valide");
        let mut config = ConfigSimulateurGnmi::nouvelle("set-refuse", fixture.identite_serveur());
        config.limites.chemins_max = 1;
        let simulateur = SimulateurGnmi::demarrer(config)
            .await
            .expect("serveur démarré");
        let client = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
            simulateur.adresse(),
            "localhost",
            VerificationTlsControle::Autorite(fixture.autorite_pem.clone()),
        ))
        .await
        .expect("client connecté");
        let demande = DemandeSet {
            mises_a_jour: ["/system/config/hostname", "/system/config/domain-name"]
                .into_iter()
                .map(|chemin| MiseAJourControle {
                    chemin: CheminControle::analyser(chemin).expect("chemin valide"),
                    valeur: ValeurControle::Texte("v".into()),
                })
                .collect(),
            ..Default::default()
        };
        let resultat = client.ecrire(&demande).await;
        assert!(matches!(
            resultat,
            Err(ErreurTestkit::Statut { code: 3, .. })
        ));
        assert!(matches!(
            simulateur.journal_requetes().last().map(|r| &r.decision),
            Some(DecisionSimulee::Statut {
                code: 3,
                appliquee: false
            })
        ));
        client.fermer().await;
        simulateur.arreter().await;
    }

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

    #[tokio::test]
    async fn mesure_set_au_nombre_maximal_de_chemins() {
        let fixture = FixtureTls::generer(&OptionsFixtureTls::par_defaut())
            .expect("la fixture TLS de mesure doit être valide");
        let config = ConfigSimulateurGnmi::nouvelle("mesure-wp511", fixture.identite_serveur());
        let nombre = config.limites.chemins_max;
        let simulateur = SimulateurGnmi::demarrer(config.clone())
            .await
            .expect("le simulateur de mesure doit démarrer");
        let parametres = ParametresControleGnmi::nouveau(
            simulateur.adresse(),
            "localhost",
            VerificationTlsControle::Autorite(fixture.autorite_pem.clone()),
        );
        let client = ClientControleGnmi::connecter(parametres)
            .await
            .expect("le client de mesure doit se connecter");
        let chemin = CheminControle::analyser("/system/config/hostname")
            .expect("le chemin de mesure doit être valide");
        let demande = DemandeSet {
            mises_a_jour: (0..nombre)
                .map(|_| MiseAJourControle {
                    chemin: chemin.clone(),
                    valeur: ValeurControle::Texte("routeur-mesure".into()),
                })
                .collect(),
            ..DemandeSet::default()
        };
        let debut = Instant::now();
        let reponse = client
            .ecrire(&demande)
            .await
            .expect("Set à la limite de chemins doit réussir");
        let duree = debut.elapsed();
        eprintln!(
            "MESURE_RELEASE_SET_1024_MS={:.3}",
            duree.as_secs_f64() * 1000.0
        );
        assert_eq!(reponse.resultats.len(), nombre);
        assert_eq!(simulateur.compteur_requetes(RpcGnmi::Set), 1);
        client.fermer().await;
        simulateur.arreter().await;
    }

    fn element(nom: &str, cles: &[(&str, &str)]) -> ElementControle {
        ElementControle {
            nom: nom.into(),
            cles: cles
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn json_update_cree_une_liste_absente_a_deux_cles() {
        let mut racine = serde_json::json!({"protocols": {}});
        let chemin = [
            element("protocols", &[]),
            element("protocol", &[("identifier", "BGP"), ("name", "BGP")]),
        ];
        let valeur = serde_json::json!({"identifier": "BGP", "name": "BGP", "bgp": {"global": {}}});
        assert!(json_update(
            &mut racine,
            &chemin,
            Some(valeur.clone()),
            false
        ));
        assert_eq!(racine["protocols"]["protocol"], serde_json::json!([valeur]));
        // Une suppression sur une liste absente ne crée rien.
        let mut vide = serde_json::json!({});
        assert!(json_update(&mut vide, &chemin, None, false));
        assert_eq!(vide, serde_json::json!({}));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn json_update_retrouve_une_cle_numerique() {
        let mut racine =
            serde_json::json!({"vlans": {"vlan": [{"vlan-id": 100, "config": {"name": "a"}}]}});
        let chemin = [
            element("vlans", &[]),
            element("vlan", &[("vlan-id", "100")]),
            element("config", &[]),
        ];
        assert!(json_update(
            &mut racine,
            &chemin,
            Some(serde_json::json!({"name": "b"})),
            false
        ));
        let liste = racine["vlans"]["vlan"].as_array().map(Vec::len);
        assert_eq!(
            liste,
            Some(1),
            "l'élément existant est mis à jour, pas dupliqué"
        );
        assert_eq!(racine["vlans"]["vlan"][0]["config"]["name"], "b");
        assert_eq!(texte_cle(&serde_json::json!(100)).as_deref(), Some("100"));
        assert_eq!(texte_cle(&serde_json::json!(true)).as_deref(), Some("true"));
        assert_eq!(texte_cle(&serde_json::json!({"a": 1})), None);
    }
}
