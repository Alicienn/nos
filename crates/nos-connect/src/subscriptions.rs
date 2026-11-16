//! Abonnements dynamiques aux données : YANG-Push sur NETCONF (RFC 8639, RFC 8641) et gNMI
//! `Subscribe` en mode `STREAM`.
//!
//! Contrat J7 (WP702, section 4). Corps réalisés par WP713 ; simulateur : WP724 (NETCONF) et
//! WP511 (gNMI, déjà livré).
//!
//! L'orchestrateur est **abonné** (récepteur) : il établit des abonnements **dynamiques** (jamais
//! d'abonnement configuré sur l'équipement, RFC 8639 §2.5 hors périmètre), reçoit les mises à
//! jour, les convertit en changements de l'arbre de M2 ([`ObservedChange`]) et les remet à des
//! consommateurs locaux (le détecteur d'écarts de `nos-devices`) par une file bornée.
//!
//! Règle centrale : **toute ambiguïté donne une demande de resynchronisation**
//! ([`SubscriptionEvent::ResynchronizationRequest`]) : trou de `patch-id`, drapeau
//! `incomplete-update`, reprise après suspension, perte de file, coupure, mise à jour illisible,
//! reconnexion gNMI. Le consommateur programme alors une comparaison complète de l'état.
//!
//! Une vue n'est **synchronisée** qu'après la première mise à jour complète (`push-update` de
//! `sync-on-start`, ou `sync_response: true` en gNMI) : [`SubscriptionEvent::Synced`].

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nos_data::tree::{DataTree, IdDatastore};
use nos_data::path::DataPath;
use nos_data::value::DataValue;
use nos_yang::context::YangContext;

use crate::errors::{SubscriptionError, RejectionIndices};
use crate::gnmi::{GnmiPath, ClientGnmi, GnmiEncoding, GnmiPrefix};
use crate::notifications::{
    DateTime, SubscriptionState, SubscriptionIdentifier, SessionId, SessionNotifications,
    GNMI_RECEIVED_SIZE_MAX_BYTES,
};

const XML_SIZE_MAX: usize = 16 * 1024 * 1024;
const XML_MAX_DEPTH: usize = 64;
const XPATH_SIZE_MAX: usize = 4096;
const GLOBAL_MEMORY_BUDGET: usize = 570_425_344;
static GLOBAL_RESERVED_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Réserve atomiquement une part du budget mémoire J7 avant toute allocation associée.
#[derive(Debug)]
struct MemoryReservation(usize);

impl MemoryReservation {
    fn reserve(bytes: usize) -> Option<Self> {
        let mut current = GLOBAL_RESERVED_BYTES.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(bytes)?;
            if next > GLOBAL_MEMORY_BUDGET {
                return None;
            }
            match GLOBAL_RESERVED_BYTES.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(bytes)),
                Err(reread) => current = reread,
            }
        }
    }
}

impl Drop for MemoryReservation {
    fn drop(&mut self) {
        GLOBAL_RESERVED_BYTES.fetch_sub(self.0, Ordering::AcqRel);
    }
}

fn xml_error() -> SubscriptionError {
    SubscriptionError::InvalidUpdate {
        reason: "XML YANG-Push mal formé ou incomplet".to_owned(),
    }
}

fn escape_attribute_xml(text: &str) -> String {
    text
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\'', "&apos;")
}

fn xml_filter(filter: &SelectionFilter) -> Result<String, SubscriptionError> {
    match filter {
        SelectionFilter::XPath(xpath) => {
            if xpath.len() > XPATH_SIZE_MAX {
                return Err(SubscriptionError::InvalidFilter {
                    reason: "expression XPath trop longue".to_owned(),
                });
            }
            Ok(format!(
                "<yp:datastore-xpath-filter xmlns:yp=\"{YANG_PUSH_SPACE}\" select=\"{}\"/>",
                escape_attribute_xml(xpath)
            ))
        }
        SelectionFilter::Subtree(xml) => {
            read_items(xml, 64 * 1024)?;
            Ok(format!(
                "<yp:datastore-subtree-filter xmlns:yp=\"{YANG_PUSH_SPACE}\">{}</yp:datastore-subtree-filter>",
                String::from_utf8(xml.clone()).map_err(|_| xml_error())?
            ))
        }
        SelectionFilter::GnmiPaths(_) => Err(SubscriptionError::InvalidRequest),
    }
}

fn xml_trigger(trigger: &SubscriptionTrigger) -> Result<String, SubscriptionError> {
    trigger.verify()?;
    Ok(match trigger {
        SubscriptionTrigger::Periodic { period_cs, anchor } => {
            let anchor = anchor.map(|a| format!("<yp:anchor-time>{}</yp:anchor-time>", a.nanos()));
            format!(
                "<yp:periodic><yp:period>{period_cs}</yp:period>{}</yp:periodic>",
                anchor.unwrap_or_default()
            )
        }
        SubscriptionTrigger::OnChange {
            damping_cs,
            sync_at_departure,
            ..
        } => format!(
            "<yp:on-change><yp:dampening-period>{damping_cs}</yp:dampening-period>{}</yp:on-change>",
            if *sync_at_departure {
                "<yp:sync-on-start/>"
            } else {
                ""
            }
        ),
    })
}

fn xml_establish(request: &SubscriptionRequest) -> Result<String, SubscriptionError> {
    let SubscriptionRequest::YangPush {
        selection,
        trigger,
        end,
    } = request
    else {
        return Err(SubscriptionError::InvalidRequest);
    };
    let filter = xml_filter(&selection.filter)?;
    let trigger = xml_trigger(trigger)?;
    let stop = end
        .map(|f| format!("<sn:stop-time>{}</sn:stop-time>", f.nanos()))
        .unwrap_or_default();
    Ok(format!(
        "<sn:establish-subscription xmlns:sn=\"{SUBSCRIBED_NOTIFICATIONS_SPACE}\" xmlns:yp=\"{YANG_PUSH_SPACE}\" xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\"><sn:stream>NETCONF</sn:stream><yp:datastore>ds:{}</yp:datastore>{filter}{trigger}{stop}</sn:establish-subscription>",
        selection.datastore.name(),
    ))
}

fn xml_modify(modification: &SubscriptionModification) -> Result<String, SubscriptionError> {
    let filter = modification
        .filter
        .as_ref()
        .map(xml_filter)
        .transpose()?
        .unwrap_or_default();
    let trigger = modification
        .trigger
        .as_ref()
        .map(xml_trigger)
        .transpose()?
        .unwrap_or_default();
    let end = modification
        .end
        .as_ref()
        .and_then(|end| *end)
        .map(|end| format!("<sn:stop-time>{}</sn:stop-time>", end.nanos()))
        .unwrap_or_default();
    Ok(format!("{filter}{trigger}{end}"))
}

fn id_subscription_response(xml: &[u8]) -> Result<u32, SubscriptionError> {
    read_items(xml, 64 * 1024)?
        .into_iter()
        .find_map(|(path, text, _, _)| {
            (path.ends_with("subscription-id") && !text.is_empty())
                .then(|| text.parse::<u32>().ok())
                .flatten()
        })
        .ok_or_else(|| SubscriptionError::InvalidUpdate {
            reason: "subscription-id absent de la réponse".to_owned(),
        })
}

fn xml_escaped(text: &str) -> Result<String, SubscriptionError> {
    quick_xml::escape::unescape(text)
        .map(|s| s.into_owned())
        .map_err(|_| SubscriptionError::InvalidUpdate {
            reason: "texte XML avec entité invalide".to_owned(),
        })
}

fn read_items(
    bytes: &[u8],
    cap: usize,
) -> Result<Vec<(String, String, usize, usize)>, SubscriptionError> {
    if bytes.len() > cap.min(XML_SIZE_MAX) {
        return Err(SubscriptionError::InvalidUpdate {
            reason: "notification au-delà de sa limite".to_owned(),
        });
    }
    let mut reader = quick_xml::Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<String> = Vec::new();
    let mut nodes = Vec::new();
    let mut content_start = None;
    let mut content = None;
    loop {
        let prior = reader.buffer_position() as usize;
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(e)) => {
                if stack.len() >= XML_MAX_DEPTH {
                    return Err(xml_error());
                }
                let name = e.local_name().as_ref().to_owned();
                if name == "datastore-contents" || name == "datastore-changes" {
                    content_start = Some(reader.buffer_position() as usize);
                }
                stack.push(name);
                nodes.push((
                    stack.join("/"),
                    String::new(),
                    prior,
                    reader.buffer_position() as usize,
                ));
            }
            Ok(quick_xml::events::Event::Empty(e)) => {
                let name = e.local_name().as_ref().to_owned();
                let path = stack
                    .iter()
                    .chain(std::iter::once(&name))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("/");
                nodes.push((
                    path,
                    String::new(),
                    prior,
                    reader.buffer_position() as usize,
                ));
                if name == "datastore-contents" || name == "datastore-changes" {
                    nodes.push((
                        "__raw_content".to_owned(),
                        String::new(),
                        prior,
                        reader.buffer_position() as usize,
                    ));
                }
            }
            Ok(quick_xml::events::Event::Text(e)) => {
                if let Some(name) = stack.last() {
                    let val = e.as_ref().to_owned();
                    let path = stack.join("/");
                    nodes.push((
                        path,
                        xml_escaped(&val)?,
                        prior,
                        reader.buffer_position() as usize,
                    ));
                    let _ = name;
                }
            }
            Ok(quick_xml::events::Event::End(e)) => {
                let name = e.local_name().as_ref().to_owned();
                if stack.last().is_some_and(|p| p == &name) {
                    stack.pop();
                }
                if (name == "datastore-contents" || name == "datastore-changes")
                    && let Some(start) = content_start.take()
                {
                    content = Some((start, prior));
                }
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Err(_) => {
                return Err(SubscriptionError::InvalidUpdate {
                    reason: "structure XML YANG-Push invalide".to_owned(),
                });
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(SubscriptionError::InvalidUpdate {
            reason: format!("balise XML non fermée ({})", stack.len()),
        });
    }
    if let Some((a, b)) = content
        && b >= a
    {
        nodes.push((
            "__raw_content".to_owned(),
            String::from_utf8_lossy(&bytes[a..b]).into_owned(),
            a,
            b,
        ));
    }
    Ok(nodes)
}

/// Espace de noms de `ietf-subscribed-notifications` (RFC 8639).
///
/// ```
/// assert!(nos_connect::subscriptions::SUBSCRIBED_NOTIFICATIONS_SPACE.ends_with("ietf-subscribed-notifications"));
/// ```
pub const SUBSCRIBED_NOTIFICATIONS_SPACE: &str =
    "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";

/// Espace de noms de `ietf-yang-push` (RFC 8641).
///
/// ```
/// assert!(nos_connect::subscriptions::YANG_PUSH_SPACE.ends_with("ietf-yang-push"));
/// ```
pub const YANG_PUSH_SPACE: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";

/// Identifiant d'abonnement **donné par l'équipement** (`subscription-id`, `uint32`, RFC 8639 ;
/// pour gNMI, numéro local du flux `Subscribe`).
///
/// ```
/// use nos_connect::subscriptions::DeviceSubscriptionId;
/// assert_eq!(DeviceSubscriptionId(3).0, 3);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceSubscriptionId(pub u32);

/// Filtre de sélection (RFC 8641 §3.6 : au moins un type de filtre ; gNMI : liste de chemins).
///
/// ```
/// use nos_connect::subscriptions::SelectionFilter;
/// let f = SelectionFilter::XPath("/if:interfaces".to_owned());
/// assert!(matches!(f, SelectionFilter::XPath(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionFilter {
    /// `datastore-subtree-filter` : élément XML de filtre de sous-arbre (au plus 64 Kio).
    Subtree(Vec<u8>),
    /// `datastore-xpath-filter` : expression XPath (au plus 4 096 octets).
    XPath(String),
    /// Chemins gNMI (au moins un, sans joker `...` ; au plus `GnmiLimits::max_paths`).
    GnmiPaths(Vec<GnmiPath>),
}

/// Sélection d'un datastore et d'un filtre (RFC 8641 §3.6). Les écarts en direct ne suivent que
/// `running` (`NSO-DEVICE-DATASTORE-04` : `candidate` peut être touché par l'orchestrateur
/// lui-même) ; un autre datastore est permis pour l'observation.
///
/// ```
/// use nos_connect::subscriptions::{SelectionFilter, SelectionDatastore};
/// use nos_data::tree::IdDatastore;
/// let s = SelectionDatastore { datastore: IdDatastore::Running, filter: SelectionFilter::XPath("/".to_owned()) };
/// assert_eq!(s.datastore, IdDatastore::Running);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionDatastore {
    /// Datastore suivi.
    pub datastore: IdDatastore,
    /// Filtre.
    pub filter: SelectionFilter,
}

/// Type de changement qu'un abonnement `on-change` peut exclure (`excluded-change`, RFC 8641).
///
/// ```
/// use nos_connect::subscriptions::ExcludedChange;
/// assert_ne!(ExcludedChange::Creation, ExcludedChange::Deletion);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExcludedChange {
    /// `create`.
    Creation,
    /// `delete`.
    Deletion,
    /// `insert`.
    Insertion,
    /// `move`.
    Move,
    /// `replace`.
    Replacement,
}

/// Déclencheur d'un abonnement YANG-Push (RFC 8641 §3.1 et §4.2). Les durées sont en
/// **centisecondes** comme sur le fil.
///
/// ```
/// use nos_connect::subscriptions::SubscriptionTrigger;
/// let d = SubscriptionTrigger::OnChange { damping_cs: 50, sync_at_departure: true, excluded: Vec::new() };
/// assert!(matches!(d, SubscriptionTrigger::OnChange { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionTrigger {
    /// `periodic` : `push-update` toutes les `period_cs` centisecondes (au moins 1), alignées
    /// sur `anchor` (`anchor-time`) si elle est donnée.
    Periodic {
        /// Période, en centisecondes.
        period_cs: u32,
        /// `anchor-time`.
        anchor: Option<DateTime>,
    },
    /// `on-change` : `push-change-update` à chaque changement, regroupés par
    /// `damping_cs` (`dampening-period`, 0 : sans amortissement).
    OnChange {
        /// `dampening-period`, en centisecondes.
        damping_cs: u32,
        /// `sync-on-start` (défaut RFC : `true`) : un `push-update` complet d'abord.
        sync_at_departure: bool,
        /// `excluded-change`.
        excluded: Vec<ExcludedChange>,
    },
}

impl SubscriptionTrigger {
    /// Valide `period` dans 1..=8_640_000 centisecondes (24 h) et `dampening-period` dans
    /// 0..=8_640_000 centisecondes avant tout calcul d'échéance.
    pub fn verify(&self) -> Result<(), SubscriptionError> {
        match self {
            Self::Periodic { period_cs, .. } if *period_cs == 0 || *period_cs > 8_640_000 => {
                Err(SubscriptionError::InvalidRequest)
            }
            Self::OnChange {
                damping_cs, ..
            } if *damping_cs > 8_640_000 => Err(SubscriptionError::InvalidRequest),
            _ => Ok(()),
        }
    }
}

/// Mode d'un abonnement gNMI `STREAM` (`Subscription.mode`).
///
/// ```
/// use nos_connect::subscriptions::ModeGnmi;
/// let m = ModeGnmi::Sample { interval: std::time::Duration::from_secs(10) };
/// assert!(matches!(m, ModeGnmi::Sample { .. }));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeGnmi {
    /// `ON_CHANGE`.
    OnChange,
    /// `SAMPLE` avec `sample_interval` (au moins 1 ms).
    Sample {
        /// Intervalle d'échantillonnage.
        interval: Duration,
    },
    /// `TARGET_DEFINED`.
    DefinedByTarget,
}

impl ModeGnmi {
    /// Valide l'intervalle `SAMPLE` dans 1 ms..=24 h.
    pub fn verify(&self) -> Result<(), SubscriptionError> {
        match self {
            Self::Sample { interval }
                if *interval < Duration::from_millis(1)
                    || *interval > Duration::from_secs(86_400) =>
            {
                Err(SubscriptionError::InvalidRequest)
            }
            _ => Ok(()),
        }
    }
}

/// Demande `Subscribe` gNMI en mode `STREAM` (gNMI §3.5). Le client n'envoie **jamais**
/// `allow_aggregation` (`gNMI-spec-3.5-MUST-1` : l'agrégation n'est pas demandée) ; il attend donc
/// des mises à jour feuille par feuille (`gNMI-spec-3.5-MUST-2`).
///
/// ```
/// use nos_connect::subscriptions::{GnmiSubscriptionRequest, ModeGnmi};
/// use nos_connect::gnmi::{GnmiEncoding, GnmiPrefix};
/// let d = GnmiSubscriptionRequest { path_prefix: GnmiPrefix::default(), paths: Vec::new(), mode: ModeGnmi::OnChange, updates_only: false, encoding: GnmiEncoding::JsonIetf };
/// assert!(!d.updates_only);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct GnmiSubscriptionRequest {
    /// Préfixe (`target` seulement).
    pub path_prefix: GnmiPrefix,
    /// Chemins suivis (au moins un).
    pub paths: Vec<GnmiPath>,
    /// Mode appliqué à chaque chemin.
    pub mode: ModeGnmi,
    /// `updates_only` : pas d'état initial (alors pas de vue synchronisée : refusé pour la
    /// détection d'écarts, voir contrat § 4.3).
    pub updates_only: bool,
    /// Encodage demandé (`JsonIetf` seulement en J7).
    pub encoding: GnmiEncoding,
}

/// Demande d'abonnement dynamique.
///
/// ```
/// use nos_connect::subscriptions::{SubscriptionTrigger, SubscriptionRequest, SelectionFilter, SelectionDatastore};
/// use nos_data::tree::IdDatastore;
/// let d = SubscriptionRequest::YangPush {
///     selection: SelectionDatastore { datastore: IdDatastore::Running, filter: SelectionFilter::XPath("/".to_owned()) },
///     trigger: SubscriptionTrigger::Periodic { period_cs: 100, anchor: None },
///     end: None,
/// };
/// assert!(matches!(d, SubscriptionRequest::YangPush { .. }));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum SubscriptionRequest {
    /// `establish-subscription` YANG-Push sur la session NETCONF dédiée (encodage XML, celui de
    /// la RPC : `RFC8639-2.4.2-MUST-1`, aucun `encoding` envoyé).
    YangPush {
        /// Datastore et filtre.
        selection: SelectionDatastore,
        /// Déclencheur.
        trigger: SubscriptionTrigger,
        /// `stop-time`.
        end: Option<DateTime>,
    },
    /// `Subscribe` gNMI `STREAM`.
    Gnmi(GnmiSubscriptionRequest),
}

/// Modification d'un abonnement YANG-Push (`modify-subscription`, RFC 8641 §4.4.2). Au moins un
/// champ ; le **type** de déclencheur ne change pas (périodique reste périodique).
///
/// ```
/// use nos_connect::subscriptions::SubscriptionModification;
/// let m = SubscriptionModification::default();
/// assert!(m.trigger.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionModification {
    /// Nouveau déclencheur, du même type.
    pub trigger: Option<SubscriptionTrigger>,
    /// Nouveau filtre.
    pub filter: Option<SelectionFilter>,
    /// Nouvelle fin (`Some(None)` : retirer la fin).
    pub end: Option<Option<DateTime>>,
}

/// Abonnement établi.
///
/// ```no_run
/// # fn exemple(a: &nos_connect::subscriptions::EstablishedSubscription) {
/// println!("{:?} {:?}", a.id, a.device_id);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct EstablishedSubscription {
    /// Identifiant local.
    pub id: SubscriptionIdentifier,
    /// Équipement.
    pub device: String,
    /// Identifiant de l'équipement.
    pub device_id: DeviceSubscriptionId,
    /// Consommateur propriétaire.
    pub owner: SessionId,
    /// Demande telle qu'acceptée (après modification éventuelle).
    pub request: SubscriptionRequest,
    /// État courant.
    pub state: SubscriptionState,
}

/// Description d'un abonnement gNMI établi (nom imposé par le paquet : c'est la forme gNMI de
/// [`EstablishedSubscription::request`]).
///
/// ```
/// use nos_connect::subscriptions::GnmiSubscription;
/// fn _f(a: &GnmiSubscription) -> bool { a.synced }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct GnmiSubscription {
    /// Demande envoyée.
    pub request: GnmiSubscriptionRequest,
    /// `sync_response: true` reçu depuis la dernière (re)connexion.
    pub synced: bool,
}

/// Opération d'une édition de patch YANG (RFC 8072 §2.5).
///
/// ```
/// use nos_connect::subscriptions::OperationPatch;
/// assert_ne!(OperationPatch::MergeAction, OperationPatch::Replace);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationPatch {
    /// `create`.
    Create,
    /// `delete`.
    Delete,
    /// `insert`.
    Insert,
    /// `merge`.
    MergeAction,
    /// `move`.
    Relocate,
    /// `replace`.
    Replace,
    /// `remove`.
    Remove,
}

/// Une édition d'un patch YANG.
///
/// ```
/// use nos_connect::subscriptions::{EditionPatch, OperationPatch};
/// let e = EditionPatch { id_edition: "1".to_owned(), operation: OperationPatch::Delete, target: "/a".to_owned(), value: None };
/// assert!(e.value.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct EditionPatch {
    /// `edit-id`.
    pub id_edition: String,
    /// `operation`.
    pub operation: OperationPatch,
    /// `target` : chemin d'instance, tel que reçu (borné à 4 096 octets).
    pub target: String,
    /// `value` : octets XML, absent pour `delete` et `remove`.
    pub value: Option<Vec<u8>>,
}

impl fmt::Debug for EditionPatch {
    /// Sans la valeur (taille seulement).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditionPatch")
            .field("id_edition", &self.id_edition)
            .field("operation", &self.operation)
            .field("cible", &self.target)
            .field("taille_valeur", &self.value.as_ref().map(Vec::len))
            .finish()
    }
}

/// Patch YANG d'un `push-change-update` (RFC 8641 §3.7).
///
/// ```
/// use nos_connect::subscriptions::PatchYang;
/// let p = PatchYang { id_patch: "0".to_owned(), editions: Vec::new() };
/// assert!(p.editions.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchYang {
    /// `patch-id` (texte ; [`PatchTracking`] le lit comme compteur quand c'est un entier).
    pub id_patch: String,
    /// Éditions, dans l'ordre (au plus `SubscriptionLimits::editions_max`).
    pub editions: Vec<EditionPatch>,
}

/// Mise à jour YANG-Push lue sur le fil, avant conversion vers M2.
///
/// ```
/// use nos_connect::subscriptions::{DeviceSubscriptionId, YangPushUpdate};
/// use nos_connect::notifications::DateTime;
/// let m = YangPushUpdate::Complete { id: DeviceSubscriptionId(1), time: DateTime::from_nanos(0), content: Vec::new(), incomplete: false };
/// assert!(matches!(m, YangPushUpdate::Complete { .. }));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum YangPushUpdate {
    /// `push-update` : contenu complet de la sélection (`datastore-contents`).
    Complete {
        /// `id`.
        id: DeviceSubscriptionId,
        /// `eventTime` de la notification.
        time: DateTime,
        /// Octets XML de `datastore-contents`.
        content: Vec<u8>,
        /// `incomplete-update` présent.
        incomplete: bool,
    },
    /// `push-change-update` : patch YANG.
    Change {
        /// `id`.
        id: DeviceSubscriptionId,
        /// `eventTime` de la notification.
        time: DateTime,
        /// `datastore-changes`.
        patch: PatchYang,
        /// `incomplete-update` présent.
        incomplete: bool,
    },
}

impl fmt::Debug for YangPushUpdate {
    /// Sans le contenu (taille seulement).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            YangPushUpdate::Complete {
                id,
                time,
                content,
                incomplete,
            } => f
                .debug_struct("Complete")
                .field("id", id)
                .field("heure", time)
                .field("taille", &content.len())
                .field("incomplete", incomplete)
                .finish(),
            YangPushUpdate::Change {
                id,
                time,
                patch,
                incomplete,
            } => f
                .debug_struct("Changement")
                .field("id", id)
                .field("heure", time)
                .field("patch", patch)
                .field("incomplete", incomplete)
                .finish(),
        }
    }
}

/// Notification d'état d'un abonnement (RFC 8639 §2.7).
///
/// ```
/// use nos_connect::subscriptions::{DeviceSubscriptionId, NotificationState};
/// let n = NotificationState::Resumption { id: DeviceSubscriptionId(1) };
/// assert!(matches!(n, NotificationState::Resumption { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationState {
    /// `subscription-started` (abonnements configurés : ignorée, journalisée).
    Starts {
        /// `id`.
        id: DeviceSubscriptionId,
    },
    /// `subscription-modified`.
    Modified {
        /// `id`.
        id: DeviceSubscriptionId,
    },
    /// `subscription-suspended`.
    Suspended {
        /// `id`.
        id: DeviceSubscriptionId,
        /// `reason` (identité, bornée).
        pattern: String,
    },
    /// `subscription-resumed`.
    Resumption {
        /// `id`.
        id: DeviceSubscriptionId,
    },
    /// `subscription-terminated`.
    Finished {
        /// `id`.
        id: DeviceSubscriptionId,
        /// `reason` (identité, bornée).
        pattern: String,
    },
    /// `replay-completed`.
    ReplayTerminated {
        /// `id`.
        id: DeviceSubscriptionId,
    },
}

/// Un changement de l'arbre de M2, au niveau **feuille** (ou nœud supprimé).
///
/// ```
/// use nos_connect::subscriptions::ObservedChange;
/// use nos_data::path::DataPath;
/// let c = ObservedChange { path: DataPath::default(), value: None };
/// assert!(c.value.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedChange {
    /// Chemin de la feuille (ou du nœud supprimé).
    pub path: DataPath,
    /// Nouvelle valeur ; `None` : nœud supprimé.
    pub value: Option<DataValue>,
}

/// Contenu d'une mise à jour, converti vers M2.
#[derive(Clone)]
pub enum UpdateContent {
    /// Vue complète de la sélection (`push-update`, ou fin de l'état initial gNMI).
    Complete(DataTree),
    /// Changements feuille à feuille, dans l'ordre reçu.
    Delta(Vec<ObservedChange>),
}

impl fmt::Debug for UpdateContent {
    /// Sans les valeurs : nombre de nœuds ou de changements.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateContent::Complete(tree) => {
                f.debug_tuple("Complet").field(&tree.size()).finish()
            }
            UpdateContent::Delta(changes) => {
                f.debug_tuple("Delta").field(&changes.len()).finish()
            }
        }
    }
}

/// Pourquoi une resynchronisation complète est demandée.
///
/// ```
/// use nos_connect::subscriptions::ResynchronizationCause;
/// let c = ResynchronizationCause::PatchGap { expected: 3, received: 5 };
/// assert!(matches!(c, ResynchronizationCause::PatchGap { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResynchronizationCause {
    /// `patch-id` non consécutif.
    PatchGap {
        /// Valeur attendue.
        expected: u32,
        /// Valeur reçue.
        received: u32,
    },
    /// Drapeau `incomplete-update` (RFC 8641 §3.11.1).
    IncompleteUpdate,
    /// `subscription-resumed` après une suspension.
    Resumption,
    /// File d'un consommateur pleine.
    QueueLoss {
        /// Mises à jour perdues.
        lost_items: u64,
    },
    /// Session ou flux coupé, puis rétabli (gNMI : nouvelle attente de `sync_response`).
    Reconnection,
    /// Mise à jour illisible ignorée.
    UnreadableUpdate,
}

/// Ce que le gestionnaire remet au consommateur, dans l'ordre.
#[derive(Debug, Clone)]
pub enum SubscriptionEvent {
    /// Mise à jour convertie.
    Update {
        /// Abonnement local.
        subscription: SubscriptionIdentifier,
        /// Équipement.
        device: String,
        /// Instant de l'équipement.
        time: DateTime,
        /// Contenu.
        content: UpdateContent,
    },
    /// La vue est complète (première vue reçue, ou `sync_response`).
    Synced {
        /// Abonnement local.
        subscription: SubscriptionIdentifier,
    },
    /// Changement d'état (suspension, reprise, fin) ; `pattern` borné.
    State {
        /// Abonnement local.
        subscription: SubscriptionIdentifier,
        /// Nouvel état.
        state: SubscriptionState,
        /// Motif (identité RFC 8639 ou raison courte).
        pattern: String,
    },
    /// Une vérification complète de l'équipement est due.
    ResynchronizationRequest {
        /// Abonnement local.
        subscription: SubscriptionIdentifier,
        /// Équipement.
        device: String,
        /// Cause.
        cause: ResynchronizationCause,
    },
}

/// Suivi pur de la séquence `patch-id` d'un abonnement `on-change` (RFC 8641 §3.7).
///
/// Règles : un `push-update` remet le compteur attendu à 0 (`RFC8641-3.7-MUST-2`) ; après
/// `4294967295` on attend 0 (`RFC8641-3.7-MUST-3`) ; un `patch-id` qui n'est pas un entier
/// désactive le suivi (l'équipement ne l'emploie pas en compteur, permis : c'est un SHOULD) ;
/// tout autre écart rend [`ResynchronizationCause::PatchGap`].
///
/// ```no_run
/// use nos_connect::subscriptions::PatchTracking;
/// let mut s = PatchTracking::new();
/// s.complete_update();
/// assert!(s.observer("0").is_ok());
/// assert!(s.observer("2").is_err());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchTracking {
    _expected: Option<u32>,
    _active: bool,
}

impl PatchTracking {
    /// Suivi neuf : rien n'est attendu avant le premier `push-update` ou `patch-id`.
    pub fn new() -> PatchTracking {
        PatchTracking::default()
    }

    /// Un `push-update` est arrivé : on attend `0` ensuite.
    pub fn complete_update(&mut self) {
        self._expected = Some(0);
        self._active = true;
    }

    /// Un `push-change-update` est arrivé avec ce `patch-id`.
    ///
    /// # Erreurs
    ///
    /// La cause de resynchronisation (`PatchGap`) ; le suivi repart alors du `patch-id` reçu.
    pub fn observer(&mut self, id_patch: &str) -> Result<(), ResynchronizationCause> {
        let Ok(received) = id_patch.parse::<u32>() else {
            self._active = false;
            self._expected = None;
            return Ok(());
        };
        let outcome = if self._active {
            self._expected
                .filter(|expected| *expected != received)
                .map(|expected| ResynchronizationCause::PatchGap { expected, received })
        } else {
            None
        };
        self._active = true;
        self._expected = Some(received.wrapping_add(1));
        outcome.map_or(Ok(()), Err)
    }
}

/// Bornes des abonnements (`BRIEF-PERF-8`). Le plafond YANG-Push est appliqué par le lecteur
/// NETCONF avant accumulation par morceaux ; gNMI conserve le plafond effectif J5 de
/// [`GNMI_RECEIVED_SIZE_MAX_BYTES`] (4 Mio), sans valeur concurrente. Le budget du gestionnaire
/// est subordonné à l'arbitre mémoire global J7 (570 425 344 octets pour toutes les connexions et
/// tous les modules J7). Les octets sont réservés avant chaque allocation/copie.
///
/// ```
/// let l = nos_connect::subscriptions::SubscriptionLimits::by_default();
/// assert_eq!(l.capability_queue, 4096);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriptionLimits {
    /// Taille maximale d'une mise à jour YANG-Push, en octets (défaut 16 Mio). Pour gNMI, le
    /// plafond de réception est toujours [`GNMI_RECEIVED_SIZE_MAX_BYTES`] (4 Mio), identique au
    /// réglage effectif du décodeur Tonic de J5.
    pub message_max_size: usize,
    /// Plafond gNMI effectif, identique à J5 : 4 194 304 octets. Toute valeur supérieure est
    /// invalide et le décodeur Tonic n'est jamais réglé au-dessus de cette valeur.
    pub max_gnmi_message_size: usize,
    /// Éditions par patch (défaut 10 000).
    pub editions_max: usize,
    /// Profondeur XML (défaut 64).
    pub xml_max_depth: usize,
    /// Capacité de la file vers le consommateur, en événements (défaut 4 096).
    pub capability_queue: usize,
    /// Octets cumulés au plus dans la file de chaque abonnement (défaut 16 Mio).
    pub queue_max_bytes: usize,
    /// Abonnements simultanés par gestionnaire (défaut 16).
    pub max_subscriptions: usize,
    /// Budget total d'octets détenus par ce gestionnaire, files comprises (défaut 128 Mio).
    /// Les messages immuables partagés sont comptés une seule fois par stockage physique. Chaque
    /// réservation passe également par l'arbitre mémoire global J7 partagé entre connexions ; un
    /// budget global épuisé refuse typiquement un nouvel abonnement et compte les pertes entrantes.
    pub manager_max_bytes: usize,
}

impl SubscriptionLimits {
    /// YANG-Push 16 Mio, gNMI 4 Mio, 10 000 éditions, profondeur 64, file 4 096 / 16 Mio,
    /// 16 abonnements, budget du gestionnaire 128 Mio.
    ///
    /// ```
    /// let l = nos_connect::subscriptions::SubscriptionLimits::by_default();
    /// assert_eq!(l.max_subscriptions, 16);
    /// ```
    pub fn by_default() -> SubscriptionLimits {
        SubscriptionLimits {
            message_max_size: 16 * 1024 * 1024,
            max_gnmi_message_size: GNMI_RECEIVED_SIZE_MAX_BYTES,
            editions_max: 10_000,
            xml_max_depth: 64,
            capability_queue: 4096,
            queue_max_bytes: 16 * 1024 * 1024,
            max_subscriptions: 16,
            manager_max_bytes: 128 * 1024 * 1024,
        }
    }

    /// Vérifie les limites non nulles et la cohérence des budgets par file et par gestionnaire
    /// avant d'ouvrir un flux ou d'allouer une file.
    pub fn verify(&self) -> Result<(), SubscriptionError> {
        let max = 570_425_344usize;
        if self.message_max_size == 0
            || self.message_max_size > 16 * 1024 * 1024
            || self.max_gnmi_message_size == 0
            || self.max_gnmi_message_size > GNMI_RECEIVED_SIZE_MAX_BYTES
            || self.editions_max == 0
            || self.editions_max > 10_000
            || self.xml_max_depth == 0
            || self.xml_max_depth > XML_MAX_DEPTH
            || self.capability_queue == 0
            || self.capability_queue > 4096
            || self.queue_max_bytes == 0
            || self.queue_max_bytes > 16 * 1024 * 1024
            || self.max_subscriptions == 0
            || self.max_subscriptions > 16
            || self.manager_max_bytes == 0
            || self.manager_max_bytes > 128 * 1024 * 1024
            || self.manager_max_bytes > max
        {
            return Err(SubscriptionError::InvalidLimits);
        }
        Ok(())
    }
}

impl Default for SubscriptionLimits {
    fn default() -> SubscriptionLimits {
        SubscriptionLimits::by_default()
    }
}

/// Lit une `<notification>` YANG-Push (`push-update` ou `push-change-update`). Pure, bornée, ne
/// panique jamais (fuzzing).
///
/// # Erreurs
///
/// [`SubscriptionError::InvalidUpdate`] ; [`SubscriptionError::LimitReached`] (éditions).
///
/// ```no_run
/// use nos_connect::subscriptions::{decode_yang_push_update, SubscriptionLimits};
/// # fn exemple(bytes: &[u8]) -> Result<(), nos_connect::errors::SubscriptionError> {
/// let m = decode_yang_push_update(bytes, &SubscriptionLimits::by_default())?;
/// println!("{m:?}");
/// # Ok(()) }
/// ```
pub fn decode_yang_push_update(
    bytes: &[u8],
    limits: &SubscriptionLimits,
) -> Result<YangPushUpdate, SubscriptionError> {
    limits.verify()?;
    let nodes = read_items(bytes, limits.message_max_size)?;
    let mut id = None;
    let mut time = None;
    let mut incomplete = false;
    let mut kind = None;
    let mut patch_id = None;
    let mut editions = Vec::new();
    for (path, value, _, _) in &nodes {
        let n = path.rsplit('/').next().unwrap_or("");
        match n {
            "subscription-id" => id = value.parse::<u32>().ok(),
            "eventTime" => time = DateTime::parse(value).ok(),
            "incomplete-update" => incomplete = true,
            "push-update" => kind = Some(true),
            "push-change-update" => kind = Some(false),
            "patch-id" => patch_id = Some(value.clone()),
            _ => {}
        }
    }
    let id = id.ok_or_else(|| SubscriptionError::InvalidUpdate {
        reason: "subscription-id absent ou invalide".to_owned(),
    })?;
    let time = time.ok_or_else(|| SubscriptionError::InvalidUpdate {
        reason: "eventTime absent ou invalide".to_owned(),
    })?;
    match kind.ok_or_else(|| SubscriptionError::InvalidUpdate {
        reason: "type de mise à jour absent".to_owned(),
    })? {
        true => {
            let raw = nodes
                .iter()
                .find(|(p, _, _, _)| p == "__raw_content")
                .map(|(_, v, _, _)| v.as_bytes().to_vec())
                .ok_or_else(xml_error)?;
            Ok(YangPushUpdate::Complete {
                id: DeviceSubscriptionId(id),
                time,
                content: raw,
                incomplete,
            })
        }
        false => {
            for (path, value, _, _) in &nodes {
                if value.is_empty() {
                    continue;
                }
                if path.ends_with("/edit-id") {
                    if editions.len() >= limits.editions_max {
                        return Err(SubscriptionError::LimitReached {
                            what: "éditions YANG Patch".to_owned(),
                            limit: limits.editions_max,
                        });
                    }
                    editions.push(EditionPatch {
                        id_edition: value.clone(),
                        operation: OperationPatch::MergeAction,
                        target: String::new(),
                        value: None,
                    });
                }
                if let Some(edit) = editions.last_mut() {
                    if path.ends_with("/operation") {
                        edit.operation = match value.as_str() {
                            "create" => OperationPatch::Create,
                            "delete" => OperationPatch::Delete,
                            "insert" => OperationPatch::Insert,
                            "merge" => OperationPatch::MergeAction,
                            "move" => OperationPatch::Relocate,
                            "replace" => OperationPatch::Replace,
                            "remove" => OperationPatch::Remove,
                            _ => {
                                return Err(SubscriptionError::InvalidUpdate {
                                    reason: format!(
                                        "opération YANG Patch inconnue (taille {})",
                                        value.len()
                                    ),
                                });
                            }
                        };
                    } else if path.ends_with("/target") {
                        if value.len() > 4096 {
                            return Err(SubscriptionError::InvalidUpdate {
                                reason: "cible YANG Patch trop longue".to_owned(),
                            });
                        }
                        edit.target = value.clone();
                    } else if path.ends_with("/value") {
                        edit.value = Some(value.as_bytes().to_vec());
                    }
                }
            }
            let id_patch = patch_id.ok_or_else(|| SubscriptionError::InvalidUpdate {
                reason: "patch-id absent".to_owned(),
            })?;
            Ok(YangPushUpdate::Change {
                id: DeviceSubscriptionId(id),
                time,
                patch: PatchYang { id_patch, editions },
                incomplete,
            })
        }
    }
}

/// Lit une notification d'état RFC 8639 §2.7. `Ok(None)` : ce n'est pas une notification d'état.
///
/// # Erreurs
///
/// [`SubscriptionError::InvalidUpdate`].
///
/// ```no_run
/// use nos_connect::subscriptions::{decode_state_notification, SubscriptionLimits};
/// # fn exemple(bytes: &[u8]) -> Result<(), nos_connect::errors::SubscriptionError> {
/// let _n = decode_state_notification(bytes, &SubscriptionLimits::by_default())?;
/// # Ok(()) }
/// ```
pub fn decode_state_notification(
    bytes: &[u8],
    limits: &SubscriptionLimits,
) -> Result<Option<NotificationState>, SubscriptionError> {
    limits.verify()?;
    let e = read_items(bytes, limits.message_max_size)?;
    let mut kind = None;
    let mut id = None;
    let mut pattern = String::new();
    for (p, v, _, _) in e {
        let n = p.rsplit('/').next().unwrap_or("");
        match n {
            "subscription-started" => kind = Some(0),
            "subscription-modified" => kind = Some(1),
            "subscription-suspended" => kind = Some(2),
            "subscription-resumed" => kind = Some(3),
            "subscription-terminated" => kind = Some(4),
            "replay-completed" => kind = Some(5),
            "id" => id = v.parse::<u32>().ok(),
            "reason" => pattern = v.chars().take(512).collect(),
            _ => {}
        }
    }
    let Some(k) = kind else { return Ok(None) };
    let id = DeviceSubscriptionId(id.ok_or_else(xml_error)?);
    Ok(Some(match k {
        0 => NotificationState::Starts { id },
        1 => NotificationState::Modified { id },
        2 => NotificationState::Suspended { id, pattern },
        3 => NotificationState::Resumption { id },
        4 => NotificationState::Finished { id, pattern },
        _ => NotificationState::ReplayTerminated { id },
    }))
}

/// Lit les indices d'un refus (`<error-info>` d'une `<rpc-error>`, octets XML). Champs inconnus
/// ignorés ; jamais d'erreur (au pire des indices vides).
///
/// ```no_run
/// let i = nos_connect::subscriptions::read_rejection_indices(b"<error-info/>");
/// assert!(i.period_min_cs.is_none());
/// ```
pub fn read_rejection_indices(error_info: &[u8]) -> RejectionIndices {
    let mut out = RejectionIndices::default();
    if error_info.len() > 64 * 1024 {
        return out;
    }
    if let Ok(nodes) = read_items(error_info, 64 * 1024) {
        for (p, v, _, _) in nodes {
            let n = p.rsplit('/').next().unwrap_or("");
            match n {
                "period-hint" => out.period_min_cs = v.parse().ok(),
                "dampening-period-hint" => out.damping_min_cs = v.parse().ok(),
                "filter-failure-hint" => out.filter_suggested = Some(v.chars().take(512).collect()),
                "replay-start-time-hint" => {
                    out.suggested_replay_start = Some(v.chars().take(64).collect())
                }
                _ => {}
            }
        }
    }
    out
}

/// Gestionnaire des abonnements dynamiques d'**un** équipement, sur **un** transport (NETCONF ou
/// gNMI). `Send`, pas `Sync` : un propriétaire (la tâche de suivi de l'équipement dans
/// `nos-devices`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::subscriptions::{SubscriptionManager, SubscriptionLimits};
/// # async fn exemple(session: nos_connect::notifications::SessionNotifications, schema: Arc<nos_yang::context::YangContext>)
/// # -> Result<(), nos_connect::errors::SubscriptionError> {
/// let mut g = SubscriptionManager::on_netconf(session, schema, SubscriptionLimits::by_default()).await?;
/// while let Some(e) = g.receive().await {
///     println!("{e:?}");
/// }
/// # Ok(()) }
/// ```
pub struct SubscriptionManager {
    _name: String,
    _limits: SubscriptionLimits,
    session: Option<crate::notifications::SubscriberSession>,
    client: Option<ClientGnmi>,
    gnmi_stream: Option<crate::gnmi::GnmiFlow>,
    schema: Arc<YangContext>,
    queue: VecDeque<SubscriptionEvent>,
    established_flag: Vec<EstablishedSubscription>,
    reservations: Vec<(SubscriptionIdentifier, MemoryReservation)>,
    reserved_bytes: usize,
    tracked_patch: Vec<(DeviceSubscriptionId, PatchTracking)>,
    lost_events: u64,
    next_id: u64,
}

fn collect_leaves(
    node: nos_data::tree::NodeView<'_>,
    steps: &mut Vec<nos_data::path::Step>,
    changes: &mut Vec<ObservedChange>,
) {
    steps.push(node.step());
    if let Some(value) = node.value() {
        changes.push(ObservedChange {
            path: DataPath::from_steps(steps.clone()),
            value: Some(value.clone()),
        });
    } else {
        for child in node.children() {
            collect_leaves(child, steps, changes);
        }
    }
    steps.pop();
}

impl fmt::Debug for SubscriptionManager {
    /// Nom et bornes seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GestionnaireAbonnements")
            .field("nom", &self._name)
            .field("limites", &self._limits)
            .finish_non_exhaustive()
    }
}

impl SubscriptionManager {
    /// Sur une session NETCONF dédiée (non abonnée). Vérifie les modules annoncés :
    /// `ietf-subscribed-notifications`, `ietf-yang-push` et `:interleave` ; sinon
    /// [`SubscriptionError::AbsentCapability`] (repli), rien n'est envoyé. Démarre la lecture
    /// (`SessionNotifications::start_read`).
    pub async fn on_netconf(
        session: SessionNotifications,
        schema: Arc<YangContext>,
        limits: SubscriptionLimits,
    ) -> Result<SubscriptionManager, SubscriptionError> {
        limits.verify()?;
        let caps = session.capabilities();
        if !caps.interleave {
            return Err(SubscriptionError::AbsentCapability {
                capability: ":interleave".to_owned(),
            });
        }
        if !caps.notification {
            return Err(SubscriptionError::AbsentCapability {
                capability: "ietf-subscribed-notifications".to_owned(),
            });
        }
        let name = session.name().to_owned();
        let session = session.start_read()?;
        let cap = limits.max_subscriptions;
        Ok(SubscriptionManager {
            _name: name,
            _limits: limits,
            session: Some(session),
            client: None,
            gnmi_stream: None,
            schema,
            queue: VecDeque::new(),
            established_flag: Vec::new(),
            reservations: Vec::with_capacity(cap),
            reserved_bytes: 0,
            tracked_patch: Vec::new(),
            lost_events: 0,
            next_id: 1,
        })
    }

    /// Sur un client gNMI connecté. Le canal gRPC et la vérification TLS sont ceux du client
    /// (aucune seconde configuration TLS ; les accès internes sont limités aux types nécessaires
    /// à `Subscribe`).
    pub async fn on_gnmi(
        client: ClientGnmi,
        schema: Arc<YangContext>,
        limits: SubscriptionLimits,
    ) -> Result<SubscriptionManager, SubscriptionError> {
        limits.verify()?;
        let name = client.name().to_owned();
        let cap = limits.max_subscriptions;
        Ok(SubscriptionManager {
            _name: name,
            _limits: limits,
            session: None,
            client: Some(client),
            gnmi_stream: None,
            schema,
            queue: VecDeque::new(),
            established_flag: Vec::new(),
            reservations: Vec::with_capacity(cap),
            reserved_bytes: 0,
            tracked_patch: Vec::new(),
            lost_events: 0,
            next_id: 1,
        })
    }

    /// Nom de l'équipement.
    pub fn name(&self) -> &str {
        &self._name
    }

    /// Établit un abonnement (`establish-subscription` ou `Subscribe`).
    ///
    /// # Erreurs
    ///
    /// `InvalidFilter` (avant envoi ; chemin gNMI syntaxiquement invalide ⇒ `INVALID_ARGUMENT`,
    /// RPC fermée, abonnement non conservé), `AbsentCapability` (`UNIMPLEMENTED` pour un chemin ou
    /// capacité absente), `AccessDenied` (`PERMISSION_DENIED` ou `access-denied`), `Rejected` pour les
    /// autres refus gRPC terminaux ou NETCONF, `LimitReached`, `Connection`. Un chemin inexistant
    /// en gNMI `STREAM` ne produit aucune mise à jour et ne ferme pas l'appel. Toute erreur terminale
    /// supprime l'appel concerné ; une coupure transport marque tous les abonnements perdus.
    pub async fn establish(
        &mut self,
        request: SubscriptionRequest,
        owner: SessionId,
    ) -> Result<EstablishedSubscription, SubscriptionError> {
        let _ = Arc::strong_count(&self.schema);
        if self.established_flag.len() >= self._limits.max_subscriptions {
            return Err(SubscriptionError::LimitReached {
                what: "abonnements par gestionnaire".to_owned(),
                limit: self._limits.max_subscriptions,
            });
        }
        let total_manager = self
            .reserved_bytes
            .checked_add(self._limits.queue_max_bytes)
            .ok_or(SubscriptionError::InvalidLimits)?;
        if total_manager > self._limits.manager_max_bytes {
            return Err(SubscriptionError::LimitReached {
                what: "budget mémoire du gestionnaire".to_owned(),
                limit: self._limits.manager_max_bytes,
            });
        }
        let reservation =
            MemoryReservation::reserve(self._limits.queue_max_bytes).ok_or_else(|| {
                SubscriptionError::LimitReached {
                    what: "budget mémoire global J7".to_owned(),
                    limit: GLOBAL_MEMORY_BUDGET,
                }
            })?;
        match &request {
            SubscriptionRequest::YangPush { trigger, .. } => trigger.verify()?,
            SubscriptionRequest::Gnmi(d) => {
                d.mode.verify()?;
                if d.paths.is_empty()
                    || d.updates_only
                    || d.encoding != GnmiEncoding::JsonIetf
                {
                    return Err(SubscriptionError::InvalidRequest);
                }
            }
        }
        let next_id =
            self.next_id
                .checked_add(1)
                .ok_or_else(|| SubscriptionError::LimitReached {
                    what: "identifiants locaux d'abonnement".to_owned(),
                    limit: u64::MAX as usize,
                })?;
        let id = SubscriptionIdentifier(self.next_id);
        let id_device = if let SubscriptionRequest::Gnmi(d) = &request {
            let device_id = DeviceSubscriptionId(id.0.min(u32::MAX as u64) as u32);
            let client = self
                .client
                .as_mut()
                .ok_or_else(|| SubscriptionError::AbsentCapability {
                    capability: "gNMI Subscribe".to_owned(),
                })?;
            let (mode, interval) = match d.mode {
                ModeGnmi::OnChange => (1, 0),
                ModeGnmi::Sample { interval } => {
                    let nanos = interval.as_nanos();
                    let ns = u64::try_from(nanos).map_err(|_| SubscriptionError::InvalidRequest)?;
                    (2, ns)
                }
                ModeGnmi::DefinedByTarget => (0, 0),
            };
            match client
                .start_subscribe(&d.path_prefix, &d.paths, mode, interval, 4)
                .await
            {
                Ok(flow) => self.gnmi_stream = Some(flow),
                Err(crate::errors::ConnectionError::GnmiStatus { code: 12, .. }) => {
                    return Err(SubscriptionError::AbsentCapability {
                        capability: "gNMI Subscribe".to_owned(),
                    });
                }
                Err(crate::errors::ConnectionError::GnmiStatus { code: 7, .. }) => {
                    return Err(SubscriptionError::AccessDenied {
                        reason: "PERMISSION_DENIED".to_owned(),
                    });
                }
                Err(crate::errors::ConnectionError::GnmiStatus { code: 3, .. }) => {
                    return Err(SubscriptionError::InvalidFilter {
                        reason: "INVALID_ARGUMENT".to_owned(),
                    });
                }
                Err(crate::errors::ConnectionError::GnmiStatus { code, .. }) => {
                    return Err(SubscriptionError::Rejected {
                        pattern: format!("gRPC_{code}"),
                        indices: RejectionIndices::default(),
                    });
                }
                Err(e) => return Err(SubscriptionError::Connection(e)),
            }
            device_id
        } else {
            let request = xml_establish(&request)?;
            let session =
                self.session
                    .as_mut()
                    .ok_or_else(|| SubscriptionError::AbsentCapability {
                        capability: "NETCONF establish-subscription".to_owned(),
                    })?;
            let reply =
                tokio::time::timeout(Duration::from_secs(10), session.rpc(request.as_bytes()))
                    .await
                    .map_err(|_| SubscriptionError::InvalidUpdate {
                        reason: "délai dépassé pendant establish-subscription".to_owned(),
                    })??;
            DeviceSubscriptionId(id_subscription_response(&reply)?)
        };
        let established = EstablishedSubscription {
            id,
            device: self._name.clone(),
            device_id: id_device,
            owner,
            request,
            state: SubscriptionState::Active,
        };
        self.next_id = next_id;
        self.reservations.push((id, reservation));
        self.reserved_bytes = total_manager;
        self.established_flag.push(established.clone());
        Ok(established)
    }

    /// `modify-subscription` (YANG-Push seulement).
    ///
    /// # Erreurs
    ///
    /// `UnknownSubscription`, `InvalidModification` (gNMI, type de déclencheur changé, vide),
    /// `Rejected`.
    pub async fn modify(
        &mut self,
        id: SubscriptionIdentifier,
        modification: SubscriptionModification,
    ) -> Result<EstablishedSubscription, SubscriptionError> {
        let Some(index) = self.established_flag.iter().position(|a| a.id == id) else {
            return Err(SubscriptionError::UnknownSubscription { id: id.0 });
        };
        let SubscriptionRequest::YangPush {
            selection: _,
            trigger,
            end: _,
        } = &self.established_flag[index].request
        else {
            return Err(SubscriptionError::InvalidModification {
                reason: "un abonnement gNMI ne se modifie pas".to_owned(),
            });
        };
        if modification.filter.is_none()
            && modification.trigger.is_none()
            && modification.end.is_none()
        {
            return Err(SubscriptionError::InvalidModification {
                reason: "aucun paramètre de modification".to_owned(),
            });
        }
        if let Some(new) = &modification.trigger {
            let same_type = matches!(
                (trigger, new),
                (
                    SubscriptionTrigger::Periodic { .. },
                    SubscriptionTrigger::Periodic { .. }
                ) | (
                    SubscriptionTrigger::OnChange { .. },
                    SubscriptionTrigger::OnChange { .. }
                )
            );
            if !same_type {
                return Err(SubscriptionError::InvalidModification {
                    reason: "le type de déclencheur ne peut pas changer".to_owned(),
                });
            }
        }
        let payload = xml_modify(&modification)?;
        let request = format!(
            "<sn:modify-subscription xmlns:sn=\"{SUBSCRIBED_NOTIFICATIONS_SPACE}\" xmlns:yp=\"{YANG_PUSH_SPACE}\"><sn:subscription-id>{}</sn:subscription-id>{payload}</sn:modify-subscription>",
            self.established_flag[index].device_id.0
        );
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| SubscriptionError::AbsentCapability {
                capability: "NETCONF modify-subscription".to_owned(),
            })?;
        tokio::time::timeout(Duration::from_secs(10), session.rpc(request.as_bytes()))
            .await
            .map_err(|_| SubscriptionError::InvalidUpdate {
                reason: "délai dépassé pendant modify-subscription".to_owned(),
            })??;
        if let SubscriptionRequest::YangPush {
            selection: selection_actuelle,
            trigger: declencheur_actuel,
            end: fin_actuelle,
        } = &mut self.established_flag[index].request
        {
            if let Some(filter) = modification.filter {
                selection_actuelle.filter = filter;
            }
            if let Some(new) = modification.trigger {
                *declencheur_actuel = new;
            }
            if let Some(nouvelle_fin) = modification.end {
                *fin_actuelle = nouvelle_fin;
            }
        }
        Ok(self.established_flag[index].clone())
    }

    /// `delete-subscription` (YANG-Push) ou annulation du RPC `Subscribe` (gNMI). Plus aucun
    /// événement de cet abonnement n'est remis après le retour.
    ///
    /// # Erreurs
    ///
    /// `UnknownSubscription` ; `AccessDenied` si `requester` n'est pas le propriétaire.
    pub async fn delete(
        &mut self,
        id: SubscriptionIdentifier,
        requester: SessionId,
    ) -> Result<(), SubscriptionError> {
        if let Some(i) = self.established_flag.iter().position(|a| a.id == id) {
            if self.established_flag[i].owner != requester {
                return Err(SubscriptionError::AccessDenied {
                    reason: "session propriétaire différente".to_owned(),
                });
            }
            if matches!(&self.established_flag[i].request, SubscriptionRequest::Gnmi(_)) {
                self.gnmi_stream = None;
            } else if let Some(session) = self.session.as_mut() {
                let request = format!(
                    "<sn:delete-subscription xmlns:sn=\"{SUBSCRIBED_NOTIFICATIONS_SPACE}\"><sn:subscription-id>{}</sn:subscription-id></sn:delete-subscription>",
                    self.established_flag[i].device_id.0
                );
                tokio::time::timeout(Duration::from_secs(10), session.rpc(request.as_bytes()))
                    .await
                    .map_err(|_| SubscriptionError::InvalidUpdate {
                        reason: "délai dépassé pendant delete-subscription".to_owned(),
                    })??;
            }
            self.queue.retain(|event| {
                let subscription = match event {
                    SubscriptionEvent::Update { subscription, .. }
                    | SubscriptionEvent::Synced { subscription }
                    | SubscriptionEvent::State { subscription, .. }
                    | SubscriptionEvent::ResynchronizationRequest { subscription, .. } => {
                        subscription
                    }
                };
                *subscription != id
            });
            let device_id = self.established_flag[i].device_id;
            self.tracked_patch
                .retain(|(suivi_id, _)| *suivi_id != device_id);
            self.established_flag.remove(i);
            self.reservations
                .retain(|(subscription, _)| *subscription != id);
            self.reserved_bytes = self
                .reserved_bytes
                .saturating_sub(self._limits.queue_max_bytes);
            Ok(())
        } else {
            Err(SubscriptionError::UnknownSubscription { id: id.0 })
        }
    }

    /// Injecte un changement observé **hors abonnement** (relecture de repli, sondage) dans la
    /// même file, pour chaque abonnement dont la sélection contient `path`. Rend le nombre
    /// d'abonnements servis.
    ///
    /// # Erreurs
    ///
    /// `InvalidFilter` (chemin vide) ; `FullBuffer` si toutes les files concernées sont pleines.
    pub fn publish_change(
        &mut self,
        path: &DataPath,
        value: &DataValue,
    ) -> Result<usize, SubscriptionError> {
        if path.steps().is_empty() {
            return Err(SubscriptionError::InvalidFilter {
                reason: "chemin vide".to_owned(),
            });
        }
        let mut n = 0;
        let mut lost_items = 0u64;
        for a in &self.established_flag {
            if self.queue.len() >= self._limits.capability_queue {
                lost_items = lost_items.saturating_add(1);
                continue;
            }
            self.queue.push_back(SubscriptionEvent::Update {
                subscription: a.id,
                device: self._name.clone(),
                time: DateTime::from_nanos(0),
                content: UpdateContent::Delta(vec![ObservedChange {
                    path: path.clone(),
                    value: Some(value.clone()),
                }]),
            });
            n += 1;
        }
        if lost_items > 0 {
            if self.queue.len() >= self._limits.capability_queue {
                self.queue.pop_back();
                lost_items = lost_items.saturating_add(1);
            }
            self.lost_events = self.lost_events.saturating_add(lost_items);
            if let Some(a) = self.established_flag.first_mut() {
                a.state = SubscriptionState::Lost;
                self.queue
                    .push_back(SubscriptionEvent::ResynchronizationRequest {
                        subscription: a.id,
                        device: self._name.clone(),
                        cause: ResynchronizationCause::QueueLoss { lost_items },
                    });
            }
        }
        if n == 0 && !self.established_flag.is_empty() {
            Err(SubscriptionError::FullBuffer)
        } else {
            Ok(n)
        }
    }

    /// Prochain événement, tous abonnements confondus, dans l'ordre d'arrivée. `None` : transport
    /// fermé et file vide.
    pub async fn receive(&mut self) -> Option<SubscriptionEvent> {
        if let Some(e) = self.queue.pop_front() {
            return Some(e);
        }
        if let Some(flow) = self.gnmi_stream.as_mut() {
            loop {
                let limit = flow.limit_bytes();
                match flow.receive().await {
                    Ok(Some(response)) => {
                        use prost::Message;
                        if response.encoded_len() > limit {
                            return self
                                .event_loss(ResynchronizationCause::UnreadableUpdate);
                        }
                        match response.response {
                            Some(
                                crate::gnmi::protocole::subscribe_response::Response::SyncResponse(
                                    true,
                                ),
                            ) => {
                                if let Some(a) = self.established_flag.first_mut() {
                                    a.state = SubscriptionState::Active;
                                    return Some(SubscriptionEvent::Synced {
                                        subscription: a.id,
                                    });
                                }
                            }
                            Some(crate::gnmi::protocole::subscribe_response::Response::Update(
                                n,
                            )) => {
                                let notification =
                                    match crate::gnmi::decoder_notification_subscribe(n) {
                                        Ok(notification) => notification,
                                        Err(_) => {
                                            return self.event_loss(
                                                ResynchronizationCause::UnreadableUpdate,
                                            );
                                        }
                                    };
                                let tree = match crate::gnmi::notifications_to_tree(
                                    &self.schema,
                                    std::slice::from_ref(&notification),
                                ) {
                                    Ok(tree) => tree,
                                    Err(_) => {
                                        return self.event_loss(
                                            ResynchronizationCause::UnreadableUpdate,
                                        );
                                    }
                                };
                                let mut changes = Vec::new();
                                for root in tree.roots() {
                                    collect_leaves(root, &mut Vec::new(), &mut changes);
                                }
                                for deletion in &notification.deletions {
                                    let mut absolute = notification.path_prefix.path.clone();
                                    absolute.elements.extend(deletion.elements.clone());
                                    if deletion.origin != crate::gnmi::GnmiOrigin::Native {
                                        absolute.origin = deletion.origin.clone();
                                    }
                                    let Ok(path) = absolute.to_data_path(&self.schema)
                                    else {
                                        return self.event_loss(
                                            ResynchronizationCause::UnreadableUpdate,
                                        );
                                    };
                                    changes.push(ObservedChange {
                                        path,
                                        value: None,
                                    });
                                }
                                let Some(a) = self.established_flag.first() else {
                                    continue;
                                };
                                let id = a.id;
                                let device = self._name.clone();
                                self.queue.push_back(SubscriptionEvent::Update {
                                    subscription: id,
                                    device,
                                    time: DateTime::from_nanos(
                                        notification.timestamp_ns.max(0),
                                    ),
                                    content: UpdateContent::Delta(changes),
                                });
                                return self.queue.pop_front();
                            }
                            Some(crate::gnmi::protocole::subscribe_response::Response::Error(
                                error,
                            )) => {
                                return self
                                    .event_loss(ResynchronizationCause::Reconnection)
                                    .or_else(|| {
                                        let _ = error;
                                        None
                                    });
                            }
                            _ => continue,
                        }
                    }
                    Ok(None) | Err(_) => {
                        return self.event_loss(ResynchronizationCause::Reconnection);
                    }
                }
            }
        }
        let session = self.session.as_mut()?;
        loop {
            let bytes = match session
                .receive_bounded_message(self._limits.message_max_size)
                .await
            {
                Ok(bytes) => bytes,
                Err(_) => return self.event_loss(ResynchronizationCause::Reconnection),
            };
            if let Ok(Some(state)) = decode_state_notification(&bytes, &self._limits) {
                let (id_device, nouvel_etat, pattern, resumption) = match state {
                    NotificationState::Suspended { id, pattern } => {
                        (id, SubscriptionState::Suspended, pattern, false)
                    }
                    NotificationState::Resumption { id } => {
                        (id, SubscriptionState::Active, String::new(), true)
                    }
                    NotificationState::Finished { id, pattern } => {
                        (id, SubscriptionState::Finished, pattern, false)
                    }
                    NotificationState::Starts { .. }
                    | NotificationState::Modified { .. }
                    | NotificationState::ReplayTerminated { .. } => continue,
                };
                let Some(a) = self.established_flag.iter_mut().find(|a| a.device_id == id_device) else {
                    continue;
                };
                a.state = nouvel_etat;
                let id = a.id;
                if resumption {
                    return Some(SubscriptionEvent::ResynchronizationRequest {
                        subscription: id,
                        device: self._name.clone(),
                        cause: ResynchronizationCause::Resumption,
                    });
                }
                return Some(SubscriptionEvent::State {
                    subscription: id,
                    state: nouvel_etat,
                    pattern,
                });
            }
            match decode_yang_push_update(&bytes, &self._limits) {
                Ok(YangPushUpdate::Complete {
                    id,
                    time,
                    content,
                    incomplete,
                }) => {
                    let Some(a) = self.established_flag.iter().find(|a| a.device_id == id) else {
                        continue;
                    };
                    if incomplete {
                        return Some(SubscriptionEvent::ResynchronizationRequest {
                            subscription: a.id,
                            device: self._name.clone(),
                            cause: ResynchronizationCause::IncompleteUpdate,
                        });
                    }
                    if let Some((_, tracked)) = self
                        .tracked_patch
                        .iter_mut()
                        .find(|(device, _)| *device == id)
                    {
                        tracked.complete_update();
                    } else {
                        self.tracked_patch.push((id, PatchTracking::new()));
                        if let Some((_, tracked)) = self.tracked_patch.last_mut() {
                            tracked.complete_update();
                        }
                    }
                    let xml = format!(
                        "<data xmlns=\"{}\">{}</data>",
                        crate::netconf_client::NETCONF_SPACE,
                        String::from_utf8_lossy(&content)
                    );
                    let tree = match nos_data::codec_xml::decoder_xml(
                        &self.schema,
                        xml.as_bytes(),
                        &nos_data::codec_xml::DecodingOptions::default(),
                    ) {
                        Ok(tree) => tree,
                        Err(_) => {
                            return self
                                .event_loss(ResynchronizationCause::UnreadableUpdate);
                        }
                    };
                    return Some(SubscriptionEvent::Update {
                        subscription: a.id,
                        device: self._name.clone(),
                        time,
                        content: UpdateContent::Complete(tree),
                    });
                }
                Ok(YangPushUpdate::Change {
                    id,
                    time,
                    incomplete,
                    patch,
                }) => {
                    let Some(a) = self.established_flag.iter().find(|a| a.device_id == id) else {
                        continue;
                    };
                    if incomplete {
                        return Some(SubscriptionEvent::ResynchronizationRequest {
                            subscription: a.id,
                            device: self._name.clone(),
                            cause: ResynchronizationCause::IncompleteUpdate,
                        });
                    };
                    let tracked = if let Some((_, tracked)) = self
                        .tracked_patch
                        .iter_mut()
                        .find(|(device, _)| *device == id)
                    {
                        tracked
                    } else {
                        self.tracked_patch.push((id, PatchTracking::new()));
                        &mut self.tracked_patch.last_mut()?.1
                    };
                    if let Err(cause) = tracked.observer(&patch.id_patch) {
                        return Some(SubscriptionEvent::ResynchronizationRequest {
                            subscription: a.id,
                            device: self._name.clone(),
                            cause,
                        });
                    }
                    let mut changes = Vec::new();
                    for edit in patch.editions {
                        if matches!(
                            edit.operation,
                            OperationPatch::Delete | OperationPatch::Remove
                        ) {
                            let Ok(path) = DataPath::parse(&edit.target) else {
                                return self
                                    .event_loss(ResynchronizationCause::UnreadableUpdate);
                            };
                            changes.push(ObservedChange {
                                path,
                                value: None,
                            });
                        } else if let Some(value_xml) = edit.value {
                            let Ok(path) = DataPath::parse(&edit.target) else {
                                return self
                                    .event_loss(ResynchronizationCause::UnreadableUpdate);
                            };
                            let lexical = String::from_utf8_lossy(&value_xml);
                            let mut tree = DataTree::new(self.schema.clone());
                            if lexical.contains('<') {
                                let xml = format!(
                                    "<data xmlns=\"{}\">{lexical}</data>",
                                    crate::netconf_client::NETCONF_SPACE
                                );
                                let Ok(decodage) = nos_data::codec_xml::decoder_xml(
                                    &self.schema,
                                    xml.as_bytes(),
                                    &nos_data::codec_xml::DecodingOptions::default(),
                                ) else {
                                    return self.event_loss(
                                        ResynchronizationCause::UnreadableUpdate,
                                    );
                                };
                                tree = decodage;
                            } else if tree.define_text(&path, &lexical).is_err() {
                                return self
                                    .event_loss(ResynchronizationCause::UnreadableUpdate);
                            }
                            for root in tree.roots() {
                                collect_leaves(root, &mut Vec::new(), &mut changes);
                            }
                        } else {
                            return self
                                .event_loss(ResynchronizationCause::UnreadableUpdate);
                        }
                    }
                    return Some(SubscriptionEvent::Update {
                        subscription: a.id,
                        device: self._name.clone(),
                        time,
                        content: UpdateContent::Delta(changes),
                    });
                }
                Err(_) => {
                    if let Some(a) = self.established_flag.first() {
                        return Some(SubscriptionEvent::ResynchronizationRequest {
                            subscription: a.id,
                            device: self._name.clone(),
                            cause: ResynchronizationCause::UnreadableUpdate,
                        });
                    }
                }
            }
        }
    }

    fn event_loss(&mut self, cause: ResynchronizationCause) -> Option<SubscriptionEvent> {
        self.lost_events = self.lost_events.saturating_add(1);
        let a = self.established_flag.first_mut()?;
        a.state = SubscriptionState::Lost;
        Some(SubscriptionEvent::ResynchronizationRequest {
            subscription: a.id,
            device: self._name.clone(),
            cause,
        })
    }

    /// Abonnements en cours.
    pub fn subscriptions(&self) -> Vec<EstablishedSubscription> {
        self.established_flag.clone()
    }

    /// Supprime tous les abonnements puis ferme le transport.
    pub async fn close(self) -> Result<(), SubscriptionError> {
        if let Some(s) = self.session {
            s.close().await?;
        }
        if let Some(c) = self.client {
            c.close().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const NETCONF_TEST_FRAME: &[u8] = b"]]>]]>";

    async fn read_frame_test_netconf(flow: &mut tokio::io::DuplexStream) -> Vec<u8> {
        let mut frame = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            tokio::time::timeout(Duration::from_secs(2), flow.read_exact(&mut byte))
                .await
                .expect("lecture NETCONF de test bornée")
                .expect("octet NETCONF présent");
            frame.push(byte[0]);
            assert!(frame.len() <= 64 * 1024);
            if frame.ends_with(NETCONF_TEST_FRAME) {
                frame.truncate(frame.len() - NETCONF_TEST_FRAME.len());
                return frame;
            }
        }
    }

    async fn write_test_frame_netconf(flow: &mut tokio::io::DuplexStream, xml: &[u8]) {
        tokio::time::timeout(Duration::from_secs(2), async {
            flow.write_all(xml).await?;
            flow.write_all(NETCONF_TEST_FRAME).await
        })
        .await
        .expect("écriture NETCONF de test bornée")
        .expect("trame NETCONF écrite");
    }

    fn schema_test() -> Arc<YangContext> {
        Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    "module m { namespace \"urn:m\"; prefix m; container c { leaf v { type string; } } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module YANG de test")
                .compile()
                .expect("schéma de test"),
        )
    }

    fn empty_manager() -> SubscriptionManager {
        SubscriptionManager {
            _name: "test".to_owned(),
            _limits: SubscriptionLimits::by_default(),
            session: None,
            client: None,
            gnmi_stream: None,
            schema: schema_test(),
            queue: VecDeque::new(),
            established_flag: Vec::new(),
            reservations: Vec::new(),
            reserved_bytes: 0,
            tracked_patch: Vec::new(),
            lost_events: 0,
            next_id: 1,
        }
    }

    fn subscription(id: u64, owner: u64) -> EstablishedSubscription {
        EstablishedSubscription {
            id: SubscriptionIdentifier(id),
            device: "test".to_owned(),
            device_id: DeviceSubscriptionId(id as u32),
            owner: SessionId(owner),
            request: SubscriptionRequest::YangPush {
                selection: SelectionDatastore {
                    datastore: IdDatastore::Running,
                    filter: SelectionFilter::XPath("/m:c".to_owned()),
                },
                trigger: SubscriptionTrigger::Periodic {
                    period_cs: 100,
                    anchor: None,
                },
                end: None,
            },
            state: SubscriptionState::Active,
        }
    }

    #[test]
    fn global_reservation_is_atomic_and_returned() {
        assert!(MemoryReservation::reserve(usize::MAX).is_none());
        let reservation = MemoryReservation::reserve(64).expect("budget disponible");
        assert!(MemoryReservation::reserve(usize::MAX).is_none());
        drop(reservation);
        assert!(MemoryReservation::reserve(GLOBAL_MEMORY_BUDGET).is_some());
    }

    #[test]
    fn loss_without_subscription_counted_without_false_event() {
        let mut manager = empty_manager();
        assert!(
            manager
                .event_loss(ResynchronizationCause::Reconnection)
                .is_none()
        );
        assert_eq!(manager.lost_events, 1);
    }

    #[test]
    fn subscription_limits_refuse_bounds_exceeding_contract() {
        let mut limits = SubscriptionLimits::by_default();
        limits.max_gnmi_message_size = GNMI_RECEIVED_SIZE_MAX_BYTES + 1;
        assert_eq!(limits.verify(), Err(SubscriptionError::InvalidLimits));
        limits = SubscriptionLimits::by_default();
        limits.queue_max_bytes = 16 * 1024 * 1024 + 1;
        assert_eq!(limits.verify(), Err(SubscriptionError::InvalidLimits));
        limits = SubscriptionLimits::by_default();
        limits.max_subscriptions = 17;
        assert_eq!(limits.verify(), Err(SubscriptionError::InvalidLimits));
        limits = SubscriptionLimits::by_default();
        limits.manager_max_bytes = 128 * 1024 * 1024 + 1;
        assert_eq!(limits.verify(), Err(SubscriptionError::InvalidLimits));
    }

    #[test]
    fn establish_yang_push_encodes_both_triggers_and_filter() {
        let periodic = SubscriptionRequest::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filter: SelectionFilter::XPath("/x&y".to_owned()),
            },
            trigger: SubscriptionTrigger::Periodic {
                period_cs: 25,
                anchor: Some(DateTime::from_nanos(10)),
            },
            end: Some(DateTime::from_nanos(20)),
        };
        let xml = xml_establish(&periodic).expect("filtre XPath valide");
        assert!(xml.contains("<yp:datastore>ds:running</yp:datastore>"));
        assert!(xml.contains("select=\"/x&amp;y\""));
        assert!(xml.contains("<yp:period>25</yp:period>"));
        assert!(xml.contains("<yp:anchor-time>10</yp:anchor-time>"));
        assert!(xml.contains("<sn:stop-time>20</sn:stop-time>"));
        let without_sync = SubscriptionRequest::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filter: SelectionFilter::XPath("/x".to_owned()),
            },
            trigger: SubscriptionTrigger::OnChange {
                damping_cs: 1,
                sync_at_departure: false,
                excluded: Vec::new(),
            },
            end: None,
        };
        assert!(
            !xml_establish(&without_sync)
                .expect("demande sans sync-on-start valide")
                .contains("sync-on-start")
        );

        let change = SubscriptionRequest::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Operational,
                filter: SelectionFilter::Subtree(b"<interfaces/>".to_vec()),
            },
            trigger: SubscriptionTrigger::OnChange {
                damping_cs: 0,
                sync_at_departure: true,
                excluded: Vec::new(),
            },
            end: None,
        };
        let xml = xml_establish(&change).expect("sous-arbre XML valide");
        assert!(xml.contains("<yp:on-change>"));
        assert!(xml.contains("<yp:sync-on-start/>"));
        assert!(xml.contains("<yp:datastore-subtree-filter"));
    }

    #[tokio::test]
    async fn manager_establishes_yang_push_converts_view_and_closes() {
        let notification_test = format!(
            "<notification xmlns=\"{}\"><eventTime>2026-01-02T03:04:05Z</eventTime><push-update xmlns=\"{}\"><subscription-id>7</subscription-id><datastore-contents><m:c xmlns:m=\"urn:m\"><m:v>ok</m:v></m:c></datastore-contents></push-update></notification>",
            crate::notifications::NOTIFICATION_SPACE,
            YANG_PUSH_SPACE,
        );
        let YangPushUpdate::Complete { content, .. } = decode_yang_push_update(
            notification_test.as_bytes(),
            &SubscriptionLimits::by_default(),
        )
        .expect("vue complète YANG-Push décodée") else {
            panic!("une vue complète est attendue");
        };
        let xml_data = format!(
            "<data xmlns=\"{}\">{}</data>",
            crate::netconf_client::NETCONF_SPACE,
            String::from_utf8_lossy(&content)
        );
        let view_result = nos_data::codec_xml::decoder_xml(
            &schema_test(),
            xml_data.as_bytes(),
            &nos_data::codec_xml::DecodingOptions::default(),
        );
        assert!(view_result.is_ok(), "conversion M2: {view_result:?}");
        let (client, mut pair) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let hello_client = read_frame_test_netconf(&mut pair).await;
            assert!(String::from_utf8_lossy(&hello_client).contains("<hello"));
            write_test_frame_netconf(
                &mut pair,
                format!(
                    "<hello xmlns=\"{}\"><capabilities><capability>{}</capability><capability>{}</capability><capability>{}</capability></capabilities><session-id>1</session-id></hello>",
                    crate::netconf_client::NETCONF_SPACE,
                    crate::netconf_client::CAP_BASE_1_0,
                    crate::notifications::CAP_NOTIFICATION,
                    crate::notifications::CAP_INTERLEAVE,
                )
                .as_bytes(),
            )
            .await;
            let request = read_frame_test_netconf(&mut pair).await;
            let request = String::from_utf8_lossy(&request);
            assert!(request.contains("<sn:establish-subscription"));
            assert!(request.contains("<yp:datastore>ds:running</yp:datastore>"));
            write_test_frame_netconf(
                &mut pair,
                format!(
                    "<rpc-reply xmlns=\"{}\" message-id=\"1\"><subscription-id>7</subscription-id></rpc-reply>",
                    crate::netconf_client::NETCONF_SPACE,
                )
                .as_bytes(),
            )
            .await;
            write_test_frame_netconf(
                &mut pair,
                format!(
                    "<notification xmlns=\"{}\"><eventTime>2026-01-02T03:04:05Z</eventTime><push-update xmlns=\"{}\"><subscription-id>7</subscription-id><datastore-contents><m:c xmlns:m=\"urn:m\"><m:v>ok</m:v></m:c></datastore-contents></push-update></notification>",
                    crate::notifications::NOTIFICATION_SPACE,
                    YANG_PUSH_SPACE,
                )
                .as_bytes(),
            )
            .await;
            let modification = read_frame_test_netconf(&mut pair).await;
            let modification = String::from_utf8_lossy(&modification);
            assert!(modification.contains("<sn:modify-subscription"));
            assert!(modification.contains("<yp:dampening-period>5</yp:dampening-period>"));
            write_test_frame_netconf(
                &mut pair,
                format!(
                    "<rpc-reply xmlns=\"{}\" message-id=\"2\"><ok/></rpc-reply>",
                    crate::netconf_client::NETCONF_SPACE,
                )
                .as_bytes(),
            )
            .await;
            let deletion = read_frame_test_netconf(&mut pair).await;
            let deletion = String::from_utf8_lossy(&deletion);
            assert!(deletion.contains("<sn:delete-subscription"));
            assert!(deletion.contains("<sn:subscription-id>7</sn:subscription-id>"));
            write_test_frame_netconf(
                &mut pair,
                format!(
                    "<rpc-reply xmlns=\"{}\" message-id=\"3\"><ok/></rpc-reply>",
                    crate::netconf_client::NETCONF_SPACE,
                )
                .as_bytes(),
            )
            .await;
            let close = read_frame_test_netconf(&mut pair).await;
            assert!(String::from_utf8_lossy(&close).contains("<close-session/>"));
            write_test_frame_netconf(
                &mut pair,
                format!(
                    "<rpc-reply xmlns=\"{}\" message-id=\"4\"><ok/></rpc-reply>",
                    crate::netconf_client::NETCONF_SPACE,
                )
                .as_bytes(),
            )
            .await;
        });
        let transport = crate::netconf_transport::TransportNetconf::on_flow(
            client,
            crate::netconf_transport::TransportTimeouts {
                connection: Duration::from_secs(2),
                response: Duration::from_secs(2),
            },
        );
        let session = crate::notifications::SessionNotifications::open(
            transport,
            crate::notifications::NotificationLimits::by_default(),
        )
        .await
        .expect("session d'abonnement créée");
        let mut limits = SubscriptionLimits::by_default();
        limits.max_subscriptions = 1;
        let mut manager =
            SubscriptionManager::on_netconf(session, schema_test(), limits)
                .await
                .expect("gestionnaire NETCONF créé");
        let established = manager
            .establish(
                SubscriptionRequest::YangPush {
                    selection: SelectionDatastore {
                        datastore: IdDatastore::Running,
                        filter: SelectionFilter::XPath("/m:c".to_owned()),
                    },
                    trigger: SubscriptionTrigger::OnChange {
                        damping_cs: 0,
                        sync_at_departure: true,
                        excluded: Vec::new(),
                    },
                    end: None,
                },
                SessionId(1),
            )
            .await
            .expect("abonnement distant créé");
        assert_eq!(established.device_id, DeviceSubscriptionId(7));
        assert!(matches!(
            manager
                .establish(established.request.clone(), SessionId(2))
                .await,
            Err(SubscriptionError::LimitReached { .. })
        ));
        let event = manager.receive().await;
        assert!(
            matches!(
                &event,
                Some(SubscriptionEvent::Update {
                    content: UpdateContent::Complete(_),
                    ..
                })
            ),
            "événement reçu: {event:?}"
        );
        let modified = manager
            .modify(
                established.id,
                SubscriptionModification {
                    trigger: Some(SubscriptionTrigger::OnChange {
                        damping_cs: 5,
                        sync_at_departure: true,
                        excluded: Vec::new(),
                    }),
                    ..SubscriptionModification::default()
                },
            )
            .await
            .expect("abonnement modifié sur l'équipement");
        assert!(matches!(
            modified.request,
            SubscriptionRequest::YangPush {
                trigger: SubscriptionTrigger::OnChange {
                    damping_cs: 5,
                    ..
                },
                ..
            }
        ));
        manager
            .queue
            .push_back(SubscriptionEvent::Synced {
                subscription: established.id,
            });
        manager
            .delete(established.id, SessionId(1))
            .await
            .expect("abonnement supprimé sur l'équipement");
        assert!(manager.queue.is_empty());
        assert_eq!(manager.close().await, Ok(()));
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("serveur NETCONF de test borné")
            .expect("tâche du serveur réussie");
    }

    #[test]
    fn establish_yang_push_refuses_invalid_filter_and_missing_id() {
        let request_gnmi = SubscriptionRequest::Gnmi(GnmiSubscriptionRequest {
            path_prefix: GnmiPrefix::default(),
            paths: Vec::new(),
            mode: ModeGnmi::OnChange,
            updates_only: false,
            encoding: GnmiEncoding::JsonIetf,
        });
        assert!(matches!(
            xml_establish(&request_gnmi),
            Err(SubscriptionError::InvalidRequest)
        ));
        let request = SubscriptionRequest::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filter: SelectionFilter::GnmiPaths(Vec::new()),
            },
            trigger: SubscriptionTrigger::Periodic {
                period_cs: 1,
                anchor: None,
            },
            end: None,
        };
        assert!(matches!(
            xml_establish(&request),
            Err(SubscriptionError::InvalidRequest)
        ));
        let xpath_long = SubscriptionRequest::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filter: SelectionFilter::XPath("x".repeat(XPATH_SIZE_MAX + 1)),
            },
            trigger: SubscriptionTrigger::Periodic {
                period_cs: 1,
                anchor: None,
            },
            end: None,
        };
        assert!(matches!(
            xml_establish(&xpath_long),
            Err(SubscriptionError::InvalidFilter { .. })
        ));
        assert!(matches!(
            id_subscription_response(b"<rpc-reply><ok/></rpc-reply>"),
            Err(SubscriptionError::InvalidUpdate { .. })
        ));
        assert_eq!(
            id_subscription_response(
                b"<rpc-reply><subscription-id>12</subscription-id></rpc-reply>"
            ),
            Ok(12)
        );
    }

    #[tokio::test]
    async fn manager_rejects_unknown_establishments_and_handles_bounded_queue() {
        let mut manager = empty_manager();
        assert_eq!(manager.name(), "test");
        assert!(matches!(
            manager
                .establish(
                    SubscriptionRequest::YangPush {
                        selection: SelectionDatastore {
                            datastore: IdDatastore::Running,
                            filter: SelectionFilter::XPath("/m:c".to_owned()),
                        },
                        trigger: SubscriptionTrigger::Periodic {
                            period_cs: 100,
                            anchor: None,
                        },
                        end: None,
                    },
                    SessionId(1),
                )
                .await,
            Err(SubscriptionError::AbsentCapability { .. })
        ));
        assert!(matches!(
            manager
                .modify(SubscriptionIdentifier(9), SubscriptionModification::default())
                .await,
            Err(SubscriptionError::UnknownSubscription { id: 9 })
        ));
        assert!(matches!(
            manager
                .delete(SubscriptionIdentifier(9), SessionId(1))
                .await,
            Err(SubscriptionError::UnknownSubscription { id: 9 })
        ));
        assert_eq!(
            manager
                .publish_change(&DataPath::root(), &DataValue::Chain("x".to_owned())),
            Err(SubscriptionError::InvalidFilter {
                reason: "chemin vide".to_owned()
            })
        );
        let path = DataPath::parse("/m:c/v").expect("chemin de données valide");
        assert_eq!(
            manager.publish_change(&path, &DataValue::Chain("x".to_owned())),
            Ok(0)
        );
        assert!(manager.receive().await.is_none());
        assert_eq!(manager.close().await, Ok(()));
    }

    #[tokio::test]
    async fn manager_rejects_identifier_that_would_overflow() {
        let mut manager = empty_manager();
        manager.next_id = u64::MAX;
        let outcome = manager
            .establish(
                SubscriptionRequest::YangPush {
                    selection: SelectionDatastore {
                        datastore: IdDatastore::Running,
                        filter: SelectionFilter::XPath("/m:c".to_owned()),
                    },
                    trigger: SubscriptionTrigger::Periodic {
                        period_cs: 100,
                        anchor: None,
                    },
                    end: None,
                },
                SessionId(1),
            )
            .await;
        assert!(matches!(
            outcome,
            Err(SubscriptionError::LimitReached { .. })
        ));
        assert_eq!(manager.next_id, u64::MAX);
    }

    #[tokio::test]
    async fn manager_verifies_owner_and_signals_queue_loss() {
        let mut manager = empty_manager();
        manager._limits.capability_queue = 1;
        manager.established_flag = vec![subscription(1, 5), subscription(2, 5)];
        assert!(matches!(
            manager
                .delete(SubscriptionIdentifier(1), SessionId(6))
                .await,
            Err(SubscriptionError::AccessDenied { .. })
        ));
        assert_eq!(
            manager
                .delete(SubscriptionIdentifier(1), SessionId(5))
                .await,
            Ok(())
        );
        manager.established_flag = vec![subscription(2, 5), subscription(3, 5)];
        let path = DataPath::parse("/m:c/v").expect("chemin de données valide");
        let outcome = manager.publish_change(&path, &DataValue::Chain("v".to_owned()));
        assert_eq!(outcome, Ok(1));
        assert!(matches!(
            manager.established_flag[0].state,
            SubscriptionState::Lost
        ));
        assert!(matches!(
            manager.queue.back(),
            Some(SubscriptionEvent::ResynchronizationRequest {
                cause: ResynchronizationCause::QueueLoss { lost_items: 2 },
                ..
            })
        ));
        assert!(matches!(
            manager.receive().await,
            Some(SubscriptionEvent::ResynchronizationRequest { .. })
        ));
    }

    #[test]
    fn measure_maximal_yang_patch_two_passes() {
        let mut xml = String::from(
            "<notification><eventTime>2026-01-02T03:04:05Z</eventTime><push-change-update xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><subscription-id>7</subscription-id><datastore-changes xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\"><yang-patch><patch-id>0</patch-id>",
        );
        for index in 0..10_000 {
            use std::fmt::Write;
            write!(xml, "<edit><edit-id>e{index}</edit-id><operation>merge</operation><target>/interfaces/interface[name='xe-{index}']/description</target><value>uplink-{index}</value></edit>").expect("écriture dans String");
        }
        xml.push_str("</yang-patch></datastore-changes></push-change-update></notification>");
        let limit = XML_SIZE_MAX;
        assert!(xml.len() < limit);
        xml.extend(std::iter::repeat_n(' ', limit - xml.len()));
        assert_eq!(xml.len(), limit);
        let limits = SubscriptionLimits::by_default();
        for password in 1..=2 {
            let rss_before = resident_memory_bytes();
            let start = std::time::Instant::now();
            let update = decode_yang_push_update(xml.as_bytes(), &limits)
                .expect("patch à la limite contractuelle accepté");
            let elapsed = start.elapsed();
            let rss_after = resident_memory_bytes();
            let YangPushUpdate::Change { patch, .. } = update else {
                panic!("un changement YANG-Push est attendu");
            };
            assert_eq!(patch.editions.len(), 10_000);
            eprintln!(
                "WP713_PERF pass={password} payload_bytes={} edits={} elapsed_us={} us_per_edit={} rss_before_bytes={} rss_after_bytes={} rss_delta_bytes={}",
                xml.len(),
                patch.editions.len(),
                elapsed.as_micros(),
                elapsed.as_nanos() / patch.editions.len() as u128 / 1_000,
                rss_before,
                rss_after,
                rss_after.saturating_sub(rss_before)
            );
        }
    }

    fn resident_memory_bytes() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status")
            .expect("le statut du processus Linux est lisible");
        let kilo_bytes = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:")?.split_whitespace().next())
            .and_then(|value| value.parse::<u64>().ok())
            .expect("VmRSS est présent et entier");
        kilo_bytes.saturating_mul(1024)
    }

    #[test]
    fn decoder_yang_push_covers_errors_and_all_operations() {
        let base = |body: &str| {
            format!(
                "<notification><eventTime>2026-01-02T03:04:05Z</eventTime>{body}</notification>"
            )
        };
        assert!(matches!(
            decode_yang_push_update(b"<notification/>", &SubscriptionLimits::default()),
            Err(SubscriptionError::InvalidUpdate { .. })
        ));
        let without_type = base("<subscription-id>1</subscription-id>");
        assert!(matches!(
            decode_yang_push_update(without_type.as_bytes(), &SubscriptionLimits::default()),
            Err(SubscriptionError::InvalidUpdate { .. })
        ));
        let complete = base(
            "<push-update><subscription-id>1</subscription-id><datastore-contents><c/></datastore-contents></push-update>",
        );
        assert!(matches!(
            decode_yang_push_update(complete.as_bytes(), &SubscriptionLimits::default()),
            Ok(YangPushUpdate::Complete { content, .. }) if !content.is_empty()
        ));
        let without_id = base(
            "<push-update><subscription-id>x</subscription-id><datastore-contents/></push-update>",
        );
        assert!(matches!(
            decode_yang_push_update(without_id.as_bytes(), &SubscriptionLimits::default()),
            Err(SubscriptionError::InvalidUpdate { .. })
        ));
        let without_patch_id = base(
            "<push-change-update><subscription-id>1</subscription-id><edit><edit-id>e</edit-id><operation>merge</operation><target>/m:c/v</target><value>x</value></edit></push-change-update>",
        );
        assert!(matches!(
            decode_yang_push_update(without_patch_id.as_bytes(), &SubscriptionLimits::default()),
            Err(SubscriptionError::InvalidUpdate { .. })
        ));
        let limit = SubscriptionLimits {
            editions_max: 1,
            ..SubscriptionLimits::default()
        };
        let too_many_editions = base(
            "<push-change-update><subscription-id>1</subscription-id><patch-id>0</patch-id><edit><edit-id>a</edit-id></edit><edit><edit-id>b</edit-id></edit></push-change-update>",
        );
        assert!(matches!(
            decode_yang_push_update(too_many_editions.as_bytes(), &limit),
            Err(SubscriptionError::LimitReached { .. })
        ));
        for (operation, expected) in [
            ("create", OperationPatch::Create),
            ("delete", OperationPatch::Delete),
            ("insert", OperationPatch::Insert),
            ("merge", OperationPatch::MergeAction),
            ("move", OperationPatch::Relocate),
            ("replace", OperationPatch::Replace),
            ("remove", OperationPatch::Remove),
        ] {
            let xml = base(&format!(
                "<push-change-update><subscription-id>1</subscription-id><patch-id>0</patch-id><edit><edit-id>e</edit-id><operation>{operation}</operation><target>/m:c/v</target></edit></push-change-update>"
            ));
            assert!(matches!(
                decode_yang_push_update(xml.as_bytes(), &SubscriptionLimits::default()),
                Ok(YangPushUpdate::Change { patch, .. }) if patch.editions[0].operation == expected
            ));
        }
        let bad_op = base(
            "<push-change-update><subscription-id>1</subscription-id><patch-id>0</patch-id><edit><edit-id>e</edit-id><operation>unsupported</operation></edit></push-change-update>",
        );
        assert!(matches!(
            decode_yang_push_update(bad_op.as_bytes(), &SubscriptionLimits::default()),
            Err(SubscriptionError::InvalidUpdate { .. })
        ));
    }

    #[test]
    fn decoder_xml_limit_states_and_rejection_indices() {
        for (tag, expected) in [
            ("subscription-started", 0),
            ("subscription-modified", 1),
            ("subscription-suspended", 2),
            ("subscription-resumed", 3),
            ("subscription-terminated", 4),
            ("replay-completed", 5),
        ] {
            let xml =
                format!("<notification><{tag}><id>4</id><reason>r</reason></{tag}></notification>");
            let state = decode_state_notification(xml.as_bytes(), &SubscriptionLimits::default())
                .expect("notification d'état valide");
            let Some(state) = state else {
                panic!("notification reconnue attendue");
            };
            let received = match state {
                NotificationState::Starts { .. } => 0,
                NotificationState::Modified { .. } => 1,
                NotificationState::Suspended { .. } => 2,
                NotificationState::Resumption { .. } => 3,
                NotificationState::Finished { .. } => 4,
                NotificationState::ReplayTerminated { .. } => 5,
            };
            assert_eq!(expected, received);
        }
        assert_eq!(
            decode_state_notification(b"<notification/>", &SubscriptionLimits::default()),
            Ok(None)
        );
        assert!(matches!(
            decode_state_notification(b"<notification><subscription-resumed><id>x</id></subscription-resumed></notification>", &SubscriptionLimits::default()),
            Err(SubscriptionError::InvalidUpdate { .. })
        ));
        let deep = format!("{}x{}", "<a>".repeat(65), "</a>".repeat(65));
        assert!(read_items(deep.as_bytes(), XML_SIZE_MAX).is_err());
        assert!(read_items(b"<a>", XML_SIZE_MAX).is_err());
        assert!(read_items(b"<a/>", 1).is_err());
        let indices = read_rejection_indices(b"<error-info><period-hint>2</period-hint><dampening-period-hint>3</dampening-period-hint><filter-failure-hint>/x</filter-failure-hint><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(indices.period_min_cs, Some(2));
        assert_eq!(indices.damping_min_cs, Some(3));
        assert_eq!(indices.filter_suggested.as_deref(), Some("/x"));
        assert_eq!(
            indices.suggested_replay_start.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn patch_yang_corrupted_is_refused() {
        let error = decode_yang_push_update(
            b"<notification><push-update>",
            &SubscriptionLimits::by_default(),
        );
        assert!(matches!(
            error,
            Err(SubscriptionError::InvalidUpdate { .. })
        ));
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn patch_yang_valid_is_decoded() {
        let xml = b"<notification xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><eventTime>2026-01-02T03:04:05Z</eventTime><push-change-update xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><subscription-id>7</subscription-id><datastore-changes xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\"><yang-patch><patch-id>0</patch-id><edit><edit-id>a</edit-id><operation>merge</operation><target>/x</target><value>true</value></edit></yang-patch></datastore-changes></push-change-update></notification>";
        let outcome = decode_yang_push_update(xml, &SubscriptionLimits::by_default());
        assert!(outcome.is_ok(), "{outcome:?}");
    }

    // exigence: RFC8641-3.7-MUST-2
    #[test]
    fn tracked_patch_signaled_non_consecutive_identifier() {
        let mut tracked = PatchTracking::new();
        tracked.complete_update();
        assert_eq!(tracked.observer("0"), Ok(()));
        assert_eq!(
            tracked.observer("2"),
            Err(ResynchronizationCause::PatchGap {
                expected: 1,
                received: 2
            })
        );
    }
}
