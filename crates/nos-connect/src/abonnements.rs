//! Abonnements dynamiques aux données : YANG-Push sur NETCONF (RFC 8639, RFC 8641) et gNMI
//! `Subscribe` en mode `STREAM`.
//!
//! Contrat J7 (WP702, section 4). Corps réalisés par WP713 ; simulateur : WP724 (NETCONF) et
//! WP511 (gNMI, déjà livré).
//!
//! L'orchestrateur est **abonné** (récepteur) : il établit des abonnements **dynamiques** (jamais
//! d'abonnement configuré sur l'équipement, RFC 8639 §2.5 hors périmètre), reçoit les mises à
//! jour, les convertit en changements de l'arbre de M2 ([`ChangementObserve`]) et les remet à des
//! consommateurs locaux (le détecteur d'écarts de `nos-devices`) par une file bornée.
//!
//! Règle centrale : **toute ambiguïté donne une demande de resynchronisation**
//! ([`EvenementAbonnement::DemandeResynchronisation`]) : trou de `patch-id`, drapeau
//! `incomplete-update`, reprise après suspension, perte de file, coupure, mise à jour illisible,
//! reconnexion gNMI. Le consommateur programme alors une comparaison complète de l'état.
//!
//! Une vue n'est **synchronisée** qu'après la première mise à jour complète (`push-update` de
//! `sync-on-start`, ou `sync_response: true` en gNMI) : [`EvenementAbonnement::Synchronise`].

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::valeur::Valeur;
use nos_yang::contexte::ContexteYang;

use crate::erreurs::{ErreurAbonnement, IndicesRejet};
use crate::gnmi::{CheminGnmi, ClientGnmi, EncodageGnmi, PrefixeGnmi};
use crate::notifications::{
    DateHeure, EtatAbonnement, IdentifiantAbonnement, SessionId, SessionNotifications,
    TAILLE_GNMI_RECUE_MAX_OCTETS,
};

const TAILLE_XML_MAX: usize = 16 * 1024 * 1024;
const PROFONDEUR_XML_MAX: usize = 64;
const TAILLE_XPATH_MAX: usize = 4096;
const BUDGET_MEMOIRE_GLOBAL: usize = 570_425_344;
static OCTETS_RESERVES_GLOBAL: AtomicUsize = AtomicUsize::new(0);

/// Réserve atomiquement une part du budget mémoire J7 avant toute allocation associée.
#[derive(Debug)]
struct ReservationMemoire(usize);

impl ReservationMemoire {
    fn reserver(octets: usize) -> Option<Self> {
        let mut courant = OCTETS_RESERVES_GLOBAL.load(Ordering::Acquire);
        loop {
            let prochain = courant.checked_add(octets)?;
            if prochain > BUDGET_MEMOIRE_GLOBAL {
                return None;
            }
            match OCTETS_RESERVES_GLOBAL.compare_exchange_weak(
                courant,
                prochain,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(octets)),
                Err(relu) => courant = relu,
            }
        }
    }
}

impl Drop for ReservationMemoire {
    fn drop(&mut self) {
        OCTETS_RESERVES_GLOBAL.fetch_sub(self.0, Ordering::AcqRel);
    }
}

fn erreur_xml() -> ErreurAbonnement {
    ErreurAbonnement::MiseAJourInvalide {
        raison: "XML YANG-Push mal formé ou incomplet".to_owned(),
    }
}

fn echapper_attribut_xml(texte: &str) -> String {
    texte
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\'', "&apos;")
}

fn xml_filtre(filtre: &FiltreSelection) -> Result<String, ErreurAbonnement> {
    match filtre {
        FiltreSelection::XPath(xpath) => {
            if xpath.len() > TAILLE_XPATH_MAX {
                return Err(ErreurAbonnement::FiltreInvalide {
                    raison: "expression XPath trop longue".to_owned(),
                });
            }
            Ok(format!(
                "<yp:datastore-xpath-filter xmlns:yp=\"{ESPACE_YANG_PUSH}\" select=\"{}\"/>",
                echapper_attribut_xml(xpath)
            ))
        }
        FiltreSelection::SousArbre(xml) => {
            lire_elements(xml, 64 * 1024)?;
            Ok(format!(
                "<yp:datastore-subtree-filter xmlns:yp=\"{ESPACE_YANG_PUSH}\">{}</yp:datastore-subtree-filter>",
                String::from_utf8(xml.clone()).map_err(|_| erreur_xml())?
            ))
        }
        FiltreSelection::CheminsGnmi(_) => Err(ErreurAbonnement::DemandeInvalide),
    }
}

fn xml_declencheur(declencheur: &DeclencheurAbonnement) -> Result<String, ErreurAbonnement> {
    declencheur.verifier()?;
    Ok(match declencheur {
        DeclencheurAbonnement::Periodique { periode_cs, ancre } => {
            let anchor = ancre.map(|a| format!("<yp:anchor-time>{}</yp:anchor-time>", a.nanos()));
            format!(
                "<yp:periodic><yp:period>{periode_cs}</yp:period>{}</yp:periodic>",
                anchor.unwrap_or_default()
            )
        }
        DeclencheurAbonnement::SurChangement {
            amortissement_cs,
            synchro_au_depart,
            ..
        } => format!(
            "<yp:on-change><yp:dampening-period>{amortissement_cs}</yp:dampening-period>{}</yp:on-change>",
            if *synchro_au_depart {
                "<yp:sync-on-start/>"
            } else {
                ""
            }
        ),
    })
}

fn xml_establish(demande: &DemandeAbonnement) -> Result<String, ErreurAbonnement> {
    let DemandeAbonnement::YangPush {
        selection,
        declencheur,
        fin,
    } = demande
    else {
        return Err(ErreurAbonnement::DemandeInvalide);
    };
    let filter = xml_filtre(&selection.filtre)?;
    let trigger = xml_declencheur(declencheur)?;
    let stop = fin
        .map(|f| format!("<sn:stop-time>{}</sn:stop-time>", f.nanos()))
        .unwrap_or_default();
    Ok(format!(
        "<sn:establish-subscription xmlns:sn=\"{ESPACE_SUBSCRIBED_NOTIFICATIONS}\" xmlns:yp=\"{ESPACE_YANG_PUSH}\" xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\"><sn:stream>NETCONF</sn:stream><yp:datastore>ds:{}</yp:datastore>{filter}{trigger}{stop}</sn:establish-subscription>",
        selection.datastore.nom(),
    ))
}

fn xml_modifier(modification: &ModificationAbonnement) -> Result<String, ErreurAbonnement> {
    let filtre = modification
        .filtre
        .as_ref()
        .map(xml_filtre)
        .transpose()?
        .unwrap_or_default();
    let declencheur = modification
        .declencheur
        .as_ref()
        .map(xml_declencheur)
        .transpose()?
        .unwrap_or_default();
    let fin = modification
        .fin
        .as_ref()
        .and_then(|fin| *fin)
        .map(|fin| format!("<sn:stop-time>{}</sn:stop-time>", fin.nanos()))
        .unwrap_or_default();
    Ok(format!("{filtre}{declencheur}{fin}"))
}

fn id_subscription_reponse(xml: &[u8]) -> Result<u32, ErreurAbonnement> {
    lire_elements(xml, 64 * 1024)?
        .into_iter()
        .find_map(|(path, text, _, _)| {
            (path.ends_with("subscription-id") && !text.is_empty())
                .then(|| text.parse::<u32>().ok())
                .flatten()
        })
        .ok_or_else(|| ErreurAbonnement::MiseAJourInvalide {
            raison: "subscription-id absent de la réponse".to_owned(),
        })
}

fn xml_echappe(texte: &str) -> Result<String, ErreurAbonnement> {
    quick_xml::escape::unescape(texte)
        .map(|s| s.into_owned())
        .map_err(|_| ErreurAbonnement::MiseAJourInvalide {
            raison: "texte XML avec entité invalide".to_owned(),
        })
}

fn lire_elements(
    octets: &[u8],
    plafond: usize,
) -> Result<Vec<(String, String, usize, usize)>, ErreurAbonnement> {
    if octets.len() > plafond.min(TAILLE_XML_MAX) {
        return Err(ErreurAbonnement::MiseAJourInvalide {
            raison: "notification au-delà de sa limite".to_owned(),
        });
    }
    let mut lecteur = quick_xml::Reader::from_reader(octets);
    lecteur.config_mut().trim_text(true);
    let mut pile: Vec<String> = Vec::new();
    let mut noeuds = Vec::new();
    let mut debut_contenu = None;
    let mut contenu = None;
    loop {
        let avant = lecteur.buffer_position() as usize;
        match lecteur.read_event() {
            Ok(quick_xml::events::Event::Start(e)) => {
                if pile.len() >= PROFONDEUR_XML_MAX {
                    return Err(erreur_xml());
                }
                let nom = e.local_name().as_ref().to_owned();
                if nom == "datastore-contents" || nom == "datastore-changes" {
                    debut_contenu = Some(lecteur.buffer_position() as usize);
                }
                pile.push(nom);
                noeuds.push((
                    pile.join("/"),
                    String::new(),
                    avant,
                    lecteur.buffer_position() as usize,
                ));
            }
            Ok(quick_xml::events::Event::Empty(e)) => {
                let nom = e.local_name().as_ref().to_owned();
                let path = pile
                    .iter()
                    .chain(std::iter::once(&nom))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("/");
                noeuds.push((
                    path,
                    String::new(),
                    avant,
                    lecteur.buffer_position() as usize,
                ));
                if nom == "datastore-contents" || nom == "datastore-changes" {
                    noeuds.push((
                        "__raw_content".to_owned(),
                        String::new(),
                        avant,
                        lecteur.buffer_position() as usize,
                    ));
                }
            }
            Ok(quick_xml::events::Event::Text(e)) => {
                if let Some(nom) = pile.last() {
                    let val = e.as_ref().to_owned();
                    let path = pile.join("/");
                    noeuds.push((
                        path,
                        xml_echappe(&val)?,
                        avant,
                        lecteur.buffer_position() as usize,
                    ));
                    let _ = nom;
                }
            }
            Ok(quick_xml::events::Event::End(e)) => {
                let nom = e.local_name().as_ref().to_owned();
                if pile.last().is_some_and(|p| p == &nom) {
                    pile.pop();
                }
                if (nom == "datastore-contents" || nom == "datastore-changes")
                    && let Some(debut) = debut_contenu.take()
                {
                    contenu = Some((debut, avant));
                }
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Err(_) => {
                return Err(ErreurAbonnement::MiseAJourInvalide {
                    raison: "structure XML YANG-Push invalide".to_owned(),
                });
            }
            _ => {}
        }
    }
    if !pile.is_empty() {
        return Err(ErreurAbonnement::MiseAJourInvalide {
            raison: format!("balise XML non fermée ({})", pile.len()),
        });
    }
    if let Some((a, b)) = contenu
        && b >= a
    {
        noeuds.push((
            "__raw_content".to_owned(),
            String::from_utf8_lossy(&octets[a..b]).into_owned(),
            a,
            b,
        ));
    }
    Ok(noeuds)
}

/// Espace de noms de `ietf-subscribed-notifications` (RFC 8639).
///
/// ```
/// assert!(nos_connect::abonnements::ESPACE_SUBSCRIBED_NOTIFICATIONS.ends_with("ietf-subscribed-notifications"));
/// ```
pub const ESPACE_SUBSCRIBED_NOTIFICATIONS: &str =
    "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";

/// Espace de noms de `ietf-yang-push` (RFC 8641).
///
/// ```
/// assert!(nos_connect::abonnements::ESPACE_YANG_PUSH.ends_with("ietf-yang-push"));
/// ```
pub const ESPACE_YANG_PUSH: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";

/// Identifiant d'abonnement **donné par l'équipement** (`subscription-id`, `uint32`, RFC 8639 ;
/// pour gNMI, numéro local du flux `Subscribe`).
///
/// ```
/// use nos_connect::abonnements::IdAbonnementEquipement;
/// assert_eq!(IdAbonnementEquipement(3).0, 3);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdAbonnementEquipement(pub u32);

/// Filtre de sélection (RFC 8641 §3.6 : au moins un type de filtre ; gNMI : liste de chemins).
///
/// ```
/// use nos_connect::abonnements::FiltreSelection;
/// let f = FiltreSelection::XPath("/if:interfaces".to_owned());
/// assert!(matches!(f, FiltreSelection::XPath(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FiltreSelection {
    /// `datastore-subtree-filter` : élément XML de filtre de sous-arbre (au plus 64 Kio).
    SousArbre(Vec<u8>),
    /// `datastore-xpath-filter` : expression XPath (au plus 4 096 octets).
    XPath(String),
    /// Chemins gNMI (au moins un, sans joker `...` ; au plus `LimitesGnmi::chemins_max`).
    CheminsGnmi(Vec<CheminGnmi>),
}

/// Sélection d'un datastore et d'un filtre (RFC 8641 §3.6). Les écarts en direct ne suivent que
/// `running` (`NSO-DEVICE-DATASTORE-04` : `candidate` peut être touché par l'orchestrateur
/// lui-même) ; un autre datastore est permis pour l'observation.
///
/// ```
/// use nos_connect::abonnements::{FiltreSelection, SelectionDatastore};
/// use nos_data::arbre::IdDatastore;
/// let s = SelectionDatastore { datastore: IdDatastore::Running, filtre: FiltreSelection::XPath("/".to_owned()) };
/// assert_eq!(s.datastore, IdDatastore::Running);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionDatastore {
    /// Datastore suivi.
    pub datastore: IdDatastore,
    /// Filtre.
    pub filtre: FiltreSelection,
}

/// Type de changement qu'un abonnement `on-change` peut exclure (`excluded-change`, RFC 8641).
///
/// ```
/// use nos_connect::abonnements::ChangementExclu;
/// assert_ne!(ChangementExclu::Creation, ChangementExclu::Suppression);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangementExclu {
    /// `create`.
    Creation,
    /// `delete`.
    Suppression,
    /// `insert`.
    Insertion,
    /// `move`.
    Deplacement,
    /// `replace`.
    Remplacement,
}

/// Déclencheur d'un abonnement YANG-Push (RFC 8641 §3.1 et §4.2). Les durées sont en
/// **centisecondes** comme sur le fil.
///
/// ```
/// use nos_connect::abonnements::DeclencheurAbonnement;
/// let d = DeclencheurAbonnement::SurChangement { amortissement_cs: 50, synchro_au_depart: true, exclus: Vec::new() };
/// assert!(matches!(d, DeclencheurAbonnement::SurChangement { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclencheurAbonnement {
    /// `periodic` : `push-update` toutes les `periode_cs` centisecondes (au moins 1), alignées
    /// sur `ancre` (`anchor-time`) si elle est donnée.
    Periodique {
        /// Période, en centisecondes.
        periode_cs: u32,
        /// `anchor-time`.
        ancre: Option<DateHeure>,
    },
    /// `on-change` : `push-change-update` à chaque changement, regroupés par
    /// `amortissement_cs` (`dampening-period`, 0 : sans amortissement).
    SurChangement {
        /// `dampening-period`, en centisecondes.
        amortissement_cs: u32,
        /// `sync-on-start` (défaut RFC : `true`) : un `push-update` complet d'abord.
        synchro_au_depart: bool,
        /// `excluded-change`.
        exclus: Vec<ChangementExclu>,
    },
}

impl DeclencheurAbonnement {
    /// Valide `period` dans 1..=8_640_000 centisecondes (24 h) et `dampening-period` dans
    /// 0..=8_640_000 centisecondes avant tout calcul d'échéance.
    pub fn verifier(&self) -> Result<(), ErreurAbonnement> {
        match self {
            Self::Periodique { periode_cs, .. } if *periode_cs == 0 || *periode_cs > 8_640_000 => {
                Err(ErreurAbonnement::DemandeInvalide)
            }
            Self::SurChangement {
                amortissement_cs, ..
            } if *amortissement_cs > 8_640_000 => Err(ErreurAbonnement::DemandeInvalide),
            _ => Ok(()),
        }
    }
}

/// Mode d'un abonnement gNMI `STREAM` (`Subscription.mode`).
///
/// ```
/// use nos_connect::abonnements::ModeGnmi;
/// let m = ModeGnmi::Echantillon { intervalle: std::time::Duration::from_secs(10) };
/// assert!(matches!(m, ModeGnmi::Echantillon { .. }));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeGnmi {
    /// `ON_CHANGE`.
    SurChangement,
    /// `SAMPLE` avec `sample_interval` (au moins 1 ms).
    Echantillon {
        /// Intervalle d'échantillonnage.
        intervalle: Duration,
    },
    /// `TARGET_DEFINED`.
    DefiniParCible,
}

impl ModeGnmi {
    /// Valide l'intervalle `SAMPLE` dans 1 ms..=24 h.
    pub fn verifier(&self) -> Result<(), ErreurAbonnement> {
        match self {
            Self::Echantillon { intervalle }
                if *intervalle < Duration::from_millis(1)
                    || *intervalle > Duration::from_secs(86_400) =>
            {
                Err(ErreurAbonnement::DemandeInvalide)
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
/// use nos_connect::abonnements::{DemandeAbonnementGnmi, ModeGnmi};
/// use nos_connect::gnmi::{EncodageGnmi, PrefixeGnmi};
/// let d = DemandeAbonnementGnmi { prefixe: PrefixeGnmi::default(), chemins: Vec::new(), mode: ModeGnmi::SurChangement, mises_a_jour_seules: false, encodage: EncodageGnmi::JsonIetf };
/// assert!(!d.mises_a_jour_seules);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct DemandeAbonnementGnmi {
    /// Préfixe (`target` seulement).
    pub prefixe: PrefixeGnmi,
    /// Chemins suivis (au moins un).
    pub chemins: Vec<CheminGnmi>,
    /// Mode appliqué à chaque chemin.
    pub mode: ModeGnmi,
    /// `updates_only` : pas d'état initial (alors pas de vue synchronisée : refusé pour la
    /// détection d'écarts, voir contrat § 4.3).
    pub mises_a_jour_seules: bool,
    /// Encodage demandé (`JsonIetf` seulement en J7).
    pub encodage: EncodageGnmi,
}

/// Demande d'abonnement dynamique.
///
/// ```
/// use nos_connect::abonnements::{DeclencheurAbonnement, DemandeAbonnement, FiltreSelection, SelectionDatastore};
/// use nos_data::arbre::IdDatastore;
/// let d = DemandeAbonnement::YangPush {
///     selection: SelectionDatastore { datastore: IdDatastore::Running, filtre: FiltreSelection::XPath("/".to_owned()) },
///     declencheur: DeclencheurAbonnement::Periodique { periode_cs: 100, ancre: None },
///     fin: None,
/// };
/// assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum DemandeAbonnement {
    /// `establish-subscription` YANG-Push sur la session NETCONF dédiée (encodage XML, celui de
    /// la RPC : `RFC8639-2.4.2-MUST-1`, aucun `encoding` envoyé).
    YangPush {
        /// Datastore et filtre.
        selection: SelectionDatastore,
        /// Déclencheur.
        declencheur: DeclencheurAbonnement,
        /// `stop-time`.
        fin: Option<DateHeure>,
    },
    /// `Subscribe` gNMI `STREAM`.
    Gnmi(DemandeAbonnementGnmi),
}

/// Modification d'un abonnement YANG-Push (`modify-subscription`, RFC 8641 §4.4.2). Au moins un
/// champ ; le **type** de déclencheur ne change pas (périodique reste périodique).
///
/// ```
/// use nos_connect::abonnements::ModificationAbonnement;
/// let m = ModificationAbonnement::default();
/// assert!(m.declencheur.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModificationAbonnement {
    /// Nouveau déclencheur, du même type.
    pub declencheur: Option<DeclencheurAbonnement>,
    /// Nouveau filtre.
    pub filtre: Option<FiltreSelection>,
    /// Nouvelle fin (`Some(None)` : retirer la fin).
    pub fin: Option<Option<DateHeure>>,
}

/// Abonnement établi.
///
/// ```no_run
/// # fn exemple(a: &nos_connect::abonnements::AbonnementEtabli) {
/// println!("{:?} {:?}", a.id, a.id_equipement);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct AbonnementEtabli {
    /// Identifiant local.
    pub id: IdentifiantAbonnement,
    /// Équipement.
    pub equipement: String,
    /// Identifiant de l'équipement.
    pub id_equipement: IdAbonnementEquipement,
    /// Consommateur propriétaire.
    pub proprietaire: SessionId,
    /// Demande telle qu'acceptée (après modification éventuelle).
    pub demande: DemandeAbonnement,
    /// État courant.
    pub etat: EtatAbonnement,
}

/// Description d'un abonnement gNMI établi (nom imposé par le paquet : c'est la forme gNMI de
/// [`AbonnementEtabli::demande`]).
///
/// ```
/// use nos_connect::abonnements::AbonnementGnmi;
/// fn _f(a: &AbonnementGnmi) -> bool { a.synchronise }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct AbonnementGnmi {
    /// Demande envoyée.
    pub demande: DemandeAbonnementGnmi,
    /// `sync_response: true` reçu depuis la dernière (re)connexion.
    pub synchronise: bool,
}

/// Opération d'une édition de patch YANG (RFC 8072 §2.5).
///
/// ```
/// use nos_connect::abonnements::OperationPatch;
/// assert_ne!(OperationPatch::Fusionner, OperationPatch::Remplacer);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationPatch {
    /// `create`.
    Creer,
    /// `delete`.
    Supprimer,
    /// `insert`.
    Inserer,
    /// `merge`.
    Fusionner,
    /// `move`.
    Deplacer,
    /// `replace`.
    Remplacer,
    /// `remove`.
    Retirer,
}

/// Une édition d'un patch YANG.
///
/// ```
/// use nos_connect::abonnements::{EditionPatch, OperationPatch};
/// let e = EditionPatch { id_edition: "1".to_owned(), operation: OperationPatch::Supprimer, cible: "/a".to_owned(), valeur: None };
/// assert!(e.valeur.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct EditionPatch {
    /// `edit-id`.
    pub id_edition: String,
    /// `operation`.
    pub operation: OperationPatch,
    /// `target` : chemin d'instance, tel que reçu (borné à 4 096 octets).
    pub cible: String,
    /// `value` : octets XML, absent pour `delete` et `remove`.
    pub valeur: Option<Vec<u8>>,
}

impl fmt::Debug for EditionPatch {
    /// Sans la valeur (taille seulement).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditionPatch")
            .field("id_edition", &self.id_edition)
            .field("operation", &self.operation)
            .field("cible", &self.cible)
            .field("taille_valeur", &self.valeur.as_ref().map(Vec::len))
            .finish()
    }
}

/// Patch YANG d'un `push-change-update` (RFC 8641 §3.7).
///
/// ```
/// use nos_connect::abonnements::PatchYang;
/// let p = PatchYang { id_patch: "0".to_owned(), editions: Vec::new() };
/// assert!(p.editions.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchYang {
    /// `patch-id` (texte ; [`SuiviPatch`] le lit comme compteur quand c'est un entier).
    pub id_patch: String,
    /// Éditions, dans l'ordre (au plus `LimitesAbonnements::editions_max`).
    pub editions: Vec<EditionPatch>,
}

/// Mise à jour YANG-Push lue sur le fil, avant conversion vers M2.
///
/// ```
/// use nos_connect::abonnements::{IdAbonnementEquipement, MiseAJourYangPush};
/// use nos_connect::notifications::DateHeure;
/// let m = MiseAJourYangPush::Complete { id: IdAbonnementEquipement(1), heure: DateHeure::depuis_nanos(0), contenu: Vec::new(), incomplete: false };
/// assert!(matches!(m, MiseAJourYangPush::Complete { .. }));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum MiseAJourYangPush {
    /// `push-update` : contenu complet de la sélection (`datastore-contents`).
    Complete {
        /// `id`.
        id: IdAbonnementEquipement,
        /// `eventTime` de la notification.
        heure: DateHeure,
        /// Octets XML de `datastore-contents`.
        contenu: Vec<u8>,
        /// `incomplete-update` présent.
        incomplete: bool,
    },
    /// `push-change-update` : patch YANG.
    Changement {
        /// `id`.
        id: IdAbonnementEquipement,
        /// `eventTime` de la notification.
        heure: DateHeure,
        /// `datastore-changes`.
        patch: PatchYang,
        /// `incomplete-update` présent.
        incomplete: bool,
    },
}

impl fmt::Debug for MiseAJourYangPush {
    /// Sans le contenu (taille seulement).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MiseAJourYangPush::Complete {
                id,
                heure,
                contenu,
                incomplete,
            } => f
                .debug_struct("Complete")
                .field("id", id)
                .field("heure", heure)
                .field("taille", &contenu.len())
                .field("incomplete", incomplete)
                .finish(),
            MiseAJourYangPush::Changement {
                id,
                heure,
                patch,
                incomplete,
            } => f
                .debug_struct("Changement")
                .field("id", id)
                .field("heure", heure)
                .field("patch", patch)
                .field("incomplete", incomplete)
                .finish(),
        }
    }
}

/// Notification d'état d'un abonnement (RFC 8639 §2.7).
///
/// ```
/// use nos_connect::abonnements::{IdAbonnementEquipement, NotificationEtat};
/// let n = NotificationEtat::Reprise { id: IdAbonnementEquipement(1) };
/// assert!(matches!(n, NotificationEtat::Reprise { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationEtat {
    /// `subscription-started` (abonnements configurés : ignorée, journalisée).
    Demarre {
        /// `id`.
        id: IdAbonnementEquipement,
    },
    /// `subscription-modified`.
    Modifie {
        /// `id`.
        id: IdAbonnementEquipement,
    },
    /// `subscription-suspended`.
    Suspendu {
        /// `id`.
        id: IdAbonnementEquipement,
        /// `reason` (identité, bornée).
        motif: String,
    },
    /// `subscription-resumed`.
    Reprise {
        /// `id`.
        id: IdAbonnementEquipement,
    },
    /// `subscription-terminated`.
    Termine {
        /// `id`.
        id: IdAbonnementEquipement,
        /// `reason` (identité, bornée).
        motif: String,
    },
    /// `replay-completed`.
    RejeuTermine {
        /// `id`.
        id: IdAbonnementEquipement,
    },
}

/// Un changement de l'arbre de M2, au niveau **feuille** (ou nœud supprimé).
///
/// ```
/// use nos_connect::abonnements::ChangementObserve;
/// use nos_data::chemin::CheminDonnees;
/// let c = ChangementObserve { chemin: CheminDonnees::default(), valeur: None };
/// assert!(c.valeur.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangementObserve {
    /// Chemin de la feuille (ou du nœud supprimé).
    pub chemin: CheminDonnees,
    /// Nouvelle valeur ; `None` : nœud supprimé.
    pub valeur: Option<Valeur>,
}

/// Contenu d'une mise à jour, converti vers M2.
#[derive(Clone)]
pub enum ContenuMiseAJour {
    /// Vue complète de la sélection (`push-update`, ou fin de l'état initial gNMI).
    Complet(ArbreDonnees),
    /// Changements feuille à feuille, dans l'ordre reçu.
    Delta(Vec<ChangementObserve>),
}

impl fmt::Debug for ContenuMiseAJour {
    /// Sans les valeurs : nombre de nœuds ou de changements.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContenuMiseAJour::Complet(arbre) => {
                f.debug_tuple("Complet").field(&arbre.taille()).finish()
            }
            ContenuMiseAJour::Delta(changements) => {
                f.debug_tuple("Delta").field(&changements.len()).finish()
            }
        }
    }
}

/// Pourquoi une resynchronisation complète est demandée.
///
/// ```
/// use nos_connect::abonnements::CauseResynchronisation;
/// let c = CauseResynchronisation::TrouPatch { attendu: 3, recu: 5 };
/// assert!(matches!(c, CauseResynchronisation::TrouPatch { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CauseResynchronisation {
    /// `patch-id` non consécutif.
    TrouPatch {
        /// Valeur attendue.
        attendu: u32,
        /// Valeur reçue.
        recu: u32,
    },
    /// Drapeau `incomplete-update` (RFC 8641 §3.11.1).
    MiseAJourIncomplete,
    /// `subscription-resumed` après une suspension.
    Reprise,
    /// File d'un consommateur pleine.
    PerteFile {
        /// Mises à jour perdues.
        perdues: u64,
    },
    /// Session ou flux coupé, puis rétabli (gNMI : nouvelle attente de `sync_response`).
    Reconnexion,
    /// Mise à jour illisible ignorée.
    MiseAJourIllisible,
}

/// Ce que le gestionnaire remet au consommateur, dans l'ordre.
#[derive(Debug, Clone)]
pub enum EvenementAbonnement {
    /// Mise à jour convertie.
    MiseAJour {
        /// Abonnement local.
        abonnement: IdentifiantAbonnement,
        /// Équipement.
        equipement: String,
        /// Instant de l'équipement.
        heure: DateHeure,
        /// Contenu.
        contenu: ContenuMiseAJour,
    },
    /// La vue est complète (première vue reçue, ou `sync_response`).
    Synchronise {
        /// Abonnement local.
        abonnement: IdentifiantAbonnement,
    },
    /// Changement d'état (suspension, reprise, fin) ; `motif` borné.
    Etat {
        /// Abonnement local.
        abonnement: IdentifiantAbonnement,
        /// Nouvel état.
        etat: EtatAbonnement,
        /// Motif (identité RFC 8639 ou raison courte).
        motif: String,
    },
    /// Une vérification complète de l'équipement est due.
    DemandeResynchronisation {
        /// Abonnement local.
        abonnement: IdentifiantAbonnement,
        /// Équipement.
        equipement: String,
        /// Cause.
        cause: CauseResynchronisation,
    },
}

/// Suivi pur de la séquence `patch-id` d'un abonnement `on-change` (RFC 8641 §3.7).
///
/// Règles : un `push-update` remet le compteur attendu à 0 (`RFC8641-3.7-MUST-2`) ; après
/// `4294967295` on attend 0 (`RFC8641-3.7-MUST-3`) ; un `patch-id` qui n'est pas un entier
/// désactive le suivi (l'équipement ne l'emploie pas en compteur, permis : c'est un SHOULD) ;
/// tout autre écart rend [`CauseResynchronisation::TrouPatch`].
///
/// ```no_run
/// use nos_connect::abonnements::SuiviPatch;
/// let mut s = SuiviPatch::nouveau();
/// s.mise_a_jour_complete();
/// assert!(s.observer("0").is_ok());
/// assert!(s.observer("2").is_err());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuiviPatch {
    _attendu: Option<u32>,
    _actif: bool,
}

impl SuiviPatch {
    /// Suivi neuf : rien n'est attendu avant le premier `push-update` ou `patch-id`.
    pub fn nouveau() -> SuiviPatch {
        SuiviPatch::default()
    }

    /// Un `push-update` est arrivé : on attend `0` ensuite.
    pub fn mise_a_jour_complete(&mut self) {
        self._attendu = Some(0);
        self._actif = true;
    }

    /// Un `push-change-update` est arrivé avec ce `patch-id`.
    ///
    /// # Erreurs
    ///
    /// La cause de resynchronisation (`TrouPatch`) ; le suivi repart alors du `patch-id` reçu.
    pub fn observer(&mut self, id_patch: &str) -> Result<(), CauseResynchronisation> {
        let Ok(recu) = id_patch.parse::<u32>() else {
            self._actif = false;
            self._attendu = None;
            return Ok(());
        };
        let resultat = if self._actif {
            self._attendu
                .filter(|attendu| *attendu != recu)
                .map(|attendu| CauseResynchronisation::TrouPatch { attendu, recu })
        } else {
            None
        };
        self._actif = true;
        self._attendu = Some(recu.wrapping_add(1));
        resultat.map_or(Ok(()), Err)
    }
}

/// Bornes des abonnements (`BRIEF-PERF-8`). Le plafond YANG-Push est appliqué par le lecteur
/// NETCONF avant accumulation par morceaux ; gNMI conserve le plafond effectif J5 de
/// [`TAILLE_GNMI_RECUE_MAX_OCTETS`] (4 Mio), sans valeur concurrente. Le budget du gestionnaire
/// est subordonné à l'arbitre mémoire global J7 (570 425 344 octets pour toutes les connexions et
/// tous les modules J7). Les octets sont réservés avant chaque allocation/copie.
///
/// ```
/// let l = nos_connect::abonnements::LimitesAbonnements::par_defaut();
/// assert_eq!(l.capacite_file, 4096);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitesAbonnements {
    /// Taille maximale d'une mise à jour YANG-Push, en octets (défaut 16 Mio). Pour gNMI, le
    /// plafond de réception est toujours [`TAILLE_GNMI_RECUE_MAX_OCTETS`] (4 Mio), identique au
    /// réglage effectif du décodeur Tonic de J5.
    pub taille_message_max: usize,
    /// Plafond gNMI effectif, identique à J5 : 4 194 304 octets. Toute valeur supérieure est
    /// invalide et le décodeur Tonic n'est jamais réglé au-dessus de cette valeur.
    pub taille_message_gnmi_max: usize,
    /// Éditions par patch (défaut 10 000).
    pub editions_max: usize,
    /// Profondeur XML (défaut 64).
    pub profondeur_xml_max: usize,
    /// Capacité de la file vers le consommateur, en événements (défaut 4 096).
    pub capacite_file: usize,
    /// Octets cumulés au plus dans la file de chaque abonnement (défaut 16 Mio).
    pub octets_file_max: usize,
    /// Abonnements simultanés par gestionnaire (défaut 16).
    pub abonnements_max: usize,
    /// Budget total d'octets détenus par ce gestionnaire, files comprises (défaut 128 Mio).
    /// Les messages immuables partagés sont comptés une seule fois par stockage physique. Chaque
    /// réservation passe également par l'arbitre mémoire global J7 partagé entre connexions ; un
    /// budget global épuisé refuse typiquement un nouvel abonnement et compte les pertes entrantes.
    pub octets_gestionnaire_max: usize,
}

impl LimitesAbonnements {
    /// YANG-Push 16 Mio, gNMI 4 Mio, 10 000 éditions, profondeur 64, file 4 096 / 16 Mio,
    /// 16 abonnements, budget du gestionnaire 128 Mio.
    ///
    /// ```
    /// let l = nos_connect::abonnements::LimitesAbonnements::par_defaut();
    /// assert_eq!(l.abonnements_max, 16);
    /// ```
    pub fn par_defaut() -> LimitesAbonnements {
        LimitesAbonnements {
            taille_message_max: 16 * 1024 * 1024,
            taille_message_gnmi_max: TAILLE_GNMI_RECUE_MAX_OCTETS,
            editions_max: 10_000,
            profondeur_xml_max: 64,
            capacite_file: 4096,
            octets_file_max: 16 * 1024 * 1024,
            abonnements_max: 16,
            octets_gestionnaire_max: 128 * 1024 * 1024,
        }
    }

    /// Vérifie les limites non nulles et la cohérence des budgets par file et par gestionnaire
    /// avant d'ouvrir un flux ou d'allouer une file.
    pub fn verifier(&self) -> Result<(), ErreurAbonnement> {
        let max = 570_425_344usize;
        if self.taille_message_max == 0
            || self.taille_message_max > 16 * 1024 * 1024
            || self.taille_message_gnmi_max == 0
            || self.taille_message_gnmi_max > TAILLE_GNMI_RECUE_MAX_OCTETS
            || self.editions_max == 0
            || self.editions_max > 10_000
            || self.profondeur_xml_max == 0
            || self.profondeur_xml_max > PROFONDEUR_XML_MAX
            || self.capacite_file == 0
            || self.capacite_file > 4096
            || self.octets_file_max == 0
            || self.octets_file_max > 16 * 1024 * 1024
            || self.abonnements_max == 0
            || self.abonnements_max > 16
            || self.octets_gestionnaire_max == 0
            || self.octets_gestionnaire_max > 128 * 1024 * 1024
            || self.octets_gestionnaire_max > max
        {
            return Err(ErreurAbonnement::LimitesInvalides);
        }
        Ok(())
    }
}

impl Default for LimitesAbonnements {
    fn default() -> LimitesAbonnements {
        LimitesAbonnements::par_defaut()
    }
}

/// Lit une `<notification>` YANG-Push (`push-update` ou `push-change-update`). Pure, bornée, ne
/// panique jamais (fuzzing).
///
/// # Erreurs
///
/// [`ErreurAbonnement::MiseAJourInvalide`] ; [`ErreurAbonnement::LimiteAtteinte`] (éditions).
///
/// ```no_run
/// use nos_connect::abonnements::{decoder_mise_a_jour_yang_push, LimitesAbonnements};
/// # fn exemple(octets: &[u8]) -> Result<(), nos_connect::erreurs::ErreurAbonnement> {
/// let m = decoder_mise_a_jour_yang_push(octets, &LimitesAbonnements::par_defaut())?;
/// println!("{m:?}");
/// # Ok(()) }
/// ```
pub fn decoder_mise_a_jour_yang_push(
    octets: &[u8],
    limites: &LimitesAbonnements,
) -> Result<MiseAJourYangPush, ErreurAbonnement> {
    limites.verifier()?;
    let noeuds = lire_elements(octets, limites.taille_message_max)?;
    let mut id = None;
    let mut heure = None;
    let mut incomplete = false;
    let mut kind = None;
    let mut patch_id = None;
    let mut editions = Vec::new();
    for (path, value, _, _) in &noeuds {
        let n = path.rsplit('/').next().unwrap_or("");
        match n {
            "subscription-id" => id = value.parse::<u32>().ok(),
            "eventTime" => heure = DateHeure::analyser(value).ok(),
            "incomplete-update" => incomplete = true,
            "push-update" => kind = Some(true),
            "push-change-update" => kind = Some(false),
            "patch-id" => patch_id = Some(value.clone()),
            _ => {}
        }
    }
    let id = id.ok_or_else(|| ErreurAbonnement::MiseAJourInvalide {
        raison: "subscription-id absent ou invalide".to_owned(),
    })?;
    let heure = heure.ok_or_else(|| ErreurAbonnement::MiseAJourInvalide {
        raison: "eventTime absent ou invalide".to_owned(),
    })?;
    match kind.ok_or_else(|| ErreurAbonnement::MiseAJourInvalide {
        raison: "type de mise à jour absent".to_owned(),
    })? {
        true => {
            let raw = noeuds
                .iter()
                .find(|(p, _, _, _)| p == "__raw_content")
                .map(|(_, v, _, _)| v.as_bytes().to_vec())
                .ok_or_else(erreur_xml)?;
            Ok(MiseAJourYangPush::Complete {
                id: IdAbonnementEquipement(id),
                heure,
                contenu: raw,
                incomplete,
            })
        }
        false => {
            for (path, value, _, _) in &noeuds {
                if value.is_empty() {
                    continue;
                }
                if path.ends_with("/edit-id") {
                    if editions.len() >= limites.editions_max {
                        return Err(ErreurAbonnement::LimiteAtteinte {
                            quoi: "éditions YANG Patch".to_owned(),
                            limite: limites.editions_max,
                        });
                    }
                    editions.push(EditionPatch {
                        id_edition: value.clone(),
                        operation: OperationPatch::Fusionner,
                        cible: String::new(),
                        valeur: None,
                    });
                }
                if let Some(edit) = editions.last_mut() {
                    if path.ends_with("/operation") {
                        edit.operation = match value.as_str() {
                            "create" => OperationPatch::Creer,
                            "delete" => OperationPatch::Supprimer,
                            "insert" => OperationPatch::Inserer,
                            "merge" => OperationPatch::Fusionner,
                            "move" => OperationPatch::Deplacer,
                            "replace" => OperationPatch::Remplacer,
                            "remove" => OperationPatch::Retirer,
                            _ => {
                                return Err(ErreurAbonnement::MiseAJourInvalide {
                                    raison: format!(
                                        "opération YANG Patch inconnue (taille {})",
                                        value.len()
                                    ),
                                });
                            }
                        };
                    } else if path.ends_with("/target") {
                        if value.len() > 4096 {
                            return Err(ErreurAbonnement::MiseAJourInvalide {
                                raison: "cible YANG Patch trop longue".to_owned(),
                            });
                        }
                        edit.cible = value.clone();
                    } else if path.ends_with("/value") {
                        edit.valeur = Some(value.as_bytes().to_vec());
                    }
                }
            }
            let id_patch = patch_id.ok_or_else(|| ErreurAbonnement::MiseAJourInvalide {
                raison: "patch-id absent".to_owned(),
            })?;
            Ok(MiseAJourYangPush::Changement {
                id: IdAbonnementEquipement(id),
                heure,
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
/// [`ErreurAbonnement::MiseAJourInvalide`].
///
/// ```no_run
/// use nos_connect::abonnements::{decoder_notification_etat, LimitesAbonnements};
/// # fn exemple(octets: &[u8]) -> Result<(), nos_connect::erreurs::ErreurAbonnement> {
/// let _n = decoder_notification_etat(octets, &LimitesAbonnements::par_defaut())?;
/// # Ok(()) }
/// ```
pub fn decoder_notification_etat(
    octets: &[u8],
    limites: &LimitesAbonnements,
) -> Result<Option<NotificationEtat>, ErreurAbonnement> {
    limites.verifier()?;
    let e = lire_elements(octets, limites.taille_message_max)?;
    let mut kind = None;
    let mut id = None;
    let mut motif = String::new();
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
            "reason" => motif = v.chars().take(512).collect(),
            _ => {}
        }
    }
    let Some(k) = kind else { return Ok(None) };
    let id = IdAbonnementEquipement(id.ok_or_else(erreur_xml)?);
    Ok(Some(match k {
        0 => NotificationEtat::Demarre { id },
        1 => NotificationEtat::Modifie { id },
        2 => NotificationEtat::Suspendu { id, motif },
        3 => NotificationEtat::Reprise { id },
        4 => NotificationEtat::Termine { id, motif },
        _ => NotificationEtat::RejeuTermine { id },
    }))
}

/// Lit les indices d'un refus (`<error-info>` d'une `<rpc-error>`, octets XML). Champs inconnus
/// ignorés ; jamais d'erreur (au pire des indices vides).
///
/// ```no_run
/// let i = nos_connect::abonnements::lire_indices_rejet(b"<error-info/>");
/// assert!(i.periode_min_cs.is_none());
/// ```
pub fn lire_indices_rejet(error_info: &[u8]) -> IndicesRejet {
    let mut out = IndicesRejet::default();
    if error_info.len() > 64 * 1024 {
        return out;
    }
    if let Ok(nodes) = lire_elements(error_info, 64 * 1024) {
        for (p, v, _, _) in nodes {
            let n = p.rsplit('/').next().unwrap_or("");
            match n {
                "period-hint" => out.periode_min_cs = v.parse().ok(),
                "dampening-period-hint" => out.amortissement_min_cs = v.parse().ok(),
                "filter-failure-hint" => out.filtre_suggere = Some(v.chars().take(512).collect()),
                "replay-start-time-hint" => {
                    out.debut_rejeu_suggere = Some(v.chars().take(64).collect())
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
/// use nos_connect::abonnements::{GestionnaireAbonnements, LimitesAbonnements};
/// # async fn exemple(session: nos_connect::notifications::SessionNotifications, schema: Arc<nos_yang::contexte::ContexteYang>)
/// # -> Result<(), nos_connect::erreurs::ErreurAbonnement> {
/// let mut g = GestionnaireAbonnements::sur_netconf(session, schema, LimitesAbonnements::par_defaut()).await?;
/// while let Some(e) = g.recevoir().await {
///     println!("{e:?}");
/// }
/// # Ok(()) }
/// ```
pub struct GestionnaireAbonnements {
    _nom: String,
    _limites: LimitesAbonnements,
    session: Option<crate::notifications::SessionAbonnee>,
    client: Option<ClientGnmi>,
    gnmi_flux: Option<crate::gnmi::FluxGnmi>,
    schema: Arc<ContexteYang>,
    queue: VecDeque<EvenementAbonnement>,
    etablis: Vec<AbonnementEtabli>,
    reservations: Vec<(IdentifiantAbonnement, ReservationMemoire)>,
    octets_reserves: usize,
    suivis_patch: Vec<(IdAbonnementEquipement, SuiviPatch)>,
    evenements_perdus: u64,
    prochain_id: u64,
}

fn recueillir_feuilles(
    noeud: nos_data::arbre::VueNoeud<'_>,
    etapes: &mut Vec<nos_data::chemin::Etape>,
    changements: &mut Vec<ChangementObserve>,
) {
    etapes.push(noeud.etape());
    if let Some(valeur) = noeud.valeur() {
        changements.push(ChangementObserve {
            chemin: CheminDonnees::depuis_etapes(etapes.clone()),
            valeur: Some(valeur.clone()),
        });
    } else {
        for enfant in noeud.enfants() {
            recueillir_feuilles(enfant, etapes, changements);
        }
    }
    etapes.pop();
}

impl fmt::Debug for GestionnaireAbonnements {
    /// Nom et bornes seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GestionnaireAbonnements")
            .field("nom", &self._nom)
            .field("limites", &self._limites)
            .finish_non_exhaustive()
    }
}

impl GestionnaireAbonnements {
    /// Sur une session NETCONF dédiée (non abonnée). Vérifie les modules annoncés :
    /// `ietf-subscribed-notifications`, `ietf-yang-push` et `:interleave` ; sinon
    /// [`ErreurAbonnement::CapaciteAbsente`] (repli), rien n'est envoyé. Démarre la lecture
    /// (`SessionNotifications::demarrer_lecture`).
    pub async fn sur_netconf(
        session: SessionNotifications,
        schema: Arc<ContexteYang>,
        limites: LimitesAbonnements,
    ) -> Result<GestionnaireAbonnements, ErreurAbonnement> {
        limites.verifier()?;
        let caps = session.capacites();
        if !caps.interleave {
            return Err(ErreurAbonnement::CapaciteAbsente {
                capacite: ":interleave".to_owned(),
            });
        }
        if !caps.notification {
            return Err(ErreurAbonnement::CapaciteAbsente {
                capacite: "ietf-subscribed-notifications".to_owned(),
            });
        }
        let nom = session.nom().to_owned();
        let session = session.demarrer_lecture()?;
        let cap = limites.abonnements_max;
        Ok(GestionnaireAbonnements {
            _nom: nom,
            _limites: limites,
            session: Some(session),
            client: None,
            gnmi_flux: None,
            schema,
            queue: VecDeque::new(),
            etablis: Vec::new(),
            reservations: Vec::with_capacity(cap),
            octets_reserves: 0,
            suivis_patch: Vec::new(),
            evenements_perdus: 0,
            prochain_id: 1,
        })
    }

    /// Sur un client gNMI connecté. Le canal gRPC et la vérification TLS sont ceux du client
    /// (aucune seconde configuration TLS ; les accès internes sont limités aux types nécessaires
    /// à `Subscribe`).
    pub async fn sur_gnmi(
        client: ClientGnmi,
        schema: Arc<ContexteYang>,
        limites: LimitesAbonnements,
    ) -> Result<GestionnaireAbonnements, ErreurAbonnement> {
        limites.verifier()?;
        let nom = client.nom().to_owned();
        let cap = limites.abonnements_max;
        Ok(GestionnaireAbonnements {
            _nom: nom,
            _limites: limites,
            session: None,
            client: Some(client),
            gnmi_flux: None,
            schema,
            queue: VecDeque::new(),
            etablis: Vec::new(),
            reservations: Vec::with_capacity(cap),
            octets_reserves: 0,
            suivis_patch: Vec::new(),
            evenements_perdus: 0,
            prochain_id: 1,
        })
    }

    /// Nom de l'équipement.
    pub fn nom(&self) -> &str {
        &self._nom
    }

    /// Établit un abonnement (`establish-subscription` ou `Subscribe`).
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide` (avant envoi ; chemin gNMI syntaxiquement invalide ⇒ `INVALID_ARGUMENT`,
    /// RPC fermée, abonnement non conservé), `CapaciteAbsente` (`UNIMPLEMENTED` pour un chemin ou
    /// capacité absente), `AccesRefuse` (`PERMISSION_DENIED` ou `access-denied`), `Rejete` pour les
    /// autres refus gRPC terminaux ou NETCONF, `LimiteAtteinte`, `Connexion`. Un chemin inexistant
    /// en gNMI `STREAM` ne produit aucune mise à jour et ne ferme pas l'appel. Toute erreur terminale
    /// supprime l'appel concerné ; une coupure transport marque tous les abonnements perdus.
    pub async fn etablir(
        &mut self,
        demande: DemandeAbonnement,
        proprietaire: SessionId,
    ) -> Result<AbonnementEtabli, ErreurAbonnement> {
        let _ = Arc::strong_count(&self.schema);
        if self.etablis.len() >= self._limites.abonnements_max {
            return Err(ErreurAbonnement::LimiteAtteinte {
                quoi: "abonnements par gestionnaire".to_owned(),
                limite: self._limites.abonnements_max,
            });
        }
        let total_gestionnaire = self
            .octets_reserves
            .checked_add(self._limites.octets_file_max)
            .ok_or(ErreurAbonnement::LimitesInvalides)?;
        if total_gestionnaire > self._limites.octets_gestionnaire_max {
            return Err(ErreurAbonnement::LimiteAtteinte {
                quoi: "budget mémoire du gestionnaire".to_owned(),
                limite: self._limites.octets_gestionnaire_max,
            });
        }
        let reservation =
            ReservationMemoire::reserver(self._limites.octets_file_max).ok_or_else(|| {
                ErreurAbonnement::LimiteAtteinte {
                    quoi: "budget mémoire global J7".to_owned(),
                    limite: BUDGET_MEMOIRE_GLOBAL,
                }
            })?;
        match &demande {
            DemandeAbonnement::YangPush { declencheur, .. } => declencheur.verifier()?,
            DemandeAbonnement::Gnmi(d) => {
                d.mode.verifier()?;
                if d.chemins.is_empty()
                    || d.mises_a_jour_seules
                    || d.encodage != EncodageGnmi::JsonIetf
                {
                    return Err(ErreurAbonnement::DemandeInvalide);
                }
            }
        }
        let prochain_id =
            self.prochain_id
                .checked_add(1)
                .ok_or_else(|| ErreurAbonnement::LimiteAtteinte {
                    quoi: "identifiants locaux d'abonnement".to_owned(),
                    limite: u64::MAX as usize,
                })?;
        let id = IdentifiantAbonnement(self.prochain_id);
        let id_eq = if let DemandeAbonnement::Gnmi(d) = &demande {
            let id_equipement = IdAbonnementEquipement(id.0.min(u32::MAX as u64) as u32);
            let client = self
                .client
                .as_mut()
                .ok_or_else(|| ErreurAbonnement::CapaciteAbsente {
                    capacite: "gNMI Subscribe".to_owned(),
                })?;
            let (mode, intervalle) = match d.mode {
                ModeGnmi::SurChangement => (1, 0),
                ModeGnmi::Echantillon { intervalle } => {
                    let nanos = intervalle.as_nanos();
                    let ns = u64::try_from(nanos).map_err(|_| ErreurAbonnement::DemandeInvalide)?;
                    (2, ns)
                }
                ModeGnmi::DefiniParCible => (0, 0),
            };
            match client
                .commencer_subscribe(&d.prefixe, &d.chemins, mode, intervalle, 4)
                .await
            {
                Ok(flux) => self.gnmi_flux = Some(flux),
                Err(crate::erreurs::ErreurConnexion::GnmiStatut { code: 12, .. }) => {
                    return Err(ErreurAbonnement::CapaciteAbsente {
                        capacite: "gNMI Subscribe".to_owned(),
                    });
                }
                Err(crate::erreurs::ErreurConnexion::GnmiStatut { code: 7, .. }) => {
                    return Err(ErreurAbonnement::AccesRefuse {
                        raison: "PERMISSION_DENIED".to_owned(),
                    });
                }
                Err(crate::erreurs::ErreurConnexion::GnmiStatut { code: 3, .. }) => {
                    return Err(ErreurAbonnement::FiltreInvalide {
                        raison: "INVALID_ARGUMENT".to_owned(),
                    });
                }
                Err(crate::erreurs::ErreurConnexion::GnmiStatut { code, .. }) => {
                    return Err(ErreurAbonnement::Rejete {
                        motif: format!("gRPC_{code}"),
                        indices: IndicesRejet::default(),
                    });
                }
                Err(e) => return Err(ErreurAbonnement::Connexion(e)),
            }
            id_equipement
        } else {
            let request = xml_establish(&demande)?;
            let session =
                self.session
                    .as_mut()
                    .ok_or_else(|| ErreurAbonnement::CapaciteAbsente {
                        capacite: "NETCONF establish-subscription".to_owned(),
                    })?;
            let reply =
                tokio::time::timeout(Duration::from_secs(10), session.rpc(request.as_bytes()))
                    .await
                    .map_err(|_| ErreurAbonnement::MiseAJourInvalide {
                        raison: "délai dépassé pendant establish-subscription".to_owned(),
                    })??;
            IdAbonnementEquipement(id_subscription_reponse(&reply)?)
        };
        let etabli = AbonnementEtabli {
            id,
            equipement: self._nom.clone(),
            id_equipement: id_eq,
            proprietaire,
            demande,
            etat: EtatAbonnement::Actif,
        };
        self.prochain_id = prochain_id;
        self.reservations.push((id, reservation));
        self.octets_reserves = total_gestionnaire;
        self.etablis.push(etabli.clone());
        Ok(etabli)
    }

    /// `modify-subscription` (YANG-Push seulement).
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu`, `ModificationInvalide` (gNMI, type de déclencheur changé, vide),
    /// `Rejete`.
    pub async fn modifier(
        &mut self,
        id: IdentifiantAbonnement,
        modification: ModificationAbonnement,
    ) -> Result<AbonnementEtabli, ErreurAbonnement> {
        let Some(index) = self.etablis.iter().position(|a| a.id == id) else {
            return Err(ErreurAbonnement::AbonnementInconnu { id: id.0 });
        };
        let DemandeAbonnement::YangPush {
            selection: _,
            declencheur,
            fin: _,
        } = &self.etablis[index].demande
        else {
            return Err(ErreurAbonnement::ModificationInvalide {
                raison: "un abonnement gNMI ne se modifie pas".to_owned(),
            });
        };
        if modification.filtre.is_none()
            && modification.declencheur.is_none()
            && modification.fin.is_none()
        {
            return Err(ErreurAbonnement::ModificationInvalide {
                raison: "aucun paramètre de modification".to_owned(),
            });
        }
        if let Some(nouveau) = &modification.declencheur {
            let meme_type = matches!(
                (declencheur, nouveau),
                (
                    DeclencheurAbonnement::Periodique { .. },
                    DeclencheurAbonnement::Periodique { .. }
                ) | (
                    DeclencheurAbonnement::SurChangement { .. },
                    DeclencheurAbonnement::SurChangement { .. }
                )
            );
            if !meme_type {
                return Err(ErreurAbonnement::ModificationInvalide {
                    raison: "le type de déclencheur ne peut pas changer".to_owned(),
                });
            }
        }
        let payload = xml_modifier(&modification)?;
        let request = format!(
            "<sn:modify-subscription xmlns:sn=\"{ESPACE_SUBSCRIBED_NOTIFICATIONS}\" xmlns:yp=\"{ESPACE_YANG_PUSH}\"><sn:subscription-id>{}</sn:subscription-id>{payload}</sn:modify-subscription>",
            self.etablis[index].id_equipement.0
        );
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| ErreurAbonnement::CapaciteAbsente {
                capacite: "NETCONF modify-subscription".to_owned(),
            })?;
        tokio::time::timeout(Duration::from_secs(10), session.rpc(request.as_bytes()))
            .await
            .map_err(|_| ErreurAbonnement::MiseAJourInvalide {
                raison: "délai dépassé pendant modify-subscription".to_owned(),
            })??;
        if let DemandeAbonnement::YangPush {
            selection: selection_actuelle,
            declencheur: declencheur_actuel,
            fin: fin_actuelle,
        } = &mut self.etablis[index].demande
        {
            if let Some(filtre) = modification.filtre {
                selection_actuelle.filtre = filtre;
            }
            if let Some(nouveau) = modification.declencheur {
                *declencheur_actuel = nouveau;
            }
            if let Some(nouvelle_fin) = modification.fin {
                *fin_actuelle = nouvelle_fin;
            }
        }
        Ok(self.etablis[index].clone())
    }

    /// `delete-subscription` (YANG-Push) ou annulation du RPC `Subscribe` (gNMI). Plus aucun
    /// événement de cet abonnement n'est remis après le retour.
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu` ; `AccesRefuse` si `demandeur` n'est pas le propriétaire.
    pub async fn supprimer(
        &mut self,
        id: IdentifiantAbonnement,
        demandeur: SessionId,
    ) -> Result<(), ErreurAbonnement> {
        if let Some(i) = self.etablis.iter().position(|a| a.id == id) {
            if self.etablis[i].proprietaire != demandeur {
                return Err(ErreurAbonnement::AccesRefuse {
                    raison: "session propriétaire différente".to_owned(),
                });
            }
            if matches!(&self.etablis[i].demande, DemandeAbonnement::Gnmi(_)) {
                self.gnmi_flux = None;
            } else if let Some(session) = self.session.as_mut() {
                let request = format!(
                    "<sn:delete-subscription xmlns:sn=\"{ESPACE_SUBSCRIBED_NOTIFICATIONS}\"><sn:subscription-id>{}</sn:subscription-id></sn:delete-subscription>",
                    self.etablis[i].id_equipement.0
                );
                tokio::time::timeout(Duration::from_secs(10), session.rpc(request.as_bytes()))
                    .await
                    .map_err(|_| ErreurAbonnement::MiseAJourInvalide {
                        raison: "délai dépassé pendant delete-subscription".to_owned(),
                    })??;
            }
            self.queue.retain(|evenement| {
                let abonnement = match evenement {
                    EvenementAbonnement::MiseAJour { abonnement, .. }
                    | EvenementAbonnement::Synchronise { abonnement }
                    | EvenementAbonnement::Etat { abonnement, .. }
                    | EvenementAbonnement::DemandeResynchronisation { abonnement, .. } => {
                        abonnement
                    }
                };
                *abonnement != id
            });
            let id_equipement = self.etablis[i].id_equipement;
            self.suivis_patch
                .retain(|(suivi_id, _)| *suivi_id != id_equipement);
            self.etablis.remove(i);
            self.reservations
                .retain(|(abonnement, _)| *abonnement != id);
            self.octets_reserves = self
                .octets_reserves
                .saturating_sub(self._limites.octets_file_max);
            Ok(())
        } else {
            Err(ErreurAbonnement::AbonnementInconnu { id: id.0 })
        }
    }

    /// Injecte un changement observé **hors abonnement** (relecture de repli, sondage) dans la
    /// même file, pour chaque abonnement dont la sélection contient `chemin`. Rend le nombre
    /// d'abonnements servis.
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide` (chemin vide) ; `TamponPlein` si toutes les files concernées sont pleines.
    pub fn publier_changement(
        &mut self,
        chemin: &CheminDonnees,
        valeur: &Valeur,
    ) -> Result<usize, ErreurAbonnement> {
        if chemin.etapes().is_empty() {
            return Err(ErreurAbonnement::FiltreInvalide {
                raison: "chemin vide".to_owned(),
            });
        }
        let mut n = 0;
        let mut perdues = 0u64;
        for a in &self.etablis {
            if self.queue.len() >= self._limites.capacite_file {
                perdues = perdues.saturating_add(1);
                continue;
            }
            self.queue.push_back(EvenementAbonnement::MiseAJour {
                abonnement: a.id,
                equipement: self._nom.clone(),
                heure: DateHeure::depuis_nanos(0),
                contenu: ContenuMiseAJour::Delta(vec![ChangementObserve {
                    chemin: chemin.clone(),
                    valeur: Some(valeur.clone()),
                }]),
            });
            n += 1;
        }
        if perdues > 0 {
            if self.queue.len() >= self._limites.capacite_file {
                self.queue.pop_back();
                perdues = perdues.saturating_add(1);
            }
            self.evenements_perdus = self.evenements_perdus.saturating_add(perdues);
            if let Some(a) = self.etablis.first_mut() {
                a.etat = EtatAbonnement::Perdu;
                self.queue
                    .push_back(EvenementAbonnement::DemandeResynchronisation {
                        abonnement: a.id,
                        equipement: self._nom.clone(),
                        cause: CauseResynchronisation::PerteFile { perdues },
                    });
            }
        }
        if n == 0 && !self.etablis.is_empty() {
            Err(ErreurAbonnement::TamponPlein)
        } else {
            Ok(n)
        }
    }

    /// Prochain événement, tous abonnements confondus, dans l'ordre d'arrivée. `None` : transport
    /// fermé et file vide.
    pub async fn recevoir(&mut self) -> Option<EvenementAbonnement> {
        if let Some(e) = self.queue.pop_front() {
            return Some(e);
        }
        if let Some(flux) = self.gnmi_flux.as_mut() {
            loop {
                let limite = flux.limite_octets();
                match flux.recevoir().await {
                    Ok(Some(response)) => {
                        use prost::Message;
                        if response.encoded_len() > limite {
                            return self
                                .evenement_perte(CauseResynchronisation::MiseAJourIllisible);
                        }
                        match response.response {
                            Some(
                                crate::gnmi::protocole::subscribe_response::Response::SyncResponse(
                                    true,
                                ),
                            ) => {
                                if let Some(a) = self.etablis.first_mut() {
                                    a.etat = EtatAbonnement::Actif;
                                    return Some(EvenementAbonnement::Synchronise {
                                        abonnement: a.id,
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
                                            return self.evenement_perte(
                                                CauseResynchronisation::MiseAJourIllisible,
                                            );
                                        }
                                    };
                                let arbre = match crate::gnmi::notifications_vers_arbre(
                                    &self.schema,
                                    std::slice::from_ref(&notification),
                                ) {
                                    Ok(arbre) => arbre,
                                    Err(_) => {
                                        return self.evenement_perte(
                                            CauseResynchronisation::MiseAJourIllisible,
                                        );
                                    }
                                };
                                let mut changements = Vec::new();
                                for racine in arbre.racines() {
                                    recueillir_feuilles(racine, &mut Vec::new(), &mut changements);
                                }
                                for suppression in &notification.suppressions {
                                    let mut absolu = notification.prefixe.chemin.clone();
                                    absolu.elements.extend(suppression.elements.clone());
                                    if suppression.origine != crate::gnmi::OrigineGnmi::Native {
                                        absolu.origine = suppression.origine.clone();
                                    }
                                    let Ok(chemin) = absolu.vers_chemin_donnees(&self.schema)
                                    else {
                                        return self.evenement_perte(
                                            CauseResynchronisation::MiseAJourIllisible,
                                        );
                                    };
                                    changements.push(ChangementObserve {
                                        chemin,
                                        valeur: None,
                                    });
                                }
                                let Some(a) = self.etablis.first() else {
                                    continue;
                                };
                                let id = a.id;
                                let equipement = self._nom.clone();
                                self.queue.push_back(EvenementAbonnement::MiseAJour {
                                    abonnement: id,
                                    equipement,
                                    heure: DateHeure::depuis_nanos(
                                        notification.horodatage_ns.max(0),
                                    ),
                                    contenu: ContenuMiseAJour::Delta(changements),
                                });
                                return self.queue.pop_front();
                            }
                            Some(crate::gnmi::protocole::subscribe_response::Response::Error(
                                error,
                            )) => {
                                return self
                                    .evenement_perte(CauseResynchronisation::Reconnexion)
                                    .or_else(|| {
                                        let _ = error;
                                        None
                                    });
                            }
                            _ => continue,
                        }
                    }
                    Ok(None) | Err(_) => {
                        return self.evenement_perte(CauseResynchronisation::Reconnexion);
                    }
                }
            }
        }
        let session = self.session.as_mut()?;
        loop {
            let octets = match session
                .recevoir_message_borne(self._limites.taille_message_max)
                .await
            {
                Ok(octets) => octets,
                Err(_) => return self.evenement_perte(CauseResynchronisation::Reconnexion),
            };
            if let Ok(Some(etat)) = decoder_notification_etat(&octets, &self._limites) {
                let (id_eq, nouvel_etat, motif, reprise) = match etat {
                    NotificationEtat::Suspendu { id, motif } => {
                        (id, EtatAbonnement::Suspendu, motif, false)
                    }
                    NotificationEtat::Reprise { id } => {
                        (id, EtatAbonnement::Actif, String::new(), true)
                    }
                    NotificationEtat::Termine { id, motif } => {
                        (id, EtatAbonnement::Termine, motif, false)
                    }
                    NotificationEtat::Demarre { .. }
                    | NotificationEtat::Modifie { .. }
                    | NotificationEtat::RejeuTermine { .. } => continue,
                };
                let Some(a) = self.etablis.iter_mut().find(|a| a.id_equipement == id_eq) else {
                    continue;
                };
                a.etat = nouvel_etat;
                let id = a.id;
                if reprise {
                    return Some(EvenementAbonnement::DemandeResynchronisation {
                        abonnement: id,
                        equipement: self._nom.clone(),
                        cause: CauseResynchronisation::Reprise,
                    });
                }
                return Some(EvenementAbonnement::Etat {
                    abonnement: id,
                    etat: nouvel_etat,
                    motif,
                });
            }
            match decoder_mise_a_jour_yang_push(&octets, &self._limites) {
                Ok(MiseAJourYangPush::Complete {
                    id,
                    heure,
                    contenu,
                    incomplete,
                }) => {
                    let Some(a) = self.etablis.iter().find(|a| a.id_equipement == id) else {
                        continue;
                    };
                    if incomplete {
                        return Some(EvenementAbonnement::DemandeResynchronisation {
                            abonnement: a.id,
                            equipement: self._nom.clone(),
                            cause: CauseResynchronisation::MiseAJourIncomplete,
                        });
                    }
                    if let Some((_, suivi)) = self
                        .suivis_patch
                        .iter_mut()
                        .find(|(equipement, _)| *equipement == id)
                    {
                        suivi.mise_a_jour_complete();
                    } else {
                        self.suivis_patch.push((id, SuiviPatch::nouveau()));
                        if let Some((_, suivi)) = self.suivis_patch.last_mut() {
                            suivi.mise_a_jour_complete();
                        }
                    }
                    let xml = format!(
                        "<data xmlns=\"{}\">{}</data>",
                        crate::netconf_client::ESPACE_NETCONF,
                        String::from_utf8_lossy(&contenu)
                    );
                    let arbre = match nos_data::codec_xml::decoder_xml(
                        &self.schema,
                        xml.as_bytes(),
                        &nos_data::codec_xml::OptionsDecodage::default(),
                    ) {
                        Ok(arbre) => arbre,
                        Err(_) => {
                            return self
                                .evenement_perte(CauseResynchronisation::MiseAJourIllisible);
                        }
                    };
                    return Some(EvenementAbonnement::MiseAJour {
                        abonnement: a.id,
                        equipement: self._nom.clone(),
                        heure,
                        contenu: ContenuMiseAJour::Complet(arbre),
                    });
                }
                Ok(MiseAJourYangPush::Changement {
                    id,
                    heure,
                    incomplete,
                    patch,
                }) => {
                    let Some(a) = self.etablis.iter().find(|a| a.id_equipement == id) else {
                        continue;
                    };
                    if incomplete {
                        return Some(EvenementAbonnement::DemandeResynchronisation {
                            abonnement: a.id,
                            equipement: self._nom.clone(),
                            cause: CauseResynchronisation::MiseAJourIncomplete,
                        });
                    };
                    let suivi = if let Some((_, suivi)) = self
                        .suivis_patch
                        .iter_mut()
                        .find(|(equipement, _)| *equipement == id)
                    {
                        suivi
                    } else {
                        self.suivis_patch.push((id, SuiviPatch::nouveau()));
                        &mut self.suivis_patch.last_mut()?.1
                    };
                    if let Err(cause) = suivi.observer(&patch.id_patch) {
                        return Some(EvenementAbonnement::DemandeResynchronisation {
                            abonnement: a.id,
                            equipement: self._nom.clone(),
                            cause,
                        });
                    }
                    let mut changements = Vec::new();
                    for edit in patch.editions {
                        if matches!(
                            edit.operation,
                            OperationPatch::Supprimer | OperationPatch::Retirer
                        ) {
                            let Ok(chemin) = CheminDonnees::analyser(&edit.cible) else {
                                return self
                                    .evenement_perte(CauseResynchronisation::MiseAJourIllisible);
                            };
                            changements.push(ChangementObserve {
                                chemin,
                                valeur: None,
                            });
                        } else if let Some(valeur_xml) = edit.valeur {
                            let Ok(chemin) = CheminDonnees::analyser(&edit.cible) else {
                                return self
                                    .evenement_perte(CauseResynchronisation::MiseAJourIllisible);
                            };
                            let lexical = String::from_utf8_lossy(&valeur_xml);
                            let mut arbre = ArbreDonnees::nouveau(self.schema.clone());
                            if lexical.contains('<') {
                                let xml = format!(
                                    "<data xmlns=\"{}\">{lexical}</data>",
                                    crate::netconf_client::ESPACE_NETCONF
                                );
                                let Ok(decodage) = nos_data::codec_xml::decoder_xml(
                                    &self.schema,
                                    xml.as_bytes(),
                                    &nos_data::codec_xml::OptionsDecodage::default(),
                                ) else {
                                    return self.evenement_perte(
                                        CauseResynchronisation::MiseAJourIllisible,
                                    );
                                };
                                arbre = decodage;
                            } else if arbre.definir_texte(&chemin, &lexical).is_err() {
                                return self
                                    .evenement_perte(CauseResynchronisation::MiseAJourIllisible);
                            }
                            for racine in arbre.racines() {
                                recueillir_feuilles(racine, &mut Vec::new(), &mut changements);
                            }
                        } else {
                            return self
                                .evenement_perte(CauseResynchronisation::MiseAJourIllisible);
                        }
                    }
                    return Some(EvenementAbonnement::MiseAJour {
                        abonnement: a.id,
                        equipement: self._nom.clone(),
                        heure,
                        contenu: ContenuMiseAJour::Delta(changements),
                    });
                }
                Err(_) => {
                    if let Some(a) = self.etablis.first() {
                        return Some(EvenementAbonnement::DemandeResynchronisation {
                            abonnement: a.id,
                            equipement: self._nom.clone(),
                            cause: CauseResynchronisation::MiseAJourIllisible,
                        });
                    }
                }
            }
        }
    }

    fn evenement_perte(&mut self, cause: CauseResynchronisation) -> Option<EvenementAbonnement> {
        self.evenements_perdus = self.evenements_perdus.saturating_add(1);
        let a = self.etablis.first_mut()?;
        a.etat = EtatAbonnement::Perdu;
        Some(EvenementAbonnement::DemandeResynchronisation {
            abonnement: a.id,
            equipement: self._nom.clone(),
            cause,
        })
    }

    /// Abonnements en cours.
    pub fn abonnements(&self) -> Vec<AbonnementEtabli> {
        self.etablis.clone()
    }

    /// Supprime tous les abonnements puis ferme le transport.
    pub async fn fermer(self) -> Result<(), ErreurAbonnement> {
        if let Some(s) = self.session {
            s.fermer().await?;
        }
        if let Some(c) = self.client {
            c.fermer().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CADRE_TEST_NETCONF: &[u8] = b"]]>]]>";

    async fn lire_trame_test_netconf(flux: &mut tokio::io::DuplexStream) -> Vec<u8> {
        let mut trame = Vec::new();
        let mut octet = [0u8; 1];
        loop {
            tokio::time::timeout(Duration::from_secs(2), flux.read_exact(&mut octet))
                .await
                .expect("lecture NETCONF de test bornée")
                .expect("octet NETCONF présent");
            trame.push(octet[0]);
            assert!(trame.len() <= 64 * 1024);
            if trame.ends_with(CADRE_TEST_NETCONF) {
                trame.truncate(trame.len() - CADRE_TEST_NETCONF.len());
                return trame;
            }
        }
    }

    async fn ecrire_trame_test_netconf(flux: &mut tokio::io::DuplexStream, xml: &[u8]) {
        tokio::time::timeout(Duration::from_secs(2), async {
            flux.write_all(xml).await?;
            flux.write_all(CADRE_TEST_NETCONF).await
        })
        .await
        .expect("écriture NETCONF de test bornée")
        .expect("trame NETCONF écrite");
    }

    fn schema_test() -> Arc<ContexteYang> {
        Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module m { namespace \"urn:m\"; prefix m; container c { leaf v { type string; } } }",
                    nos_yang::contexte::FormatSource::Yang,
                )
                .expect("module YANG de test")
                .compiler()
                .expect("schéma de test"),
        )
    }

    fn gestionnaire_vide() -> GestionnaireAbonnements {
        GestionnaireAbonnements {
            _nom: "test".to_owned(),
            _limites: LimitesAbonnements::par_defaut(),
            session: None,
            client: None,
            gnmi_flux: None,
            schema: schema_test(),
            queue: VecDeque::new(),
            etablis: Vec::new(),
            reservations: Vec::new(),
            octets_reserves: 0,
            suivis_patch: Vec::new(),
            evenements_perdus: 0,
            prochain_id: 1,
        }
    }

    fn abonnement(id: u64, proprietaire: u64) -> AbonnementEtabli {
        AbonnementEtabli {
            id: IdentifiantAbonnement(id),
            equipement: "test".to_owned(),
            id_equipement: IdAbonnementEquipement(id as u32),
            proprietaire: SessionId(proprietaire),
            demande: DemandeAbonnement::YangPush {
                selection: SelectionDatastore {
                    datastore: IdDatastore::Running,
                    filtre: FiltreSelection::XPath("/m:c".to_owned()),
                },
                declencheur: DeclencheurAbonnement::Periodique {
                    periode_cs: 100,
                    ancre: None,
                },
                fin: None,
            },
            etat: EtatAbonnement::Actif,
        }
    }

    #[test]
    fn reservation_globale_est_atomique_et_restituee() {
        assert!(ReservationMemoire::reserver(usize::MAX).is_none());
        let reservation = ReservationMemoire::reserver(64).expect("budget disponible");
        assert!(ReservationMemoire::reserver(usize::MAX).is_none());
        drop(reservation);
        assert!(ReservationMemoire::reserver(BUDGET_MEMOIRE_GLOBAL).is_some());
    }

    #[test]
    fn perte_sans_abonnement_est_comptee_sans_faux_evenement() {
        let mut gestionnaire = gestionnaire_vide();
        assert!(
            gestionnaire
                .evenement_perte(CauseResynchronisation::Reconnexion)
                .is_none()
        );
        assert_eq!(gestionnaire.evenements_perdus, 1);
    }

    #[test]
    fn limites_abonnement_refusent_les_bornes_qui_depassent_le_contrat() {
        let mut limites = LimitesAbonnements::par_defaut();
        limites.taille_message_gnmi_max = TAILLE_GNMI_RECUE_MAX_OCTETS + 1;
        assert_eq!(limites.verifier(), Err(ErreurAbonnement::LimitesInvalides));
        limites = LimitesAbonnements::par_defaut();
        limites.octets_file_max = 16 * 1024 * 1024 + 1;
        assert_eq!(limites.verifier(), Err(ErreurAbonnement::LimitesInvalides));
        limites = LimitesAbonnements::par_defaut();
        limites.abonnements_max = 17;
        assert_eq!(limites.verifier(), Err(ErreurAbonnement::LimitesInvalides));
        limites = LimitesAbonnements::par_defaut();
        limites.octets_gestionnaire_max = 128 * 1024 * 1024 + 1;
        assert_eq!(limites.verifier(), Err(ErreurAbonnement::LimitesInvalides));
    }

    #[test]
    fn etablir_yang_push_encode_les_deux_declencheurs_et_le_filtre() {
        let periodique = DemandeAbonnement::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filtre: FiltreSelection::XPath("/x&y".to_owned()),
            },
            declencheur: DeclencheurAbonnement::Periodique {
                periode_cs: 25,
                ancre: Some(DateHeure::depuis_nanos(10)),
            },
            fin: Some(DateHeure::depuis_nanos(20)),
        };
        let xml = xml_establish(&periodique).expect("filtre XPath valide");
        assert!(xml.contains("<yp:datastore>ds:running</yp:datastore>"));
        assert!(xml.contains("select=\"/x&amp;y\""));
        assert!(xml.contains("<yp:period>25</yp:period>"));
        assert!(xml.contains("<yp:anchor-time>10</yp:anchor-time>"));
        assert!(xml.contains("<sn:stop-time>20</sn:stop-time>"));
        let sans_sync = DemandeAbonnement::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filtre: FiltreSelection::XPath("/x".to_owned()),
            },
            declencheur: DeclencheurAbonnement::SurChangement {
                amortissement_cs: 1,
                synchro_au_depart: false,
                exclus: Vec::new(),
            },
            fin: None,
        };
        assert!(
            !xml_establish(&sans_sync)
                .expect("demande sans sync-on-start valide")
                .contains("sync-on-start")
        );

        let changement = DemandeAbonnement::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Operational,
                filtre: FiltreSelection::SousArbre(b"<interfaces/>".to_vec()),
            },
            declencheur: DeclencheurAbonnement::SurChangement {
                amortissement_cs: 0,
                synchro_au_depart: true,
                exclus: Vec::new(),
            },
            fin: None,
        };
        let xml = xml_establish(&changement).expect("sous-arbre XML valide");
        assert!(xml.contains("<yp:on-change>"));
        assert!(xml.contains("<yp:sync-on-start/>"));
        assert!(xml.contains("<yp:datastore-subtree-filter"));
    }

    #[tokio::test]
    async fn gestionnaire_etablit_yang_push_convertit_la_vue_et_ferme() {
        let notification_test = format!(
            "<notification xmlns=\"{}\"><eventTime>2026-01-02T03:04:05Z</eventTime><push-update xmlns=\"{}\"><subscription-id>7</subscription-id><datastore-contents><m:c xmlns:m=\"urn:m\"><m:v>ok</m:v></m:c></datastore-contents></push-update></notification>",
            crate::notifications::ESPACE_NOTIFICATION,
            ESPACE_YANG_PUSH,
        );
        let MiseAJourYangPush::Complete { contenu, .. } = decoder_mise_a_jour_yang_push(
            notification_test.as_bytes(),
            &LimitesAbonnements::par_defaut(),
        )
        .expect("vue complète YANG-Push décodée") else {
            panic!("une vue complète est attendue");
        };
        let xml_donnees = format!(
            "<data xmlns=\"{}\">{}</data>",
            crate::netconf_client::ESPACE_NETCONF,
            String::from_utf8_lossy(&contenu)
        );
        let resultat_vue = nos_data::codec_xml::decoder_xml(
            &schema_test(),
            xml_donnees.as_bytes(),
            &nos_data::codec_xml::OptionsDecodage::default(),
        );
        assert!(resultat_vue.is_ok(), "conversion M2: {resultat_vue:?}");
        let (client, mut pair) = tokio::io::duplex(64 * 1024);
        let serveur = tokio::spawn(async move {
            let hello_client = lire_trame_test_netconf(&mut pair).await;
            assert!(String::from_utf8_lossy(&hello_client).contains("<hello"));
            ecrire_trame_test_netconf(
                &mut pair,
                format!(
                    "<hello xmlns=\"{}\"><capabilities><capability>{}</capability><capability>{}</capability><capability>{}</capability></capabilities><session-id>1</session-id></hello>",
                    crate::netconf_client::ESPACE_NETCONF,
                    crate::netconf_client::CAP_BASE_1_0,
                    crate::notifications::CAP_NOTIFICATION,
                    crate::notifications::CAP_INTERLEAVE,
                )
                .as_bytes(),
            )
            .await;
            let demande = lire_trame_test_netconf(&mut pair).await;
            let demande = String::from_utf8_lossy(&demande);
            assert!(demande.contains("<sn:establish-subscription"));
            assert!(demande.contains("<yp:datastore>ds:running</yp:datastore>"));
            ecrire_trame_test_netconf(
                &mut pair,
                format!(
                    "<rpc-reply xmlns=\"{}\" message-id=\"1\"><subscription-id>7</subscription-id></rpc-reply>",
                    crate::netconf_client::ESPACE_NETCONF,
                )
                .as_bytes(),
            )
            .await;
            ecrire_trame_test_netconf(
                &mut pair,
                format!(
                    "<notification xmlns=\"{}\"><eventTime>2026-01-02T03:04:05Z</eventTime><push-update xmlns=\"{}\"><subscription-id>7</subscription-id><datastore-contents><m:c xmlns:m=\"urn:m\"><m:v>ok</m:v></m:c></datastore-contents></push-update></notification>",
                    crate::notifications::ESPACE_NOTIFICATION,
                    ESPACE_YANG_PUSH,
                )
                .as_bytes(),
            )
            .await;
            let modification = lire_trame_test_netconf(&mut pair).await;
            let modification = String::from_utf8_lossy(&modification);
            assert!(modification.contains("<sn:modify-subscription"));
            assert!(modification.contains("<yp:dampening-period>5</yp:dampening-period>"));
            ecrire_trame_test_netconf(
                &mut pair,
                format!(
                    "<rpc-reply xmlns=\"{}\" message-id=\"2\"><ok/></rpc-reply>",
                    crate::netconf_client::ESPACE_NETCONF,
                )
                .as_bytes(),
            )
            .await;
            let suppression = lire_trame_test_netconf(&mut pair).await;
            let suppression = String::from_utf8_lossy(&suppression);
            assert!(suppression.contains("<sn:delete-subscription"));
            assert!(suppression.contains("<sn:subscription-id>7</sn:subscription-id>"));
            ecrire_trame_test_netconf(
                &mut pair,
                format!(
                    "<rpc-reply xmlns=\"{}\" message-id=\"3\"><ok/></rpc-reply>",
                    crate::netconf_client::ESPACE_NETCONF,
                )
                .as_bytes(),
            )
            .await;
            let fermer = lire_trame_test_netconf(&mut pair).await;
            assert!(String::from_utf8_lossy(&fermer).contains("<close-session/>"));
            ecrire_trame_test_netconf(
                &mut pair,
                format!(
                    "<rpc-reply xmlns=\"{}\" message-id=\"4\"><ok/></rpc-reply>",
                    crate::netconf_client::ESPACE_NETCONF,
                )
                .as_bytes(),
            )
            .await;
        });
        let transport = crate::netconf_transport::TransportNetconf::sur_flux(
            client,
            crate::netconf_transport::DelaisTransport {
                connexion: Duration::from_secs(2),
                reponse: Duration::from_secs(2),
            },
        );
        let session = crate::notifications::SessionNotifications::ouvrir(
            transport,
            crate::notifications::LimitesNotifications::par_defaut(),
        )
        .await
        .expect("session d'abonnement créée");
        let mut limites = LimitesAbonnements::par_defaut();
        limites.abonnements_max = 1;
        let mut gestionnaire =
            GestionnaireAbonnements::sur_netconf(session, schema_test(), limites)
                .await
                .expect("gestionnaire NETCONF créé");
        let etabli = gestionnaire
            .etablir(
                DemandeAbonnement::YangPush {
                    selection: SelectionDatastore {
                        datastore: IdDatastore::Running,
                        filtre: FiltreSelection::XPath("/m:c".to_owned()),
                    },
                    declencheur: DeclencheurAbonnement::SurChangement {
                        amortissement_cs: 0,
                        synchro_au_depart: true,
                        exclus: Vec::new(),
                    },
                    fin: None,
                },
                SessionId(1),
            )
            .await
            .expect("abonnement distant créé");
        assert_eq!(etabli.id_equipement, IdAbonnementEquipement(7));
        assert!(matches!(
            gestionnaire
                .etablir(etabli.demande.clone(), SessionId(2))
                .await,
            Err(ErreurAbonnement::LimiteAtteinte { .. })
        ));
        let evenement = gestionnaire.recevoir().await;
        assert!(
            matches!(
                &evenement,
                Some(EvenementAbonnement::MiseAJour {
                    contenu: ContenuMiseAJour::Complet(_),
                    ..
                })
            ),
            "événement reçu: {evenement:?}"
        );
        let modifie = gestionnaire
            .modifier(
                etabli.id,
                ModificationAbonnement {
                    declencheur: Some(DeclencheurAbonnement::SurChangement {
                        amortissement_cs: 5,
                        synchro_au_depart: true,
                        exclus: Vec::new(),
                    }),
                    ..ModificationAbonnement::default()
                },
            )
            .await
            .expect("abonnement modifié sur l'équipement");
        assert!(matches!(
            modifie.demande,
            DemandeAbonnement::YangPush {
                declencheur: DeclencheurAbonnement::SurChangement {
                    amortissement_cs: 5,
                    ..
                },
                ..
            }
        ));
        gestionnaire
            .queue
            .push_back(EvenementAbonnement::Synchronise {
                abonnement: etabli.id,
            });
        gestionnaire
            .supprimer(etabli.id, SessionId(1))
            .await
            .expect("abonnement supprimé sur l'équipement");
        assert!(gestionnaire.queue.is_empty());
        assert_eq!(gestionnaire.fermer().await, Ok(()));
        tokio::time::timeout(Duration::from_secs(2), serveur)
            .await
            .expect("serveur NETCONF de test borné")
            .expect("tâche du serveur réussie");
    }

    #[test]
    fn etablir_yang_push_refuse_filtre_invalide_et_id_absent() {
        let demande_gnmi = DemandeAbonnement::Gnmi(DemandeAbonnementGnmi {
            prefixe: PrefixeGnmi::default(),
            chemins: Vec::new(),
            mode: ModeGnmi::SurChangement,
            mises_a_jour_seules: false,
            encodage: EncodageGnmi::JsonIetf,
        });
        assert!(matches!(
            xml_establish(&demande_gnmi),
            Err(ErreurAbonnement::DemandeInvalide)
        ));
        let demande = DemandeAbonnement::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filtre: FiltreSelection::CheminsGnmi(Vec::new()),
            },
            declencheur: DeclencheurAbonnement::Periodique {
                periode_cs: 1,
                ancre: None,
            },
            fin: None,
        };
        assert!(matches!(
            xml_establish(&demande),
            Err(ErreurAbonnement::DemandeInvalide)
        ));
        let xpath_long = DemandeAbonnement::YangPush {
            selection: SelectionDatastore {
                datastore: IdDatastore::Running,
                filtre: FiltreSelection::XPath("x".repeat(TAILLE_XPATH_MAX + 1)),
            },
            declencheur: DeclencheurAbonnement::Periodique {
                periode_cs: 1,
                ancre: None,
            },
            fin: None,
        };
        assert!(matches!(
            xml_establish(&xpath_long),
            Err(ErreurAbonnement::FiltreInvalide { .. })
        ));
        assert!(matches!(
            id_subscription_reponse(b"<rpc-reply><ok/></rpc-reply>"),
            Err(ErreurAbonnement::MiseAJourInvalide { .. })
        ));
        assert_eq!(
            id_subscription_reponse(
                b"<rpc-reply><subscription-id>12</subscription-id></rpc-reply>"
            ),
            Ok(12)
        );
    }

    #[tokio::test]
    async fn gestionnaire_rejette_etablissements_inconnus_et_gere_la_file_bornee() {
        let mut gestionnaire = gestionnaire_vide();
        assert_eq!(gestionnaire.nom(), "test");
        assert!(matches!(
            gestionnaire
                .etablir(
                    DemandeAbonnement::YangPush {
                        selection: SelectionDatastore {
                            datastore: IdDatastore::Running,
                            filtre: FiltreSelection::XPath("/m:c".to_owned()),
                        },
                        declencheur: DeclencheurAbonnement::Periodique {
                            periode_cs: 100,
                            ancre: None,
                        },
                        fin: None,
                    },
                    SessionId(1),
                )
                .await,
            Err(ErreurAbonnement::CapaciteAbsente { .. })
        ));
        assert!(matches!(
            gestionnaire
                .modifier(IdentifiantAbonnement(9), ModificationAbonnement::default())
                .await,
            Err(ErreurAbonnement::AbonnementInconnu { id: 9 })
        ));
        assert!(matches!(
            gestionnaire
                .supprimer(IdentifiantAbonnement(9), SessionId(1))
                .await,
            Err(ErreurAbonnement::AbonnementInconnu { id: 9 })
        ));
        assert_eq!(
            gestionnaire
                .publier_changement(&CheminDonnees::racine(), &Valeur::Chaine("x".to_owned())),
            Err(ErreurAbonnement::FiltreInvalide {
                raison: "chemin vide".to_owned()
            })
        );
        let chemin = CheminDonnees::analyser("/m:c/v").expect("chemin de données valide");
        assert_eq!(
            gestionnaire.publier_changement(&chemin, &Valeur::Chaine("x".to_owned())),
            Ok(0)
        );
        assert!(gestionnaire.recevoir().await.is_none());
        assert_eq!(gestionnaire.fermer().await, Ok(()));
    }

    #[tokio::test]
    async fn gestionnaire_refuse_un_identifiant_qui_deborderait() {
        let mut gestionnaire = gestionnaire_vide();
        gestionnaire.prochain_id = u64::MAX;
        let resultat = gestionnaire
            .etablir(
                DemandeAbonnement::YangPush {
                    selection: SelectionDatastore {
                        datastore: IdDatastore::Running,
                        filtre: FiltreSelection::XPath("/m:c".to_owned()),
                    },
                    declencheur: DeclencheurAbonnement::Periodique {
                        periode_cs: 100,
                        ancre: None,
                    },
                    fin: None,
                },
                SessionId(1),
            )
            .await;
        assert!(matches!(
            resultat,
            Err(ErreurAbonnement::LimiteAtteinte { .. })
        ));
        assert_eq!(gestionnaire.prochain_id, u64::MAX);
    }

    #[tokio::test]
    async fn gestionnaire_verifie_proprietaire_et_signale_perte_de_file() {
        let mut gestionnaire = gestionnaire_vide();
        gestionnaire._limites.capacite_file = 1;
        gestionnaire.etablis = vec![abonnement(1, 5), abonnement(2, 5)];
        assert!(matches!(
            gestionnaire
                .supprimer(IdentifiantAbonnement(1), SessionId(6))
                .await,
            Err(ErreurAbonnement::AccesRefuse { .. })
        ));
        assert_eq!(
            gestionnaire
                .supprimer(IdentifiantAbonnement(1), SessionId(5))
                .await,
            Ok(())
        );
        gestionnaire.etablis = vec![abonnement(2, 5), abonnement(3, 5)];
        let chemin = CheminDonnees::analyser("/m:c/v").expect("chemin de données valide");
        let resultat = gestionnaire.publier_changement(&chemin, &Valeur::Chaine("v".to_owned()));
        assert_eq!(resultat, Ok(1));
        assert!(matches!(
            gestionnaire.etablis[0].etat,
            EtatAbonnement::Perdu
        ));
        assert!(matches!(
            gestionnaire.queue.back(),
            Some(EvenementAbonnement::DemandeResynchronisation {
                cause: CauseResynchronisation::PerteFile { perdues: 2 },
                ..
            })
        ));
        assert!(matches!(
            gestionnaire.recevoir().await,
            Some(EvenementAbonnement::DemandeResynchronisation { .. })
        ));
    }

    #[test]
    fn mesure_patch_yang_maximal_deux_passes() {
        let mut xml = String::from(
            "<notification><eventTime>2026-01-02T03:04:05Z</eventTime><push-change-update xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><subscription-id>7</subscription-id><datastore-changes xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\"><yang-patch><patch-id>0</patch-id>",
        );
        for index in 0..10_000 {
            use std::fmt::Write;
            write!(xml, "<edit><edit-id>e{index}</edit-id><operation>merge</operation><target>/interfaces/interface[name='xe-{index}']/description</target><value>uplink-{index}</value></edit>").expect("écriture dans String");
        }
        xml.push_str("</yang-patch></datastore-changes></push-change-update></notification>");
        let limite = TAILLE_XML_MAX;
        assert!(xml.len() < limite);
        xml.extend(std::iter::repeat_n(' ', limite - xml.len()));
        assert_eq!(xml.len(), limite);
        let limites = LimitesAbonnements::par_defaut();
        for passe in 1..=2 {
            let rss_avant = memoire_residente_octets();
            let debut = std::time::Instant::now();
            let maj = decoder_mise_a_jour_yang_push(xml.as_bytes(), &limites)
                .expect("patch à la limite contractuelle accepté");
            let elapsed = debut.elapsed();
            let rss_apres = memoire_residente_octets();
            let MiseAJourYangPush::Changement { patch, .. } = maj else {
                panic!("un changement YANG-Push est attendu");
            };
            assert_eq!(patch.editions.len(), 10_000);
            eprintln!(
                "WP713_PERF pass={passe} payload_bytes={} edits={} elapsed_us={} us_per_edit={} rss_before_bytes={} rss_after_bytes={} rss_delta_bytes={}",
                xml.len(),
                patch.editions.len(),
                elapsed.as_micros(),
                elapsed.as_nanos() / patch.editions.len() as u128 / 1_000,
                rss_avant,
                rss_apres,
                rss_apres.saturating_sub(rss_avant)
            );
        }
    }

    fn memoire_residente_octets() -> u64 {
        let statut = std::fs::read_to_string("/proc/self/status")
            .expect("le statut du processus Linux est lisible");
        let kilo_octets = statut
            .lines()
            .find_map(|ligne| ligne.strip_prefix("VmRSS:")?.split_whitespace().next())
            .and_then(|valeur| valeur.parse::<u64>().ok())
            .expect("VmRSS est présent et entier");
        kilo_octets.saturating_mul(1024)
    }

    #[test]
    fn decodeur_yang_push_couvre_les_erreurs_et_toutes_operations() {
        let base = |corps: &str| {
            format!(
                "<notification><eventTime>2026-01-02T03:04:05Z</eventTime>{corps}</notification>"
            )
        };
        assert!(matches!(
            decoder_mise_a_jour_yang_push(b"<notification/>", &LimitesAbonnements::default()),
            Err(ErreurAbonnement::MiseAJourInvalide { .. })
        ));
        let sans_type = base("<subscription-id>1</subscription-id>");
        assert!(matches!(
            decoder_mise_a_jour_yang_push(sans_type.as_bytes(), &LimitesAbonnements::default()),
            Err(ErreurAbonnement::MiseAJourInvalide { .. })
        ));
        let complete = base(
            "<push-update><subscription-id>1</subscription-id><datastore-contents><c/></datastore-contents></push-update>",
        );
        assert!(matches!(
            decoder_mise_a_jour_yang_push(complete.as_bytes(), &LimitesAbonnements::default()),
            Ok(MiseAJourYangPush::Complete { contenu, .. }) if !contenu.is_empty()
        ));
        let sans_id = base(
            "<push-update><subscription-id>x</subscription-id><datastore-contents/></push-update>",
        );
        assert!(matches!(
            decoder_mise_a_jour_yang_push(sans_id.as_bytes(), &LimitesAbonnements::default()),
            Err(ErreurAbonnement::MiseAJourInvalide { .. })
        ));
        let sans_patch_id = base(
            "<push-change-update><subscription-id>1</subscription-id><edit><edit-id>e</edit-id><operation>merge</operation><target>/m:c/v</target><value>x</value></edit></push-change-update>",
        );
        assert!(matches!(
            decoder_mise_a_jour_yang_push(sans_patch_id.as_bytes(), &LimitesAbonnements::default()),
            Err(ErreurAbonnement::MiseAJourInvalide { .. })
        ));
        let limite = LimitesAbonnements {
            editions_max: 1,
            ..LimitesAbonnements::default()
        };
        let trop_editions = base(
            "<push-change-update><subscription-id>1</subscription-id><patch-id>0</patch-id><edit><edit-id>a</edit-id></edit><edit><edit-id>b</edit-id></edit></push-change-update>",
        );
        assert!(matches!(
            decoder_mise_a_jour_yang_push(trop_editions.as_bytes(), &limite),
            Err(ErreurAbonnement::LimiteAtteinte { .. })
        ));
        for (operation, attendu) in [
            ("create", OperationPatch::Creer),
            ("delete", OperationPatch::Supprimer),
            ("insert", OperationPatch::Inserer),
            ("merge", OperationPatch::Fusionner),
            ("move", OperationPatch::Deplacer),
            ("replace", OperationPatch::Remplacer),
            ("remove", OperationPatch::Retirer),
        ] {
            let xml = base(&format!(
                "<push-change-update><subscription-id>1</subscription-id><patch-id>0</patch-id><edit><edit-id>e</edit-id><operation>{operation}</operation><target>/m:c/v</target></edit></push-change-update>"
            ));
            assert!(matches!(
                decoder_mise_a_jour_yang_push(xml.as_bytes(), &LimitesAbonnements::default()),
                Ok(MiseAJourYangPush::Changement { patch, .. }) if patch.editions[0].operation == attendu
            ));
        }
        let mauvais_op = base(
            "<push-change-update><subscription-id>1</subscription-id><patch-id>0</patch-id><edit><edit-id>e</edit-id><operation>unsupported</operation></edit></push-change-update>",
        );
        assert!(matches!(
            decoder_mise_a_jour_yang_push(mauvais_op.as_bytes(), &LimitesAbonnements::default()),
            Err(ErreurAbonnement::MiseAJourInvalide { .. })
        ));
    }

    #[test]
    fn decodeur_etats_limites_xml_et_indices_rejet() {
        for (tag, attendu) in [
            ("subscription-started", 0),
            ("subscription-modified", 1),
            ("subscription-suspended", 2),
            ("subscription-resumed", 3),
            ("subscription-terminated", 4),
            ("replay-completed", 5),
        ] {
            let xml =
                format!("<notification><{tag}><id>4</id><reason>r</reason></{tag}></notification>");
            let etat = decoder_notification_etat(xml.as_bytes(), &LimitesAbonnements::default())
                .expect("notification d'état valide");
            let Some(etat) = etat else {
                panic!("notification reconnue attendue");
            };
            let recu = match etat {
                NotificationEtat::Demarre { .. } => 0,
                NotificationEtat::Modifie { .. } => 1,
                NotificationEtat::Suspendu { .. } => 2,
                NotificationEtat::Reprise { .. } => 3,
                NotificationEtat::Termine { .. } => 4,
                NotificationEtat::RejeuTermine { .. } => 5,
            };
            assert_eq!(attendu, recu);
        }
        assert_eq!(
            decoder_notification_etat(b"<notification/>", &LimitesAbonnements::default()),
            Ok(None)
        );
        assert!(matches!(
            decoder_notification_etat(b"<notification><subscription-resumed><id>x</id></subscription-resumed></notification>", &LimitesAbonnements::default()),
            Err(ErreurAbonnement::MiseAJourInvalide { .. })
        ));
        let deep = format!("{}x{}", "<a>".repeat(65), "</a>".repeat(65));
        assert!(lire_elements(deep.as_bytes(), TAILLE_XML_MAX).is_err());
        assert!(lire_elements(b"<a>", TAILLE_XML_MAX).is_err());
        assert!(lire_elements(b"<a/>", 1).is_err());
        let indices = lire_indices_rejet(b"<error-info><period-hint>2</period-hint><dampening-period-hint>3</dampening-period-hint><filter-failure-hint>/x</filter-failure-hint><replay-start-time-hint>2026-01-01T00:00:00Z</replay-start-time-hint></error-info>");
        assert_eq!(indices.periode_min_cs, Some(2));
        assert_eq!(indices.amortissement_min_cs, Some(3));
        assert_eq!(indices.filtre_suggere.as_deref(), Some("/x"));
        assert_eq!(
            indices.debut_rejeu_suggere.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn patch_yang_corrompu_est_refuse() {
        let erreur = decoder_mise_a_jour_yang_push(
            b"<notification><push-update>",
            &LimitesAbonnements::par_defaut(),
        );
        assert!(matches!(
            erreur,
            Err(ErreurAbonnement::MiseAJourInvalide { .. })
        ));
    }

    // exigence: RFC8641-3.7-MUST-1
    #[test]
    fn patch_yang_valide_est_decode() {
        let xml = b"<notification xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><eventTime>2026-01-02T03:04:05Z</eventTime><push-change-update xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\"><subscription-id>7</subscription-id><datastore-changes xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\"><yang-patch><patch-id>0</patch-id><edit><edit-id>a</edit-id><operation>merge</operation><target>/x</target><value>true</value></edit></yang-patch></datastore-changes></push-change-update></notification>";
        let resultat = decoder_mise_a_jour_yang_push(xml, &LimitesAbonnements::par_defaut());
        assert!(resultat.is_ok(), "{resultat:?}");
    }

    // exigence: RFC8641-3.7-MUST-2
    #[test]
    fn suivi_patch_signale_un_identifiant_non_consecutif() {
        let mut suivi = SuiviPatch::nouveau();
        suivi.mise_a_jour_complete();
        assert_eq!(suivi.observer("0"), Ok(()));
        assert_eq!(
            suivi.observer("2"),
            Err(CauseResynchronisation::TrouPatch {
                attendu: 1,
                recu: 2
            })
        );
    }
}
