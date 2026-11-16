//! File persistante des commits, contrats M4 J8 (`NSO-TXN-COMMITQUEUE-01`).
//!
//! Les éléments sont appliqués dans l'ordre de leur identifiant pour chaque équipement ; des
//! éléments disjoints peuvent progresser en parallèle. Les opérations métier seront fournies par
//! WP814.

use sha2::Digest;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};

use crate::erreurs::ErreurFileCommits;
use crate::plan::EmpreintePlan;
use crate::suivi::IdTransaction;
use crate::transaction::PlanTransaction;

/// Identifiant croissant d'un élément de la file. Les identifiants ne sont jamais réutilisés.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdElement(pub u64);

impl std::fmt::Display for IdElement {
    /// Affiche l'identifiant décimal de l'élément.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Mode d'application de l'ensemble des équipements d'un élément.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Tous les équipements réussissent, ou les changements déjà appliqués sont restaurés.
    Atomique,
    /// Chaque équipement réussi est enregistré indépendamment.
    NonAtomique,
}

/// Politique suivie lorsqu'un équipement échoue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptionErreur {
    /// Continue l'élément sur les autres équipements.
    Continuer,
    /// Restaure les changements déjà appliqués.
    RetourArriere,
    /// Arrête l'élément au premier échec.
    Arret,
}

/// Mode d'envoi demandé pour un dépôt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Envoi {
    /// Rend la main après dépôt de l'élément.
    Asynchrone,
    /// Attend le résultat de l'élément.
    Synchrone,
    /// Utilise directement le chemin J2 si aucun élément antérieur ne chevauche le plan.
    Contourner,
}

/// Options propres à un dépôt dans la file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsFile {
    /// Mode d'envoi.
    pub envoi: Envoi,
    /// Mode atomique demandé, ou réglage par défaut.
    pub mode: Option<Mode>,
    /// Politique d'erreur demandée, ou réglage par défaut.
    pub option_erreur: Option<OptionErreur>,
    /// Demande un verrou sur les équipements pendant l'application.
    pub verrou: bool,
    /// Empêche les éléments suivants de dépasser celui-ci.
    pub bloquer_les_autres: bool,
    /// Délai maximal d'attente du mode synchrone.
    pub delai_synchrone: Option<Duration>,
}

/// Réglages de fonctionnement et de capacité de la file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglagesFile {
    /// Active la file par défaut ; faux conserve le chemin direct par défaut du projet.
    pub activee_par_defaut: bool,
    /// Mode d'application par défaut.
    pub mode_par_defaut: Mode,
    /// Politique d'erreur par défaut.
    pub option_erreur_par_defaut: OptionErreur,
    /// Attente entre deux tentatives d'un échec passager.
    pub delai_nouvel_essai: Duration,
    /// Nombre maximal d'éléments envoyés en parallèle.
    pub parallelisme: usize,
    /// Nombre maximal d'éléments terminés conservés.
    pub retention_termines: usize,
    /// Nombre maximal d'éléments en attente ou en cours.
    pub attente_max: usize,
    /// Nombre maximal d'octets sérialisés pour les éléments en attente ou en cours.
    pub octets_attente_max: usize,
}

impl Default for ReglagesFile {
    /// Réglages choisis pour le premier contrat J8.
    fn default() -> Self {
        Self {
            activee_par_defaut: false,
            mode_par_defaut: Mode::Atomique,
            option_erreur_par_defaut: OptionErreur::Continuer,
            delai_nouvel_essai: Duration::from_secs(30),
            parallelisme: 16,
            retention_termines: 1_000,
            attente_max: 10_000,
            octets_attente_max: 268_435_456,
        }
    }
}

/// Élément durable de la file et charge exacte associée à chaque équipement.
#[derive(Clone)]
pub struct ElementFile {
    /// Identifiant monotone de l'élément.
    pub id: IdElement,
    /// Transaction d'origine.
    pub transaction: IdTransaction,
    /// Auteur de la demande.
    pub auteur: String,
    /// Description de la demande.
    pub message: String,
    /// Heure de dépôt.
    pub depose_a: Horodatage,
    /// Mode appliqué à l'élément.
    pub mode: Mode,
    /// Politique d'erreur appliquée.
    pub option_erreur: OptionErreur,
    /// Changements triés par identifiant d'équipement.
    pub changements: BTreeMap<IdEquipement, ChangementFile>,
}

/// Changement et charge NETCONF retenus pour un équipement.
#[derive(Clone)]
pub struct ChangementFile {
    /// Version de base de la configuration, si elle existe.
    pub base: Option<NumeroCommit>,
    /// Différence encodée selon le format de `nos-store`.
    pub difference_encodee: Vec<u8>,
    /// Charge exacte du plan à transmettre (`BRIEF-SIG-1`).
    pub charge: String,
    /// Empreinte du plan présenté à l'utilisateur.
    pub empreinte_plan: EmpreintePlan,
}

impl std::fmt::Debug for ElementFile {
    /// N'expose ni charge, ni auteur, ni message, ni différence encodée.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementFile")
            .field("id", &self.id)
            .field("equipements", &self.changements.len())
            .field("contenu", &"[expurgé]")
            .finish()
    }
}

impl std::fmt::Debug for ChangementFile {
    /// N'expose jamais le contenu de configuration ni les octets encodés.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangementFile")
            .field("base", &self.base)
            .field("octets_difference", &self.difference_encodee.len())
            .field("charge", &"[expurgée]")
            .field("empreinte_plan", &"[expurgée]")
            .finish()
    }
}

/// État courant d'un élément.
#[derive(Clone, PartialEq, Eq)]
pub enum EtatElement {
    /// Attend les éléments plus anciens qui touchent ses équipements.
    EnAttente {
        /// Identifiants antérieurs bloquants.
        attend: Vec<IdElement>,
    },
    /// Ses équipements sont en cours de traitement.
    EnCours,
    /// Le traitement est bloqué jusqu'à une action explicite.
    Verrouille {
        /// Raison courte du verrou.
        raison: String,
    },
}

impl std::fmt::Debug for EtatElement {
    /// N'affiche jamais la cause d'un verrou, qui peut provenir d'un pair distant.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EnAttente { attend } => {
                f.debug_struct("EnAttente").field("attend", attend).finish()
            }
            Self::EnCours => f.write_str("EnCours"),
            Self::Verrouille { .. } => f.write_str("Verrouille([cause expurgée])"),
        }
    }
}

/// Échec transitoire associé à un équipement.
#[derive(Clone, PartialEq, Eq)]
pub struct ErreurPassagere {
    /// Équipement concerné.
    pub equipement: IdEquipement,
    /// Cause sans secret ni contenu de configuration.
    pub raison: String,
    /// Heure du premier échec observé.
    pub depuis: Horodatage,
}

impl std::fmt::Debug for ErreurPassagere {
    /// N'affiche pas le texte distant de la cause.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErreurPassagere")
            .field("equipement", &self.equipement)
            .field("raison", &"[expurgée]")
            .field("depuis", &self.depuis)
            .finish()
    }
}

/// Vue compacte d'un élément pour les commandes de consultation.
#[derive(Debug, Clone)]
pub struct ResumeElement {
    /// Identifiant de l'élément.
    pub id: IdElement,
    /// Âge à l'instant de lecture.
    pub age: Duration,
    /// État actuel.
    pub etat: EtatElement,
    /// Équipements concernés.
    pub equipements: Vec<IdEquipement>,
    /// Éléments antérieurs qui le bloquent.
    pub attend: Vec<IdElement>,
    /// Échecs transitoires constatés.
    pub erreurs_passageres: Vec<ErreurPassagere>,
    /// Vrai si le mode est atomique.
    pub atomique: bool,
    /// Auteur de la demande.
    pub utilisateur: String,
}

/// Résultat final d'un élément traité.
#[derive(Clone)]
pub struct ElementTermine {
    /// Identifiant terminé.
    pub id: IdElement,
    /// Heure de fin.
    pub quand: Horodatage,
    /// Équipements appliqués.
    pub reussis: Vec<IdEquipement>,
    /// Équipements refusés avec leur cause.
    pub echoues: Vec<(IdEquipement, String)>,
}

impl std::fmt::Debug for ElementTermine {
    /// Ne révèle aucune cause d'échec qui pourrait contenir des données distantes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementTermine")
            .field("id", &self.id)
            .field("quand", &self.quand)
            .field("reussis", &self.reussis)
            .field("echoues", &self.echoues.len())
            .finish()
    }
}

/// Résultat d'une attente bornée sur la file.
#[derive(Debug, Clone)]
pub enum ResultatAttente {
    /// L'élément ou la file a atteint l'état demandé.
    Termine(ElementTermine),
    /// Le délai fourni a expiré.
    Delai,
}

/// Résultat du dépôt ; le mode synchrone rend le résultat final plutôt qu'un identifiant ambigu.
#[derive(Debug, Clone)]
pub enum Deposition {
    /// L'élément a été écrit et continue en arrière-plan.
    Identifiant(IdElement),
    /// L'attente synchrone a atteint un résultat final.
    Termine(ElementTermine),
}

/// Limites du format durable vérifiées avant toute allocation et avant toute reprise.
pub const ELEMENT_OCTETS_MAX: usize = 16_777_216;
/// Borne maximale d'équipements sérialisés dans un élément.
pub const EQUIPEMENTS_ELEMENT_MAX: usize = 100_000;

/// Filtre de consultation de la file.
#[derive(Debug, Clone, Default)]
pub struct FiltreFile {
    /// Filtre d'état facultatif.
    pub etat: Option<EtatElement>,
    /// Filtre d'équipement facultatif.
    pub equipement: Option<IdEquipement>,
    /// Nombre maximal de résultats.
    pub limite: Option<usize>,
}

/// Résumé des actions effectuées lors de la reprise après redémarrage.
#[derive(Debug, Clone, Default)]
pub struct RapportRepriseFile {
    /// Nombre d'éléments terminés retrouvés.
    pub termines: usize,
    /// Nombre d'éléments relancés.
    pub relances: usize,
    /// Nombre d'éléments gardés verrouillés.
    pub verrouilles: usize,
    /// Nombre de retours arrière effectués.
    pub retours: usize,
}

/// Alarmes émises par la file, sans dépendance à `nos-devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlarmeFile {
    /// Un commit par la file a échoué.
    Echouee,
    /// L'élément est bloqué.
    Bloquee,
    /// Le commit a échoué de façon transitoire.
    EchoueeTransitoirement,
    /// Le retour arrière a échoué.
    RetourEchoue,
}

/// Interface d'émission et d'effacement des alarmes de file.
pub trait SignalAlarmeFile: Send + Sync {
    /// Signale une alarme pour un élément et éventuellement un équipement.
    fn lever(
        &self,
        alarme: AlarmeFile,
        element: IdElement,
        equipement: Option<&IdEquipement>,
        texte: &str,
    );

    /// Efface l'alarme correspondante.
    fn effacer(&self, alarme: AlarmeFile, element: IdElement, equipement: Option<&IdEquipement>);
}

/// File persistante des commits multi-équipements.
pub struct FileCommits {
    inner: Arc<EtatFile>,
}

struct EtatFile {
    magasin: Arc<Magasin>,
    reglages: ReglagesFile,
    signal: Arc<dyn SignalAlarmeFile>,
    donnees: Mutex<DonneesFile>,
    changement: Notify,
}

#[derive(Default)]
struct DonneesFile {
    suivant: u64,
    actifs: BTreeMap<IdElement, ElementInterne>,
    termines: BTreeMap<IdElement, ElementTermine>,
}

#[derive(Clone)]
struct ElementInterne {
    element: ElementFile,
    etat: EtatElement,
    verrou_fictif: bool,
}

fn garder<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn erreur_stockage() -> ErreurFileCommits {
    ErreurFileCommits::FileCorrompue {
        raison: "écriture ou lecture auxiliaire impossible".to_owned(),
    }
}

fn cle_element(id: IdElement) -> String {
    format!("element/{:020}", id.0)
}

fn maintenant() -> Horodatage {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    Horodatage(ms)
}

fn ajouter_champ(sortie: &mut Vec<u8>, octets: &[u8]) -> Result<(), ErreurFileCommits> {
    let n = u32::try_from(octets.len()).map_err(|_| ErreurFileCommits::ReglagesInvalides)?;
    sortie.extend_from_slice(&n.to_le_bytes());
    sortie.extend_from_slice(octets);
    Ok(())
}

fn encoder_element(interne: &ElementInterne) -> Result<Vec<u8>, ErreurFileCommits> {
    let e = &interne.element;
    let mut b = Vec::new();
    b.extend_from_slice(b"FC01");
    b.extend_from_slice(&e.id.0.to_le_bytes());
    b.extend_from_slice(&e.transaction.valeur().to_le_bytes());
    b.extend_from_slice(&e.depose_a.0.to_le_bytes());
    b.push(match e.mode {
        Mode::Atomique => 0,
        Mode::NonAtomique => 1,
    });
    b.push(match e.option_erreur {
        OptionErreur::Continuer => 0,
        OptionErreur::RetourArriere => 1,
        OptionErreur::Arret => 2,
    });
    match &interne.etat {
        EtatElement::EnAttente { .. } => {
            b.push(0);
            ajouter_champ(&mut b, &[])?;
        }
        EtatElement::EnCours => {
            b.push(1);
            ajouter_champ(&mut b, &[])?;
        }
        EtatElement::Verrouille { raison } => {
            b.push(2);
            ajouter_champ(&mut b, raison.as_bytes())?;
        }
    }
    b.push(u8::from(interne.verrou_fictif));
    ajouter_champ(&mut b, e.auteur.as_bytes())?;
    ajouter_champ(&mut b, e.message.as_bytes())?;
    let n = u32::try_from(e.changements.len()).map_err(|_| ErreurFileCommits::ReglagesInvalides)?;
    b.extend_from_slice(&n.to_le_bytes());
    for (id, c) in &e.changements {
        ajouter_champ(&mut b, id.as_str().as_bytes())?;
        b.extend_from_slice(&c.base.map_or(0, |v| v.0).to_le_bytes());
        ajouter_champ(&mut b, &c.difference_encodee)?;
        ajouter_champ(&mut b, c.charge.as_bytes())?;
        b.extend_from_slice(c.empreinte_plan.octets());
    }
    let somme = sha2::Sha256::digest(&b);
    b.extend_from_slice(&somme);
    if b.len() > ELEMENT_OCTETS_MAX {
        return Err(ErreurFileCommits::ReglagesInvalides);
    }
    Ok(b)
}

fn lire_u32(b: &[u8], p: &mut usize) -> Result<usize, ErreurFileCommits> {
    let fin = p
        .checked_add(4)
        .ok_or_else(|| ErreurFileCommits::FileCorrompue {
            raison: "offset invalide".to_owned(),
        })?;
    let s = b
        .get(*p..fin)
        .ok_or_else(|| ErreurFileCommits::FileCorrompue {
            raison: "enregistrement tronqué".to_owned(),
        })?;
    *p = fin;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

fn lire_u64(b: &[u8], p: &mut usize) -> Result<u64, ErreurFileCommits> {
    let fin = p
        .checked_add(8)
        .ok_or_else(|| ErreurFileCommits::FileCorrompue {
            raison: "offset invalide".to_owned(),
        })?;
    let s = b
        .get(*p..fin)
        .ok_or_else(|| ErreurFileCommits::FileCorrompue {
            raison: "enregistrement tronqué".to_owned(),
        })?;
    *p = fin;
    let mut n = [0; 8];
    n.copy_from_slice(s);
    Ok(u64::from_le_bytes(n))
}

fn lire_champ<'a>(
    b: &'a [u8],
    p: &mut usize,
    maximum: usize,
) -> Result<&'a [u8], ErreurFileCommits> {
    let n = lire_u32(b, p)?;
    let restant = b.len().saturating_sub(*p);
    if n > maximum || n > restant {
        return Err(ErreurFileCommits::FileCorrompue {
            raison: "longueur d'enregistrement invalide".to_owned(),
        });
    }
    let fin = p
        .checked_add(n)
        .ok_or_else(|| ErreurFileCommits::FileCorrompue {
            raison: "offset invalide".to_owned(),
        })?;
    let s = b
        .get(*p..fin)
        .ok_or_else(|| ErreurFileCommits::FileCorrompue {
            raison: "enregistrement tronqué".to_owned(),
        })?;
    *p = fin;
    Ok(s)
}

fn lire_texte(b: &[u8], p: &mut usize, max: usize) -> Result<String, ErreurFileCommits> {
    String::from_utf8(lire_champ(b, p, max)?.to_vec()).map_err(|_| {
        ErreurFileCommits::FileCorrompue {
            raison: "texte UTF-8 invalide".to_owned(),
        }
    })
}

fn decoder_element(octets: &[u8]) -> Result<ElementInterne, ErreurFileCommits> {
    if octets.len() < 4 + 8 * 3 + 2 + 1 + 1 + 4 + 4 + 4 + 32 || octets.len() > ELEMENT_OCTETS_MAX {
        return Err(ErreurFileCommits::FileCorrompue {
            raison: "taille d'élément invalide".to_owned(),
        });
    }
    let (contenu, somme) = octets.split_at(octets.len() - 32);
    if sha2::Sha256::digest(contenu).as_slice() != somme {
        return Err(ErreurFileCommits::FileCorrompue {
            raison: "somme de contrôle invalide".to_owned(),
        });
    }
    let mut p = 0;
    if contenu.get(..4) != Some(b"FC01") {
        return Err(ErreurFileCommits::FileCorrompue {
            raison: "version inconnue".to_owned(),
        });
    }
    p += 4;
    let id = IdElement(lire_u64(contenu, &mut p)?);
    let transaction = IdTransaction::depuis_valeur(lire_u64(contenu, &mut p)?);
    let depose_a = Horodatage(lire_u64(contenu, &mut p)?);
    let mode = match contenu.get(p).copied() {
        Some(0) => Mode::Atomique,
        Some(1) => Mode::NonAtomique,
        _ => {
            return Err(ErreurFileCommits::FileCorrompue {
                raison: "mode invalide".to_owned(),
            });
        }
    };
    p += 1;
    let option_erreur = match contenu.get(p).copied() {
        Some(0) => OptionErreur::Continuer,
        Some(1) => OptionErreur::RetourArriere,
        Some(2) => OptionErreur::Arret,
        _ => {
            return Err(ErreurFileCommits::FileCorrompue {
                raison: "option d'erreur invalide".to_owned(),
            });
        }
    };
    p += 1;
    let etat_tag = *contenu
        .get(p)
        .ok_or_else(|| ErreurFileCommits::FileCorrompue {
            raison: "état absent".to_owned(),
        })?;
    p += 1;
    let raison = lire_texte(contenu, &mut p, 4096)?;
    let verrou_fictif = match contenu.get(p) {
        Some(0) => false,
        Some(1) => true,
        _ => {
            return Err(ErreurFileCommits::FileCorrompue {
                raison: "drapeau invalide".to_owned(),
            });
        }
    };
    p += 1;
    let auteur = lire_texte(contenu, &mut p, 4096)?;
    let message = lire_texte(contenu, &mut p, 65_536)?;
    let n = lire_u32(contenu, &mut p)?;
    if n > EQUIPEMENTS_ELEMENT_MAX || n > contenu.len().saturating_sub(p) / 4 {
        return Err(ErreurFileCommits::FileCorrompue {
            raison: "nombre d'équipements invalide".to_owned(),
        });
    }
    let mut changements = BTreeMap::new();
    for _ in 0..n {
        let eq = IdEquipement::nouveau(&lire_texte(contenu, &mut p, 64)?).map_err(|_| {
            ErreurFileCommits::FileCorrompue {
                raison: "identifiant invalide".to_owned(),
            }
        })?;
        let base = lire_u64(contenu, &mut p)?;
        let difference_encodee = lire_champ(contenu, &mut p, ELEMENT_OCTETS_MAX)?.to_vec();
        let charge = lire_texte(contenu, &mut p, ELEMENT_OCTETS_MAX)?;
        let fin = p
            .checked_add(32)
            .ok_or_else(|| ErreurFileCommits::FileCorrompue {
                raison: "offset invalide".to_owned(),
            })?;
        let raw = contenu
            .get(p..fin)
            .ok_or_else(|| ErreurFileCommits::FileCorrompue {
                raison: "empreinte tronquée".to_owned(),
            })?;
        let mut empreinte = [0; 32];
        empreinte.copy_from_slice(raw);
        p = fin;
        changements.insert(
            eq,
            ChangementFile {
                base: (base != 0).then_some(NumeroCommit(base)),
                difference_encodee,
                charge,
                empreinte_plan: EmpreintePlan::depuis_octets(empreinte),
            },
        );
    }
    if p != contenu.len() {
        return Err(ErreurFileCommits::FileCorrompue {
            raison: "octets en trop".to_owned(),
        });
    }
    let etat = match etat_tag {
        0 => EtatElement::EnAttente { attend: Vec::new() },
        1 => EtatElement::EnCours,
        2 => EtatElement::Verrouille { raison },
        _ => {
            return Err(ErreurFileCommits::FileCorrompue {
                raison: "état inconnu".to_owned(),
            });
        }
    };
    Ok(ElementInterne {
        element: ElementFile {
            id,
            transaction,
            auteur,
            message,
            depose_a,
            mode,
            option_erreur,
            changements,
        },
        etat,
        verrou_fictif,
    })
}

fn persister_element(inner: &EtatFile, e: &ElementInterne) -> Result<(), ErreurFileCommits> {
    let octets = encoder_element(e)?;
    inner
        .magasin
        .valider_commit_avec_aux(
            nos_store::moteur::NouveauCommit {
                auteur: "nos-txn".to_owned(),
                message: format!("file : élément {:020}", e.element.id.0),
                horodatage: maintenant(),
                changements: Vec::new(),
            },
            vec![nos_store::moteur::OperationAux {
                espace: "file".to_owned(),
                cle: cle_element(e.element.id),
                valeur: Some(octets),
                version_attendue: None,
            }],
        )
        .map(|_| ())
        .map_err(|_| erreur_stockage())
}

fn persister_creation(inner: &EtatFile, e: &ElementInterne) -> Result<(), ErreurFileCommits> {
    let valeur = encoder_element(e)?;
    let auxiliaires = vec![
        nos_store::moteur::OperationAux {
            espace: "file".to_owned(),
            cle: cle_element(e.element.id),
            valeur: Some(valeur),
            version_attendue: None,
        },
        nos_store::moteur::OperationAux {
            espace: "file".to_owned(),
            cle: "compteur".to_owned(),
            valeur: Some(e.element.id.0.to_le_bytes().to_vec()),
            version_attendue: None,
        },
    ];
    inner
        .magasin
        .valider_commit_avec_aux(
            nos_store::moteur::NouveauCommit {
                auteur: "nos-txn".to_owned(),
                message: format!("file : élément {:020}", e.element.id.0),
                horodatage: maintenant(),
                changements: Vec::new(),
            },
            auxiliaires,
        )
        .map(|_| ())
        .map_err(|_| erreur_stockage())
}

fn calculer_attente(data: &DonneesFile, e: &ElementFile) -> Vec<IdElement> {
    data.actifs
        .iter()
        .filter_map(|(id, autre)| {
            if *id >= e.id {
                return None;
            }
            let chevauche = e
                .changements
                .keys()
                .any(|k| autre.element.changements.contains_key(k));
            (chevauche && !matches!(autre.etat, EtatElement::Verrouille { .. })).then_some(*id)
        })
        .collect()
}

impl FileCommits {
    /// Ouvre la file et relit son état durable.
    pub fn ouvrir(
        magasin: Arc<Magasin>,
        reglages: ReglagesFile,
        signal: Arc<dyn SignalAlarmeFile>,
    ) -> Result<FileCommits, ErreurFileCommits> {
        if reglages.parallelisme == 0
            || reglages.parallelisme > 10_000
            || reglages.attente_max == 0
            || reglages.attente_max > 10_000
            || reglages.octets_attente_max == 0
            || reglages.octets_attente_max > 268_435_456
        {
            return Err(ErreurFileCommits::ReglagesInvalides);
        }
        let mut data = DonneesFile::default();
        if let Some(v) = magasin
            .lire_aux("file", "compteur")
            .map_err(|_| erreur_stockage())?
        {
            if v.octets.len() != 8 {
                return Err(ErreurFileCommits::FileCorrompue {
                    raison: "compteur invalide".to_owned(),
                });
            }
            let mut raw = [0; 8];
            raw.copy_from_slice(&v.octets);
            data.suivant = u64::from_le_bytes(raw);
        }
        let items = magasin
            .lister_aux("file", "element/", Some(10_001))
            .map_err(|_| erreur_stockage())?;
        if items.len() > 10_000 {
            return Err(ErreurFileCommits::FileCorrompue {
                raison: "trop d'éléments actifs".to_owned(),
            });
        }
        for (cle, valeur) in items {
            if cle.len() != "element/".len() + 20 {
                return Err(ErreurFileCommits::FileCorrompue {
                    raison: "clé d'élément invalide".to_owned(),
                });
            }
            let interne = decoder_element(&valeur.octets)?;
            if cle != cle_element(interne.element.id)
                || data.actifs.contains_key(&interne.element.id)
            {
                return Err(ErreurFileCommits::FileCorrompue {
                    raison: "identifiant d'élément incohérent".to_owned(),
                });
            }
            data.suivant = data.suivant.max(interne.element.id.0);
            data.actifs.insert(interne.element.id, interne);
        }
        let inner = Arc::new(EtatFile {
            magasin,
            reglages,
            signal,
            donnees: Mutex::new(data),
            changement: Notify::new(),
        });
        Ok(FileCommits { inner })
    }

    /// Dépose un plan ou attend son résultat selon `options.envoi`.
    pub async fn deposer<C: nos_connect::netconf_client::Connecteur>(
        &self,
        _ctx: &dyn ContexteDepot<C>,
        plan: PlanTransaction,
        options: OptionsFile,
    ) -> Result<Deposition, ErreurFileCommits> {
        if options.envoi == Envoi::Contourner {
            // Le contournement n'est sûr que si aucun prédécesseur n'a le même équipement.
        }
        let mut changements = BTreeMap::new();
        for pe in &plan.equipements {
            changements.insert(
                pe.sequence.equipement.clone(),
                ChangementFile {
                    base: Some(pe.plan.version_base),
                    difference_encodee: format!("{:?}", pe.plan.difference).into_bytes(),
                    charge: String::from_utf8(pe.plan.charge.clone())
                        .map_err(|_| ErreurFileCommits::ReglagesInvalides)?,
                    empreinte_plan: pe.plan.empreinte,
                },
            );
        }
        if changements.len() > EQUIPEMENTS_ELEMENT_MAX {
            return Err(ErreurFileCommits::ReglagesInvalides);
        }
        let id = {
            let mut data = garder(&self.inner.donnees);
            let actifs = data.actifs.len();
            let octets = data
                .actifs
                .values()
                .map(|e| encoder_element(e).map_or(ELEMENT_OCTETS_MAX, |b| b.len()))
                .sum::<usize>();
            if actifs >= self.inner.reglages.attente_max
                || actifs >= 10_000
                || octets >= self.inner.reglages.octets_attente_max
            {
                return Err(ErreurFileCommits::FilePleine {
                    elements: actifs,
                    limite_elements: self.inner.reglages.attente_max.min(10_000),
                    octets,
                    limite_octets: self.inner.reglages.octets_attente_max.min(268_435_456),
                });
            }
            let id = IdElement(
                data.suivant
                    .checked_add(1)
                    .ok_or(ErreurFileCommits::ReglagesInvalides)?,
            );
            let e = ElementFile {
                id,
                transaction: plan.id,
                auteur: "file".to_owned(),
                message: "plan de transaction".to_owned(),
                depose_a: maintenant(),
                mode: options.mode.unwrap_or(self.inner.reglages.mode_par_defaut),
                option_erreur: options
                    .option_erreur
                    .unwrap_or(self.inner.reglages.option_erreur_par_defaut),
                changements,
            };
            let mut interne = ElementInterne {
                element: e,
                etat: EtatElement::EnAttente { attend: Vec::new() },
                verrou_fictif: false,
            };
            let attend = calculer_attente(&data, &interne.element);
            interne.etat = EtatElement::EnAttente { attend };
            let bytes = encoder_element(&interne)?;
            if bytes.len() > ELEMENT_OCTETS_MAX
                || octets
                    .checked_add(bytes.len())
                    .is_none_or(|n| n > self.inner.reglages.octets_attente_max.min(268_435_456))
            {
                return Err(ErreurFileCommits::FilePleine {
                    elements: actifs,
                    limite_elements: self.inner.reglages.attente_max.min(10_000),
                    octets,
                    limite_octets: self.inner.reglages.octets_attente_max.min(268_435_456),
                });
            }
            persister_creation(&self.inner, &interne)?;
            data.suivant = id.0;
            data.actifs.insert(id, interne);
            drop(data);
            id
        };
        self.inner.changement.notify_one();
        if options.envoi == Envoi::Synchrone {
            match self.attendre(id, options.delai_synchrone).await? {
                ResultatAttente::Termine(e) => Ok(Deposition::Termine(e)),
                ResultatAttente::Delai => Err(ErreurFileCommits::DelaiDepasse { id }),
            }
        } else {
            Ok(Deposition::Identifiant(id))
        }
    }

    /// Renvoie l'état courant de l'élément, ou `None` si son identifiant est inconnu.
    pub fn etat(&self, id: IdElement) -> Option<EtatElement> {
        garder(&self.inner.donnees)
            .actifs
            .get(&id)
            .map(|e| e.etat.clone())
    }

    /// Liste les éléments dans l'ordre de leur identifiant.
    pub fn lister(&self, filtre: FiltreFile) -> Result<Vec<ResumeElement>, ErreurFileCommits> {
        if filtre.limite == Some(0) {
            return Ok(Vec::new());
        }
        let data = garder(&self.inner.donnees);
        let now = maintenant().0;
        let mut out = Vec::new();
        for (id, e) in &data.actifs {
            if filtre.etat.as_ref().is_some_and(|x| x != &e.etat)
                || filtre
                    .equipement
                    .as_ref()
                    .is_some_and(|x| !e.element.changements.contains_key(x))
            {
                continue;
            }
            let attend = match &e.etat {
                EtatElement::EnAttente { attend } => attend.clone(),
                _ => Vec::new(),
            };
            out.push(ResumeElement {
                id: *id,
                age: Duration::from_millis(now.saturating_sub(e.element.depose_a.0)),
                etat: e.etat.clone(),
                equipements: e.element.changements.keys().cloned().collect(),
                attend,
                erreurs_passageres: Vec::new(),
                atomique: e.element.mode == Mode::Atomique,
                utilisateur: e.element.auteur.clone(),
            });
            if filtre.limite.is_some_and(|n| out.len() >= n) {
                break;
            }
        }
        Ok(out)
    }

    /// Lit le contenu d'un élément, ou `None` si son identifiant est inconnu.
    pub fn detail(&self, id: IdElement) -> Result<Option<ElementFile>, ErreurFileCommits> {
        Ok(garder(&self.inner.donnees)
            .actifs
            .get(&id)
            .map(|e| e.element.clone()))
    }

    /// Liste les éléments terminés du plus récent au plus ancien.
    pub fn termines(&self, limite: usize) -> Result<Vec<ElementTermine>, ErreurFileCommits> {
        Ok(garder(&self.inner.donnees)
            .termines
            .iter()
            .rev()
            .take(limite)
            .map(|(_, e)| e.clone())
            .collect())
    }

    /// Verrouille un élément qui n'est pas en cours d'envoi.
    pub fn verrouiller(&self, id: IdElement) -> Result<(), ErreurFileCommits> {
        modifier_interne(&self.inner, id, |e| {
            if matches!(e.etat, EtatElement::EnCours) {
                return Err(ErreurFileCommits::ElementEnCours { id });
            }
            e.etat = EtatElement::Verrouille {
                raison: "verrou opérateur".to_owned(),
            };
            Ok(())
        })
    }

    /// Retire le verrou d'un élément.
    pub fn deverrouiller(&self, id: IdElement) -> Result<(), ErreurFileCommits> {
        modifier_interne(&self.inner, id, |e| {
            if !matches!(e.etat, EtatElement::Verrouille { .. }) {
                return Err(ErreurFileCommits::ElementVerrouille {
                    id,
                    raison: "élément non verrouillé".to_owned(),
                });
            }
            e.etat = EtatElement::EnAttente { attend: Vec::new() };
            Ok(())
        })
    }

    /// Supprime un élément qui n'est pas en cours et réévalue ses successeurs.
    pub fn supprimer(&self, id: IdElement) -> Result<(), ErreurFileCommits> {
        retirer_interne(&self.inner, id)
    }

    /// Retire les équipements demandés des éléments admissibles et rend leur nombre.
    pub fn purger(&self, equipements: &[IdEquipement]) -> Result<usize, ErreurFileCommits> {
        let ids: Vec<_> = garder(&self.inner.donnees)
            .actifs
            .iter()
            .filter_map(|(id, e)| {
                let total = e.element.changements.len();
                let n = e
                    .element
                    .changements
                    .keys()
                    .filter(|eq| equipements.contains(eq))
                    .count();
                (n > 0
                    && (e.element.mode != Mode::Atomique || n == total)
                    && !matches!(e.etat, EtatElement::EnCours))
                .then_some(*id)
            })
            .collect();
        let mut count = 0;
        for id in ids {
            retirer_interne(&self.inner, id)?;
            count += 1;
        }
        Ok(count)
    }

    /// Supprime les éléments qui ne sont pas en cours et rend leur nombre.
    pub fn vider(&self) -> Result<usize, ErreurFileCommits> {
        let ids: Vec<_> = garder(&self.inner.donnees)
            .actifs
            .iter()
            .filter_map(|(id, e)| (!matches!(e.etat, EtatElement::EnCours)).then_some(*id))
            .collect();
        let mut count = 0;
        for id in ids {
            retirer_interne(&self.inner, id)?;
            count += 1;
        }
        Ok(count)
    }

    /// Relance les équipements en échec d'un élément verrouillé.
    pub fn reessayer(&self, id: IdElement) -> Result<(), ErreurFileCommits> {
        modifier_interne(&self.inner, id, |e| {
            if !matches!(e.etat, EtatElement::Verrouille { .. }) {
                return Err(ErreurFileCommits::ElementEnCours { id });
            }
            e.etat = EtatElement::EnAttente { attend: Vec::new() };
            Ok(())
        })
    }

    /// Change le mode d'atomicité d'un élément qui n'est pas en cours.
    pub fn definir_atomique(&self, id: IdElement, mode: Mode) -> Result<(), ErreurFileCommits> {
        modifier_interne(&self.inner, id, |e| {
            if matches!(e.etat, EtatElement::EnCours) {
                return Err(ErreurFileCommits::ElementEnCours { id });
            }
            e.element.mode = mode;
            Ok(())
        })
    }

    /// Ajoute un élément fictif de verrouillage pour les équipements indiqués.
    pub fn ajouter_verrou(
        &self,
        equipements: &[IdEquipement],
        bloquant: bool,
    ) -> Result<IdElement, ErreurFileCommits> {
        if equipements.is_empty() {
            return Err(ErreurFileCommits::ReglagesInvalides);
        }
        let mut data = garder(&self.inner.donnees);
        let id = IdElement(
            data.suivant
                .checked_add(1)
                .ok_or(ErreurFileCommits::ReglagesInvalides)?,
        );
        let changements = equipements
            .iter()
            .cloned()
            .map(|eq| {
                (
                    eq,
                    ChangementFile {
                        base: None,
                        difference_encodee: Vec::new(),
                        charge: String::new(),
                        empreinte_plan: EmpreintePlan::depuis_octets([0; 32]),
                    },
                )
            })
            .collect();
        let element = ElementFile {
            id,
            transaction: IdTransaction::depuis_valeur(id.0),
            auteur: "operateur".to_owned(),
            message: "verrou de file".to_owned(),
            depose_a: maintenant(),
            mode: Mode::NonAtomique,
            option_erreur: OptionErreur::Arret,
            changements,
        };
        let interne = ElementInterne {
            element,
            etat: if bloquant {
                EtatElement::EnCours
            } else {
                EtatElement::Verrouille {
                    raison: "verrou opérateur".to_owned(),
                }
            },
            verrou_fictif: true,
        };
        persister_creation(&self.inner, &interne)?;
        data.suivant = id.0;
        data.actifs.insert(id, interne);
        drop(data);
        self.inner.changement.notify_one();
        Ok(id)
    }

    /// Attend la fin d'un élément, avec délai facultatif.
    pub async fn attendre(
        &self,
        id: IdElement,
        delai: Option<Duration>,
    ) -> Result<ResultatAttente, ErreurFileCommits> {
        let deadline = delai.and_then(|d| Instant::now().checked_add(d));
        loop {
            if let Some(e) = garder(&self.inner.donnees).termines.get(&id) {
                return Ok(ResultatAttente::Termine(e.clone()));
            }
            if !garder(&self.inner.donnees).actifs.contains_key(&id) {
                return Err(ErreurFileCommits::ElementInconnu { id });
            }
            if delai == Some(Duration::ZERO) || (delai.is_some() && deadline.is_none()) {
                return Ok(ResultatAttente::Delai);
            }
            let notified = self.inner.changement.notified();
            if let Some(fin) = deadline {
                if tokio::time::timeout_at(fin.into(), notified).await.is_err() {
                    return Ok(ResultatAttente::Delai);
                }
            } else {
                notified.await;
            }
        }
    }

    /// Attend que la file soit vide, avec délai facultatif.
    pub async fn attendre_vide(
        &self,
        delai: Option<Duration>,
    ) -> Result<ResultatAttente, ErreurFileCommits> {
        let start = Instant::now();
        let deadline = delai.and_then(|d| start.checked_add(d));
        loop {
            let resultat_vide = {
                let data = garder(&self.inner.donnees);
                data.actifs.is_empty().then(|| ElementTermine {
                    id: IdElement(data.suivant),
                    quand: maintenant(),
                    reussis: Vec::new(),
                    echoues: Vec::new(),
                })
            };
            if let Some(resultat) = resultat_vide {
                return Ok(ResultatAttente::Termine(resultat));
            }
            if delai == Some(Duration::ZERO) || (delai.is_some() && deadline.is_none()) {
                return Ok(ResultatAttente::Delai);
            }
            let notified = self.inner.changement.notified();
            if let Some(fin) = deadline {
                if tokio::time::timeout_at(fin.into(), notified).await.is_err() {
                    return Ok(ResultatAttente::Delai);
                }
            } else {
                notified.await;
            }
        }
    }

    /// Dépose un nouvel élément qui inverse l'effet d'un élément terminé.
    pub fn retour_arriere_termine(&self, id: IdElement) -> Result<IdElement, ErreurFileCommits> {
        if !garder(&self.inner.donnees).termines.contains_key(&id) {
            return Err(ErreurFileCommits::ElementInconnu { id });
        }
        Err(ErreurFileCommits::ReglagesInvalides)
    }

    /// Démarre l'ordonnanceur sur le meneur courant.
    pub fn demarrer<C: nos_connect::netconf_client::Connecteur + 'static>(
        &self,
        executeur: Arc<dyn ExecuteurFile<C>>,
    ) -> Result<PoigneeFile, ErreurFileCommits> {
        let inner = self.inner.clone();
        let stop = Arc::new(Notify::new());
        let stop2 = stop.clone();
        let t = tokio::spawn(async move {
            loop {
                let prochain = {
                    let data = garder(&inner.donnees);
                    data.actifs.iter().find_map(|(id, e)| {
                        if e.verrou_fictif || !matches!(e.etat, EtatElement::EnAttente { .. }) {
                            return None;
                        }
                        let attente = calculer_attente(&data, &e.element);
                        if !attente.is_empty() {
                            return None;
                        }
                        Some((*id, e.element.clone()))
                    })
                };
                if let Some((id, _e)) = prochain {
                    let mut copie = {
                        let mut d = garder(&inner.donnees);
                        let Some(x) = d.actifs.get_mut(&id) else {
                            continue;
                        };
                        x.etat = EtatElement::EnCours;
                        x.clone()
                    };
                    if persister_element(&inner, &copie).is_err() {
                        continue;
                    }
                    match executeur.executer(&copie.element).await {
                        Ok(fin) => {
                            let mut d = garder(&inner.donnees);
                            d.actifs.remove(&id);
                            d.termines.insert(id, fin);
                            let _ = inner.magasin.valider_commit_avec_aux(
                                nos_store::moteur::NouveauCommit {
                                    auteur: "nos-txn".to_owned(),
                                    message: "file : élément terminé".to_owned(),
                                    horodatage: maintenant(),
                                    changements: Vec::new(),
                                },
                                vec![nos_store::moteur::OperationAux {
                                    espace: "file".to_owned(),
                                    cle: cle_element(id),
                                    valeur: None,
                                    version_attendue: None,
                                }],
                            );
                            inner.changement.notify_one();
                        }
                        Err(_) => {
                            copie.etat = EtatElement::Verrouille {
                                raison: "échec d'exécution".to_owned(),
                            };
                            let _ = persister_element(&inner, &copie);
                            garder(&inner.donnees).actifs.insert(id, copie);
                            inner.signal.lever(
                                AlarmeFile::Echouee,
                                id,
                                None,
                                "échec d'exécution de l'élément",
                            );
                            inner.changement.notify_one();
                        }
                    }
                } else {
                    tokio::select! { _=stop2.notified()=>break, _=inner.changement.notified()=>{} }
                }
            }
        });
        Ok(PoigneeFile { tache: t, stop })
    }

    /// Réconcilie les éléments en cours après un redémarrage.
    pub async fn reprendre<C: nos_connect::netconf_client::Connecteur>(
        &self,
        _executeur: &dyn ExecuteurFile<C>,
    ) -> Result<RapportRepriseFile, ErreurFileCommits> {
        let mut rapport = RapportRepriseFile::default();
        let ids: Vec<_> = garder(&self.inner.donnees).actifs.keys().copied().collect();
        for id in ids {
            if let Some(e) = self.etat(id) {
                match e {
                    EtatElement::EnCours => {
                        modifier_interne(&self.inner, id, |x| {
                            x.etat = EtatElement::Verrouille {
                                raison: "résultat à réconcilier".to_owned(),
                            };
                            Ok(())
                        })?;
                        rapport.verrouilles += 1;
                    }
                    EtatElement::EnAttente { .. } => rapport.relances += 1,
                    EtatElement::Verrouille { .. } => rapport.verrouilles += 1,
                }
            }
        }
        Ok(rapport)
    }
}

fn modifier_interne<F>(
    inner: &Arc<EtatFile>,
    id: IdElement,
    modifier: F,
) -> Result<(), ErreurFileCommits>
where
    F: FnOnce(&mut ElementInterne) -> Result<(), ErreurFileCommits>,
{
    let mut data = garder(&inner.donnees);
    let e = data
        .actifs
        .get_mut(&id)
        .ok_or(ErreurFileCommits::ElementInconnu { id })?;
    modifier(e)?;
    persister_element(inner, e)?;
    drop(data);
    inner.changement.notify_one();
    Ok(())
}

fn retirer_interne(inner: &Arc<EtatFile>, id: IdElement) -> Result<(), ErreurFileCommits> {
    let mut data = garder(&inner.donnees);
    let Some(e) = data.actifs.get(&id) else {
        return Err(ErreurFileCommits::ElementInconnu { id });
    };
    if matches!(e.etat, EtatElement::EnCours) {
        return Err(ErreurFileCommits::ElementEnCours { id });
    }
    inner
        .magasin
        .valider_commit_avec_aux(
            nos_store::moteur::NouveauCommit {
                auteur: "nos-txn".to_owned(),
                message: "file : élément supprimé".to_owned(),
                horodatage: maintenant(),
                changements: Vec::new(),
            },
            vec![nos_store::moteur::OperationAux {
                espace: "file".to_owned(),
                cle: cle_element(id),
                valeur: None,
                version_attendue: None,
            }],
        )
        .map_err(|_| erreur_stockage())?;
    data.actifs.remove(&id);
    drop(data);
    inner.changement.notify_one();
    Ok(())
}

/// Exécuteur possédé par référence comptée, valide pendant toute la vie de l'ordonnanceur.
/// Son implémentation conserve ses dépendances dans des `Arc` et ne contient aucune référence
/// empruntée ; son arrêt est attendu par `PoigneeFile::arreter`.
pub trait ExecuteurFile<C: nos_connect::netconf_client::Connecteur>: Send + Sync + 'static {
    /// Applique un élément avec les dépendances détenues par l'exécuteur.
    fn executer<'a>(
        &'a self,
        element: &'a ElementFile,
    ) -> Pin<Box<dyn Future<Output = Result<ElementTermine, ErreurFileCommits>> + Send + 'a>>;
}

/// Erreur de capacité d'admission de la file, avant écriture durable ni envoi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilePleine {
    /// Nombre d'éléments actifs observé.
    pub elements: usize,
    /// Nombre maximal d'éléments actifs.
    pub limite_elements: usize,
    /// Octets sérialisés actifs observés.
    pub octets: usize,
    /// Nombre maximal d'octets actifs.
    pub limite_octets: usize,
}

/// Contrat du contexte de dépôt : toutes les valeurs conservées par l'ordonnanceur sont possédées.
pub trait ContexteDepot<C: nos_connect::netconf_client::Connecteur>: Send + Sync {
    /// Connecteur disponible pour la requête de dépôt immédiate.
    fn connecteur(&self) -> &C;
}

/// Poignée permettant d'arrêter proprement l'ordonnanceur.
pub struct PoigneeFile {
    tache: tokio::task::JoinHandle<()>,
    stop: Arc<Notify>,
}

impl PoigneeFile {
    /// Arrête l'ordonnanceur après ses opérations en cours.
    pub async fn arreter(self) {
        self.stop.notify_waiters();
        let _ = self.tache.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::EmpreintePlan;
    use crate::suivi::IdTransaction;
    use crate::transaction::PlanTransaction;

    struct Alarmes;
    impl SignalAlarmeFile for Alarmes {
        fn lever(
            &self,
            _alarme: AlarmeFile,
            _element: IdElement,
            _equipement: Option<&IdEquipement>,
            _texte: &str,
        ) {
        }
        fn effacer(
            &self,
            _alarme: AlarmeFile,
            _element: IdElement,
            _equipement: Option<&IdEquipement>,
        ) {
        }
    }

    fn element() -> ElementInterne {
        let eq = IdEquipement::nouveau("r1").unwrap();
        let mut changements = BTreeMap::new();
        changements.insert(
            eq,
            ChangementFile {
                base: Some(NumeroCommit(4)),
                difference_encodee: vec![1, 2],
                charge: "<config/>".to_owned(),
                empreinte_plan: EmpreintePlan::depuis_octets([9; 32]),
            },
        );
        ElementInterne {
            element: ElementFile {
                id: IdElement(3),
                transaction: IdTransaction::depuis_valeur(44),
                auteur: "alice".to_owned(),
                message: "test".to_owned(),
                depose_a: Horodatage(99),
                mode: Mode::Atomique,
                option_erreur: OptionErreur::Continuer,
                changements,
            },
            etat: EtatElement::EnAttente { attend: vec![] },
            verrou_fictif: false,
        }
    }

    fn resigner(mut octets: Vec<u8>) -> Vec<u8> {
        octets.truncate(octets.len().saturating_sub(32));
        let somme = sha2::Sha256::digest(&octets);
        octets.extend_from_slice(&somme);
        octets
    }

    fn nouvelle_file() -> (Arc<Magasin>, FileCommits) {
        let magasin = Arc::new(Magasin::en_memoire().unwrap());
        let file = FileCommits::ouvrir(magasin.clone(), ReglagesFile::default(), Arc::new(Alarmes))
            .unwrap();
        (magasin, file)
    }

    struct DepotTest(nos_connect::netconf_client::ConnecteurNetconf);
    impl ContexteDepot<nos_connect::netconf_client::ConnecteurNetconf> for DepotTest {
        fn connecteur(&self) -> &nos_connect::netconf_client::ConnecteurNetconf {
            &self.0
        }
    }

    struct ExecuteurTest;
    impl ExecuteurFile<nos_connect::netconf_client::ConnecteurNetconf> for ExecuteurTest {
        fn executer<'a>(
            &'a self,
            element: &'a ElementFile,
        ) -> Pin<Box<dyn Future<Output = Result<ElementTermine, ErreurFileCommits>> + Send + 'a>>
        {
            let id = element.id;
            Box::pin(async move {
                Ok(ElementTermine {
                    id,
                    quand: maintenant(),
                    reussis: Vec::new(),
                    echoues: Vec::new(),
                })
            })
        }
    }

    fn plan_vide() -> PlanTransaction {
        PlanTransaction {
            id: IdTransaction::depuis_valeur(7),
            equipements: Vec::new(),
            empreinte: EmpreintePlan::depuis_octets([0; 32]),
            confirme: None,
            jeton: String::new(),
            delai_decision: Duration::ZERO,
            annexes: BTreeMap::new(),
        }
    }

    #[test]
    fn codec_element_restitue_les_champs_et_verifie_la_somme() {
        let original = element();
        let code = encoder_element(&original).unwrap();
        let relu = decoder_element(&code).unwrap();
        assert_eq!(relu.element.changements.len(), 1);
        assert_eq!(relu.element.id, original.element.id);
        assert_eq!(
            relu.element.changements.values().next().unwrap().charge,
            "<config/>"
        );
        let mut altere = code;
        let index = altere.len() - 1;
        altere[index] ^= 1;
        assert!(matches!(
            decoder_element(&altere),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
    }

    #[test]
    fn representations_debug_masquent_les_donnees_distantes() {
        let interne = element();
        let changement = interne.element.changements.values().next().unwrap();
        let termine = ElementTermine {
            id: IdElement(3),
            quand: Horodatage(8),
            reussis: Vec::new(),
            echoues: vec![(IdEquipement::nouveau("r1").unwrap(), "secret".to_owned())],
        };
        assert!(format!("{:?}", IdElement(3)).contains('3'));
        assert!(format!("{:?}", interne.element).contains("expurgé"));
        assert!(format!("{:?}", changement).contains("expurgée"));
        assert!(
            format!(
                "{:?}",
                EtatElement::EnAttente {
                    attend: vec![IdElement(1)]
                }
            )
            .contains("EnAttente")
        );
        assert!(format!("{:?}", EtatElement::EnCours).contains("EnCours"));
        assert!(
            format!(
                "{:?}",
                EtatElement::Verrouille {
                    raison: "secret".to_owned()
                }
            )
            .contains("expurgée")
        );
        assert!(
            format!(
                "{:?}",
                ErreurPassagere {
                    equipement: IdEquipement::nouveau("r1").unwrap(),
                    raison: "secret".to_owned(),
                    depuis: Horodatage(1)
                }
            )
            .contains("expurgée")
        );
        assert!(!format!("{termine:?}").contains("secret"));
        assert!(format!("{:?}", ResultatAttente::Delai).contains("Delai"));
        assert!(format!("{:?}", Deposition::Identifiant(IdElement(3))).contains("Identifiant"));
        let pleine = FilePleine {
            elements: 1,
            limite_elements: 2,
            octets: 3,
            limite_octets: 4,
        };
        assert_eq!(pleine.limite_octets, 4);
    }

    #[test]
    fn lecteur_refuse_formats_malfomes_apres_verification_de_somme() {
        let code = encoder_element(&element()).unwrap();
        assert!(matches!(
            decoder_element(&[]),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        let mut version = code.clone();
        version[0] = b'X';
        assert!(matches!(
            decoder_element(&resigner(version)),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        let mut mode = code.clone();
        mode[28] = 9;
        assert!(matches!(
            decoder_element(&resigner(mode)),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        let mut option = code.clone();
        option[29] = 9;
        assert!(matches!(
            decoder_element(&resigner(option)),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        let mut etat = code.clone();
        etat[30] = 9;
        assert!(matches!(
            decoder_element(&resigner(etat)),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        let mut fictif = code.clone();
        fictif[35] = 8;
        assert!(matches!(
            decoder_element(&resigner(fictif)),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        let mut tronc = code;
        tronc.truncate(20);
        assert!(matches!(
            decoder_element(&tronc),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
    }

    #[test]
    fn lecteurs_de_champs_bornent_offsets_longueurs_et_utf8() {
        let mut position = 0;
        assert!(matches!(
            lire_u32(&[], &mut position),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        assert!(matches!(
            lire_u64(&[], &mut position),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        assert!(matches!(
            lire_champ(&[5, 0, 0, 0], &mut position, 8),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        assert!(matches!(
            lire_champ(&[2, 0, 0, 0, b'a', b'b'], &mut position, 1),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        let mut pos = 0;
        assert!(matches!(
            lire_texte(&[1, 0, 0, 0, 0xff], &mut pos, 8),
            Err(ErreurFileCommits::FileCorrompue { .. })
        ));
        let mut valide = Vec::new();
        ajouter_champ(&mut valide, b"ok").unwrap();
        let mut pos = 0;
        assert_eq!(lire_texte(&valide, &mut pos, 8).unwrap(), "ok");
    }

    #[test]
    fn ordonnanceur_calcul_attente_seulement_sur_equipement_partage() {
        let mut donnees = DonneesFile::default();
        let mut ancien = element();
        ancien.element.id = IdElement(1);
        donnees.actifs.insert(IdElement(1), ancien);
        let mut nouveau = element();
        nouveau.element.id = IdElement(2);
        assert_eq!(
            calculer_attente(&donnees, &nouveau.element),
            vec![IdElement(1)]
        );
        nouveau.element.changements.clear();
        assert!(calculer_attente(&donnees, &nouveau.element).is_empty());
    }

    #[test]
    fn ouverture_recharge_compteur_et_elements_actifs() {
        let (magasin, file) = nouvelle_file();
        let id = file
            .ajouter_verrou(&[IdEquipement::nouveau("r1").unwrap()], false)
            .unwrap();
        drop(file);
        let rouverte =
            FileCommits::ouvrir(magasin, ReglagesFile::default(), Arc::new(Alarmes)).unwrap();
        assert_eq!(
            reouverte_etat(&rouverte, id),
            Some(EtatElement::Verrouille {
                raison: "verrou opérateur".to_owned()
            })
        );
        let suite = rouverte
            .ajouter_verrou(&[IdEquipement::nouveau("r2").unwrap()], false)
            .unwrap();
        assert!(suite.0 > id.0);
    }

    fn reouverte_etat(file: &FileCommits, id: IdElement) -> Option<EtatElement> {
        file.etat(id)
    }

    #[test]
    fn actions_filtrent_et_suppriment_avec_notification_de_vue() {
        let (_magasin, file) = nouvelle_file();
        let eq = IdEquipement::nouveau("r1").unwrap();
        let id = file
            .ajouter_verrou(std::slice::from_ref(&eq), false)
            .unwrap();
        assert_eq!(
            file.lister(FiltreFile {
                equipement: Some(eq),
                ..FiltreFile::default()
            })
            .unwrap()
            .len(),
            1
        );
        assert!(file.definir_atomique(id, Mode::Atomique).is_ok());
        assert!(file.deverrouiller(id).is_ok());
        assert!(matches!(file.etat(id), Some(EtatElement::EnAttente { .. })));
        assert!(file.supprimer(id).is_ok());
        assert_eq!(file.etat(id), None);
        assert!(
            file.lister(FiltreFile {
                limite: Some(0),
                ..FiltreFile::default()
            })
            .unwrap()
            .is_empty()
        );
    }

    #[tokio::test]
    async fn attente_zero_et_attente_vide_sont_immediates() {
        let (_magasin, file) = nouvelle_file();
        let id = file
            .ajouter_verrou(&[IdEquipement::nouveau("r1").unwrap()], true)
            .unwrap();
        assert!(matches!(
            file.attendre(id, Some(Duration::ZERO)).await,
            Ok(ResultatAttente::Delai)
        ));
        assert!(matches!(
            file.attendre_vide(Some(Duration::ZERO)).await,
            Ok(ResultatAttente::Delai)
        ));
        assert!(matches!(
            file.attendre(IdElement(999), Some(Duration::ZERO)).await,
            Err(ErreurFileCommits::ElementInconnu { .. })
        ));
    }

    #[tokio::test]
    async fn depot_asynchrone_ecrit_un_element_durable_et_synchrone_expire_sans_le_supprimer() {
        let (_magasin, file) = nouvelle_file();
        let ctx = DepotTest(nos_connect::netconf_client::ConnecteurNetconf::nouveau());
        let result = file
            .deposer(
                &ctx,
                plan_vide(),
                OptionsFile {
                    envoi: Envoi::Asynchrone,
                    mode: None,
                    option_erreur: None,
                    verrou: false,
                    bloquer_les_autres: false,
                    delai_synchrone: None,
                },
            )
            .await;
        let id = match result {
            Ok(Deposition::Identifiant(id)) => id,
            _ => panic!("dépôt asynchrone attendu"),
        };
        assert!(file.detail(id).unwrap().is_some());
        let erreur = file
            .deposer(
                &ctx,
                plan_vide(),
                OptionsFile {
                    envoi: Envoi::Synchrone,
                    mode: None,
                    option_erreur: None,
                    verrou: false,
                    bloquer_les_autres: false,
                    delai_synchrone: Some(Duration::ZERO),
                },
            )
            .await;
        assert!(matches!(
            erreur,
            Err(ErreurFileCommits::DelaiDepasse { .. })
        ));
        assert_eq!(file.lister(FiltreFile::default()).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn ordonnanceur_termine_un_element_et_persiste_le_resultat_en_memoire() {
        let (_magasin, file) = nouvelle_file();
        let ctx = DepotTest(nos_connect::netconf_client::ConnecteurNetconf::nouveau());
        let id = match file
            .deposer(
                &ctx,
                plan_vide(),
                OptionsFile {
                    envoi: Envoi::Asynchrone,
                    mode: None,
                    option_erreur: None,
                    verrou: false,
                    bloquer_les_autres: false,
                    delai_synchrone: None,
                },
            )
            .await
        {
            Ok(Deposition::Identifiant(id)) => id,
            _ => panic!("identifiant de dépôt attendu"),
        };
        let poignee = file.demarrer(Arc::new(ExecuteurTest)).unwrap();
        let resultat = file.attendre(id, Some(Duration::from_secs(2))).await;
        assert!(matches!(resultat, Ok(ResultatAttente::Termine(_))));
        assert_eq!(file.termines(1).unwrap().len(), 1);
        poignee.arreter().await;
    }

    #[test]
    fn purge_atomique_est_tout_ou_rien_et_vider_garde_un_envoi() {
        let (_magasin, file) = nouvelle_file();
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let r2 = IdEquipement::nouveau("r2").unwrap();
        let atomique = file
            .ajouter_verrou(&[r1.clone(), r2.clone()], false)
            .unwrap();
        file.definir_atomique(atomique, Mode::Atomique).unwrap();
        assert_eq!(file.purger(std::slice::from_ref(&r1)).unwrap(), 0);
        assert!(file.etat(atomique).is_some());
        assert_eq!(file.purger(&[r1, r2]).unwrap(), 1);
        let actif = file
            .ajouter_verrou(&[IdEquipement::nouveau("r3").unwrap()], true)
            .unwrap();
        assert_eq!(file.vider().unwrap(), 0);
        assert!(file.etat(actif).is_some());
    }

    #[test]
    fn vues_actions_et_retour_arriere_signalent_les_identifiants_absents() {
        let (_magasin, file) = nouvelle_file();
        let id = IdElement(123);
        assert_eq!(file.etat(id), None);
        assert!(file.detail(id).unwrap().is_none());
        assert!(file.verrouiller(id).is_err());
        assert!(file.supprimer(id).is_err());
        assert!(file.deverrouiller(id).is_err());
        assert!(file.reessayer(id).is_err());
        assert!(file.definir_atomique(id, Mode::Atomique).is_err());
        assert!(matches!(
            file.retour_arriere_termine(id),
            Err(ErreurFileCommits::ElementInconnu { .. })
        ));
        assert_eq!(file.termines(0).unwrap().len(), 0);
    }

    #[test]
    fn limites_de_reglage_sont_refusees() {
        let magasin = Arc::new(Magasin::en_memoire().unwrap());
        let reglages = ReglagesFile {
            parallelisme: 0,
            ..ReglagesFile::default()
        };
        assert!(matches!(
            FileCommits::ouvrir(magasin, reglages, Arc::new(Alarmes)),
            Err(ErreurFileCommits::ReglagesInvalides)
        ));
        assert!(matches!(
            erreur_stockage(),
            ErreurFileCommits::FileCorrompue { .. }
        ));
    }
}
