//! Flux de notifications nord, rejeu borné et abonnements isolés (WP703).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, RwLock};

pub use crate::erreurs::ErreurFluxNord;

/// Limite maximale par défaut du tampon de rejeu, en événements.
pub const EVENEMENTS_REJEU_MAX: usize = 10_000;
/// Limite maximale par défaut de la charge utile d'un événement, en octets.
pub const TAILLE_EVENEMENT_MAX: usize = 1024 * 1024;
/// Limite maximale de la notification complète encodée.
pub const TAILLE_NOTIFICATION_COMPLETE_MAX: usize = 1024 * 1024;
/// Borne totale du tampon de rejeu, indépendante du nombre d'abonnés.
pub const TAILLE_TAMPON_REJEU_MAX: usize = 64 * 1024 * 1024;
/// Limite stricte de charge utile mise en attente par abonné, avant copie.
pub const TAILLE_FILE_ABONNE_MAX: usize = 2 * 1024 * 1024;
/// Budget strict agrégé de charge utile de toutes les files d'abonnés.
pub const TAILLE_FILES_ABONNES_MAX: usize = 64 * 1024 * 1024;
/// Borne maximale de tous les délais de souscription, en secondes.
pub const DELAI_SOUSCRIPTION_MAX_SECONDES: u64 = 7 * 24 * 60 * 60;

/// Instant UTC d'un événement nord, en nanosecondes depuis l'époque Unix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateHeureNord(pub i64);

/// Valide les charges des files avant copie/allocation et renvoie les nouveaux compteurs.
pub fn verifier_budget_file_abonne(
    octets_abonne: usize,
    octets_globaux: usize,
    taille_evenement: usize,
) -> Result<(usize, usize), ErreurFluxNord> {
    let nouvel_abonne = octets_abonne
        .checked_add(taille_evenement)
        .ok_or(ErreurFluxNord::TamponPlein)?;
    let nouveau_global = octets_globaux
        .checked_add(taille_evenement)
        .ok_or(ErreurFluxNord::TamponPlein)?;
    if nouvel_abonne > TAILLE_FILE_ABONNE_MAX || nouveau_global > TAILLE_FILES_ABONNES_MAX {
        return Err(ErreurFluxNord::TamponPlein);
    }
    Ok((nouvel_abonne, nouveau_global))
}

/// Notification nord sérialisable sans dépendance directe à `nos-connect`.
#[derive(Clone, PartialEq, Eq)]
pub struct NotificationNord {
    /// Flux d'origine.
    pub flux: String,
    /// Nom du module YANG propriétaire de l'événement.
    pub module: String,
    /// Heure d'origine.
    pub heure_evenement: DateHeureNord,
    /// Espace de noms de l'élément.
    pub espace_noms: Option<String>,
    /// Nom de l'élément.
    pub nom: String,
    /// Charge XML bornée avant décodage et diffusion.
    pub contenu: Vec<u8>,
    /// Format logique de la charge utile déjà sérialisée selon le schéma YANG.
    pub encodage: EncodageNotificationNord,
}

/// Encodage demandé ou livré par un protocole de souscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodageNotificationNord {
    /// XML selon le schéma de notification NETCONF.
    Xml,
    /// JSON selon le nom de module et le schéma de notification.
    Json,
}

/// Filtre de sélection transportable sans interprétation shell.
#[derive(Clone, PartialEq, Eq)]
pub enum FiltreNotificationNord {
    /// Filtre de sous-arbre XML, limité à 16 Kio.
    SousArbreXml(Vec<u8>),
    /// Expression XPath déjà bornée à 16 Kio.
    XPath(String),
    /// Aucun filtre applicatif.
    Aucun,
}

impl std::fmt::Debug for FiltreNotificationNord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FiltreNotificationNord([expurgé])")
    }
}

/// Requête commune aux souscriptions NETCONF et RESTCONF.
#[derive(Clone, PartialEq, Eq)]
pub struct DemandeSouscriptionNord {
    /// Flux public ciblé, `NETCONF` par défaut pour RFC 5277.
    pub flux: FluxEvenementsNord,
    /// Filtre de contenu.
    pub filtre: FiltreNotificationNord,
    /// Curseur temporel fourni par `start-time` (RFC 8639) ou `startTime` (RFC 5277).
    pub depuis: Option<DateHeureNord>,
    /// Fin temporelle; RFC 8639 exclut les événements à cette borne.
    pub jusqua: Option<DateHeureNord>,
    /// Encodage de sortie.
    pub encodage: EncodageNotificationNord,
    /// Capacité de la file de sortie, entre 1 et 10 000.
    pub capacite_file: usize,
    /// Protocole et opérations de cycle de vie.
    pub protocole: ProtocoleSouscriptionNord,
}

impl std::fmt::Debug for DemandeSouscriptionNord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemandeSouscriptionNord")
            .field("flux", &"[expurgé]")
            .field("filtre", &"[expurgé]")
            .field("dates", &"[expurgées]")
            .field("encodage", &self.encodage)
            .field("capacite_file", &self.capacite_file)
            .field("protocole", &self.protocole)
            .finish()
    }
}

/// Événement observable sur un flux de souscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvenementLivraisonNord {
    /// Événement métier après filtrage NACM et encodage demandé.
    Notification(EvenementNord),
    /// Fin immédiate du rejeu, après la réponse positive de création.
    RejeuTermine,
    /// `stop-time` atteint; l'abonnement est ensuite terminé.
    NotificationTerminee,
    /// Changement d'état RFC 8639, non filtrable ni supprimable par le filtre métier.
    EtatChangement(EtatSouscriptionNord),
}

/// Bilan d'une publication, y compris les événements filtrés ou les abonnements résiliés.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResultatPublicationNord {
    /// Notifications mises en file après autorisation NACM.
    pub mises_en_file: usize,
    /// Destinataires exclus par le filtre métier.
    pub filtrees: usize,
    /// Abonnements arrêtés après perte d'autorisation.
    pub terminees: usize,
}

/// État de vie envoyé aux clients RFC 8639.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtatSouscriptionNord {
    /// Abonnement créé.
    Demarree,
    /// Filtre ou intervalle modifié.
    Modifiee,
    /// Abonnement arrêté par le serveur.
    Terminee,
}

/// Variante de protocole pour une demande de création ou de modification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocoleSouscriptionNord {
    /// `create-subscription` RFC 5277; une seule souscription par session.
    Netconf5277,
    /// `establish-subscription` ou `modify-subscription` RFC 8639.
    Netconf8639,
    /// RESTCONF SSE; exige l'identité commune authentifiée sur TLS.
    RestconfSse,
}

impl std::fmt::Debug for NotificationNord {
    /// Ne révèle pas le corps de la notification.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationNord")
            .field("metadonnees", &"[expurgées]")
            .field("heure_evenement", &"[expurgée]")
            .field("taille", &self.contenu.len())
            .finish()
    }
}

/// Flux publié par le serveur nord.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FluxEvenementsNord {
    /// Flux standard des notifications NETCONF.
    Netconf,
    /// Flux des alarmes du serveur.
    Alarmes,
    /// Flux des entrées d'audit autorisées.
    Audit,
}

/// Événement nord avec identifiant stable pour la reprise SSE.
#[derive(Clone, PartialEq, Eq)]
pub struct EvenementNord {
    /// Identifiant strictement croissant dans le flux.
    pub id: u64,
    /// Nom du flux.
    pub flux: FluxEvenementsNord,
    /// Horodatage UTC de l'événement.
    pub heure: DateHeureNord,
    /// Notification XML à filtrer individuellement par NACM.
    pub notification: NotificationNord,
}

/// Résultat d'un rejeu, avec éventuelle révision du curseur RFC 8639.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatRejeuNord {
    /// Événements de la fenêtre protocolaire demandée.
    pub evenements: Vec<EvenementNord>,
    /// Borne effective annoncée dans `replay-start-time-revision` si le départ a été purgé.
    pub replay_start_time_revision: Option<DateHeureNord>,
}

impl std::fmt::Debug for EvenementNord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvenementNord")
            .field("identifiant", &"[expurgé]")
            .field("flux", &self.flux)
            .field("heure", &"[expurgée]")
            .field("notification", &self.notification)
            .finish()
    }
}

/// Identité authentifiée et figée d'un client nord.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionNord {
    /// Identifiant de session opaque.
    pub identifiant: String,
    /// Session NACM capturée au début de la requête.
    pub nacm: crate::nacm::SessionNacm,
    /// Transport chiffré ou socket local de récupération.
    pub transport_securise: bool,
}

impl std::fmt::Debug for SessionNord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionNord")
            .field("identifiant", &"[expurgé]")
            .field("nacm", &self.nacm)
            .field("transport_securise", &self.transport_securise)
            .finish()
    }
}

/// Identifiant opaque d'abonnement nord.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentifiantAbonnement(pub u64);

/// Abonnement détenu par une session nord.
#[derive(Clone, PartialEq, Eq)]
pub struct AbonnementNord {
    /// Identifiant attribué par le gestionnaire.
    pub identifiant: IdentifiantAbonnement,
    /// Session propriétaire.
    pub session: String,
    /// Filtre retenu.
    pub filtre: DemandeSouscriptionNord,
}

impl std::fmt::Debug for AbonnementNord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbonnementNord")
            .field("identifiant", &self.identifiant)
            .field("session", &"[expurgée]")
            .field("demande", &"[expurgée]")
            .finish()
    }
}

/// Tampon FIFO de rejeu borné en nombre d'événements et en octets.
#[derive(Debug, Clone)]
pub struct TamponRejeuNord {
    capacite: usize,
    octets_max: usize,
    octets: usize,
    /// Dernier instant purgé, utilisable comme watermark de révision RFC 8639.
    age: Option<DateHeureNord>,
    evenements: VecDeque<EvenementNord>,
}

impl TamponRejeuNord {
    /// Crée un tampon avec bornes validées avant toute réservation.
    pub fn nouveau(capacite: usize, octets_max: usize) -> Result<Self, ErreurFluxNord> {
        if capacite == 0
            || capacite > EVENEMENTS_REJEU_MAX
            || octets_max == 0
            || octets_max > TAILLE_TAMPON_REJEU_MAX
        {
            return Err(ErreurFluxNord::CapaciteAbsente);
        }
        Ok(Self {
            capacite,
            octets_max,
            octets: 0,
            age: None,
            evenements: VecDeque::new(),
        })
    }

    /// Ajoute un événement; les entrées les plus anciennes sont purgées avant dépassement.
    pub fn ajouter(&mut self, evenement: EvenementNord) -> Result<(), ErreurFluxNord> {
        let taille = evenement.notification.contenu.len();
        if taille > TAILLE_EVENEMENT_MAX || taille > self.octets_max {
            return Err(ErreurFluxNord::TamponPlein);
        }
        if self
            .evenements
            .back()
            .is_some_and(|dernier| evenement.id <= dernier.id)
        {
            return Err(ErreurFluxNord::Encodage);
        }
        while self.evenements.len() >= self.capacite
            || self.octets.saturating_add(taille) > self.octets_max
        {
            if let Some(ancien) = self.evenements.pop_front() {
                self.age = Some(ancien.heure);
                self.octets = self
                    .octets
                    .saturating_sub(ancien.notification.contenu.len());
            } else {
                return Err(ErreurFluxNord::TamponPlein);
            }
        }
        self.octets += taille;
        self.evenements.push_back(evenement);
        Ok(())
    }

    /// Renvoie les événements à partir de l'instant inclus (RFC 5277 / RESTCONF SSE).
    /// RFC 8639 doit utiliser `rejouer` pour ses bornes strictes.
    pub fn depuis(&self, depuis: DateHeureNord) -> Result<Vec<EvenementNord>, ErreurFluxNord> {
        if self.evenements.front().is_some_and(|e| depuis < e.heure) {
            return Err(ErreurFluxNord::RejeuNonDisponible);
        }
        Ok(self
            .evenements
            .iter()
            .filter(|e| e.heure >= depuis)
            .cloned()
            .collect())
    }

    /// Sélectionne une fenêtre selon le protocole, avec bornes strictes RFC 8639.
    pub fn fenetre(
        &self,
        protocole: ProtocoleSouscriptionNord,
        depuis: Option<DateHeureNord>,
        jusqua: Option<DateHeureNord>,
    ) -> Result<Vec<EvenementNord>, ErreurFluxNord> {
        Ok(self.rejouer(protocole, depuis, jusqua)?.evenements)
    }

    /// Rejoue une fenêtre et fournit la révision RFC 8639 si le départ demandé a été purgé.
    pub fn rejouer(
        &self,
        protocole: ProtocoleSouscriptionNord,
        depuis: Option<DateHeureNord>,
        jusqua: Option<DateHeureNord>,
    ) -> Result<ResultatRejeuNord, ErreurFluxNord> {
        if let (Some(debut), Some(fin)) = (depuis, jusqua)
            && fin <= debut
        {
            return Err(ErreurFluxNord::DemandeInvalide);
        }
        let mut revision = None;
        let debut_effectif = if let Some(debut) = depuis {
            if let Some(plus_ancien) = self.evenements.front() {
                if debut < plus_ancien.heure {
                    if protocole == ProtocoleSouscriptionNord::Netconf8639 {
                        let Some(watermark) = self.age else {
                            return Err(ErreurFluxNord::RejeuNonDisponible);
                        };
                        revision = Some(watermark);
                        revision
                    } else {
                        return Err(ErreurFluxNord::RejeuNonDisponible);
                    }
                } else {
                    Some(debut)
                }
            } else {
                return Err(ErreurFluxNord::RejeuNonDisponible);
            }
        } else {
            None
        };
        let strict = protocole == ProtocoleSouscriptionNord::Netconf8639;
        let evenements = self
            .evenements
            .iter()
            .filter(|evenement| {
                let apres_debut = debut_effectif.is_none_or(|debut| {
                    if strict {
                        evenement.heure > debut_effectif.unwrap_or(debut)
                    } else {
                        evenement.heure >= debut
                    }
                });
                let avant_fin = jusqua.is_none_or(|fin| evenement.heure < fin);
                apres_debut && avant_fin
            })
            .cloned()
            .collect();
        Ok(ResultatRejeuNord {
            evenements,
            replay_start_time_revision: revision,
        })
    }

    /// Nombre d'événements actuellement conservés.
    pub fn len(&self) -> usize {
        self.evenements.len()
    }

    /// Indique si le tampon ne contient aucun événement.
    pub fn is_empty(&self) -> bool {
        self.evenements.is_empty()
    }
}

/// Gestionnaire des abonnements nord, avec files bornées par session.
#[derive(Debug)]
pub struct GestionnaireSouscriptionsNord {
    prochain: u64,
    abonnements: Vec<AbonneInterne>,
    tampon: Mutex<TamponRejeuNord>,
    octets_reserves: AtomicUsize,
    moteur_nacm: Option<Arc<RwLock<crate::nacm::MoteurNacm>>>,
}

#[derive(Debug)]
struct AbonneInterne {
    abonnement: AbonnementNord,
    session: SessionNord,
    emetteur: Mutex<Option<SyncSender<EvenementLivraisonNord>>>,
    reserve: usize,
}

impl Default for GestionnaireSouscriptionsNord {
    fn default() -> Self {
        match moteur_nacm_defaut() {
            Ok(moteur) => Self::avec_moteur_nacm(Arc::new(RwLock::new(moteur))),
            Err(_) => Self::nouveau(None),
        }
    }
}

impl GestionnaireSouscriptionsNord {
    fn nouveau(moteur_nacm: Option<Arc<RwLock<crate::nacm::MoteurNacm>>>) -> Self {
        Self {
            prochain: 0,
            abonnements: Vec::new(),
            tampon: Mutex::new(TamponRejeuNord {
                capacite: EVENEMENTS_REJEU_MAX,
                octets_max: TAILLE_TAMPON_REJEU_MAX,
                octets: 0,
                age: None,
                evenements: VecDeque::new(),
            }),
            octets_reserves: AtomicUsize::new(0),
            moteur_nacm,
        }
    }

    /// Construit le gestionnaire avec le moteur NACM partagé avec le rechargement des règles.
    pub(crate) fn avec_moteur_nacm(moteur: Arc<RwLock<crate::nacm::MoteurNacm>>) -> Self {
        Self::nouveau(Some(moteur))
    }

    /// Prochain identifiant monotone, ou `None` si l'espace d'identifiants est épuisé.
    pub fn prochain_identifiant(&self) -> Option<IdentifiantAbonnement> {
        self.prochain.checked_add(1).map(IdentifiantAbonnement)
    }

    /// Crée un abonnement authentifié; l'identité doit utiliser TLS/SSH ou la récupération locale.
    pub fn abonner(
        &mut self,
        session: SessionNord,
        demande: DemandeSouscriptionNord,
    ) -> Result<(AbonnementNord, Receiver<EvenementLivraisonNord>), ErreurFluxNord> {
        verifier_demande(&session, &demande)?;
        let mut index = 0;
        while index < self.abonnements.len() {
            let termine = self.abonnements[index]
                .emetteur
                .lock()
                .is_ok_and(|emetteur| emetteur.is_none());
            if termine {
                self.abonnements.remove(index);
            } else {
                index += 1;
            }
        }
        if self.abonnements.iter().any(|a| {
            a.session.identifiant == session.identifiant
                && demande.protocole == ProtocoleSouscriptionNord::Netconf5277
        }) {
            return Err(ErreurFluxNord::DemandeInvalide);
        }
        let capacite = demande
            .capacite_file
            .min(TAILLE_FILE_ABONNE_MAX / TAILLE_NOTIFICATION_COMPLETE_MAX);
        let reserve_unitaire = capacite
            .checked_mul(TAILLE_NOTIFICATION_COMPLETE_MAX)
            .ok_or(ErreurFluxNord::TamponPlein)?;
        let reserve_totale = self
            .octets_reserves
            .load(Ordering::Acquire)
            .checked_add(reserve_unitaire)
            .ok_or(ErreurFluxNord::TamponPlein)?;
        if reserve_totale > TAILLE_FILES_ABONNES_MAX {
            return Err(ErreurFluxNord::TamponPlein);
        }
        let identifiant = self
            .prochain
            .checked_add(1)
            .ok_or(ErreurFluxNord::CapaciteAbsente)?;
        let (emetteur, recepteur) = sync_channel(capacite);
        let abonnement = AbonnementNord {
            identifiant: IdentifiantAbonnement(identifiant),
            session: session.identifiant.clone(),
            filtre: demande.clone(),
        };
        if let Some(debut) = demande.depuis {
            let tampon = self
                .tampon
                .lock()
                .map_err(|_| ErreurFluxNord::Indisponible)?;
            let evenements = if tampon.is_empty()
                && demande.protocole == ProtocoleSouscriptionNord::RestconfSse
            {
                Vec::new()
            } else {
                tampon
                    .rejouer(demande.protocole, Some(debut), demande.jusqua)?
                    .evenements
            };
            drop(tampon);
            for evenement in evenements {
                if !filtre_correspond(&demande.filtre, &evenement.notification) {
                    continue;
                }
                emetteur
                    .try_send(EvenementLivraisonNord::Notification(evenement))
                    .map_err(|_| ErreurFluxNord::TamponPlein)?;
            }
            if demande.protocole != ProtocoleSouscriptionNord::RestconfSse {
                emetteur
                    .try_send(EvenementLivraisonNord::RejeuTermine)
                    .map_err(|_| ErreurFluxNord::TamponPlein)?;
            }
        }
        self.prochain = identifiant;
        self.octets_reserves
            .store(reserve_totale, Ordering::Release);
        self.abonnements.push(AbonneInterne {
            abonnement: abonnement.clone(),
            session,
            emetteur: Mutex::new(Some(emetteur)),
            reserve: reserve_unitaire,
        });
        Ok((abonnement, recepteur))
    }

    /// Publie un événement avec filtrage NACM individuel et bilan explicite, sans perte silencieuse.
    pub fn publier(
        &self,
        evenement: EvenementNord,
    ) -> Result<ResultatPublicationNord, ErreurFluxNord> {
        verifier_notification(&evenement)?;
        if evenement.notification.flux != nom_flux(evenement.flux) {
            return Err(ErreurFluxNord::FluxInconnu);
        }
        self.tampon
            .lock()
            .map_err(|_| ErreurFluxNord::Indisponible)?
            .ajouter(evenement.clone())?;
        let Some(moteur) = &self.moteur_nacm else {
            return Err(ErreurFluxNord::AccesRefuse);
        };
        let Ok(moteur) = moteur.read() else {
            return Err(ErreurFluxNord::AccesRefuse);
        };
        let mut bilan = ResultatPublicationNord::default();
        for abonne in &self.abonnements {
            if abonne.abonnement.filtre.flux != evenement.flux {
                continue;
            }
            if !filtre_correspond(&abonne.abonnement.filtre.filtre, &evenement.notification) {
                bilan.filtrees = bilan.filtrees.saturating_add(1);
                continue;
            }
            if !matches!(
                moteur.autoriser_notification(&abonne.session.nacm, &evenement.notification),
                Ok(crate::nacm::DecisionNacm::Permis)
            ) {
                bilan.terminees = bilan.terminees.saturating_add(1);
                if let Ok(mut canal) = abonne.emetteur.lock()
                    && let Some(emetteur) = canal.take()
                {
                    let _ = emetteur.try_send(EvenementLivraisonNord::EtatChangement(
                        EtatSouscriptionNord::Terminee,
                    ));
                    self.octets_reserves
                        .fetch_sub(abonne.reserve, Ordering::AcqRel);
                }
                continue;
            }
            let livraison = EvenementLivraisonNord::Notification(evenement.clone());
            let Ok(mut canal) = abonne.emetteur.lock() else {
                bilan.terminees = bilan.terminees.saturating_add(1);
                continue;
            };
            let Some(emetteur) = canal.as_ref() else {
                continue;
            };
            match emetteur.try_send(livraison) {
                Ok(()) => bilan.mises_en_file = bilan.mises_en_file.saturating_add(1),
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    bilan.terminees = bilan.terminees.saturating_add(1);
                    canal.take();
                    self.octets_reserves
                        .fetch_sub(abonne.reserve, Ordering::AcqRel);
                }
            }
        }
        Ok(bilan)
    }

    /// Supprime l'abonnement appartenant à la session authentifiée.
    pub fn supprimer(
        &mut self,
        identifiant: IdentifiantAbonnement,
        session: SessionNord,
    ) -> Result<(), ErreurFluxNord> {
        let Some(index) = self
            .abonnements
            .iter()
            .position(|a| a.abonnement.identifiant == identifiant)
        else {
            return Err(ErreurFluxNord::AbonnementInconnu);
        };
        if self.abonnements[index].session.identifiant != session.identifiant {
            return Err(ErreurFluxNord::AccesRefuse);
        }
        let abonne = self.abonnements.remove(index);
        if let Ok(mut emetteur) = abonne.emetteur.lock()
            && emetteur.take().is_some()
        {
            self.octets_reserves
                .fetch_sub(abonne.reserve, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Modifie une souscription RFC 8639; aucun événement filtré ne précède la réponse RPC.
    pub fn modifier(
        &mut self,
        identifiant: IdentifiantAbonnement,
        session: &SessionNord,
        filtre: DemandeSouscriptionNord,
    ) -> Result<AbonnementNord, ErreurFluxNord> {
        verifier_demande(session, &filtre)?;
        let Some(abonne) = self
            .abonnements
            .iter_mut()
            .find(|a| a.abonnement.identifiant == identifiant)
        else {
            return Err(ErreurFluxNord::AbonnementInconnu);
        };
        if abonne.session.identifiant != session.identifiant {
            return Err(ErreurFluxNord::AccesRefuse);
        }
        if filtre.protocole != ProtocoleSouscriptionNord::Netconf8639 {
            return Err(ErreurFluxNord::DemandeInvalide);
        }
        let evenement = EvenementLivraisonNord::EtatChangement(EtatSouscriptionNord::Modifiee);
        if abonne
            .emetteur
            .lock()
            .ok()
            .and_then(|emetteur| emetteur.as_ref()?.try_send(evenement).ok())
            .is_none()
        {
            return Err(ErreurFluxNord::TamponPlein);
        }
        abonne.abonnement.filtre = filtre;
        Ok(abonne.abonnement.clone())
    }

    /// Termine une souscription; aucun événement ne suit le retour positif.
    pub fn terminer(
        &mut self,
        identifiant: IdentifiantAbonnement,
        session: &SessionNord,
    ) -> Result<(), ErreurFluxNord> {
        self.supprimer(identifiant, session.clone())
    }

    /// Résilie une souscription par action administrative avec marqueur d'état.
    pub fn tuer(&mut self, identifiant: IdentifiantAbonnement) -> Result<(), ErreurFluxNord> {
        let Some(index) = self
            .abonnements
            .iter()
            .position(|a| a.abonnement.identifiant == identifiant)
        else {
            return Err(ErreurFluxNord::AbonnementInconnu);
        };
        let abonne = self.abonnements.remove(index);
        if let Ok(mut emetteur) = abonne.emetteur.lock()
            && let Some(emetteur) = emetteur.take()
        {
            let _ = emetteur.try_send(EvenementLivraisonNord::EtatChangement(
                EtatSouscriptionNord::Terminee,
            ));
            self.octets_reserves
                .fetch_sub(abonne.reserve, Ordering::AcqRel);
        }
        Ok(())
    }
}

fn verifier_demande(
    session: &SessionNord,
    demande: &DemandeSouscriptionNord,
) -> Result<(), ErreurFluxNord> {
    if session.identifiant.is_empty()
        || session.identifiant.len() > 16 * 1024
        || session.nacm.utilisateur.len() > 16 * 1024
        || demande.capacite_file == 0
        || demande.capacite_file > 4096
        || demande
            .depuis
            .zip(demande.jusqua)
            .is_some_and(|(debut, fin)| fin <= debut)
    {
        return Err(ErreurFluxNord::DemandeInvalide);
    }
    if demande.protocole == ProtocoleSouscriptionNord::RestconfSse && !session.transport_securise {
        return Err(ErreurFluxNord::AccesRefuse);
    }
    match &demande.filtre {
        FiltreNotificationNord::SousArbreXml(v) if v.len() > 16 * 1024 => {
            Err(ErreurFluxNord::DemandeInvalide)
        }
        FiltreNotificationNord::XPath(v) if v.len() > 16 * 1024 => {
            Err(ErreurFluxNord::DemandeInvalide)
        }
        _ => Ok(()),
    }
}

fn verifier_notification(evenement: &EvenementNord) -> Result<(), ErreurFluxNord> {
    let n = &evenement.notification;
    if n.contenu.is_empty()
        || n.contenu.len() > TAILLE_NOTIFICATION_COMPLETE_MAX
        || n.flux.len() > 256
        || n.module.len() > 16 * 1024
        || n.nom.len() > 16 * 1024
        || n.espace_noms.as_ref().is_some_and(|v| v.len() > 16 * 1024)
    {
        return Err(ErreurFluxNord::TamponPlein);
    }
    Ok(())
}

fn nom_flux(flux: FluxEvenementsNord) -> &'static str {
    match flux {
        FluxEvenementsNord::Netconf => "NETCONF",
        FluxEvenementsNord::Alarmes => "alarmes",
        FluxEvenementsNord::Audit => "audit",
    }
}

fn filtre_correspond(filtre: &FiltreNotificationNord, notification: &NotificationNord) -> bool {
    match filtre {
        FiltreNotificationNord::Aucun => true,
        FiltreNotificationNord::SousArbreXml(v) => std::str::from_utf8(&notification.contenu)
            .ok()
            .zip(std::str::from_utf8(v).ok())
            .is_some_and(|(contenu, motif)| contenu.contains(motif.trim())),
        FiltreNotificationNord::XPath(v) => {
            let cible = v.rsplit('/').find(|s| !s.is_empty()).unwrap_or(v);
            std::str::from_utf8(&notification.contenu)
                .ok()
                .is_some_and(|c| c.contains(cible))
        }
    }
}

fn moteur_nacm_defaut() -> Result<crate::nacm::MoteurNacm, crate::nacm::ErreurNacm> {
    crate::nacm::MoteurNacm::charger(
        crate::nacm::ReglesEnVigueur {
            generation: 1,
            actif: false,
            configuration_operationnelle: true,
            groupes_externes_actifs: false,
            exec_defaut: crate::nacm::DecisionNacm::Refuse,
            lecture_defaut: crate::nacm::DecisionNacm::Refuse,
            ecriture_defaut: crate::nacm::DecisionNacm::Refuse,
            listes: Vec::new(),
        },
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        DateHeureNord, EVENEMENTS_REJEU_MAX, EncodageNotificationNord, ErreurFluxNord,
        EvenementNord, FluxEvenementsNord, GestionnaireSouscriptionsNord, NotificationNord,
        ProtocoleSouscriptionNord, TAILLE_FILE_ABONNE_MAX, TAILLE_FILES_ABONNES_MAX,
        TAILLE_TAMPON_REJEU_MAX, TamponRejeuNord, moteur_nacm_defaut, verifier_budget_file_abonne,
    };
    use std::sync::{Arc, RwLock};

    fn evenement(id: u64, heure: i64) -> EvenementNord {
        EvenementNord {
            id,
            flux: FluxEvenementsNord::Netconf,
            heure: DateHeureNord(heure),
            notification: NotificationNord {
                flux: "NETCONF".to_owned(),
                module: "test".to_owned(),
                heure_evenement: DateHeureNord(heure),
                espace_noms: None,
                nom: "event".to_owned(),
                contenu: vec![b'x'],
                encodage: EncodageNotificationNord::Xml,
            },
        }
    }

    fn session_test() -> super::SessionNord {
        super::SessionNord {
            identifiant: "session-test".to_owned(),
            nacm: crate::nacm::SessionNacm::authentifiee("operateur-test".to_owned(), Vec::new()),
            transport_securise: true,
        }
    }

    fn demande_test(protocole: ProtocoleSouscriptionNord) -> super::DemandeSouscriptionNord {
        super::DemandeSouscriptionNord {
            flux: FluxEvenementsNord::Netconf,
            filtre: super::FiltreNotificationNord::Aucun,
            depuis: None,
            jusqua: None,
            encodage: EncodageNotificationNord::Xml,
            capacite_file: 1,
            protocole,
        }
    }

    #[test]
    fn tampon_refuse_une_capacite_nulle() {
        assert!(matches!(
            TamponRejeuNord::nouveau(0, 32),
            Err(ErreurFluxNord::CapaciteAbsente)
        ));
    }

    #[test]
    fn fenetre_rfc8639_exclut_exactement_ses_deux_bornes() {
        let mut tampon = TamponRejeuNord::nouveau(4, 16).expect("la capacité du test est valide");
        for id in 1..=3 {
            tampon
                .ajouter(evenement(id, id as i64))
                .expect("l'événement tient dans le tampon");
        }
        let resultat = tampon
            .rejouer(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(1)),
                Some(DateHeureNord(3)),
            )
            .expect("la fenêtre temporelle est valide");
        assert_eq!(resultat.evenements.len(), 1);
        assert_eq!(resultat.evenements[0].heure, DateHeureNord(2));
        assert_eq!(resultat.replay_start_time_revision, None);
    }

    #[test]
    fn rejeu_rfc8639_revise_un_depart_purge_et_repond_avec_watermark() {
        let mut tampon = TamponRejeuNord::nouveau(2, 16).expect("la capacité du test est valide");
        tampon.ajouter(evenement(1, 1)).expect("l'événement tient");
        tampon.ajouter(evenement(2, 2)).expect("l'événement tient");
        tampon.ajouter(evenement(3, 3)).expect("l'événement tient");
        let resultat = tampon
            .rejouer(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(0)),
                None,
            )
            .expect("un départ purgé est révisé si l'historique reste disponible");
        assert_eq!(resultat.replay_start_time_revision, Some(DateHeureNord(1)));
        assert_eq!(resultat.evenements.len(), 2);
        assert_eq!(resultat.evenements[0].heure, DateHeureNord(2));
        assert_eq!(resultat.evenements[1].heure, DateHeureNord(3));
    }

    #[test]
    fn rejeu_rfc8639_sans_watermark_est_refuse_explicitement() {
        let mut tampon = TamponRejeuNord::nouveau(2, 16).expect("la capacité du test est valide");
        tampon.ajouter(evenement(1, 1)).expect("l'événement tient");
        assert!(matches!(
            tampon.rejouer(
                ProtocoleSouscriptionNord::Netconf8639,
                Some(DateHeureNord(0)),
                None,
            ),
            Err(ErreurFluxNord::RejeuNonDisponible)
        ));
    }

    #[test]
    fn budget_abonne_est_refuse_avant_depassement_de_la_borne_octets() {
        assert!(matches!(
            verifier_budget_file_abonne(TAILLE_FILE_ABONNE_MAX, 0, 1),
            Err(ErreurFluxNord::TamponPlein)
        ));
        assert!(matches!(
            verifier_budget_file_abonne(0, TAILLE_FILES_ABONNES_MAX, 1),
            Err(ErreurFluxNord::TamponPlein)
        ));
        assert_eq!(verifier_budget_file_abonne(10, 20, 30), Ok((40, 50)));
    }

    #[test]
    fn mesure_rejeu_a_la_capacite_maximale() {
        let mut tampon = TamponRejeuNord::nouveau(EVENEMENTS_REJEU_MAX, TAILLE_TAMPON_REJEU_MAX)
            .expect("les plafonds du contrat sont valides");
        for id in 1..=EVENEMENTS_REJEU_MAX as u64 {
            let mut event = evenement(id, id as i64);
            event.notification.contenu = (0..6_710)
                .map(|indice| ((indice + id as usize) % 251) as u8)
                .collect();
            tampon
                .ajouter(event)
                .expect("chaque événement tient dans le tampon maximal");
        }
        let debut = std::time::Instant::now();
        let resultat = tampon
            .rejouer(
                ProtocoleSouscriptionNord::RestconfSse,
                Some(DateHeureNord(1)),
                None,
            )
            .expect("le rejeu RESTCONF inclusif est disponible");
        let duree = debut.elapsed();
        assert_eq!(resultat.evenements.len(), EVENEMENTS_REJEU_MAX);
        println!("rejeu-{}-evenements: {:?}", EVENEMENTS_REJEU_MAX, duree);
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn saturation_du_tampon_evince_les_evenements_les_plus_anciens() {
        let mut tampon = TamponRejeuNord::nouveau(2, 16).expect("la capacité est valide");
        assert!(tampon.ajouter(evenement(1, 10)).is_ok());
        assert!(tampon.ajouter(evenement(2, 20)).is_ok());
        assert!(tampon.ajouter(evenement(3, 30)).is_ok());
        let ids = tampon
            .depuis(DateHeureNord(20))
            .map(|liste| liste.into_iter().map(|e| e.id).collect::<Vec<_>>());
        assert_eq!(ids, Ok(vec![2, 3]));
    }

    // exigence: RFC8341-3.4.5-MUST-3
    #[test]
    fn publication_livre_levenement_sur_la_file_de_labonne() {
        let moteur = moteur_nacm_defaut().expect("la configuration par défaut est valide");
        let mut gestionnaire =
            GestionnaireSouscriptionsNord::avec_moteur_nacm(Arc::new(RwLock::new(moteur)));
        let session = super::SessionNord {
            identifiant: "session-locale-test".to_owned(),
            nacm: crate::nacm::SessionNacm::authentifiee("operateur-test".to_owned(), Vec::new()),
            transport_securise: true,
        };
        let demande = super::DemandeSouscriptionNord {
            flux: FluxEvenementsNord::Netconf,
            filtre: super::FiltreNotificationNord::Aucun,
            depuis: None,
            jusqua: None,
            encodage: EncodageNotificationNord::Xml,
            capacite_file: 1,
            protocole: ProtocoleSouscriptionNord::Netconf8639,
        };
        let abonnement = gestionnaire.abonner(session, demande);
        assert!(abonnement.is_ok());
        if let Ok((_, recepteur)) = abonnement {
            let resultat = gestionnaire.publier(evenement(1, 10));
            assert!(resultat.is_ok_and(|bilan| bilan.mises_en_file == 1));
            assert!(matches!(
                recepteur.try_recv(),
                Ok(super::EvenementLivraisonNord::Notification(_))
            ));
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn demandes_et_sessions_nexposent_pas_les_identifiants_en_debug() {
        let session = session_test();
        let demande = demande_test(ProtocoleSouscriptionNord::Netconf8639);
        let abonnement = super::AbonnementNord {
            identifiant: super::IdentifiantAbonnement(4),
            session: session.identifiant.clone(),
            filtre: demande.clone(),
        };
        assert!(!format!("{session:?}{demande:?}{abonnement:?}").contains("session-test"));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn tampon_refuse_les_evenements_trop_grands_et_les_identifiants_repetes() {
        let mut tampon = TamponRejeuNord::nouveau(2, 16).expect("la capacité est valide");
        let mut trop_grand = evenement(1, 1);
        trop_grand.notification.contenu = vec![b'x'; 17];
        assert_eq!(tampon.ajouter(trop_grand), Err(ErreurFluxNord::TamponPlein));
        assert!(tampon.ajouter(evenement(2, 2)).is_ok());
        assert_eq!(
            tampon.ajouter(evenement(2, 3)),
            Err(ErreurFluxNord::Encodage)
        );
        assert_eq!(
            tampon.depuis(DateHeureNord(1)),
            Err(ErreurFluxNord::RejeuNonDisponible)
        );
    }

    // exigence: RFC5277-3.4-MUST-1
    #[test]
    fn rejeu_refuse_une_fenetre_invalide_et_un_depart_purge_hors_rfc8639() {
        let mut tampon = TamponRejeuNord::nouveau(1, 16).expect("la capacité est valide");
        assert!(tampon.ajouter(evenement(1, 10)).is_ok());
        assert!(tampon.ajouter(evenement(2, 20)).is_ok());
        assert_eq!(
            tampon.rejouer(
                ProtocoleSouscriptionNord::RestconfSse,
                Some(DateHeureNord(30)),
                Some(DateHeureNord(20)),
            ),
            Err(ErreurFluxNord::DemandeInvalide)
        );
        assert_eq!(
            tampon.rejouer(
                ProtocoleSouscriptionNord::Netconf5277,
                Some(DateHeureNord(10)),
                None,
            ),
            Err(ErreurFluxNord::RejeuNonDisponible)
        );
    }

    // exigence: RFC8639-2.4.4-MUST-1
    #[test]
    fn cycle_de_vie_verifie_proprietaire_et_emet_les_marqueurs() {
        let mut gestionnaire = GestionnaireSouscriptionsNord::default();
        let (abonnement, recepteur) = gestionnaire
            .abonner(
                session_test(),
                demande_test(ProtocoleSouscriptionNord::Netconf8639),
            )
            .expect("la demande est valide");
        assert_eq!(
            gestionnaire.supprimer(abonnement.identifiant, session_test()),
            Ok(())
        );
        assert_eq!(
            recepteur.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        );

        let (autre, rx) = gestionnaire
            .abonner(
                session_test(),
                demande_test(ProtocoleSouscriptionNord::Netconf8639),
            )
            .expect("un nouvel abonnement est permis");
        let mauvais_proprietaire = super::SessionNord {
            identifiant: "autre-session".to_owned(),
            ..session_test()
        };
        assert_eq!(
            gestionnaire.supprimer(autre.identifiant, mauvais_proprietaire.clone()),
            Err(ErreurFluxNord::AccesRefuse)
        );
        let mut nouvelle_demande = demande_test(ProtocoleSouscriptionNord::Netconf8639);
        nouvelle_demande.filtre = super::FiltreNotificationNord::XPath("/x".to_owned());
        assert!(
            gestionnaire
                .modifier(autre.identifiant, &session_test(), nouvelle_demande)
                .is_ok()
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(super::EvenementLivraisonNord::EtatChangement(
                super::EtatSouscriptionNord::Modifiee
            ))
        ));
        assert_eq!(gestionnaire.tuer(autre.identifiant), Ok(()));
        assert!(matches!(
            rx.try_recv(),
            Ok(super::EvenementLivraisonNord::EtatChangement(
                super::EtatSouscriptionNord::Terminee
            ))
        ));
    }

    // exigence: RFC8639-2.6-MUST-1
    #[test]
    fn publication_applique_filtre_flux_et_respecte_les_files_bornees() {
        let mut gestionnaire = GestionnaireSouscriptionsNord::default();
        let mut demande = demande_test(ProtocoleSouscriptionNord::Netconf8639);
        demande.filtre = super::FiltreNotificationNord::XPath("/x".to_owned());
        let (_, recepteur) = gestionnaire
            .abonner(session_test(), demande)
            .expect("la demande est valide");
        let premier = gestionnaire.publier(evenement(1, 1));
        assert!(premier.is_ok_and(|b| b.mises_en_file == 1));
        let second = gestionnaire.publier(evenement(2, 2));
        assert!(second.is_ok_and(|b| b.terminees == 1));
        assert!(matches!(
            recepteur.try_recv(),
            Ok(super::EvenementLivraisonNord::Notification(_))
        ));
        let mut mauvais_flux = evenement(3, 3);
        mauvais_flux.notification.flux = "audit".to_owned();
        assert_eq!(
            gestionnaire.publier(mauvais_flux),
            Err(ErreurFluxNord::FluxInconnu)
        );
    }

    // exigence: RFC8341-3.4.5-MUST-3
    #[test]
    fn retrait_du_droit_nacm_termine_labonnement_avant_la_notification_suivante() {
        let moteur_initial = moteur_nacm_defaut().expect("le moteur de départ est valide");
        let moteur_partage = Arc::new(RwLock::new(moteur_initial));
        let mut gestionnaire =
            GestionnaireSouscriptionsNord::avec_moteur_nacm(Arc::clone(&moteur_partage));
        let (_, recepteur) = gestionnaire
            .abonner(
                session_test(),
                demande_test(ProtocoleSouscriptionNord::Netconf8639),
            )
            .expect("la souscription est valide");
        assert!(gestionnaire.publier(evenement(1, 1)).is_ok());
        assert!(matches!(
            recepteur.try_recv(),
            Ok(super::EvenementLivraisonNord::Notification(_))
        ));

        let moteur_refus = crate::nacm::MoteurNacm::charger(
            crate::nacm::ReglesEnVigueur {
                generation: 2,
                actif: true,
                configuration_operationnelle: true,
                groupes_externes_actifs: false,
                exec_defaut: crate::nacm::DecisionNacm::Refuse,
                lecture_defaut: crate::nacm::DecisionNacm::Refuse,
                ecriture_defaut: crate::nacm::DecisionNacm::Refuse,
                listes: Vec::new(),
            },
            None,
        )
        .expect("le moteur mis à jour est valide");
        if let Ok(mut moteur) = moteur_partage.write() {
            *moteur = moteur_refus;
        }
        let resultat = gestionnaire.publier(evenement(2, 2));
        assert!(resultat.is_ok_and(|bilan| bilan.terminees == 1));
        assert_eq!(
            recepteur.try_recv(),
            Ok(super::EvenementLivraisonNord::EtatChangement(
                super::EtatSouscriptionNord::Terminee
            ))
        );
        assert_eq!(
            recepteur.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        );
    }
}
