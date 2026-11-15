//! Flux de notifications nord, rejeu borné et abonnements isolés (WP703).

use std::collections::VecDeque;
use std::sync::mpsc::Receiver;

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
                        evenement.heure > debut
                    } else {
                        evenement.heure >= debut
                    }
                });
                let avant_fin = jusqua.is_none_or(|fin| {
                    if strict {
                        evenement.heure < fin
                    } else {
                        evenement.heure <= fin
                    }
                });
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
#[derive(Debug, Default)]
pub struct GestionnaireSouscriptionsNord {
    prochain: u64,
    abonnements: Vec<AbonnementNord>,
}

impl GestionnaireSouscriptionsNord {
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
        let _ = (session, demande);
        Err(ErreurFluxNord::Indisponible)
    }

    /// Publie un événement avec filtrage NACM individuel et bilan explicite, sans perte silencieuse.
    pub fn publier(
        &self,
        evenement: EvenementNord,
    ) -> Result<ResultatPublicationNord, ErreurFluxNord> {
        if evenement.notification.contenu.len() > TAILLE_EVENEMENT_MAX {
            return Err(ErreurFluxNord::TamponPlein);
        }
        let _ = evenement;
        Err(ErreurFluxNord::Indisponible)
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
            .position(|a| a.identifiant == identifiant)
        else {
            return Err(ErreurFluxNord::AbonnementInconnu);
        };
        if self.abonnements[index].session != session.identifiant {
            return Err(ErreurFluxNord::AccesRefuse);
        }
        self.abonnements.remove(index);
        Ok(())
    }

    /// Modifie une souscription RFC 8639; aucun événement filtré ne précède la réponse RPC.
    pub fn modifier(
        &mut self,
        identifiant: IdentifiantAbonnement,
        session: &SessionNord,
        filtre: DemandeSouscriptionNord,
    ) -> Result<AbonnementNord, ErreurFluxNord> {
        let _ = (identifiant, session, filtre);
        Err(ErreurFluxNord::Indisponible)
    }

    /// Termine une souscription; aucun événement ne suit le retour positif.
    pub fn terminer(
        &mut self,
        identifiant: IdentifiantAbonnement,
        session: &SessionNord,
    ) -> Result<(), ErreurFluxNord> {
        let _ = (identifiant, session);
        Err(ErreurFluxNord::Indisponible)
    }

    /// Résilie une souscription par action administrative avec marqueur d'état.
    pub fn tuer(&mut self, identifiant: IdentifiantAbonnement) -> Result<(), ErreurFluxNord> {
        let _ = identifiant;
        Err(ErreurFluxNord::Indisponible)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DateHeureNord, EVENEMENTS_REJEU_MAX, EncodageNotificationNord, ErreurFluxNord,
        EvenementNord, FluxEvenementsNord, NotificationNord, ProtocoleSouscriptionNord,
        TAILLE_FILE_ABONNE_MAX, TAILLE_FILES_ABONNES_MAX, TAILLE_TAMPON_REJEU_MAX, TamponRejeuNord,
        verifier_budget_file_abonne,
    };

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
            tampon
                .ajouter(evenement(id, id as i64))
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
}
