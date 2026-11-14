//! Flux de notifications nord, rejeu borné et abonnements isolés (WP703).

use std::collections::VecDeque;

pub use crate::erreurs::ErreurFluxNord;

/// Limite maximale par défaut du tampon de rejeu, en événements.
pub const EVENEMENTS_REJEU_MAX: usize = 10_000;
/// Limite maximale par défaut de la charge utile d'un événement, en octets.
pub const TAILLE_EVENEMENT_MAX: usize = 1024 * 1024;
/// Borne totale du tampon de rejeu, indépendante du nombre d'abonnés.
pub const TAILLE_TAMPON_REJEU_MAX: usize = 64 * 1024 * 1024;

/// Instant UTC d'un événement nord, en nanosecondes depuis l'époque Unix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateHeureNord(pub i64);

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
}

impl std::fmt::Debug for NotificationNord {
    /// Ne révèle pas le corps de la notification.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationNord")
            .field("flux", &self.flux)
            .field("heure_evenement", &self.heure_evenement)
            .field("espace_noms", &self.espace_noms)
            .field("nom", &self.nom)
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
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Filtres de sélection d'un abonnement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiltreEvenements {
    /// Flux demandé.
    pub flux: FluxEvenementsNord,
    /// Nom de flux public optionnel, contrôlé avant allocation.
    pub nom: String,
    /// Rejeu à partir de cet instant inclus.
    pub depuis: Option<DateHeureNord>,
    /// Arrêt à cet instant inclus.
    pub jusqua: Option<DateHeureNord>,
    /// Capacité maximale de la file dédiée à cet abonné.
    pub capacite_file: usize,
}

/// Identité authentifiée et figée d'un client nord.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNord {
    /// Identifiant de session opaque.
    pub identifiant: String,
    /// Session NACM capturée au début de la requête.
    pub nacm: crate::nacm::SessionNacm,
    /// Transport chiffré ou socket local de récupération.
    pub transport_securise: bool,
}

/// Identifiant opaque d'abonnement nord.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentifiantAbonnement(pub u64);

/// Abonnement détenu par une session nord.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbonnementNord {
    /// Identifiant attribué par le gestionnaire.
    pub identifiant: IdentifiantAbonnement,
    /// Session propriétaire.
    pub session: String,
    /// Filtre retenu.
    pub filtre: FiltreEvenements,
}

/// Tampon FIFO de rejeu borné en nombre d'événements et en octets.
#[derive(Debug, Clone)]
pub struct TamponRejeuNord {
    capacite: usize,
    octets_max: usize,
    octets: usize,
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

    /// Renvoie les événements datés à partir de l'instant inclus.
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
    /// Crée un abonnement authentifié; l'identité doit utiliser TLS/SSH ou la récupération locale.
    pub fn abonner(
        &mut self,
        session: SessionNord,
        filtre: FiltreEvenements,
    ) -> Result<AbonnementNord, ErreurFluxNord> {
        if !session.transport_securise
            || filtre.nom.len() > 256
            || filtre.capacite_file == 0
            || filtre.capacite_file > EVENEMENTS_REJEU_MAX
        {
            return Err(ErreurFluxNord::CapaciteAbsente);
        }
        if filtre.nom.is_empty() {
            return Err(ErreurFluxNord::FluxInconnu);
        }
        self.prochain = self
            .prochain
            .checked_add(1)
            .ok_or(ErreurFluxNord::CapaciteAbsente)?;
        let abonnement = AbonnementNord {
            identifiant: IdentifiantAbonnement(self.prochain),
            session: session.identifiant,
            filtre,
        };
        self.abonnements.push(abonnement.clone());
        Ok(abonnement)
    }

    /// Publie un événement et rend le nombre de sessions destinataires potentielles.
    pub fn publier(&self, evenement: EvenementNord) -> Result<usize, ErreurFluxNord> {
        if evenement.notification.contenu.len() > TAILLE_EVENEMENT_MAX {
            return Err(ErreurFluxNord::TamponPlein);
        }
        Ok(self
            .abonnements
            .iter()
            .filter(|a| a.filtre.flux == evenement.flux)
            .count())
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
}

#[cfg(test)]
mod tests {
    use super::{ErreurFluxNord, TamponRejeuNord};

    #[test]
    fn tampon_refuse_une_capacite_nulle() {
        assert!(matches!(
            TamponRejeuNord::nouveau(0, 32),
            Err(ErreurFluxNord::CapaciteAbsente)
        ));
    }
}
