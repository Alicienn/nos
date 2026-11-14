//! Découverte et encodage des flux RESTCONF Server-Sent Events (WP703).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

pub use crate::erreurs::ErreurEvenementRestconf;
use crate::notifications::{EvenementNord, FluxEvenementsNord};

/// Taille maximale d'un événement SSE encodé, en octets.
pub const TAILLE_SSE_MAX: usize = 1024 * 1024;

/// Vérifie le patron `/restconf/streams/{nom}` sans interpréter ou allouer le nom.
pub fn est_chemin_flux(chemin: &str) -> bool {
    let Some(nom) = chemin.strip_prefix("/restconf/streams/") else {
        return false;
    };
    !nom.is_empty() && !nom.contains('/') && nom.len() <= 256
}

/// Réponse temporaire tant que WP716 n'a pas raccordé le gestionnaire de souscriptions.
///
/// Le point d'entrée RESTCONF est déjà derrière l'authentification TLS et NACM. Un `503` ne
/// confirme donc jamais un abonnement qu'aucun producteur ne peut encore servir.
pub fn reponse_flux_indisponible() -> Response {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache")
        .header("retry-after", "1")
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
}

/// État minimal du serveur nécessaire à la découverte RFC 8040.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtatServeur {
    /// Indique que le service d'événements est prêt à accepter des abonnements.
    pub evenements_disponibles: bool,
    /// La session de consultation doit avoir été authentifiée et autorisée en amont.
    pub session_autorisee: bool,
}

/// Décrit les flux disponibles après autorisation de la session.
pub fn decouvrir_flux(
    etat: &EtatServeur,
) -> Result<Vec<FluxEvenementsNord>, ErreurEvenementRestconf> {
    if !etat.session_autorisee {
        return Err(ErreurEvenementRestconf::Nacm);
    }
    if !etat.evenements_disponibles {
        return Err(ErreurEvenementRestconf::Indisponible);
    }
    Ok(vec![
        FluxEvenementsNord::Netconf,
        FluxEvenementsNord::Alarmes,
        FluxEvenementsNord::Audit,
    ])
}

/// Encode un événement comme bloc SSE UTF-8 avec `id`, `event` et une ligne `data` par segment.
pub fn encoder_sse(evenement: &EvenementNord) -> Result<String, ErreurEvenementRestconf> {
    let payload = std::str::from_utf8(&evenement.notification.contenu)
        .map_err(|_| ErreurEvenementRestconf::Encodage)?;
    let nom_flux = match evenement.flux {
        FluxEvenementsNord::Netconf => "NETCONF",
        FluxEvenementsNord::Alarmes => "alarmes",
        FluxEvenementsNord::Audit => "audit",
    };
    let taille_entete = 16usize
        .saturating_add(evenement.id.to_string().len())
        .saturating_add(nom_flux.len());
    let taille_donnees = payload.split('\n').fold(0usize, |total, ligne| {
        total
            .saturating_add(7)
            .saturating_add(ligne.strip_suffix('\r').unwrap_or(ligne).len())
    });
    let taille_estimee = taille_entete
        .saturating_add(taille_donnees)
        .saturating_add(1);
    if taille_estimee > TAILLE_SSE_MAX {
        return Err(ErreurEvenementRestconf::TailleDepassee {
            maximum: TAILLE_SSE_MAX,
        });
    }
    let mut sortie = String::with_capacity(taille_estimee);
    sortie.push_str("id: ");
    sortie.push_str(&evenement.id.to_string());
    sortie.push_str("\nevent: ");
    sortie.push_str(nom_flux);
    sortie.push('\n');
    for ligne in payload.split('\n') {
        sortie.push_str("data: ");
        sortie.push_str(ligne.strip_suffix('\r').unwrap_or(ligne));
        sortie.push('\n');
        if sortie.len() > TAILLE_SSE_MAX {
            return Err(ErreurEvenementRestconf::TailleDepassee {
                maximum: TAILLE_SSE_MAX,
            });
        }
    }
    sortie.push('\n');
    if sortie.len() > TAILLE_SSE_MAX {
        return Err(ErreurEvenementRestconf::TailleDepassee {
            maximum: TAILLE_SSE_MAX,
        });
    }
    Ok(sortie)
}

#[cfg(test)]
mod tests {
    use super::{ErreurEvenementRestconf, EtatServeur, decouvrir_flux};

    #[test]
    fn la_decouverte_refuse_une_session_non_autorisee() {
        let etat = EtatServeur {
            evenements_disponibles: true,
            session_autorisee: false,
        };
        assert!(matches!(
            decouvrir_flux(&etat),
            Err(ErreurEvenementRestconf::Nacm)
        ));
    }
}
