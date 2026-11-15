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

/// Encode le contenu d'une notification RESTCONF complète comme bloc SSE, sans champs `id`/`event`.
///
/// La sortie doit conserver l'enveloppe `ietf-restconf:notification`, `eventTime` au premier niveau
/// et le payload XML ou JSON validé par le sérialiseur YANG. La taille complète est validée avant
/// allocation; `start-time` est le seul curseur de reprise.
pub fn encoder_sse(evenement: &EvenementNord) -> Result<String, ErreurEvenementRestconf> {
    let contenu = std::str::from_utf8(&evenement.notification.contenu)
        .map_err(|_| ErreurEvenementRestconf::Encodage)?;
    let limite = TAILLE_SSE_MAX.min(crate::notifications::TAILLE_NOTIFICATION_COMPLETE_MAX);
    if contenu.len() > limite {
        return Err(ErreurEvenementRestconf::TailleDepassee { maximum: limite });
    }
    let lignes = contenu.bytes().filter(|octet| *octet == b'\n').count() + 1;
    let taille_sortie = contenu
        .len()
        .checked_add(
            lignes
                .checked_mul(7)
                .ok_or(ErreurEvenementRestconf::TailleDepassee { maximum: limite })?,
        )
        .and_then(|taille| taille.checked_add(1))
        .ok_or(ErreurEvenementRestconf::TailleDepassee { maximum: limite })?;
    if taille_sortie > limite {
        return Err(ErreurEvenementRestconf::TailleDepassee { maximum: limite });
    }
    let mut sortie = String::with_capacity(taille_sortie);
    for ligne in contenu.split('\n') {
        sortie.push_str("data: ");
        sortie.push_str(ligne);
        sortie.push('\n');
    }
    sortie.push('\n');
    Ok(sortie)
}

#[cfg(test)]
mod tests {
    use super::{
        ErreurEvenementRestconf, EtatServeur, TAILLE_SSE_MAX, decouvrir_flux, encoder_sse,
        est_chemin_flux, reponse_flux_indisponible,
    };
    use crate::notifications::{
        DateHeureNord, EncodageNotificationNord, EvenementNord, FluxEvenementsNord,
        NotificationNord,
    };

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

    // exigence: RFC8040-4.8.7-MUST-1
    #[test]
    fn la_decouverte_refuse_un_service_indisponible() {
        let etat = EtatServeur {
            evenements_disponibles: false,
            session_autorisee: true,
        };
        assert!(matches!(
            decouvrir_flux(&etat),
            Err(ErreurEvenementRestconf::Indisponible)
        ));
    }

    // exigence: RFC8040-6.4-MUST-1
    #[test]
    fn chemin_flux_borne_le_nom_et_refuse_les_chemins_vides() {
        assert!(!est_chemin_flux("/restconf/streams/"));
        assert!(!est_chemin_flux(&format!(
            "/restconf/streams/{}",
            "x".repeat(257)
        )));
        assert!(est_chemin_flux(&format!(
            "/restconf/streams/{}",
            "x".repeat(256)
        )));
    }

    // exigence: RFC8040-6.4-MUST-1
    #[test]
    fn encodage_sse_refuse_les_octets_invalides_et_une_sortie_trop_grande() {
        let evenement = |contenu: Vec<u8>| EvenementNord {
            id: 1,
            flux: FluxEvenementsNord::Netconf,
            heure: DateHeureNord(1),
            notification: NotificationNord {
                flux: "NETCONF".to_owned(),
                module: "test".to_owned(),
                heure_evenement: DateHeureNord(1),
                espace_noms: None,
                nom: "event".to_owned(),
                contenu,
                encodage: EncodageNotificationNord::Xml,
            },
        };
        assert_eq!(
            encoder_sse(&evenement(vec![0xff])),
            Err(ErreurEvenementRestconf::Encodage)
        );
        assert!(matches!(
            encoder_sse(&evenement(vec![b'x'; TAILLE_SSE_MAX])),
            Err(ErreurEvenementRestconf::TailleDepassee { .. })
        ));
    }

    // exigence: RFC8040-4.8.7-MUST-2
    #[test]
    fn reponse_temporaire_annonce_le_type_sse_et_le_cache() {
        let reponse = reponse_flux_indisponible();
        assert_eq!(
            reponse.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            reponse
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
    }
}
