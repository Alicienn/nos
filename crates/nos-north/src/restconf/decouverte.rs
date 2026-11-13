//! Découverte RESTCONF (contrat de WP402, J4) : `/.well-known/host-meta`, ressource API `/restconf`,
//! `yang-library-version`, `ietf-restconf-monitoring` (capacités), ressource de schéma (RFC 8040 §3.1,
//! §3.3, §9.3 ; `NSO-NB-RCDECOUVERTE-01`, `-02`).
//!
//! - `host-meta` : document XRD avec **un seul** lien `rel="restconf"` vers `/restconf`
//!   (`RFC8040-3.1-MUST-2`).
//! - Ressource API : `/restconf` ne contient que `data`, `operations`, `yang-library-version`
//!   (`RFC8040-3.3-MUST-1`) ; le flux d'événements n'est pas annoncé avant J7.
//! - Le module `ietf-restconf-monitoring` donne les capacités de [`capacites_restconf`].
//! - Ressource de schéma : texte YANG d'un module chargé (`Coeur::source_module`), type `application/yang`.
//!
//! Ces ressources ne demandent pas de `Content-Type` et n'acceptent que les paramètres `depth` et
//! `fields` (tout autre : `400`). Seules `GET`, `HEAD` et `OPTIONS` sont permises (`405` + `Allow`).
//! Le paramètre `filter` et la capacité `filter` viennent avec les flux, en J7. Corps : WP413.
//!
//! ```no_run
//! use nos_north::restconf::decouverte::traiter;
//!
//! # async fn exemple(c: &nos_north::tls::ContextePortes, r: &nos_north::restconf::donnees::RequeteRestconf) {
//! let reponse = traiter(c, r).await;
//! println!("{}", reponse.statut);
//! # }
//! ```

use super::donnees::{ReponseRestconf, RequeteRestconf};
use crate::tls::ContextePortes;

/// Valeur de `yang-library-version` annoncée (RFC 8040 §3.3.3, YANG library de la RFC 8525).
pub const VERSION_YANG_LIBRARY: &str = "2019-01-04";

/// Racine RESTCONF annoncée par `host-meta`.
pub const RACINE_RESTCONF: &str = "/restconf";

/// Traite `/.well-known/host-meta`, `/restconf`, `/restconf/yang-library-version`, les ressources de
/// `ietf-restconf-monitoring` et les ressources de schéma. Ne rend jamais d'erreur Rust.
///
/// ```no_run
/// use nos_north::restconf::decouverte::traiter;
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &nos_north::restconf::donnees::RequeteRestconf) {
/// let _ = traiter(c, r).await;
/// # }
/// ```
pub async fn traiter(_contexte: &ContextePortes, _requete: &RequeteRestconf) -> ReponseRestconf {
    unimplemented!("WP413")
}

/// Le document `host-meta` (XRD) : un seul lien `restconf` vers [`RACINE_RESTCONF`].
///
/// ```no_run
/// use nos_north::restconf::decouverte::host_meta;
///
/// assert!(host_meta().contains("restconf"));
/// ```
pub fn host_meta() -> String {
    unimplemented!("WP413")
}

/// Les capacités RESTCONF annoncées dans `ietf-restconf-monitoring` : `depth`, `fields`,
/// `with-defaults` (mode de base `explicit`) et `defaults`. Pas de `replay` ni de `start-time` avant
/// J7. Fonction écrite (liste fixe, `NSO-NB-RCDECOUVERTE-02`).
///
/// ```
/// use nos_north::restconf::decouverte::capacites_restconf;
///
/// assert!(capacites_restconf().iter().any(|c| c.ends_with("depth:1.0")));
/// ```
pub fn capacites_restconf() -> Vec<String> {
    [
        "urn:ietf:params:restconf:capability:depth:1.0",
        "urn:ietf:params:restconf:capability:fields:1.0",
        "urn:ietf:params:restconf:capability:with-defaults:1.0",
        "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
