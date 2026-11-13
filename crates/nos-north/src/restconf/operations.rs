//! RPC et actions RESTCONF (contrat de WP402, J4) : `/restconf/operations` (RFC 8040 §3.6, §4.4.2) et
//! actions invoquées par `POST` sur un nœud de données (RFC 8040 §3.6.2).
//!
//! Une RPC ou une action s'exécute par `Coeur::executer_operation` avec l'identité du client ; son
//! entrée est lue par `decoder_operation_json` (ou XML), sa sortie écrite par `encoder_operation_json`.
//! `200` avec corps si la sortie n'est pas vide, `204` sinon. Opération inconnue : `404` +
//! `invalid-value` ; méthode autre que `POST` (hors `GET` de la liste) : `405`. Corps : WP413.
//!
//! ```no_run
//! use nos_north::restconf::operations::traiter;
//!
//! # async fn exemple(c: &nos_north::tls::ContextePortes, r: &nos_north::restconf::donnees::RequeteRestconf) {
//! let reponse = traiter(c, r).await;
//! println!("{}", reponse.statut);
//! # }
//! ```

use super::donnees::{ReponseRestconf, RequeteRestconf};
use crate::tls::{CibleNord, ContextePortes};

/// Traite une requête sur `/restconf/operations[/...]` : `GET` de la liste des opérations,
/// `POST` d'une RPC. Ne rend jamais d'erreur Rust.
///
/// ```no_run
/// use nos_north::restconf::operations::traiter;
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &nos_north::restconf::donnees::RequeteRestconf) {
/// let _ = traiter(c, r).await;
/// # }
/// ```
pub async fn traiter(_contexte: &ContextePortes, _requete: &RequeteRestconf) -> ReponseRestconf {
    unimplemented!("WP413")
}

/// Exécute une **action** : `POST` sur le nœud de données qui la porte (`cible` est le chemin de
/// l'action, avec les clés des listes ancêtres). Appelée par `donnees::creer`.
///
/// ```no_run
/// use nos_north::restconf::operations::executer_action;
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &nos_north::restconf::donnees::RequeteRestconf, cible: &nos_north::tls::CibleNord) {
/// let _ = executer_action(c, r, cible).await;
/// # }
/// ```
pub async fn executer_action(
    _contexte: &ContextePortes,
    _requete: &RequeteRestconf,
    _cible: &CibleNord,
) -> ReponseRestconf {
    unimplemented!("WP413")
}
