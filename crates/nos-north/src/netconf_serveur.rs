//! Serveur NETCONF.

pub mod operations;
pub mod session;

use std::sync::Arc;

use crate::erreurs::ErreurNord;
use crate::tls::ContextePortes;
use session::{ConfigSsh, ServeurSsh};

/// Démarre la porte NETCONF : écouteur SSH (`session::demarrer_serveur_ssh`) qui sert le sous-système
/// `netconf` avec `operations::OperationsNetconf`. Corps : WP427.
///
/// # Erreurs
///
/// [`ErreurNord::Tls`] : clé d'hôte absente ou illisible, adresse occupée (le message nomme la porte
/// `netconf`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::netconf_serveur::{demarrer, session::ConfigSsh};
///
/// # async fn exemple(c: ConfigSsh, x: Arc<nos_north::tls::ContextePortes>) -> Result<(), nos_north::erreurs::ErreurNord> {
/// let s = demarrer(&c, x).await?;
/// s.arreter().await;
/// # Ok(()) }
/// ```
pub async fn demarrer(
    _config: &ConfigSsh,
    _contexte: Arc<ContextePortes>,
) -> Result<ServeurSsh, ErreurNord> {
    unimplemented!("WP427")
}
