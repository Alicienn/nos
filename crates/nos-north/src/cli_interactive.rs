//! CLI interactive.

pub mod analyse;
pub mod session;

use std::sync::Arc;

use crate::erreurs::ErreurNord;
use crate::netconf_serveur::session::{ConfigSsh, ServeurSsh};
use crate::tls::ContextePortes;

/// Démarre la porte CLI : même pile SSH que NETCONF, avec une `session::SessionCli` par terminal.
/// Corps : WP427.
///
/// # Erreurs
///
/// [`ErreurNord::Tls`] : clé d'hôte absente ou illisible, adresse occupée (le message nomme la porte
/// `cli`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::cli_interactive::demarrer;
/// use nos_north::netconf_serveur::session::ConfigSsh;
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
