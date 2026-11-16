//! CLI interactive.

pub mod analyse;
pub mod equipements;
pub mod session;

use std::sync::Arc;

use crate::cli_interactive::session::FabriqueCli;
use crate::erreurs::ErreurNord;
use crate::netconf_serveur::session::{ConfigSsh, ServeurSsh, SousSysteme};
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
    config: &ConfigSsh,
    contexte: Arc<ContextePortes>,
) -> Result<ServeurSsh, ErreurNord> {
    let fabrique = Arc::new(FabriqueCli::nouvelle(contexte.clone()));
    crate::netconf_serveur::session::demarrer_serveur_ssh(
        config,
        contexte.authentificateur.clone(),
        SousSysteme::Cli(fabrique),
        contexte.sessions.clone(),
        &contexte.limites,
    )
    .await
    .map_err(|erreur| match erreur {
        ErreurNord::Tls { raison } => ErreurNord::Tls {
            raison: format!("cli : {raison}"),
        },
        autre => autre,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn analyse_la_commande_show_de_la_cli() {
        let contexte = super::analyse::ContexteCli::nouveau();
        assert_eq!(contexte.mode, super::analyse::ModeCli::Operationnel);
    }
}
