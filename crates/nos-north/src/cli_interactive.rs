//! CLI interactive.

pub mod analysis;
pub mod devices;
pub mod session;

use std::sync::Arc;

use crate::cli_interactive::session::CliFactory;
use crate::errors::NorthError;
use crate::netconf_server::session::{ConfigSsh, SshServer, Subsystem};
use crate::tls::ListenersContext;

/// Démarre la porte CLI : même pile SSH que NETCONF, avec une `session::SessionCli` par terminal.
/// Corps : WP427.
///
/// # Erreurs
///
/// [`NorthError::Tls`] : clé d'hôte absente ou illisible, adresse occupée (le message nomme la porte
/// `cli`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::cli_interactive::start;
/// use nos_north::netconf_server::session::ConfigSsh;
///
/// # async fn exemple(c: ConfigSsh, x: Arc<nos_north::tls::ListenersContext>) -> Result<(), nos_north::errors::NorthError> {
/// let s = start(&c, x).await?;
/// s.stop().await;
/// # Ok(()) }
/// ```
pub async fn start(
    config: &ConfigSsh,
    context: Arc<ListenersContext>,
) -> Result<SshServer, NorthError> {
    let factory = Arc::new(CliFactory::new_value(context.clone()));
    crate::netconf_server::session::start_ssh_server(
        config,
        context.authenticator.clone(),
        Subsystem::Cli(factory),
        context.sessions.clone(),
        &context.limits,
    )
    .await
    .map_err(|error| match error {
        NorthError::Tls { reason } => NorthError::Tls {
            reason: format!("cli : {reason}"),
        },
        other => other,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn parse_show_command_of_cli() {
        let context = super::analysis::CliContext::new();
        assert_eq!(context.mode, super::analysis::ModeCli::Operational);
    }
}
