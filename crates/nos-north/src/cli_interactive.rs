//! CLI interactive.

pub mod analysis;
pub mod commit_list;
pub mod config_blocks;
pub mod devices;
pub mod pipes;
pub mod session;

use std::sync::Arc;

use crate::cli_interactive::session::CliFactory;
use crate::errors::NorthError;
use crate::netconf_server::session::{ConfigSsh, SshServer, Subsystem};
use crate::tls::ListenersContext;

/// Starts the CLI listener: same SSH stack as NETCONF, with one `session::SessionCli` per terminal.
/// Body: WP427.
///
/// # Errors
///
/// [`NorthError::Tls`]: host key missing or unreadable, address in use (the message names the listener
/// `cli`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::cli_interactive::start;
/// use nos_north::netconf_server::session::ConfigSsh;
///
/// # async fn example(c: ConfigSsh, x: Arc<nos_north::tls::ListenersContext>) -> Result<(), nos_north::errors::NorthError> {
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
