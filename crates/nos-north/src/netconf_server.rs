//! Serveur NETCONF.

pub mod operations;
pub mod session;

use std::sync::Arc;

use crate::errors::NorthError;
use crate::netconf_server::operations::OperationsNetconf;
use crate::tls::ListenersContext;
use session::{ConfigSsh, SshServer, Subsystem};

/// Démarre la porte NETCONF : écouteur SSH (`session::start_ssh_server`) qui sert le sous-système
/// `netconf` avec `operations::OperationsNetconf`. Corps : WP427.
///
/// # Erreurs
///
/// [`NorthError::Tls`] : clé d'hôte absente ou illisible, adresse occupée (le message nomme la porte
/// `netconf`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::netconf_server::{start, session::ConfigSsh};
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
    session::start_ssh_server(
        config,
        context.authenticator.clone(),
        Subsystem::Netconf(Arc::new(OperationsNetconf::new_items(context.clone()))),
        context.sessions.clone(),
        &context.limits,
    )
    .await
    .map_err(|error| match error {
        NorthError::Tls { reason } => NorthError::Tls {
            reason: format!("netconf : {reason}"),
        },
        other => other,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn capabilities_include_required_extensions() {
        let capabilities = super::operations::capabilities_announced("abc");
        assert!(capabilities.iter().any(|c| c.ends_with("base:1.1")));
        assert!(capabilities.iter().any(|c| c.contains("confirmed-commit:1.1")));
    }
}
