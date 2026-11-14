//! Serveur NETCONF.

pub mod operations;
pub mod session;

use std::sync::Arc;

use crate::erreurs::ErreurNord;
use crate::netconf_serveur::operations::OperationsNetconf;
use crate::tls::ContextePortes;
use session::{ConfigSsh, ServeurSsh, SousSysteme};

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
    config: &ConfigSsh,
    contexte: Arc<ContextePortes>,
) -> Result<ServeurSsh, ErreurNord> {
    session::demarrer_serveur_ssh(
        config,
        contexte.authentificateur.clone(),
        SousSysteme::Netconf(Arc::new(OperationsNetconf::nouvelles(contexte.clone()))),
        contexte.sessions.clone(),
        &contexte.limites,
    )
    .await
    .map_err(|erreur| match erreur {
        ErreurNord::Tls { raison } => ErreurNord::Tls {
            raison: format!("netconf : {raison}"),
        },
        autre => autre,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn capacites_incluent_les_extensions_requises() {
        let capacites = super::operations::capacites_annoncees("abc");
        assert!(capacites.iter().any(|c| c.ends_with("base:1.1")));
        assert!(capacites.iter().any(|c| c.contains("confirmed-commit:1.1")));
    }
}
