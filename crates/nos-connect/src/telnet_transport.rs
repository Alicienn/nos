//! Transport Telnet (RFC 854 / RFC 855) implémentant [`TransportCli`] en mode opt-in explicite.
//!
//! Contrat WP1101 (§ 9) ; l'implémentation complète est livrée dans WP1125.
//!
//! Conformément aux exigences de sécurité (`BRIEF-SEC-2`), Telnet est refusé par défaut tant que
//! [`TelnetConfig::allow_telnet`] n'est pas explicitement positionné à `true`. Aucun secret
//! d'authentification ne doit figurer dans les journaux ni dans les messages d'erreur.

use std::fmt;
use std::time::Duration;

use crate::erreurs::ErreurConnexion;
use crate::netconf_transport::Secret;
use crate::plugin_cli::TransportCli;

/// Paramètres de connexion d'un [`TelnetTransport`].
#[derive(Clone)]
pub struct TelnetConfig {
    /// Hôte ou adresse IP cible.
    pub host: String,
    /// Port TCP (23 par défaut).
    pub port: u16,
    /// Consentement explicite obligatoire pour autoriser Telnet en clair (`false` par défaut).
    pub allow_telnet: bool,
    /// Nom d'utilisateur éventuel (invite `login:` / `Username:`).
    pub username: Option<String>,
    /// Mot de passe masqué éventuel (invite `Password:`).
    pub password: Option<Secret>,
    /// Délai maximal d'établissement TCP + bannière + authentification.
    pub connect_timeout: Duration,
}

impl Default for TelnetConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 23,
            allow_telnet: false,
            username: None,
            password: None,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

impl fmt::Debug for TelnetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelnetConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("allow_telnet", &self.allow_telnet)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

/// Transport CLI sur socket TCP Telnet avec négociation IAC (RFC 854).
#[derive(Debug)]
pub struct TelnetTransport {
    config: TelnetConfig,
    closed: bool,
}

impl TelnetTransport {
    /// Établit une session Telnet en vérifiant d'abord `config.allow_telnet == true`.
    pub fn connect(config: TelnetConfig) -> Result<Self, ErreurConnexion> {
        if !config.allow_telnet {
            return Err(ErreurConnexion::TransportNonSupporte {
                transport: "telnet (désactivé par défaut : allow_telnet=false)".to_owned(),
            });
        }
        Err(ErreurConnexion::TransportNonSupporte {
            transport: "telnet (connect non implémenté : livré par WP1125)".to_owned(),
        })
    }

    /// Retourne la configuration (secrets masqués en `Debug`).
    pub fn config(&self) -> &TelnetConfig {
        &self.config
    }
}

impl TransportCli for TelnetTransport {
    fn ecrire(&mut self, _octets: &[u8]) -> Result<(), ErreurConnexion> {
        if self.closed {
            return Err(ErreurConnexion::SessionFermee);
        }
        Err(ErreurConnexion::SessionFermee)
    }

    fn lire(&mut self, _delai: Duration) -> Result<Vec<u8>, ErreurConnexion> {
        if self.closed {
            return Err(ErreurConnexion::SessionFermee);
        }
        Err(ErreurConnexion::SessionFermee)
    }
}
