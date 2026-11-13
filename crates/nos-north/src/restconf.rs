//! Serveur RESTCONF (RFC 8040).

pub mod decouverte;
pub mod donnees;
pub mod evenements;
pub mod operations;
pub mod requete;

use std::net::SocketAddr;
use std::sync::Arc;

use crate::erreurs::ErreurNord;
use crate::netconf_serveur::session::ConfigSsh;
use crate::tls::{ConfigTls, ContextePortes};

/// Le routeur `axum` des ressources RESTCONF : répartit par chemin vers `decouverte`, `donnees` et
/// `operations`, authentifie chaque requête sauf `host-meta`, applique les limites HTTP et les
/// erreurs au format RESTCONF. Aucune logique métier. Corps : WP427.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::restconf::routeur;
///
/// # fn exemple(c: Arc<nos_north::tls::ContextePortes>) {
/// let _app = routeur(c);
/// # }
/// ```
pub fn routeur(_contexte: Arc<ContextePortes>) -> axum::Router {
    unimplemented!("WP427")
}

/// Un serveur HTTPS démarré (RESTCONF). Corps : WP427.
///
/// ```no_run
/// # async fn exemple(s: nos_north::restconf::ServeurHttps) {
/// println!("{}", s.adresse_locale());
/// s.arreter().await;
/// # }
/// ```
#[derive(Debug)]
pub struct ServeurHttps {
    adresse: SocketAddr,
}

impl ServeurHttps {
    /// Adresse réellement écoutée (utile avec le port 0 des tests). Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_north::restconf::ServeurHttps) {
    /// let _ = s.adresse_locale();
    /// # }
    /// ```
    pub fn adresse_locale(&self) -> SocketAddr {
        self.adresse
    }

    /// Arrête l'écoute, ferme les connexions ouvertes et rend le port. Corps : WP427.
    ///
    /// ```no_run
    /// # async fn exemple(s: nos_north::restconf::ServeurHttps) {
    /// s.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(self) {
        unimplemented!("WP427")
    }
}

/// Démarre la porte HTTPS : TLS de `tls.rs` (jamais de repli en clair) puis le [`routeur`]. Corps : WP427.
///
/// # Erreurs
///
/// [`ErreurNord::Tls`] : certificat ou clé privée absents ou illisibles, adresse occupée (le message
/// nomme la porte `restconf`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::restconf::demarrer_https;
/// use nos_north::tls::{ConfigTls, ContextePortes};
///
/// # async fn exemple(t: ConfigTls, c: Arc<ContextePortes>) -> Result<(), nos_north::erreurs::ErreurNord> {
/// let _s = demarrer_https(([127, 0, 0, 1], 8888).into(), &t, c).await?;
/// # Ok(()) }
/// ```
pub async fn demarrer_https(
    _adresse: SocketAddr,
    _tls: &ConfigTls,
    _contexte: Arc<ContextePortes>,
) -> Result<ServeurHttps, ErreurNord> {
    unimplemented!("WP427")
}

/// Réglages des trois portes démarrées ensemble.
///
/// ```no_run
/// # fn exemple(c: nos_north::restconf::ConfigPortes) {
/// println!("{}", c.adresse_https);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ConfigPortes {
    /// Adresse d'écoute HTTPS (RESTCONF).
    pub adresse_https: SocketAddr,
    /// Matériel TLS de la porte HTTPS.
    pub tls: ConfigTls,
    /// Serveur NETCONF (SSH).
    pub netconf: ConfigSsh,
    /// CLI interactive (SSH).
    pub cli: ConfigSsh,
}

/// Les trois portes démarrées (HTTPS, NETCONF, CLI). Corps : WP427.
///
/// ```no_run
/// # async fn exemple(p: nos_north::restconf::Portes) {
/// println!("{}", p.adresse_cli());
/// p.arreter().await;
/// # }
/// ```
#[derive(Debug)]
pub struct Portes {
    https: SocketAddr,
    netconf: SocketAddr,
    cli: SocketAddr,
}

impl Portes {
    /// Adresse réellement écoutée par la porte HTTPS. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_north::restconf::Portes) {
    /// let _ = p.adresse_https();
    /// # }
    /// ```
    pub fn adresse_https(&self) -> SocketAddr {
        self.https
    }

    /// Adresse réellement écoutée par la porte NETCONF. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_north::restconf::Portes) {
    /// let _ = p.adresse_netconf();
    /// # }
    /// ```
    pub fn adresse_netconf(&self) -> SocketAddr {
        self.netconf
    }

    /// Adresse réellement écoutée par la porte CLI. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_north::restconf::Portes) {
    /// let _ = p.adresse_cli();
    /// # }
    /// ```
    pub fn adresse_cli(&self) -> SocketAddr {
        self.cli
    }

    /// Arrête les trois portes : sessions fermées (verrous libérés), écouteurs rendus. Corps : WP427.
    ///
    /// ```no_run
    /// # async fn exemple(p: nos_north::restconf::Portes) {
    /// p.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(self) {
        unimplemented!("WP427")
    }
}

/// Démarre les portes dans l'ordre HTTPS, NETCONF, CLI. Si l'une échoue, celles déjà démarrées sont
/// arrêtées. Corps : WP427.
///
/// # Erreurs
///
/// [`ErreurNord::Tls`] : matériel de chiffrement absent ou port pris ; la `raison` nomme la porte
/// (`restconf`, `netconf` ou `cli`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::restconf::{demarrer_portes, ConfigPortes};
///
/// # async fn exemple(c: ConfigPortes, x: Arc<nos_north::tls::ContextePortes>) -> Result<(), nos_north::erreurs::ErreurNord> {
/// let portes = demarrer_portes(&c, x).await?;
/// portes.arreter().await;
/// # Ok(()) }
/// ```
pub async fn demarrer_portes(
    _config: &ConfigPortes,
    _contexte: Arc<ContextePortes>,
) -> Result<Portes, ErreurNord> {
    unimplemented!("WP427")
}
