//! Session de la CLI interactive (contrat de WP402, J4) : modes, édition de ligne, `commit`, `show`.
//!
//! [`SessionCli`] est une **machine à états sans réseau** : elle reçoit les octets tapés au terminal et
//! rend les octets à écrire. Le serveur SSH (`netconf_serveur::session`, port 2024) la crée par
//! `FabriqueSessionCli` après l'authentification, sans la connaître autrement que par
//! [`SessionOctets`].
//!
//! # Cycle de vie
//!
//! 1. **Ouverture** : l'utilisateur est déjà authentifié (SSH). La session écrit la bannière et
//!    l'invite `nos# ` (mode opérationnel).
//! 2. **Saisie** : édition de ligne (retour arrière, flèches gauche et droite, historique des lignes
//!    avec haut et bas, `Ctrl-C` efface la ligne, `Ctrl-D` à ligne vide quitte, tabulation et `?`
//!    complètent par [`completer`](super::analyse::completer)) ; la ligne validée par Entrée est
//!    analysée par [`analyser_ligne`](super::analyse::analyser_ligne).
//! 3. **Commandes** : chaque commande appelle le [`Coeur`](crate::tls::Coeur) avec l'identité de
//!    l'utilisateur. `configure` entre en mode configuration sur `candidate` ; `commit` publie
//!    (une transaction M4, message `cli commit`, commentaire et étiquette repris) ; `abort` rend
//!    `candidate` identique à `running`.
//! 4. **Fermeture** (`exit` au mode opérationnel, `Ctrl-D`, coupure, inactivité si réglée) : les
//!    verrous pris sont libérés ; des changements non commités de `candidate` restent à l'état de
//!    `candidate` (partagé) et la sortie de session les signale par un message.
//!
//! Corps : WP419.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_north::cli_interactive::session::SessionCli;
//! use nos_north::tls::{ContextePortes, Identite};
//!
//! # async fn exemple(contexte: Arc<ContextePortes>, identite: Identite) {
//! let mut session = SessionCli::nouvelle(contexte, identite);
//! let sortie = session.recevoir_octets(b"show configuration\r").await;
//! println!("{}", sortie.octets.len());
//! # }
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::analyse::{ContexteCli, ModeCli};
use crate::netconf_serveur::session::{SessionOctets, SortieSession};
use crate::tls::{ContextePortes, Identite};

/// La session d'un utilisateur de la CLI.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::cli_interactive::session::SessionCli;
///
/// # fn exemple(c: Arc<nos_north::tls::ContextePortes>, i: nos_north::tls::Identite) {
/// let s = SessionCli::nouvelle(c, i);
/// assert_eq!(s.invite(), "nos# ");
/// # }
/// ```
pub struct SessionCli {
    contexte_portes: Arc<ContextePortes>,
    identite: Identite,
    contexte: ContexteCli,
    ligne: String,
}

impl SessionCli {
    /// Session neuve en mode opérationnel. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(c: std::sync::Arc<nos_north::tls::ContextePortes>, i: nos_north::tls::Identite) {
    /// let _ = nos_north::cli_interactive::session::SessionCli::nouvelle(c, i);
    /// # }
    /// ```
    pub fn nouvelle(contexte_portes: Arc<ContextePortes>, identite: Identite) -> SessionCli {
        SessionCli {
            contexte_portes,
            identite,
            contexte: ContexteCli::nouveau(),
            ligne: String::new(),
        }
    }

    /// L'invite courante : `nos# ` en mode opérationnel, `nos(config)# ` en mode configuration.
    /// Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_north::cli_interactive::session::SessionCli) {
    /// println!("{}", s.invite());
    /// # }
    /// ```
    pub fn invite(&self) -> &'static str {
        match self.contexte.mode {
            ModeCli::Operationnel => "nos# ",
            ModeCli::Configuration => "nos(config)# ",
        }
    }

    /// Octets à écrire à l'ouverture : bannière et invite. Corps : WP419.
    ///
    /// ```no_run
    /// # fn exemple(s: &mut nos_north::cli_interactive::session::SessionCli) {
    /// let octets = s.ouverture_octets();
    /// assert!(!octets.is_empty());
    /// # }
    /// ```
    pub fn ouverture_octets(&mut self) -> Vec<u8> {
        let _ = (&self.contexte_portes, &self.identite, &self.ligne);
        unimplemented!("WP419")
    }

    /// Traite des octets reçus : édition de ligne, puis commandes complètes. Rend les octets à écrire
    /// et l'indication de fermeture. Une ligne de plus de `taille_message_max` octets est refusée avec
    /// un message, sans fermer la session. Corps : WP419.
    ///
    /// ```no_run
    /// # async fn exemple(s: &mut nos_north::cli_interactive::session::SessionCli) {
    /// let sortie = s.recevoir_octets(b"configure\r").await;
    /// assert!(!sortie.fermer);
    /// # }
    /// ```
    pub async fn recevoir_octets(&mut self, _octets: &[u8]) -> SortieSession {
        unimplemented!("WP419")
    }
}

impl std::fmt::Debug for SessionCli {
    /// Utilisateur et mode seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCli")
            .field("identite", &self.identite)
            .field("mode", &self.contexte.mode)
            .finish_non_exhaustive()
    }
}

impl SessionOctets for SessionCli {
    /// Voir [`SessionCli::ouverture_octets`].
    fn ouverture(&mut self) -> Vec<u8> {
        self.ouverture_octets()
    }

    /// Voir [`SessionCli::recevoir_octets`].
    fn recevoir<'a>(
        &'a mut self,
        octets: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = SortieSession> + Send + 'a>> {
        Box::pin(self.recevoir_octets(octets))
    }
}
