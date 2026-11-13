//! Interface des plugins CLI (contrat de WP501, réalisation WP516).
//!
//! Un équipement sans NETCONF ni gNMI (comme Cisco IOS après la v1.0) se pilote par un **plugin
//! CLI** : un petit module Rust qui sait lire la configuration en texte et la réécrire en commandes.
//! Aucun plugin réel n'est livré en J5 (`BRIEF-PROD-2`, pas de NED).
//!
//! # Bac à sable (`BRIEF-SEC-1`)
//!
//! - Le plugin ne voit **jamais** de socket, de mot de passe, de clé ni de jeton : il n'a que
//!   [`SessionCli`], qui envoie une ligne et lit une réponse. Le cœur ouvre la session et
//!   authentifie.
//! - Le cœur appelle le plugin dans un fil bloquant (`spawn_blocking`) et intercepte les paniques
//!   (`catch_unwind`) : une panique devient [`ErreurConnexion::ErreurPluginCli`], jamais un arrêt du
//!   processus. Le plugin est chargé **statiquement** (registre) : pas de bibliothèque dynamique.
//! - Une commande peut contenir un secret (valeur de configuration) : toute erreur et toute trace
//!   n'emploient que [`masquer_ligne`].
//!
//! # Cycle d'une écriture ([`appliquer_avec_retour`])
//!
//! 1. `calculer_commandes(diff)` : le **plan** = la liste de lignes. Plan vide : **aucune** commande,
//!    la session n'est pas touchée (`w02`).
//! 2. `appliquer` envoie les lignes dans l'ordre, une à une, jusqu'à la première erreur
//!    ([`ErreurConnexion::CommandeCliRefusee`], `w03`) : les suivantes ne partent pas.
//! 3. Succès : pour `CommitNatif`, `valider_natif` ; puis rapport.
//! 4. Échec : retour arrière selon [`CapacitesRetourArriere`] : `CommitNatif` : `abandonner_natif` ;
//!    `CommandesInverses` : `commandes_inverses(diff)` appliquées **dans l'ordre inverse** de ce qui a
//!    été appliqué (`r02`) ; `Aucun` : [`ErreurConnexion::EquipementDesynchronise`] (`r03`), **sans
//!    nouvel essai**. Un retour arrière qui échoue donne aussi `EquipementDesynchronise`.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::plugin_cli::RegistrePluginsCli;
//! # fn exemple(plugin: Arc<dyn nos_connect::plugin_cli::PluginCli>) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let mut registre = RegistrePluginsCli::nouveau();
//! registre.enregistrer(plugin)?;
//! let p = registre.obtenir("exemple-cli")?;
//! println!("{}", p.nom());
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurConnexion;

/// Module YANG fourni par un plugin : le plugin amène **son propre** modèle (pas de modèle
/// constructeur copié dans le dépôt).
///
/// ```
/// use nos_connect::plugin_cli::ModuleYang;
/// let m = ModuleYang { nom: "ex-cli".to_owned(), revision: Some("2026-01-01".to_owned()), texte: "module ex-cli { }".to_owned() };
/// assert_eq!(m.nom, "ex-cli");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleYang {
    /// Nom du module.
    pub nom: String,
    /// Révision, si le module en a une.
    pub revision: Option<String>,
    /// Texte du module (YANG).
    pub texte: String,
}

/// Comment défaire une écriture ratée.
///
/// ```
/// use nos_connect::plugin_cli::CapacitesRetourArriere;
/// assert_ne!(CapacitesRetourArriere::CommitNatif, CapacitesRetourArriere::Aucun);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapacitesRetourArriere {
    /// L'équipement a un commit natif : `appliquer` prépare, `valider_natif` valide,
    /// `abandonner_natif` annule.
    CommitNatif,
    /// Le plugin sait écrire les commandes inverses (`commandes_inverses`).
    CommandesInverses,
    /// Aucun moyen : un échec laisse l'équipement dans un état inconnu.
    Aucun,
}

/// Capacités déclarées par un plugin.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::plugin_cli::{CapacitesPluginCli, CapacitesRetourArriere};
/// let c = CapacitesPluginCli { retour_arriere: CapacitesRetourArriere::Aucun, invite_pagination: Some("--More--".to_owned()), delai_commande: Duration::from_secs(30) };
/// assert_eq!(c.delai_commande.as_secs(), 30);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacitesPluginCli {
    /// Moyen de retour arrière.
    pub retour_arriere: CapacitesRetourArriere,
    /// Texte de l'invite de pagination (`--More--`), ou `None`. Le cœur y répond seul (`l03`).
    pub invite_pagination: Option<String>,
    /// Délai maximal d'attente d'une réponse, par commande.
    pub delai_commande: Duration,
}

/// Session CLI **fournie par le cœur**. Méthodes **synchrones** : le plugin tourne dans un fil
/// bloquant. Elle ne donne accès à aucun secret ni socket.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::erreurs::ErreurConnexion;
/// use nos_connect::plugin_cli::SessionCli;
/// struct Muette;
/// impl SessionCli for Muette {
///     fn envoyer_ligne(&mut self, _ligne: &str) -> Result<String, ErreurConnexion> { Ok(String::new()) }
///     fn attendre_invite(&mut self, _invite: &str, _timeout: Duration) -> Result<String, ErreurConnexion> { Ok(String::new()) }
/// }
/// let _s: &mut dyn SessionCli = &mut Muette;
/// ```
pub trait SessionCli {
    /// Envoie une ligne (le cœur ajoute la fin de ligne), puis lit jusqu'à la prochaine invite
    /// d'équipement. Rend la sortie **nettoyée** : UTF-8 (remplacement des octets invalides),
    /// séquences d'échappement ANSI et caractères de contrôle retirés (sauf `\n` et `\t`), écho de la
    /// ligne retiré, pagination déjà traitée. Délais : voir [`ReglesSessionCli`] ; échec :
    /// [`ErreurConnexion::DelaiDepasse`] (`operation` = `cli`) ou `SessionFermee`.
    fn envoyer_ligne(&mut self, ligne: &str) -> Result<String, ErreurConnexion>;

    /// Attend que `invite` apparaisse en fin de sortie, au plus `timeout`.
    fn attendre_invite(
        &mut self,
        invite: &str,
        timeout: Duration,
    ) -> Result<String, ErreurConnexion>;
}

/// Plugin CLI. `Send + Sync` : un plugin est partagé entre les tâches (`Arc`), sans état de session.
///
/// Toute méthode peut paniquer sans conséquence pour le processus (le cœur l'intercepte).
///
/// ```
/// use std::time::Duration;
/// use nos_connect::erreurs::ErreurConnexion;
/// use nos_connect::plugin_cli::{CapacitesPluginCli, CapacitesRetourArriere, ModuleYang, PluginCli, SessionCli};
/// use nos_data::arbre::ArbreDonnees;
/// use nos_data::diff::Difference;
/// struct Exemple;
/// impl PluginCli for Exemple {
///     fn nom(&self) -> &str { "exemple-cli" }
///     fn modules_yang(&self) -> &[ModuleYang] { &[] }
///     fn lire_config(&self, _s: &mut dyn SessionCli, _c: &std::sync::Arc<nos_yang::contexte::ContexteYang>) -> Result<ArbreDonnees, ErreurConnexion> {
///         Err(ErreurConnexion::SessionFermee)
///     }
///     fn calculer_commandes(&self, _d: &Difference) -> Result<Vec<String>, ErreurConnexion> { Ok(Vec::new()) }
///     fn appliquer(&self, _s: &mut dyn SessionCli, _c: &[String]) -> Result<(), ErreurConnexion> { Ok(()) }
///     fn capacites(&self) -> CapacitesPluginCli {
///         CapacitesPluginCli { retour_arriere: CapacitesRetourArriere::Aucun, invite_pagination: None, delai_commande: Duration::from_secs(30) }
///     }
/// }
/// assert_eq!(Exemple.nom(), "exemple-cli");
/// ```
pub trait PluginCli: Send + Sync {
    /// Nom unique du plugin (lettres minuscules, chiffres, `-`, `_` ; 1 à 64 caractères) : celui que
    /// cite le profil (`transport.plugin`).
    fn nom(&self) -> &str;

    /// Modules YANG du plugin : le schéma de la configuration qu'il lit et écrit. Le cœur en construit
    /// le [`ContexteYang`] qu'il passe à `lire_config`.
    fn modules_yang(&self) -> &[ModuleYang];

    /// Lit la configuration (commandes d'affichage envoyées par `session`) et la rend en arbre de M2
    /// du `contexte`. Le cœur **valide** l'arbre rendu ; un arbre hors schéma est refusé
    /// ([`ErreurConnexion::Donnees`]) et rien n'est gardé (`l02`).
    ///
    /// Écart au texte du paquet WP501 : le paramètre `contexte` est ajouté, car sans schéma un plugin ne
    /// peut pas construire un `ArbreDonnees`.
    fn lire_config(
        &self,
        session: &mut dyn SessionCli,
        contexte: &Arc<ContexteYang>,
    ) -> Result<ArbreDonnees, ErreurConnexion>;

    /// Traduit une différence M2 en lignes de configuration : le **plan**, affiché tel quel par M4 et
    /// envoyé tel quel (`BRIEF-SIG-1`, `w01`). Fonction **pure** (pas de session) et déterministe.
    /// Différence vide : liste vide.
    fn calculer_commandes(&self, diff: &Difference) -> Result<Vec<String>, ErreurConnexion>;

    /// Envoie les commandes dans l'ordre, avec `session`. S'arrête à la première erreur
    /// ([`ErreurConnexion::CommandeCliRefusee`]). Pour `CommitNatif`, ne valide pas (voir
    /// [`PluginCli::valider_natif`]).
    fn appliquer(
        &self,
        session: &mut dyn SessionCli,
        commandes: &[String],
    ) -> Result<(), ErreurConnexion>;

    /// Capacités du plugin.
    fn capacites(&self) -> CapacitesPluginCli;

    /// Commandes inverses de `diff` (retour arrière `CommandesInverses`). Défaut : erreur
    /// `ErreurPluginCli` (« pas de commandes inverses »).
    fn commandes_inverses(&self, _diff: &Difference) -> Result<Vec<String>, ErreurConnexion> {
        Err(ErreurConnexion::ErreurPluginCli {
            plugin: self.nom().to_owned(),
            message: "pas de commandes inverses".to_owned(),
        })
    }

    /// Valide les changements préparés (`CommitNatif`). Défaut : ne fait rien.
    fn valider_natif(&self, _session: &mut dyn SessionCli) -> Result<(), ErreurConnexion> {
        Ok(())
    }

    /// Abandonne les changements préparés (`CommitNatif`). Défaut : erreur `ErreurPluginCli`
    /// (« pas d'abandon natif »).
    fn abandonner_natif(&self, _session: &mut dyn SessionCli) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::ErreurPluginCli {
            plugin: self.nom().to_owned(),
            message: "pas d'abandon natif".to_owned(),
        })
    }
}

/// Registre des plugins, rempli au démarrage (enregistrement **statique** : pas de chargement
/// dynamique de bibliothèque).
///
/// ```
/// use nos_connect::plugin_cli::RegistrePluginsCli;
/// assert!(RegistrePluginsCli::nouveau().noms().is_empty());
/// ```
#[derive(Default)]
pub struct RegistrePluginsCli {
    plugins: BTreeMap<String, Arc<dyn PluginCli>>,
}

impl RegistrePluginsCli {
    /// Registre vide : aucun plugin préenregistré (`e01`).
    ///
    /// ```
    /// use nos_connect::plugin_cli::RegistrePluginsCli;
    /// assert!(RegistrePluginsCli::nouveau().noms().is_empty());
    /// ```
    pub fn nouveau() -> RegistrePluginsCli {
        RegistrePluginsCli::default()
    }

    /// Enregistre un plugin sous son nom.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::PluginCliDoublon`] si le nom existe (l'ancien reste, `e04`) ;
    /// [`ErreurConnexion::ErreurPluginCli`] si le nom n'est pas un identifiant valide.
    ///
    /// ```no_run
    /// # fn exemple(r: &mut nos_connect::plugin_cli::RegistrePluginsCli, p: std::sync::Arc<dyn nos_connect::plugin_cli::PluginCli>) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// r.enregistrer(p)?;
    /// # Ok(()) }
    /// ```
    pub fn enregistrer(&mut self, plugin: Arc<dyn PluginCli>) -> Result<(), ErreurConnexion> {
        let _ = plugin;
        unimplemented!("WP516")
    }

    /// Cherche un plugin par nom (`e02`).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::PluginCliInconnu`] (`e03`).
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_connect::plugin_cli::RegistrePluginsCli) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let _p = r.obtenir("exemple-cli")?;
    /// # Ok(()) }
    /// ```
    pub fn obtenir(&self, nom: &str) -> Result<Arc<dyn PluginCli>, ErreurConnexion> {
        let _ = nom;
        unimplemented!("WP516")
    }

    /// Noms enregistrés, triés.
    ///
    /// ```
    /// use nos_connect::plugin_cli::RegistrePluginsCli;
    /// assert_eq!(RegistrePluginsCli::nouveau().noms().len(), 0);
    /// ```
    pub fn noms(&self) -> Vec<&str> {
        self.plugins.keys().map(String::as_str).collect()
    }
}

/// Transport brut d'une session CLI : octets d'un terminal. **Seul le cœur le possède** ; le plugin
/// ne le voit pas. Le branchement sur SSH (PTY) est fait avec le premier plugin réel, après la v1.0 ;
/// en J5, les tests fournissent un faux équipement.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::erreurs::ErreurConnexion;
/// use nos_connect::plugin_cli::TransportCli;
/// struct Vide;
/// impl TransportCli for Vide {
///     fn ecrire(&mut self, _octets: &[u8]) -> Result<(), ErreurConnexion> { Ok(()) }
///     fn lire(&mut self, _delai: Duration) -> Result<Vec<u8>, ErreurConnexion> { Ok(Vec::new()) }
/// }
/// let _t: Box<dyn TransportCli> = Box::new(Vide);
/// ```
pub trait TransportCli: Send {
    /// Écrit des octets vers l'équipement.
    fn ecrire(&mut self, octets: &[u8]) -> Result<(), ErreurConnexion>;
    /// Lit les octets disponibles, en attendant au plus `delai` ; rend `DelaiDepasse` s'il n'y en a
    /// aucun, `SessionFermee` si le flux est fini.
    fn lire(&mut self, delai: Duration) -> Result<Vec<u8>, ErreurConnexion>;
}

/// Règles de la session supervisée.
///
/// ```
/// use nos_connect::plugin_cli::ReglesSessionCli;
/// let r = ReglesSessionCli::par_defaut("#");
/// assert_eq!(r.invite, "#");
/// assert_eq!(r.taille_sortie_max, 16 * 1024 * 1024);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglesSessionCli {
    /// Fin de l'invite de l'équipement (`#`, `>`...) : la réponse est finie quand elle y arrive.
    pub invite: String,
    /// Texte de l'invite de pagination, ou `None`.
    pub pagination: Option<String>,
    /// Texte envoyé pour passer une page (espace par défaut).
    pub reponse_pagination: String,
    /// Délai d'attente par commande (30 s par défaut).
    pub delai_commande: Duration,
    /// Taille maximale de la sortie d'une commande (16 Mio) ; au-delà : `ReponseGnmiInvalide` n'est
    /// pas employé, c'est `ErreurPluginCli` (« sortie trop grande »).
    pub taille_sortie_max: usize,
    /// Nombre maximal de pages d'une commande (10 000) ; évite une pagination sans fin.
    pub pages_max: usize,
}

impl ReglesSessionCli {
    /// Règles par défaut pour une invite.
    ///
    /// ```
    /// use nos_connect::plugin_cli::ReglesSessionCli;
    /// assert_eq!(ReglesSessionCli::par_defaut(">").pages_max, 10_000);
    /// ```
    pub fn par_defaut(invite: &str) -> ReglesSessionCli {
        ReglesSessionCli {
            invite: invite.to_owned(),
            pagination: None,
            reponse_pagination: " ".to_owned(),
            delai_commande: Duration::from_secs(30),
            taille_sortie_max: 16 * 1024 * 1024,
            pages_max: 10_000,
        }
    }
}

/// Session CLI supervisée par le cœur : implémente [`SessionCli`] au-dessus d'un [`TransportCli`].
/// Ne panique jamais, quelles que soient les octets reçus (`s04`).
///
/// ```no_run
/// use nos_connect::plugin_cli::{ReglesSessionCli, SessionCliSupervisee, TransportCli};
/// # fn exemple(t: Box<dyn TransportCli>) {
/// let _s = SessionCliSupervisee::nouvelle(t, ReglesSessionCli::par_defaut("#"));
/// # }
/// ```
pub struct SessionCliSupervisee {
    transport: Box<dyn TransportCli>,
    regles: ReglesSessionCli,
}

impl SessionCliSupervisee {
    /// Crée la session.
    ///
    /// ```no_run
    /// # fn exemple(t: Box<dyn nos_connect::plugin_cli::TransportCli>) {
    /// let _s = nos_connect::plugin_cli::SessionCliSupervisee::nouvelle(t, nos_connect::plugin_cli::ReglesSessionCli::par_defaut("#"));
    /// # }
    /// ```
    pub fn nouvelle(
        transport: Box<dyn TransportCli>,
        regles: ReglesSessionCli,
    ) -> SessionCliSupervisee {
        SessionCliSupervisee { transport, regles }
    }

    /// Règles en vigueur.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SessionCliSupervisee) -> &str { &s.regles().invite }
    /// ```
    pub fn regles(&self) -> &ReglesSessionCli {
        &self.regles
    }
}

impl SessionCli for SessionCliSupervisee {
    /// Voir [`SessionCli::envoyer_ligne`] : nettoyage, pagination, délais, limites de
    /// [`ReglesSessionCli`].
    fn envoyer_ligne(&mut self, ligne: &str) -> Result<String, ErreurConnexion> {
        let _ = (ligne, &mut self.transport, &self.regles);
        unimplemented!("WP516")
    }

    /// Voir [`SessionCli::attendre_invite`].
    fn attendre_invite(
        &mut self,
        invite: &str,
        timeout: Duration,
    ) -> Result<String, ErreurConnexion> {
        let _ = (invite, timeout);
        unimplemented!("WP516")
    }
}

/// Nettoie une sortie de terminal : UTF-8 avec remplacement, séquences ANSI retirées, caractères de
/// contrôle retirés sauf `\n` et `\t`, `\r` retiré. Ne panique jamais, quelle que soit l'entrée.
///
/// ```no_run
/// use nos_connect::plugin_cli::nettoyer_sortie;
/// assert_eq!(nettoyer_sortie(b"\x1b[31mok\x1b[0m\r\n"), "ok\n");
/// ```
pub fn nettoyer_sortie(octets: &[u8]) -> String {
    let _ = octets;
    unimplemented!("WP516")
}

/// Masque les valeurs secrètes d'une commande avant journal ou erreur : le mot qui suit un mot-clé de
/// `password`, `secret`, `key`, `community`, `token` (insensible à la casse) devient `***`.
///
/// ```no_run
/// use nos_connect::plugin_cli::masquer_ligne;
/// assert_eq!(masquer_ligne("username admin password hunter2"), "username admin password ***");
/// ```
pub fn masquer_ligne(ligne: &str) -> String {
    let _ = ligne;
    unimplemented!("WP516")
}

/// Ce qui s'est passé pendant une écriture CLI.
///
/// ```
/// use nos_connect::plugin_cli::RapportApplicationCli;
/// let r = RapportApplicationCli::default();
/// assert!(r.commandes.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RapportApplicationCli {
    /// Le plan : toutes les commandes calculées, dans l'ordre.
    pub commandes: Vec<String>,
    /// Nombre de commandes envoyées avec succès.
    pub appliquees: usize,
}

/// Calcule le plan d'un plugin en isolant ses paniques : une panique devient
/// [`ErreurConnexion::ErreurPluginCli`].
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, d: &nos_data::diff::Difference) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let lignes = nos_connect::plugin_cli::calculer_commandes_isole(p, d)?;
/// println!("{}", lignes.len());
/// # Ok(()) }
/// ```
pub fn calculer_commandes_isole(
    plugin: &dyn PluginCli,
    diff: &Difference,
) -> Result<Vec<String>, ErreurConnexion> {
    let _ = (plugin, diff);
    unimplemented!("WP516")
}

/// Lit la configuration par le plugin, avec isolation des paniques et validation de l'arbre rendu
/// (`l01`, `l02`, `s02`).
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, s: &mut dyn nos_connect::plugin_cli::SessionCli, c: &std::sync::Arc<nos_yang::contexte::ContexteYang>) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let arbre = nos_connect::plugin_cli::lire_config_isole(p, s, c)?;
/// println!("{}", arbre.taille());
/// # Ok(()) }
/// ```
pub fn lire_config_isole(
    plugin: &dyn PluginCli,
    session: &mut dyn SessionCli,
    contexte: &Arc<ContexteYang>,
) -> Result<ArbreDonnees, ErreurConnexion> {
    let _ = (plugin, session, contexte);
    unimplemented!("WP516")
}

/// Applique `diff` par le plugin : cycle décrit dans la documentation du module (plan, envoi,
/// validation, retour arrière). `equipement` sert aux erreurs.
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, s: &mut dyn nos_connect::plugin_cli::SessionCli, d: &nos_data::diff::Difference) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let rapport = nos_connect::plugin_cli::appliquer_avec_retour(p, s, d, "sw1")?;
/// println!("{} commande(s)", rapport.appliquees);
/// # Ok(()) }
/// ```
pub fn appliquer_avec_retour(
    plugin: &dyn PluginCli,
    session: &mut dyn SessionCli,
    diff: &Difference,
    equipement: &str,
) -> Result<RapportApplicationCli, ErreurConnexion> {
    let _ = (plugin, session, diff, equipement);
    unimplemented!("WP516")
}
