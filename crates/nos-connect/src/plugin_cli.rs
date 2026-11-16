//! Interface des plugins CLI (contrat de WP501, réalisation WP516).
//!
//! Un équipement sans NETCONF ni gNMI (comme Cisco IOS après la v1.0) se pilote par un **plugin
//! CLI** : un petit module Rust qui sait lire la configuration en texte et la réécrire en commandes.
//! Aucun plugin réel n'est livré en J5 (`BRIEF-PROD-2`, pas de NED).
//!
//! # Ce qu'est un plugin, et ce que le cœur garantit
//!
//! **Un plugin est du code Rust compilé avec le cœur, dans le même processus et avec les mêmes
//! droits.** Ce n'est **pas** une isolation : un plugin malveillant pourrait ouvrir un socket ou lire
//! l'environnement. La séparation est une **convention d'interface** (et une revue de code) :
//!
//! - le plugin ne reçoit que [`SessionCli`], qui envoie une ligne et lit une réponse, sans méthode qui
//!   donne un secret, un socket ou un transport. Le cœur ouvre la session et authentifie ;
//! - le cœur **contraint la session** : [`SupervisedCliSession`] refuse toute ligne qui contient `\n`,
//!   `\r`, `\0`, ESC ou un autre caractère de contrôle, plafonne la longueur d'une ligne
//!   ([`CliSessionRules::line_max`]), le nombre de lignes d'un plan
//!   ([`CliSessionRules::max_lines_per_plan`]) et la durée totale d'une écriture
//!   ([`CliSessionRules::write_deadline`]) ;
//! - le cœur **impose le plan** : toute ligne envoyée doit être la **ligne suivante** du plan affiché
//!   (`PlanCli` contient déjà le préambule, la validation et la sortie) ; il tient un **journal** des lignes réellement parties
//!   ([`SupervisedCliSession::log`]) et le montre à un [`CliObserver`] (tests de `BRIEF-SIG-1`) ;
//! - le cœur appelle le plugin dans un fil bloquant (`spawn_blocking`) et intercepte les paniques
//!   (`catch_unwind(AssertUnwindSafe(..))`) : une panique devient
//!   [`ConnectionError::PluginCliError`] au lieu d'arrêter le processus. `AssertUnwindSafe` est un
//!   choix assumé : le plugin n'a pas d'état de session, mais un état partagé (verrou empoisonné)
//!   peut rester incohérent ; après une panique, le cœur n'emploie plus cette session et la
//!   `SupervisedCliSession` devient inutilisable ;
//! - le plugin est enregistré **statiquement** (pas de bibliothèque dynamique) ;
//! - toute erreur et trace n'emploie que des lignes masquées ([`mask_line`]).
//!
//! # Cycle d'une écriture ([`apply_with_return`])
//!
//! 1. [`build_cli_plan`] : le **plan affiché** est `enter_config`, les commandes de
//!    `compute_commands(diff)`, `validate`, `exit_config` : **préambule et validation compris**, tels
//!    qu'ils partiront (`BRIEF-SIG-1`). Plan sans commande (différence vide) : **aucune** ligne
//!    n'est envoyée, la session n'est pas touchée (`w02`).
//! 2. La session reçoit le plan ([`SupervisedCliSession::impose_plan`]) ; `apply` envoie les
//!    lignes dans l'ordre, une à une, jusqu'à la première erreur ([`ConnectionError::CliCommandRefused`],
//!    `w03`) : les suivantes ne partent pas. Le cœur **compte les lignes vraiment parties** ; ce
//!    n'est pas le plugin qui les compte.
//! 3. Succès : pour `NativeCommit`, [`PluginCli::validate_native`] ; puis rapport.
//! 4. Échec : retour arrière selon [`RollbackCapabilities`], avec la liste des lignes **réellement
//!    parties**. Règles tranchées :
//!    - la ligne **en cours** au moment d'un délai ou d'un refus compte comme **partie** (prudent : on
//!      défait ce qui a pu avoir un effet) ;
//!    - le **préambule** (`enter_config`) n'est pas donné à `inverse_commands` : seules les
//!      lignes de `commands` parties le sont ;
//!    - les lignes de retour arrière **échappent à l'annulation** (`CliCancellation`) et à
//!      `write_deadline` : elles ont **leur propre échéance bornée**
//!      ([`CliSessionRules::rollback_deadline`], 2 min), car interrompre une défaite laisserait
//!      l'équipement à moitié modifié ; passée cette échéance : `DeviceDesynchronized` ;
//!    - `exit_config` est envoyé **après** le retour arrière (une seule fois, même si l'écriture a
//!      échoué avant la validation) ;
//!    - `NativeCommit` : [`PluginCli::abandon_native`] (rien n'a pris effet avant la validation). Si
//!      `validate_native` **échoue** : `abandon_native` ; s'il **expire** (`TimeoutExceeded`), l'effet est
//!      inconnu et **aucun abandon à l'aveugle** n'est envoyé : [`ConnectionError::DeviceDesynchronized`] ;
//!    - `InverseCommands` : [`PluginCli::inverse_commands`]`(diff, lines_parts)` rend les
//!      commandes de défaite **dans l'ordre où elles doivent partir** ; le cœur les autorise une à
//!      une dans le journal et les envoie ; ce sont les inverses des seules lignes parties ;
//!    - `NoneValue` : [`ConnectionError::DeviceDesynchronized`], **sans nouvel essai** (`r03`).
//!
//!    Retour arrière réussi : [`ConnectionError::CliApplicationCancelled`] (effet `Unchanged`) ; retour
//!    arrière raté : `DeviceDesynchronized` (effet `Uncertain`).
//! 5. **Après toute erreur, la session CLI est inutilisable** ([`SupervisedCliSession::is_usable`]
//!    vaut `false`), sauf pour envoyer les lignes de retour arrière autorisées au point 4.
//! 6. Un drapeau d'**annulation** ([`CliCancellation`]) est vérifié à **chaque** `send_line` : une
//!    annulation (arrêt du serveur, échéance globale) interrompt l'envoi et déclenche le point 4.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::plugin_cli::CliPluginRegistry;
//! # fn exemple(plugin: Arc<dyn nos_connect::plugin_cli::PluginCli>) -> Result<(), nos_connect::errors::ConnectionError> {
//! let mut registry = CliPluginRegistry::new();
//! registry.record(plugin)?;
//! let p = registry.obtain("exemple-cli")?;
//! println!("{}", p.name());
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nos_data::tree::DataTree;
use nos_data::diff::Difference;
use nos_yang::context::YangContext;

use crate::errors::ConnectionError;

/// Plafond du cœur sur `CliPluginCapabilities::command_timeout` : 300 s.
///
/// ```
/// assert_eq!(nos_connect::plugin_cli::COMMAND_TIMEOUT_CAP.as_secs(), 300);
/// ```
pub const COMMAND_TIMEOUT_CAP: Duration = Duration::from_secs(300);

/// Module YANG fourni par un plugin : le plugin amène **son propre** modèle (pas de modèle
/// constructeur copié dans le dépôt).
///
/// ```
/// use nos_connect::plugin_cli::ModuleYang;
/// let m = ModuleYang { name: "ex-cli".to_owned(), revision: Some("2026-01-01".to_owned()), text: "module ex-cli { }".to_owned() };
/// assert_eq!(m.name, "ex-cli");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleYang {
    /// Nom du module.
    pub name: String,
    /// Révision, si le module en a une.
    pub revision: Option<String>,
    /// Texte du module (YANG).
    pub text: String,
}

/// Comment défaire une écriture ratée.
///
/// ```
/// use nos_connect::plugin_cli::RollbackCapabilities;
/// assert_ne!(RollbackCapabilities::NativeCommit, RollbackCapabilities::NoneValue);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RollbackCapabilities {
    /// L'équipement a un commit natif : `apply` prépare, `validate_native` valide,
    /// `abandon_native` annule.
    NativeCommit,
    /// Le plugin sait écrire les commandes inverses des lignes parties (`inverse_commands`).
    InverseCommands,
    /// Aucun moyen : un échec laisse l'équipement dans un état inconnu.
    NoneValue,
}

/// Capacités déclarées par un plugin. Le cœur **borne** les valeurs
/// ([`CliSessionRules::with_capabilities`]) : un plugin ne peut ni dépasser les plafonds du cœur ni
/// les relever.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::plugin_cli::{CliPluginCapabilities, RollbackCapabilities};
/// let c = CliPluginCapabilities {
///     rollback: RollbackCapabilities::NoneValue,
///     prompt_pagination: Some("--More--".to_owned()),
///     command_timeout: Duration::from_secs(30),
///     enter_config: vec!["configure terminal".to_owned()],
///     validate: Vec::new(),
///     exit_config: vec!["end".to_owned()],
///     secret_patterns: vec!["enable".to_owned()],
/// };
/// assert_eq!(c.enter_config.len(), 1);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct CliPluginCapabilities {
    /// Moyen de retour arrière.
    pub rollback: RollbackCapabilities,
    /// Texte de l'invite de pagination (`--More--`), ou `None`. Le cœur y répond seul (`l03`).
    pub prompt_pagination: Option<String>,
    /// Délai maximal d'attente d'une réponse, par commande ; borné à [`COMMAND_TIMEOUT_CAP`].
    pub command_timeout: Duration,
    /// Lignes de **préambule** envoyées avant les commandes (`configure terminal`). Elles font partie du
    /// plan affiché.
    pub enter_config: Vec<String>,
    /// Lignes de **validation** envoyées après les commandes (`commit`). Elles font partie du plan
    /// affiché.
    pub validate: Vec<String>,
    /// Lignes de **sortie** du mode de configuration (`end`). Elles font partie du plan affiché.
    pub exit_config: Vec<String>,
    /// Mots-clés **supplémentaires** après lesquels une valeur est secrète (`mask_line`), en plus
    /// des mots par défaut.
    pub secret_patterns: Vec<String>,
}

impl std::fmt::Debug for CliPluginCapabilities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapacitesPluginCli")
            .field("retour_arriere", &self.rollback)
            .field("invite_pagination", &self.prompt_pagination)
            .field("delai_commande", &self.command_timeout)
            .field("entrer_config", &self.enter_config.len())
            .field("valider", &self.validate.len())
            .field("sortir_config", &self.exit_config.len())
            .field("motifs_secrets", &"[masqués]")
            .finish()
    }
}

/// Une écriture CLI, telle qu'elle est **affichée** et telle qu'elle partira.
///
/// ```
/// use nos_connect::plugin_cli::PlanCli;
/// let p = PlanCli { enter: vec!["conf t".to_owned()], commands: vec!["hostname r1".to_owned()], validate: Vec::new(), exit: vec!["end".to_owned()] };
/// assert_eq!(p.lines(), vec!["conf t", "hostname r1", "end"]);
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PlanCli {
    /// Préambule (`enter_config`).
    pub enter: Vec<String>,
    /// Commandes calculées par le plugin.
    pub commands: Vec<String>,
    /// Validation (`validate`).
    pub validate: Vec<String>,
    /// Sortie (`exit_config`).
    pub exit: Vec<String>,
}

impl PlanCli {
    /// Toutes les lignes, dans l'ordre d'envoi. **Vide** quand `commands` est vide : un plan sans
    /// commande n'envoie rien (le préambule seul n'a pas de sens).
    ///
    /// ```
    /// use nos_connect::plugin_cli::PlanCli;
    /// assert!(PlanCli::default().lines().is_empty());
    /// ```
    pub fn lines(&self) -> Vec<&str> {
        if self.commands.is_empty() {
            return Vec::new();
        }
        self.enter
            .iter()
            .chain(self.commands.iter())
            .chain(self.validate.iter())
            .chain(self.exit.iter())
            .map(String::as_str)
            .collect()
    }

    /// Copie du plan utilisable pour l'affichage ou les journaux, avec les secrets masqués.
    pub fn display_masked(&self, additional_patterns: &[String]) -> PlanCli {
        PlanCli {
            enter: self
                .enter
                .iter()
                .map(|l| mask_line(l, additional_patterns))
                .collect(),
            commands: self
                .commands
                .iter()
                .map(|l| mask_line(l, additional_patterns))
                .collect(),
            validate: self
                .validate
                .iter()
                .map(|l| mask_line(l, additional_patterns))
                .collect(),
            exit: self
                .exit
                .iter()
                .map(|l| mask_line(l, additional_patterns))
                .collect(),
        }
    }
}

fn line_plan(plan: &PlanCli, index_value: usize) -> Option<&str> {
    let commands_empty = plan.commands.is_empty();
    if commands_empty {
        return None;
    }
    if index_value < plan.enter.len() {
        return Some(&plan.enter[index_value]);
    }
    let index_value = index_value - plan.enter.len();
    if index_value < plan.commands.len() {
        return Some(&plan.commands[index_value]);
    }
    let index_value = index_value - plan.commands.len();
    if index_value < plan.validate.len() {
        return Some(&plan.validate[index_value]);
    }
    plan.exit
        .get(index_value - plan.validate.len())
        .map(String::as_str)
}

impl std::fmt::Debug for PlanCli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanCli")
            .field("entrer", &vec!["***"; self.enter.len()])
            .field("commandes", &vec!["***"; self.commands.len()])
            .field("valider", &vec!["***"; self.validate.len()])
            .field("sortir", &vec!["***"; self.exit.len()])
            .finish()
    }
}

/// Session CLI **fournie par le cœur**. Méthodes **synchrones** : le plugin tourne dans un fil
/// bloquant. Elle ne donne accès à aucun secret ni socket.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::errors::ConnectionError;
/// use nos_connect::plugin_cli::SessionCli;
/// struct Quiet;
/// impl SessionCli for Quiet {
///     fn send_line(&mut self, _ligne: &str) -> Result<String, ConnectionError> { Ok(String::new()) }
///     fn wait_prompt(&mut self, _invite: &str, _timeout: Duration) -> Result<String, ConnectionError> { Ok(String::new()) }
/// }
/// let _s: &mut dyn SessionCli = &mut Quiet;
/// ```
pub trait SessionCli {
    /// Envoie **une** ligne (le cœur ajoute la fin de ligne), puis lit jusqu'à la prochaine invite
    /// d'équipement. Rend la sortie **nettoyée** (UTF-8 avec remplacement, ANSI et caractères de
    /// contrôle retirés sauf `\n` et `\t`, écho retiré, pagination déjà traitée) et **bornée**.
    ///
    /// Refus **avant** l'envoi (`DeniedOperation`, rien n'est parti) : ligne contenant `\n`, `\r`,
    /// `\0`, ESC ou un autre caractère de contrôle (sauf la tabulation) ; ligne plus longue que
    /// `line_max` ; plus de `max_lines_per_plan` lignes ; ligne **hors plan** (ni la suivante du
    /// plan, ni une ligne de retour arrière autorisée) ; annulation demandée ; session inutilisable ;
    /// échéance globale passée. Échec de lecture : `TimeoutExceeded` (`operation` = `cli`) ou
    /// `ClosedSession`.
    fn send_line(&mut self, line: &str) -> Result<String, ConnectionError>;

    /// Attend que `prompt` apparaisse **sur la dernière ligne complète** de la sortie (ancrage en fin
    /// de ligne, jamais au milieu d'un texte), au plus `timeout`. Le délai réellement employé est
    /// `min(timeout, command_timeout, time remaining de write_deadline)` : un plugin ne peut pas
    /// attendre plus longtemps que le cœur ne le permet (pendant le retour arrière, le temps restant
    /// est celui de `rollback_deadline`). Dépassement : `TimeoutExceeded` (`operation` = `cli`).
    fn wait_prompt(
        &mut self,
        prompt: &str,
        timeout: Duration,
    ) -> Result<String, ConnectionError>;
}

/// Plugin CLI. `Send + Sync` : un plugin est partagé entre les tâches (`Arc`), sans état de session.
///
/// Toute méthode peut paniquer sans conséquence pour le processus (le cœur l'intercepte), mais voir la
/// documentation du module : **ce n'est pas une isolation**.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::errors::ConnectionError;
/// use nos_connect::plugin_cli::{CliPluginCapabilities, RollbackCapabilities, ModuleYang, PluginCli, SessionCli};
/// use nos_data::tree::DataTree;
/// use nos_data::diff::Difference;
/// struct Exemple;
/// impl PluginCli for Exemple {
///     fn name(&self) -> &str { "exemple-cli" }
///     fn modules_yang(&self) -> &[ModuleYang] { &[] }
///     fn read_config(&self, _s: &mut dyn SessionCli, _c: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<DataTree, ConnectionError> {
///         Err(ConnectionError::ClosedSession)
///     }
///     fn compute_commands(&self, _x: &Difference) -> Result<Vec<String>, ConnectionError> { Ok(Vec::new()) }
///     fn apply(&self, _s: &mut dyn SessionCli, _c: &[String]) -> Result<(), ConnectionError> { Ok(()) }
///     fn capabilities(&self) -> CliPluginCapabilities {
///         CliPluginCapabilities {
///             rollback: RollbackCapabilities::NoneValue,
///             prompt_pagination: None,
///             command_timeout: Duration::from_secs(30),
///             enter_config: Vec::new(),
///             validate: Vec::new(),
///             exit_config: Vec::new(),
///             secret_patterns: Vec::new(),
///         }
///     }
/// }
/// assert_eq!(Exemple.name(), "exemple-cli");
/// ```
pub trait PluginCli: Send + Sync {
    /// Nom unique du plugin (lettres minuscules, chiffres, `-`, `_` ; 1 à 64 caractères) : celui que
    /// cite le profil (`transport.plugin`).
    fn name(&self) -> &str;

    /// Modules YANG du plugin : le schéma de la configuration qu'il lit et écrit. Le cœur en construit
    /// le [`YangContext`] qu'il passe à `read_config`.
    fn modules_yang(&self) -> &[ModuleYang];

    /// Lit la configuration (commandes d'affichage envoyées par `session`) et la rend en arbre de M2
    /// du `context`. Le cœur **valide** l'arbre rendu ; un arbre hors schéma est refusé
    /// ([`ConnectionError::Data`]) et rien n'est gardé (`l02`).
    ///
    /// Écart au texte du paquet WP501 : le paramètre `context` est ajouté, car sans schéma un plugin ne
    /// peut pas construire un `DataTree`.
    fn read_config(
        &self,
        session: &mut dyn SessionCli,
        context: &Arc<YangContext>,
    ) -> Result<DataTree, ConnectionError>;

    /// Traduit une différence M2 en lignes de configuration (**sans** préambule ni validation, qui
    /// viennent des capacités) : le cœur en fait le plan affiché (`BRIEF-SIG-1`, `w01`). Fonction
    /// **pure** (pas de session) et déterministe. Différence vide : liste vide. Les lignes respectent
    /// les limites de la session (pas de caractère de contrôle, longueur bornée).
    fn compute_commands(&self, diff: &Difference) -> Result<Vec<String>, ConnectionError>;

    /// Envoie les commandes dans l'ordre, avec `session`. S'arrête à la première erreur
    /// ([`ConnectionError::CliCommandRefused`]). Ne valide pas : la validation est une ligne du plan
    /// (`validate`) ou [`PluginCli::validate_native`].
    fn apply(
        &self,
        session: &mut dyn SessionCli,
        commands: &[String],
    ) -> Result<(), ConnectionError>;

    /// Capacités du plugin.
    fn capabilities(&self) -> CliPluginCapabilities;

    /// Lignes d'abandon natif autorisées par le plugin. Une liste vide signifie qu'aucun abandon
    /// natif ne peut être prouvé par la session.
    fn lines_abandoned_native(&self) -> Vec<String> {
        vec!["abandonner".to_owned()]
    }

    /// Commandes de défaite des lignes de `commands` **réellement parties** (`applied_all`, comptées par
    /// le cœur ; la ligne en cours au moment de l'échec en fait partie ; le préambule n'en fait pas
    /// partie), dans
    /// l'ordre où elles doivent partir (en général l'ordre inverse). Le plugin n'a droit qu'aux
    /// inverses de ces lignes : toute autre ligne est refusée par la session. Défaut : erreur
    /// `PluginCliError` (« pas de commandes inverses »).
    fn inverse_commands(
        &self,
        _diff: &Difference,
        _applied: &[String],
    ) -> Result<Vec<String>, ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.name().to_owned(),
            message: "pas de commandes inverses".to_owned(),
        })
    }

    /// Paires (ligne originale réellement envoyée, ligne inverse) dans l'ordre d'envoi. Le cœur
    /// vérifie que chaque source apparaît exactement une fois en ordre rétrograde.
    fn paired_inverse_commands(
        &self,
        diff: &Difference,
        applied_all: &[String],
    ) -> Result<Vec<(String, String)>, ConnectionError> {
        let inverse_items = self.inverse_commands(diff, applied_all)?;
        if inverse_items.len() != applied_all.len() {
            return Err(ConnectionError::PluginCliError {
                plugin: self.name().to_owned(),
                message: "nombre de commandes inverses incohérent".to_owned(),
            });
        }
        Ok(applied_all.iter().rev().cloned().zip(inverse_items).collect())
    }

    /// Valide les changements préparés (`NativeCommit`). Défaut : ne fait rien.
    fn validate_native(&self, _session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
        Ok(())
    }

    /// Abandonne les changements préparés (`NativeCommit`). Défaut : erreur `PluginCliError`
    /// (« pas d'abandon natif »).
    fn abandon_native(&self, _session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.name().to_owned(),
            message: "pas d'abandon natif".to_owned(),
        })
    }
}

/// Registre des plugins, rempli au démarrage (enregistrement **statique** : pas de chargement
/// dynamique de bibliothèque).
///
/// ```
/// use nos_connect::plugin_cli::CliPluginRegistry;
/// assert!(CliPluginRegistry::new().names().is_empty());
/// ```
#[derive(Default)]
pub struct CliPluginRegistry {
    plugins: BTreeMap<String, Arc<dyn PluginCli>>,
}

impl CliPluginRegistry {
    /// Registre vide : aucun plugin préenregistré (`e01`).
    ///
    /// ```
    /// use nos_connect::plugin_cli::CliPluginRegistry;
    /// assert!(CliPluginRegistry::new().names().is_empty());
    /// ```
    pub fn new() -> CliPluginRegistry {
        CliPluginRegistry::default()
    }

    /// Enregistre un plugin sous son nom.
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::DuplicateCliPlugin`] si le nom existe (l'ancien reste, `e04`) ;
    /// [`ConnectionError::PluginCliError`] si le nom n'est pas un identifiant valide.
    ///
    /// ```no_run
    /// # fn exemple(r: &mut nos_connect::plugin_cli::CliPluginRegistry, p: std::sync::Arc<dyn nos_connect::plugin_cli::PluginCli>) -> Result<(), nos_connect::errors::ConnectionError> {
    /// r.record(p)?;
    /// # Ok(()) }
    /// ```
    pub fn record(&mut self, plugin: Arc<dyn PluginCli>) -> Result<(), ConnectionError> {
        let name = call_plugin("plugin-cli", || Ok(plugin.name().to_owned()))?;
        if !valid_name(&name) {
            return Err(ConnectionError::PluginCliError {
                plugin: name,
                message: "nom de plugin invalide".to_owned(),
            });
        }
        if self.plugins.contains_key(&name) {
            return Err(ConnectionError::DuplicateCliPlugin { plugin: name });
        }
        self.plugins.insert(name, plugin);
        Ok(())
    }

    /// Cherche un plugin par nom (`e02`).
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::UnknownCliPlugin`] (`e03`).
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_connect::plugin_cli::CliPluginRegistry) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _p = r.obtain("exemple-cli")?;
    /// # Ok(()) }
    /// ```
    pub fn obtain(&self, name: &str) -> Result<Arc<dyn PluginCli>, ConnectionError> {
        self.plugins
            .get(name)
            .cloned()
            .ok_or_else(|| ConnectionError::UnknownCliPlugin {
                plugin: name.to_owned(),
            })
    }

    /// Noms enregistrés, triés.
    ///
    /// ```
    /// use nos_connect::plugin_cli::CliPluginRegistry;
    /// assert_eq!(CliPluginRegistry::new().names().len(), 0);
    /// ```
    pub fn names(&self) -> Vec<&str> {
        self.plugins.keys().map(String::as_str).collect()
    }
}

/// Transport brut d'une session CLI : octets d'un terminal. **Seul le cœur le possède** ; le plugin
/// ne le voit pas. Le branchement sur SSH (PTY) est fait avec le premier plugin réel, après la v1.0 ;
/// en J5, les tests fournissent un faux équipement.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::errors::ConnectionError;
/// use nos_connect::plugin_cli::TransportCli;
/// struct Empty;
/// impl TransportCli for Empty {
///     fn write(&mut self, _bytes: &[u8]) -> Result<(), ConnectionError> { Ok(()) }
///     fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> { Ok(Vec::new()) }
/// }
/// let _t: Box<dyn TransportCli> = Box::new(Empty);
/// ```
pub trait TransportCli: Send {
    /// Écrit des octets vers l'équipement.
    fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError>;
    /// Lit les octets disponibles, en attendant au plus `timeout` ; rend `TimeoutExceeded` s'il n'y en a
    /// aucun, `ClosedSession` si le flux est fini.
    fn read(&mut self, timeout: Duration) -> Result<Vec<u8>, ConnectionError>;
}

/// Règles de la session supervisée.
///
/// ```
/// use nos_connect::plugin_cli::CliSessionRules;
/// let r = CliSessionRules::by_default("#");
/// assert_eq!(r.prompt, "#");
/// assert_eq!(r.max_output_size, 16 * 1024 * 1024);
/// assert_eq!(r.line_max, 1024);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliSessionRules {
    /// Fin de l'invite de l'équipement (`#`, `>`...) : la réponse est finie quand la **dernière ligne
    /// complète** de la sortie se termine par elle (ancrage en fin de ligne).
    pub prompt: String,
    /// Texte de l'invite de pagination, ou `None`.
    pub pagination: Option<String>,
    /// Texte envoyé pour passer une page (espace par défaut).
    pub pagination_response: String,
    /// Délai d'attente par commande (30 s par défaut) ; au plus [`COMMAND_TIMEOUT_CAP`].
    pub command_timeout: Duration,
    /// Taille maximale de la sortie d'une commande (16 Mio) ; au-delà : `PluginCliError`
    /// (« sortie trop grande »).
    pub max_output_size: usize,
    /// Nombre maximal de pages d'une commande (10 000) ; évite une pagination sans fin.
    pub pages_max: usize,
    /// Longueur maximale d'une ligne envoyée, en octets (1 024).
    pub line_max: usize,
    /// Nombre maximal de lignes d'un plan, préambule compris (10 000).
    pub max_lines_per_plan: usize,
    /// Durée totale maximale d'une écriture, de la première ligne à la dernière (10 min) ; passée,
    /// toute `send_line` est refusée. Elle borne aussi `wait_prompt`.
    pub write_deadline: Duration,
    /// Durée maximale du retour arrière, **indépendante** de `write_deadline` et de l'annulation
    /// (2 min).
    pub rollback_deadline: Duration,
}

impl CliSessionRules {
    /// Règles par défaut pour une invite.
    ///
    /// ```
    /// use nos_connect::plugin_cli::CliSessionRules;
    /// assert_eq!(CliSessionRules::by_default(">").pages_max, 10_000);
    /// ```
    pub fn by_default(prompt: &str) -> CliSessionRules {
        CliSessionRules {
            prompt: prompt.to_owned(),
            pagination: None,
            pagination_response: " ".to_owned(),
            command_timeout: Duration::from_secs(30),
            max_output_size: 16 * 1024 * 1024,
            pages_max: 10_000,
            line_max: 1024,
            max_lines_per_plan: 10_000,
            write_deadline: Duration::from_secs(600),
            rollback_deadline: Duration::from_secs(120),
        }
    }

    /// Reprend les capacités d'un plugin **en les bornant** : `command_timeout` = le plus petit de la
    /// demande du plugin et de [`COMMAND_TIMEOUT_CAP`] (et jamais plus que la valeur actuelle si
    /// celle-ci est plus petite) ; `pagination` = celle du plugin. Les autres plafonds
    /// (`line_max`, `max_lines_per_plan`, `write_deadline`, `max_output_size`, `pages_max`) ne
    /// sont **pas** réglables par un plugin.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_connect::plugin_cli::{CliPluginCapabilities, RollbackCapabilities, CliSessionRules};
    /// let c = CliPluginCapabilities {
    ///     rollback: RollbackCapabilities::NoneValue,
    ///     prompt_pagination: None,
    ///     command_timeout: Duration::from_secs(86_400),
    ///     enter_config: Vec::new(),
    ///     validate: Vec::new(),
    ///     exit_config: Vec::new(),
    ///     secret_patterns: Vec::new(),
    /// };
    /// let r = CliSessionRules::by_default("#").with_capabilities(&c);
    /// assert_eq!(r.command_timeout, Duration::from_secs(30));
    /// ```
    pub fn with_capabilities(mut self, capabilities: &CliPluginCapabilities) -> CliSessionRules {
        self.command_timeout = self
            .command_timeout
            .min(capabilities.command_timeout)
            .min(COMMAND_TIMEOUT_CAP);
        self.pagination = capabilities.prompt_pagination.clone();
        self
    }
}

/// Drapeau d'annulation partagé : le serveur (arrêt, échéance) le lève, la session le **vérifie à
/// chaque `send_line`**.
///
/// ```
/// use nos_connect::plugin_cli::CliCancellation;
/// let a = CliCancellation::new_value();
/// let b = a.clone();
/// assert!(!b.is_cancelled());
/// a.cancel();
/// assert!(b.is_cancelled());
/// ```
#[derive(Debug, Clone, Default)]
pub struct CliCancellation {
    flag: Arc<AtomicBool>,
}

impl CliCancellation {
    /// Drapeau baissé.
    ///
    /// ```
    /// assert!(!nos_connect::plugin_cli::CliCancellation::new_value().is_cancelled());
    /// ```
    pub fn new_value() -> CliCancellation {
        CliCancellation::default()
    }

    /// Lève le drapeau (irréversible).
    ///
    /// ```
    /// let a = nos_connect::plugin_cli::CliCancellation::new_value();
    /// a.cancel();
    /// assert!(a.is_cancelled());
    /// ```
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Le drapeau est-il levé ?
    ///
    /// ```
    /// assert!(!nos_connect::plugin_cli::CliCancellation::new_value().is_cancelled());
    /// ```
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

/// Observe les lignes **réellement envoyées** par la session (preuve de `BRIEF-SIG-1` : le test
/// compare ce qui part au plan affiché). Reçoit la ligne **exacte**, donc éventuellement un secret :
/// un observateur ne doit pas la journaliser.
///
/// ```
/// use nos_connect::plugin_cli::CliObserver;
/// struct Rien;
/// impl CliObserver for Rien {
///     fn was_sent(&self, _ligne: &str) {}
///     fn received_entry(&self, _taille: usize) {}
/// }
/// let _o: &dyn CliObserver = &Rien;
/// ```
pub trait CliObserver: Send + Sync {
    /// Une ligne vient d'être écrite vers l'équipement (après toutes les vérifications).
    fn was_sent(&self, line: &str);
    /// Une sortie de `size` octets (nettoyée) vient d'être lue.
    fn received_entry(&self, size: usize);
}

/// Session CLI supervisée par le cœur : implémente [`SessionCli`] au-dessus d'un [`TransportCli`].
/// Ne panique jamais, quelles que soient les octets reçus (`s04`). `Debug` n'affiche que des
/// compteurs.
///
/// ```no_run
/// use nos_connect::plugin_cli::{CliSessionRules, SupervisedCliSession, TransportCli};
/// # fn exemple(t: Box<dyn TransportCli>) {
/// let s = SupervisedCliSession::new_value(t, CliSessionRules::by_default("#"));
/// assert!(s.is_usable());
/// # }
/// ```
pub struct SupervisedCliSession {
    transport: Box<dyn TransportCli>,
    rules: CliSessionRules,
    usable: bool,
    cancellation: CliCancellation,
    log: Vec<String>,
    log_plan_start: usize,
    plan_imposed: Option<PlanCli>,
    observer: Option<Arc<dyn CliObserver>>,
    cursor_plan: usize,
    return_allowed: Vec<String>,
    cursor_return: usize,
    return_active: bool,
    validation_native_active: bool,
    native_validation_lines: Vec<String>,
    validation_native_max: usize,
    deadline: Option<Instant>,
    return_deadline: Option<Instant>,
    line_number: usize,
}

impl SupervisedCliSession {
    /// Crée la session (utilisable, sans plan imposé, drapeau d'annulation baissé).
    ///
    /// ```no_run
    /// # fn exemple(t: Box<dyn nos_connect::plugin_cli::TransportCli>) {
    /// let _s = nos_connect::plugin_cli::SupervisedCliSession::new_value(t, nos_connect::plugin_cli::CliSessionRules::by_default("#"));
    /// # }
    /// ```
    pub fn new_value(
        transport: Box<dyn TransportCli>,
        rules: CliSessionRules,
    ) -> SupervisedCliSession {
        let pagination_valid = !rules.pagination.as_ref().is_some_and(String::is_empty);
        SupervisedCliSession {
            transport,
            rules,
            usable: pagination_valid,
            cancellation: CliCancellation::new_value(),
            log: Vec::new(),
            log_plan_start: 0,
            plan_imposed: None,
            observer: None,
            cursor_plan: 0,
            return_allowed: Vec::new(),
            cursor_return: 0,
            return_active: false,
            validation_native_active: false,
            native_validation_lines: Vec::new(),
            validation_native_max: 0,
            deadline: None,
            return_deadline: None,
            line_number: 0,
        }
    }

    /// Joint un observateur des lignes envoyées.
    ///
    /// ```no_run
    /// # fn exemple(s: nos_connect::plugin_cli::SupervisedCliSession, o: std::sync::Arc<dyn nos_connect::plugin_cli::CliObserver>) {
    /// let s = s.with_observer(o);
    /// assert!(s.observer().is_some());
    /// # }
    /// ```
    pub fn with_observer(
        mut self,
        observer: Arc<dyn CliObserver>,
    ) -> SupervisedCliSession {
        self.observer = Some(observer);
        self
    }

    /// Observateur joint, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SupervisedCliSession) -> bool { s.observer().is_some() }
    /// ```
    pub fn observer(&self) -> Option<&Arc<dyn CliObserver>> {
        self.observer.as_ref()
    }

    /// Règles en vigueur.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SupervisedCliSession) -> &str { &s.rules().prompt }
    /// ```
    pub fn rules(&self) -> &CliSessionRules {
        &self.rules
    }

    /// `false` après toute erreur (sauf pour envoyer les lignes de retour arrière autorisées) et après
    /// une annulation.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SupervisedCliSession) -> bool { s.is_usable() }
    /// ```
    pub fn is_usable(&self) -> bool {
        self.usable
    }

    /// Poignée du drapeau d'annulation de cette session.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SupervisedCliSession) { s.cancellation().cancel(); }
    /// ```
    pub fn cancellation(&self) -> &CliCancellation {
        &self.cancellation
    }

    /// Journal des lignes **réellement parties**, dans l'ordre, lignes exactes (donc à ne jamais
    /// journaliser ni afficher sans [`mask_line`]).
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SupervisedCliSession) -> usize { s.log().len() }
    /// ```
    pub fn log(&self) -> &[String] {
        &self.log
    }

    /// Plan actuellement imposé, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SupervisedCliSession) -> bool { s.plan_imposed().is_some() }
    /// ```
    pub fn plan_imposed(&self) -> Option<&PlanCli> {
        self.plan_imposed.as_ref()
    }

    /// Impose le plan : à partir de maintenant, chaque ligne envoyée doit être la **suivante** du plan
    /// (`plan.lines()`). Refus (`DeniedOperation`) si un plan est déjà en cours ou si le plan
    /// dépasse `max_lines_per_plan`.
    ///
    /// ```no_run
    /// # fn exemple(s: &mut nos_connect::plugin_cli::SupervisedCliSession, p: nos_connect::plugin_cli::PlanCli) -> Result<(), nos_connect::errors::ConnectionError> {
    /// s.impose_plan(p)?;
    /// # Ok(()) }
    /// ```
    pub fn impose_plan(&mut self, plan: PlanCli) -> Result<(), ConnectionError> {
        if self.plan_imposed.is_some()
            || !self.usable
            || plan.lines().len() > self.rules.max_lines_per_plan
        {
            return Err(session_denial(
                "plan déjà imposé, session inutilisable ou trop de lignes",
            ));
        }
        self.cursor_plan = 0;
        self.log_plan_start = self.log.len();
        self.return_allowed.clear();
        self.cursor_return = 0;
        self.return_active = false;
        self.deadline = Some(
            Instant::now()
                .checked_add(self.rules.write_deadline)
                .unwrap_or_else(Instant::now),
        );
        self.plan_imposed = Some(plan);
        Ok(())
    }

    /// Autorise des lignes de **retour arrière** (les seules, dans cet ordre) après un échec. Refus si
    /// elles dépassent les limites de la session.
    ///
    /// ```no_run
    /// # fn exemple(s: &mut nos_connect::plugin_cli::SupervisedCliSession) -> Result<(), nos_connect::errors::ConnectionError> {
    /// s.authorize_rollback(vec!["no hostname r1".to_owned()])?;
    /// # Ok(()) }
    /// ```
    pub fn authorize_rollback(&mut self, lines: Vec<String>) -> Result<(), ConnectionError> {
        if self.usable
            || self.plan_imposed.is_none()
            || lines.is_empty()
            || lines.len() > self.rules.max_lines_per_plan
        {
            return Err(session_denial(
                "retour arrière autorisé seulement après un échec",
            ));
        }
        if lines
            .iter()
            .any(|l| !line_valid(l, self.rules.line_max))
        {
            return Err(session_denial("ligne de retour arrière invalide"));
        }
        self.return_allowed = lines;
        self.cursor_return = 0;
        self.return_active = true;
        self.return_deadline = Some(
            Instant::now()
                .checked_add(self.rules.rollback_deadline)
                .unwrap_or_else(Instant::now),
        );
        Ok(())
    }

    /// **Resynchronise** après une sortie incohérente (invite perdue, sortie tronquée) : envoie une
    /// ligne vide, lit jusqu'à une invite ancrée, jette tout ce qui précède. Échec : la session devient
    /// inutilisable.
    ///
    /// ```no_run
    /// # fn exemple(s: &mut nos_connect::plugin_cli::SupervisedCliSession) -> Result<(), nos_connect::errors::ConnectionError> {
    /// s.resynchronize()?;
    /// # Ok(()) }
    /// ```
    pub fn resynchronize(&mut self) -> Result<(), ConnectionError> {
        if !self.usable {
            return Err(ConnectionError::ClosedSession);
        }
        self.transport.write(b"\n")?;
        let timeout = self.rules.command_timeout.min(Duration::from_secs(2));
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let scan_size = self
            .rules
            .prompt
            .len()
            .saturating_add(256)
            .min(self.rules.max_output_size);
        let mut queue = Vec::new();
        for _ in 0..self.rules.pages_max {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.usable = false;
                return Err(ConnectionError::TimeoutExceeded {
                    operation: "cli".to_owned(),
                    duration: timeout,
                });
            }
            match self.transport.read(remaining) {
                Ok(bytes) => {
                    add_queue(&mut queue, &bytes, scan_size);
                    if prompt_at_end(&queue, &self.rules.prompt) {
                        return Ok(());
                    }
                }
                Err(e) => {
                    self.usable = false;
                    return Err(e);
                }
            }
        }
        self.usable = false;
        Err(plugin_error("", "resynchronisation sans invite"))
    }
}

impl std::fmt::Debug for SupervisedCliSession {
    /// Compteurs seulement : jamais une ligne ni une sortie.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCliSupervisee")
            .field("utilisable", &self.usable)
            .field("lignes_envoyees", &self.log.len())
            .finish_non_exhaustive()
    }
}

impl SessionCli for SupervisedCliSession {
    /// Voir [`SessionCli::send_line`] : vérifications (caractères, longueur, plan, annulation,
    /// échéance), envoi, journal, observateur, nettoyage, pagination, invite ancrée, limites.
    fn send_line(&mut self, line: &str) -> Result<String, ConnectionError> {
        if !line_valid(line, self.rules.line_max)
            || (!self.usable && !self.return_active)
            || (self.cancellation.is_cancelled() && !self.return_active)
        {
            self.usable = false;
            return Err(session_denial(
                "ligne invalide, session inutilisable ou annulation demandée",
            ));
        }
        let rollback = self.return_active;
        let expected = if rollback {
            self.return_allowed
                .get(self.cursor_return)
                .map(String::as_str)
        } else {
            self.plan_imposed
                .as_ref()
                .and_then(|p| line_plan(p, self.cursor_plan))
        };
        if self.plan_imposed.is_some() && expected != Some(line) && !self.validation_native_active {
            return Err(session_denial("ligne hors plan imposé"));
        }
        if self.validation_native_active
            && self.native_validation_lines.len() >= self.validation_native_max
        {
            return Err(plugin_error("", "trop de lignes de validation native"));
        }
        if rollback && expected.is_none() {
            self.return_active = false;
            self.usable = false;
            return Err(session_denial("retour arrière déjà terminé"));
        }
        let deadline = if rollback {
            self.return_deadline
        } else {
            self.deadline
        };
        let remaining = deadline
            .map(|e| e.saturating_duration_since(Instant::now()))
            .unwrap_or(self.rules.write_deadline);
        if remaining.is_zero() {
            return Err(session_denial("échéance d'écriture dépassée"));
        }
        if let Err(e) = self.transport.write(format!("{line}\n").as_bytes()) {
            self.usable = false;
            return Err(e);
        }
        self.line_number = self.line_number.saturating_add(1);
        self.log.push(line.to_owned());
        if self.plan_imposed.is_none() && self.log.len() >= LOG_OUT_OF_PLAN_MAX {
            let to_remove = self.log.len() - LOG_OUT_OF_PLAN_TARGET;
            self.log.drain(..to_remove);
        }
        if self.validation_native_active {
            self.native_validation_lines.push(line.to_owned());
        }
        if rollback {
            self.cursor_return = self.cursor_return.saturating_add(1);
            if self.cursor_return == self.return_allowed.len() {
                self.return_active = false;
            }
        } else {
            self.cursor_plan = self.cursor_plan.saturating_add(1);
        }
        if let Some(o) = &self.observer {
            o.was_sent(line);
        }
        let waiting = self.rules.command_timeout.min(remaining);
        match self.read_response(line, waiting) {
            Ok(s)
                if s.contains('%')
                    || (!rollback && self.plan_imposed.is_some() && !s.trim().is_empty()) =>
            {
                self.usable = false;
                Err(ConnectionError::CliCommandRefused {
                    plugin: String::new(),
                    number_value: self.line_number,
                    line: mask_line(line, &[]),
                    response: truncate_characters(&mask_line(&s, &[]), 512),
                })
            }
            Ok(s) => Ok(s),
            Err(e) => {
                self.usable = false;
                Err(e)
            }
        }
    }

    /// Voir [`SessionCli::wait_prompt`].
    fn wait_prompt(
        &mut self,
        prompt: &str,
        timeout: Duration,
    ) -> Result<String, ConnectionError> {
        if prompt.is_empty() || !self.usable {
            return Err(ConnectionError::ClosedSession);
        }
        let deadline = if self.return_active {
            self.return_deadline
        } else {
            self.deadline
        };
        let remaining = deadline
            .map(|e| e.saturating_duration_since(Instant::now()))
            .unwrap_or(timeout);
        let timeout = timeout.min(self.rules.command_timeout).min(remaining);
        let wait_deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let mut buffer = Vec::new();
        let mut pages = 0usize;
        let scan_size = prompt
            .len()
            .max(self.rules.pagination.as_ref().map_or(0, String::len))
            .saturating_add(256)
            .min(self.rules.max_output_size);
        let mut queue = Vec::new();
        loop {
            let remaining = wait_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || buffer.len() >= self.rules.max_output_size {
                self.usable = false;
                return Err(ConnectionError::TimeoutExceeded {
                    operation: "cli".to_owned(),
                    duration: timeout.min(self.rules.command_timeout),
                });
            }
            let remaining_buf = self.rules.max_output_size.saturating_sub(buffer.len());
            let chunks = match self.transport.read(remaining) {
                Ok(b) => b,
                Err(e) => {
                    self.usable = false;
                    return Err(e);
                }
            };
            if chunks.is_empty() {
                self.usable = false;
                return Err(ConnectionError::ClosedSession);
            }
            if chunks.len() > remaining_buf {
                self.usable = false;
                return Err(plugin_error("", "sortie trop grande"));
            }
            add_queue(&mut queue, &chunks, scan_size);
            buffer.extend_from_slice(&chunks);
            if prompt_at_end(&queue, prompt) {
                break;
            }
            if let Some(page) = self.rules.pagination.as_ref()
                && contains_marker(&queue, page)
            {
                pages = pages.saturating_add(1);
                if pages > self.rules.pages_max {
                    self.usable = false;
                    return Err(plugin_error("", "trop de pages"));
                }
                remove_marker(&mut queue, page);
                let page = self.rules.pagination_response.as_bytes();
                if self.transport.write(page).is_err() {
                    self.usable = false;
                    return Err(ConnectionError::ClosedSession);
                }
            }
        }
        if let Some(o) = &self.observer {
            o.received_entry(buffer.len());
        }
        let mut own = clean_output(&buffer);
        if let Some(pos) = own.find('\n')
            && own[..pos].trim_end() == prompt
        {
            own.drain(..=pos);
        }
        let echo = own.find('\n').map(|p| own[..p].trim());
        if echo.is_some_and(|e| e == self.log.last().map(String::as_str).unwrap_or(""))
            && let Some(pos) = own.find('\n')
        {
            own.drain(..=pos);
        }
        if let Some(page) = &self.rules.pagination {
            own = own.replace(page, "");
        }
        remove_last_prompt_line(&mut own, prompt);
        Ok(own)
    }
}

impl SupervisedCliSession {
    fn read_response(&mut self, line: &str, timeout: Duration) -> Result<String, ConnectionError> {
        let mut buffer = Vec::new();
        let mut pages = 0usize;
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let scan_size = self
            .rules
            .prompt
            .len()
            .max(self.rules.pagination.as_ref().map_or(0, String::len))
            .saturating_add(256)
            .min(self.rules.max_output_size);
        let mut queue = Vec::new();
        loop {
            let remaining_time = deadline.saturating_duration_since(Instant::now());
            if remaining_time.is_zero() {
                return Err(ConnectionError::TimeoutExceeded {
                    operation: "cli".to_owned(),
                    duration: timeout,
                });
            }
            let remaining = self.rules.max_output_size.saturating_sub(buffer.len());
            let chunks = self.transport.read(remaining_time)?;
            if chunks.is_empty() {
                return Err(ConnectionError::ClosedSession);
            }
            if chunks.len() > remaining {
                return Err(plugin_error("", "sortie trop grande"));
            }
            add_queue(&mut queue, &chunks, scan_size);
            buffer.extend_from_slice(&chunks);
            if prompt_at_end(&queue, &self.rules.prompt) {
                break;
            }
            if let Some(page) = self.rules.pagination.as_ref()
                && contains_marker(&queue, page)
            {
                pages = pages.saturating_add(1);
                if pages > self.rules.pages_max {
                    return Err(plugin_error("", "trop de pages"));
                }
                remove_marker(&mut queue, page);
                self.transport
                    .write(self.rules.pagination_response.as_bytes())?;
            }
        }
        if let Some(o) = &self.observer {
            o.received_entry(buffer.len());
        }
        let mut output = clean_output(&buffer);
        if let Some(p) = output.find('\n')
            && output[..p].trim() == line
        {
            output.drain(..=p);
        }
        if let Some(page) = &self.rules.pagination {
            output = output.replace(page, "");
        }
        remove_last_prompt_line(&mut output, &self.rules.prompt);
        Ok(output)
    }
}

/// Retire toute la dernière ligne lorsqu'elle se termine par l'invite reconnue.
fn remove_last_prompt_line(output: &mut String, prompt: &str) {
    // Mêmes règles que `last_line` : les lignes vides de fin (par exemple une séquence ANSI après
    // l'invite, retirée par le nettoyage) ne cachent pas la ligne d'invite.
    let end = output.trim_end_matches(['\n', '\r']).len();
    let start = output[..end].rfind('\n').map_or(0, |position| position + 1);
    if output[start..end].ends_with(prompt) {
        output.truncate(start);
    }
}

fn plugin_error(plugin: &str, message: &str) -> ConnectionError {
    ConnectionError::PluginCliError {
        plugin: plugin.to_owned(),
        message: message.to_owned(),
    }
}

fn session_denial(reason: &str) -> ConnectionError {
    ConnectionError::DeniedOperation {
        reason: reason.to_owned(),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn line_valid(line: &str, maximum: usize) -> bool {
    line.len() <= maximum && line.chars().all(|c| !c.is_control() || c == '\t')
}

fn last_line(text: &str) -> Option<&str> {
    text.rsplit('\n').find(|l| !l.is_empty())
}

fn add_queue(queue: &mut Vec<u8>, bytes: &[u8], maximum: usize) {
    let maximum = maximum.max(1);
    if bytes.len() >= maximum {
        queue.clear();
        queue.extend_from_slice(&bytes[bytes.len() - maximum..]);
        return;
    }
    queue.extend_from_slice(bytes);
    if queue.len() > maximum {
        let start = queue.len() - maximum;
        queue.copy_within(start.., 0);
        queue.truncate(maximum);
    }
}

fn prompt_at_end(queue: &[u8], prompt: &str) -> bool {
    if queue.last() == Some(&b'\n') || prompt.is_empty() {
        return false;
    }
    let output = clean_output(queue);
    last_line(&output).is_some_and(|line| line.ends_with(prompt))
}

fn contains_marker(queue: &[u8], marker: &str) -> bool {
    !marker.is_empty()
        && queue
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
}

fn remove_marker(queue: &mut Vec<u8>, marker: &str) {
    if marker.is_empty() {
        return;
    }
    let size = marker.len();
    let mut start = 0;
    while start + size <= queue.len() {
        if queue[start..start + size] == *marker.as_bytes() {
            queue.drain(start..start + size);
        } else {
            start += 1;
        }
    }
}

fn authorize_output(
    session: &mut SupervisedCliSession,
    lines: &[String],
) -> Result<Vec<String>, ConnectionError> {
    if lines.is_empty() {
        session.return_active = false;
        return Ok(Vec::new());
    }
    session.authorize_rollback(lines.to_vec())?;
    Ok(lines.to_vec())
}

fn call_plugin<T>(
    plugin: &str,
    call: impl FnOnce() -> Result<T, ConnectionError>,
) -> Result<T, ConnectionError> {
    match catch_unwind(AssertUnwindSafe(call)) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line,
            response,
        })) => Err(ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line: mask_line(&line, &[]),
            response: truncate_characters(&mask_line(&response, &[]), 512),
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(plugin_error(plugin, "panique du plugin")),
    }
}

fn truncate_characters(text: &str, maximum: usize) -> String {
    text.chars().take(maximum).collect()
}

fn mask_error(error: ConnectionError, patterns: &[String]) -> ConnectionError {
    match error {
        ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line,
            response,
        } => ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line: mask_line(&line, patterns),
            response: truncate_characters(&mask_line(&response, patterns), 512),
        },
        ConnectionError::PluginCliError { plugin, message } => ConnectionError::PluginCliError {
            plugin,
            message: truncate_characters(&mask_line(&message, patterns), 512),
        },
        e => e,
    }
}

fn associate_plugin(error: ConnectionError, name: &str) -> ConnectionError {
    match error {
        ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line,
            response,
        } => ConnectionError::CliCommandRefused {
            plugin: if plugin.is_empty() {
                name.to_owned()
            } else {
                plugin
            },
            number_value,
            line,
            response,
        },
        e => e,
    }
}

/// Nettoie une sortie de terminal : UTF-8 avec remplacement, séquences ANSI retirées, caractères de
/// contrôle retirés sauf `\n` et `\t`, `\r` retiré. Ne panique jamais, quelle que soit l'entrée.
///
/// ```no_run
/// use nos_connect::plugin_cli::clean_output;
/// assert_eq!(clean_output(b"\x1b[31mok\x1b[0m\r\n"), "ok\n");
/// ```
pub fn clean_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut outcome = String::with_capacity(text.len().min(16 * 1024 * 1024));
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for x in chars.by_ref() {
                    if ('@'..='~').contains(&x) {
                        break;
                    }
                }
            } else if chars.peek() == Some(&']') {
                chars.next();
                while let Some(x) = chars.next() {
                    if x == '\u{7}' {
                        break;
                    }
                    if x == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' {
            continue;
        }
        if c == '\n' || c == '\t' || !c.is_control() {
            outcome.push(c);
        }
    }
    outcome
}

/// Mots-clés par défaut après lesquels une valeur est secrète.
///
/// ```
/// assert!(nos_connect::plugin_cli::DEFAULT_SECRET_WORDS.contains(&"password"));
/// ```
pub const DEFAULT_SECRET_WORDS: [&str; 5] = ["password", "secret", "key", "community", "token"];

/// Plafond du journal des échanges hors plan.
const LOG_OUT_OF_PLAN_MAX: usize = 20_000;
/// Seuil auquel les lignes anciennes sont jetées par tranches.
const LOG_OUT_OF_PLAN_TARGET: usize = LOG_OUT_OF_PLAN_MAX / 2;

/// Masque les valeurs secrètes d'une commande avant journal ou erreur : **tout ce qui suit** un mot-clé
/// (`DEFAULT_SECRET_WORDS` et `additional_patterns`, sans tenir compte de la casse), **jusqu'à la
/// fin de la ligne**, devient `***` (un secret peut compter plusieurs mots : `password 7 0822455D0A16`).
///
/// ```no_run
/// use nos_connect::plugin_cli::mask_line;
/// assert_eq!(mask_line("username admin password 7 0822455D0A16", &[]), "username admin password ***");
/// assert_eq!(mask_line("enable use-vrf x", &["enable".to_owned()]), "enable ***");
/// ```
pub fn mask_line(line: &str, additional_patterns: &[String]) -> String {
    let words = DEFAULT_SECRET_WORDS
        .iter()
        .map(|s| (*s).to_owned())
        .chain(additional_patterns.iter().cloned());
    let mut cut = None;
    for word in words {
        if word.is_empty() {
            continue;
        }
        let word = word.as_bytes();
        for (pos, _) in line.char_indices() {
            let Some(end) = pos.checked_add(word.len()) else {
                continue;
            };
            if end > line.len() || !line.is_char_boundary(end) {
                continue;
            }
            if !line.as_bytes()[pos..end].eq_ignore_ascii_case(word) {
                continue;
            }
            let prior = line[..pos]
                .chars()
                .next_back()
                .is_none_or(char::is_whitespace);
            let after = line[end..]
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || c == '=');
            if prior && after {
                cut = Some(cut.map_or(pos, |c: usize| c.min(pos)));
                break;
            }
        }
    }
    match cut {
        Some(pos) => {
            let mut word_end = pos;
            while let Some(c) = line[word_end..].chars().next() {
                if c.is_whitespace() || c == '=' {
                    break;
                }
                word_end += c.len_utf8();
            }
            format!("{} ***", line[..word_end].trim_end())
        }
        None => line.to_owned(),
    }
}

/// Ce qui s'est passé pendant une écriture CLI réussie.
///
/// ```
/// use nos_connect::plugin_cli::CliApplicationReport;
/// let r = CliApplicationReport::default();
/// assert!(r.plan.commands.is_empty());
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CliApplicationReport {
    /// Le plan affiché, préambule et validation compris.
    pub plan: PlanCli,
    /// Nombre de lignes **réellement parties** (compté par la session, pas par le plugin).
    pub parts: usize,
}

impl std::fmt::Debug for CliApplicationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportApplicationCli")
            .field("plan", &self.plan)
            .field("parties", &self.parts)
            .finish()
    }
}

/// Construit le plan affiché d'un plugin (isolation des paniques) : `enter_config`, commandes,
/// `validate`, `exit_config`. Contrôle chaque ligne (pas de caractère de contrôle, longueur et nombre
/// bornés par `rules`).
///
/// # Erreurs
///
/// [`ConnectionError::PluginCliError`] (panique, ligne interdite, trop de lignes) : rien n'est
/// parti, effet `Unchanged`.
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, d: &nos_data::diff::Difference) -> Result<(), nos_connect::errors::ConnectionError> {
/// let rules = nos_connect::plugin_cli::CliSessionRules::by_default("#");
/// let plan = nos_connect::plugin_cli::build_cli_plan(p, d, &rules)?;
/// println!("{} ligne(s)", plan.lines().len());
/// # Ok(()) }
/// ```
pub fn build_cli_plan(
    plugin: &dyn PluginCli,
    diff: &Difference,
    rules: &CliSessionRules,
) -> Result<PlanCli, ConnectionError> {
    let name = call_plugin("plugin-cli", || Ok(plugin.name().to_owned()))?;
    let capabilities = match catch_unwind(AssertUnwindSafe(|| plugin.capabilities())) {
        Ok(c) => c,
        Err(_) => {
            return Err(plugin_error(
                &name,
                "panique pendant la lecture des capacités",
            ));
        }
    };
    build_cli_plan_with_capabilities(plugin, diff, rules, &name, capabilities).map_err(|(e, _)| e)
}

fn build_cli_plan_with_capabilities(
    plugin: &dyn PluginCli,
    diff: &Difference,
    rules: &CliSessionRules,
    name: &str,
    capabilities: CliPluginCapabilities,
) -> Result<PlanCli, (ConnectionError, bool)> {
    let commands = match catch_unwind(AssertUnwindSafe(|| plugin.compute_commands(diff))) {
        Ok(Ok(commands)) => commands,
        Ok(Err(error)) => {
            return Err((mask_error(error, &capabilities.secret_patterns), false));
        }
        Err(_) => return Err((plugin_error(name, "panique du plugin"), true)),
    };
    let plan = PlanCli {
        enter: capabilities.enter_config,
        commands,
        validate: capabilities.validate,
        exit: capabilities.exit_config,
    };
    if plan.lines().len() > rules.max_lines_per_plan
        || plan
            .lines()
            .iter()
            .any(|l| !line_valid(l, rules.line_max))
    {
        return Err((
            plugin_error(name, "plan invalide ou dépasse les limites de la session"),
            false,
        ));
    }
    Ok(plan)
}

/// Lit la configuration par le plugin, avec isolation des paniques et validation de l'arbre rendu
/// (`l01`, `l02`, `s02`).
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, s: &mut nos_connect::plugin_cli::SupervisedCliSession, c: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<(), nos_connect::errors::ConnectionError> {
/// let tree = nos_connect::plugin_cli::read_isolated_config(p, s, c)?;
/// println!("{}", tree.size());
/// # Ok(()) }
/// ```
pub fn read_isolated_config(
    plugin: &dyn PluginCli,
    session: &mut SupervisedCliSession,
    context: &Arc<YangContext>,
) -> Result<DataTree, ConnectionError> {
    if !session.usable {
        return Err(ConnectionError::ClosedSession);
    }
    let name = match call_plugin("plugin-cli", || Ok(plugin.name().to_owned())) {
        Ok(n) => n,
        Err(e) => {
            session.usable = false;
            return Err(e);
        }
    };
    let capabilities = match catch_unwind(AssertUnwindSafe(|| plugin.capabilities())) {
        Ok(c) => c,
        Err(_) => {
            session.usable = false;
            return Err(plugin_error(
                &name,
                "panique pendant la lecture des capacités",
            ));
        }
    };
    let tree = match catch_unwind(AssertUnwindSafe(|| plugin.read_config(session, context))) {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => {
            return Err(mask_error(e, &capabilities.secret_patterns));
        }
        Err(_) => {
            session.usable = false;
            return Err(plugin_error(&name, "panique pendant la lecture"));
        }
    };
    if tree.fingerprint_schema() != context.fingerprint() {
        return Err(ConnectionError::Data(
            nos_data::errors::DataError::SchemaDifferent {
                expected: context.fingerprint(),
                found: tree.fingerprint_schema(),
            },
        ));
    }
    nos_data::validation::validate_complete(&tree, &Default::default())
        .map_err(|e| ConnectionError::Data(nos_data::errors::DataError::Validation(e)))?;
    Ok(tree)
}

/// Applique `diff` par le plugin : cycle décrit dans la documentation du module (plan imposé, envoi,
/// validation, retour arrière avec les lignes réellement parties). `device` sert aux erreurs.
///
/// Erreurs et effets : plan refusé avant l'envoi : `PluginCliError` (`Unchanged`) ; échec puis
/// retour arrière réussi : `CliApplicationCancelled` (`Unchanged`) ; échec sans retour arrière ou
/// retour arrière raté : `DeviceDesynchronized` (`Uncertain`). `CliCommandRefused.response` est
/// masquée par [`mask_line`] et bornée.
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, s: &mut nos_connect::plugin_cli::SupervisedCliSession, d: &nos_data::diff::Difference) -> Result<(), nos_connect::errors::ConnectionError> {
/// let report = nos_connect::plugin_cli::apply_with_return(p, s, d, "sw1")?;
/// println!("{} ligne(s) parties", report.parts);
/// # Ok(()) }
/// ```
pub fn apply_with_return(
    plugin: &dyn PluginCli,
    session: &mut SupervisedCliSession,
    diff: &Difference,
    device: &str,
) -> Result<CliApplicationReport, ConnectionError> {
    if !session.usable {
        return Err(ConnectionError::ClosedSession);
    }
    let name = match call_plugin("plugin-cli", || Ok(plugin.name().to_owned())) {
        Ok(n) => n,
        Err(e) => {
            session.usable = false;
            return Err(e);
        }
    };
    let capabilities = match catch_unwind(AssertUnwindSafe(|| plugin.capabilities())) {
        Ok(c) => c,
        Err(_) => {
            session.usable = false;
            return Err(plugin_error(
                &name,
                "panique pendant la lecture des capacités",
            ));
        }
    };
    let mut plan = match build_cli_plan_with_capabilities(
        plugin,
        diff,
        &session.rules,
        &name,
        capabilities.clone(),
    ) {
        Ok(plan) => plan,
        Err((error, panic)) => {
            if panic {
                session.usable = false;
            }
            return Err(error);
        }
    };
    if plan.commands.is_empty() {
        return Ok(CliApplicationReport { plan, parts: 0 });
    }
    session.impose_plan(plan.clone())?;
    let log_start = session.log_plan_start;
    let mut outcome: Result<(), ConnectionError> = Ok(());
    for line in &plan.enter {
        if let Err(e) = session.send_line(line) {
            outcome = Err(e);
            break;
        }
    }
    if outcome.is_ok() {
        outcome = match catch_unwind(AssertUnwindSafe(|| {
            plugin.apply(session, &plan.commands)
        })) {
            Ok(r) => r.map_err(|e| mask_error(e, &capabilities.secret_patterns)),
            Err(_) => {
                session.usable = false;
                Err(plugin_error(&name, "panique pendant l'application"))
            }
        };
    }
    let mut validation_native_succeeded = false;
    if outcome.is_ok() && capabilities.rollback == RollbackCapabilities::NativeCommit {
        let before_validation = session.log.len();
        session.validation_native_active = true;
        session.native_validation_lines.clear();
        session.validation_native_max = session.rules.max_lines_per_plan.saturating_sub(
            plan.enter.len() + plan.commands.len() + plan.validate.len() + plan.exit.len(),
        );
        outcome = match catch_unwind(AssertUnwindSafe(|| plugin.validate_native(session))) {
            Ok(r) => {
                validation_native_succeeded = r.is_ok();
                r
            }
            Err(_) => Err(plugin_error(&name, "panique pendant la validation native")),
        };
        session.validation_native_active = false;
        let native_lines = std::mem::take(&mut session.native_validation_lines);
        if !native_lines.is_empty() {
            plan.validate.splice(0..0, native_lines.clone());
            if let Some(plan_imposed) = session.plan_imposed.as_mut() {
                plan_imposed.validate.splice(0..0, native_lines);
            }
        }
        if session.log.len() > before_validation && outcome.is_err() {
            validation_native_succeeded = true;
        }
    }
    if outcome.is_ok() {
        for line in &capabilities.validate {
            if let Err(e) = session.send_line(line) {
                outcome = Err(e);
                break;
            }
        }
    }
    if outcome.is_ok() {
        for line in &plan.exit {
            if let Err(e) = session.send_line(line) {
                outcome = Err(e);
                break;
            }
        }
    }
    if outcome.is_ok() && session.cursor_plan != plan.lines().len() {
        outcome = Err(plugin_error(&name, "cycle CLI incomplet"));
    }
    if outcome.is_ok() {
        let parts = session.log.len().saturating_sub(log_start);
        session.plan_imposed = None;
        return Ok(CliApplicationReport { plan, parts });
    }
    let cause = outcome
        .err()
        .unwrap_or_else(|| plugin_error(&name, "échec CLI"));
    let cause = associate_plugin(cause, &name);
    session.usable = false;
    let write_parts = session.log.len().saturating_sub(log_start);
    if write_parts == 0 {
        session.plan_imposed = None;
        return Err(mask_error(cause, &capabilities.secret_patterns));
    }

    let command_parts = session
        .cursor_plan
        .saturating_sub(plan.enter.len())
        .min(plan.commands.len());
    let lines_parts = plan
        .commands
        .iter()
        .take(command_parts)
        .cloned()
        .collect::<Vec<_>>();
    let validation_line_sent = !plan.validate.is_empty()
        && session.cursor_plan > plan.enter.len().saturating_add(plan.commands.len());
    let after_validation = validation_native_succeeded || validation_line_sent;
    let rollback = match capabilities.rollback {
        RollbackCapabilities::NoneValue => Err(()),
        RollbackCapabilities::NativeCommit => {
            if after_validation || matches!(cause, ConnectionError::TimeoutExceeded { .. }) {
                Err(())
            } else {
                let lines_abandoned =
                    catch_unwind(AssertUnwindSafe(|| plugin.lines_abandoned_native()))
                        .unwrap_or_default();
                if lines_abandoned.is_empty()
                    || session.authorize_rollback(lines_abandoned).is_err()
                {
                    Err(())
                } else {
                    match catch_unwind(AssertUnwindSafe(|| plugin.abandon_native(session))) {
                        Ok(Ok(())) if session.cursor_return == session.return_allowed.len() => {
                            Ok(())
                        }
                        _ => Err(()),
                    }
                }
            }
        }
        RollbackCapabilities::InverseCommands => {
            if lines_parts.is_empty() {
                Err(())
            } else {
                match catch_unwind(AssertUnwindSafe(|| {
                    plugin.paired_inverse_commands(diff, &lines_parts)
                })) {
                    Ok(Ok(pairs))
                        if pairs.len() == lines_parts.len()
                            && !pairs.is_empty()
                            && pairs
                                .iter()
                                .map(|(source, _)| source.as_str())
                                .eq(lines_parts.iter().rev().map(String::as_str)) =>
                    {
                        let lines = pairs
                            .into_iter()
                            .map(|(_, inverse)| inverse)
                            .collect::<Vec<_>>();
                        if session.authorize_rollback(lines.clone()).is_err()
                            || lines
                                .iter()
                                .try_for_each(|l| session.send_line(l).map(|_| ()))
                                .is_err()
                            || session.cursor_return != session.return_allowed.len()
                        {
                            Err(())
                        } else if after_validation {
                            if session
                                .authorize_rollback(plan.validate.clone())
                                .is_err()
                                || plan
                                    .validate
                                    .iter()
                                    .try_for_each(|l| session.send_line(l).map(|_| ()))
                                    .is_err()
                                || session.cursor_return != session.return_allowed.len()
                            {
                                Err(())
                            } else {
                                Ok(())
                            }
                        } else {
                            Ok(())
                        }
                    }
                    _ => Err(()),
                }
            }
        }
    };
    if rollback.is_ok() {
        let output_ok = match authorize_output(session, &plan.exit) {
            Ok(output) => {
                output
                    .iter()
                    .try_for_each(|l| session.send_line(l).map(|_| ()))
                    .is_ok()
                    && session.cursor_return == session.return_allowed.len()
            }
            Err(_) => false,
        };
        if !output_ok || after_validation {
            session.usable = false;
            session.return_active = false;
            session.plan_imposed = None;
            return Err(ConnectionError::DeviceDesynchronized {
                device: device.to_owned(),
                reason: if after_validation {
                    "échec après validation; état incertain"
                } else {
                    "échec de sortie après retour arrière"
                }
                .to_owned(),
            });
        }
        session.usable = false;
        session.return_active = false;
        session.plan_imposed = None;
        Err(ConnectionError::CliApplicationCancelled {
            plugin: name,
            cause: Box::new(mask_error(cause, &capabilities.secret_patterns)),
        })
    } else {
        session.usable = false;
        session.return_active = false;
        Err(ConnectionError::DeviceDesynchronized {
            device: device.to_owned(),
            reason: "échec CLI sans retour arrière confirmé".to_owned(),
        })
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_data::diff::diff;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    const YANG: &str = r#"module t-cli { yang-version 1.1; namespace "urn:t-cli"; prefix t; container c { leaf host { type string; } } }"#;

    // exigence: BRIEF-TEST-7
    #[test]
    fn t21_prompt_followed_by_empty_lines_removed() {
        // Une séquence ANSI après l'invite, retirée par le nettoyage, laisse une ligne vide en fin de
        // sortie : la ligne d'invite doit quand même être retirée (comme `last_line` la reconnaît).
        let mut output = "set host edge\nsw1#\n".to_owned();
        remove_last_prompt_line(&mut output, "#");
        assert_eq!(output, "set host edge\n");
        let mut output = "sw1#\r\n\n".to_owned();
        remove_last_prompt_line(&mut output, "#");
        assert_eq!(output, "");
        // Une vraie réponse sans invite à la fin reste intacte.
        let mut output = "% Invalid input\n".to_owned();
        remove_last_prompt_line(&mut output, "#");
        assert_eq!(output, "% Invalid input\n");
        assert_eq!(last_line("set host edge\nsw1#\n"), Some("sw1#"));
    }

    struct Wire {
        writes: Arc<Mutex<Vec<String>>>,
        replies: VecDeque<Vec<u8>>,
        fail_line: Option<String>,
        refused_line: Option<String>,
        split_page: bool,
    }

    impl TransportCli for Wire {
        fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
            let line = String::from_utf8_lossy(bytes)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            self.writes.lock().unwrap().push(line.clone());
            if self.fail_line.as_deref() == Some(&line) {
                return Err(ConnectionError::ClosedSession);
            }
            if self.split_page && line == "show" {
                self.replies.push_back(b"show\r\noutput--Mo".to_vec());
                self.replies.push_back(b"re--still".to_vec());
            } else if self.split_page && bytes == b" " {
                self.replies.push_back(b"continued\r\n#".to_vec());
            } else if self.refused_line.as_deref() == Some(&line) {
                self.replies
                    .push_back(format!("{line}\r\n% rejected\r\n#").into_bytes());
            } else {
                self.replies.push_back(format!("{line}\r\n#").into_bytes());
            }
            Ok(())
        }

        fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
            self.replies
                .pop_front()
                .ok_or(ConnectionError::ClosedSession)
        }
    }

    #[derive(Clone, Copy)]
    enum ApplyMode {
        Succeeds,
        FailureAfterSend,
    }

    struct PluginTest {
        mode: ApplyMode,
        returned: RollbackCapabilities,
        validate: Vec<String>,
        inverse_empty: bool,
        panic_capacities: bool,
        panic_calculation: bool,
        calculation_error: bool,
        panic_validation: bool,
        commit_validation_failed: bool,
        commit_validation_succeeded: bool,
        read_error: bool,
    }

    impl PluginTest {
        fn new(returned: RollbackCapabilities) -> Self {
            Self {
                mode: ApplyMode::Succeeds,
                returned,
                validate: Vec::new(),
                inverse_empty: false,
                panic_capacities: false,
                panic_calculation: false,
                calculation_error: false,
                panic_validation: false,
                commit_validation_failed: false,
                commit_validation_succeeded: false,
                read_error: false,
            }
        }

        fn capabilities_fixtures(&self) -> CliPluginCapabilities {
            CliPluginCapabilities {
                rollback: self.returned,
                prompt_pagination: Some("--More--".to_owned()),
                command_timeout: Duration::from_secs(1),
                enter_config: vec!["begin".to_owned()],
                validate: self.validate.clone(),
                exit_config: vec!["end".to_owned()],
                secret_patterns: vec!["credential".to_owned()],
            }
        }
    }

    impl PluginCli for PluginTest {
        fn name(&self) -> &str {
            "revue-test"
        }
        fn modules_yang(&self) -> &[ModuleYang] {
            &[]
        }
        fn read_config(
            &self,
            session: &mut dyn SessionCli,
            context: &Arc<YangContext>,
        ) -> Result<DataTree, ConnectionError> {
            session.send_line("show")?;
            if self.read_error {
                return Err(plugin_error("revue-test", "credential=hunter2"));
            }
            Ok(DataTree::new(Arc::clone(context)))
        }
        fn compute_commands(&self, _diff: &Difference) -> Result<Vec<String>, ConnectionError> {
            assert!(!self.panic_calculation, "panique pendant calculer_commandes");
            if self.calculation_error {
                return Err(plugin_error(
                    "revue-test",
                    &format!("credential={} tail", "x".repeat(800)),
                ));
            }
            Ok(vec!["set host edge".to_owned()])
        }
        fn apply(
            &self,
            session: &mut dyn SessionCli,
            commands: &[String],
        ) -> Result<(), ConnectionError> {
            match self.mode {
                ApplyMode::FailureAfterSend => {
                    session.send_line(&commands[0])?;
                    Err(plugin_error("revue-test", "échec après envoi"))
                }
                ApplyMode::Succeeds => {
                    for line in commands {
                        session.send_line(line)?;
                    }
                    Ok(())
                }
            }
        }
        fn capabilities(&self) -> CliPluginCapabilities {
            assert!(!self.panic_capacities, "panique de test dans capacites");
            self.capabilities_fixtures()
        }
        fn inverse_commands(
            &self,
            _diff: &Difference,
            applied_all: &[String],
        ) -> Result<Vec<String>, ConnectionError> {
            if self.inverse_empty {
                Ok(Vec::new())
            } else {
                Ok(applied_all.iter().map(|_| "undo host".to_owned()).collect())
            }
        }
        fn validate_native(&self, session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
            assert!(
                !self.panic_validation,
                "panique de test dans valider_natif"
            );
            if self.commit_validation_failed {
                session.send_line("commit")?;
                return Err(plugin_error("revue-test", "échec après commit"));
            }
            if self.commit_validation_succeeded {
                session.send_line("commit")?;
            }
            Ok(())
        }
        fn abandon_native(&self, session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
            session.send_line("abort")?;
            Ok(())
        }
        fn lines_abandoned_native(&self) -> Vec<String> {
            vec!["abort".to_owned()]
        }
    }

    fn context() -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        )
    }

    fn difference_not_empty(ctx: &Arc<YangContext>) -> Difference {
        let path = DataPath::parse("/t-cli:c/host").unwrap();
        let before = DataTree::new(Arc::clone(ctx));
        let mut after = DataTree::new(Arc::clone(ctx));
        after.define_text(&path, "edge").unwrap();
        diff(&before, &after).unwrap()
    }

    fn session(fail_line: Option<&str>) -> (SupervisedCliSession, Arc<Mutex<Vec<String>>>) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: fail_line.map(str::to_owned),
            refused_line: None,
            split_page: false,
        };
        (
            SupervisedCliSession::new_value(Box::new(transport), CliSessionRules::by_default("#")),
            writes,
        )
    }

    struct WirePrompts {
        writes: Arc<Mutex<Vec<String>>>,
        prompts: VecDeque<String>,
        replies: VecDeque<Vec<u8>>,
        refused_line: Option<String>,
    }

    impl TransportCli for WirePrompts {
        fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
            let line = String::from_utf8_lossy(bytes)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            self.writes.lock().unwrap().push(line.clone());
            let prompt = self
                .prompts
                .pop_front()
                .unwrap_or_else(|| "sw1#".to_owned());
            let content = if self.refused_line.as_deref() == Some(&line) {
                "% Invalid input"
            } else {
                ""
            };
            self.replies
                .push_back(format!("{line}\r\n{content}\r\n{prompt}").into_bytes());
            Ok(())
        }

        fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
            self.replies
                .pop_front()
                .ok_or(ConnectionError::ClosedSession)
        }
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t01_failure_after_native_validation_is_uncertain() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::NativeCommit);
        plugin.validate = vec!["commit".to_owned()];
        let (mut session, writes) = session(Some("end"));
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ConnectionError::DeviceDesynchronized { .. }
        ));
        assert_eq!(
            err.effect_writing(),
            crate::errors::WriteEffect::Uncertain
        );
        assert!(!session.is_usable());
        assert!(writes.lock().unwrap().contains(&"commit".to_owned()));
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t02_reverse_empty_does_not_prove_return() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::InverseCommands);
        plugin.mode = ApplyMode::FailureAfterSend;
        plugin.inverse_empty = true;
        let (mut session, writes) = session(None);
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ConnectionError::DeviceDesynchronized { .. }
        ));
        assert!(writes.lock().unwrap().contains(&"set host edge".to_owned()));
        assert!(!writes.lock().unwrap().contains(&"end".to_owned()));
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t03_output_failure_after_reverse_is_signaled() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest::new(RollbackCapabilities::InverseCommands);
        let (mut session, writes) = {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let transport = Wire {
                writes: Arc::clone(&writes),
                replies: VecDeque::new(),
                fail_line: None,
                refused_line: Some("end".to_owned()),
                split_page: false,
            };
            (
                SupervisedCliSession::new_value(
                    Box::new(transport),
                    CliSessionRules::by_default("#"),
                ),
                writes,
            )
        };
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ConnectionError::DeviceDesynchronized { .. }
        ));
        assert!(writes.lock().unwrap().contains(&"undo host".to_owned()));
        assert_eq!(
            writes
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.as_str() == "end")
                .count(),
            2
        );
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t04_read_error_and_debug_mask_secrets_without_unicode_panic() {
        let unicode = std::panic::catch_unwind(|| mask_line("İİ password éhunter", &[]));
        assert!(unicode.is_ok());
        assert_eq!(
            mask_line("password=hunter2 token abc", &[]),
            "password ***"
        );
        let ctx = context();
        let plugin = PluginTest {
            read_error: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let (mut session, _) = session(None);
        let err = read_isolated_config(&plugin, &mut session, &ctx).unwrap_err();
        assert!(!format!("{err:?}").contains("hunter2"));
        let plan = PlanCli {
            enter: Vec::new(),
            commands: vec!["set credential=hunter2".to_owned()],
            validate: Vec::new(),
            exit: Vec::new(),
        };
        assert!(
            !format!(
                "{:?}",
                CliApplicationReport {
                    plan: plan.clone(),
                    parts: 1
                }
            )
            .contains("hunter2")
        );
        assert_eq!(
            plan.display_masked(&["credential".to_owned()]).commands,
            vec!["set credential ***"]
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t05_panic_capacities_makes_session_unusable() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest {
            panic_capacities: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let (mut session, _) = session(None);
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::PluginCliError { .. }));
        assert!(!session.is_usable());
        let read = read_isolated_config(&plugin, &mut session, &ctx);
        assert!(matches!(read, Err(ConnectionError::ClosedSession)));
    }

    // exigence: BRIEF-TEST-7, BRIEF-PROD-4
    #[test]
    fn t06_prompt_complete_and_fragmented_pagination() {
        assert!(!prompt_at_end(b"output\n#\n", "#"));
        assert!(prompt_at_end(b"prefix#", "#"));
        assert!(prompt_at_end(b"sw1#", "#"));
        assert!(prompt_at_end(b"r1(config)#", "#"));
        assert!(prompt_at_end(b"output\n#", "#"));
        let mut queue = b"text--Mo".to_vec();
        add_queue(&mut queue, b"re--still", 32);
        assert!(contains_marker(&queue, "--More--"));
        remove_marker(&mut queue, "--More--");
        assert!(!contains_marker(&queue, "--More--"));
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: None,
            refused_line: None,
            split_page: true,
        };
        let rules = CliSessionRules {
            pagination: Some("--More--".to_owned()),
            pagination_response: " ".to_owned(),
            ..CliSessionRules::by_default("#")
        };
        let mut supervised = SupervisedCliSession::new_value(Box::new(transport), rules);
        let output = supervised.send_line("show").unwrap();
        assert!(output.contains("continued"), "{output:?}");
        assert_eq!(
            writes
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.as_str() == " ")
                .count(),
            1
        );
        let (session, _) = session(None);
        assert!(session.is_usable());
        let (session_vide, _) = {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let transport = Wire {
                writes: Arc::clone(&writes),
                replies: VecDeque::new(),
                fail_line: None,
                refused_line: None,
                split_page: false,
            };
            let rules = CliSessionRules {
                pagination: Some(String::new()),
                ..CliSessionRules::by_default("#")
            };
            (
                SupervisedCliSession::new_value(Box::new(transport), rules),
                writes,
            )
        };
        assert!(!session_vide.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t07_failure_after_send_textual_validation_is_uncertain() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::InverseCommands);
        plugin.validate = vec!["commit".to_owned()];
        plugin.mode = ApplyMode::Succeeds;
        let (mut session, writes) = session(Some("end"));
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ConnectionError::DeviceDesynchronized { .. }
        ));
        assert_eq!(
            err.effect_writing(),
            crate::errors::WriteEffect::Uncertain
        );
        assert!(writes.lock().unwrap().iter().any(|line| line == "commit"));
        assert_eq!(
            writes
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.as_str() == "commit")
                .count(),
            2
        );
        assert!(
            writes
                .lock()
                .unwrap()
                .iter()
                .any(|line| line == "undo host")
        );
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t08_masked_password_equal_and_repeated_patterns() {
        assert_eq!(
            mask_line("password=hunter2 second TOKEN=secret-value", &[]),
            "password ***"
        );
        assert_eq!(
            mask_line("credential=a next credential=b", &["credential".to_owned()]),
            "credential ***"
        );
        assert_eq!(
            mask_line("passwordless password x password y", &[]),
            "passwordless password ***"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t09_panic_name_and_compute_returns_typed_error() {
        struct PluginNamePanic;
        impl PluginCli for PluginNamePanic {
            fn name(&self) -> &str {
                panic!("nom secret")
            }
            fn modules_yang(&self) -> &[ModuleYang] {
                &[]
            }
            fn read_config(
                &self,
                _session: &mut dyn SessionCli,
                _context: &Arc<YangContext>,
            ) -> Result<DataTree, ConnectionError> {
                unreachable!()
            }
            fn compute_commands(
                &self,
                _diff: &Difference,
            ) -> Result<Vec<String>, ConnectionError> {
                unreachable!()
            }
            fn apply(
                &self,
                _session: &mut dyn SessionCli,
                _commands: &[String],
            ) -> Result<(), ConnectionError> {
                unreachable!()
            }
            fn capabilities(&self) -> CliPluginCapabilities {
                unreachable!()
            }
        }
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let (mut session, _) = session(None);
        let err = apply_with_return(&PluginNamePanic, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::PluginCliError { .. }));
        assert!(!format!("{err:?}").contains("secret"));
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn t10_traversal_plan_at_contract_limit() {
        let lines = (0..10_000)
            .map(|index_value| format!("set value {index_value}"))
            .collect::<Vec<_>>();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: None,
            refused_line: None,
            split_page: false,
        };
        let mut session =
            SupervisedCliSession::new_value(Box::new(transport), CliSessionRules::by_default("#"));
        session
            .impose_plan(PlanCli {
                enter: Vec::new(),
                commands: lines.clone(),
                validate: Vec::new(),
                exit: Vec::new(),
            })
            .unwrap();
        let start = Instant::now();
        for line in &lines {
            session.send_line(line).unwrap();
        }
        eprintln!("10 000 lignes supervisées: {:?}", start.elapsed());
        assert_eq!(writes.lock().unwrap().len(), 10_000);
        assert_eq!(session.cursor_plan, 10_000);
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t11_previous_log_does_not_count_as_current_write() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest::new(RollbackCapabilities::NoneValue);
        let (mut session, _) = session(Some("begin"));
        session.log.push("show running".to_owned());
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(!matches!(
            err,
            ConnectionError::DeviceDesynchronized { .. }
        ));
        assert_eq!(session.log(), &["show running"]);
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t12_commit_sent_by_native_validation_without_capacity_line_is_uncertain() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::NativeCommit);
        plugin.commit_validation_failed = true;
        let (mut session, writes) = session(None);
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ConnectionError::DeviceDesynchronized { .. }
        ));
        assert_eq!(
            writes
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.as_str() == "commit")
                .count(),
            1
        );
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t13_panic_compute_commands_unused_session() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest {
            panic_calculation: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let (mut session, writes) = session(None);
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::PluginCliError { .. }));
        assert!(writes.lock().unwrap().is_empty());
        assert!(!session.is_usable());
        assert!(session.send_line("set host later").is_err());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t14_error_compute_commands_is_masked_and_bounded() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest {
            calculation_error: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let err =
            build_cli_plan(&plugin, &diff, &CliSessionRules::by_default("#")).unwrap_err();
        let message = match err {
            ConnectionError::PluginCliError { message, .. } => message,
            other => panic!("erreur inattendue: {other:?}"),
        };
        assert!(message.len() <= 512);
        assert!(!message.contains(&"x".repeat(64)));
        assert_eq!(message, "credential ***");
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-6
    #[test]
    fn t15_supervised_application_recognizes_whole_hash_prompts() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest::new(RollbackCapabilities::NoneValue);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wire = WirePrompts {
            writes: Arc::clone(&writes),
            prompts: VecDeque::from([
                "sw1#".to_owned(),
                "r1(config)#".to_owned(),
                "r1(config)#".to_owned(),
            ]),
            replies: VecDeque::new(),
            refused_line: None,
        };
        let mut session =
            SupervisedCliSession::new_value(Box::new(wire), CliSessionRules::by_default("#"));

        let report = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap();

        assert_eq!(report.parts, 3);
        assert_eq!(
            writes.lock().unwrap().as_slice(),
            ["begin", "set host edge", "end"]
        );
        assert!(session.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t16_device_error_before_prompt_remains_denial() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wire = WirePrompts {
            writes,
            prompts: VecDeque::from(["sw1#".to_owned()]),
            replies: VecDeque::new(),
            refused_line: Some("set host edge".to_owned()),
        };
        let mut session =
            SupervisedCliSession::new_value(Box::new(wire), CliSessionRules::by_default("#"));
        session
            .impose_plan(PlanCli {
                enter: Vec::new(),
                commands: vec!["set host edge".to_owned()],
                validate: Vec::new(),
                exit: Vec::new(),
            })
            .unwrap();

        let error = session.send_line("set host edge").unwrap_err();

        assert!(matches!(
            error,
            ConnectionError::CliCommandRefused { ref response, .. }
                if response.contains("% Invalid input")
        ));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t17_ordinary_plan_error_guards_usable_session() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest {
            calculation_error: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let (mut session, writes) = session(None);

        let error = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert_eq!(
            error.effect_writing(),
            crate::errors::WriteEffect::Unchanged
        );
        assert!(session.is_usable());
        assert!(writes.lock().unwrap().is_empty());
        assert!(read_isolated_config(&plugin, &mut session, &ctx).is_ok());
        assert_eq!(writes.lock().unwrap().as_slice(), ["show"]);
    }

    // exigence: BRIEF-PROD-4, BRIEF-SIG-1
    #[test]
    fn t18_native_validation_sends_commit_without_shifting_output() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::NativeCommit);
        plugin.commit_validation_succeeded = true;
        let (mut session, writes) = session(None);

        let report = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap();

        assert_eq!(report.parts, 4);
        assert_eq!(
            writes.lock().unwrap().as_slice(),
            ["begin", "set host edge", "commit", "end"]
        );
        assert!(session.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t19_send_line_denied_after_succeeded_rollback() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::InverseCommands);
        plugin.mode = ApplyMode::FailureAfterSend;
        let (mut session, writes) = session(None);

        let error = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();

        assert!(matches!(
            error,
            ConnectionError::CliApplicationCancelled { .. }
        ));
        assert!(writes.lock().unwrap().contains(&"undo host".to_owned()));
        assert!(matches!(
            session.send_line("set host later"),
            Err(ConnectionError::DeniedOperation { .. })
        ));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t20_log_out_of_plan_remains_bounded() {
        let (mut session, _) = session(None);
        for index_value in 0..(LOG_OUT_OF_PLAN_MAX + 1) {
            session.send_line(&format!("ligne {index_value}")).unwrap();
        }
        assert_eq!(session.log().len(), LOG_OUT_OF_PLAN_TARGET + 1);
        assert_eq!(session.log()[0], "ligne 10000");
    }
}
