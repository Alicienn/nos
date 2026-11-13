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
//! - le cœur **contraint la session** : [`SessionCliSupervisee`] refuse toute ligne qui contient `\n`,
//!   `\r`, `\0`, ESC ou un autre caractère de contrôle, plafonne la longueur d'une ligne
//!   ([`ReglesSessionCli::ligne_max`]), le nombre de lignes d'un plan
//!   ([`ReglesSessionCli::lignes_max_par_plan`]) et la durée totale d'une écriture
//!   ([`ReglesSessionCli::echeance_ecriture`]) ;
//! - le cœur **impose le plan** : toute ligne envoyée doit être la **ligne suivante** du plan affiché
//!   (`PlanCli` contient déjà le préambule, la validation et la sortie) ; il tient un **journal** des lignes réellement parties
//!   ([`SessionCliSupervisee::journal`]) et le montre à un [`ObservateurCli`] (tests de `BRIEF-SIG-1`) ;
//! - le cœur appelle le plugin dans un fil bloquant (`spawn_blocking`) et intercepte les paniques
//!   (`catch_unwind(AssertUnwindSafe(..))`) : une panique devient
//!   [`ErreurConnexion::ErreurPluginCli`] au lieu d'arrêter le processus. `AssertUnwindSafe` est un
//!   choix assumé : le plugin n'a pas d'état de session, mais un état partagé (verrou empoisonné)
//!   peut rester incohérent ; après une panique, le cœur n'emploie plus cette session et la
//!   `SessionCliSupervisee` devient inutilisable ;
//! - le plugin est enregistré **statiquement** (pas de bibliothèque dynamique) ;
//! - toute erreur et trace n'emploie que des lignes masquées ([`masquer_ligne`]).
//!
//! # Cycle d'une écriture ([`appliquer_avec_retour`])
//!
//! 1. [`construire_plan_cli`] : le **plan affiché** est `entrer_config`, les commandes de
//!    `calculer_commandes(diff)`, `valider`, `sortir_config` : **préambule et validation compris**, tels
//!    qu'ils partiront (`BRIEF-SIG-1`). Plan sans commande (différence vide) : **aucune** ligne
//!    n'est envoyée, la session n'est pas touchée (`w02`).
//! 2. La session reçoit le plan ([`SessionCliSupervisee::imposer_plan`]) ; `appliquer` envoie les
//!    lignes dans l'ordre, une à une, jusqu'à la première erreur ([`ErreurConnexion::CommandeCliRefusee`],
//!    `w03`) : les suivantes ne partent pas. Le cœur **compte les lignes vraiment parties** ; ce
//!    n'est pas le plugin qui les compte.
//! 3. Succès : pour `CommitNatif`, [`PluginCli::valider_natif`] ; puis rapport.
//! 4. Échec : retour arrière selon [`CapacitesRetourArriere`], avec la liste des lignes **réellement
//!    parties**. Règles tranchées :
//!    - la ligne **en cours** au moment d'un délai ou d'un refus compte comme **partie** (prudent : on
//!      défait ce qui a pu avoir un effet) ;
//!    - le **préambule** (`entrer_config`) n'est pas donné à `commandes_inverses` : seules les
//!      lignes de `commandes` parties le sont ;
//!    - les lignes de retour arrière **échappent à l'annulation** (`AnnulationCli`) et à
//!      `echeance_ecriture` : elles ont **leur propre échéance bornée**
//!      ([`ReglesSessionCli::echeance_retour_arriere`], 2 min), car interrompre une défaite laisserait
//!      l'équipement à moitié modifié ; passée cette échéance : `EquipementDesynchronise` ;
//!    - `sortir_config` est envoyé **après** le retour arrière (une seule fois, même si l'écriture a
//!      échoué avant la validation) ;
//!    - `CommitNatif` : [`PluginCli::abandonner_natif`] (rien n'a pris effet avant la validation). Si
//!      `valider_natif` **échoue** : `abandonner_natif` ; s'il **expire** (`DelaiDepasse`), l'effet est
//!      inconnu et **aucun abandon à l'aveugle** n'est envoyé : [`ErreurConnexion::EquipementDesynchronise`] ;
//!    - `CommandesInverses` : [`PluginCli::commandes_inverses`]`(diff, lignes_parties)` rend les
//!      commandes de défaite **dans l'ordre où elles doivent partir** ; le cœur les autorise une à
//!      une dans le journal et les envoie ; ce sont les inverses des seules lignes parties ;
//!    - `Aucun` : [`ErreurConnexion::EquipementDesynchronise`], **sans nouvel essai** (`r03`).
//!
//!    Retour arrière réussi : [`ErreurConnexion::ApplicationCliAnnulee`] (effet `Inchange`) ; retour
//!    arrière raté : `EquipementDesynchronise` (effet `Incertain`).
//! 5. **Après toute erreur, la session CLI est inutilisable** ([`SessionCliSupervisee::est_utilisable`]
//!    vaut `false`), sauf pour envoyer les lignes de retour arrière autorisées au point 4.
//! 6. Un drapeau d'**annulation** ([`AnnulationCli`]) est vérifié à **chaque** `envoyer_ligne` : une
//!    annulation (arrêt du serveur, échéance globale) interrompt l'envoi et déclenche le point 4.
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
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurConnexion;

/// Plafond du cœur sur `CapacitesPluginCli::delai_commande` : 300 s.
///
/// ```
/// assert_eq!(nos_connect::plugin_cli::DELAI_COMMANDE_PLAFOND.as_secs(), 300);
/// ```
pub const DELAI_COMMANDE_PLAFOND: Duration = Duration::from_secs(300);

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
    /// Le plugin sait écrire les commandes inverses des lignes parties (`commandes_inverses`).
    CommandesInverses,
    /// Aucun moyen : un échec laisse l'équipement dans un état inconnu.
    Aucun,
}

/// Capacités déclarées par un plugin. Le cœur **borne** les valeurs
/// ([`ReglesSessionCli::avec_capacites`]) : un plugin ne peut ni dépasser les plafonds du cœur ni
/// les relever.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::plugin_cli::{CapacitesPluginCli, CapacitesRetourArriere};
/// let c = CapacitesPluginCli {
///     retour_arriere: CapacitesRetourArriere::Aucun,
///     invite_pagination: Some("--More--".to_owned()),
///     delai_commande: Duration::from_secs(30),
///     entrer_config: vec!["configure terminal".to_owned()],
///     valider: Vec::new(),
///     sortir_config: vec!["end".to_owned()],
///     motifs_secrets: vec!["enable".to_owned()],
/// };
/// assert_eq!(c.entrer_config.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacitesPluginCli {
    /// Moyen de retour arrière.
    pub retour_arriere: CapacitesRetourArriere,
    /// Texte de l'invite de pagination (`--More--`), ou `None`. Le cœur y répond seul (`l03`).
    pub invite_pagination: Option<String>,
    /// Délai maximal d'attente d'une réponse, par commande ; borné à [`DELAI_COMMANDE_PLAFOND`].
    pub delai_commande: Duration,
    /// Lignes de **préambule** envoyées avant les commandes (`configure terminal`). Elles font partie du
    /// plan affiché.
    pub entrer_config: Vec<String>,
    /// Lignes de **validation** envoyées après les commandes (`commit`). Elles font partie du plan
    /// affiché.
    pub valider: Vec<String>,
    /// Lignes de **sortie** du mode de configuration (`end`). Elles font partie du plan affiché.
    pub sortir_config: Vec<String>,
    /// Mots-clés **supplémentaires** après lesquels une valeur est secrète (`masquer_ligne`), en plus
    /// des mots par défaut.
    pub motifs_secrets: Vec<String>,
}

/// Une écriture CLI, telle qu'elle est **affichée** et telle qu'elle partira.
///
/// ```
/// use nos_connect::plugin_cli::PlanCli;
/// let p = PlanCli { entrer: vec!["conf t".to_owned()], commandes: vec!["hostname r1".to_owned()], valider: Vec::new(), sortir: vec!["end".to_owned()] };
/// assert_eq!(p.lignes(), vec!["conf t", "hostname r1", "end"]);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanCli {
    /// Préambule (`entrer_config`).
    pub entrer: Vec<String>,
    /// Commandes calculées par le plugin.
    pub commandes: Vec<String>,
    /// Validation (`valider`).
    pub valider: Vec<String>,
    /// Sortie (`sortir_config`).
    pub sortir: Vec<String>,
}

impl PlanCli {
    /// Toutes les lignes, dans l'ordre d'envoi. **Vide** quand `commandes` est vide : un plan sans
    /// commande n'envoie rien (le préambule seul n'a pas de sens).
    ///
    /// ```
    /// use nos_connect::plugin_cli::PlanCli;
    /// assert!(PlanCli::default().lignes().is_empty());
    /// ```
    pub fn lignes(&self) -> Vec<&str> {
        if self.commandes.is_empty() {
            return Vec::new();
        }
        self.entrer
            .iter()
            .chain(self.commandes.iter())
            .chain(self.valider.iter())
            .chain(self.sortir.iter())
            .map(String::as_str)
            .collect()
    }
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
    /// Envoie **une** ligne (le cœur ajoute la fin de ligne), puis lit jusqu'à la prochaine invite
    /// d'équipement. Rend la sortie **nettoyée** (UTF-8 avec remplacement, ANSI et caractères de
    /// contrôle retirés sauf `\n` et `\t`, écho retiré, pagination déjà traitée) et **bornée**.
    ///
    /// Refus **avant** l'envoi (`OperationRefusee`, rien n'est parti) : ligne contenant `\n`, `\r`,
    /// `\0`, ESC ou un autre caractère de contrôle (sauf la tabulation) ; ligne plus longue que
    /// `ligne_max` ; plus de `lignes_max_par_plan` lignes ; ligne **hors plan** (ni la suivante du
    /// plan, ni une ligne de retour arrière autorisée) ; annulation demandée ; session inutilisable ;
    /// échéance globale passée. Échec de lecture : `DelaiDepasse` (`operation` = `cli`) ou
    /// `SessionFermee`.
    fn envoyer_ligne(&mut self, ligne: &str) -> Result<String, ErreurConnexion>;

    /// Attend que `invite` apparaisse **sur la dernière ligne complète** de la sortie (ancrage en fin
    /// de ligne, jamais au milieu d'un texte), au plus `timeout`. Le délai réellement employé est
    /// `min(timeout, delai_commande, temps restant de echeance_ecriture)` : un plugin ne peut pas
    /// attendre plus longtemps que le cœur ne le permet (pendant le retour arrière, le temps restant
    /// est celui de `echeance_retour_arriere`). Dépassement : `DelaiDepasse` (`operation` = `cli`).
    fn attendre_invite(
        &mut self,
        invite: &str,
        timeout: Duration,
    ) -> Result<String, ErreurConnexion>;
}

/// Plugin CLI. `Send + Sync` : un plugin est partagé entre les tâches (`Arc`), sans état de session.
///
/// Toute méthode peut paniquer sans conséquence pour le processus (le cœur l'intercepte), mais voir la
/// documentation du module : **ce n'est pas une isolation**.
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
///         CapacitesPluginCli {
///             retour_arriere: CapacitesRetourArriere::Aucun,
///             invite_pagination: None,
///             delai_commande: Duration::from_secs(30),
///             entrer_config: Vec::new(),
///             valider: Vec::new(),
///             sortir_config: Vec::new(),
///             motifs_secrets: Vec::new(),
///         }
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

    /// Traduit une différence M2 en lignes de configuration (**sans** préambule ni validation, qui
    /// viennent des capacités) : le cœur en fait le plan affiché (`BRIEF-SIG-1`, `w01`). Fonction
    /// **pure** (pas de session) et déterministe. Différence vide : liste vide. Les lignes respectent
    /// les limites de la session (pas de caractère de contrôle, longueur bornée).
    fn calculer_commandes(&self, diff: &Difference) -> Result<Vec<String>, ErreurConnexion>;

    /// Envoie les commandes dans l'ordre, avec `session`. S'arrête à la première erreur
    /// ([`ErreurConnexion::CommandeCliRefusee`]). Ne valide pas : la validation est une ligne du plan
    /// (`valider`) ou [`PluginCli::valider_natif`].
    fn appliquer(
        &self,
        session: &mut dyn SessionCli,
        commandes: &[String],
    ) -> Result<(), ErreurConnexion>;

    /// Capacités du plugin.
    fn capacites(&self) -> CapacitesPluginCli;

    /// Commandes de défaite des lignes de `commandes` **réellement parties** (`appliquees`, comptées par
    /// le cœur ; la ligne en cours au moment de l'échec en fait partie ; le préambule n'en fait pas
    /// partie), dans
    /// l'ordre où elles doivent partir (en général l'ordre inverse). Le plugin n'a droit qu'aux
    /// inverses de ces lignes : toute autre ligne est refusée par la session. Défaut : erreur
    /// `ErreurPluginCli` (« pas de commandes inverses »).
    fn commandes_inverses(
        &self,
        _diff: &Difference,
        _appliquees: &[String],
    ) -> Result<Vec<String>, ErreurConnexion> {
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
        let nom = plugin.nom();
        if !nom_valide(nom) {
            return Err(ErreurConnexion::ErreurPluginCli {
                plugin: nom.to_owned(),
                message: "nom de plugin invalide".to_owned(),
            });
        }
        if self.plugins.contains_key(nom) {
            return Err(ErreurConnexion::PluginCliDoublon {
                plugin: nom.to_owned(),
            });
        }
        self.plugins.insert(nom.to_owned(), plugin);
        Ok(())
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
        self.plugins
            .get(nom)
            .cloned()
            .ok_or_else(|| ErreurConnexion::PluginCliInconnu {
                plugin: nom.to_owned(),
            })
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
/// assert_eq!(r.ligne_max, 1024);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglesSessionCli {
    /// Fin de l'invite de l'équipement (`#`, `>`...) : la réponse est finie quand la **dernière ligne
    /// complète** de la sortie se termine par elle (ancrage en fin de ligne).
    pub invite: String,
    /// Texte de l'invite de pagination, ou `None`.
    pub pagination: Option<String>,
    /// Texte envoyé pour passer une page (espace par défaut).
    pub reponse_pagination: String,
    /// Délai d'attente par commande (30 s par défaut) ; au plus [`DELAI_COMMANDE_PLAFOND`].
    pub delai_commande: Duration,
    /// Taille maximale de la sortie d'une commande (16 Mio) ; au-delà : `ErreurPluginCli`
    /// (« sortie trop grande »).
    pub taille_sortie_max: usize,
    /// Nombre maximal de pages d'une commande (10 000) ; évite une pagination sans fin.
    pub pages_max: usize,
    /// Longueur maximale d'une ligne envoyée, en octets (1 024).
    pub ligne_max: usize,
    /// Nombre maximal de lignes d'un plan, préambule compris (10 000).
    pub lignes_max_par_plan: usize,
    /// Durée totale maximale d'une écriture, de la première ligne à la dernière (10 min) ; passée,
    /// toute `envoyer_ligne` est refusée. Elle borne aussi `attendre_invite`.
    pub echeance_ecriture: Duration,
    /// Durée maximale du retour arrière, **indépendante** de `echeance_ecriture` et de l'annulation
    /// (2 min).
    pub echeance_retour_arriere: Duration,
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
            ligne_max: 1024,
            lignes_max_par_plan: 10_000,
            echeance_ecriture: Duration::from_secs(600),
            echeance_retour_arriere: Duration::from_secs(120),
        }
    }

    /// Reprend les capacités d'un plugin **en les bornant** : `delai_commande` = le plus petit de la
    /// demande du plugin et de [`DELAI_COMMANDE_PLAFOND`] (et jamais plus que la valeur actuelle si
    /// celle-ci est plus petite) ; `pagination` = celle du plugin. Les autres plafonds
    /// (`ligne_max`, `lignes_max_par_plan`, `echeance_ecriture`, `taille_sortie_max`, `pages_max`) ne
    /// sont **pas** réglables par un plugin.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_connect::plugin_cli::{CapacitesPluginCli, CapacitesRetourArriere, ReglesSessionCli};
    /// let c = CapacitesPluginCli {
    ///     retour_arriere: CapacitesRetourArriere::Aucun,
    ///     invite_pagination: None,
    ///     delai_commande: Duration::from_secs(86_400),
    ///     entrer_config: Vec::new(),
    ///     valider: Vec::new(),
    ///     sortir_config: Vec::new(),
    ///     motifs_secrets: Vec::new(),
    /// };
    /// let r = ReglesSessionCli::par_defaut("#").avec_capacites(&c);
    /// assert_eq!(r.delai_commande, Duration::from_secs(30));
    /// ```
    pub fn avec_capacites(mut self, capacites: &CapacitesPluginCli) -> ReglesSessionCli {
        self.delai_commande = self
            .delai_commande
            .min(capacites.delai_commande)
            .min(DELAI_COMMANDE_PLAFOND);
        self.pagination = capacites.invite_pagination.clone();
        self
    }
}

/// Drapeau d'annulation partagé : le serveur (arrêt, échéance) le lève, la session le **vérifie à
/// chaque `envoyer_ligne`**.
///
/// ```
/// use nos_connect::plugin_cli::AnnulationCli;
/// let a = AnnulationCli::nouvelle();
/// let b = a.clone();
/// assert!(!b.est_annulee());
/// a.annuler();
/// assert!(b.est_annulee());
/// ```
#[derive(Debug, Clone, Default)]
pub struct AnnulationCli {
    drapeau: Arc<AtomicBool>,
}

impl AnnulationCli {
    /// Drapeau baissé.
    ///
    /// ```
    /// assert!(!nos_connect::plugin_cli::AnnulationCli::nouvelle().est_annulee());
    /// ```
    pub fn nouvelle() -> AnnulationCli {
        AnnulationCli::default()
    }

    /// Lève le drapeau (irréversible).
    ///
    /// ```
    /// let a = nos_connect::plugin_cli::AnnulationCli::nouvelle();
    /// a.annuler();
    /// assert!(a.est_annulee());
    /// ```
    pub fn annuler(&self) {
        self.drapeau.store(true, Ordering::SeqCst);
    }

    /// Le drapeau est-il levé ?
    ///
    /// ```
    /// assert!(!nos_connect::plugin_cli::AnnulationCli::nouvelle().est_annulee());
    /// ```
    pub fn est_annulee(&self) -> bool {
        self.drapeau.load(Ordering::SeqCst)
    }
}

/// Observe les lignes **réellement envoyées** par la session (preuve de `BRIEF-SIG-1` : le test
/// compare ce qui part au plan affiché). Reçoit la ligne **exacte**, donc éventuellement un secret :
/// un observateur ne doit pas la journaliser.
///
/// ```
/// use nos_connect::plugin_cli::ObservateurCli;
/// struct Rien;
/// impl ObservateurCli for Rien {
///     fn envoyee(&self, _ligne: &str) {}
///     fn recue(&self, _taille: usize) {}
/// }
/// let _o: &dyn ObservateurCli = &Rien;
/// ```
pub trait ObservateurCli: Send + Sync {
    /// Une ligne vient d'être écrite vers l'équipement (après toutes les vérifications).
    fn envoyee(&self, ligne: &str);
    /// Une sortie de `taille` octets (nettoyée) vient d'être lue.
    fn recue(&self, taille: usize);
}

/// Session CLI supervisée par le cœur : implémente [`SessionCli`] au-dessus d'un [`TransportCli`].
/// Ne panique jamais, quelles que soient les octets reçus (`s04`). `Debug` n'affiche que des
/// compteurs.
///
/// ```no_run
/// use nos_connect::plugin_cli::{ReglesSessionCli, SessionCliSupervisee, TransportCli};
/// # fn exemple(t: Box<dyn TransportCli>) {
/// let s = SessionCliSupervisee::nouvelle(t, ReglesSessionCli::par_defaut("#"));
/// assert!(s.est_utilisable());
/// # }
/// ```
pub struct SessionCliSupervisee {
    transport: Box<dyn TransportCli>,
    regles: ReglesSessionCli,
    utilisable: bool,
    annulation: AnnulationCli,
    journal: Vec<String>,
    plan_impose: Option<PlanCli>,
    observateur: Option<Arc<dyn ObservateurCli>>,
    curseur_plan: usize,
    retour_autorise: Vec<String>,
    curseur_retour: usize,
    retour_actif: bool,
    echeance: Option<Instant>,
    echeance_retour: Option<Instant>,
    numero_ligne: usize,
}

impl SessionCliSupervisee {
    /// Crée la session (utilisable, sans plan imposé, drapeau d'annulation baissé).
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
        SessionCliSupervisee {
            transport,
            regles,
            utilisable: true,
            annulation: AnnulationCli::nouvelle(),
            journal: Vec::new(),
            plan_impose: None,
            observateur: None,
            curseur_plan: 0,
            retour_autorise: Vec::new(),
            curseur_retour: 0,
            retour_actif: false,
            echeance: None,
            echeance_retour: None,
            numero_ligne: 0,
        }
    }

    /// Joint un observateur des lignes envoyées.
    ///
    /// ```no_run
    /// # fn exemple(s: nos_connect::plugin_cli::SessionCliSupervisee, o: std::sync::Arc<dyn nos_connect::plugin_cli::ObservateurCli>) {
    /// let s = s.avec_observateur(o);
    /// assert!(s.observateur().is_some());
    /// # }
    /// ```
    pub fn avec_observateur(
        mut self,
        observateur: Arc<dyn ObservateurCli>,
    ) -> SessionCliSupervisee {
        self.observateur = Some(observateur);
        self
    }

    /// Observateur joint, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SessionCliSupervisee) -> bool { s.observateur().is_some() }
    /// ```
    pub fn observateur(&self) -> Option<&Arc<dyn ObservateurCli>> {
        self.observateur.as_ref()
    }

    /// Règles en vigueur.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SessionCliSupervisee) -> &str { &s.regles().invite }
    /// ```
    pub fn regles(&self) -> &ReglesSessionCli {
        &self.regles
    }

    /// `false` après toute erreur (sauf pour envoyer les lignes de retour arrière autorisées) et après
    /// une annulation.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SessionCliSupervisee) -> bool { s.est_utilisable() }
    /// ```
    pub fn est_utilisable(&self) -> bool {
        self.utilisable
    }

    /// Poignée du drapeau d'annulation de cette session.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SessionCliSupervisee) { s.annulation().annuler(); }
    /// ```
    pub fn annulation(&self) -> &AnnulationCli {
        &self.annulation
    }

    /// Journal des lignes **réellement parties**, dans l'ordre, lignes exactes (donc à ne jamais
    /// journaliser ni afficher sans [`masquer_ligne`]).
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SessionCliSupervisee) -> usize { s.journal().len() }
    /// ```
    pub fn journal(&self) -> &[String] {
        &self.journal
    }

    /// Plan actuellement imposé, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_connect::plugin_cli::SessionCliSupervisee) -> bool { s.plan_impose().is_some() }
    /// ```
    pub fn plan_impose(&self) -> Option<&PlanCli> {
        self.plan_impose.as_ref()
    }

    /// Impose le plan : à partir de maintenant, chaque ligne envoyée doit être la **suivante** du plan
    /// (`plan.lignes()`). Refus (`OperationRefusee`) si un plan est déjà en cours ou si le plan
    /// dépasse `lignes_max_par_plan`.
    ///
    /// ```no_run
    /// # fn exemple(s: &mut nos_connect::plugin_cli::SessionCliSupervisee, p: nos_connect::plugin_cli::PlanCli) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// s.imposer_plan(p)?;
    /// # Ok(()) }
    /// ```
    pub fn imposer_plan(&mut self, plan: PlanCli) -> Result<(), ErreurConnexion> {
        if self.plan_impose.is_some()
            || !self.utilisable
            || plan.lignes().len() > self.regles.lignes_max_par_plan
        {
            return Err(refus_session(
                "plan déjà imposé, session inutilisable ou trop de lignes",
            ));
        }
        self.curseur_plan = 0;
        self.retour_autorise.clear();
        self.curseur_retour = 0;
        self.retour_actif = false;
        self.echeance = Some(
            Instant::now()
                .checked_add(self.regles.echeance_ecriture)
                .unwrap_or_else(Instant::now),
        );
        self.plan_impose = Some(plan);
        Ok(())
    }

    /// Autorise des lignes de **retour arrière** (les seules, dans cet ordre) après un échec. Refus si
    /// elles dépassent les limites de la session.
    ///
    /// ```no_run
    /// # fn exemple(s: &mut nos_connect::plugin_cli::SessionCliSupervisee) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// s.autoriser_retour_arriere(vec!["no hostname r1".to_owned()])?;
    /// # Ok(()) }
    /// ```
    pub fn autoriser_retour_arriere(&mut self, lignes: Vec<String>) -> Result<(), ErreurConnexion> {
        if self.utilisable
            || self.plan_impose.is_none()
            || lignes.len() > self.regles.lignes_max_par_plan
        {
            return Err(refus_session(
                "retour arrière autorisé seulement après un échec",
            ));
        }
        if lignes
            .iter()
            .any(|l| !ligne_valide(l, self.regles.ligne_max))
        {
            return Err(refus_session("ligne de retour arrière invalide"));
        }
        self.retour_autorise = lignes;
        self.curseur_retour = 0;
        self.retour_actif = true;
        self.echeance_retour = Some(
            Instant::now()
                .checked_add(self.regles.echeance_retour_arriere)
                .unwrap_or_else(Instant::now),
        );
        Ok(())
    }

    /// **Resynchronise** après une sortie incohérente (invite perdue, sortie tronquée) : envoie une
    /// ligne vide, lit jusqu'à une invite ancrée, jette tout ce qui précède. Échec : la session devient
    /// inutilisable.
    ///
    /// ```no_run
    /// # fn exemple(s: &mut nos_connect::plugin_cli::SessionCliSupervisee) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// s.resynchroniser()?;
    /// # Ok(()) }
    /// ```
    pub fn resynchroniser(&mut self) -> Result<(), ErreurConnexion> {
        if !self.utilisable {
            return Err(ErreurConnexion::SessionFermee);
        }
        self.transport.ecrire(b"\n")?;
        let delai = self.regles.delai_commande.min(Duration::from_secs(2));
        let echeance = Instant::now()
            .checked_add(delai)
            .unwrap_or_else(Instant::now);
        let taille_scan = self
            .regles
            .invite
            .len()
            .saturating_add(256)
            .min(self.regles.taille_sortie_max);
        let mut queue = Vec::new();
        for _ in 0..self.regles.pages_max {
            let restant = echeance.saturating_duration_since(Instant::now());
            if restant.is_zero() {
                self.utilisable = false;
                return Err(ErreurConnexion::DelaiDepasse {
                    operation: "cli".to_owned(),
                    duree: delai,
                });
            }
            match self.transport.lire(restant) {
                Ok(octets) => {
                    ajouter_queue(&mut queue, &octets, taille_scan);
                    if invite_en_fin(&queue, &self.regles.invite) {
                        return Ok(());
                    }
                }
                Err(e) => {
                    self.utilisable = false;
                    return Err(e);
                }
            }
        }
        self.utilisable = false;
        Err(plugin_error("", "resynchronisation sans invite"))
    }
}

impl std::fmt::Debug for SessionCliSupervisee {
    /// Compteurs seulement : jamais une ligne ni une sortie.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCliSupervisee")
            .field("utilisable", &self.utilisable)
            .field("lignes_envoyees", &self.journal.len())
            .finish_non_exhaustive()
    }
}

impl SessionCli for SessionCliSupervisee {
    /// Voir [`SessionCli::envoyer_ligne`] : vérifications (caractères, longueur, plan, annulation,
    /// échéance), envoi, journal, observateur, nettoyage, pagination, invite ancrée, limites.
    fn envoyer_ligne(&mut self, ligne: &str) -> Result<String, ErreurConnexion> {
        if !ligne_valide(ligne, self.regles.ligne_max)
            || (!self.utilisable && !self.retour_actif)
            || (self.annulation.est_annulee() && !self.retour_actif)
        {
            self.utilisable = false;
            return Err(refus_session(
                "ligne invalide, session inutilisable ou annulation demandée",
            ));
        }
        let rollback = self.retour_actif;
        let attendu = if rollback {
            self.retour_autorise
                .get(self.curseur_retour)
                .map(String::as_str)
        } else {
            self.plan_impose
                .as_ref()
                .and_then(|p| p.lignes().get(self.curseur_plan).copied())
        };
        if self.plan_impose.is_some() && attendu != Some(ligne) {
            return Err(refus_session("ligne hors plan imposé"));
        }
        let echeance = if rollback {
            self.echeance_retour
        } else {
            self.echeance
        };
        let restant = echeance
            .map(|e| e.saturating_duration_since(Instant::now()))
            .unwrap_or(self.regles.echeance_ecriture);
        if restant.is_zero() {
            return Err(refus_session("échéance d'écriture dépassée"));
        }
        self.transport
            .ecrire(format!("{ligne}\n").as_bytes())
            .inspect_err(|_e| {
                self.utilisable = false;
            })?;
        self.numero_ligne = self.numero_ligne.saturating_add(1);
        self.journal.push(ligne.to_owned());
        if rollback {
            self.curseur_retour = self.curseur_retour.saturating_add(1);
        } else {
            self.curseur_plan = self.curseur_plan.saturating_add(1);
        }
        if let Some(o) = &self.observateur {
            o.envoyee(ligne);
        }
        let attente = self.regles.delai_commande.min(restant);
        match self.lire_reponse(ligne, attente) {
            Ok(s)
                if s.contains('%')
                    || (!rollback && self.plan_impose.is_some() && !s.trim().is_empty()) =>
            {
                self.utilisable = false;
                Err(ErreurConnexion::CommandeCliRefusee {
                    plugin: String::new(),
                    numero: self.numero_ligne,
                    ligne: masquer_ligne(ligne, &[]),
                    reponse: tronquer_caracteres(&masquer_ligne(&s, &[]), 512),
                })
            }
            Ok(s) => Ok(s),
            Err(e) => {
                self.utilisable = false;
                Err(e)
            }
        }
    }

    /// Voir [`SessionCli::attendre_invite`].
    fn attendre_invite(
        &mut self,
        invite: &str,
        timeout: Duration,
    ) -> Result<String, ErreurConnexion> {
        if invite.is_empty() || !self.utilisable {
            return Err(ErreurConnexion::SessionFermee);
        }
        let echeance = if self.retour_actif {
            self.echeance_retour
        } else {
            self.echeance
        };
        let restant = echeance
            .map(|e| e.saturating_duration_since(Instant::now()))
            .unwrap_or(timeout);
        let delai = timeout.min(self.regles.delai_commande).min(restant);
        let echeance_attente = Instant::now()
            .checked_add(delai)
            .unwrap_or_else(Instant::now);
        let mut tampon = Vec::new();
        let mut pages = 0usize;
        let taille_scan = invite
            .len()
            .max(self.regles.pagination.as_ref().map_or(0, String::len))
            .saturating_add(256)
            .min(self.regles.taille_sortie_max);
        let mut queue = Vec::new();
        loop {
            let restant = echeance_attente.saturating_duration_since(Instant::now());
            if restant.is_zero() || tampon.len() >= self.regles.taille_sortie_max {
                self.utilisable = false;
                return Err(ErreurConnexion::DelaiDepasse {
                    operation: "cli".to_owned(),
                    duree: timeout.min(self.regles.delai_commande),
                });
            }
            let restant_buf = self.regles.taille_sortie_max.saturating_sub(tampon.len());
            let morceaux = match self.transport.lire(restant) {
                Ok(b) => b,
                Err(e) => {
                    self.utilisable = false;
                    return Err(e);
                }
            };
            if morceaux.is_empty() {
                self.utilisable = false;
                return Err(ErreurConnexion::SessionFermee);
            }
            if morceaux.len() > restant_buf {
                self.utilisable = false;
                return Err(plugin_error("", "sortie trop grande"));
            }
            ajouter_queue(&mut queue, &morceaux, taille_scan);
            tampon.extend_from_slice(&morceaux);
            if invite_en_fin(&queue, invite) {
                break;
            }
            if self
                .regles
                .pagination
                .as_ref()
                .is_some_and(|p| String::from_utf8_lossy(&queue).contains(p))
            {
                pages = pages.saturating_add(1);
                if pages > self.regles.pages_max {
                    self.utilisable = false;
                    return Err(plugin_error("", "trop de pages"));
                }
                let page = self.regles.reponse_pagination.as_bytes();
                if self.transport.ecrire(page).is_err() {
                    self.utilisable = false;
                    return Err(ErreurConnexion::SessionFermee);
                }
            }
        }
        if let Some(o) = &self.observateur {
            o.recue(tampon.len());
        }
        let mut propre = nettoyer_sortie(&tampon);
        if let Some(pos) = propre.find('\n')
            && propre[..pos].trim_end() == invite
        {
            propre.drain(..=pos);
        }
        let echo = propre.find('\n').map(|p| propre[..p].trim());
        if echo.is_some_and(|e| e == self.journal.last().map(String::as_str).unwrap_or(""))
            && let Some(pos) = propre.find('\n')
        {
            propre.drain(..=pos);
        }
        if let Some(page) = &self.regles.pagination {
            propre = propre.replace(page, "");
        }
        let suffix = propre.rfind(invite);
        if let Some(pos) = suffix {
            propre.truncate(pos);
        }
        Ok(propre)
    }
}

impl SessionCliSupervisee {
    fn lire_reponse(&mut self, ligne: &str, delai: Duration) -> Result<String, ErreurConnexion> {
        let mut tampon = Vec::new();
        let mut pages = 0usize;
        let echeance = Instant::now()
            .checked_add(delai)
            .unwrap_or_else(Instant::now);
        let taille_scan = self
            .regles
            .invite
            .len()
            .max(self.regles.pagination.as_ref().map_or(0, String::len))
            .saturating_add(256)
            .min(self.regles.taille_sortie_max);
        let mut queue = Vec::new();
        loop {
            let restant_temps = echeance.saturating_duration_since(Instant::now());
            if restant_temps.is_zero() {
                return Err(ErreurConnexion::DelaiDepasse {
                    operation: "cli".to_owned(),
                    duree: delai,
                });
            }
            let restant = self.regles.taille_sortie_max.saturating_sub(tampon.len());
            let morceaux = self.transport.lire(restant_temps)?;
            if morceaux.is_empty() {
                return Err(ErreurConnexion::SessionFermee);
            }
            if morceaux.len() > restant {
                return Err(plugin_error("", "sortie trop grande"));
            }
            let presence_page = self
                .regles
                .pagination
                .as_ref()
                .is_some_and(|p| String::from_utf8_lossy(&morceaux).contains(p));
            ajouter_queue(&mut queue, &morceaux, taille_scan);
            tampon.extend_from_slice(&morceaux);
            if invite_en_fin(&queue, &self.regles.invite) {
                break;
            }
            if presence_page {
                pages = pages.saturating_add(1);
                if pages > self.regles.pages_max {
                    return Err(plugin_error("", "trop de pages"));
                }
                self.transport
                    .ecrire(self.regles.reponse_pagination.as_bytes())?;
            }
        }
        if let Some(o) = &self.observateur {
            o.recue(tampon.len());
        }
        let mut sortie = nettoyer_sortie(&tampon);
        if let Some(p) = sortie.find('\n')
            && sortie[..p].trim() == ligne
        {
            sortie.drain(..=p);
        }
        if let Some(page) = &self.regles.pagination {
            sortie = sortie.replace(page, "");
        }
        if let Some(pos) = sortie.rfind(&self.regles.invite) {
            sortie.truncate(pos);
        }
        Ok(sortie)
    }
}

fn plugin_error(plugin: &str, message: &str) -> ErreurConnexion {
    ErreurConnexion::ErreurPluginCli {
        plugin: plugin.to_owned(),
        message: message.to_owned(),
    }
}

fn refus_session(raison: &str) -> ErreurConnexion {
    ErreurConnexion::OperationRefusee {
        raison: raison.to_owned(),
    }
}

fn nom_valide(nom: &str) -> bool {
    !nom.is_empty()
        && nom.len() <= 64
        && nom
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn ligne_valide(ligne: &str, maximum: usize) -> bool {
    ligne.len() <= maximum && ligne.chars().all(|c| !c.is_control() || c == '\t')
}

fn derniere_ligne(texte: &str) -> Option<&str> {
    texte.rsplit('\n').find(|l| !l.is_empty())
}

fn ajouter_queue(queue: &mut Vec<u8>, octets: &[u8], maximum: usize) {
    let maximum = maximum.max(1);
    if octets.len() >= maximum {
        queue.clear();
        queue.extend_from_slice(&octets[octets.len() - maximum..]);
        return;
    }
    queue.extend_from_slice(octets);
    if queue.len() > maximum {
        let debut = queue.len() - maximum;
        queue.copy_within(debut.., 0);
        queue.truncate(maximum);
    }
}

fn invite_en_fin(queue: &[u8], invite: &str) -> bool {
    let sortie = nettoyer_sortie(queue);
    derniere_ligne(&sortie).is_some_and(|ligne| ligne.ends_with(invite))
}

fn autoriser_sortie(session: &mut SessionCliSupervisee, lignes: &[String]) {
    let restantes = lignes
        .iter()
        .filter(|l| !session.journal.contains(l))
        .cloned()
        .collect::<Vec<_>>();
    let _ = session.autoriser_retour_arriere(restantes);
}

fn appel_plugin<T>(
    plugin: &str,
    appel: impl FnOnce() -> Result<T, ErreurConnexion>,
) -> Result<T, ErreurConnexion> {
    match catch_unwind(AssertUnwindSafe(appel)) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(ErreurConnexion::CommandeCliRefusee {
            plugin,
            numero,
            ligne,
            reponse,
        })) => Err(ErreurConnexion::CommandeCliRefusee {
            plugin,
            numero,
            ligne: masquer_ligne(&ligne, &[]),
            reponse: tronquer_caracteres(&masquer_ligne(&reponse, &[]), 512),
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(plugin_error(plugin, "panique du plugin")),
    }
}

fn tronquer_caracteres(texte: &str, maximum: usize) -> String {
    texte.chars().take(maximum).collect()
}

fn masquer_erreur(erreur: ErreurConnexion, motifs: &[String]) -> ErreurConnexion {
    match erreur {
        ErreurConnexion::CommandeCliRefusee {
            plugin,
            numero,
            ligne,
            reponse,
        } => ErreurConnexion::CommandeCliRefusee {
            plugin,
            numero,
            ligne: masquer_ligne(&ligne, motifs),
            reponse: tronquer_caracteres(&masquer_ligne(&reponse, motifs), 512),
        },
        e => e,
    }
}

fn associer_plugin(erreur: ErreurConnexion, nom: &str) -> ErreurConnexion {
    match erreur {
        ErreurConnexion::CommandeCliRefusee {
            plugin,
            numero,
            ligne,
            reponse,
        } => ErreurConnexion::CommandeCliRefusee {
            plugin: if plugin.is_empty() {
                nom.to_owned()
            } else {
                plugin
            },
            numero,
            ligne,
            reponse,
        },
        e => e,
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
    let texte = String::from_utf8_lossy(octets);
    let mut resultat = String::with_capacity(texte.len().min(16 * 1024 * 1024));
    let mut chars = texte.chars().peekable();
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
            resultat.push(c);
        }
    }
    resultat
}

/// Mots-clés par défaut après lesquels une valeur est secrète.
///
/// ```
/// assert!(nos_connect::plugin_cli::MOTS_SECRETS_PAR_DEFAUT.contains(&"password"));
/// ```
pub const MOTS_SECRETS_PAR_DEFAUT: [&str; 5] = ["password", "secret", "key", "community", "token"];

/// Masque les valeurs secrètes d'une commande avant journal ou erreur : **tout ce qui suit** un mot-clé
/// (`MOTS_SECRETS_PAR_DEFAUT` et `motifs_supplementaires`, sans tenir compte de la casse), **jusqu'à la
/// fin de la ligne**, devient `***` (un secret peut compter plusieurs mots : `password 7 0822455D0A16`).
///
/// ```no_run
/// use nos_connect::plugin_cli::masquer_ligne;
/// assert_eq!(masquer_ligne("username admin password 7 0822455D0A16", &[]), "username admin password ***");
/// assert_eq!(masquer_ligne("enable use-vrf x", &["enable".to_owned()]), "enable ***");
/// ```
pub fn masquer_ligne(ligne: &str, motifs_supplementaires: &[String]) -> String {
    let minus = ligne.to_lowercase();
    let mots = MOTS_SECRETS_PAR_DEFAUT
        .iter()
        .map(|s| (*s).to_owned())
        .chain(motifs_supplementaires.iter().cloned());
    let mut coupe = None;
    for mot in mots {
        if mot.is_empty() {
            continue;
        }
        let mot = mot.to_lowercase();
        if let Some(pos) = minus.find(&mot) {
            let avant = pos
                .checked_sub(1)
                .and_then(|i| minus.as_bytes().get(i))
                .is_none_or(|b| b.is_ascii_whitespace());
            let fin = pos + mot.len();
            let apres = minus
                .as_bytes()
                .get(fin)
                .is_none_or(|b| b.is_ascii_whitespace() || *b == b'=');
            if avant && apres {
                coupe = Some(coupe.map_or(pos, |c: usize| c.min(pos)));
            }
        }
    }
    match coupe {
        Some(pos) => {
            let fin_mot = minus[pos..]
                .find(char::is_whitespace)
                .map(|i| pos + i)
                .unwrap_or(ligne.len());
            format!("{} ***", ligne[..fin_mot].trim_end())
        }
        None => ligne.to_owned(),
    }
}

/// Ce qui s'est passé pendant une écriture CLI réussie.
///
/// ```
/// use nos_connect::plugin_cli::RapportApplicationCli;
/// let r = RapportApplicationCli::default();
/// assert!(r.plan.commandes.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RapportApplicationCli {
    /// Le plan affiché, préambule et validation compris.
    pub plan: PlanCli,
    /// Nombre de lignes **réellement parties** (compté par la session, pas par le plugin).
    pub parties: usize,
}

/// Construit le plan affiché d'un plugin (isolation des paniques) : `entrer_config`, commandes,
/// `valider`, `sortir_config`. Contrôle chaque ligne (pas de caractère de contrôle, longueur et nombre
/// bornés par `regles`).
///
/// # Erreurs
///
/// [`ErreurConnexion::ErreurPluginCli`] (panique, ligne interdite, trop de lignes) : rien n'est
/// parti, effet `Inchange`.
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, d: &nos_data::diff::Difference) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let regles = nos_connect::plugin_cli::ReglesSessionCli::par_defaut("#");
/// let plan = nos_connect::plugin_cli::construire_plan_cli(p, d, &regles)?;
/// println!("{} ligne(s)", plan.lignes().len());
/// # Ok(()) }
/// ```
pub fn construire_plan_cli(
    plugin: &dyn PluginCli,
    diff: &Difference,
    regles: &ReglesSessionCli,
) -> Result<PlanCli, ErreurConnexion> {
    let capacites = plugin.capacites();
    let commandes = appel_plugin(plugin.nom(), || plugin.calculer_commandes(diff))?;
    let plan = PlanCli {
        entrer: capacites.entrer_config,
        commandes,
        valider: capacites.valider,
        sortir: capacites.sortir_config,
    };
    if plan.lignes().len() > regles.lignes_max_par_plan
        || plan
            .lignes()
            .iter()
            .any(|l| !ligne_valide(l, regles.ligne_max))
    {
        return Err(plugin_error(
            plugin.nom(),
            "plan invalide ou dépasse les limites de la session",
        ));
    }
    Ok(plan)
}

/// Lit la configuration par le plugin, avec isolation des paniques et validation de l'arbre rendu
/// (`l01`, `l02`, `s02`).
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, s: &mut nos_connect::plugin_cli::SessionCliSupervisee, c: &std::sync::Arc<nos_yang::contexte::ContexteYang>) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let arbre = nos_connect::plugin_cli::lire_config_isole(p, s, c)?;
/// println!("{}", arbre.taille());
/// # Ok(()) }
/// ```
pub fn lire_config_isole(
    plugin: &dyn PluginCli,
    session: &mut SessionCliSupervisee,
    contexte: &Arc<ContexteYang>,
) -> Result<ArbreDonnees, ErreurConnexion> {
    let arbre = match catch_unwind(AssertUnwindSafe(|| plugin.lire_config(session, contexte))) {
        Ok(r) => r?,
        Err(_) => {
            session.utilisable = false;
            return Err(plugin_error(plugin.nom(), "panique pendant la lecture"));
        }
    };
    if arbre.empreinte_schema() != contexte.empreinte() {
        return Err(ErreurConnexion::Donnees(
            nos_data::erreurs::ErreurDonnees::SchemaDifferent {
                attendu: contexte.empreinte(),
                trouve: arbre.empreinte_schema(),
            },
        ));
    }
    nos_data::validation::valider_complet(&arbre, &Default::default())
        .map_err(|e| ErreurConnexion::Donnees(nos_data::erreurs::ErreurDonnees::Validation(e)))?;
    Ok(arbre)
}

/// Applique `diff` par le plugin : cycle décrit dans la documentation du module (plan imposé, envoi,
/// validation, retour arrière avec les lignes réellement parties). `equipement` sert aux erreurs.
///
/// Erreurs et effets : plan refusé avant l'envoi : `ErreurPluginCli` (`Inchange`) ; échec puis
/// retour arrière réussi : `ApplicationCliAnnulee` (`Inchange`) ; échec sans retour arrière ou
/// retour arrière raté : `EquipementDesynchronise` (`Incertain`). `CommandeCliRefusee.reponse` est
/// masquée par [`masquer_ligne`] et bornée.
///
/// ```no_run
/// # fn exemple(p: &dyn nos_connect::plugin_cli::PluginCli, s: &mut nos_connect::plugin_cli::SessionCliSupervisee, d: &nos_data::diff::Difference) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let rapport = nos_connect::plugin_cli::appliquer_avec_retour(p, s, d, "sw1")?;
/// println!("{} ligne(s) parties", rapport.parties);
/// # Ok(()) }
/// ```
pub fn appliquer_avec_retour(
    plugin: &dyn PluginCli,
    session: &mut SessionCliSupervisee,
    diff: &Difference,
    equipement: &str,
) -> Result<RapportApplicationCli, ErreurConnexion> {
    let capacites = plugin.capacites();
    let plan = construire_plan_cli(plugin, diff, &session.regles)?;
    if plan.commandes.is_empty() {
        return Ok(RapportApplicationCli { plan, parties: 0 });
    }
    session.imposer_plan(plan.clone())?;
    let mut resultat: Result<(), ErreurConnexion> = Ok(());
    for ligne in &plan.entrer {
        if let Err(e) = session.envoyer_ligne(ligne) {
            resultat = Err(e);
            break;
        }
    }
    if resultat.is_ok() {
        resultat = match catch_unwind(AssertUnwindSafe(|| {
            plugin.appliquer(session, &plan.commandes)
        })) {
            Ok(r) => r.map_err(|e| masquer_erreur(e, &capacites.motifs_secrets)),
            Err(_) => {
                session.utilisable = false;
                Err(plugin_error(plugin.nom(), "panique pendant l'application"))
            }
        };
    }
    if resultat.is_ok() {
        for ligne in &plan.valider {
            if let Err(e) = session.envoyer_ligne(ligne) {
                resultat = Err(e);
                break;
            }
        }
    }
    if resultat.is_ok() && capacites.retour_arriere == CapacitesRetourArriere::CommitNatif {
        resultat = match catch_unwind(AssertUnwindSafe(|| plugin.valider_natif(session))) {
            Ok(r) => r,
            Err(_) => Err(plugin_error(
                plugin.nom(),
                "panique pendant la validation native",
            )),
        };
    }
    if resultat.is_ok() {
        for ligne in &plan.sortir {
            if let Err(e) = session.envoyer_ligne(ligne) {
                resultat = Err(e);
                break;
            }
        }
    }
    if resultat.is_ok() {
        let parties = session.journal.len();
        session.plan_impose = None;
        return Ok(RapportApplicationCli { plan, parties });
    }
    let cause = resultat
        .err()
        .unwrap_or_else(|| plugin_error(plugin.nom(), "échec CLI"));
    let cause = associer_plugin(cause, plugin.nom());
    session.utilisable = false;
    if session.journal.is_empty() {
        session.plan_impose = None;
        return Err(masquer_erreur(cause, &capacites.motifs_secrets));
    }
    let commandes_parties = session
        .curseur_plan
        .saturating_sub(plan.entrer.len())
        .min(plan.commandes.len());
    let lignes_parties = plan
        .commandes
        .iter()
        .take(commandes_parties)
        .cloned()
        .collect::<Vec<_>>();
    let rollback = match capacites.retour_arriere {
        CapacitesRetourArriere::Aucun => Err(()),
        CapacitesRetourArriere::CommitNatif => {
            if matches!(cause, ErreurConnexion::DelaiDepasse { .. }) {
                Err(())
            } else {
                let _ = session.autoriser_retour_arriere(vec!["abandonner".to_owned()]);
                match catch_unwind(AssertUnwindSafe(|| plugin.abandonner_natif(session))) {
                    Ok(Ok(())) => {
                        autoriser_sortie(session, &plan.sortir);
                        Ok(())
                    }
                    _ => Err(()),
                }
            }
        }
        CapacitesRetourArriere::CommandesInverses => {
            let inverse = catch_unwind(AssertUnwindSafe(|| {
                plugin.commandes_inverses(diff, &lignes_parties)
            }));
            match inverse {
                Ok(Ok(lignes)) => {
                    if session.autoriser_retour_arriere(lignes.clone()).is_err()
                        || lignes
                            .iter()
                            .try_for_each(|l| session.envoyer_ligne(l).map(|_| ()))
                            .is_err()
                    {
                        Err(())
                    } else {
                        Ok(())
                    }
                }
                _ => Err(()),
            }
        }
    };
    if rollback.is_ok() {
        autoriser_sortie(session, &plan.sortir);
        let _ = session
            .retour_autorise
            .clone()
            .iter()
            .filter(|l| plan.sortir.contains(l))
            .try_for_each(|l| session.envoyer_ligne(l).map(|_| ()));
        session.utilisable = false;
        session.plan_impose = None;
        let erreur = ErreurConnexion::ApplicationCliAnnulee {
            plugin: plugin.nom().to_owned(),
            cause: Box::new(masquer_erreur(cause, &capacites.motifs_secrets)),
        };
        Err(erreur)
    } else {
        session.utilisable = false;
        Err(ErreurConnexion::EquipementDesynchronise {
            equipement: equipement.to_owned(),
            raison: "échec CLI sans retour arrière confirmé".to_owned(),
        })
    }
}
