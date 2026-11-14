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
#[derive(Clone, PartialEq, Eq)]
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

impl std::fmt::Debug for CapacitesPluginCli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapacitesPluginCli")
            .field("retour_arriere", &self.retour_arriere)
            .field("invite_pagination", &self.invite_pagination)
            .field("delai_commande", &self.delai_commande)
            .field("entrer_config", &self.entrer_config.len())
            .field("valider", &self.valider.len())
            .field("sortir_config", &self.sortir_config.len())
            .field("motifs_secrets", &"[masqués]")
            .finish()
    }
}

/// Une écriture CLI, telle qu'elle est **affichée** et telle qu'elle partira.
///
/// ```
/// use nos_connect::plugin_cli::PlanCli;
/// let p = PlanCli { entrer: vec!["conf t".to_owned()], commandes: vec!["hostname r1".to_owned()], valider: Vec::new(), sortir: vec!["end".to_owned()] };
/// assert_eq!(p.lignes(), vec!["conf t", "hostname r1", "end"]);
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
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

    /// Copie du plan utilisable pour l'affichage ou les journaux, avec les secrets masqués.
    pub fn affichage_masque(&self, motifs_supplementaires: &[String]) -> PlanCli {
        PlanCli {
            entrer: self
                .entrer
                .iter()
                .map(|l| masquer_ligne(l, motifs_supplementaires))
                .collect(),
            commandes: self
                .commandes
                .iter()
                .map(|l| masquer_ligne(l, motifs_supplementaires))
                .collect(),
            valider: self
                .valider
                .iter()
                .map(|l| masquer_ligne(l, motifs_supplementaires))
                .collect(),
            sortir: self
                .sortir
                .iter()
                .map(|l| masquer_ligne(l, motifs_supplementaires))
                .collect(),
        }
    }
}

fn ligne_plan(plan: &PlanCli, indice: usize) -> Option<&str> {
    let commandes_vide = plan.commandes.is_empty();
    if commandes_vide {
        return None;
    }
    if indice < plan.entrer.len() {
        return Some(&plan.entrer[indice]);
    }
    let indice = indice - plan.entrer.len();
    if indice < plan.commandes.len() {
        return Some(&plan.commandes[indice]);
    }
    let indice = indice - plan.commandes.len();
    if indice < plan.valider.len() {
        return Some(&plan.valider[indice]);
    }
    plan.sortir
        .get(indice - plan.valider.len())
        .map(String::as_str)
}

impl std::fmt::Debug for PlanCli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanCli")
            .field("entrer", &vec!["***"; self.entrer.len()])
            .field("commandes", &vec!["***"; self.commandes.len()])
            .field("valider", &vec!["***"; self.valider.len()])
            .field("sortir", &vec!["***"; self.sortir.len()])
            .finish()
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

    /// Lignes d'abandon natif autorisées par le plugin. Une liste vide signifie qu'aucun abandon
    /// natif ne peut être prouvé par la session.
    fn lignes_abandon_natif(&self) -> Vec<String> {
        vec!["abandonner".to_owned()]
    }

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

    /// Paires (ligne originale réellement envoyée, ligne inverse) dans l'ordre d'envoi. Le cœur
    /// vérifie que chaque source apparaît exactement une fois en ordre rétrograde.
    fn commandes_inverses_paires(
        &self,
        diff: &Difference,
        appliquees: &[String],
    ) -> Result<Vec<(String, String)>, ErreurConnexion> {
        let inverses = self.commandes_inverses(diff, appliquees)?;
        if inverses.len() != appliquees.len() {
            return Err(ErreurConnexion::ErreurPluginCli {
                plugin: self.nom().to_owned(),
                message: "nombre de commandes inverses incohérent".to_owned(),
            });
        }
        Ok(appliquees.iter().rev().cloned().zip(inverses).collect())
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
        let nom = appel_plugin("plugin-cli", || Ok(plugin.nom().to_owned()))?;
        if !nom_valide(&nom) {
            return Err(ErreurConnexion::ErreurPluginCli {
                plugin: nom,
                message: "nom de plugin invalide".to_owned(),
            });
        }
        if self.plugins.contains_key(&nom) {
            return Err(ErreurConnexion::PluginCliDoublon { plugin: nom });
        }
        self.plugins.insert(nom, plugin);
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
    journal_debut_plan: usize,
    plan_impose: Option<PlanCli>,
    observateur: Option<Arc<dyn ObservateurCli>>,
    curseur_plan: usize,
    retour_autorise: Vec<String>,
    curseur_retour: usize,
    retour_actif: bool,
    validation_native_active: bool,
    lignes_validation_native: Vec<String>,
    validation_native_max: usize,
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
        let pagination_valide = !regles.pagination.as_ref().is_some_and(String::is_empty);
        SessionCliSupervisee {
            transport,
            regles,
            utilisable: pagination_valide,
            annulation: AnnulationCli::nouvelle(),
            journal: Vec::new(),
            journal_debut_plan: 0,
            plan_impose: None,
            observateur: None,
            curseur_plan: 0,
            retour_autorise: Vec::new(),
            curseur_retour: 0,
            retour_actif: false,
            validation_native_active: false,
            lignes_validation_native: Vec::new(),
            validation_native_max: 0,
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
        self.journal_debut_plan = self.journal.len();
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
            || lignes.is_empty()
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
                .and_then(|p| ligne_plan(p, self.curseur_plan))
        };
        if self.plan_impose.is_some() && attendu != Some(ligne) && !self.validation_native_active {
            return Err(refus_session("ligne hors plan imposé"));
        }
        if self.validation_native_active
            && self.lignes_validation_native.len() >= self.validation_native_max
        {
            return Err(plugin_error("", "trop de lignes de validation native"));
        }
        if rollback && attendu.is_none() {
            self.retour_actif = false;
            self.utilisable = false;
            return Err(refus_session("retour arrière déjà terminé"));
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
        if let Err(e) = self.transport.ecrire(format!("{ligne}\n").as_bytes()) {
            self.utilisable = false;
            return Err(e);
        }
        self.numero_ligne = self.numero_ligne.saturating_add(1);
        self.journal.push(ligne.to_owned());
        if self.plan_impose.is_none() && self.journal.len() >= JOURNAL_HORS_PLAN_MAX {
            let a_retirer = self.journal.len() - JOURNAL_HORS_PLAN_CIBLE;
            self.journal.drain(..a_retirer);
        }
        if self.validation_native_active {
            self.lignes_validation_native.push(ligne.to_owned());
        }
        if rollback {
            self.curseur_retour = self.curseur_retour.saturating_add(1);
            if self.curseur_retour == self.retour_autorise.len() {
                self.retour_actif = false;
            }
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
            if let Some(page) = self.regles.pagination.as_ref()
                && contient_marqueur(&queue, page)
            {
                pages = pages.saturating_add(1);
                if pages > self.regles.pages_max {
                    self.utilisable = false;
                    return Err(plugin_error("", "trop de pages"));
                }
                retirer_marqueur(&mut queue, page);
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
        retirer_derniere_ligne_invite(&mut propre, invite);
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
            ajouter_queue(&mut queue, &morceaux, taille_scan);
            tampon.extend_from_slice(&morceaux);
            if invite_en_fin(&queue, &self.regles.invite) {
                break;
            }
            if let Some(page) = self.regles.pagination.as_ref()
                && contient_marqueur(&queue, page)
            {
                pages = pages.saturating_add(1);
                if pages > self.regles.pages_max {
                    return Err(plugin_error("", "trop de pages"));
                }
                retirer_marqueur(&mut queue, page);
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
        retirer_derniere_ligne_invite(&mut sortie, &self.regles.invite);
        Ok(sortie)
    }
}

/// Retire toute la dernière ligne lorsqu'elle se termine par l'invite reconnue.
fn retirer_derniere_ligne_invite(sortie: &mut String, invite: &str) {
    // Mêmes règles que `derniere_ligne` : les lignes vides de fin (par exemple une séquence ANSI après
    // l'invite, retirée par le nettoyage) ne cachent pas la ligne d'invite.
    let fin = sortie.trim_end_matches(['\n', '\r']).len();
    let debut = sortie[..fin].rfind('\n').map_or(0, |position| position + 1);
    if sortie[debut..fin].ends_with(invite) {
        sortie.truncate(debut);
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
    if queue.last() == Some(&b'\n') || invite.is_empty() {
        return false;
    }
    let sortie = nettoyer_sortie(queue);
    derniere_ligne(&sortie).is_some_and(|ligne| ligne.ends_with(invite))
}

fn contient_marqueur(queue: &[u8], marqueur: &str) -> bool {
    !marqueur.is_empty()
        && queue
            .windows(marqueur.len())
            .any(|fenetre| fenetre == marqueur.as_bytes())
}

fn retirer_marqueur(queue: &mut Vec<u8>, marqueur: &str) {
    if marqueur.is_empty() {
        return;
    }
    let taille = marqueur.len();
    let mut debut = 0;
    while debut + taille <= queue.len() {
        if queue[debut..debut + taille] == *marqueur.as_bytes() {
            queue.drain(debut..debut + taille);
        } else {
            debut += 1;
        }
    }
}

fn autoriser_sortie(
    session: &mut SessionCliSupervisee,
    lignes: &[String],
) -> Result<Vec<String>, ErreurConnexion> {
    if lignes.is_empty() {
        session.retour_actif = false;
        return Ok(Vec::new());
    }
    session.autoriser_retour_arriere(lignes.to_vec())?;
    Ok(lignes.to_vec())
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
        ErreurConnexion::ErreurPluginCli { plugin, message } => ErreurConnexion::ErreurPluginCli {
            plugin,
            message: tronquer_caracteres(&masquer_ligne(&message, motifs), 512),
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

/// Plafond du journal des échanges hors plan.
const JOURNAL_HORS_PLAN_MAX: usize = 20_000;
/// Seuil auquel les lignes anciennes sont jetées par tranches.
const JOURNAL_HORS_PLAN_CIBLE: usize = JOURNAL_HORS_PLAN_MAX / 2;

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
    let mots = MOTS_SECRETS_PAR_DEFAUT
        .iter()
        .map(|s| (*s).to_owned())
        .chain(motifs_supplementaires.iter().cloned());
    let mut coupe = None;
    for mot in mots {
        if mot.is_empty() {
            continue;
        }
        let mot = mot.as_bytes();
        for (pos, _) in ligne.char_indices() {
            let Some(fin) = pos.checked_add(mot.len()) else {
                continue;
            };
            if fin > ligne.len() || !ligne.is_char_boundary(fin) {
                continue;
            }
            if !ligne.as_bytes()[pos..fin].eq_ignore_ascii_case(mot) {
                continue;
            }
            let avant = ligne[..pos]
                .chars()
                .next_back()
                .is_none_or(char::is_whitespace);
            let apres = ligne[fin..]
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || c == '=');
            if avant && apres {
                coupe = Some(coupe.map_or(pos, |c: usize| c.min(pos)));
                break;
            }
        }
    }
    match coupe {
        Some(pos) => {
            let mut fin_mot = pos;
            while let Some(c) = ligne[fin_mot..].chars().next() {
                if c.is_whitespace() || c == '=' {
                    break;
                }
                fin_mot += c.len_utf8();
            }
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
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RapportApplicationCli {
    /// Le plan affiché, préambule et validation compris.
    pub plan: PlanCli,
    /// Nombre de lignes **réellement parties** (compté par la session, pas par le plugin).
    pub parties: usize,
}

impl std::fmt::Debug for RapportApplicationCli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportApplicationCli")
            .field("plan", &self.plan)
            .field("parties", &self.parties)
            .finish()
    }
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
    let nom = appel_plugin("plugin-cli", || Ok(plugin.nom().to_owned()))?;
    let capacites = match catch_unwind(AssertUnwindSafe(|| plugin.capacites())) {
        Ok(c) => c,
        Err(_) => {
            return Err(plugin_error(
                &nom,
                "panique pendant la lecture des capacités",
            ));
        }
    };
    construire_plan_cli_avec_capacites(plugin, diff, regles, &nom, capacites).map_err(|(e, _)| e)
}

fn construire_plan_cli_avec_capacites(
    plugin: &dyn PluginCli,
    diff: &Difference,
    regles: &ReglesSessionCli,
    nom: &str,
    capacites: CapacitesPluginCli,
) -> Result<PlanCli, (ErreurConnexion, bool)> {
    let commandes = match catch_unwind(AssertUnwindSafe(|| plugin.calculer_commandes(diff))) {
        Ok(Ok(commandes)) => commandes,
        Ok(Err(erreur)) => {
            return Err((masquer_erreur(erreur, &capacites.motifs_secrets), false));
        }
        Err(_) => return Err((plugin_error(nom, "panique du plugin"), true)),
    };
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
        return Err((
            plugin_error(nom, "plan invalide ou dépasse les limites de la session"),
            false,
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
    if !session.utilisable {
        return Err(ErreurConnexion::SessionFermee);
    }
    let nom = match appel_plugin("plugin-cli", || Ok(plugin.nom().to_owned())) {
        Ok(n) => n,
        Err(e) => {
            session.utilisable = false;
            return Err(e);
        }
    };
    let capacites = match catch_unwind(AssertUnwindSafe(|| plugin.capacites())) {
        Ok(c) => c,
        Err(_) => {
            session.utilisable = false;
            return Err(plugin_error(
                &nom,
                "panique pendant la lecture des capacités",
            ));
        }
    };
    let arbre = match catch_unwind(AssertUnwindSafe(|| plugin.lire_config(session, contexte))) {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => {
            return Err(masquer_erreur(e, &capacites.motifs_secrets));
        }
        Err(_) => {
            session.utilisable = false;
            return Err(plugin_error(&nom, "panique pendant la lecture"));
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
    if !session.utilisable {
        return Err(ErreurConnexion::SessionFermee);
    }
    let nom = match appel_plugin("plugin-cli", || Ok(plugin.nom().to_owned())) {
        Ok(n) => n,
        Err(e) => {
            session.utilisable = false;
            return Err(e);
        }
    };
    let capacites = match catch_unwind(AssertUnwindSafe(|| plugin.capacites())) {
        Ok(c) => c,
        Err(_) => {
            session.utilisable = false;
            return Err(plugin_error(
                &nom,
                "panique pendant la lecture des capacités",
            ));
        }
    };
    let mut plan = match construire_plan_cli_avec_capacites(
        plugin,
        diff,
        &session.regles,
        &nom,
        capacites.clone(),
    ) {
        Ok(plan) => plan,
        Err((error, panique)) => {
            if panique {
                session.utilisable = false;
            }
            return Err(error);
        }
    };
    if plan.commandes.is_empty() {
        return Ok(RapportApplicationCli { plan, parties: 0 });
    }
    session.imposer_plan(plan.clone())?;
    let debut_journal = session.journal_debut_plan;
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
                Err(plugin_error(&nom, "panique pendant l'application"))
            }
        };
    }
    let mut validation_native_reussie = false;
    if resultat.is_ok() && capacites.retour_arriere == CapacitesRetourArriere::CommitNatif {
        let avant_validation = session.journal.len();
        session.validation_native_active = true;
        session.lignes_validation_native.clear();
        session.validation_native_max = session.regles.lignes_max_par_plan.saturating_sub(
            plan.entrer.len() + plan.commandes.len() + plan.valider.len() + plan.sortir.len(),
        );
        resultat = match catch_unwind(AssertUnwindSafe(|| plugin.valider_natif(session))) {
            Ok(r) => {
                validation_native_reussie = r.is_ok();
                r
            }
            Err(_) => Err(plugin_error(&nom, "panique pendant la validation native")),
        };
        session.validation_native_active = false;
        let lignes_native = std::mem::take(&mut session.lignes_validation_native);
        if !lignes_native.is_empty() {
            plan.valider.splice(0..0, lignes_native.clone());
            if let Some(plan_impose) = session.plan_impose.as_mut() {
                plan_impose.valider.splice(0..0, lignes_native);
            }
        }
        if session.journal.len() > avant_validation && resultat.is_err() {
            validation_native_reussie = true;
        }
    }
    if resultat.is_ok() {
        for ligne in &capacites.valider {
            if let Err(e) = session.envoyer_ligne(ligne) {
                resultat = Err(e);
                break;
            }
        }
    }
    if resultat.is_ok() {
        for ligne in &plan.sortir {
            if let Err(e) = session.envoyer_ligne(ligne) {
                resultat = Err(e);
                break;
            }
        }
    }
    if resultat.is_ok() && session.curseur_plan != plan.lignes().len() {
        resultat = Err(plugin_error(&nom, "cycle CLI incomplet"));
    }
    if resultat.is_ok() {
        let parties = session.journal.len().saturating_sub(debut_journal);
        session.plan_impose = None;
        return Ok(RapportApplicationCli { plan, parties });
    }
    let cause = resultat
        .err()
        .unwrap_or_else(|| plugin_error(&nom, "échec CLI"));
    let cause = associer_plugin(cause, &nom);
    session.utilisable = false;
    let parties_ecriture = session.journal.len().saturating_sub(debut_journal);
    if parties_ecriture == 0 {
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
    let validation_ligne_envoyee = !plan.valider.is_empty()
        && session.curseur_plan > plan.entrer.len().saturating_add(plan.commandes.len());
    let apres_validation = validation_native_reussie || validation_ligne_envoyee;
    let rollback = match capacites.retour_arriere {
        CapacitesRetourArriere::Aucun => Err(()),
        CapacitesRetourArriere::CommitNatif => {
            if apres_validation || matches!(cause, ErreurConnexion::DelaiDepasse { .. }) {
                Err(())
            } else {
                let lignes_abandon =
                    catch_unwind(AssertUnwindSafe(|| plugin.lignes_abandon_natif()))
                        .unwrap_or_default();
                if lignes_abandon.is_empty()
                    || session.autoriser_retour_arriere(lignes_abandon).is_err()
                {
                    Err(())
                } else {
                    match catch_unwind(AssertUnwindSafe(|| plugin.abandonner_natif(session))) {
                        Ok(Ok(())) if session.curseur_retour == session.retour_autorise.len() => {
                            Ok(())
                        }
                        _ => Err(()),
                    }
                }
            }
        }
        CapacitesRetourArriere::CommandesInverses => {
            if lignes_parties.is_empty() {
                Err(())
            } else {
                match catch_unwind(AssertUnwindSafe(|| {
                    plugin.commandes_inverses_paires(diff, &lignes_parties)
                })) {
                    Ok(Ok(paires))
                        if paires.len() == lignes_parties.len()
                            && !paires.is_empty()
                            && paires
                                .iter()
                                .map(|(source, _)| source.as_str())
                                .eq(lignes_parties.iter().rev().map(String::as_str)) =>
                    {
                        let lignes = paires
                            .into_iter()
                            .map(|(_, inverse)| inverse)
                            .collect::<Vec<_>>();
                        if session.autoriser_retour_arriere(lignes.clone()).is_err()
                            || lignes
                                .iter()
                                .try_for_each(|l| session.envoyer_ligne(l).map(|_| ()))
                                .is_err()
                            || session.curseur_retour != session.retour_autorise.len()
                        {
                            Err(())
                        } else if apres_validation {
                            if session
                                .autoriser_retour_arriere(plan.valider.clone())
                                .is_err()
                                || plan
                                    .valider
                                    .iter()
                                    .try_for_each(|l| session.envoyer_ligne(l).map(|_| ()))
                                    .is_err()
                                || session.curseur_retour != session.retour_autorise.len()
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
        let sortie_ok = match autoriser_sortie(session, &plan.sortir) {
            Ok(sortie) => {
                sortie
                    .iter()
                    .try_for_each(|l| session.envoyer_ligne(l).map(|_| ()))
                    .is_ok()
                    && session.curseur_retour == session.retour_autorise.len()
            }
            Err(_) => false,
        };
        if !sortie_ok || apres_validation {
            session.utilisable = false;
            session.retour_actif = false;
            session.plan_impose = None;
            return Err(ErreurConnexion::EquipementDesynchronise {
                equipement: equipement.to_owned(),
                raison: if apres_validation {
                    "échec après validation; état incertain"
                } else {
                    "échec de sortie après retour arrière"
                }
                .to_owned(),
            });
        }
        session.utilisable = false;
        session.retour_actif = false;
        session.plan_impose = None;
        Err(ErreurConnexion::ApplicationCliAnnulee {
            plugin: nom,
            cause: Box::new(masquer_erreur(cause, &capacites.motifs_secrets)),
        })
    } else {
        session.utilisable = false;
        session.retour_actif = false;
        Err(ErreurConnexion::EquipementDesynchronise {
            equipement: equipement.to_owned(),
            raison: "échec CLI sans retour arrière confirmé".to_owned(),
        })
    }
}

#[cfg(test)]
mod revue_tests {
    use super::*;
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::diff::diff;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    const YANG: &str = r#"module t-cli { yang-version 1.1; namespace "urn:t-cli"; prefix t; container c { leaf host { type string; } } }"#;

    // exigence: BRIEF-TEST-7
    #[test]
    fn t21_invite_suivie_de_lignes_vides_est_retiree() {
        // Une séquence ANSI après l'invite, retirée par le nettoyage, laisse une ligne vide en fin de
        // sortie : la ligne d'invite doit quand même être retirée (comme `derniere_ligne` la reconnaît).
        let mut sortie = "set host edge\nsw1#\n".to_owned();
        retirer_derniere_ligne_invite(&mut sortie, "#");
        assert_eq!(sortie, "set host edge\n");
        let mut sortie = "sw1#\r\n\n".to_owned();
        retirer_derniere_ligne_invite(&mut sortie, "#");
        assert_eq!(sortie, "");
        // Une vraie réponse sans invite à la fin reste intacte.
        let mut sortie = "% Invalid input\n".to_owned();
        retirer_derniere_ligne_invite(&mut sortie, "#");
        assert_eq!(sortie, "% Invalid input\n");
        assert_eq!(derniere_ligne("set host edge\nsw1#\n"), Some("sw1#"));
    }

    struct Wire {
        writes: Arc<Mutex<Vec<String>>>,
        replies: VecDeque<Vec<u8>>,
        fail_line: Option<String>,
        refuse_line: Option<String>,
        split_page: bool,
    }

    impl TransportCli for Wire {
        fn ecrire(&mut self, octets: &[u8]) -> Result<(), ErreurConnexion> {
            let line = String::from_utf8_lossy(octets)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            self.writes.lock().unwrap().push(line.clone());
            if self.fail_line.as_deref() == Some(&line) {
                return Err(ErreurConnexion::SessionFermee);
            }
            if self.split_page && line == "show" {
                self.replies.push_back(b"show\r\noutput--Mo".to_vec());
                self.replies.push_back(b"re--still".to_vec());
            } else if self.split_page && octets == b" " {
                self.replies.push_back(b"continued\r\n#".to_vec());
            } else if self.refuse_line.as_deref() == Some(&line) {
                self.replies
                    .push_back(format!("{line}\r\n% rejected\r\n#").into_bytes());
            } else {
                self.replies.push_back(format!("{line}\r\n#").into_bytes());
            }
            Ok(())
        }

        fn lire(&mut self, _delai: Duration) -> Result<Vec<u8>, ErreurConnexion> {
            self.replies
                .pop_front()
                .ok_or(ErreurConnexion::SessionFermee)
        }
    }

    #[derive(Clone, Copy)]
    enum ModeAppliquer {
        Reussit,
        EchecApresEnvoi,
    }

    struct PluginTest {
        mode: ModeAppliquer,
        retour: CapacitesRetourArriere,
        valider: Vec<String>,
        inverse_vide: bool,
        panique_capacites: bool,
        panique_calcul: bool,
        erreur_calcul: bool,
        panique_validation: bool,
        commit_validation_echoue: bool,
        commit_validation_reussit: bool,
        erreur_lecture: bool,
    }

    impl PluginTest {
        fn nouveau(retour: CapacitesRetourArriere) -> Self {
            Self {
                mode: ModeAppliquer::Reussit,
                retour,
                valider: Vec::new(),
                inverse_vide: false,
                panique_capacites: false,
                panique_calcul: false,
                erreur_calcul: false,
                panique_validation: false,
                commit_validation_echoue: false,
                commit_validation_reussit: false,
                erreur_lecture: false,
            }
        }

        fn capacites_fixtures(&self) -> CapacitesPluginCli {
            CapacitesPluginCli {
                retour_arriere: self.retour,
                invite_pagination: Some("--More--".to_owned()),
                delai_commande: Duration::from_secs(1),
                entrer_config: vec!["begin".to_owned()],
                valider: self.valider.clone(),
                sortir_config: vec!["end".to_owned()],
                motifs_secrets: vec!["credential".to_owned()],
            }
        }
    }

    impl PluginCli for PluginTest {
        fn nom(&self) -> &str {
            "revue-test"
        }
        fn modules_yang(&self) -> &[ModuleYang] {
            &[]
        }
        fn lire_config(
            &self,
            session: &mut dyn SessionCli,
            contexte: &Arc<ContexteYang>,
        ) -> Result<ArbreDonnees, ErreurConnexion> {
            session.envoyer_ligne("show")?;
            if self.erreur_lecture {
                return Err(plugin_error("revue-test", "credential=hunter2"));
            }
            Ok(ArbreDonnees::nouveau(Arc::clone(contexte)))
        }
        fn calculer_commandes(&self, _diff: &Difference) -> Result<Vec<String>, ErreurConnexion> {
            assert!(!self.panique_calcul, "panique pendant calculer_commandes");
            if self.erreur_calcul {
                return Err(plugin_error(
                    "revue-test",
                    &format!("credential={} tail", "x".repeat(800)),
                ));
            }
            Ok(vec!["set host edge".to_owned()])
        }
        fn appliquer(
            &self,
            session: &mut dyn SessionCli,
            commandes: &[String],
        ) -> Result<(), ErreurConnexion> {
            match self.mode {
                ModeAppliquer::EchecApresEnvoi => {
                    session.envoyer_ligne(&commandes[0])?;
                    Err(plugin_error("revue-test", "échec après envoi"))
                }
                ModeAppliquer::Reussit => {
                    for ligne in commandes {
                        session.envoyer_ligne(ligne)?;
                    }
                    Ok(())
                }
            }
        }
        fn capacites(&self) -> CapacitesPluginCli {
            assert!(!self.panique_capacites, "panique de test dans capacites");
            self.capacites_fixtures()
        }
        fn commandes_inverses(
            &self,
            _diff: &Difference,
            appliquees: &[String],
        ) -> Result<Vec<String>, ErreurConnexion> {
            if self.inverse_vide {
                Ok(Vec::new())
            } else {
                Ok(appliquees.iter().map(|_| "undo host".to_owned()).collect())
            }
        }
        fn valider_natif(&self, session: &mut dyn SessionCli) -> Result<(), ErreurConnexion> {
            assert!(
                !self.panique_validation,
                "panique de test dans valider_natif"
            );
            if self.commit_validation_echoue {
                session.envoyer_ligne("commit")?;
                return Err(plugin_error("revue-test", "échec après commit"));
            }
            if self.commit_validation_reussit {
                session.envoyer_ligne("commit")?;
            }
            Ok(())
        }
        fn abandonner_natif(&self, session: &mut dyn SessionCli) -> Result<(), ErreurConnexion> {
            session.envoyer_ligne("abort")?;
            Ok(())
        }
        fn lignes_abandon_natif(&self) -> Vec<String> {
            vec!["abort".to_owned()]
        }
    }

    fn contexte() -> Arc<ContexteYang> {
        Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        )
    }

    fn difference_non_vide(ctx: &Arc<ContexteYang>) -> Difference {
        let path = CheminDonnees::analyser("/t-cli:c/host").unwrap();
        let before = ArbreDonnees::nouveau(Arc::clone(ctx));
        let mut after = ArbreDonnees::nouveau(Arc::clone(ctx));
        after.definir_texte(&path, "edge").unwrap();
        diff(&before, &after).unwrap()
    }

    fn session(fail_line: Option<&str>) -> (SessionCliSupervisee, Arc<Mutex<Vec<String>>>) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: fail_line.map(str::to_owned),
            refuse_line: None,
            split_page: false,
        };
        (
            SessionCliSupervisee::nouvelle(Box::new(transport), ReglesSessionCli::par_defaut("#")),
            writes,
        )
    }

    struct WirePrompts {
        writes: Arc<Mutex<Vec<String>>>,
        prompts: VecDeque<String>,
        replies: VecDeque<Vec<u8>>,
        refuse_line: Option<String>,
    }

    impl TransportCli for WirePrompts {
        fn ecrire(&mut self, octets: &[u8]) -> Result<(), ErreurConnexion> {
            let line = String::from_utf8_lossy(octets)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            self.writes.lock().unwrap().push(line.clone());
            let prompt = self
                .prompts
                .pop_front()
                .unwrap_or_else(|| "sw1#".to_owned());
            let contenu = if self.refuse_line.as_deref() == Some(&line) {
                "% Invalid input"
            } else {
                ""
            };
            self.replies
                .push_back(format!("{line}\r\n{contenu}\r\n{prompt}").into_bytes());
            Ok(())
        }

        fn lire(&mut self, _delai: Duration) -> Result<Vec<u8>, ErreurConnexion> {
            self.replies
                .pop_front()
                .ok_or(ErreurConnexion::SessionFermee)
        }
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t01_echec_apres_validation_native_est_incertain() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let mut plugin = PluginTest::nouveau(CapacitesRetourArriere::CommitNatif);
        plugin.valider = vec!["commit".to_owned()];
        let (mut session, writes) = session(Some("end"));
        let err = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ErreurConnexion::EquipementDesynchronise { .. }
        ));
        assert_eq!(
            err.effet_ecriture(),
            crate::erreurs::EffetEcriture::Incertain
        );
        assert!(!session.est_utilisable());
        assert!(writes.lock().unwrap().contains(&"commit".to_owned()));
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t02_inverse_vide_ne_prouve_pas_le_retour() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let mut plugin = PluginTest::nouveau(CapacitesRetourArriere::CommandesInverses);
        plugin.mode = ModeAppliquer::EchecApresEnvoi;
        plugin.inverse_vide = true;
        let (mut session, writes) = session(None);
        let err = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ErreurConnexion::EquipementDesynchronise { .. }
        ));
        assert!(writes.lock().unwrap().contains(&"set host edge".to_owned()));
        assert!(!writes.lock().unwrap().contains(&"end".to_owned()));
        assert!(!session.est_utilisable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t03_echec_de_sortie_apres_inverse_est_signale() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let plugin = PluginTest::nouveau(CapacitesRetourArriere::CommandesInverses);
        let (mut session, writes) = {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let transport = Wire {
                writes: Arc::clone(&writes),
                replies: VecDeque::new(),
                fail_line: None,
                refuse_line: Some("end".to_owned()),
                split_page: false,
            };
            (
                SessionCliSupervisee::nouvelle(
                    Box::new(transport),
                    ReglesSessionCli::par_defaut("#"),
                ),
                writes,
            )
        };
        let err = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ErreurConnexion::EquipementDesynchronise { .. }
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
        assert!(!session.est_utilisable());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t04_erreur_lecture_et_debug_masquent_les_secrets_sans_panique_unicode() {
        let unicode = std::panic::catch_unwind(|| masquer_ligne("İİ password éhunter", &[]));
        assert!(unicode.is_ok());
        assert_eq!(
            masquer_ligne("password=hunter2 token abc", &[]),
            "password ***"
        );
        let ctx = contexte();
        let plugin = PluginTest {
            erreur_lecture: true,
            ..PluginTest::nouveau(CapacitesRetourArriere::Aucun)
        };
        let (mut session, _) = session(None);
        let err = lire_config_isole(&plugin, &mut session, &ctx).unwrap_err();
        assert!(!format!("{err:?}").contains("hunter2"));
        let plan = PlanCli {
            entrer: Vec::new(),
            commandes: vec!["set credential=hunter2".to_owned()],
            valider: Vec::new(),
            sortir: Vec::new(),
        };
        assert!(
            !format!(
                "{:?}",
                RapportApplicationCli {
                    plan: plan.clone(),
                    parties: 1
                }
            )
            .contains("hunter2")
        );
        assert_eq!(
            plan.affichage_masque(&["credential".to_owned()]).commandes,
            vec!["set credential ***"]
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t05_panique_capacites_rend_la_session_inutilisable() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let plugin = PluginTest {
            panique_capacites: true,
            ..PluginTest::nouveau(CapacitesRetourArriere::Aucun)
        };
        let (mut session, _) = session(None);
        let err = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ErreurConnexion::ErreurPluginCli { .. }));
        assert!(!session.est_utilisable());
        let read = lire_config_isole(&plugin, &mut session, &ctx);
        assert!(matches!(read, Err(ErreurConnexion::SessionFermee)));
    }

    // exigence: BRIEF-TEST-7, BRIEF-PROD-4
    #[test]
    fn t06_invite_complete_et_pagination_fragmentee() {
        assert!(!invite_en_fin(b"output\n#\n", "#"));
        assert!(invite_en_fin(b"prefix#", "#"));
        assert!(invite_en_fin(b"sw1#", "#"));
        assert!(invite_en_fin(b"r1(config)#", "#"));
        assert!(invite_en_fin(b"output\n#", "#"));
        let mut queue = b"text--Mo".to_vec();
        ajouter_queue(&mut queue, b"re--still", 32);
        assert!(contient_marqueur(&queue, "--More--"));
        retirer_marqueur(&mut queue, "--More--");
        assert!(!contient_marqueur(&queue, "--More--"));
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: None,
            refuse_line: None,
            split_page: true,
        };
        let rules = ReglesSessionCli {
            pagination: Some("--More--".to_owned()),
            reponse_pagination: " ".to_owned(),
            ..ReglesSessionCli::par_defaut("#")
        };
        let mut supervised = SessionCliSupervisee::nouvelle(Box::new(transport), rules);
        let output = supervised.envoyer_ligne("show").unwrap();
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
        assert!(session.est_utilisable());
        let (session_vide, _) = {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let transport = Wire {
                writes: Arc::clone(&writes),
                replies: VecDeque::new(),
                fail_line: None,
                refuse_line: None,
                split_page: false,
            };
            let rules = ReglesSessionCli {
                pagination: Some(String::new()),
                ..ReglesSessionCli::par_defaut("#")
            };
            (
                SessionCliSupervisee::nouvelle(Box::new(transport), rules),
                writes,
            )
        };
        assert!(!session_vide.est_utilisable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t07_echec_apres_envoi_validation_textuelle_est_incertain() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let mut plugin = PluginTest::nouveau(CapacitesRetourArriere::CommandesInverses);
        plugin.valider = vec!["commit".to_owned()];
        plugin.mode = ModeAppliquer::Reussit;
        let (mut session, writes) = session(Some("end"));
        let err = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ErreurConnexion::EquipementDesynchronise { .. }
        ));
        assert_eq!(
            err.effet_ecriture(),
            crate::erreurs::EffetEcriture::Incertain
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
        assert!(!session.est_utilisable());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t08_masque_password_egal_et_motifs_repetes() {
        assert_eq!(
            masquer_ligne("password=hunter2 second TOKEN=secret-value", &[]),
            "password ***"
        );
        assert_eq!(
            masquer_ligne("credential=a next credential=b", &["credential".to_owned()]),
            "credential ***"
        );
        assert_eq!(
            masquer_ligne("passwordless password x password y", &[]),
            "passwordless password ***"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t09_panique_nom_et_calcul_retourne_erreur_typee() {
        struct PluginNomPanique;
        impl PluginCli for PluginNomPanique {
            fn nom(&self) -> &str {
                panic!("nom secret")
            }
            fn modules_yang(&self) -> &[ModuleYang] {
                &[]
            }
            fn lire_config(
                &self,
                _session: &mut dyn SessionCli,
                _contexte: &Arc<ContexteYang>,
            ) -> Result<ArbreDonnees, ErreurConnexion> {
                unreachable!()
            }
            fn calculer_commandes(
                &self,
                _diff: &Difference,
            ) -> Result<Vec<String>, ErreurConnexion> {
                unreachable!()
            }
            fn appliquer(
                &self,
                _session: &mut dyn SessionCli,
                _commandes: &[String],
            ) -> Result<(), ErreurConnexion> {
                unreachable!()
            }
            fn capacites(&self) -> CapacitesPluginCli {
                unreachable!()
            }
        }
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let (mut session, _) = session(None);
        let err = appliquer_avec_retour(&PluginNomPanique, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ErreurConnexion::ErreurPluginCli { .. }));
        assert!(!format!("{err:?}").contains("secret"));
        assert!(!session.est_utilisable());
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn t10_parcours_plan_a_la_limite_du_contrat() {
        let lignes = (0..10_000)
            .map(|indice| format!("set value {indice}"))
            .collect::<Vec<_>>();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: None,
            refuse_line: None,
            split_page: false,
        };
        let mut session =
            SessionCliSupervisee::nouvelle(Box::new(transport), ReglesSessionCli::par_defaut("#"));
        session
            .imposer_plan(PlanCli {
                entrer: Vec::new(),
                commandes: lignes.clone(),
                valider: Vec::new(),
                sortir: Vec::new(),
            })
            .unwrap();
        let debut = Instant::now();
        for ligne in &lignes {
            session.envoyer_ligne(ligne).unwrap();
        }
        eprintln!("10 000 lignes supervisées: {:?}", debut.elapsed());
        assert_eq!(writes.lock().unwrap().len(), 10_000);
        assert_eq!(session.curseur_plan, 10_000);
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t11_journal_precedent_ne_compte_pas_comme_ecriture_courante() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let plugin = PluginTest::nouveau(CapacitesRetourArriere::Aucun);
        let (mut session, _) = session(Some("begin"));
        session.journal.push("show running".to_owned());
        let err = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(!matches!(
            err,
            ErreurConnexion::EquipementDesynchronise { .. }
        ));
        assert_eq!(session.journal(), &["show running"]);
        assert!(!session.est_utilisable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t12_commit_envoye_par_validation_native_sans_ligne_capacite_est_incertain() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let mut plugin = PluginTest::nouveau(CapacitesRetourArriere::CommitNatif);
        plugin.commit_validation_echoue = true;
        let (mut session, writes) = session(None);
        let err = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(
            err,
            ErreurConnexion::EquipementDesynchronise { .. }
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
        assert!(!session.est_utilisable());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t13_panique_calculer_commandes_inutilise_la_session() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let plugin = PluginTest {
            panique_calcul: true,
            ..PluginTest::nouveau(CapacitesRetourArriere::Aucun)
        };
        let (mut session, writes) = session(None);
        let err = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ErreurConnexion::ErreurPluginCli { .. }));
        assert!(writes.lock().unwrap().is_empty());
        assert!(!session.est_utilisable());
        assert!(session.envoyer_ligne("set host later").is_err());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t14_erreur_calculer_commandes_est_masquee_et_bornee() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let plugin = PluginTest {
            erreur_calcul: true,
            ..PluginTest::nouveau(CapacitesRetourArriere::Aucun)
        };
        let err =
            construire_plan_cli(&plugin, &diff, &ReglesSessionCli::par_defaut("#")).unwrap_err();
        let message = match err {
            ErreurConnexion::ErreurPluginCli { message, .. } => message,
            autre => panic!("erreur inattendue: {autre:?}"),
        };
        assert!(message.len() <= 512);
        assert!(!message.contains(&"x".repeat(64)));
        assert_eq!(message, "credential ***");
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-6
    #[test]
    fn t15_application_supervisee_reconnait_les_invites_hash_entieres() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let plugin = PluginTest::nouveau(CapacitesRetourArriere::Aucun);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wire = WirePrompts {
            writes: Arc::clone(&writes),
            prompts: VecDeque::from([
                "sw1#".to_owned(),
                "r1(config)#".to_owned(),
                "r1(config)#".to_owned(),
            ]),
            replies: VecDeque::new(),
            refuse_line: None,
        };
        let mut session =
            SessionCliSupervisee::nouvelle(Box::new(wire), ReglesSessionCli::par_defaut("#"));

        let rapport = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap();

        assert_eq!(rapport.parties, 3);
        assert_eq!(
            writes.lock().unwrap().as_slice(),
            ["begin", "set host edge", "end"]
        );
        assert!(session.est_utilisable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t16_erreur_equipement_avant_invite_reste_un_refus() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wire = WirePrompts {
            writes,
            prompts: VecDeque::from(["sw1#".to_owned()]),
            replies: VecDeque::new(),
            refuse_line: Some("set host edge".to_owned()),
        };
        let mut session =
            SessionCliSupervisee::nouvelle(Box::new(wire), ReglesSessionCli::par_defaut("#"));
        session
            .imposer_plan(PlanCli {
                entrer: Vec::new(),
                commandes: vec!["set host edge".to_owned()],
                valider: Vec::new(),
                sortir: Vec::new(),
            })
            .unwrap();

        let erreur = session.envoyer_ligne("set host edge").unwrap_err();

        assert!(matches!(
            erreur,
            ErreurConnexion::CommandeCliRefusee { ref reponse, .. }
                if reponse.contains("% Invalid input")
        ));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t17_erreur_ordinaire_de_plan_garde_la_session_utilisable() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let plugin = PluginTest {
            erreur_calcul: true,
            ..PluginTest::nouveau(CapacitesRetourArriere::Aucun)
        };
        let (mut session, writes) = session(None);

        let erreur = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert_eq!(
            erreur.effet_ecriture(),
            crate::erreurs::EffetEcriture::Inchange
        );
        assert!(session.est_utilisable());
        assert!(writes.lock().unwrap().is_empty());
        assert!(lire_config_isole(&plugin, &mut session, &ctx).is_ok());
        assert_eq!(writes.lock().unwrap().as_slice(), ["show"]);
    }

    // exigence: BRIEF-PROD-4, BRIEF-SIG-1
    #[test]
    fn t18_validation_native_envoie_commit_sans_decaler_la_sortie() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let mut plugin = PluginTest::nouveau(CapacitesRetourArriere::CommitNatif);
        plugin.commit_validation_reussit = true;
        let (mut session, writes) = session(None);

        let rapport = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap();

        assert_eq!(rapport.parties, 4);
        assert_eq!(
            writes.lock().unwrap().as_slice(),
            ["begin", "set host edge", "commit", "end"]
        );
        assert!(session.est_utilisable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t19_envoyer_ligne_est_refuse_apres_un_rollback_reussi() {
        let ctx = contexte();
        let diff = difference_non_vide(&ctx);
        let mut plugin = PluginTest::nouveau(CapacitesRetourArriere::CommandesInverses);
        plugin.mode = ModeAppliquer::EchecApresEnvoi;
        let (mut session, writes) = session(None);

        let erreur = appliquer_avec_retour(&plugin, &mut session, &diff, "sw1").unwrap_err();

        assert!(matches!(
            erreur,
            ErreurConnexion::ApplicationCliAnnulee { .. }
        ));
        assert!(writes.lock().unwrap().contains(&"undo host".to_owned()));
        assert!(matches!(
            session.envoyer_ligne("set host later"),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t20_journal_hors_plan_reste_borne() {
        let (mut session, _) = session(None);
        for indice in 0..(JOURNAL_HORS_PLAN_MAX + 1) {
            session.envoyer_ligne(&format!("ligne {indice}")).unwrap();
        }
        assert_eq!(session.journal().len(), JOURNAL_HORS_PLAN_CIBLE + 1);
        assert_eq!(session.journal()[0], "ligne 10000");
    }
}
