//! Règles de sécurité qui bloquent un plan dangereux (J7 ; contrat WP701 §4, corps WP717).
//!
//! Les règles sont **déclaratives** (motifs de chemins et conditions, jamais de code) et sont
//! évaluées sur le **plan réel** ([`PlanTransaction`] : les `Plan` de chaque équipement), jamais
//! sur la demande de l'utilisateur (`BRIEF-SIG-1`, `BRIEF-PRUD-2`, `BRIEF-PRUD-3`).
//!
//! # Lignes du plan
//!
//! Les lignes d'un équipement sont `plan.difference.changements()`, dans l'ordre, numérotées à
//! partir de 0. Une ligne qui crée ou supprime un sous-arbre couvre **tout** ce sous-arbre.
//!
//! # Motifs
//!
//! Forme texte d'un `CheminDonnees` (`/module:noeud/liste[cle='v']/feuille`), avec `*` (une étape
//! ou une valeur de clé quelconque), `**` (zéro ou plusieurs étapes) et `$variable` (valeur de clé
//! liée par le contexte, par exemple `$management`). Le module d'une étape est facultatif.
//!
//! # Évaluation
//!
//! Pure : aucune entrée-sortie, aucune horloge, aucun hasard. Un verdict par règle, dans l'ordre
//! du jeu ; issue globale = la plus grave. Ajouter une règle ne transforme jamais un `Bloque` en
//! `Autorise`. Les explications citent des chemins, **jamais une valeur**.
//!
//! ```
//! use nos_txn::regles::{issue_globale, Issue, VerdictRegle};
//!
//! let v = |issue| VerdictRegle { regle: "r".to_owned(), issue, violations: vec![], derogation: None };
//! assert_eq!(issue_globale(&[v(Issue::Autorise), v(Issue::Bloque), v(Issue::Avertit)]), Issue::Bloque);
//! assert_eq!(issue_globale(&[]), Issue::Autorise);
//! ```

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use nos_data::arbre::ArbreDonnees;
use nos_store::audit::{EvenementAudit, IdentiteActeur};
use nos_store::moteur::{Horodatage, IdEquipement};

use crate::erreurs::ErreurRegle;
use crate::plan::EmpreintePlan;
use crate::transaction::PlanTransaction;

/// Droit NACM demandé par défaut pour déroger à une règle.
pub const DROIT_DEROGATION: &str = "nos:derogation";

/// Nombre maximal de règles dans un jeu.
pub const REGLES_MAX: usize = 1000;

/// Nombre maximal d'étapes d'un motif.
pub const ETAPES_MOTIF_MAX: usize = 64;

/// Taille maximale du texte d'un motif (octets).
pub const TEXTE_MOTIF_MAX: usize = 4096;

/// Taille maximale d'une justification de dérogation (octets).
pub const JUSTIFICATION_MAX: usize = 4096;

/// Variable liée à l'interface de management de chaque équipement.
pub const VARIABLE_MANAGEMENT: &str = "management";

/// Contrôle des droits (NACM). Implémenté par le serveur au-dessus du moteur NACM de `nos-north`
/// (WP710) ; `nos-txn` ne dépend pas de `nos-north`.
pub trait ControleDroits: Send + Sync {
    /// `true` si `acteur` a le droit nommé `droit` (par exemple [`DROIT_DEROGATION`]).
    fn autorise(&self, acteur: &IdentiteActeur, droit: &str) -> bool;
}

/// Motif de chemin compilé.
///
/// ```no_run
/// use nos_txn::regles::MotifChemin;
/// # fn exemple() -> Result<(), nos_txn::erreurs::ErreurRegle> {
/// let m = MotifChemin::analyser("/*:interfaces/interface[name=$management]/**")?;
/// assert_eq!(m.texte(), "/*:interfaces/interface[name=$management]/**");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotifChemin {
    texte: String,
}

impl MotifChemin {
    /// Analyse un motif.
    ///
    /// # Erreurs
    ///
    /// [`ErreurRegle::ExpressionInvalide`] (`regle` vide : c'est l'appelant qui la remplit) :
    /// texte vide, non absolu, plus de [`ETAPES_MOTIF_MAX`] étapes ou de [`TEXTE_MOTIF_MAX`]
    /// octets, prédicat mal fermé, variable sans nom.
    pub fn analyser(_texte: &str) -> Result<MotifChemin, ErreurRegle> {
        unimplemented!("WP717")
    }

    /// Texte d'origine.
    pub fn texte(&self) -> &str {
        &self.texte
    }

    /// `true` si `chemin` (forme texte d'un `CheminDonnees`) correspond, avec `variables`.
    pub fn correspond(&self, _chemin: &str, _variables: &BTreeMap<String, Vec<String>>) -> bool {
        unimplemented!("WP717")
    }
}

/// Genre d'une ligne du plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GenreOperation {
    /// Création d'un nœud ou d'un sous-arbre.
    Creation,
    /// Changement de valeur ou déplacement.
    Modification,
    /// Suppression d'un nœud ou d'un sous-arbre.
    Suppression,
}

/// Condition d'une règle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionRegle {
    /// Une ligne touche un nœud qui correspond au motif, avec une de ces opérations.
    Toucher {
        /// Nœuds protégés.
        motif: MotifChemin,
        /// Opérations interdites.
        operations: Vec<GenreOperation>,
    },
    /// Une ligne donne à une feuille qui correspond au motif l'une de ces valeurs (texte canonique).
    ValeurInterdite {
        /// Feuilles visées.
        motif: MotifChemin,
        /// Valeurs interdites.
        valeurs: Vec<String>,
    },
    /// Nœuds supprimés / nœuds de la config de base d'un équipement > `pourcentage_max`.
    SuppressionMassive {
        /// Seuil (1 à 100).
        pourcentage_max: u8,
    },
    /// Plus de `equipements_max` équipements touchés en commit direct (sans vagues).
    FlotteSansVagues {
        /// Seuil.
        equipements_max: usize,
    },
}

/// Gravité d'une règle violée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Gravite {
    /// Avertissement : le plan passe.
    Avertit,
    /// Blocage : rien n'est envoyé, sauf dérogation.
    Bloque,
}

/// Une règle compilée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegleSecurite {
    /// Nom unique (`[a-z0-9-]`, 1 à 64).
    pub nom: String,
    /// Description pour l'opérateur.
    pub description: String,
    /// Gravité.
    pub gravite: Gravite,
    /// Condition.
    pub condition: ConditionRegle,
    /// Droit qui exempte l'acteur de cette règle (par exemple pour l'AAA).
    pub droit_exemption: Option<String>,
    /// Droit demandé pour déroger.
    pub droit_derogation: String,
}

impl RegleSecurite {
    /// Évalue la règle sur le plan réel. Pure.
    ///
    /// # Erreurs
    ///
    /// `ExpressionInvalide`, `ContexteAbsent`.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_txn::regles::RegleSecurite, p: &nos_txn::transaction::PlanTransaction, c: &nos_txn::regles::ContexteRegle<'_>) -> Result<(), nos_txn::erreurs::ErreurRegle> {
    /// let v = r.evaluer(p, c)?;
    /// println!("{} : {:?}", v.regle, v.issue);
    /// # Ok(()) }
    /// ```
    pub fn evaluer(
        &self,
        _plan: &PlanTransaction,
        _contexte: &ContexteRegle<'_>,
    ) -> Result<VerdictRegle, ErreurRegle> {
        unimplemented!("WP717")
    }
}

/// Définition textuelle d'une règle (produite par le lecteur `nos-server` du schéma YAML version
/// 1). `nos-txn` ne dépend pas de `serde` et ne parse pas le fichier lui-même.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionRegle {
    /// Nom.
    pub nom: String,
    /// Description.
    pub description: String,
    /// Gravité.
    pub gravite: Gravite,
    /// Genre de condition : `toucher`, `valeur-interdite`, `suppression-massive`,
    /// `flotte-sans-vagues`.
    pub genre: String,
    /// Motif (texte), pour `toucher` et `valeur-interdite`.
    pub motif: Option<String>,
    /// Opérations (`creation`, `modification`, `suppression`) pour `toucher`.
    pub operations: Vec<String>,
    /// Valeurs pour `valeur-interdite`.
    pub valeurs: Vec<String>,
    /// Seuil pour `suppression-massive` (pourcentage) et `flotte-sans-vagues` (équipements).
    pub seuil: Option<u64>,
    /// Droit d'exemption.
    pub droit_exemption: Option<String>,
    /// Droit de dérogation (`None` : [`DROIT_DEROGATION`]).
    pub droit_derogation: Option<String>,
}

/// Mode de déploiement du plan évalué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeDeploiement {
    /// Commit direct sur tous les équipements.
    CommitDirect,
    /// Déploiement par vagues.
    Vagues,
}

/// Contexte d'un équipement pour les règles.
#[derive(Clone, Default)]
pub struct ContexteEquipement {
    /// Famille (`sros`, `junos`, `eos`…), pour choisir les motifs par marque.
    pub famille: String,
    /// Nombre de nœuds de la config de base.
    pub taille_base: usize,
    /// Interfaces de management déclarées (valeurs de `$management`).
    pub interfaces_management: Vec<String>,
    /// Adresse de contact de l'équipement (déduction de `$management`).
    pub adresse_contact: Option<IpAddr>,
    /// Config de base (déduction de `$management`).
    pub config_base: Option<ArbreDonnees>,
    /// Autres variables (par exemple `$orchestrateur`).
    pub variables: BTreeMap<String, Vec<String>>,
}

impl std::fmt::Debug for ContexteEquipement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContexteEquipement")
            .field("famille_presente", &!self.famille.is_empty())
            .field("taille_base", &self.taille_base)
            .field(
                "nombre_interfaces_management",
                &self.interfaces_management.len(),
            )
            .field("adresse_contact_presente", &self.adresse_contact.is_some())
            .field("config_base_presente", &self.config_base.is_some())
            .field("nombre_variables", &self.variables.len())
            .finish()
    }
}

/// Contexte d'évaluation.
pub struct ContexteRegle<'a> {
    /// Acteur (exemptions).
    pub acteur: Option<&'a IdentiteActeur>,
    /// Droits (exemptions, dérogations).
    pub droits: Option<&'a dyn ControleDroits>,
    /// Mode de déploiement.
    pub mode: ModeDeploiement,
    /// Contexte par équipement ; chaque équipement du plan doit y être.
    pub equipements: BTreeMap<IdEquipement, ContexteEquipement>,
}

impl std::fmt::Debug for ContexteRegle<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContexteRegle")
            .field("acteur", &self.acteur)
            .field("mode", &self.mode)
            .field("equipements", &self.equipements.len())
            .finish_non_exhaustive()
    }
}

/// Issue d'un verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Issue {
    /// Rien à redire.
    Autorise,
    /// Le plan passe avec un avertissement (ou un blocage dérogé).
    Avertit,
    /// Rien n'est envoyé.
    Bloque,
}

/// Une violation : où, jamais quelle valeur.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    /// Équipement (`None` pour une règle de flotte).
    pub equipement: Option<IdEquipement>,
    /// Indice de la ligne du plan de l'équipement.
    pub indice_ligne: Option<usize>,
    /// Chemin touché (texte).
    pub chemin: Option<String>,
    /// Explication (sans valeur).
    pub explication: String,
}

/// Verdict d'une règle. Violations triées (équipement, indice, chemin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRegle {
    /// Règle.
    pub regle: String,
    /// Issue.
    pub issue: Issue,
    /// Violations.
    pub violations: Vec<Violation>,
    /// Dérogation retenue (alors `issue` vaut `Avertit`).
    pub derogation: Option<Derogation>,
}

/// La plus grave des issues ; `Autorise` pour une liste vide.
///
/// ```
/// use nos_txn::regles::{issue_globale, Issue};
/// assert_eq!(issue_globale(&[]), Issue::Autorise);
/// ```
pub fn issue_globale(verdicts: &[VerdictRegle]) -> Issue {
    verdicts
        .iter()
        .map(|v| v.issue)
        .max()
        .unwrap_or(Issue::Autorise)
}

/// Noms des règles dont l'issue est `Bloque`, dans l'ordre.
///
/// ```
/// assert!(nos_txn::regles::regles_bloquantes(&[]).is_empty());
/// ```
pub fn regles_bloquantes(verdicts: &[VerdictRegle]) -> Vec<String> {
    verdicts
        .iter()
        .filter(|v| v.issue == Issue::Bloque)
        .map(|v| v.regle.clone())
        .collect()
}

/// Dérogation à une règle, liée au plan exact.
#[derive(Clone, PartialEq, Eq)]
pub struct Derogation {
    /// Règle visée.
    pub regle: String,
    /// Qui déroge.
    pub acteur: IdentiteActeur,
    /// Auteur du plan, distinct de `acteur` ; les deux identités sont auditées.
    pub auteur_plan: IdentiteActeur,
    /// Pourquoi.
    pub justification: String,
    /// Empreinte du plan visé (`PlanTransaction::empreinte`).
    pub empreinte_plan: EmpreintePlan,
    /// Quand.
    pub horodatage: Horodatage,
}

impl std::fmt::Debug for Derogation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Derogation")
            .field("regle", &self.regle)
            .field("acteur", &"[EXPURGE]")
            .field("auteur_plan", &"[EXPURGE]")
            .field("justification", &"[EXPURGEE]")
            .field("empreinte_plan", &self.empreinte_plan)
            .finish()
    }
}

impl Derogation {
    /// Construit une dérogation après contrôle de la justification (non vide sans espaces, au plus
    /// [`JUSTIFICATION_MAX`] octets, aucun caractère de contrôle sauf `\n`) et vérification que
    /// l'acteur diffère de l'auteur du plan.
    ///
    /// # Erreurs
    ///
    /// `JustificationAbsente`.
    pub fn nouvelle(
        _regle: &str,
        _acteur: IdentiteActeur,
        _auteur_plan: IdentiteActeur,
        _justification: &str,
        _empreinte_plan: EmpreintePlan,
        _horodatage: Horodatage,
    ) -> Result<Derogation, ErreurRegle> {
        unimplemented!("WP717")
    }

    /// Événement d'audit de genre `Derogation` (justification masquée).
    pub fn evenement_audit(&self) -> EvenementAudit {
        unimplemented!("WP717")
    }
}

/// Jeu de règles compilé (valeur immuable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JeuRegles {
    /// Règles, dans l'ordre d'évaluation.
    pub regles: Vec<RegleSecurite>,
    /// Motifs de déduction de `$management` (avec une variable `$interface`).
    pub motifs_adresse_management: Vec<MotifChemin>,
}

impl JeuRegles {
    /// Jeu vide.
    pub fn vide() -> JeuRegles {
        JeuRegles {
            regles: Vec::new(),
            motifs_adresse_management: Vec::new(),
        }
    }

    /// Règles fournies d'office : `management-intouchable`, `route-management`, `aaa-protege`,
    /// `suppression-massive` (30 %), `flotte-sans-vagues` (50 équipements), avec les motifs de
    /// Nokia SR OS, Juniper Junos et Arista EOS (modèles natifs) et OpenConfig.
    pub fn standard() -> JeuRegles {
        unimplemented!("WP717")
    }

    /// Compile des définitions : tout ou rien.
    ///
    /// # Erreurs
    ///
    /// `ExpressionInvalide`, `RegleDupliquee`, `TropDeRegles`.
    pub fn compiler(_definitions: Vec<DefinitionRegle>) -> Result<JeuRegles, ErreurRegle> {
        unimplemented!("WP717")
    }

    /// Un verdict par règle, dans l'ordre du jeu. Pure.
    ///
    /// # Erreurs
    ///
    /// `ExpressionInvalide`, `ContexteAbsent`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_txn::regles::JeuRegles, p: &nos_txn::transaction::PlanTransaction, c: &nos_txn::regles::ContexteRegle<'_>) -> Result<(), nos_txn::erreurs::ErreurRegle> {
    /// let verdicts = j.evaluer(p, c)?;
    /// if nos_txn::regles::issue_globale(&verdicts) == nos_txn::regles::Issue::Bloque { /* rien n'est envoyé */ }
    /// # Ok(()) }
    /// ```
    pub fn evaluer(
        &self,
        _plan: &PlanTransaction,
        _contexte: &ContexteRegle<'_>,
    ) -> Result<Vec<VerdictRegle>, ErreurRegle> {
        unimplemented!("WP717")
    }

    /// Comme [`JeuRegles::evaluer`], en retenant les dérogations valides (règle existante, même
    /// empreinte de plan, droit de dérogation de l'acteur) : un `Bloque` dérogé devient `Avertit`.
    ///
    /// # Erreurs
    ///
    /// Celles d'`evaluer`, `RegleInconnue`, `DerogationInvalide`, `DroitsInsuffisants`.
    pub fn evaluer_avec_derogations(
        &self,
        _plan: &PlanTransaction,
        _contexte: &ContexteRegle<'_>,
        _derogations: &[Derogation],
    ) -> Result<Vec<VerdictRegle>, ErreurRegle> {
        unimplemented!("WP717")
    }
}

/// Jeu actif, remplacé d'un coup ; un remplacement invalide garde l'ancien jeu.
#[derive(Debug)]
pub struct RegistreRegles {
    actif: RwLock<Arc<JeuRegles>>,
}

impl RegistreRegles {
    /// Registre avec ce jeu actif.
    pub fn nouveau(jeu: JeuRegles) -> RegistreRegles {
        RegistreRegles {
            actif: RwLock::new(Arc::new(jeu)),
        }
    }

    /// Le jeu actif (instantané).
    pub fn actif(&self) -> Arc<JeuRegles> {
        unimplemented!("WP717")
    }

    /// Compile puis remplace ; erreur : l'ancien jeu reste actif.
    ///
    /// # Erreurs
    ///
    /// Celles de [`JeuRegles::compiler`].
    pub fn remplacer(&self, _definitions: Vec<DefinitionRegle>) -> Result<(), ErreurRegle> {
        let _ = &self.actif;
        unimplemented!("WP717")
    }
}
