//! Analyse des lignes de la CLI interactive et complétion depuis YANG (contrat de WP402, J4).
//!
//! Style **C** seul (`NSO-CLI-STYLE-01`, proche de Cisco XR) : on tape les noms des nœuds YANG séparés
//! par des espaces ; une liste est suivie de ses clés ; une feuille de sa valeur. Le style J n'est pas
//! dans J4. Les fonctions sont **pures** (aucun cœur, aucun réseau) : [`analyser_ligne`] et
//! [`completer`] se testent et se fuzzent seules. Corps : WP418.
//!
//! # Grammaire (proposée, à valider)
//!
//! | Mode | Ligne | Sens |
//! |---|---|---|
//! | opérationnel | `show configuration [<chemin>] [\| include <t> \| exclude <t> \| count \| nomore]` | affiche `running` |
//! | opérationnel | `show configuration commit changes` | différences entre `candidate` et `running` |
//! | opérationnel | `show history [<n>]` | derniers commits |
//! | opérationnel | `configure` | passe en mode configuration |
//! | configuration | `<chemin> <valeur>` | écrit une feuille ou crée une entrée (dans `candidate`) |
//! | configuration | `no <chemin>` | supprime |
//! | configuration | `show [<chemin>]` | affiche `candidate` |
//! | configuration | `validate` | valide `candidate` |
//! | configuration | `commit [confirmed [<secondes>]] [comment <t>] [label <t>] [dry-run]` | publie |
//! | configuration | `abort` | abandonne les changements (`discard-changes`) |
//! | configuration | `rollback configuration <n>` | prépare un retour à la version `n` |
//! | configuration | `top`, `up`, `exit`, `end` | navigation et sortie du mode |
//! | les deux | `?`, `help`, `exit`, `quit` | aide, sortie |
//!
//! ```no_run
//! use nos_north::cli_interactive::analyse::{analyser_ligne, ContexteCli};
//!
//! # fn exemple(schema: &nos_yang::contexte::ContexteYang) {
//! let contexte = ContexteCli::nouveau();
//! let commande = analyser_ligne("show configuration", &contexte, schema, &|_| None);
//! println!("{commande:?}");
//! # }
//! ```

use std::sync::Arc;

use nos_store::moteur::{IdEquipement, NumeroCommit};
use nos_yang::contexte::ContexteYang;
use thiserror::Error;

use crate::tls::CibleNord;

/// Mode de la session.
///
/// ```
/// use nos_north::cli_interactive::analyse::ModeCli;
///
/// assert_ne!(ModeCli::Operationnel, ModeCli::Configuration);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeCli {
    /// Mode opérationnel (invite `nos# `).
    Operationnel,
    /// Mode configuration (invite `nos(config)# `), sur `candidate`.
    Configuration,
}

/// Où l'on en est dans la session : mode et position dans l'arbre.
///
/// ```
/// use nos_north::cli_interactive::analyse::{ContexteCli, ModeCli};
///
/// assert_eq!(ContexteCli::nouveau().mode, ModeCli::Operationnel);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContexteCli {
    /// Mode courant.
    pub mode: ModeCli,
    /// Position courante (`None` : racine). Change avec les entrées de liste et les conteneurs.
    pub position: Option<CibleNord>,
}

impl ContexteCli {
    /// Session neuve : mode opérationnel, à la racine. Fonction écrite.
    ///
    /// ```
    /// use nos_north::cli_interactive::analyse::ContexteCli;
    ///
    /// assert!(ContexteCli::nouveau().position.is_none());
    /// ```
    pub fn nouveau() -> ContexteCli {
        ContexteCli {
            mode: ModeCli::Operationnel,
            position: None,
        }
    }
}

/// Filtre de sortie après un `|`.
///
/// ```
/// use nos_north::cli_interactive::analyse::FiltreSortie;
///
/// assert_eq!(FiltreSortie::Compter, FiltreSortie::Compter);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FiltreSortie {
    /// `include <texte>` : garde les lignes qui contiennent le texte.
    Inclure(String),
    /// `exclude <texte>` : retire ces lignes.
    Exclure(String),
    /// `count` : nombre de lignes.
    Compter,
    /// `nomore` : pas de pagination.
    SansPagination,
}

/// Ce que `show` affiche.
///
/// ```
/// use nos_north::cli_interactive::analyse::SourceShow;
///
/// assert_ne!(SourceShow::Running, SourceShow::Differences);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceShow {
    /// `running`.
    Running,
    /// `candidate` (en mode configuration).
    Candidate,
    /// Différences entre `candidate` et `running`.
    Differences,
    /// Historique des commits.
    Historique,
}

/// Une commande de la CLI interactive, analysée.
///
/// ```
/// use nos_north::cli_interactive::analyse::CommandeCli;
///
/// assert_eq!(CommandeCli::Vide, CommandeCli::Vide);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandeCli {
    /// Ligne vide : rien.
    Vide,
    /// `show ...`.
    Show {
        /// Ce qui est affiché.
        source: SourceShow,
        /// Sous-arbre ; `None` : celui de la position courante.
        cible: Option<CibleNord>,
        /// Nombre d'entrées demandé (historique).
        limite: Option<usize>,
        /// Filtres `|`.
        filtres: Vec<FiltreSortie>,
    },
    /// `configure` : entre en mode configuration.
    Configurer,
    /// `<chemin> [<valeur>]` en mode configuration.
    Definir {
        /// Nœud écrit.
        cible: CibleNord,
        /// Valeur d'une feuille ; `None` pour un conteneur ou une entrée de liste.
        valeur: Option<String>,
    },
    /// `no <chemin>`.
    Supprimer {
        /// Nœud supprimé.
        cible: CibleNord,
    },
    /// `validate`.
    Valider,
    /// `commit ...`.
    Commit {
        /// `confirmed [<secondes>]`.
        confirme: Option<u32>,
        /// `comment <texte>`.
        commentaire: Option<String>,
        /// `label <texte>`.
        etiquette: Option<String>,
        /// `dry-run`.
        sans_effet: bool,
    },
    /// `abort`.
    Abandonner,
    /// `rollback configuration <n>`.
    Retour(NumeroCommit),
    /// `top`.
    Racine,
    /// `up`.
    Monter,
    /// `exit` / `end` : quitte le mode, ou la session au mode opérationnel.
    Sortir,
    /// `?` ou `help`.
    Aide,
}

/// Erreur d'analyse d'une ligne : où, quoi, et ce qui était attendu (pour afficher `^`).
///
/// ```
/// use nos_north::cli_interactive::analyse::ErreurAnalyse;
///
/// let e = ErreurAnalyse { position: 3, message: "commande inconnue".to_owned(), attendus: vec!["show".to_owned()] };
/// assert!(e.to_string().contains("position 3"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} (position {position})")]
pub struct ErreurAnalyse {
    /// Décalage en octets du mot fautif dans la ligne.
    pub position: usize,
    /// Ce qui ne va pas, sans recopier une valeur.
    pub message: String,
    /// Mots permis à cet endroit, triés.
    pub attendus: Vec<String>,
}

/// Analyse une ligne. Fonction pure, sans panique sur une entrée quelconque. Les mots sont comparés
/// par préfixe non ambigu (comme une CLI de style C) ; une ambiguïté est une erreur qui liste les mots
/// possibles. Le chemin est résolu en deux temps (serveur, puis `schema_equipement` après
/// `devices device <id> config`). Corps : WP418.
///
/// # Erreurs
///
/// [`ErreurAnalyse`].
///
/// ```no_run
/// use nos_north::cli_interactive::analyse::{analyser_ligne, CommandeCli, ContexteCli};
///
/// # fn exemple(schema: &nos_yang::contexte::ContexteYang) {
/// let c = analyser_ligne("", &ContexteCli::nouveau(), schema, &|_| None);
/// assert_eq!(c, Ok(CommandeCli::Vide));
/// # }
/// ```
pub fn analyser_ligne(
    _ligne: &str,
    _contexte: &ContexteCli,
    _schema_serveur: &ContexteYang,
    _schema_equipement: &dyn Fn(&IdEquipement) -> Option<Arc<ContexteYang>>,
) -> Result<CommandeCli, ErreurAnalyse> {
    unimplemented!("WP418")
}

/// Genre d'une proposition de complétion.
///
/// ```
/// use nos_north::cli_interactive::analyse::GenreProposition;
///
/// assert_ne!(GenreProposition::Commande, GenreProposition::Noeud);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenreProposition {
    /// Commande de la CLI.
    Commande,
    /// Nœud YANG.
    Noeud,
    /// Valeur possible (énumération, booléen, `leafref`).
    Valeur,
}

/// Une proposition de complétion.
///
/// ```
/// use nos_north::cli_interactive::analyse::{GenreProposition, Proposition};
///
/// let p = Proposition { texte: "interface".to_owned(), aide: None, genre: GenreProposition::Noeud };
/// assert_eq!(p.texte, "interface");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposition {
    /// Mot proposé.
    pub texte: String,
    /// Courte description (`description` YANG, première phrase).
    pub aide: Option<String>,
    /// Genre.
    pub genre: GenreProposition,
}

/// Propose les mots possibles à la fin de `ligne_avant_curseur` (touche tabulation ou `?`), triés,
/// sans doublon. Depuis YANG : enfants du nœud courant, valeurs d'une énumération. Fonction pure.
/// Corps : WP418.
///
/// ```no_run
/// use nos_north::cli_interactive::analyse::{completer, ContexteCli};
///
/// # fn exemple(schema: &nos_yang::contexte::ContexteYang) {
/// let propositions = completer("show conf", &ContexteCli::nouveau(), schema, &|_| None);
/// println!("{}", propositions.len());
/// # }
/// ```
pub fn completer(
    _ligne_avant_curseur: &str,
    _contexte: &ContexteCli,
    _schema_serveur: &ContexteYang,
    _schema_equipement: &dyn Fn(&IdEquipement) -> Option<Arc<ContexteYang>>,
) -> Vec<Proposition> {
    unimplemented!("WP418")
}
