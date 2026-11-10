//! Édition de configuration au sens de `<edit-config>` (contrat de WP102).
//!
//! Une [`Edition`] est le contenu d'un `<config>` : un arbre de [`NoeudEdition`] portant des
//! opérations (RFC 6241 §7.2) et des attributs `insert` / `key` / `value` (RFC 7950 §7.7.9, §7.8.6).
//! C'est ce que le codec XML lit et écrit, ce que `Difference::en_edition` produit, et ce que
//! [`appliquer_edition`] applique à un [`ArbreDonnees`].
//!
//! # Forme canonique d'une édition
//!
//! Les types sont des **données simples à champs publics**. Pour que le codec, la différence et
//! l'application s'accordent, une édition est dite *canonique* si :
//!
//! - **E1** le `chemin` d'un nœud est son chemin absolu normalisé ; le chemin de chaque enfant est
//!   celui de son parent prolongé d'un pas ;
//! - **E2** un nœud de liste a pour premiers enfants ses feuilles clés, dans l'ordre de `key`, chacune
//!   avec `operation: None`, `insertion: None`, `valeur: Some(..)` et le même contenu que le prédicat
//!   du chemin ; les autres enfants suivent, dans l'ordre de l'édition ;
//! - **E3** `valeur` vaut `None` pour un conteneur et pour une liste ; pour une entrée de liste de
//!   feuilles, `Some(v)` avec `v` égale à la valeur du prédicat du chemin ; pour une feuille, `Some(v)`,
//!   sauf si l'opération portée par le nœud lui-même est `delete` ou `remove` : alors `None` est
//!   permis (`None` signifie « quelle que soit sa valeur ») ;
//! - **E4** les enfants d'un nœud ont des chemins deux à deux différents.
//!
//! `Edition::ajouter` et le décodeur XML produisent des éditions canoniques ; `appliquer_edition`
//! refuse les autres (`GenreIncompatible`, `PredicatInvalide`, `ElementDuplique`).
//!
//! # Règles de `appliquer_edition`
//!
//! Voir la documentation de la fonction.

use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, EmpreinteSchema};

use crate::arbre::{ArbreDonnees, Position};
use crate::chemin::CheminDonnees;
use crate::erreurs::ErreurDonnees;
use crate::valeur::Valeur;

/// Opération portée par un nœud (`nc:operation`, RFC 6241 §7.2).
///
/// ```
/// use nos_data::fusion::GenreOperation;
///
/// assert_eq!(GenreOperation::Fusion.nom_xml(), "merge");
/// assert_eq!(GenreOperation::depuis_xml("remove"), Some(GenreOperation::Retrait));
/// assert_eq!(GenreOperation::depuis_xml("none"), None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreOperation {
    /// `merge`.
    Fusion,
    /// `replace`.
    Remplacement,
    /// `create`.
    Creation,
    /// `delete`.
    Effacement,
    /// `remove`.
    Retrait,
}

impl GenreOperation {
    /// Valeur de l'attribut XML : `merge`, `replace`, `create`, `delete`, `remove`.
    ///
    /// ```
    /// use nos_data::fusion::GenreOperation;
    ///
    /// assert_eq!(GenreOperation::Effacement.nom_xml(), "delete");
    /// ```
    pub fn nom_xml(&self) -> &'static str {
        match self {
            GenreOperation::Fusion => "merge",
            GenreOperation::Remplacement => "replace",
            GenreOperation::Creation => "create",
            GenreOperation::Effacement => "delete",
            GenreOperation::Retrait => "remove",
        }
    }

    /// Lit la valeur de l'attribut XML (sensible à la casse) ; `None` si ce n'est pas l'une des cinq
    /// opérations (`none` n'est pas une opération de nœud).
    ///
    /// ```
    /// use nos_data::fusion::GenreOperation;
    ///
    /// assert_eq!(GenreOperation::depuis_xml("create"), Some(GenreOperation::Creation));
    /// assert_eq!(GenreOperation::depuis_xml("Merge"), None);
    /// ```
    pub fn depuis_xml(texte: &str) -> Option<GenreOperation> {
        match texte {
            "merge" => Some(GenreOperation::Fusion),
            "replace" => Some(GenreOperation::Remplacement),
            "create" => Some(GenreOperation::Creation),
            "delete" => Some(GenreOperation::Effacement),
            "remove" => Some(GenreOperation::Retrait),
            _ => None,
        }
    }
}

/// Opération par défaut d'un `<edit-config>` (`default-operation`, RFC 6241 §7.2).
///
/// ```
/// use nos_data::fusion::OperationParDefaut;
///
/// assert_eq!(OperationParDefaut::Aucune.nom_xml(), "none");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OperationParDefaut {
    /// `merge` (valeur par défaut du protocole).
    #[default]
    Fusion,
    /// `replace`.
    Remplacement,
    /// `none`.
    Aucune,
}

impl OperationParDefaut {
    /// Valeur du paramètre XML : `merge`, `replace`, `none`.
    ///
    /// ```
    /// use nos_data::fusion::OperationParDefaut;
    ///
    /// assert_eq!(OperationParDefaut::default().nom_xml(), "merge");
    /// ```
    pub fn nom_xml(&self) -> &'static str {
        match self {
            OperationParDefaut::Fusion => "merge",
            OperationParDefaut::Remplacement => "replace",
            OperationParDefaut::Aucune => "none",
        }
    }
}

/// Opération utilisée pour les suppressions envoyées à un équipement.
///
/// `Delete` (défaut) : un écart de l'équipement (nœud déjà absent) fait échouer l'envoi au lieu
/// d'être masqué. `Remove` : tolère l'absence.
///
/// ```
/// use nos_data::fusion::{GenreOperation, Suppression};
///
/// assert_eq!(Suppression::default(), Suppression::Delete);
/// assert_eq!(GenreOperation::from(Suppression::Remove), GenreOperation::Retrait);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Suppression {
    /// `delete`.
    #[default]
    Delete,
    /// `remove`.
    Remove,
}

impl From<Suppression> for GenreOperation {
    /// `Delete` donne `Effacement`, `Remove` donne `Retrait`.
    fn from(s: Suppression) -> GenreOperation {
        match s {
            Suppression::Delete => GenreOperation::Effacement,
            Suppression::Remove => GenreOperation::Retrait,
        }
    }
}

/// Attributs `yang:insert` et `yang:key` / `yang:value` d'un nœud.
///
/// `Position::Premier` s'écrit `insert="first"`, `Dernier` `insert="last"`, `Avant` `before`, `Apres`
/// `after` ; `Avant` et `Apres` portent `yang:key` (liste : `Predicat::Cles`) ou `yang:value` (liste
/// de feuilles : `Predicat::Valeur`).
///
/// ```
/// use nos_data::arbre::Position;
/// use nos_data::fusion::Insertion;
///
/// let i = Insertion { position: Position::Dernier };
/// assert_eq!(i.position, Position::Dernier);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insertion {
    /// Où placer l'entrée.
    pub position: Position,
}

/// Un nœud d'une édition (voir la forme canonique dans la documentation du module).
///
/// ```
/// use nos_data::chemin::{CheminDonnees, Etape};
/// use nos_data::fusion::{GenreOperation, NoeudEdition};
/// use nos_data::valeur::Valeur;
///
/// let n = NoeudEdition {
///     chemin: CheminDonnees::racine().joindre(Etape::simple(Some("ex-reseau"), "reseau")),
///     valeur: None,
///     operation: Some(GenreOperation::Remplacement),
///     insertion: None,
///     enfants: Vec::new(),
/// };
/// assert!(n.enfants.is_empty());
/// let _ = Valeur::Vide;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoeudEdition {
    /// Chemin absolu normalisé du nœud (E1).
    pub chemin: CheminDonnees,
    /// Valeur d'une feuille ou d'une entrée de liste de feuilles (E3).
    pub valeur: Option<Valeur>,
    /// Opération portée par ce nœud (`nc:operation`) ; `None` : hérite de l'ancêtre le plus proche
    /// qui en porte une, sinon de l'opération par défaut.
    pub operation: Option<GenreOperation>,
    /// `yang:insert` et `yang:key` / `yang:value`, pour une entrée d'une liste ou d'une liste de
    /// feuilles `ordered-by user` seulement.
    pub insertion: Option<Insertion>,
    /// Enfants, dans l'ordre des éléments XML (il compte pour les listes `ordered-by user`).
    pub enfants: Vec<NoeudEdition>,
}

/// Édition : le contenu d'un `<config>`.
///
/// Deux éditions sont égales si leurs `racines` sont égales (le schéma n'entre pas dans la
/// comparaison).
///
/// ```no_run
/// use nos_data::fusion::Edition;
/// # fn exemple(ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>) {
/// let e = Edition::nouvelle(ctx);
/// assert!(e.est_vide());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Edition {
    /// Schéma contre lequel l'édition a été construite.
    pub schema: Arc<ContexteYang>,
    /// Nœuds de premier niveau, dans l'ordre des éléments XML.
    pub racines: Vec<NoeudEdition>,
}

impl PartialEq for Edition {
    /// Compare les champs `racines`.
    fn eq(&self, autre: &Edition) -> bool {
        self.racines == autre.racines
    }
}

impl Eq for Edition {}

impl Edition {
    /// Édition vide.
    ///
    /// ```no_run
    /// # fn exemple(ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>) {
    /// let e = nos_data::fusion::Edition::nouvelle(ctx);
    /// assert!(e.racines.is_empty());
    /// # }
    /// ```
    pub fn nouvelle(schema: Arc<ContexteYang>) -> Edition {
        Edition {
            schema,
            racines: Vec::new(),
        }
    }

    /// `true` s'il n'y a aucune racine.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::fusion::Edition) { assert_eq!(e.est_vide(), e.racines.is_empty()); }
    /// ```
    pub fn est_vide(&self) -> bool {
        self.racines.is_empty()
    }

    /// Empreinte du schéma de l'édition.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::fusion::Edition) { let _x = e.empreinte_schema(); }
    /// ```
    pub fn empreinte_schema(&self) -> EmpreinteSchema {
        self.schema.empreinte()
    }

    /// Ajoute le nœud désigné par `chemin` avec l'opération, la valeur et l'insertion données.
    ///
    /// `chemin` est résolu (`CheminDonnees::resoudre`) puis les nœuds intermédiaires manquants sont
    /// créés **sans opération** ; les nœuds ancêtres déjà présents sont réutilisés. Chaque nœud de
    /// liste créé reçoit ses feuilles clés en premiers enfants (E2). Le nouveau nœud est ajouté
    /// **en dernier** parmi les enfants de son parent (après les clés). Si le nœud est une entrée de
    /// liste, ses clés sont créées aussi (le nœud est alors canonique sans autre appel).
    ///
    /// Erreurs : résolution du chemin ; `ElementDuplique` si un nœud existe déjà à ce chemin ;
    /// `ValeurInvalide` (valeur non conforme au type) ; `GenreIncompatible` (valeur sur un
    /// conteneur ou une liste ; `valeur: None` sur une feuille avec une opération autre que
    /// `Effacement` / `Retrait` ; valeur différente du prédicat pour une entrée de liste de
    /// feuilles) ; `AttributInconnu { attribut: "insert" }` si le nœud n'est pas une entrée d'une
    /// liste ou liste de feuilles `ordered-by user` ; `AttributInvalide` pour une position dont le
    /// prédicat ne convient pas. Atomique.
    ///
    /// ```no_run
    /// # fn exemple(e: &mut nos_data::fusion::Edition) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::fusion::GenreOperation;
    /// use nos_data::valeur::Valeur;
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
    /// e.ajouter(&c, Some(GenreOperation::Remplacement), Some(Valeur::Uint16(1500)), None)?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter(
        &mut self,
        _chemin: &CheminDonnees,
        _operation: Option<GenreOperation>,
        _valeur: Option<Valeur>,
        _insertion: Option<Insertion>,
    ) -> Result<(), ErreurDonnees> {
        unimplemented!()
    }
}

/// Applique une édition à `arbre` selon `<edit-config>` (RFC 6241 §7.2, RFC 7950 §7.5.8 à §7.9.5 et
/// §8.3.2, mode de base **explicite** de RFC 6243 §2.3).
///
/// # Règles
///
/// **Opération effective** d'un nœud : sa propre `operation`, sinon celle de l'ancêtre le plus
/// proche qui en porte une, sinon `defaut`. Les nœuds sont traités en profondeur, dans l'ordre de
/// l'édition (racines puis enfants) ; les entrées d'une liste `ordered-by user` sont donc traitées
/// une par une dans cet ordre. Les feuilles clés d'une entrée ne sont jamais traitées seules. Les
/// enfants d'un nœud d'opération effective `delete` ou `remove` ne sont pas examinés.
///
/// | Opération | Nœud absent | Nœud présent |
/// |---|---|---|
/// | `merge` | créé (feuille : valeur écrite) | feuille : valeur remplacée ; conteneur, entrée : enfants fusionnés |
/// | `replace` | créé | le sous-arbre est supprimé puis recréé avec le contenu de l'édition (voir ci-dessous pour les listes utilisateur et les conteneurs sans `presence`) |
/// | `create` | créé | `DonneesExistantes` |
/// | `delete` | `DonneesManquantes` | supprimé (avec son sous-arbre) |
/// | `remove` | rien | supprimé |
/// | `none` (par défaut seulement) | `DonneesManquantes` | rien n'est modifié ; on descend dans les enfants |
///
/// - **Nœud marqué `est_defaut`** : traité comme **absent** (RFC 6243 §2.3.3) : `create` réussit,
///   `delete` donne `DonneesManquantes`, `merge` / `replace` écrivent une valeur explicite (la marque
///   disparaît).
/// - **Feuille avec `valeur: Some(x)` et opération `delete` / `remove`** (comportement RFC 6241 le
///   plus strict) : la donnée visée est « la feuille avec la valeur `x` ». Si la feuille existe avec
///   une autre valeur : `delete` donne `DonneesManquantes`, `remove` ne fait rien (la feuille est
///   gardée, aucune erreur). Avec `valeur: None` ou une valeur égale : suppression normale. Une
///   entrée de liste de feuilles est toujours identifiée par sa valeur.
/// - **Conteneur sans `presence`** : existe si et seulement s'il a des enfants (I4). `create` : si le
///   conteneur a des enfants, `DonneesExistantes`, sinon créé (il n'existe alors que si l'édition lui
///   donne des enfants). `delete` : si le conteneur n'a aucun enfant, `DonneesManquantes`, sinon
///   supprimé avec son contenu. `remove` : supprimé s'il a des enfants, sinon rien. `merge` : fusion
///   des enfants. `replace` : le contenu actuel est supprimé, puis le contenu de l'édition est écrit
///   (si l'édition n'a pas d'enfants, le conteneur disparaît). Un conteneur sans `presence` qui reste
///   vide n'est jamais créé. **À vérifier au banc sur le SR OS** : beaucoup d'équipements voient ces
///   conteneurs comme toujours présents (`create` en `data-exists`, `delete` sans erreur) ; l'écart ne
///   concerne pas l'arbre de `nos-data`, qui suit I4.
/// - **Héritage vers les enfants** : sans opération propre, un enfant hérite de l'opération effective de
///   son parent, y compris `replace` (un enfant d'un `replace` agit donc comme `replace` sur un parent
///   déjà vidé, ce qui revient à créer) et `create` (un enfant d'un `create` déjà fait ne peut pas
///   exister : même résultat qu'une création).
/// - **Opération `none` par défaut** : un nœud sans opération effective explicite doit exister
///   (sinon `DonneesManquantes`) ; une feuille avec valeur n'est pas modifiée.
/// - **Choix** (RFC 7950 §7.9.5, I3) : créer ou écrire un nœud d'un cas supprime les nœuds des autres
///   cas du même choix. Aucune erreur n'est produite pour cette suppression implicite.
/// - **Listes `ordered-by user`** (RFC 7950 §7.7.9, §7.8.6) : avec `merge` / `replace`, une entrée
///   absente est créée à la position demandée, une entrée présente est déplacée si une insertion est
///   donnée, sinon elle reste en place ; avec `create` sans insertion, l'entrée est ajoutée en
///   dernier. **`replace` d'une entrée existante sans insertion : elle garde sa place** (son contenu
///   est remplacé) ; avec insertion, elle est remplacée puis déplacée. Insertion sur une liste ou liste
///   de feuilles `ordered-by system` :
///   `AttributInconnu { attribut: "insert" }`. Entrée de référence absente : `InstanceManquante`
///   (étiquettes `bad-attribute` / `missing-instance`). Prédicat de référence qui ne convient pas :
///   `AttributInvalide`. Référence à l'entrée elle-même : `AttributInvalide`.
/// - **`replace` d'une liste complète** n'existe pas dans le modèle (une édition ne désigne que des
///   entrées) ; pour remplacer toute une liste, l'appelant envoie `replace` sur le parent.
/// - Les valeurs sont vérifiées (`Valeur::conforme_a`) : `ValeurInvalide`.
///
/// # Validation de l'édition
///
/// Avant tout changement : `SchemaDifferent` si les empreintes diffèrent ; édition non canonique
/// (voir la documentation du module) : `GenreIncompatible` (valeur sur un conteneur, feuille sans
/// valeur pour `merge` / `replace` / `create`, chemin d'enfant incohérent), `PredicatInvalide` (clé
/// de l'édition différente du prédicat), `ElementDuplique` (deux enfants de même chemin) ;
/// `CheminInconnu` pour un chemin hors schéma ; `NoeudNonConfig` n'est **pas** contrôlé ici.
///
/// # Erreurs et atomicité
///
/// La première erreur rencontrée (parcours en profondeur, ordre de l'édition) est rendue, et
/// `arbre` est strictement inchangé (I11). Complexité : O(taille de l'édition × profondeur × log
/// largeur) ; aucune copie complète de l'arbre.
///
/// ```no_run
/// use nos_data::fusion::{appliquer_edition, OperationParDefaut};
/// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees, e: &nos_data::fusion::Edition) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// appliquer_edition(a, e, OperationParDefaut::Fusion)?;
/// # Ok(()) }
/// ```
pub fn appliquer_edition(
    _arbre: &mut ArbreDonnees,
    _edition: &Edition,
    _defaut: OperationParDefaut,
) -> Result<(), ErreurDonnees> {
    unimplemented!()
}
