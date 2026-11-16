//! Arbre de schéma YANG exposé sans type libyang (contrat de WP101).
//!
//! Un [`NodeSchema`] est une **poignée empruntée** (`Copy`) à un
//! [`crate::context::YangContext`] ; son identité stockable est
//! [`SchemaNodeId`]. Le schéma est copié une fois pour toutes à la compilation du contexte dans
//! une arène de données Rust (aucun pointeur libyang n'en sort).
//!
//! # Ordre des enfants (déterministe)
//!
//! `children()` et `children_data()` rendent, dans cet ordre :
//! 1. les nœuds définis par le **module principal** du parent : ordre du texte, `uses` développés
//!    sur place (le module d'un nœud venu d'un `grouping` est celui qui fait le `uses`, pas celui
//!    qui définit le `grouping`) ;
//! 2. puis ceux définis par ses **sous-modules**, dans l'ordre des `include` du module, chacun dans
//!    l'ordre de son texte ;
//! 3. puis ceux ajoutés par un `augment` **du même module** (module principal puis sous-modules,
//!    dans l'ordre du texte) ;
//! 4. puis ceux ajoutés par un `augment` d'**un autre module**, groupés par nom de module
//!    (ordre croissant), et dans l'ordre précédent à l'intérieur d'un module.
//!
//! Dans chaque groupe, les `Action` puis les `Notification` imbriquées viennent **après** les
//! nœuds de données. Cet ordre ne dépend jamais de l'ordre de chargement des modules ni du
//! processus (WP110 le garantit, au besoin en retriant les enfants de libyang). C'est aussi
//! l'ordre qui définit le rang des [`SchemaNodeId`].
//!
//! # Nœuds « de données »
//!
//! Tous les genres sont des nœuds de données **sauf** [`NodeKind::Choice`] et
//! [`NodeKind::Case`], qui sont transparents dans les chemins, dans `parent_data`,
//! `children_data` et `child`. Les cas abrégés (`choice` dont un cas est un simple nœud) sont
//! représentés par un nœud `Case` implicite portant le nom du nœud qu'il contient (RFC 7950 §7.9.2).
//!
//! # Chemins
//!
//! `schema_path()` suit le format de [`YangContext::node`](crate::contexte::ContexteYang::noeud).
//! L'aller-retour `ctx.node(&n.schema_path())` rend un nœud de même `id()` pour **tout nœud
//! sauf `Choice` et `Case`** ; pour ces deux genres, `schema_path()` rend le chemin de leur plus
//! proche ancêtre de données (voir la méthode).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};

use crate::context::{YangContext, SchemaNodeId, Identity};
use crate::errors::YangError;
use crate::extensions::{DefinitionExtension, UsageExtension};

/// Genre d'un nœud de schéma.
///
/// ```
/// use nos_yang::schema::NodeKind;
/// assert!(NodeKind::Leaf.is_data_node());
/// assert!(!NodeKind::Choice.is_data_node());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// `container`. `presence` vaut `true` si l'énoncé `presence` existe.
    Container {
        /// Conteneur avec présence (RFC 7950 §7.5.1).
        presence: bool,
    },
    /// `leaf`.
    Leaf,
    /// `leaf-list`.
    LeavesList,
    /// `list`.
    List,
    /// `choice`.
    Choice,
    /// `case` (explicite ou abrégé).
    Case,
    /// `anydata`.
    Anydata,
    /// `anyxml`.
    Anyxml,
    /// `rpc`.
    Rpc,
    /// `action`.
    Action,
    /// `notification`.
    Notification,
    /// `input` d'un `rpc` ou d'une `action` (nom `input`).
    Entry,
    /// `output` d'un `rpc` ou d'une `action` (nom `output`).
    Output,
}

impl NodeKind {
    /// `false` pour `Choice` et `Case`, `true` pour tous les autres genres.
    ///
    /// ```
    /// use nos_yang::schema::NodeKind;
    /// assert!(NodeKind::Rpc.is_data_node());
    /// assert!(!NodeKind::Case.is_data_node());
    /// ```
    pub fn is_data_node(&self) -> bool {
        !matches!(self, NodeKind::Choice | NodeKind::Case)
    }
}

/// Type de base **effectif** d'une feuille (après résolution des `typedef`).
///
/// ```
/// use nos_yang::schema::TypeKind;
/// assert_eq!(TypeKind::Decimal64 { digits: 2 }, TypeKind::Decimal64 { digits: 2 });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeKind {
    /// `int8`.
    Int8,
    /// `int16`.
    Int16,
    /// `int32`.
    Int32,
    /// `int64`.
    Int64,
    /// `uint8`.
    Uint8,
    /// `uint16`.
    Uint16,
    /// `uint32`.
    Uint32,
    /// `uint64`.
    Uint64,
    /// `decimal64` avec son `fraction-digits`.
    Decimal64 {
        /// Nombre de chiffres après la virgule (1 à 18).
        digits: u8,
    },
    /// `string`.
    Chain,
    /// `boolean`.
    Boolean,
    /// `enumeration`.
    Enumeration,
    /// `bits`.
    Bits,
    /// `binary`.
    Binary,
    /// `leafref`.
    Leafref,
    /// `identityref`.
    Identityref,
    /// `empty`.
    Empty,
    /// `union`.
    Union,
    /// `instance-identifier`.
    InstanceIdentifier,
}

/// Borne d'une plage ou d'une longueur.
///
/// - Types entiers, longueurs de `string` et de `binary` : toujours `Integer`. Les mots-clés `min`
///   et `max` sont remplacés par les bornes réelles du type (`int8` : -128 et 127 ; longueur
///   `max` : 18446744073709551615).
/// - `decimal64` : toujours `Decimal`, avec `digits` égal au `fraction-digits` du type ; la
///   valeur est `mantissa / 10^digits` (`0..10000` à 2 chiffres : mantisses 0 et 1000000).
///
/// ```
/// use nos_yang::schema::Bound;
/// assert_eq!(Bound::Integer(68), Bound::Integer(68));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bound {
    /// Entier signé 128 bits (couvre `uint64`).
    Integer(i128),
    /// Décimal à virgule fixe.
    Decimal {
        /// Valeur multipliée par `10^digits`.
        mantissa: i64,
        /// Nombre de chiffres après la virgule.
        digits: u8,
    },
}

/// Intervalle fermé `min..max` (bornes comprises).
///
/// ```
/// use nos_yang::schema::{Bound, Range};
/// assert_eq!(Range::integers(68, 9216), Range { min: Bound::Integer(68), max: Bound::Integer(9216) });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Range {
    /// Borne basse.
    pub min: Bound,
    /// Borne haute.
    pub max: Bound,
}

impl Range {
    /// Plage d'entiers.
    ///
    /// ```
    /// use nos_yang::schema::Range;
    /// let p = Range::integers(1, 64);
    /// assert_ne!(p, Range::integers(1, 65));
    /// ```
    pub fn integers(min: i128, max: i128) -> Range {
        Range {
            min: Bound::Integer(min),
            max: Bound::Integer(max),
        }
    }
}

/// Un énoncé `pattern`.
///
/// ```
/// use nos_yang::schema::Pattern;
/// let m = Pattern { expression: "[a-z]+".to_owned(), inverse: false };
/// assert!(!m.inverse);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pattern {
    /// Expression régulière XSD, **telle qu'écrite** dans le modèle. Elle est implicitement
    /// ancrée au début et à la fin (RFC 7950 §9.4.5).
    pub expression: String,
    /// `true` pour `modify invert-match`.
    pub inverse: bool,
}

/// Valeur vérifiée et mise en forme canonique (RFC 7950 §9.1).
///
/// ```
/// use nos_yang::schema::{TypeKind, CanonicalValue};
/// let v = CanonicalValue { text: "1500".to_owned(), kind: TypeKind::Uint16, union_member: None };
/// assert_eq!(v.text, "1500");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalValue {
    /// Forme canonique.
    pub text: String,
    /// Genre du type **effectif** de la valeur : le membre retenu pour une `union` (récursivement),
    /// le type de la cible pour un `leafref`. Ce n'est donc jamais `Union` ni `Leafref`.
    pub kind: TypeKind,
    /// Rang (à partir de 0) du membre de l'`union` de premier niveau qui a accepté la valeur ;
    /// `None` si le type de la feuille n'est pas une `union`.
    pub union_member: Option<usize>,
}

/// Poignée sur un nœud du schéma compilé. `Copy`, `Send + Sync`.
///
/// Deux poignées sont `==` si et seulement si elles ont le même [`SchemaNodeId`].
///
/// ```no_run
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
/// let n = ctx.node("/ex-reseau:reseau/interface")?;
/// let copy = n;
/// assert_eq!(n, copy);
/// # Ok(()) }
/// ```
#[derive(Clone, Copy)]
pub struct NodeSchema<'c> {
    ctx: &'c YangContext,
    idx: u32,
}

impl PartialEq for NodeSchema<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.idx == other.idx
    }
}

impl Eq for NodeSchema<'_> {}

impl Hash for NodeSchema<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.idx.hash(state);
    }
}

impl fmt::Debug for NodeSchema<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoeudSchema")
            .field("id", &self.idx)
            .field("chemin", &self.d().path)
            .finish()
    }
}

impl<'c> NodeSchema<'c> {
    /// Identité stockable du nœud.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { let _id = n.id(); }
    /// ```
    pub fn id(&self) -> SchemaNodeId {
        SchemaNodeId::new(self.idx)
    }

    /// Nom local du nœud (`input` / `output` pour `Entry` / `Output`).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { assert_eq!(n.name(), "mtu"); }
    /// ```
    pub fn name(&self) -> &'c str {
        &self.d().name
    }

    /// Nom du module qui **définit** le nœud : celui de l'`augment` le cas échéant ; un sous-module
    /// compte pour son module ; pour un nœud issu d'un `grouping`, le module qui fait le `uses`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { assert_eq!(n.module(), "ex-reseau"); }
    /// ```
    pub fn module(&self) -> &'c str {
        &self.d().module
    }

    /// Espace de noms XML du module de [`NodeSchema::module`].
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { let _ns = n.namespace(); }
    /// ```
    pub fn namespace(&self) -> &'c str {
        &self.d().ns
    }

    /// Genre du nœud.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// use nos_yang::schema::NodeKind;
    /// assert_eq!(n.kind(), NodeKind::Leaf);
    /// # }
    /// ```
    pub fn kind(&self) -> NodeKind {
        self.d().kind
    }

    /// `true` pour une donnée de configuration (`config true`, valeur par défaut héritée du
    /// parent). `false` sous `config false`, et toujours `false` pour `Rpc`, `Action`,
    /// `Notification`, `Entry` et `Output`. `Choice` et `Case` héritent du parent.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { assert!(n.is_config()); }
    /// ```
    pub fn is_config(&self) -> bool {
        self.d().config
    }

    /// `true` si le nœud est une clé de sa liste (énoncé `key`).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { assert!(n.is_key()); }
    /// ```
    pub fn is_key(&self) -> bool {
        self.d().key
    }

    /// Parent direct dans le schéma, **sans sauter** les `Choice` et `Case`. `None` pour un nœud de
    /// premier niveau d'un module (donnée, `rpc` ou `notification`). Temps constant.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { let _p = n.parent(); }
    /// ```
    pub fn parent(&self) -> Option<NodeSchema<'c>> {
        self.d().parent.map(|p| self.neighbor(p))
    }

    /// Plus proche ancêtre qui n'est ni `Choice` ni `Case`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { let _p = n.parent_data(); }
    /// ```
    pub fn parent_data(&self) -> Option<NodeSchema<'c>> {
        self.schema()
            .parent_data(self.idx)
            .map(|p| self.neighbor(p))
    }

    /// Enfants directs dans l'ordre décrit en tête du module, `Choice` et `Case` compris. Un `rpc`
    /// ou une `action` a pour enfants `input` puis `output` quand ils existent ; une feuille n'en
    /// a pas.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// let names: Vec<&str> = n.children().iter().map(|e| e.name()).collect();
    /// # let _ = names; }
    /// ```
    pub fn children(&self) -> Vec<NodeSchema<'c>> {
        self.d().children.iter().map(|&e| self.neighbor(e)).collect()
    }

    /// Enfants de données : comme [`NodeSchema::children`] mais en traversant les `Choice` et `Case`
    /// (ils n'apparaissent pas ; leurs enfants oui, dans l'ordre du schéma).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { let _e = n.children_data(); }
    /// ```
    pub fn children_data(&self) -> Vec<NodeSchema<'c>> {
        self.schema()
            .children_data(self.idx)
            .into_iter()
            .map(|e| self.neighbor(e))
            .collect()
    }

    /// Enfant de données de nom `name` (temps constant en moyenne : index par nom). `module: None` signifie « le même module que ce nœud » (règle
    /// des chemins sans préfixe) ; `Some(m)` exige le module `m`. Les `Choice` et `Case` ne sont
    /// jamais rendus (les parcourir par [`NodeSchema::children`]).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// let _local = n.child(None, "mtu");
    /// let _augmente = n.child(Some("ex-augment"), "cout");
    /// # }
    /// ```
    pub fn child(&self, module: Option<&str>, name: &str) -> Option<NodeSchema<'c>> {
        let module = module.unwrap_or(self.d().module.as_str());
        self.schema()
            .lookup_child(Some(self.idx), module, name)
            .map(|e| self.neighbor(e))
    }

    /// Texte de la clause `description` du nœud, tel qu'écrit dans le module (`None` s'il n'en
    /// a pas).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// let help = n.description().unwrap_or("");
    /// # let _ = help;
    /// # }
    /// ```
    pub fn description(&self) -> Option<&'c str> {
        self.d().description.as_deref()
    }

    /// Chemin de schéma texte (format de `YangContext::node`). Pour un `Choice` ou un `Case`, le
    /// chemin de leur plus proche ancêtre de données ; s'ils sont de premier niveau, le chemin
    /// `/module:` suivi du nom du nœud lui-même.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// assert_eq!(n.schema_path(), "/ex-reseau:reseau/interface/mtu");
    /// # }
    /// ```
    pub fn schema_path(&self) -> String {
        self.d().path.clone()
    }

    /// Clés d'une `List`, **dans l'ordre de l'énoncé `key`** (pas dans l'ordre de définition des
    /// feuilles). Vide pour tout autre genre et pour une liste sans clé (`config false`).
    ///
    /// ```no_run
    /// # fn exemple(neighbor: nos_yang::schema::NodeSchema<'_>) {
    /// let names: Vec<&str> = neighbor.keys().iter().map(|c| c.name()).collect();
    /// assert_eq!(names, ["adresse", "vrf"]);
    /// # }
    /// ```
    pub fn keys(&self) -> Vec<NodeSchema<'c>> {
        self.d().keys.iter().map(|&c| self.neighbor(c)).collect()
    }

    /// `true` pour une `List` ou une `LeavesList` `ordered-by user` ; `false` sinon.
    ///
    /// ```no_run
    /// # fn exemple(rule: nos_yang::schema::NodeSchema<'_>) { assert!(rule.ordered_by_user()); }
    /// ```
    pub fn ordered_by_user(&self) -> bool {
        self.d().ordered
    }

    /// `true` si le nœud porte **explicitement** `mandatory true` (`Leaf`, `Choice`, `Anydata`,
    /// `Anyxml`). Une clé de liste n'est pas `mandatory()` pour autant (elle l'est par nature : utiliser
    /// `is_key`). Ne calcule pas l'obligation transitive d'un conteneur (c'est le travail de la
    /// validation, M2, à partir de ceci et de `min_elements`).
    ///
    /// ```no_run
    /// # fn exemple(threshold: nos_yang::schema::NodeSchema<'_>) { assert!(threshold.mandatory()); }
    /// ```
    pub fn mandatory(&self) -> bool {
        self.d().mandatory
    }

    /// `min-elements` d'une `List` ou d'une `LeavesList` ; 0 si absent et pour tous les autres
    /// genres.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { assert_eq!(n.min_elements(), 0); }
    /// ```
    pub fn min_elements(&self) -> u32 {
        self.d().min
    }

    /// `max-elements` d'une `List` ou d'une `LeavesList` ; `None` si `unbounded`, absent, ou
    /// pour tout autre genre.
    ///
    /// ```no_run
    /// # fn exemple(groups: nos_yang::schema::NodeSchema<'_>) { assert_eq!(groups.max_elements(), Some(8)); }
    /// ```
    pub fn max_elements(&self) -> Option<u32> {
        self.d().max
    }

    /// Valeurs par défaut **effectives**, en forme canonique, dans l'ordre des énoncés `default`.
    ///
    /// - `Leaf` / `LeavesList` avec des énoncés `default` : ces valeurs (après déviation).
    /// - Sans énoncé `default`, **et** feuille non obligatoire (`mandatory() == false`) : la
    ///   valeur par défaut du `typedef` du type, s'il en a une (RFC 7950 §7.6.1, §7.7.2).
    /// - Sinon, et pour tout autre genre (dont `Choice` : voir `case_default_value`) : liste vide.
    ///
    /// ```no_run
    /// # fn exemple(mtu: nos_yang::schema::NodeSchema<'_>) { assert_eq!(mtu.defaults(), ["1500"]); }
    /// ```
    pub fn defaults(&self) -> Vec<String> {
        self.d().defaults.clone()
    }

    /// Pour un `Choice` : son cas par défaut (`default`), s'il existe. `None` sinon.
    ///
    /// ```no_run
    /// # fn exemple(mode: nos_yang::schema::NodeSchema<'_>) { assert_eq!(mode.case_default_value().map(|c| c.name()), Some("acces")); }
    /// ```
    pub fn case_default_value(&self) -> Option<NodeSchema<'c>> {
        self.d().case_default.map(|c| self.neighbor(c))
    }

    /// Le `(choice, case)` qui contiennent **directement** ce nœud, le plus interne. Pour un `Case` :
    /// `(son choice, lui-même)`. `None` si le parent du nœud n'est pas un `Case`.
    ///
    /// ```no_run
    /// # fn exemple(vlan: nos_yang::schema::NodeSchema<'_>) {
    /// if let Some((choice, case)) = vlan.parent_choice() { assert_eq!((choice.name(), case.name()), ("mode", "acces")); }
    /// # }
    /// ```
    pub fn parent_choice(&self) -> Option<(NodeSchema<'c>, NodeSchema<'c>)> {
        self.schema()
            .parent_choice(self.idx)
            .map(|(choice, case)| (self.neighbor(choice), self.neighbor(case)))
    }

    /// `true` si le nœud lui-même porte une condition `when`, y compris celle d'un `uses`, d'un
    /// `augment`, d'un `choice` ou d'un `case` qui s'applique à lui : un nœud sous un `case` ou un
    /// `choice` qui a un `when` rend donc `true`. Le `when` d'un autre ancêtre ne compte pas. Vrai
    /// si et seulement si [`conditions_when`](NoeudSchema::conditions_when) n'est pas vide ; le
    /// texte des conditions y est exposé.
    ///
    /// ```no_run
    /// # fn exemple(role: nos_yang::schema::NodeSchema<'_>) { assert!(role.a_condition_when()); }
    /// ```
    pub fn a_condition_when(&self) -> bool {
        !self.d().whens.is_empty()
    }

    /// Type d'une `Leaf` ou d'une `LeavesList` ; `None` pour tout autre genre. Temps
    /// constant (poignée, aucune copie des restrictions).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) { let _t = n.leaf_type(); }
    /// ```
    pub fn leaf_type(&self) -> Option<LeafType<'c>> {
        self.d().type_.map(|t| LeafType {
            ctx: self.ctx,
            idx: t,
            node: Some(self.idx),
        })
    }

    /// Vérifie `text` contre le type de la feuille et le rend en forme canonique. Aucune
    /// normalisation d'espaces : le texte est pris tel quel.
    ///
    /// Forme lexicale **interne** (RFC 7951 pour les types dépendant du contexte XML) :
    ///
    /// | Type | Accepté | Forme canonique |
    /// |---|---|---|
    /// | entiers | `[+-]?[0-9]+` (décimal seulement : `0x10` est refusé), dans le type et les plages | décimal, sans `+` ni zéro de tête, `-0` devient `0` |
    /// | `decimal64` | `[+-]?[0-9]+(\.[0-9]+)?` ; au plus `fraction-digits` décimales **significatives** (zéros finaux en trop tolérés : `1.500` à 2 chiffres donne `1.5`, mais `1.234` à 2 chiffres est refusé) ; valeur dans les plages et dans les bornes de `i64` mis à l'échelle | voir la règle ci-dessous |
    /// | `string` | longueur **en caractères** (pas en octets) dans les `length`, tous les `pattern` respectés (`invert-match` compris), uniquement des caractères autorisés par XML 1.0 (donc pas de NUL) | inchangée |
    /// | `boolean` | `true` ou `false` exactement | inchangée |
    /// | `enumeration` | un nom exact (casse comprise) | le nom |
    /// | `bits` | noms séparés par des espaces ASCII (vide accepté), sans doublon, tous connus | noms triés par position croissante, séparés par un espace |
    /// | `binary` | base64 standard (RFC 4648 §4) avec remplissage, espaces ASCII ignorés, bits de remplissage **à zéro** (sinon refusé), longueur décodée dans les `length` | base64 sans espace |
    /// | `empty` | chaîne vide seulement | chaîne vide |
    /// | `identityref` | `module:identity` dérivée strictement de **toutes** les bases (la base elle-même est refusée) ; sans préfixe, tolérée si l'identité est celle du module du nœud | `module:identity` |
    /// | `leafref` | valide pour le type réel de la cible ; l'existence de la cible n'est **pas** vérifiée (J2) | celle du type réel |
    /// | `union` | premier membre, dans l'ordre, qui accepte (un `leafref` vers une feuille `union` : le type effectif de la cible, `union_member` rendu `None`) | celle de ce membre |
    /// | `instance-identifier` | syntaxe RFC 7950 §9.13 avec des **noms de modules** comme préfixes, dont chaque pas désigne un nœud du schéma (l'existence de l'instance n'est pas vérifiée) | inchangée (M2 normalise via `DataPath`) |
    ///
    /// **Forme canonique `decimal64`** (RFC 7950 §9.3.2) : partie entière sans zéro de tête (un seul
    /// `0` si elle est nulle), sans `+`, signe `-` seulement si la valeur est non nulle, partie
    /// décimale sans zéro final mais d'**au moins un** chiffre. Exemples : `007.50` donne `7.5` ;
    /// `+1.5` donne `1.5` ; `00.5` donne `0.5` ; `-0.0` donne `0.0` ; `-0` donne `0.0` ; `7` donne
    /// `7.0` ; `1.50` donne `1.5` ; `-12.340` donne `-12.34`. Le nombre de décimales est borné par
    /// `fraction-digits` du type : à 2 chiffres, `1.234` est refusé, `1.20` et `1.200` sont
    /// acceptés. Refus aussi de `.5`, `1.`, `1e3`, `NaN`, d'un espace, d'une chaîne vide.
    ///
    /// **Limites** : un texte de plus de 1 Mio (1 048 576 octets) est refusé (`InvalidValue`,
    /// avant tout appel à libyang) ; l'évaluation d'un `pattern` est bornée en temps et en
    /// mémoire (limite de correspondance de PCRE2) : dépassement, `InvalidValue` avec une raison
    /// qui cite le motif et la limite.
    ///
    /// Erreurs : `InvalidValue { path: schema_path(), value: text, reason }`, `reason`
    /// nommant la règle violée (plage avec ses bornes, longueur, motif, nom inconnu...). Un nœud qui
    /// n'est ni `Leaf` ni `LeavesList` rend aussi `InvalidValue`. Aucune panique, y compris
    /// pour un texte contenant NUL ou très long.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// let mtu = ctx.node("/ex-reseau:reseau/interface/mtu")?;
    /// let v = mtu.canonize("+1500")?;
    /// assert_eq!(v.text, "1500");
    /// assert!(mtu.canonize("9217").is_err());
    /// # Ok(()) }
    /// ```
    pub fn canonize(&self, text: &str) -> Result<CanonicalValue, YangError> {
        self.canonize_internal(text)
    }
}

/// Type d'une feuille : restrictions **effectives** après résolution des `typedef`.
///
/// `Send + Sync`. `==` compare l'**identité** du type compilé dans un même contexte (même type
/// de la même feuille ou du même membre), pas l'égalité structurelle de deux types écrits
/// séparément qui seraient identiques.
///
/// ```no_run
/// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
/// if let Some(t) = n.leaf_type() { println!("{:?}", t.kind()); }
/// # }
/// ```
#[derive(Clone)]
pub struct LeafType<'c> {
    ctx: &'c YangContext,
    idx: u32,
    /// Nœud d'où le type a été obtenu (pour la cible d'un `leafref` de premier niveau).
    node: Option<u32>,
}

impl PartialEq for LeafType<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.ctx, other.ctx) && self.idx == other.idx
    }
}

impl Eq for LeafType<'_> {}

impl fmt::Debug for LeafType<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypeFeuille")
            .field("type", &self.idx)
            .field("genre", &self.d().kind)
            .finish()
    }
}

impl<'c> LeafType<'c> {
    /// Type de base déclaré : `Leafref` et `Union` restent tels quels (la valeur, elle, rend le
    /// type effectif).
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) { let _g = t.kind(); }
    /// ```
    pub fn kind(&self) -> TypeKind {
        self.d().kind
    }

    /// Nom du `typedef` le plus proche utilisé, sous la forme `module:name` (`example-types:throughput`) ;
    /// `None` pour un type intégré écrit directement.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) { assert_eq!(t.typedef_name().as_deref(), Some("ex-types:debit")); }
    /// ```
    pub fn typedef_name(&self) -> Option<String> {
        self.d().typedef.clone()
    }

    /// Plages (`range`) effectives des entiers et du `decimal64`, disjointes, en ordre croissant,
    /// non fusionnées. **Vide** si aucune restriction `range` n'existe dans la chaîne de types (les
    /// bornes naturelles du type restent appliquées par `canonize`).
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) {
    /// use nos_yang::schema::Range;
    /// assert_eq!(t.ranges(), [Range::integers(68, 9216)]);
    /// # }
    /// ```
    pub fn ranges(&self) -> Vec<Range> {
        self.d().ranges.clone()
    }

    /// Longueurs (`length`) effectives de `string` et `binary` (en caractères / en octets décodés),
    /// mêmes règles que [`LeafType::ranges`].
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) {
    /// use nos_yang::schema::Range;
    /// assert_eq!(t.lengths(), [Range::integers(1, 64)]);
    /// # }
    /// ```
    pub fn lengths(&self) -> Vec<Range> {
        self.d().lengths.clone()
    }

    /// Motifs de la chaîne, tous à respecter : ceux du `typedef` le plus ancien d'abord, puis ceux
    /// des types dérivés, chacun dans l'ordre du modèle.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) { assert_eq!(t.patterns().len(), 1); }
    /// ```
    pub fn patterns(&self) -> Vec<Pattern> {
        self.d().patterns.clone()
    }

    /// Membres de l'énumération effective `(name, value)`, dans l'ordre de déclaration. Une valeur
    /// non écrite vaut 0 pour le premier membre, puis le plus grand déjà attribué plus 1.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) {
    /// assert_eq!(t.enumerations(), [("active".to_owned(), 1), ("inactive".to_owned(), 2)]);
    /// # }
    /// ```
    pub fn enumerations(&self) -> Vec<(String, i32)> {
        self.d().enums.clone()
    }

    /// Bits effectifs `(name, position)`, triés par **position croissante**. Une position non
    /// écrite vaut 0 pour le premier bit, puis la plus grande déjà attribuée plus 1.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) {
    /// assert_eq!(t.bits(), [("a".to_owned(), 0), ("b".to_owned(), 1), ("c".to_owned(), 5)]);
    /// # }
    /// ```
    pub fn bits(&self) -> Vec<(String, u32)> {
        self.d().bits.clone()
    }

    /// Membres directs d'une `union`, dans l'ordre de déclaration (les unions imbriquées ne sont
    /// pas aplaties). Vide pour un autre genre.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) {
    /// let kinds: Vec<_> = t.union_members().iter().map(|m| m.kind()).collect();
    /// # let _ = kinds; }
    /// ```
    pub fn union_members(&self) -> Vec<LeafType<'c>> {
        self.d()
            .members
            .iter()
            .map(|&m| LeafType {
                ctx: self.ctx,
                idx: m,
                node: None,
            })
            .collect()
    }

    /// Texte de l'énoncé `path` d'un `leafref`, tel qu'écrit dans le modèle ; `None` sinon.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) { assert_eq!(t.leafref_path().as_deref(), Some("../../interface/nom")); }
    /// ```
    pub fn leafref_path(&self) -> Option<String> {
        self.d().leafref_path.clone()
    }

    /// Nœud désigné par le `path` d'un `leafref` (la cible directe) ; `None` sinon.
    ///
    /// **Limite** : seule la cible d'un `leafref` de premier niveau d'une feuille est rendue ; la
    /// cible d'un `leafref` **membre d'une union** (obtenu par `union_members`) vaut `None`.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) { let _target = t.leafref_target(); }
    /// ```
    pub fn leafref_target(&self) -> Option<NodeSchema<'c>> {
        let node = self.node?;
        let target = self
            .ctx
            .schema()
            .nodes
            .get(node as usize)?
            .leafref_target?;
        Some(NodeSchema::new(self.ctx, target))
    }

    /// Bases d'une `identityref`, dans l'ordre du modèle ; vide pour un autre genre.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) {
    /// use nos_yang::context::Identity;
    /// assert_eq!(t.bases_identityref(), [Identity::new_value("ex-types", "type-interface")]);
    /// # }
    /// ```
    pub fn bases_identityref(&self) -> Vec<Identity> {
        self.d().bases.clone()
    }

    /// Valeur de `require-instance` pour un `leafref` ou un `instance-identifier` (vrai par
    /// défaut) ; `false` pour les autres genres.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) { let _r = t.requires_instance(); }
    /// ```
    pub fn requires_instance(&self) -> bool {
        self.d().requires_instance
    }
}

// ---------------------------------------------------------------------------------------------
// Expressions du modèle : `must`, `when`, `unique`, motifs (WP224T : squelette, WP224 : corps).
// ---------------------------------------------------------------------------------------------

/// Une expression XPath d'un modèle, avec ce qu'il faut pour l'évaluer.
///
/// Le texte est rendu **tel qu'écrit** dans le modèle. La table des préfixes est celle du module
/// où l'expression est écrite, pas celle du module du nœud qui la porte : un `grouping` utilisé
/// depuis un autre module garde les préfixes de son module d'origine (RFC 7950 §6.4.2).
///
/// ```no_run
/// # fn exemple(c: nos_yang::schema::XPathConstraint) {
/// assert_eq!(c.text, "mtu >= 576");
/// assert_eq!(c.module_definition, "ex-ex");
/// assert!(c.prefixes.contains(&("ex".to_owned(), "ex-ex".to_owned())));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XPathConstraint {
    /// Texte de l'expression, tel qu'écrit dans le modèle.
    pub text: String,
    /// Table des préfixes du module où l'expression est écrite : (préfixe, nom de module),
    /// `import` et propre préfixe compris.
    pub prefixes: Vec<(String, String)>,
    /// Module qui écrit l'expression (le module courant de la table des préfixes).
    pub module_definition: String,
    /// `error-message` du `must` ; `None` pour un `when` ou un `must` sans message.
    pub error_message: Option<String>,
    /// `error-app-tag` du `must` ; `None` pour un `when` ou un `must` sans étiquette.
    pub application_label: Option<String>,
}

/// Un `when` applicable à un nœud, avec la règle de contexte de RFC 7950 §7.21.5.
///
/// ```no_run
/// # fn exemple(w: nos_yang::schema::ConditionWhen) {
/// assert!(w.parent_context);
/// assert_eq!(w.constraint.text, "mtu > 5");
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionWhen {
    /// Le texte, les préfixes et le module de l'expression (`error_message` et
    /// `application_label` valent `None`).
    pub constraint: XPathConstraint,
    /// Vrai si le `when` est un enfant d'un `uses`, d'un `augment`, d'un `choice` ou d'un `case` :
    /// le contexte est alors le plus proche ancêtre qui est un nœud de données (la racine à
    /// défaut). Faux pour un `when` écrit sur le nœud lui-même : le contexte est le nœud.
    pub parent_context: bool,
    /// Chemins de schéma des nœuds de données de premier niveau que l'énoncé (`uses`, `augment`,
    /// `choice`, `case`) ajoute, dans l'ordre de déclaration : leurs instances sont retirées de
    /// l'arbre accessible pendant l'évaluation. Vide quand `parent_context` est faux. Un nœud
    /// que `nos-yang` n'extrait pas (genre inconnu) n'y figure pas.
    pub added_nodes: Vec<String>,
}

impl<'c> NodeSchema<'c> {
    /// Les `must` du nœud, dans l'ordre de déclaration (ceux ajoutés par une déviation `add`
    /// compris, ceux retirés par `delete` exclus). Vide si le nœud n'en a pas.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// let m = n.must_constraints();
    /// assert_eq!(m[0].error_message.as_deref(), Some("mtu trop petit"));
    /// # }
    /// ```
    pub fn must_constraints(&self) -> Vec<XPathConstraint> {
        self.d().musts.clone()
    }

    /// Les `when` du nœud, de son `uses`, de son `augment`, de son `choice` et de son `case`
    /// (jamais ceux d'un ancêtre ordinaire), dans l'ordre de déclaration.
    /// [`a_condition_when`](NoeudSchema::a_condition_when) est vrai si et seulement si la liste
    /// n'est pas vide.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// assert_eq!(n.conditions_when().is_empty(), !n.a_condition_when());
    /// # }
    /// ```
    pub fn conditions_when(&self) -> Vec<ConditionWhen> {
        let schema = self.schema();
        self.d()
            .whens
            .iter()
            .map(|w| ConditionWhen {
                constraint: w.constraint.clone(),
                parent_context: w.parent_context,
                added_nodes: w
                    .added_items
                    .iter()
                    .map(|&i| schema.nodes[i as usize].path.clone())
                    .collect(),
            })
            .collect()
    }

    /// Pour une `List` : un élément par clause `unique` (déviations appliquées), dans l'ordre de
    /// déclaration ; chaque clause est la liste des chemins des feuilles relatifs à la liste, sous
    /// **une seule forme** : noms des nœuds de données séparés par `/` (`"a/b"` reste un seul
    /// chemin), sans préfixe de module et sans nom de `choice` ni de `case`. Vide pour un autre
    /// genre ou une liste sans `unique`.
    ///
    /// ```no_run
    /// # fn exemple(l: nos_yang::schema::NodeSchema<'_>) {
    /// assert_eq!(l.clauses_unique(), vec![vec!["serial".to_owned(), "site".to_owned()]]);
    /// # }
    /// ```
    pub fn clauses_unique(&self) -> Vec<Vec<String>> {
        self.d().uniques.clone()
    }
}

impl<'c> LeafType<'c> {
    /// Module où le `path` d'un `leafref` est écrit et sa table de préfixes (préfixe, nom de
    /// module) ; `None` si le type n'est pas un `leafref`. Le texte du `path` est rendu par
    /// [`leafref_path`](TypeFeuille::chemin_leafref).
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::LeafType<'_>) {
    /// let (module, prefixes) = t.leafref_context().unwrap_or_default();
    /// assert_eq!(module, "ex-ex");
    /// assert!(prefixes.contains(&("x".to_owned(), "ex-lib".to_owned())));
    /// # }
    /// ```
    pub fn leafref_context(&self) -> Option<(String, Vec<(String, String)>)> {
        self.d().leafref_context.clone()
    }
}

impl YangContext {
    /// `text` correspond-il **en entier** à l'expression régulière XSD `expression` (ancrée aux
    /// deux bouts, RFC 7950 §9.4.5) ? `inverse` vaut `invert-match` de YANG : le résultat est
    /// alors inversé. Sert à `re-match()`. Une expression invalide rend une [`YangError`], sans
    /// panique.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let ctx = nos_yang::context::ContextBuilder::new().compile()?;
    /// assert!(ctx.pattern_matches("eth[0-9]", false, "eth0")?);
    /// assert!(!ctx.pattern_matches("eth[0-9]", false, "xeth0")?);
    /// # Ok(()) }
    /// ```
    pub fn pattern_matches(
        &self,
        expression: &str,
        inverse: bool,
        text: &str,
    ) -> Result<bool, YangError> {
        let corresponds = self.binding().pattern_matches(expression, text)?;
        Ok(corresponds != inverse)
    }
}

// ---------------------------------------------------------------------------------------------
// Arène de données du schéma (copie faite une fois pour toutes par `binding.rs`).
// ---------------------------------------------------------------------------------------------

/// Valeur « pas de parent » dans l'index des enfants (nœuds de premier niveau).
const WITHOUT_PARENT: u32 = u32::MAX;

/// Longueur maximale d'un chemin de schéma texte.
const PATH_MAX_LENGTH: usize = 4096;

/// Taille maximale d'un texte à canoniser (1 Mio).
const VALUE_SIZE_MAX: usize = 1024 * 1024;

/// Un `when` copié hors de libyang (réservé à l'implémentation de la crate).
#[derive(Debug, Clone)]
pub(crate) struct WhenData {
    /// Texte, préfixes et module de l'expression.
    pub constraint: XPathConstraint,
    /// Le contexte est le plus proche nœud de données ancêtre, pas le nœud lui-même.
    pub parent_context: bool,
    /// Rangs des nœuds de données de premier niveau ajoutés par l'énoncé (vide si le `when` est
    /// écrit sur le nœud).
    pub added_items: Vec<u32>,
}

/// Données d'un nœud de schéma (réservé à l'implémentation de la crate).
#[derive(Debug, Clone)]
pub(crate) struct NodeData {
    /// Nom local.
    pub name: String,
    /// Nom du module qui définit le nœud.
    pub module: String,
    /// Espace de noms XML de ce module.
    pub ns: String,
    /// Genre.
    pub kind: NodeKind,
    /// `config true`.
    pub config: bool,
    /// Clé de liste.
    pub key: bool,
    /// Parent direct (rang).
    pub parent: Option<u32>,
    /// Enfants directs, dans l'ordre canonique.
    pub children: Vec<u32>,
    /// Clés d'une liste, dans l'ordre de `key`.
    pub keys: Vec<u32>,
    /// `ordered-by user`.
    pub ordered: bool,
    /// `mandatory true` explicite.
    pub mandatory: bool,
    /// `min-elements`.
    pub min: u32,
    /// `max-elements`.
    pub max: Option<u32>,
    /// Valeurs par défaut canoniques.
    pub defaults: Vec<String>,
    /// Cas par défaut d'un choix.
    pub case_default: Option<u32>,
    /// Les `must` du nœud (déviations comprises), dans l'ordre de déclaration.
    pub musts: Vec<XPathConstraint>,
    /// Les `when` qui s'appliquent au nœud (le sien, ceux d'un `uses`, d'un `augment`, d'un
    /// `choice` ou d'un `case` englobant).
    pub whens: Vec<WhenData>,
    /// Les clauses `unique` d'une liste.
    pub uniques: Vec<Vec<String>>,
    /// Type (feuilles et listes de feuilles).
    pub type_: Option<u32>,
    /// Cible du `leafref` de premier niveau.
    pub leafref_target: Option<u32>,
    /// Chemin de schéma texte (calculé par [`Schema::finalize`]).
    pub path: String,
    /// Texte de la clause `description` du nœud, s'il en a une.
    pub description: Option<String>,
}

/// Données d'un type (réservé à l'implémentation de la crate).
#[derive(Debug, Clone)]
pub(crate) struct TypeData {
    /// Genre déclaré.
    pub kind: TypeKind,
    /// `module:typedef` le plus proche.
    pub typedef: Option<String>,
    /// Plages effectives.
    pub ranges: Vec<Range>,
    /// Longueurs effectives.
    pub lengths: Vec<Range>,
    /// Motifs, du plus ancien au plus récent.
    pub patterns: Vec<Pattern>,
    /// Jeton opaque des motifs compilés par libyang (0 : aucun).
    pub token_patterns: usize,
    /// Membres d'énumération.
    pub enums: Vec<(String, i32)>,
    /// Bits, triés par position.
    pub bits: Vec<(String, u32)>,
    /// Membres directs d'une union.
    pub members: Vec<u32>,
    /// Texte du `path` d'un `leafref`.
    pub leafref_path: Option<String>,
    /// Module d'écriture et table de préfixes du `path` d'un `leafref`.
    pub leafref_context: Option<(String, Vec<(String, String)>)>,
    /// Type réel d'un `leafref`.
    pub real: Option<u32>,
    /// Bases d'une `identityref`.
    pub bases: Vec<Identity>,
    /// `require-instance`.
    pub requires_instance: bool,
}

/// Le schéma complet d'un contexte compilé, immuable.
#[derive(Debug)]
pub(crate) struct Schema {
    /// Nœuds, indexés par rang.
    pub nodes: Vec<NodeData>,
    /// Types.
    pub types: Vec<TypeData>,
    /// Données de premier niveau (ni `rpc` ni `notification`, choix traversés).
    pub roots: Vec<u32>,
    /// `rpc` de premier niveau, dans l'ordre des racines.
    pub rpcs: Vec<u32>,
    /// `(parent, "module\0nom")` vers l'enfant de données.
    index: HashMap<(u32, String), u32>,
    /// Identités : pour chacune, ses identités directement dérivées.
    identities: BTreeMap<Identity, Vec<Identity>>,
    /// `(module who définit, name local)` de l'extension vers les rangs des nœuds qui la portent,
    /// dans l'ordre croissant (construit une fois, par [`Schema::finalize`]).
    index_ext: BTreeMap<(String, String), Vec<u32>>,
    /// Instances d'extension, triées par rang de nœud : seuls les nœuds qui en portent y figurent
    /// (un nœud sans extension ne coûte rien).
    extensions: Vec<(u32, Box<[UsageExtension]>)>,
    /// `(module, révision)` vers les `extension` que le module déclare.
    definitions: BTreeMap<(String, Option<String>), Vec<DefinitionExtension>>,
}

fn index_key(module: &str, name: &str) -> String {
    format!("{module}\u{0}{name}")
}

impl Schema {
    /// Termine la construction : chemins, racines, index des enfants.
    ///
    /// `tops` liste les nœuds de premier niveau dans l'ordre canonique (données, `rpc`, puis
    /// `notification`, module par module). Les parents précèdent les enfants dans `nodes`.
    pub(crate) fn finalize(
        mut nodes: Vec<NodeData>,
        types: Vec<TypeData>,
        tops: &[u32],
        identities: BTreeMap<Identity, Vec<Identity>>,
    ) -> Schema {
        for i in 0..nodes.len() {
            let path = {
                let n = &nodes[i];
                let ancestor = Schema::ancestor_data(&nodes, n.parent);
                if matches!(n.kind, NodeKind::Choice | NodeKind::Case) {
                    match ancestor {
                        Some(a) => nodes[a as usize].path.clone(),
                        None => format!("/{}:{}", n.module, n.name),
                    }
                } else {
                    match ancestor {
                        Some(a) => {
                            let p = &nodes[a as usize];
                            if p.module == n.module {
                                format!("{}/{}", p.path, n.name)
                            } else {
                                format!("{}/{}:{}", p.path, n.module, n.name)
                            }
                        }
                        None => format!("/{}:{}", n.module, n.name),
                    }
                }
            };
            nodes[i].path = path;
        }
        let mut schema = Schema {
            nodes,
            types,
            roots: Vec::new(),
            rpcs: Vec::new(),
            index: HashMap::new(),
            identities,
            index_ext: BTreeMap::new(),
            extensions: Vec::new(),
            definitions: BTreeMap::new(),
        };
        let mut flats = Vec::new();
        schema.flatten(tops, &mut flats);
        for &t in &flats {
            let n = &schema.nodes[t as usize];
            let key = (WITHOUT_PARENT, index_key(&n.module, &n.name));
            schema.index.insert(key, t);
        }
        schema.rpcs = flats
            .iter()
            .copied()
            .filter(|&t| matches!(schema.nodes[t as usize].kind, NodeKind::Rpc))
            .collect();
        schema.roots = flats
            .into_iter()
            .filter(|&t| {
                !matches!(
                    schema.nodes[t as usize].kind,
                    NodeKind::Rpc | NodeKind::Notification
                )
            })
            .collect();
        for i in 0..schema.nodes.len() {
            let children = schema.children_data(i as u32);
            for e in children {
                let n = &schema.nodes[e as usize];
                let key = (i as u32, index_key(&n.module, &n.name));
                schema.index.insert(key, e);
            }
        }
        schema
    }

    /// Pose les instances d'extension des nœuds (couples `(rank, instances)` triés par rang, sans
    /// liste vide) et construit l'index `(module, name) -> ranks`.
    pub(crate) fn set_extensions(&mut self, extensions: Vec<(u32, Box<[UsageExtension]>)>) {
        self.index_ext.clear();
        for (rank, list) in &extensions {
            for u in list.iter() {
                let ranks = self
                    .index_ext
                    .entry((u.module().to_owned(), u.name().to_owned()))
                    .or_default();
                // Un nœud n'apparaît qu'une fois, même s'il porte l'extension deux fois.
                if ranks.last() != Some(rank) {
                    ranks.push(*rank);
                }
            }
        }
        self.extensions = extensions;
    }

    /// Pose les `extension` déclarées par chaque module (copiées pendant `compile()`).
    pub(crate) fn set_definitions(
        &mut self,
        definitions: BTreeMap<(String, Option<String>), Vec<DefinitionExtension>>,
    ) {
        self.definitions = definitions;
    }

    /// Rangs (croissants) des nœuds qui portent l'extension `name` du module `module`.
    pub(crate) fn nodes_with_extension(&self, module: &str, name: &str) -> &[u32] {
        self.index_ext
            .get(&(module.to_owned(), name.to_owned()))
            .map_or(&[], Vec::as_slice)
    }

    /// Les `extension` déclarées par le module `(name, révision)`.
    pub(crate) fn definitions(
        &self,
        module: &str,
        revision: Option<&str>,
    ) -> &[DefinitionExtension] {
        self.definitions
            .get(&(module.to_owned(), revision.map(str::to_owned)))
            .map_or(&[], Vec::as_slice)
    }

    fn ancestor_data(nodes: &[NodeData], mut parent: Option<u32>) -> Option<u32> {
        while let Some(p) = parent {
            let n = &nodes[p as usize];
            if n.kind.is_data_node() {
                return Some(p);
            }
            parent = n.parent;
        }
        None
    }

    /// Plus proche ancêtre qui n'est ni `Choice` ni `Case`.
    pub(crate) fn parent_data(&self, i: u32) -> Option<u32> {
        Schema::ancestor_data(&self.nodes, self.nodes[i as usize].parent)
    }

    /// Ajoute à `output` les nœuds de données de `list`, en traversant `Choice` et `Case`.
    fn flatten(&self, list: &[u32], output: &mut Vec<u32>) {
        for &e in list {
            let n = &self.nodes[e as usize];
            if n.kind.is_data_node() {
                output.push(e);
            } else {
                self.flatten(&n.children, output);
            }
        }
    }

    /// Enfants de données de `i`.
    pub(crate) fn children_data(&self, i: u32) -> Vec<u32> {
        let mut output = Vec::new();
        self.flatten(&self.nodes[i as usize].children, &mut output);
        output
    }

    /// Enfant de données `module:name` de `parent` (`None` : premier niveau).
    pub(crate) fn lookup_child(
        &self,
        parent: Option<u32>,
        module: &str,
        name: &str,
    ) -> Option<u32> {
        self.index
            .get(&(parent.unwrap_or(WITHOUT_PARENT), index_key(module, name)))
            .copied()
    }

    /// `(choice, case)` qui contiennent directement le nœud.
    pub(crate) fn parent_choice(&self, i: u32) -> Option<(u32, u32)> {
        let n = &self.nodes[i as usize];
        let parent = n.parent?;
        if n.kind == NodeKind::Case {
            return Some((parent, i));
        }
        let p = &self.nodes[parent as usize];
        if p.kind == NodeKind::Case {
            return Some((p.parent?, parent));
        }
        None
    }

    /// Résout un chemin de schéma texte.
    pub(crate) fn resolve(&self, path: &str) -> Result<u32, YangError> {
        let step = analyze_path(path).map_err(|reason| YangError::InvalidSchemaPath {
            path: path.to_owned(),
            reason,
        })?;
        let missing = || YangError::NodeMissing {
            path: path.to_owned(),
        };
        let mut current: Option<u32> = None;
        for (module, name) in step {
            let module = match (module, current) {
                (Some(m), _) => m,
                (None, Some(c)) => self.nodes[c as usize].module.as_str(),
                (None, None) => return Err(missing()),
            };
            current = Some(
                self.lookup_child(current, module, name)
                    .ok_or_else(missing)?,
            );
        }
        current.ok_or_else(missing)
    }

    /// L'identité existe.
    pub(crate) fn identity_exists(&self, id: &Identity) -> bool {
        self.identities.contains_key(id)
    }

    /// Fermeture transitive triée des identités dérivées de `base` (sans `base`).
    pub(crate) fn derived_all(&self, base: &Identity) -> Vec<Identity> {
        let mut views: BTreeSet<Identity> = BTreeSet::new();
        let mut stack: Vec<&Identity> = vec![base];
        while let Some(current_entry) = stack.pop() {
            if let Some(direct) = self.identities.get(current_entry) {
                for d in direct {
                    if views.insert(d.clone()) {
                        stack.push(d);
                    }
                }
            }
        }
        views.remove(base);
        views.into_iter().collect()
    }

    /// `x` est strictement dérivée de `base`.
    pub(crate) fn is_derived(&self, base: &Identity, x: &Identity) -> bool {
        self.derived_all(base).contains(x)
    }
}

impl<'c> NodeSchema<'c> {
    pub(crate) fn new(ctx: &'c YangContext, idx: u32) -> NodeSchema<'c> {
        NodeSchema { ctx, idx }
    }

    fn schema(&self) -> &'c Schema {
        self.ctx.schema()
    }

    fn d(&self) -> &'c NodeData {
        &self.schema().nodes[self.idx as usize]
    }

    /// Les instances d'extension du nœud (copiées pendant `compile()`).
    pub(crate) fn extensions_data(&self) -> &'c [UsageExtension] {
        let schema = self.schema();
        match schema
            .extensions
            .binary_search_by_key(&self.idx, |(r, _)| *r)
        {
            Ok(i) => &schema.extensions[i].1,
            Err(_) => &[],
        }
    }

    fn neighbor(&self, idx: u32) -> NodeSchema<'c> {
        NodeSchema { ctx: self.ctx, idx }
    }

    fn canonize_internal(&self, text: &str) -> Result<CanonicalValue, YangError> {
        let invalid = |reason: String| YangError::InvalidValue {
            path: self.d().path.clone(),
            value: text.to_owned(),
            reason,
        };
        let Some(t) = self.d().type_ else {
            return Err(invalid(
                "le nœud n'est ni une feuille ni une liste de feuilles".to_owned(),
            ));
        };
        verify_text(text).map_err(invalid)?;
        let r = validate_type(self.ctx, t, self.idx, text).map_err(invalid)?;
        let union_member = if self.schema().types[t as usize].kind == TypeKind::Union {
            r.rank
        } else {
            None
        };
        Ok(CanonicalValue {
            text: r.text,
            kind: r.kind,
            union_member,
        })
    }
}

impl<'c> LeafType<'c> {
    fn d(&self) -> &'c TypeData {
        &self.ctx.schema().types[self.idx as usize]
    }
}

// ---------------------------------------------------------------------------------------------
// Analyse des chemins de schéma
// ---------------------------------------------------------------------------------------------

/// Identifiant YANG : `[A-Za-z_][A-Za-z0-9_.-]*`.
pub(crate) fn is_identifier(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    it.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Un pas de chemin : module éventuel et nom.
type Step<'a> = (Option<&'a str>, &'a str);

/// Découpe un chemin de schéma texte en pas `(module, name)`.
fn analyze_path(path: &str) -> Result<Vec<Step<'_>>, String> {
    if path.len() > PATH_MAX_LENGTH {
        return Err(format!(
            "le chemin dépasse la longueur maximale de {PATH_MAX_LENGTH} octets"
        ));
    }
    if path.is_empty() {
        return Err("le chemin est vide".to_owned());
    }
    let Some(remains) = path.strip_prefix('/') else {
        return Err("le chemin doit commencer par « / » (chemin relatif refusé)".to_owned());
    };
    if remains.is_empty() {
        return Err("le chemin « / » ne désigne aucun nœud".to_owned());
    }
    let mut step = Vec::new();
    for (rank, segment) in remains.split('/').enumerate() {
        if segment.is_empty() {
            return Err("pas vide dans le chemin (« // » ou « / » final)".to_owned());
        }
        let (module, name) = match segment.split_once(':') {
            Some((m, n)) => (Some(m), n),
            None => (None, segment),
        };
        if rank == 0 && module.is_none() {
            return Err(format!(
                "le premier pas « {segment} » doit porter le nom du module"
            ));
        }
        if let Some(m) = module
            && !is_identifier(m)
        {
            return Err(format!("nom de module mal formé dans le pas « {segment} »"));
        }
        if !is_identifier(name) {
            return Err(format!(
                "identifiant mal formé dans le pas « {segment} » (espace, prédicat, joker ou point refusés)"
            ));
        }
        step.push((module, name));
    }
    Ok(step)
}

// ---------------------------------------------------------------------------------------------
// Vérification et mise en forme canonique des valeurs
// ---------------------------------------------------------------------------------------------

/// Caractère autorisé par XML 1.0.
pub(crate) fn character_xml_valid(c: char) -> bool {
    matches!(
        c,
        '\u{9}' | '\u{A}' | '\u{D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

/// Contrôles communs à tous les types : taille et caractères.
fn verify_text(text: &str) -> Result<(), String> {
    if text.len() > VALUE_SIZE_MAX {
        return Err(format!(
            "la valeur dépasse la taille maximale de {VALUE_SIZE_MAX} octets"
        ));
    }
    if let Some(c) = text.chars().find(|&c| !character_xml_valid(c)) {
        return Err(format!(
            "caractère interdit en XML 1.0 (U+{:04X}) dans la valeur",
            u32::from(c)
        ));
    }
    Ok(())
}

/// Résultat interne d'une vérification.
struct Outcome {
    text: String,
    kind: TypeKind,
    rank: Option<usize>,
}

impl Outcome {
    fn simple(text: String, kind: TypeKind) -> Outcome {
        Outcome {
            text,
            kind,
            rank: None,
        }
    }
}

fn validate_type(ctx: &YangContext, t: u32, node: u32, text: &str) -> Result<Outcome, String> {
    let schema = ctx.schema();
    let dt = &schema.types[t as usize];
    match dt.kind {
        TypeKind::Int8
        | TypeKind::Int16
        | TypeKind::Int32
        | TypeKind::Int64
        | TypeKind::Uint8
        | TypeKind::Uint16
        | TypeKind::Uint32
        | TypeKind::Uint64 => {
            validate_integer(dt.kind, text, &dt.ranges).map(|s| Outcome::simple(s, dt.kind))
        }
        TypeKind::Decimal64 { digits } => {
            validate_decimal(digits, text, &dt.ranges).map(|s| Outcome::simple(s, dt.kind))
        }
        TypeKind::Chain => {
            let length = text.chars().count();
            if !in_ranges(length as i128, &dt.lengths) {
                return Err(format!(
                    "longueur {length} caractères hors des longueurs permises {}",
                    describe_ranges(&dt.lengths)
                ));
            }
            if dt.token_patterns != 0 {
                ctx.binding()
                    .verify_patterns(dt.token_patterns, &dt.patterns, text)?;
            }
            Ok(Outcome::simple(text.to_owned(), dt.kind))
        }
        TypeKind::Boolean => match text {
            "true" | "false" => Ok(Outcome::simple(text.to_owned(), dt.kind)),
            _ => Err("un booléen vaut exactement « true » ou « false »".to_owned()),
        },
        TypeKind::Enumeration => {
            if dt.enums.iter().any(|(name, _)| name == text) {
                Ok(Outcome::simple(text.to_owned(), dt.kind))
            } else {
                Err("nom d'énumération inconnu".to_owned())
            }
        }
        TypeKind::Bits => validate_bits(text, &dt.bits).map(|s| Outcome::simple(s, dt.kind)),
        TypeKind::Binary => {
            validate_binary(text, &dt.lengths).map(|s| Outcome::simple(s, dt.kind))
        }
        TypeKind::Empty => {
            if text.is_empty() {
                Ok(Outcome::simple(String::new(), dt.kind))
            } else {
                Err("une valeur de type empty est la chaîne vide".to_owned())
            }
        }
        TypeKind::Identityref => {
            validate_identity(schema, dt, node, text).map(|s| Outcome::simple(s, dt.kind))
        }
        TypeKind::InstanceIdentifier => {
            validate_instance(schema, text)?;
            Ok(Outcome::simple(text.to_owned(), dt.kind))
        }
        TypeKind::Leafref => match dt.real {
            Some(r) => validate_type(ctx, r, node, text),
            None => Err("type réel du leafref inconnu".to_owned()),
        },
        TypeKind::Union => {
            let mut reasons = Vec::new();
            for (rank, &m) in dt.members.iter().enumerate() {
                match validate_type(ctx, m, node, text) {
                    Ok(mut r) => {
                        r.rank = Some(rank);
                        return Ok(r);
                    }
                    Err(e) => reasons.push(format!("membre {rank} : {e}")),
                }
            }
            Err(format!(
                "aucun membre de l'union n'accepte la valeur ({})",
                reasons.join(" ; ")
            ))
        }
    }
}

fn describe_bound(b: &Bound) -> String {
    match *b {
        Bound::Integer(v) => v.to_string(),
        Bound::Decimal { mantissa, digits } => {
            format!("{mantissa}e-{digits}")
        }
    }
}

fn describe_ranges(ranges: &[Range]) -> String {
    let parts: Vec<String> = ranges
        .iter()
        .map(|p| format!("{}..{}", describe_bound(&p.min), describe_bound(&p.max)))
        .collect();
    format!("[{}]", parts.join(" | "))
}

/// La valeur est dans l'une des plages (vide : aucune restriction). Bornes `Integer` et
/// `Decimal` (mantisse) comparées telles quelles.
fn in_ranges(v: i128, ranges: &[Range]) -> bool {
    if ranges.is_empty() {
        return true;
    }
    let value = |b: &Bound| match *b {
        Bound::Integer(x) => x,
        Bound::Decimal { mantissa, .. } => i128::from(mantissa),
    };
    ranges
        .iter()
        .any(|p| value(&p.min) <= v && v <= value(&p.max))
}

/// Sépare un signe optionnel du reste.
fn separate_sign(text: &str) -> (bool, &str) {
    match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    }
}

fn only_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Bornes naturelles d'un type entier.
fn bounds_integer(kind: TypeKind) -> (i128, i128) {
    match kind {
        TypeKind::Int8 => (i128::from(i8::MIN), i128::from(i8::MAX)),
        TypeKind::Int16 => (i128::from(i16::MIN), i128::from(i16::MAX)),
        TypeKind::Int32 => (i128::from(i32::MIN), i128::from(i32::MAX)),
        TypeKind::Int64 => (i128::from(i64::MIN), i128::from(i64::MAX)),
        TypeKind::Uint8 => (0, i128::from(u8::MAX)),
        TypeKind::Uint16 => (0, i128::from(u16::MAX)),
        TypeKind::Uint32 => (0, i128::from(u32::MAX)),
        _ => (0, i128::from(u64::MAX)),
    }
}

/// Entier : `[+-]?[0-9]+`, décimal seulement, dans le type et dans les plages.
fn validate_integer(kind: TypeKind, text: &str, ranges: &[Range]) -> Result<String, String> {
    let (negative, digits) = separate_sign(text);
    if !only_digits(digits) {
        return Err("un entier s'écrit [+-]?[0-9]+ (décimal, sans espace)".to_owned());
    }
    let significant = digits.trim_start_matches('0');
    if significant.len() > 39 {
        return Err("entier hors des bornes du type".to_owned());
    }
    let absolute: i128 = if significant.is_empty() {
        0
    } else {
        significant
            .parse()
            .map_err(|_| "entier hors des bornes du type".to_owned())?
    };
    let v = if negative { -absolute } else { absolute };
    let (min, max) = bounds_integer(kind);
    if v < min || v > max {
        return Err(format!("entier hors des bornes du type [{min}..{max}]"));
    }
    if !in_ranges(v, ranges) {
        return Err(format!(
            "entier hors des plages permises {}",
            describe_ranges(ranges)
        ));
    }
    Ok(v.to_string())
}

/// `decimal64` : `[+-]?[0-9]+(\.[0-9]+)?`, au plus `digits` décimales significatives.
fn validate_decimal(digits: u8, text: &str, ranges: &[Range]) -> Result<String, String> {
    if digits == 0 || digits > 18 {
        return Err("fraction-digits hors de 1..18".to_owned());
    }
    let n = usize::from(digits);
    let (negative, remains) = separate_sign(text);
    let (integer, fraction) = match remains.split_once('.') {
        Some((e, f)) => (e, f),
        None => (remains, ""),
    };
    let form_ok = only_digits(integer) && (!remains.contains('.') || only_digits(fraction));
    if !form_ok {
        return Err("un decimal64 s'écrit [+-]?[0-9]+(\\.[0-9]+)?".to_owned());
    }
    let fraction = fraction.trim_end_matches('0');
    if fraction.len() > n {
        return Err(format!("plus de {n} décimales significatives"));
    }
    let integer = integer.trim_start_matches('0');
    if integer.len() + n > 38 {
        return Err("decimal64 hors des bornes".to_owned());
    }
    let assemble = format!("{integer}{fraction}{}", "0".repeat(n - fraction.len()));
    let absolute: i128 = if assemble.is_empty() {
        0
    } else {
        assemble
            .parse()
            .map_err(|_| "decimal64 hors des bornes".to_owned())?
    };
    let v = if negative { -absolute } else { absolute };
    if v < i128::from(i64::MIN) || v > i128::from(i64::MAX) {
        return Err("decimal64 hors des bornes de i64 mis à l'échelle".to_owned());
    }
    if !in_ranges(v, ranges) {
        return Err(format!(
            "decimal64 hors des plages permises {}",
            describe_ranges(ranges)
        ));
    }
    let scale = 10i128.pow(u32::from(digits));
    let integer_part = v.abs() / scale;
    let decimals = format!("{:0width$}", v.abs() % scale, width = n);
    let decimals = decimals.trim_end_matches('0');
    let decimals = if decimals.is_empty() { "0" } else { decimals };
    let signed = if v < 0 { "-" } else { "" };
    Ok(format!("{signed}{integer_part}.{decimals}"))
}

fn is_ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// `bits` : noms connus séparés par des espaces, sans doublon, triés par position.
fn validate_bits(text: &str, bits: &[(String, u32)]) -> Result<String, String> {
    let mut chosen_items: Vec<&(String, u32)> = Vec::new();
    for word in text.split(is_ascii_space).filter(|m| !m.is_empty()) {
        let Some(b) = bits.iter().find(|(name, _)| name == word) else {
            return Err(format!("bit inconnu « {word} »"));
        };
        if chosen_items.iter().any(|(name, _)| name == word) {
            return Err(format!("bit « {word} » répété"));
        }
        chosen_items.push(b);
    }
    chosen_items.sort_by_key(|(_, position)| *position);
    let names: Vec<&str> = chosen_items.iter().map(|(name, _)| name.as_str()).collect();
    Ok(names.join(" "))
}

fn value_base64(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `binary` : base64 standard avec remplissage, bits de remplissage nuls, longueur décodée.
fn validate_binary(text: &str, lengths: &[Range]) -> Result<String, String> {
    let s: String = text.chars().filter(|&c| !is_ascii_space(c)).collect();
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("base64 invalide : la longueur n'est pas un multiple de 4".to_owned());
    }
    let filling = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if filling > 2 {
        return Err("base64 invalide : trop de caractères de remplissage".to_owned());
    }
    let data = &bytes[..bytes.len() - filling];
    let mut values = Vec::with_capacity(data.len());
    for &b in data {
        match value_base64(b) {
            Some(v) => values.push(v),
            None => return Err("base64 invalide : caractère hors de l'alphabet".to_owned()),
        }
    }
    let bits_null = match filling {
        1 => values.last().map(|v| v & 0b11),
        2 => values.last().map(|v| v & 0b1111),
        _ => Some(0),
    };
    if bits_null != Some(0) {
        return Err("base64 invalide : bits de remplissage non nuls".to_owned());
    }
    let decoded = bytes.len() / 4 * 3 - filling;
    if !in_ranges(decoded as i128, lengths) {
        return Err(format!(
            "longueur décodée {decoded} octets hors des longueurs permises {}",
            describe_ranges(lengths)
        ));
    }
    Ok(s)
}

/// `identityref` : `module:identité` dérivée strictement de toutes les bases.
fn validate_identity(
    schema: &Schema,
    dt: &TypeData,
    node: u32,
    text: &str,
) -> Result<String, String> {
    let (module, name) = match text.split_once(':') {
        Some((m, n)) => (m, n),
        None => (schema.nodes[node as usize].module.as_str(), text),
    };
    let id = Identity::new_value(module, name);
    if !schema.identity_exists(&id) {
        return Err(format!("identité inconnue « {module}:{name} »"));
    }
    for base in &dt.bases {
        if !schema.is_derived(base, &id) {
            return Err(format!(
                "l'identité {id} n'est pas dérivée strictement de la base {base}"
            ));
        }
    }
    Ok(id.to_string())
}

/// Lit `[module:]name` au début de `s` ; rend le pas et le reste.
fn read_step_instance(s: &str) -> Option<(Step<'_>, &str)> {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':')))
        .unwrap_or(s.len());
    let (word, remains) = s.split_at(end);
    let (module, name) = match word.split_once(':') {
        Some((m, n)) => (Some(m), n),
        None => (None, word),
    };
    if module.is_some_and(|m| !is_identifier(m)) || !is_identifier(name) {
        return None;
    }
    Some(((module, name), remains))
}

/// Saute un prédicat `[...]` au début de `s` (qui commence par `[`) ; rend le reste.
fn skip_predicate(s: &str) -> Result<&str, String> {
    let inner = s.strip_prefix('[').unwrap_or(s);
    let mut quote: Option<char> = None;
    let mut end = None;
    for (i, c) in inner.char_indices() {
        match quote {
            Some(g) if c == g => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == ']' => {
                end = Some(i);
                break;
            }
            None => {}
        }
    }
    let Some(end) = end else {
        return Err("prédicat non fermé dans l'instance-identifier".to_owned());
    };
    let content = inner[..end].trim();
    let valid = if only_digits(content) {
        true
    } else {
        let (left, right) = content
            .split_once('=')
            .map_or(("", ""), |(g, d)| (g.trim(), d.trim()));
        let key_ok = left == "." || read_step_instance(left).is_some_and(|(_, r)| r.is_empty());
        let value_ok = right.len() >= 2
            && ((right.starts_with('\'') && right.ends_with('\''))
                || (right.starts_with('"') && right.ends_with('"')));
        key_ok && value_ok
    };
    if !valid {
        return Err(format!("prédicat invalide « [{content}] »"));
    }
    Ok(&inner[end + 1..])
}

/// `instance-identifier` : syntaxe RFC 7950 §9.13, chaque pas désigne un nœud du schéma.
fn validate_instance(schema: &Schema, text: &str) -> Result<(), String> {
    if !text.starts_with('/') {
        return Err("un instance-identifier commence par « / »".to_owned());
    }
    let mut remains = text;
    let mut current: Option<u32> = None;
    while let Some(after) = remains.strip_prefix('/') {
        let Some(((module, name), sequence)) = read_step_instance(after) else {
            return Err("pas mal formé dans l'instance-identifier".to_owned());
        };
        let module = match (module, current) {
            (Some(m), _) => m,
            (None, Some(c)) => schema.nodes[c as usize].module.as_str(),
            (None, None) => {
                return Err("le premier pas doit porter le nom du module".to_owned());
            }
        };
        let Some(n) = schema.lookup_child(current, module, name) else {
            return Err(format!("nœud de schéma inconnu « {module}:{name} »"));
        };
        current = Some(n);
        remains = sequence;
        while remains.starts_with('[') {
            remains = skip_predicate(remains)?;
        }
    }
    if remains.is_empty() && current.is_some() {
        Ok(())
    } else {
        Err("caractères inattendus dans l'instance-identifier".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(min: i128, max: i128) -> Range {
        Range::integers(min, max)
    }

    #[test]
    fn valid_path_splits_steps() {
        let step = analyze_path("/m:a/b/n:c").unwrap();
        assert_eq!(step, [(Some("m"), "a"), (None, "b"), (Some("n"), "c")]);
    }

    #[test]
    fn invalid_path_rejects_each_case() {
        for bad in [
            "", "/", "a/b", "/a", "//", "/m:a/", "/m:a//b", "/m:a[1]", "/m:a/*", "/m:a/..",
            "/m:a/.", "/m:a/ b", "/m:1a", "/1:a", "/m:a:b",
        ] {
            assert!(analyze_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn path_too_long() {
        let limit = format!("/m:{}", "a".repeat(PATH_MAX_LENGTH - 3));
        assert_eq!(limit.len(), PATH_MAX_LENGTH);
        assert!(analyze_path(&limit).is_ok());
        let too_much = format!("{limit}a");
        assert!(analyze_path(&too_much).is_err());
    }

    #[test]
    fn identifier() {
        assert!(is_identifier("a"));
        assert!(is_identifier("_a-b.c9"));
        assert!(!is_identifier(""));
        assert!(!is_identifier("9a"));
        assert!(!is_identifier("a b"));
        assert!(!is_identifier("-a"));
    }

    #[test]
    fn characters_xml() {
        assert!(character_xml_valid('a'));
        assert!(character_xml_valid('\t'));
        assert!(character_xml_valid('é'));
        assert!(character_xml_valid('\u{10000}'));
        assert!(!character_xml_valid('\0'));
        assert!(!character_xml_valid('\u{1}'));
        assert!(!character_xml_valid('\u{FFFE}'));
        assert!(verify_text("ok").is_ok());
        assert!(verify_text("a\0b").is_err());
        assert!(verify_text(&"a".repeat(VALUE_SIZE_MAX)).is_ok());
        assert!(verify_text(&"a".repeat(VALUE_SIZE_MAX + 1)).is_err());
    }

    #[test]
    fn integers() {
        let g = TypeKind::Uint16;
        assert_eq!(validate_integer(g, "+1500", &[]).unwrap(), "1500");
        assert_eq!(validate_integer(g, "0068", &[p(68, 9216)]).unwrap(), "68");
        assert!(validate_integer(g, "67", &[p(68, 9216)]).is_err());
        assert!(validate_integer(g, "9217", &[p(68, 9216)]).is_err());
        assert!(validate_integer(g, "65536", &[]).is_err());
        assert!(validate_integer(g, "-1", &[]).is_err());
        assert_eq!(validate_integer(TypeKind::Int8, "-0", &[]).unwrap(), "0");
        assert_eq!(
            validate_integer(TypeKind::Int8, "-128", &[]).unwrap(),
            "-128"
        );
        assert!(validate_integer(TypeKind::Int8, "-129", &[]).is_err());
        assert_eq!(validate_integer(TypeKind::Int8, "127", &[]).unwrap(), "127");
        assert!(validate_integer(TypeKind::Int8, "128", &[]).is_err());
        assert_eq!(
            validate_integer(TypeKind::Uint64, "18446744073709551615", &[]).unwrap(),
            "18446744073709551615"
        );
        assert!(validate_integer(TypeKind::Uint64, "18446744073709551616", &[]).is_err());
        assert_eq!(
            validate_integer(TypeKind::Int64, "-9223372036854775808", &[]).unwrap(),
            "-9223372036854775808"
        );
        assert!(validate_integer(TypeKind::Int64, &"9".repeat(60), &[]).is_err());
        for bad in ["", "+", "-", "0x10", " 1", "1 ", "1_0", "1.5", "abc"] {
            assert!(validate_integer(g, bad, &[]).is_err(), "{bad:?}");
        }
        let ranges = [p(1, 5), p(10, 20)];
        assert!(validate_integer(g, "7", &ranges).is_err());
        assert!(validate_integer(g, "10", &ranges).is_ok());
        assert!(validate_integer(g, "5", &ranges).is_ok());
    }

    #[test]
    fn decimal() {
        let range = Range {
            min: Bound::Decimal {
                mantissa: 0,
                digits: 2,
            },
            max: Bound::Decimal {
                mantissa: 1_000_000,
                digits: 2,
            },
        };
        let d = |t: &str| validate_decimal(2, t, &[range]);
        assert_eq!(d("1.50").unwrap(), "1.5");
        assert_eq!(d("7").unwrap(), "7.0");
        assert_eq!(d("0").unwrap(), "0.0");
        assert_eq!(d("-0.0").unwrap(), "0.0");
        assert_eq!(d("-0").unwrap(), "0.0");
        assert_eq!(d("+7.25").unwrap(), "7.25");
        assert_eq!(d("10000").unwrap(), "10000.0");
        assert_eq!(d("007.100").unwrap(), "7.1");
        assert_eq!(d("00.5").unwrap(), "0.5");
        assert_eq!(d("12.340").unwrap(), "12.34");
        assert_eq!(d("1.200").unwrap(), "1.2");
        assert_eq!(d("0.05").unwrap(), "0.05");
        for bad in [
            "1.234", "10000.01", "-1", ".5", "5.", "1,5", "", "abc", "1e3", "NaN", " 1.5",
            "1.2345", "+", "-.5",
        ] {
            assert!(d(bad).is_err(), "{bad:?}");
        }
        assert_eq!(validate_decimal(3, "-12.340", &[]).unwrap(), "-12.34");
        assert_eq!(
            validate_decimal(18, "1.000000000000000001", &[]).unwrap(),
            "1.000000000000000001"
        );
        assert!(validate_decimal(18, "99999999999.0", &[]).is_err());
        assert!(validate_decimal(0, "1", &[]).is_err());
        assert!(validate_decimal(19, "1", &[]).is_err());
    }

    #[test]
    fn bits() {
        let b = vec![
            ("zeta".to_owned(), 0),
            ("alpha".to_owned(), 3),
            ("mu".to_owned(), 2),
        ];
        assert_eq!(validate_bits("alpha zeta mu", &b).unwrap(), "zeta mu alpha");
        assert_eq!(validate_bits("mu alpha", &b).unwrap(), "mu alpha");
        assert_eq!(validate_bits("", &b).unwrap(), "");
        assert_eq!(validate_bits(" zeta\tmu\n", &b).unwrap(), "zeta mu");
        assert!(validate_bits("zeta zeta", &b).is_err());
        assert!(validate_bits("inconnu", &b).is_err());
        assert!(validate_bits("zeta inconnu", &b).is_err());
    }

    #[test]
    fn binary() {
        assert_eq!(validate_binary("AAEC", &[]).unwrap(), "AAEC");
        assert_eq!(validate_binary("AA EC", &[]).unwrap(), "AAEC");
        assert_eq!(validate_binary("AAE=", &[]).unwrap(), "AAE=");
        assert_eq!(validate_binary("AA==", &[]).unwrap(), "AA==");
        assert_eq!(validate_binary("", &[]).unwrap(), "");
        assert!(validate_binary("AAF=", &[]).is_err());
        assert!(validate_binary("AB==", &[]).is_err());
        assert!(validate_binary("***", &[]).is_err());
        assert!(validate_binary("AAE", &[]).is_err());
        assert!(validate_binary("A===", &[]).is_err());
        assert!(validate_binary("AA=A", &[]).is_err());
        assert!(validate_binary("AAEC", &[p(1, 2)]).is_err());
        assert!(validate_binary("AAEC", &[p(3, 3)]).is_ok());
        assert!(validate_binary("AAE=", &[p(2, 2)]).is_ok());
        assert!(validate_binary("AA==", &[p(1, 1)]).is_ok());
    }

    #[test]
    fn instance_predicates() {
        assert_eq!(skip_predicate("[nom='a']/x").unwrap(), "/x");
        assert_eq!(skip_predicate("[ m:nom = \"a]b\" ]").unwrap(), "");
        assert_eq!(skip_predicate("[.='v']").unwrap(), "");
        assert_eq!(skip_predicate("[12]").unwrap(), "");
        assert!(skip_predicate("[nom='a'").is_err());
        assert!(skip_predicate("[nom=a]").is_err());
        assert!(skip_predicate("[=\"a\"]").is_err());
        assert!(skip_predicate("[]").is_err());
        assert!(skip_predicate("[nom ou 'a']").is_err());
    }

    #[test]
    fn step_instance() {
        assert_eq!(
            read_step_instance("m:a/b").unwrap(),
            ((Some("m"), "a"), "/b")
        );
        assert_eq!(read_step_instance("a[x]").unwrap(), ((None, "a"), "[x]"));
        assert!(read_step_instance("1a").is_none());
        assert!(read_step_instance("").is_none());
        assert!(read_step_instance("m:").is_none());
    }

    fn node(name: &str, module: &str, kind: NodeKind, parent: Option<u32>) -> NodeData {
        NodeData {
            name: name.to_owned(),
            module: module.to_owned(),
            ns: format!("urn:{module}"),
            kind,
            config: true,
            key: false,
            parent,
            children: Vec::new(),
            keys: Vec::new(),
            ordered: false,
            mandatory: false,
            min: 0,
            max: None,
            defaults: Vec::new(),
            case_default: None,
            musts: Vec::new(),
            whens: Vec::new(),
            uniques: Vec::new(),
            type_: None,
            leafref_target: None,
            path: String::new(),
            description: None,
        }
    }

    /// Schéma jouet : `/m:c/{choice/{case/f}, n:h}` et un `rpc` de premier niveau.
    fn toy() -> Schema {
        let mut n = vec![
            node("c", "m", NodeKind::Container { presence: false }, None),
            node("choix", "m", NodeKind::Choice, Some(0)),
            node("cas", "m", NodeKind::Case, Some(1)),
            node("f", "m", NodeKind::Leaf, Some(2)),
            node("h", "n", NodeKind::Leaf, Some(0)),
            node("r", "m", NodeKind::Rpc, None),
            node("input", "m", NodeKind::Entry, Some(5)),
            node("x", "m", NodeKind::Leaf, Some(6)),
        ];
        n[0].children = vec![1, 4];
        n[1].children = vec![2];
        n[2].children = vec![3];
        n[5].children = vec![6];
        n[6].children = vec![7];
        let mut ident = BTreeMap::new();
        let a = Identity::new_value("m", "a");
        let b = Identity::new_value("m", "b");
        let c = Identity::new_value("m", "c");
        ident.insert(a.clone(), vec![b.clone()]);
        ident.insert(b.clone(), vec![c.clone()]);
        ident.insert(c, Vec::new());
        Schema::finalize(n, Vec::new(), &[0, 5], ident)
    }

    #[test]
    fn paths_and_toy_schema_index() {
        let s = toy();
        let paths: Vec<&str> = s.nodes.iter().map(|n| n.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/m:c",
                "/m:c",
                "/m:c",
                "/m:c/f",
                "/m:c/n:h",
                "/m:r",
                "/m:r/input",
                "/m:r/input/x"
            ]
        );
        assert_eq!(s.roots, [0]);
        assert_eq!(s.resolve("/m:c/f").unwrap(), 3);
        assert_eq!(s.resolve("/m:c/m:f").unwrap(), 3);
        assert_eq!(s.resolve("/m:c/n:h").unwrap(), 4);
        assert_eq!(s.resolve("/m:r/input/x").unwrap(), 7);
        assert!(matches!(
            s.resolve("/m:c/h"),
            Err(YangError::NodeMissing { .. })
        ));
        assert!(matches!(
            s.resolve("/m:c/choix"),
            Err(YangError::NodeMissing { .. })
        ));
        assert!(matches!(
            s.resolve("/z:c"),
            Err(YangError::NodeMissing { .. })
        ));
        assert!(matches!(
            s.resolve("c"),
            Err(YangError::InvalidSchemaPath { .. })
        ));
        assert_eq!(s.children_data(0), [3, 4]);
        assert_eq!(s.parent_data(3), Some(0));
        assert_eq!(s.parent_data(2), Some(0));
        assert_eq!(s.parent_data(0), None);
        assert_eq!(s.parent_choice(3), Some((1, 2)));
        assert_eq!(s.parent_choice(2), Some((1, 2)));
        assert_eq!(s.parent_choice(4), None);
        assert_eq!(s.parent_choice(0), None);
        assert_eq!(s.lookup_child(Some(0), "m", "f"), Some(3));
        assert_eq!(s.lookup_child(None, "m", "r"), Some(5));
        assert_eq!(s.lookup_child(Some(0), "m", "choix"), None);
    }

    #[test]
    fn first_level_choice_has_clean_path() {
        let mut n = vec![
            node("ch", "m", NodeKind::Choice, None),
            node("cas", "m", NodeKind::Case, Some(0)),
            node("f", "m", NodeKind::Leaf, Some(1)),
        ];
        n[0].children = vec![1];
        n[1].children = vec![2];
        let s = Schema::finalize(n, Vec::new(), &[0], BTreeMap::new());
        assert_eq!(s.nodes[0].path, "/m:ch");
        assert_eq!(s.nodes[1].path, "/m:cas");
        assert_eq!(s.nodes[2].path, "/m:f");
        assert_eq!(s.roots, [2]);
        assert_eq!(s.resolve("/m:f").unwrap(), 2);
    }

    #[test]
    fn identities_derived() {
        let s = toy();
        let a = Identity::new_value("m", "a");
        let b = Identity::new_value("m", "b");
        let c = Identity::new_value("m", "c");
        assert_eq!(s.derived_all(&a), [b.clone(), c.clone()]);
        assert_eq!(s.derived_all(&b), std::slice::from_ref(&c));
        assert!(s.derived_all(&c).is_empty());
        assert!(s.derived_all(&Identity::new_value("m", "z")).is_empty());
        assert!(s.is_derived(&a, &c));
        assert!(!s.is_derived(&a, &a));
        assert!(!s.is_derived(&c, &a));
        assert!(s.identity_exists(&a));
        assert!(!s.identity_exists(&Identity::new_value("m", "z")));
    }

    #[test]
    fn instance_identifier_on_toy_schema() {
        let s = toy();
        assert!(validate_instance(&s, "/m:c/f").is_ok());
        assert!(validate_instance(&s, "/m:c[x='1']/f").is_ok());
        assert!(validate_instance(&s, "/m:c/n:h").is_ok());
        assert!(validate_instance(&s, "/m:c/f[1]").is_ok());
        assert!(validate_instance(&s, "/m:c/h").is_err());
        assert!(validate_instance(&s, "/c/f").is_err());
        assert!(validate_instance(&s, "m:c").is_err());
        assert!(validate_instance(&s, "/").is_err());
        assert!(validate_instance(&s, "/m:c/").is_err());
        assert!(validate_instance(&s, "/m:c/inconnu").is_err());
        assert!(validate_instance(&s, "/m:c[").is_err());
        assert!(validate_instance(&s, "/m:c f").is_err());
    }
}
