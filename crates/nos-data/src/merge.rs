//! Édition de configuration au sens de `<edit-config>` (contrat de WP102).
//!
//! Une [`Edition`] est le contenu d'un `<config>` : un arbre de [`NodeEdition`] portant des
//! opérations (RFC 6241 §7.2) et des attributs `insert` / `key` / `value` (RFC 7950 §7.7.9, §7.8.6).
//! C'est ce que le codec XML lit et écrit, ce que `Difference::in_revision` produit, et ce que
//! [`apply_edition`] applique à un [`DataTree`].
//!
//! # Forme canonique d'une édition
//!
//! Les types sont des **données simples à champs publics**. Pour que le codec, la différence et
//! l'application s'accordent, une édition est dite *canonique* si :
//!
//! - **E1** le `path` d'un nœud est son chemin absolu normalisé ; le chemin de chaque enfant est
//!   celui de son parent prolongé d'un pas ;
//! - **E2** un nœud de liste a pour premiers enfants ses feuilles clés, dans l'ordre de `key`, chacune
//!   avec `operation: None`, `insertion: None`, `value: Some(..)` et le même contenu que le prédicat
//!   du chemin ; les autres enfants suivent, dans l'ordre de l'édition ;
//! - **E3** `value` vaut `None` pour un conteneur et pour une liste ; pour une entrée de liste de
//!   feuilles, `Some(v)` avec `v` égale à la valeur du prédicat du chemin ; pour une feuille, `Some(v)`,
//!   sauf si l'opération portée par le nœud lui-même est `delete` ou `remove` : alors `None` est
//!   permis (`None` signifie « quelle que soit sa valeur ») ;
//! - **E4** les enfants d'un nœud ont des chemins deux à deux différents.
//!
//! `Edition::add` et le décodeur XML produisent des éditions canoniques ; `apply_edition`
//! refuse les autres (`IncompatibleKind`, `InvalidPredicate`, `DuplicatedItem`).
//!
//! # Règles de `apply_edition`
//!
//! Voir la documentation de la fonction.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::context::{YangContext, SchemaFingerprint};
use nos_yang::schema::{NodeKind, NodeSchema};

use crate::tree::{DataTree, Position, Subtree, NodeView};
use crate::path::{
    DataPath, Step, ResolvedStep, Predicate, with_path, resolve_from_context,
    predicate_text,
};
use crate::errors::DataError;
use crate::value::DataValue;

/// Opération portée par un nœud (`nc:operation`, RFC 6241 §7.2).
///
/// ```
/// use nos_data::merge::OperationKind;
///
/// assert_eq!(OperationKind::Merge.xml_name(), "merge");
/// assert_eq!(OperationKind::from_xml("remove"), Some(OperationKind::Removal));
/// assert_eq!(OperationKind::from_xml("none"), None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationKind {
    /// `merge`.
    Merge,
    /// `replace`.
    Replacement,
    /// `create`.
    Creation,
    /// `delete`.
    Erasure,
    /// `remove`.
    Removal,
}

impl OperationKind {
    /// Valeur de l'attribut XML : `merge`, `replace`, `create`, `delete`, `remove`.
    ///
    /// ```
    /// use nos_data::merge::OperationKind;
    ///
    /// assert_eq!(OperationKind::Erasure.xml_name(), "delete");
    /// ```
    pub fn xml_name(&self) -> &'static str {
        match self {
            OperationKind::Merge => "merge",
            OperationKind::Replacement => "replace",
            OperationKind::Creation => "create",
            OperationKind::Erasure => "delete",
            OperationKind::Removal => "remove",
        }
    }

    /// Lit la valeur de l'attribut XML (sensible à la casse) ; `None` si ce n'est pas l'une des cinq
    /// opérations (`none` n'est pas une opération de nœud).
    ///
    /// ```
    /// use nos_data::merge::OperationKind;
    ///
    /// assert_eq!(OperationKind::from_xml("create"), Some(OperationKind::Creation));
    /// assert_eq!(OperationKind::from_xml("Merge"), None);
    /// ```
    pub fn from_xml(text: &str) -> Option<OperationKind> {
        match text {
            "merge" => Some(OperationKind::Merge),
            "replace" => Some(OperationKind::Replacement),
            "create" => Some(OperationKind::Creation),
            "delete" => Some(OperationKind::Erasure),
            "remove" => Some(OperationKind::Removal),
            _ => None,
        }
    }
}

/// Opération par défaut d'un `<edit-config>` (`default-operation`, RFC 6241 §7.2).
///
/// ```
/// use nos_data::merge::DefaultOperation;
///
/// assert_eq!(DefaultOperation::NoneEntry.xml_name(), "none");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DefaultOperation {
    /// `merge` (valeur par défaut du protocole).
    #[default]
    Merge,
    /// `replace`.
    Replacement,
    /// `none`.
    NoneEntry,
}

impl DefaultOperation {
    /// Valeur du paramètre XML : `merge`, `replace`, `none`.
    ///
    /// ```
    /// use nos_data::merge::DefaultOperation;
    ///
    /// assert_eq!(DefaultOperation::default().xml_name(), "merge");
    /// ```
    pub fn xml_name(&self) -> &'static str {
        match self {
            DefaultOperation::Merge => "merge",
            DefaultOperation::Replacement => "replace",
            DefaultOperation::NoneEntry => "none",
        }
    }
}

/// Opération utilisée pour les suppressions envoyées à un équipement.
///
/// `Delete` (défaut) : un écart de l'équipement (nœud déjà absent) fait échouer l'envoi au lieu
/// d'être masqué. `Remove` : tolère l'absence.
///
/// ```
/// use nos_data::merge::{OperationKind, Deletion};
///
/// assert_eq!(Deletion::default(), Deletion::Delete);
/// assert_eq!(OperationKind::from(Deletion::Remove), OperationKind::Removal);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Deletion {
    /// `delete`.
    #[default]
    Delete,
    /// `remove`.
    Remove,
}

impl From<Deletion> for OperationKind {
    /// `Delete` donne `Erasure`, `Remove` donne `Removal`.
    fn from(s: Deletion) -> OperationKind {
        match s {
            Deletion::Delete => OperationKind::Erasure,
            Deletion::Remove => OperationKind::Removal,
        }
    }
}

/// Attributs `yang:insert` et `yang:key` / `yang:value` d'un nœud.
///
/// `Position::First` s'écrit `insert="first"`, `Last` `insert="last"`, `Before` `before`, `After`
/// `after` ; `Before` et `After` portent `yang:key` (liste : `Predicate::Keys`) ou `yang:value` (liste
/// de feuilles : `Predicate::DataValue`).
///
/// ```
/// use nos_data::tree::Position;
/// use nos_data::merge::Insertion;
///
/// let i = Insertion { position: Position::Last };
/// assert_eq!(i.position, Position::Last);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insertion {
    /// Où placer l'entrée.
    pub position: Position,
}

/// Un nœud d'une édition (voir la forme canonique dans la documentation du module).
///
/// ```
/// use nos_data::path::{DataPath, Step};
/// use nos_data::merge::{OperationKind, NodeEdition};
/// use nos_data::value::DataValue;
///
/// let n = NodeEdition {
///     path: DataPath::root().join(Step::simple(Some("ex-reseau"), "reseau")),
///     value: None,
///     operation: Some(OperationKind::Replacement),
///     insertion: None,
///     children: Vec::new(),
/// };
/// assert!(n.children.is_empty());
/// let _ = DataValue::Empty;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEdition {
    /// Chemin absolu normalisé du nœud (E1).
    pub path: DataPath,
    /// Valeur d'une feuille ou d'une entrée de liste de feuilles (E3).
    pub value: Option<DataValue>,
    /// Opération portée par ce nœud (`nc:operation`) ; `None` : hérite de l'ancêtre le plus proche
    /// qui en porte une, sinon de l'opération par défaut.
    pub operation: Option<OperationKind>,
    /// `yang:insert` et `yang:key` / `yang:value`, pour une entrée d'une liste ou d'une liste de
    /// feuilles `ordered-by user` seulement.
    pub insertion: Option<Insertion>,
    /// Enfants, dans l'ordre des éléments XML (il compte pour les listes `ordered-by user`).
    pub children: Vec<NodeEdition>,
}

/// Édition : le contenu d'un `<config>`.
///
/// Deux éditions sont égales si leurs `roots` sont égales (le schéma n'entre pas dans la
/// comparaison).
///
/// ```no_run
/// use nos_data::merge::Edition;
/// # fn exemple(ctx: std::sync::Arc<nos_yang::context::YangContext>) {
/// let e = Edition::new_value(ctx);
/// assert!(e.is_empty());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Edition {
    /// Schéma contre lequel l'édition a été construite.
    pub schema: Arc<YangContext>,
    /// Nœuds de premier niveau, dans l'ordre des éléments XML.
    pub roots: Vec<NodeEdition>,
}

impl PartialEq for Edition {
    /// Compare les champs `roots`.
    fn eq(&self, other: &Edition) -> bool {
        self.roots == other.roots
    }
}

impl Eq for Edition {}

impl Edition {
    /// Édition vide.
    ///
    /// ```no_run
    /// # fn exemple(ctx: std::sync::Arc<nos_yang::context::YangContext>) {
    /// let e = nos_data::merge::Edition::new_value(ctx);
    /// assert!(e.roots.is_empty());
    /// # }
    /// ```
    pub fn new_value(schema: Arc<YangContext>) -> Edition {
        Edition {
            schema,
            roots: Vec::new(),
        }
    }

    /// `true` s'il n'y a aucune racine.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::merge::Edition) { assert_eq!(e.is_empty(), e.roots.is_empty()); }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Empreinte du schéma de l'édition.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::merge::Edition) { let _x = e.fingerprint_schema(); }
    /// ```
    pub fn fingerprint_schema(&self) -> SchemaFingerprint {
        self.schema.fingerprint()
    }

    /// Ajoute le nœud désigné par `path` avec l'opération, la valeur et l'insertion données.
    ///
    /// `path` est résolu (`DataPath::resolve`) puis les nœuds intermédiaires manquants sont
    /// créés **sans opération** ; les nœuds ancêtres déjà présents sont réutilisés. Chaque nœud de
    /// liste créé reçoit ses feuilles clés en premiers enfants (E2). Le nouveau nœud est ajouté
    /// **en dernier** parmi les enfants de son parent (après les clés). Si le nœud est une entrée de
    /// liste, ses clés sont créées aussi (le nœud est alors canonique sans autre appel).
    ///
    /// Erreurs : résolution du chemin ; `DuplicatedItem` si un nœud existe déjà à ce chemin ;
    /// `InvalidValue` (valeur non conforme au type) ; `IncompatibleKind` (valeur sur un
    /// conteneur ou une liste ; `value: None` sur une feuille avec une opération autre que
    /// `Erasure` / `Removal` ; valeur différente du prédicat pour une entrée de liste de
    /// feuilles) ; `UnknownAttribute { attribute: "insert" }` si le nœud n'est pas une entrée d'une
    /// liste ou liste de feuilles `ordered-by user` ; `InvalidAttribute` pour une position dont le
    /// prédicat ne convient pas. Atomique.
    ///
    /// ```no_run
    /// # fn exemple(e: &mut nos_data::merge::Edition) -> Result<(), nos_data::errors::DataError> {
    /// use nos_data::path::DataPath;
    /// use nos_data::merge::OperationKind;
    /// use nos_data::value::DataValue;
    /// let c = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']/mtu")?;
    /// e.add(&c, Some(OperationKind::Replacement), Some(DataValue::Uint16(1500)), None)?;
    /// # Ok(()) }
    /// ```
    pub fn add(
        &mut self,
        path: &DataPath,
        operation: Option<OperationKind>,
        value: Option<DataValue>,
        insertion: Option<Insertion>,
    ) -> Result<(), DataError> {
        let step = resolve_from_context(path.steps(), &self.schema)?;
        let Some(last) = step.last() else {
            return Err(DataError::IncompatibleKind {
                path: DataPath::root(),
                reason: "la racine n'est pas un nœud".to_owned(),
            });
        };
        let normalized_path =
            DataPath::from_steps(step.iter().map(|p| p.step.clone()).collect());
        let node = last.node;

        match node.kind() {
            NodeKind::Container { .. } | NodeKind::List => {
                if value.is_some() {
                    return Err(DataError::IncompatibleKind {
                        path: normalized_path,
                        reason: "un conteneur ou une liste ne porte pas de valeur".to_owned(),
                    });
                }
            }
            NodeKind::Leaf => match &value {
                None => {
                    if !matches!(
                        operation,
                        Some(OperationKind::Erasure | OperationKind::Removal)
                    ) {
                        return Err(DataError::IncompatibleKind {
                            path: normalized_path,
                            reason: "valeur obligatoire pour une feuille".to_owned(),
                        });
                    }
                }
                Some(v) => {
                    v.conforms_to(node)
                        .map_err(|e| with_path(e, normalized_path.clone()))?;
                    verify_instance(&self.schema, v, &normalized_path)?;
                }
            },
            NodeKind::LeavesList => match &value {
                None => {
                    return Err(DataError::IncompatibleKind {
                        path: normalized_path,
                        reason: "valeur obligatoire pour une entrée de liste de feuilles"
                            .to_owned(),
                    });
                }
                Some(v) => {
                    v.conforms_to(node)
                        .map_err(|e| with_path(e, normalized_path.clone()))?;
                    verify_instance(&self.schema, v, &normalized_path)?;
                    if last.keys.first() != Some(v) {
                        return Err(DataError::IncompatibleKind {
                            path: normalized_path,
                            reason: "la valeur diffère du prédicat de l'entrée".to_owned(),
                        });
                    }
                }
            },
            _ => {
                return Err(DataError::IncompatibleKind {
                    path: normalized_path,
                    reason: "genre de nœud non supporté".to_owned(),
                });
            }
        }

        if let Some(ins) = &insertion {
            if !matches!(node.kind(), NodeKind::List | NodeKind::LeavesList)
                || !node.ordered_by_user()
            {
                return Err(DataError::UnknownAttribute {
                    path: normalized_path,
                    attribute: "insert".to_owned(),
                });
            }
            validate_position(node, &ins.position, &normalized_path, &last.keys)?;
        }

        if find_node_edition(&self.roots, &normalized_path).is_some() {
            return Err(DataError::DuplicatedItem {
                path: normalized_path,
            });
        }

        insert_into_roots(&mut self.roots, &step, operation, value, insertion);
        Ok(())
    }
}

/// Cherche récursivement un nœud de même chemin dans un sous-arbre d'édition.
fn find_node_edition<'a>(
    nodes: &'a [NodeEdition],
    path: &DataPath,
) -> Option<&'a NodeEdition> {
    for n in nodes {
        if n.path == *path {
            return Some(n);
        }
        if path.steps().starts_with(n.path.steps())
            && let Some(found) = find_node_edition(&n.children, path)
        {
            return Some(found);
        }
    }
    None
}

/// Insère les pas manquants dans les racines de l'édition.
fn insert_into_roots(
    roots: &mut Vec<NodeEdition>,
    step: &[ResolvedStep<'_>],
    operation: Option<OperationKind>,
    value: Option<DataValue>,
    insertion: Option<Insertion>,
) {
    let mut current_list = roots;
    let mut accumulated_steps = Vec::with_capacity(step.len());

    for (i, p) in step.iter().enumerate() {
        accumulated_steps.push(p.step.clone());
        let current_path = DataPath::from_steps(accumulated_steps.clone());
        let is_last = i + 1 == step.len();

        let pos = current_list
            .iter()
            .position(|n| n.path == current_path);
        match pos {
            Some(idx) => {
                current_list = &mut current_list[idx].children;
            }
            None => {
                let op = if is_last { operation } else { None };
                let val = if is_last { value.clone() } else { None };
                let ins = if is_last { insertion.clone() } else { None };

                let mut children = Vec::new();
                if p.node.kind() == NodeKind::List {
                    for (cle_noeud, cle_valeur) in p.node.keys().into_iter().zip(&p.keys) {
                        let child_key = current_path
                            .join(Step::simple(Some(cle_noeud.module()), cle_noeud.name()));
                        children.push(NodeEdition {
                            path: child_key,
                            value: Some(cle_valeur.clone()),
                            operation: None,
                            insertion: None,
                            children: Vec::new(),
                        });
                    }
                }

                let new = NodeEdition {
                    path: current_path,
                    value: val,
                    operation: op,
                    insertion: ins,
                    children,
                };
                current_list.push(new);
                let last_idx = current_list.len() - 1;
                current_list = &mut current_list[last_idx].children;
            }
        }
    }
}

/// Valide une position pour l'attribut `insert` et extrait ses clés de référence.
fn keys_of_predicate(
    node: NodeSchema<'_>,
    predicate: &Predicate,
    path: &DataPath,
) -> Result<Vec<DataValue>, DataError> {
    let invalid = |attribute: &str| DataError::InvalidAttribute {
        path: path.clone(),
        attribute: attribute.to_owned(),
        value: predicate_text(predicate),
    };
    match (node.kind(), predicate) {
        (NodeKind::LeavesList, Predicate::DataValue(text)) => {
            DataValue::from_lexical(node, text)
                .map(|value| vec![value])
                .map_err(|_| invalid("value"))
        }
        (NodeKind::LeavesList, _) => Err(invalid("value")),
        (NodeKind::List, Predicate::Keys(pairs)) => {
            let keys = node.keys();
            if pairs.len() != keys.len() {
                return Err(invalid("key"));
            }
            keys.iter()
                .map(|key| {
                    let (_, text) = pairs
                        .iter()
                        .find(|(name, _)| name == key.name())
                        .ok_or_else(|| invalid("key"))?;
                    DataValue::from_lexical(*key, text).map_err(|_| invalid("key"))
                })
                .collect()
        }
        _ => Err(invalid("key")),
    }
}

/// Valide une position d'insertion pour une entrée de liste ou de liste de feuilles.
fn validate_position(
    node: NodeSchema<'_>,
    position: &Position,
    path: &DataPath,
    current_keys: &[DataValue],
) -> Result<(), DataError> {
    match position {
        Position::First | Position::Last => Ok(()),
        Position::Before(p) | Position::After(p) => {
            let ref_keys = keys_of_predicate(node, p, path)?;
            if ref_keys == current_keys {
                let attr = if node.kind() == NodeKind::List {
                    "key"
                } else {
                    "value"
                };
                return Err(DataError::InvalidAttribute {
                    path: path.clone(),
                    attribute: attr.to_owned(),
                    value: predicate_text(p),
                });
            }
            Ok(())
        }
    }
}

/// Vérifie qu'une valeur `instance-identifier` est sous sa forme normalisée.
fn verify_instance(
    schema: &YangContext,
    value: &DataValue,
    leaf_path: &DataPath,
) -> Result<(), DataError> {
    if let DataValue::InstanceIdentifier(c) = value {
        let (normalized, _) = c
            .resolve(schema)
            .map_err(|e| DataError::InvalidValue {
                path: leaf_path.clone(),
                value: value.canonical_form(),
                reason: format!("instance-identifier invalide : {e}"),
                label_app: None,
            })?;
        if normalized != *c {
            return Err(DataError::InvalidValue {
                path: leaf_path.clone(),
                value: value.canonical_form(),
                reason: format!("instance-identifier non normalisé (forme attendue : {normalized})"),
                label_app: None,
            });
        }
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------
// Journal d'annulation (I11), partagé avec `diff::apply`.
//
// Chaque écriture passe par `LoggedTree`, qui note de quoi la défaire **avant** de la faire :
//
// - contenu : le sous-arbre réel d'un nœud supprimé ou remplacé (marques « défaut » comprises), la
//   valeur et la marque d'une feuille réécrite, le nœud le plus haut créé (à supprimer), les nœuds
//   des autres cas d'un choix qu'une création va effacer (I3) ;
// - ordre : pour chaque liste `ordered-by user` dont l'ordre peut changer (déplacement, suppression
//   d'une entrée, entrée d'un autre cas effacée), l'ordre complet des entrées est relevé **une seule
//   fois**, au premier contact. En cas d'échec, le contenu est d'abord rétabli (en ordre inverse),
//   puis chaque liste relevée est remise dans son ordre d'origine.
//
// Coût sans échec : O(profondeur × log largeur) par écriture, plus O(largeur) une fois par liste
// utilisateur touchée et une fois par parent dont un choix change de cas actif. Coût de
// l'annulation : O(taille du journal + largeur des listes relevées).
// -------------------------------------------------------------------------------------------------

/// Une écriture à défaire.
enum OperationInverse {
    /// Supprimer le nœud (le plus haut) qui a été créé.
    Delete(DataPath),
    /// Réécrire la valeur explicite d'une feuille.
    RestoreLeaf {
        path: DataPath,
        value: DataValue,
    },
    /// Rendre au nœud sa marque « défaut » (et sa valeur) : supprimer puis `define_default`.
    RestoreDefault {
        path: DataPath,
        value: DataValue,
    },
    /// Regreffer le sous-arbre tel qu'il était (marques comprises).
    RestoreSubtree {
        path: DataPath,
        sub_tree: Subtree,
    },
}

/// Ordre d'origine d'une liste `ordered-by user`.
struct ListOrder {
    parent: DataPath,
    module: String,
    name: String,
    entries: Vec<Predicate>,
}

/// Signale (en profil de test) une annulation qui n'a pas pu se faire ; l'annulation ne peut pas
/// rendre d'erreur (l'erreur rendue à l'appelant est celle qui a provoqué l'abandon).
fn verify_cancel<T: std::fmt::Debug>(r: Result<T, DataError>) {
    debug_assert!(r.is_ok(), "annulation impossible : {r:?}");
}

impl OperationInverse {
    fn cancel(self, tree: &mut DataTree) {
        match self {
            OperationInverse::Delete(cur_path) => verify_cancel(tree.delete(&cur_path)),
            OperationInverse::RestoreLeaf { path, value } => {
                verify_cancel(tree.define_leaf(&path, value));
            }
            OperationInverse::RestoreDefault { path, value } => {
                verify_cancel(tree.delete(&path));
                verify_cancel(tree.define_default(&path, value));
            }
            OperationInverse::RestoreSubtree { path, sub_tree } => {
                verify_cancel(tree.graft(&path, sub_tree));
            }
        }
    }
}

/// Enfants du nœud `parent` (la racine de l'arbre comprise : ses enfants sont les nœuds de premier
/// niveau). Vide si `parent` n'existe pas.
pub(crate) fn children_of<'a>(tree: &'a DataTree, parent: &DataPath) -> Vec<NodeView<'a>> {
    if parent.is_root() {
        tree.roots()
    } else {
        tree
            .obtain(parent)
            .map(|v| v.children())
            .unwrap_or_default()
    }
}

/// Le premier préfixe de `path` qui n'existe pas (le nœud le plus haut qu'une écriture créera).
fn first_nonexistent(tree: &DataTree, path: &DataPath) -> DataPath {
    let steps = path.steps();
    for i in 1..=steps.len() {
        let sub_path = DataPath::from_steps(steps[..i].to_vec());
        if tree.obtain(&sub_path).is_none() {
            return sub_path;
        }
    }
    path.clone()
}

/// Les `(choice, case)` qui contiennent `node`, du plus proche au plus lointain (choix imbriqués).
pub(crate) fn chain_of_cases(node: NodeSchema<'_>) -> Vec<(u32, u32)> {
    let mut chain = Vec::new();
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() != NodeKind::Case {
            break;
        }
        let Some(choice) = parent.parent() else {
            break;
        };
        chain.push((choice.id().rank(), parent.id().rank()));
        current = choice;
    }
    chain
}

/// `true` si deux nœuds frères ne peuvent pas coexister : un même choix, deux cas différents.
pub(crate) fn case_incompatible(a: &[(u32, u32)], b: &[(u32, u32)]) -> bool {
    a.iter()
        .any(|(choice, case)| b.iter().any(|(c2, k2)| c2 == choice && k2 != case))
}

/// Arbre dont chaque écriture est journalisée (voir l'en-tête de section).
pub(crate) struct LoggedTree<'a> {
    tree: &'a mut DataTree,
    log: Vec<OperationInverse>,
    orders: Vec<ListOrder>,
    read_lists: HashSet<(DataPath, String, String)>,
    /// Pour un parent : la chaîne de cas du dernier nœud créé sous lui dans un choix. Tant que les
    /// créations suivantes sous ce parent ont la même chaîne, aucun nœud d'un autre cas ne peut y
    /// être réapparu (il aurait fallu le créer, ce qui aurait changé la chaîne notée).
    case_active: HashMap<DataPath, Vec<(u32, u32)>>,
}

impl<'a> LoggedTree<'a> {
    pub(crate) fn new(tree: &'a mut DataTree) -> Self {
        LoggedTree {
            tree,
            log: Vec::new(),
            orders: Vec::new(),
            read_lists: HashSet::new(),
            case_active: HashMap::new(),
        }
    }

    pub(crate) fn obtain(&self, path: &DataPath) -> Option<NodeView<'_>> {
        self.tree.obtain(path)
    }

    /// Relève (une fois) l'ordre de la liste `ordered-by user` dont `view` est une entrée.
    fn read_list(&mut self, path: &DataPath) {
        let Some(view) = self.tree.obtain(path) else {
            return;
        };
        let schema = view.schema();
        if !matches!(
            schema.kind(),
            NodeKind::List | NodeKind::LeavesList
        ) || !schema.ordered_by_user()
        {
            return;
        }
        let parent = path.parent().unwrap_or_else(DataPath::root);
        let key = (parent, schema.module().to_owned(), schema.name().to_owned());
        if self.read_lists.contains(&key) {
            return;
        }
        let entries = children_of(self.tree, &key.0)
            .into_iter()
            .filter(|e| e.schema() == schema)
            .map(|e| e.step().predicate)
            .collect();
        self.orders.push(ListOrder {
            parent: key.0.clone(),
            module: key.1.clone(),
            name: key.2.clone(),
            entries,
        });
        self.read_lists.insert(key);
    }

    /// Note ce qu'il faut pour défaire la marque « défaut » du nœud existant `path`, si elle est
    /// posée (toute écriture sur ce nœud la retire).
    fn note_brand(&mut self, path: &DataPath) {
        if let Some(view) = self.tree.obtain(path)
            && view.is_default()
            && let Some(value) = view.value()
        {
            let value = value.clone();
            self.log.push(OperationInverse::RestoreDefault {
                path: path.clone(),
                value,
            });
        }
    }

    /// Avant une écriture qui crée `path` (absent) : rend le nœud le plus haut qui sera créé et
    /// sauve les nœuds des autres cas qui seront effacés (I3).
    fn prepare_creation(
        &mut self,
        path: &DataPath,
    ) -> (DataPath, Vec<OperationInverse>) {
        let nonexistent = first_nonexistent(self.tree, path);
        let mut saved_entries = Vec::new();
        let Ok((_, schema_node)) = nonexistent.resolve(self.tree.schema()) else {
            return (nonexistent, saved_entries);
        };
        let chain = chain_of_cases(schema_node);
        if chain.is_empty() {
            return (nonexistent, saved_entries);
        }
        let parent = nonexistent.parent().unwrap_or_else(DataPath::root);
        if self.case_active.get(&parent) == Some(&chain) {
            return (nonexistent, saved_entries);
        }
        let mut to_read = Vec::new();
        for child in children_of(self.tree, &parent) {
            if case_incompatible(&chain, &chain_of_cases(child.schema())) {
                let child_path = child.path();
                if let Some(sub_tree) = self.tree.sub_tree(&child_path) {
                    to_read.push(child_path.clone());
                    saved_entries.push(OperationInverse::RestoreSubtree {
                        path: child_path,
                        sub_tree,
                    });
                }
            }
        }
        for c in &to_read {
            self.read_list(c);
        }
        self.case_active.insert(parent, chain);
        (nonexistent, saved_entries)
    }

    /// Après une création réussie : note les nœuds sauvés puis la suppression du nœud créé (dans
    /// l'annulation, en ordre inverse : le nœud créé disparaît d'abord, puis les autres cas
    /// reviennent).
    fn note_creation(&mut self, nonexistent: DataPath, saved_entries: Vec<OperationInverse>) {
        self.log.extend(saved_entries);
        self.log.push(OperationInverse::Delete(nonexistent));
    }

    pub(crate) fn define_leaf(
        &mut self,
        path: &DataPath,
        value: DataValue,
    ) -> Result<(), DataError> {
        if let Some(view) = self.tree.obtain(path) {
            let former = view.value().cloned();
            let marked = view.is_default();
            self.tree.define_leaf(path, value)?;
            match former {
                Some(value) if marked => self.log.push(OperationInverse::RestoreDefault {
                    path: path.clone(),
                    value,
                }),
                Some(value) => self.log.push(OperationInverse::RestoreLeaf {
                    path: path.clone(),
                    value,
                }),
                None => {}
            }
        } else {
            let (nonexistent, saved_entries) = self.prepare_creation(path);
            self.tree.define_leaf(path, value)?;
            self.note_creation(nonexistent, saved_entries);
        }
        Ok(())
    }

    pub(crate) fn create(&mut self, path: &DataPath) -> Result<bool, DataError> {
        if self.tree.obtain(path).is_some() {
            let prior = self.log.len();
            self.note_brand(path);
            let r = self.tree.create(path);
            if r.is_err() {
                self.log.truncate(prior);
            }
            return r;
        }
        let (nonexistent, saved_entries) = self.prepare_creation(path);
        let created = self.tree.create(path)?;
        if created {
            self.note_creation(nonexistent, saved_entries);
        }
        Ok(created)
    }

    pub(crate) fn delete(&mut self, path: &DataPath) -> Result<bool, DataError> {
        let Some(sub_tree) = self.tree.sub_tree(path) else {
            return self.tree.delete(path);
        };
        self.read_list(path);
        let deleted = self.tree.delete(path)?;
        if deleted {
            self.log.push(OperationInverse::RestoreSubtree {
                path: path.clone(),
                sub_tree,
            });
        }
        Ok(deleted)
    }

    pub(crate) fn place(
        &mut self,
        path: &DataPath,
        position: Position,
    ) -> Result<(), DataError> {
        if self.tree.obtain(path).is_some() {
            self.read_list(path);
            let prior = self.log.len();
            self.note_brand(path);
            let r = self.tree.place(path, position);
            if r.is_err() {
                self.log.truncate(prior);
            }
            return r;
        }
        let (nonexistent, saved_entries) = self.prepare_creation(path);
        self.tree.place(path, position)?;
        self.note_creation(nonexistent, saved_entries);
        Ok(())
    }

    pub(crate) fn graft(
        &mut self,
        path: &DataPath,
        sub_tree: Subtree,
    ) -> Result<(), DataError> {
        if let Some(old) = self.tree.sub_tree(path) {
            self.tree.graft(path, sub_tree)?;
            self.log.push(OperationInverse::RestoreSubtree {
                path: path.clone(),
                sub_tree: old,
            });
            return Ok(());
        }
        let (nonexistent, saved_entries) = self.prepare_creation(path);
        self.tree.graft(path, sub_tree)?;
        self.note_creation(nonexistent, saved_entries);
        Ok(())
    }

    /// Défait toutes les écritures : contenu en ordre inverse, puis ordre des listes relevées.
    pub(crate) fn abandon(self) {
        for op in self.log.into_iter().rev() {
            op.cancel(self.tree);
        }
        for order in &self.orders {
            restore_order(self.tree, order);
        }
    }

    pub(crate) fn validate(self) {}
}

/// Remet les entrées d'une liste `ordered-by user` dans l'ordre relevé. Sans effet si l'ordre est
/// déjà le bon ; sinon chaque entrée est placée, de la dernière à la première, juste avant celle
/// qui la suit (O(largeur)).
fn restore_order(tree: &mut DataTree, order: &ListOrder) {
    let current_items: Vec<Predicate> = children_of(tree, &order.parent)
        .into_iter()
        .filter(|e| e.name() == order.name && e.module() == order.module)
        .map(|e| e.step().predicate)
        .collect();
    if current_items == order.entries {
        return;
    }
    let present_entries: HashSet<&Predicate> = current_items.iter().collect();
    let mut following: Option<&Predicate> = None;
    for p in order.entries.iter().rev() {
        if !present_entries.contains(p) {
            continue;
        }
        let path = order.parent.join(Step::new_value(
            Some(order.module.as_str()),
            &order.name,
            p.clone(),
        ));
        let position = match following {
            Some(s) => Position::Before(s.clone()),
            None => Position::Last,
        };
        verify_cancel(tree.place(&path, position));
        following = Some(p);
    }
}

/// Applique récursivement un nœud de l'édition à l'arbre.
fn apply_node_edition(
    tree: &mut LoggedTree<'_>,
    schema: &Arc<YangContext>,
    node: &NodeEdition,
    op_parent: Option<OperationKind>,
    default_value: DefaultOperation,
) -> Result<(), DataError> {
    let (norm, schema_node) = node.path.resolve(schema)?;
    if norm != node.path {
        return Err(DataError::UnknownPath {
            path: node.path.clone(),
        });
    }

    let mut seen_items = HashSet::new();
    for child in &node.children {
        if !seen_items.insert(&child.path) {
            return Err(DataError::DuplicatedItem {
                path: child.path.clone(),
            });
        }
        if child.path.parent().as_ref() != Some(&node.path) {
            return Err(DataError::IncompatibleKind {
                path: child.path.clone(),
                reason: "le chemin de l'enfant ne prolonge pas celui du parent".to_owned(),
            });
        }
    }

    if schema_node.kind() == NodeKind::List {
        let keys = schema_node.keys();
        if node.children.len() < keys.len() {
            return Err(DataError::MissingKeys {
                path: node.path.clone(),
                keys: keys.iter().map(|k| k.name().to_owned()).collect(),
            });
        }
        for (i, key) in keys.iter().enumerate() {
            let child = &node.children[i];
            let expected = node
                .path
                .join(Step::simple(Some(key.module()), key.name()));
            if child.path != expected {
                return Err(DataError::IncompatibleKind {
                    path: child.path.clone(),
                    reason: "chemin de clé invalide".to_owned(),
                });
            }
            if child.operation.is_some() || child.insertion.is_some() {
                return Err(DataError::IncompatibleKind {
                    path: child.path.clone(),
                    reason: "une clé ne peut porter ni opération ni insertion".to_owned(),
                });
            }
            let Some(ref val) = child.value else {
                return Err(DataError::IncompatibleKind {
                    path: child.path.clone(),
                    reason: "valeur de clé obligatoire".to_owned(),
                });
            };
            let latest =
                node
                    .path
                    .last_step()
                    .ok_or_else(|| DataError::IncompatibleKind {
                        path: node.path.clone(),
                        reason: "entrée sans étape".to_owned(),
                    })?;
            match &latest.predicate {
                Predicate::Keys(pairs) => {
                    let val_predicate = pairs.iter().find(|(k, _)| k == key.name()).map(|(_, v)| v);
                    if val_predicate != Some(&val.canonical_form()) {
                        return Err(DataError::InvalidPredicate {
                            path: child.path.clone(),
                            reason: "la valeur de clé diffère du prédicat".to_owned(),
                        });
                    }
                }
                _ => {
                    return Err(DataError::InvalidPredicate {
                        path: node.path.clone(),
                        reason: "prédicat de liste invalide".to_owned(),
                    });
                }
            }
        }
    }

    match schema_node.kind() {
        NodeKind::Container { .. } | NodeKind::List => {
            if node.value.is_some() {
                return Err(DataError::IncompatibleKind {
                    path: node.path.clone(),
                    reason: "valeur interdite sur conteneur ou liste".to_owned(),
                });
            }
        }
        NodeKind::Leaf => match &node.value {
            None => {
                let erasure_direct = matches!(
                    node.operation,
                    Some(OperationKind::Erasure | OperationKind::Removal)
                );
                if !erasure_direct {
                    return Err(DataError::IncompatibleKind {
                        path: node.path.clone(),
                        reason: "valeur obligatoire pour une feuille".to_owned(),
                    });
                }
            }
            Some(v) => {
                v.conforms_to(schema_node)
                    .map_err(|e| with_path(e, node.path.clone()))?;
                verify_instance(schema, v, &node.path)?;
            }
        },
        NodeKind::LeavesList => {
            let Some(ref v) = node.value else {
                return Err(DataError::IncompatibleKind {
                    path: node.path.clone(),
                    reason: "valeur obligatoire pour une entrée de liste de feuilles".to_owned(),
                });
            };
            v.conforms_to(schema_node)
                .map_err(|e| with_path(e, node.path.clone()))?;
            verify_instance(schema, v, &node.path)?;
            let latest =
                node
                    .path
                    .last_step()
                    .ok_or_else(|| DataError::IncompatibleKind {
                        path: node.path.clone(),
                        reason: "entrée sans étape".to_owned(),
                    })?;
            match &latest.predicate {
                Predicate::DataValue(s) => {
                    if *s != v.canonical_form() {
                        return Err(DataError::InvalidPredicate {
                            path: node.path.clone(),
                            reason: "la valeur diffère du prédicat".to_owned(),
                        });
                    }
                }
                _ => {
                    return Err(DataError::InvalidPredicate {
                        path: node.path.clone(),
                        reason: "prédicat de liste de feuilles invalide".to_owned(),
                    });
                }
            }
        }
        _ => {}
    }

    if let Some(ref ins) = node.insertion {
        if !matches!(
            schema_node.kind(),
            NodeKind::List | NodeKind::LeavesList
        ) || !schema_node.ordered_by_user()
        {
            return Err(DataError::UnknownAttribute {
                path: node.path.clone(),
                attribute: "insert".to_owned(),
            });
        }
        let step_result = resolve_from_context(node.path.steps(), schema)?;
        let current_keys = step_result.last().map(|p| p.keys.as_slice()).unwrap_or(&[]);
        validate_position(schema_node, &ins.position, &node.path, current_keys)?;
    }

    let op_effective = match node.operation {
        Some(op) => Some(op),
        None => match op_parent {
            Some(op) => Some(op),
            None => match default_value {
                DefaultOperation::Merge => Some(OperationKind::Merge),
                DefaultOperation::Replacement => Some(OperationKind::Replacement),
                DefaultOperation::NoneEntry => None,
            },
        },
    };

    let existing = tree.obtain(&node.path);
    let is_present = match existing {
        Some(view) => {
            if view.is_default() {
                false
            } else if matches!(
                schema_node.kind(),
                NodeKind::Container { presence: false }
            ) {
                !view.children().is_empty()
            } else {
                true
            }
        }
        None => false,
    };

    match op_effective {
        None => {
            if !is_present {
                return Err(DataError::MissingData {
                    path: node.path.clone(),
                });
            }
            let keys_count = if schema_node.kind() == NodeKind::List {
                schema_node.keys().len()
            } else {
                0
            };
            for child in &node.children[keys_count..] {
                apply_node_edition(tree, schema, child, None, default_value)?;
            }
        }
        Some(OperationKind::Erasure) => {
            if !is_present {
                return Err(DataError::MissingData {
                    path: node.path.clone(),
                });
            }
            if schema_node.kind() == NodeKind::Leaf
                && let Some(ref expected_value) = node.value
            {
                let val_current = existing.and_then(|v| v.value());
                if val_current != Some(expected_value) {
                    return Err(DataError::MissingData {
                        path: node.path.clone(),
                    });
                }
            }
            tree.delete(&node.path)?;
        }
        Some(OperationKind::Removal) => {
            if is_present {
                let mut delete = true;
                if schema_node.kind() == NodeKind::Leaf
                    && let Some(ref expected_value) = node.value
                {
                    let val_current = existing.and_then(|v| v.value());
                    if val_current != Some(expected_value) {
                        delete = false;
                    }
                }
                if delete {
                    tree.delete(&node.path)?;
                }
            }
        }
        Some(OperationKind::Creation) => {
            if is_present {
                return Err(DataError::ExistingData {
                    path: node.path.clone(),
                });
            }

            match schema_node.kind() {
                NodeKind::Leaf => {
                    let val =
                        node
                            .value
                            .clone()
                            .ok_or_else(|| DataError::IncompatibleKind {
                                path: node.path.clone(),
                                reason: "valeur manquante pour feuille".to_owned(),
                            })?;
                    tree.define_leaf(&node.path, val)?;
                }
                NodeKind::Container { presence: true } => {
                    tree.create(&node.path)?;
                }
                NodeKind::Container { presence: false } => {}
                NodeKind::List => {
                    if schema_node.ordered_by_user() {
                        let pos = node
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Last);
                        tree.place(&node.path, pos)?;
                    } else {
                        tree.create(&node.path)?;
                    }
                }
                NodeKind::LeavesList => {
                    if schema_node.ordered_by_user() {
                        let pos = node
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Last);
                        tree.place(&node.path, pos)?;
                    } else {
                        tree.create(&node.path)?;
                    }
                }
                _ => {}
            }
            let keys_count = if schema_node.kind() == NodeKind::List {
                schema_node.keys().len()
            } else {
                0
            };
            for child in &node.children[keys_count..] {
                apply_node_edition(
                    tree,
                    schema,
                    child,
                    Some(OperationKind::Creation),
                    default_value,
                )?;
            }
        }
        Some(OperationKind::Replacement) => {
            if !is_present {
                match schema_node.kind() {
                    NodeKind::Leaf => {
                        let val = node.value.clone().ok_or_else(|| {
                            DataError::IncompatibleKind {
                                path: node.path.clone(),
                                reason: "valeur manquante pour feuille".to_owned(),
                            }
                        })?;
                        tree.define_leaf(&node.path, val)?;
                    }
                    NodeKind::Container { presence: true } => {
                        tree.create(&node.path)?;
                    }
                    NodeKind::Container { presence: false } => {}
                    NodeKind::List => {
                        if schema_node.ordered_by_user() {
                            let pos = node
                                .insertion
                                .as_ref()
                                .map(|i| i.position.clone())
                                .unwrap_or(Position::Last);
                            tree.place(&node.path, pos)?;
                        } else {
                            tree.create(&node.path)?;
                        }
                    }
                    NodeKind::LeavesList => {
                        if schema_node.ordered_by_user() {
                            let pos = node
                                .insertion
                                .as_ref()
                                .map(|i| i.position.clone())
                                .unwrap_or(Position::Last);
                            tree.place(&node.path, pos)?;
                        } else {
                            tree.create(&node.path)?;
                        }
                    }
                    _ => {}
                }
                let keys_count = if schema_node.kind() == NodeKind::List {
                    schema_node.keys().len()
                } else {
                    0
                };
                for child in &node.children[keys_count..] {
                    apply_node_edition(
                        tree,
                        schema,
                        child,
                        Some(OperationKind::Creation),
                        default_value,
                    )?;
                }
            } else {
                match schema_node.kind() {
                    NodeKind::Leaf => {
                        let val = node.value.clone().ok_or_else(|| {
                            DataError::IncompatibleKind {
                                path: node.path.clone(),
                                reason: "valeur manquante pour feuille".to_owned(),
                            }
                        })?;
                        tree.define_leaf(&node.path, val)?;
                    }
                    NodeKind::List => {
                        if schema_node.ordered_by_user()
                            && let Some(ref ins) = node.insertion
                        {
                            tree.place(&node.path, ins.position.clone())?;
                        }
                        if let Some(view) = tree.obtain(&node.path) {
                            let not_keys: Vec<DataPath> = view
                                .children()
                                .into_iter()
                                .filter(|e| !e.schema().is_key())
                                .map(|e| e.path())
                                .collect();
                            for cur_path in not_keys {
                                tree.delete(&cur_path)?;
                            }
                        }
                        let keys_count = schema_node.keys().len();
                        for child in &node.children[keys_count..] {
                            apply_node_edition(
                                tree,
                                schema,
                                child,
                                Some(OperationKind::Creation),
                                default_value,
                            )?;
                        }
                    }
                    NodeKind::Container { presence } => {
                        if let Some(view) = tree.obtain(&node.path) {
                            let children: Vec<DataPath> =
                                view.children().into_iter().map(|e| e.path()).collect();
                            for cur_path in children {
                                tree.delete(&cur_path)?;
                            }
                        }
                        if presence {
                            tree.create(&node.path)?;
                        }
                        for child in &node.children {
                            apply_node_edition(
                                tree,
                                schema,
                                child,
                                Some(OperationKind::Creation),
                                default_value,
                            )?;
                        }
                    }
                    NodeKind::LeavesList if schema_node.ordered_by_user() => {
                        if let Some(ref ins) = node.insertion {
                            tree.place(&node.path, ins.position.clone())?;
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(OperationKind::Merge) => match schema_node.kind() {
            NodeKind::Leaf => {
                let val = node
                    .value
                    .clone()
                    .ok_or_else(|| DataError::IncompatibleKind {
                        path: node.path.clone(),
                        reason: "valeur manquante pour feuille".to_owned(),
                    })?;
                tree.define_leaf(&node.path, val)?;
            }
            NodeKind::Container { presence } => {
                if presence && !is_present {
                    tree.create(&node.path)?;
                }
                for child in &node.children {
                    apply_node_edition(
                        tree,
                        schema,
                        child,
                        Some(OperationKind::Merge),
                        default_value,
                    )?;
                }
            }
            NodeKind::List => {
                if !is_present {
                    if schema_node.ordered_by_user() {
                        let pos = node
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Last);
                        tree.place(&node.path, pos)?;
                    } else {
                        tree.create(&node.path)?;
                    }
                } else if schema_node.ordered_by_user()
                    && let Some(ref ins) = node.insertion
                {
                    tree.place(&node.path, ins.position.clone())?;
                }
                let keys_count = schema_node.keys().len();
                for child in &node.children[keys_count..] {
                    apply_node_edition(
                        tree,
                        schema,
                        child,
                        Some(OperationKind::Merge),
                        default_value,
                    )?;
                }
            }
            NodeKind::LeavesList => {
                if !is_present {
                    if schema_node.ordered_by_user() {
                        let pos = node
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Last);
                        tree.place(&node.path, pos)?;
                    } else {
                        tree.create(&node.path)?;
                    }
                } else if schema_node.ordered_by_user()
                    && let Some(ref ins) = node.insertion
                {
                    tree.place(&node.path, ins.position.clone())?;
                }
            }
            _ => {}
        },
    }
    Ok(())
}

/// Applique une édition à `tree` selon `<edit-config>` (RFC 6241 §7.2, RFC 7950 §7.5.8 à §7.9.5 et
/// §8.3.2, mode de base **explicite** de RFC 6243 §2.3).
///
/// # Règles
///
/// **Opération effective** d'un nœud : sa propre `operation`, sinon celle de l'ancêtre le plus
/// proche qui en porte une, sinon `default_value`. Les nœuds sont traités en profondeur, dans l'ordre de
/// l'édition (racines puis enfants) ; les entrées d'une liste `ordered-by user` sont donc traitées
/// une par une dans cet ordre. Les feuilles clés d'une entrée ne sont jamais traitées seules. Les
/// enfants d'un nœud d'opération effective `delete` ou `remove` ne sont pas examinés.
///
/// | Opération | Nœud absent | Nœud présent |
/// |---|---|---|
/// | `merge` | créé (feuille : valeur écrite) | feuille : valeur remplacée ; conteneur, entrée : enfants fusionnés |
/// | `replace` | créé | le sous-arbre est supprimé puis recréé avec le contenu de l'édition (voir ci-dessous pour les listes utilisateur et les conteneurs sans `presence`) |
/// | `create` | créé | `ExistingData` |
/// | `delete` | `MissingData` | supprimé (avec son sous-arbre) |
/// | `remove` | rien | supprimé |
/// | `none` (par défaut seulement) | `MissingData` | rien n'est modifié ; on descend dans les enfants |
///
/// - **Nœud marqué `is_default`** : traité comme **absent** (RFC 6243 §2.3.3) : `create` réussit,
///   `delete` donne `MissingData`, `merge` / `replace` écrivent une valeur explicite (la marque
///   disparaît).
/// - **Feuille avec `value: Some(x)` et opération `delete` / `remove`** (comportement RFC 6241 le
///   plus strict) : la donnée visée est « la feuille avec la valeur `x` ». Si la feuille existe avec
///   une autre valeur : `delete` donne `MissingData`, `remove` ne fait rien (la feuille est
///   gardée, aucune erreur). Avec `value: None` ou une valeur égale : suppression normale. Une
///   entrée de liste de feuilles est toujours identifiée par sa valeur.
/// - **Conteneur sans `presence`** : existe si et seulement s'il a des enfants (I4). `create` : si le
///   conteneur a des enfants, `ExistingData`, sinon créé (il n'existe alors que si l'édition lui
///   donne des enfants). `delete` : si le conteneur n'a aucun enfant, `MissingData`, sinon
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
///   (sinon `MissingData`) ; une feuille avec valeur n'est pas modifiée.
/// - **Choix** (RFC 7950 §7.9.5, I3) : créer ou écrire un nœud d'un cas supprime les nœuds des autres
///   cas du même choix. Aucune erreur n'est produite pour cette suppression implicite.
/// - **Listes `ordered-by user`** (RFC 7950 §7.7.9, §7.8.6) : avec `merge` / `replace`, une entrée
///   absente est créée à la position demandée, une entrée présente est déplacée si une insertion est
///   donnée, sinon elle reste en place ; avec `create` sans insertion, l'entrée est ajoutée en
///   dernier. **`replace` d'une entrée existante sans insertion : elle garde sa place** (son contenu
///   est remplacé) ; avec insertion, elle est remplacée puis déplacée. Insertion sur une liste ou liste
///   de feuilles `ordered-by system` :
///   `UnknownAttribute { attribute: "insert" }`. Entrée de référence absente : `InstanceMissing`
///   (étiquettes `bad-attribute` / `missing-instance`). Prédicat de référence qui ne convient pas :
///   `InvalidAttribute`. Référence à l'entrée elle-même : `InvalidAttribute`.
/// - **`replace` d'une liste complète** n'existe pas dans le modèle (une édition ne désigne que des
///   entrées) ; pour remplacer toute une liste, l'appelant envoie `replace` sur le parent.
/// - Les valeurs sont vérifiées (`DataValue::conforms_to`) : `InvalidValue`.
///
/// # Validation de l'édition
///
/// Avant tout changement : `SchemaDifferent` si les empreintes diffèrent ; édition non canonique
/// (voir la documentation du module) : `IncompatibleKind` (valeur sur un conteneur, feuille sans
/// valeur pour `merge` / `replace` / `create`, chemin d'enfant incohérent), `InvalidPredicate` (clé
/// de l'édition différente du prédicat), `DuplicatedItem` (deux enfants de même chemin) ;
/// `UnknownPath` pour un chemin hors schéma ; `NodeNotConfig` n'est **pas** contrôlé ici.
///
/// # Erreurs et atomicité
///
/// La première erreur rencontrée (parcours en profondeur, ordre de l'édition) est rendue, et
/// `tree` est strictement inchangé (I11). Complexité : O(taille de l'édition × profondeur × log
/// largeur) ; aucune copie complète de l'arbre.
///
/// ```no_run
/// use nos_data::merge::{apply_edition, DefaultOperation};
/// # fn exemple(a: &mut nos_data::tree::DataTree, e: &nos_data::merge::Edition) -> Result<(), nos_data::errors::DataError> {
/// apply_edition(a, e, DefaultOperation::Merge)?;
/// # Ok(()) }
/// ```
pub fn apply_edition(
    tree: &mut DataTree,
    edition: &Edition,
    default_value: DefaultOperation,
) -> Result<(), DataError> {
    if tree.fingerprint_schema() != edition.fingerprint_schema() {
        return Err(DataError::SchemaDifferent {
            expected: tree.fingerprint_schema(),
            found: edition.fingerprint_schema(),
        });
    }
    if edition.is_empty() {
        return Ok(());
    }

    let schema = tree.schema().clone();
    let mut logged = LoggedTree::new(tree);
    let mut seen_roots = HashSet::new();

    for root in &edition.roots {
        if !seen_roots.insert(&root.path) {
            logged.abandon();
            return Err(DataError::DuplicatedItem {
                path: root.path.clone(),
            });
        }
        if let Err(e) = apply_node_edition(&mut logged, &schema, root, None, default_value) {
            logged.abandon();
            return Err(e);
        }
    }

    logged.validate();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    const YANG_TEST: &str = r#"
module t-heritage {
  yang-version 1.1; namespace "urn:test:heritage"; prefix th;
  container c1 {
    container c2 {
      container c3 {
        leaf feuille { type string; }
      }
    }
  }
  container racine {
    leaf f1 { type string; }
    leaf f2 { type uint32; }
    list regle {
      key seq;
      ordered-by user;
      leaf seq { type uint32; }
      leaf val { type string; }
    }
    choice test-choix {
      case cas-a {
        leaf a { type string; }
      }
      case cas-b {
        leaf b { type string; }
      }
    }
  }
}
"#;

    fn ctx_test() -> Arc<YangContext> {
        let c = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("yang valide")
            .compile()
            .expect("compile");
        Arc::new(c)
    }

    #[test]
    fn inheritance_three_levels() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut tree = DataTree::new(Arc::clone(&c));
        let child_f = DataPath::parse("/t-heritage:c1/c2/c3/feuille").expect("chemin");
        tree
            .define_text(&child_f, "initial")
            .expect("definir initiale");
        assert_eq!(tree.size(), 4);

        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &DataPath::parse("/t-heritage:c1").expect("c1"),
            Some(OperationKind::Replacement),
            None,
            None,
        )
        .expect("ajouter c1");
        ed.add(
            &child_f,
            None,
            Some(DataValue::Chain("nouveau".to_owned())),
            None,
        )
        .expect("ajouter feuille");

        apply_edition(&mut tree, &ed, DefaultOperation::Merge).expect("appliquer");
        let view_f = tree.obtain(&child_f).expect("feuille presente");
        assert_eq!(view_f.value(), Some(&DataValue::Chain("nouveau".to_owned())));
        assert_eq!(tree.size(), 4);
    }

    #[test]
    fn test_kinds_and_xml_operations() {
        // exigence: BRIEF-TEST-3
        assert_eq!(OperationKind::Merge.xml_name(), "merge");
        assert_eq!(OperationKind::Replacement.xml_name(), "replace");
        assert_eq!(OperationKind::Creation.xml_name(), "create");
        assert_eq!(OperationKind::Erasure.xml_name(), "delete");
        assert_eq!(OperationKind::Removal.xml_name(), "remove");

        assert_eq!(
            OperationKind::from_xml("merge"),
            Some(OperationKind::Merge)
        );
        assert_eq!(
            OperationKind::from_xml("replace"),
            Some(OperationKind::Replacement)
        );
        assert_eq!(
            OperationKind::from_xml("create"),
            Some(OperationKind::Creation)
        );
        assert_eq!(
            OperationKind::from_xml("delete"),
            Some(OperationKind::Erasure)
        );
        assert_eq!(
            OperationKind::from_xml("remove"),
            Some(OperationKind::Removal)
        );
        assert_eq!(OperationKind::from_xml("inconnu"), None);

        assert_eq!(DefaultOperation::Merge.xml_name(), "merge");
        assert_eq!(DefaultOperation::Replacement.xml_name(), "replace");
        assert_eq!(DefaultOperation::NoneEntry.xml_name(), "none");
    }

    #[test]
    fn test_edit_base_methods() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut ed = Edition::new_value(Arc::clone(&c));
        assert!(ed.is_empty());
        assert_eq!(ed.fingerprint_schema(), c.fingerprint());
        assert!(ed.roots.is_empty());

        let cur_path = DataPath::parse("/t-heritage:racine/f1").expect("chemin");
        ed.add(
            &cur_path,
            Some(OperationKind::Creation),
            Some(DataValue::Chain("v".to_owned())),
            None,
        )
        .expect("ajout");
        assert!(!ed.is_empty());
        assert_eq!(ed.roots.len(), 1);
    }

    #[test]
    fn test_edit_validation_errors() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut ed = Edition::new_value(Arc::clone(&c));
        let child_f1 = DataPath::parse("/t-heritage:racine/f1").expect("chemin");
        ed.add(
            &child_f1,
            Some(OperationKind::Creation),
            Some(DataValue::Chain("v".to_owned())),
            None,
        )
        .expect("ajout");

        // Element duplique
        let err = ed.add(
            &child_f1,
            Some(OperationKind::Creation),
            Some(DataValue::Chain("v2".to_owned())),
            None,
        );
        assert!(matches!(err, Err(DataError::DuplicatedItem { .. })));

        // Position sur feuille non liste
        let child_f2 = DataPath::parse("/t-heritage:racine/f2").expect("chemin");
        let err_pos = ed.add(
            &child_f2,
            Some(OperationKind::Creation),
            Some(DataValue::Uint32(1)),
            Some(Insertion {
                position: Position::First,
            }),
        );
        assert!(matches!(
            err_pos,
            Err(DataError::UnknownAttribute { .. })
        ));

        // Feuille creation sans valeur
        let mut ed2 = Edition::new_value(Arc::clone(&c));
        let err_val = ed2.add(&child_f2, Some(OperationKind::Creation), None, None);
        assert!(matches!(
            err_val,
            Err(DataError::IncompatibleKind { .. })
        ));
    }

    #[test]
    fn test_apply_edition_errors_and_edges() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut tree = DataTree::new(Arc::clone(&c));

        // Schema different
        let c2 = ContextBuilder::new().compile().unwrap();
        let edit_other = Edition::new_value(Arc::new(c2));
        assert!(matches!(
            apply_edition(&mut tree, &edit_other, DefaultOperation::Merge),
            Err(DataError::SchemaDifferent { .. })
        ));

        // Delete sur noeud absent
        let child_f1 = DataPath::parse("/t-heritage:racine/f1").unwrap();
        let mut ed_del = Edition::new_value(Arc::clone(&c));
        ed_del
            .add(&child_f1, Some(OperationKind::Erasure), None, None)
            .unwrap();
        assert!(matches!(
            apply_edition(&mut tree, &ed_del, DefaultOperation::Merge),
            Err(DataError::MissingData { .. })
        ));

        // Create sur noeud existant
        tree.define_text(&child_f1, "existant").unwrap();
        let mut ed_create = Edition::new_value(Arc::clone(&c));
        ed_create
            .add(
                &child_f1,
                Some(OperationKind::Creation),
                Some(DataValue::Chain("nouveau".to_owned())),
                None,
            )
            .unwrap();
        assert!(matches!(
            apply_edition(&mut tree, &ed_create, DefaultOperation::Merge),
            Err(DataError::ExistingData { .. })
        ));

        // Remove silencieux avec mauvaise valeur
        let mut ed_rem = Edition::new_value(Arc::clone(&c));
        ed_rem
            .add(
                &child_f1,
                Some(OperationKind::Removal),
                Some(DataValue::Chain("autre".to_owned())),
                None,
            )
            .unwrap();
        assert!(apply_edition(&mut tree, &ed_rem, DefaultOperation::Merge).is_ok());
        assert!(tree.obtain(&child_f1).is_some()); // Pas supprimé

        // Operation Aucune sans operation
        let mut ed_none = Edition::new_value(Arc::clone(&c));
        let child_f2 = DataPath::parse("/t-heritage:racine/f2").unwrap();
        tree.define_leaf(&child_f2, DataValue::Uint32(10)).unwrap();
        ed_none
            .add(&child_f2, None, Some(DataValue::Uint32(42)), None)
            .unwrap();
        let res = apply_edition(&mut tree, &ed_none, DefaultOperation::NoneEntry);
        assert!(res.is_ok());
        assert_eq!(
            tree.obtain(&child_f2).and_then(|v| v.value()),
            Some(&DataValue::Uint32(10))
        );
    }

    #[test]
    fn test_forms_non_canonical() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut ed = Edition::new_value(Arc::clone(&c));

        // 1. Conteneur avec valeur
        let child_root = DataPath::parse("/t-heritage:racine").unwrap();
        let err_cont = ed.add(
            &child_root,
            Some(OperationKind::Creation),
            Some(DataValue::Chain("valeur".to_owned())),
            None,
        );
        assert!(matches!(
            err_cont,
            Err(DataError::IncompatibleKind { .. })
        ));

        // 2. Racine dupliquée dans edition.racines
        let child_f1 = DataPath::parse("/t-heritage:racine/f1").unwrap();
        let mut ed_dup = Edition::new_value(Arc::clone(&c));
        ed_dup
            .add(
                &child_f1,
                Some(OperationKind::Creation),
                Some(DataValue::Chain("1".to_owned())),
                None,
            )
            .unwrap();
        let r0 = ed_dup.roots[0].clone();
        ed_dup.roots.push(r0);
        let mut a = DataTree::new(Arc::clone(&c));
        let err_dup = apply_edition(&mut a, &ed_dup, DefaultOperation::Merge);
        assert!(matches!(
            err_dup,
            Err(DataError::DuplicatedItem { .. })
        ));

        // 3. Clé avec opération
        let child_r = DataPath::parse("/t-heritage:racine/regle[seq='1']").unwrap();
        let mut edit_key = Edition::new_value(Arc::clone(&c));
        edit_key
            .add(&child_r, Some(OperationKind::Creation), None, None)
            .unwrap();
        let list_node = &mut edit_key.roots[0].children[0];
        list_node.children[0].operation = Some(OperationKind::Erasure);
        let err_key_op = apply_edition(&mut a, &edit_key, DefaultOperation::Merge);
        assert!(matches!(
            err_key_op,
            Err(DataError::IncompatibleKind { .. })
        ));

        // 4. Clé manquante dans le nœud de liste
        let mut edit_key_missing = Edition::new_value(Arc::clone(&c));
        edit_key_missing
            .add(&child_r, Some(OperationKind::Creation), None, None)
            .unwrap();
        let list_node2 = &mut edit_key_missing.roots[0].children[0];
        list_node2.children.clear();
        let err_key_m = apply_edition(&mut a, &edit_key_missing, DefaultOperation::Merge);
        assert!(matches!(
            err_key_m,
            Err(DataError::MissingKeys { .. })
        ));
    }

    #[test]
    fn test_atomicity_log_cancel_failure_in_middle() {
        // exigence: BRIEF-TEST-3
        let c = ctx_test();
        let mut tree = DataTree::new(Arc::clone(&c));
        let child_f1 = DataPath::parse("/t-heritage:racine/f1").unwrap();
        tree.define_text(&child_f1, "original").unwrap();
        let copy_before = tree.clone();

        // Édition avec:
        // 1. merge de racine/f1 vers "modifie"
        // 2. delete d'une règle inexistante (échoue avec DonneesManquantes)
        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &child_f1,
            Some(OperationKind::Merge),
            Some(DataValue::Chain("modifie".to_owned())),
            None,
        )
        .unwrap();
        let child_r = DataPath::parse("/t-heritage:racine/regle[seq='999']").unwrap();
        ed.add(&child_r, Some(OperationKind::Erasure), None, None)
            .unwrap();

        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        assert_eq!(tree, copy_before);
        assert_eq!(
            tree.obtain(&child_f1).and_then(|v| v.value()),
            Some(&DataValue::Chain("original".to_owned()))
        );
    }

    // ---------------------------------------------------------------------------------------------
    // Tests ajoutés à la deuxième relecture : marques « défaut » et ordre rendus après un échec,
    // durée du journal sur une grande liste.
    // ---------------------------------------------------------------------------------------------

    const T_DEFAULTS: &str = r#"
module t-defauts {
  yang-version 1.1; namespace "urn:test:defauts"; prefix tdf;
  container racine {
    leaf mtu { type uint16; default 1500; }
    leaf-list vu { type uint16; ordered-by user; default 1; default 2; }
    leaf-list vs { type uint16; default 7; }
    list regle { key seq; ordered-by user; leaf seq { type uint32; } leaf val { type string; } }
  }
}
"#;

    fn ctx_defaults() -> Arc<YangContext> {
        let c = ContextBuilder::new()
            .add_module_text(T_DEFAULTS, FormatSource::Yang)
            .expect("yang valide")
            .compile()
            .expect("compile");
        Arc::new(c)
    }

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin valide")
    }

    /// Chemin et marque « défaut » de chaque nœud, dans l'ordre (l'égalité `==` ignore les marques).
    fn marks(tree: &DataTree) -> Vec<(DataPath, bool)> {
        tree
            .browse()
            .map(|(c, v)| (c, v.is_default()))
            .collect()
    }

    /// Nœud d'édition qui échoue : `delete` d'une règle absente (`MissingData`).
    fn add_failure(ed: &mut Edition) {
        ed.add(
            &cur_path("/t-defauts:racine/regle[seq='999']"),
            Some(OperationKind::Erasure),
            None,
            None,
        )
        .expect("ajouter l'échec");
    }

    #[test]
    fn failure_after_merge_on_default_leaf() {
        // exigence: RFC6243-2.3.3-MUST-2
        let c = ctx_defaults();
        let mut tree = DataTree::new(Arc::clone(&c));
        let mtu = cur_path("/t-defauts:racine/mtu");
        tree
            .define_default(&mtu, DataValue::Uint16(1500))
            .expect("défaut");
        let copy = tree.clone();

        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &mtu,
            Some(OperationKind::Merge),
            Some(DataValue::Uint16(9000)),
            None,
        )
        .expect("ajouter mtu");
        add_failure(&mut ed);

        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        let view = tree.obtain(&mtu).expect("mtu présent");
        assert_eq!(view.value(), Some(&DataValue::Uint16(1500)));
        assert!(view.is_default());
        assert_eq!(tree, copy);
        assert_eq!(marks(&tree), marks(&copy));
    }

    #[test]
    fn failure_after_create_on_default_entry() {
        // exigence: RFC6243-2.3.3-MUST-4
        // `create` d'une entrée de liste de feuilles (ordre système) marquée « défaut » : réussit
        // (le nœud marqué compte comme absent), puis l'échec doit rendre la marque.
        let c = ctx_defaults();
        let mut tree = DataTree::new(Arc::clone(&c));
        let vs7 = cur_path("/t-defauts:racine/vs[.='7']");
        tree
            .define_default(&vs7, DataValue::Uint16(7))
            .expect("défaut");
        let copy = tree.clone();

        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &vs7,
            Some(OperationKind::Creation),
            Some(DataValue::Uint16(7)),
            None,
        )
        .expect("ajouter vs");
        add_failure(&mut ed);

        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        assert!(tree.obtain(&vs7).is_some_and(|v| v.is_default()));
        assert_eq!(marks(&tree), marks(&copy));
    }

    #[test]
    fn failure_after_place_on_default_entry() {
        // exigence: RFC6243-2.3.3-MUST-4
        // Liste de feuilles `ordered-by user` [1, 2] marquée « défaut » ; `merge` de 2 en premier
        // (entrée marquée : traitée comme absente, donc placée), puis échec : ordre et marques rendus.
        let c = ctx_defaults();
        let mut tree = DataTree::new(Arc::clone(&c));
        for v in [1u16, 2] {
            tree
                .define_default(
                    &cur_path(&format!("/t-defauts:racine/vu[.='{v}']")),
                    DataValue::Uint16(v),
                )
                .expect("défaut");
        }
        let copy = tree.clone();

        let mut ed = Edition::new_value(Arc::clone(&c));
        ed.add(
            &cur_path("/t-defauts:racine/vu[.='2']"),
            Some(OperationKind::Merge),
            Some(DataValue::Uint16(2)),
            Some(Insertion {
                position: Position::First,
            }),
        )
        .expect("ajouter vu");
        add_failure(&mut ed);

        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        assert_eq!(tree, copy);
        assert_eq!(marks(&tree), marks(&copy));
    }

    /// Édition sur une liste utilisateur de 10 000 entrées : 3 000 suppressions et 3 000
    /// déplacements en tête, construite directement (sans `Edition::add`).
    fn revision_big_list(c: &Arc<YangContext>, with_failure: bool) -> Edition {
        let root = cur_path("/t-defauts:racine");
        let entry = |seq: u32, op: Option<OperationKind>, ins: Option<Insertion>| {
            let path = cur_path(&format!("/t-defauts:racine/regle[seq='{seq}']"));
            NodeEdition {
                children: vec![NodeEdition {
                    path: path.join(Step::simple(Some("t-defauts"), "seq")),
                    value: Some(DataValue::Uint32(seq)),
                    operation: None,
                    insertion: None,
                    children: Vec::new(),
                }],
                path,
                value: None,
                operation: op,
                insertion: ins,
            }
        };
        let mut children = Vec::new();
        for i in 0..3_000u32 {
            children.push(entry(i * 3, Some(OperationKind::Erasure), None));
            children.push(entry(
                i * 3 + 1,
                None,
                Some(Insertion {
                    position: Position::First,
                }),
            ));
        }
        if with_failure {
            children.push(entry(99_999, Some(OperationKind::Erasure), None));
        }
        let mut ed = Edition::new_value(Arc::clone(c));
        ed.roots.push(NodeEdition {
            path: root,
            value: None,
            operation: None,
            insertion: None,
            children,
        });
        ed
    }

    #[test]
    fn log_big_list_duration_and_cancel() {
        // exigence: BRIEF-PERF-1
        let c = ctx_defaults();
        let mut tree = DataTree::new(Arc::clone(&c));
        for i in 0..10_000u32 {
            tree
                .place(
                    &cur_path(&format!("/t-defauts:racine/regle[seq='{i}']")),
                    Position::Last,
                )
                .expect("placer");
        }
        let copy = tree.clone();

        // Réussite : 6 000 opérations sur la liste.
        let ed = revision_big_list(&c, false);
        let mut ok = tree.clone();
        let t0 = std::time::Instant::now();
        apply_edition(&mut ok, &ed, DefaultOperation::Merge).expect("appliquer");
        let duration = t0.elapsed();
        assert_eq!(ok.size(), copy.size() - 2 * 3_000);
        assert!(duration.as_secs() < 5, "appliquer_edition a pris {duration:?}");

        // Échec à la fin : l'arbre (ordre compris) est rendu tel quel.
        let ed = revision_big_list(&c, true);
        let t0 = std::time::Instant::now();
        let res = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
        let duration = t0.elapsed();
        assert!(matches!(res, Err(DataError::MissingData { .. })));
        assert_eq!(tree, copy);
        let first_ones: Vec<DataPath> = tree
            .obtain(&cur_path("/t-defauts:racine"))
            .map(|v| v.children().iter().take(3).map(|e| e.path()).collect())
            .unwrap_or_default();
        assert_eq!(
            first_ones,
            vec![
                cur_path("/t-defauts:racine/regle[seq='0']"),
                cur_path("/t-defauts:racine/regle[seq='1']"),
                cur_path("/t-defauts:racine/regle[seq='2']"),
            ]
        );
        assert!(
            duration.as_secs() < 8,
            "échec et annulation ont pris {duration:?}"
        );
    }
}
