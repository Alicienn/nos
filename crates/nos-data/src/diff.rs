//! Différence entre deux arbres (contrat de WP102).
//!
//! [`diff`] calcule ce qui change entre une configuration A et une configuration B ; [`apply`]
//! applique cette différence à A ; [`Difference::in_revision`] produit l'édition `<edit-config>` qui
//! sera envoyée à l'équipement. Propriétés (I7 à I11, pour des arbres **sans nœud marqué** « défaut »
//! ; normaliser d'abord avec `reduced_form`) :
//!
//! - **I7** `apply(&mut a, &diff(&a, &b)?)` donne un arbre égal à `b`, sauf pour la relecture
//!   chaîne vers branche non-chaîne d'une feuille `union` décrite en I9 ;
//! - **I8** pour `s` valant `Deletion::Delete` ou `Deletion::Remove`,
//!   `apply_edition(&mut a, &diff(&a, &b)?.in_revision(s), DefaultOperation::Merge)` donne un
//!   arbre égal à `b`, avec la même exception de représentation `union` qu'en I9 ;
//! - **I9** `diff(a, b)` est vide si et seulement si `a == b`, sauf pour les feuilles d'union :
//!   quand A porte une branche non-chaîne et B la branche `string` de même forme canonique, le diff
//!   contient `ModifiedValue` afin de propager la représentation demandée par une écriture JSON ;
//!   dans le sens chaîne vers non-chaîne, le diff reste vide, car il s'agit d'une relecture XML de
//!   la même valeur. Pour ces transitions, `diff(a, b).inverse()` n'est donc pas toujours
//!   `diff(b, a)` (l'égalité de [`Difference`] ne tient pas compte de l'ordre des changements) ;
//! - **I10** pour une liste `ordered-by user`, le nombre de changements `Moved` est égal au nombre
//!   d'entrées communes à A et B moins la longueur de la plus longue sous-suite commune de leurs
//!   ordres ;
//! - **I11** `apply` est atomique.
//!
//! # Granularité
//!
//! Un sous-arbre créé ou supprimé donne **un seul** changement, au nœud le plus haut ; aucun
//! changement ne porte sur un descendant d'un nœud créé ou supprimé ; jamais deux changements sur le
//! même chemin. Une feuille dont la valeur change donne `ModifiedValue` (une clé ne change jamais :
//! changer une clé, c'est supprimer l'entrée et en créer une autre). Une entrée de liste de feuilles
//! est créée ou supprimée, jamais modifiée. Un conteneur sans `presence` n'est jamais seul dans une
//! différence si ses enfants sont les seuls à changer ; un conteneur avec `presence` créé vide donne
//! `Created`.
//!
//! Un changement de cas d'un `choice` donne la suppression des nœuds de l'ancien cas et la création de
//! ceux du nouveau cas (deux changements frères).
//!
//! # Position (listes `ordered-by user` seulement)
//!
//! `position` / `former_position` / `prior` / `after` valent `Position::Avant(prédicat de l'entrée qui
//! suit)` or `Position::Dernier` (l'entrée est current dernière) ; never `Premier` nor `Apres`. Dans
//! `Created.position` et `Moved.after` la règle s'applique à **B** ; dans `Deleted.former_position`
//! et `Moved.prior` à **A**. Hors liste `ordered-by user`, ces champs valent `None`.
//!
//! # Ordre des changements (déterministe)
//!
//! Parcours préfixe de l'union des deux arbres. À chaque niveau, les enfants sont pris dans cet ordre :
//!
//! 1. nœuds de schéma différents : ordre du schéma (I5) ;
//! 2. entrées d'une liste ou liste de feuilles `ordered-by system` : fusion triée des clés (ordre de
//!    `DataValue`, clé par clé) de A et de B ; une clé de type union est normalisée selon son type avant
//!    la jointure ;
//! 3. entrées d'une liste ou liste de feuilles `ordered-by user` : dans l'**ordre de B** ; chaque entrée
//!    supprimée (présente dans A seulement) est placée juste après l'entrée de A qui la précède le
//!    plus près et qui existe aussi dans B (et après les autres entrées supprimées déjà rattachées à
//!    celle-ci, dans l'ordre de A) ; si aucune entrée de A qui la précède n'existe dans B, elle est
//!    placée tout au début, avant la première entrée de B, dans l'ordre de A.
//!
//! Pour une entrée présente dans A et dans B, ses changements internes suivent le changement
//! `Moved` éventuel de l'entrée elle-même. Les changements d'un nœud (le nœud, puis ses
//! descendants) précèdent ceux de son frère suivant.
//!
//! # Choix des entrées qui ne bougent pas (départage, obligatoire)
//!
//! Dans une liste (ou liste de feuilles) `ordered-by user`, les entrées présentes dans A et dans B
//! forment deux suites ; une plus longue sous-suite commune (PLSC) donne les entrées qui **ne**
//! sont **pas** déplacées, toutes les autres entrées communes sont `Moved` (I10). Quand plusieurs
//! PLSC ont la même longueur, on garde celle dont l'**ensemble d'entrées**, trié dans l'ordre de
//! `DataValue` (clé par clé pour une liste à plusieurs clés), est le plus petit lexicographiquement
//! (on compare les deux suites triées terme à terme). Cette règle ne dépend pas du sens (A vers B ou
//! B vers A), donc pour les déplacements de listes `diff(a, b).inverse() == diff(b, a)` tient. Les
//! changements de représentation des feuilles `union` suivent l'exception asymétrique décrite en
//! I9.
//!
//! Exemple : A = [1, 2, 3, 4], B = [4, 3, 2, 1]. La PLSC est de longueur 1 ; les ensembles possibles
//! sont {1}, {2}, {3}, {4} ; le plus petit est {1}. L'entrée 1 reste en place ; **trois** `Moved` :
//!
//! | Chemin | `prior` (dans A) | `after` (dans B) |
//! |---|---|---|
//! | `…/rule[id='4']` | `Last` | `Before([id='3'])` |
//! | `…/rule[id='3']` | `Before([id='4'])` | `Before([id='2'])` |
//! | `…/rule[id='2']` | `Before([id='3'])` | `Before([id='1'])` |
//!
//! (dans l'ordre de B : 4, 3, 2). L'édition correspondante émet 2, 3, 4 (ordre inverse de B) :
//! 2 avant 1 donne [2, 1, 3, 4], 3 avant 2 donne [3, 2, 1, 4], 4 avant 3 donne [4, 3, 2, 1].
//!
//! # Normalisation préalable (M4, M5)
//!
//! `diff` traite un nœud marqué « défaut » comme un nœud ordinaire. Avant de comparer deux
//! configurations dont l'une peut contenir des défauts (configuration lue sur un équipement),
//! normaliser les deux avec `defaults::reduced_form`, sans quoi des différences artificielles
//! apparaissent.
//!
//! # Exemple chiffré
//!
//! Voir la proposition de contrat `WP102-contrat-nos-data.md`, §« diff : ordre et édition produite ».

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::context::{YangContext, SchemaFingerprint};
use nos_yang::schema::{NodeKind, NodeSchema};

use crate::tree::{DataTree, Position, Subtree, NodeView};
use crate::path::{DataPath, Step, Predicate, predicate_text};
use crate::errors::DataError;
use crate::merge::{
    LoggedTree, Edition, OperationKind, Insertion, NodeEdition, Deletion, chain_of_cases,
    children_of,
};
use crate::value::{DataValue, equal_for_node};

/// Ce qui change à un chemin.
///
/// ```no_run
/// # fn exemple(c: &nos_data::diff::Change) {
/// use nos_data::diff::ChangeKind;
/// match &c.kind {
///     ChangeKind::Created { content, .. } => println!("créé : {}", content.size()),
///     ChangeKind::Deleted { .. } => println!("supprimé"),
///     ChangeKind::ModifiedValue { prior, after } => println!("{avant:?} -> {apres:?}"),
///     ChangeKind::Moved { .. } => println!("déplacé"),
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    /// Le nœud (et ses descendants) existe dans B seulement.
    Created {
        /// Le nœud et ses descendants, tels que dans B.
        content: Subtree,
        /// Position dans B (liste `ordered-by user` seulement, voir la documentation du module).
        position: Option<Position>,
    },
    /// Le nœud (et ses descendants) existe dans A seulement.
    Deleted {
        /// Le nœud et ses descendants, tels que dans A.
        old: Subtree,
        /// Position dans A (liste `ordered-by user` seulement).
        former_position: Option<Position>,
    },
    /// La feuille existe des deux côtés avec des valeurs différentes.
    ModifiedValue {
        /// Valeur dans A.
        prior: DataValue,
        /// Valeur dans B.
        after: DataValue,
    },
    /// L'entrée d'une liste `ordered-by user` existe des deux côtés mais doit changer de place.
    Moved {
        /// Position dans A.
        prior: Position,
        /// Position dans B.
        after: Position,
    },
}

/// Un changement : où et quoi.
///
/// ```no_run
/// # fn exemple(c: &nos_data::diff::Change) { println!("{}", c.path); }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Chemin normalisé du nœud (celui du nœud le plus haut pour `Created` et `Deleted`).
    pub path: DataPath,
    /// Nature du changement.
    pub kind: ChangeKind,
}

/// Décompte des changements d'une différence.
///
/// ```
/// use nos_data::diff::DiffSummary;
///
/// assert_eq!(DiffSummary::default().created_items, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiffSummary {
    /// Nombre de changements `Created`.
    pub created_items: usize,
    /// Nombre de changements `Deleted`.
    pub deleted_items: usize,
    /// Nombre de changements `ModifiedValue`.
    pub modifies: usize,
    /// Nombre de changements `Moved`.
    pub moved: usize,
}

/// Différence entre deux arbres : une liste de [`Change`]s sans doublon de chemin.
///
/// `==` compare les **ensembles** de changements (l'ordre ne compte pas), ce qui rend la propriété
/// d'inversion vérifiable hors de l'exception asymétrique des feuilles `union` décrite en I9
/// (`inverse()` ne reconstitue pas l'ordre exact de `diff(b, a)`). Les tests qui vérifient l'ordre
/// lisent `changes()` sur le résultat de `diff`.
///
/// ```no_run
/// # fn exemple(a: &nos_data::tree::DataTree, b: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
/// let d = nos_data::diff::diff(a, b)?;
/// println!("{} changement(s)", d.changes().len());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Difference {
    schema: Arc<YangContext>,
    changes: Vec<Change>,
}

impl Difference {
    /// Différence vide pour ce schéma.
    ///
    /// ```no_run
    /// # fn exemple(ctx: std::sync::Arc<nos_yang::context::YangContext>) {
    /// assert!(nos_data::diff::Difference::empty(ctx).is_empty());
    /// # }
    /// ```
    pub fn empty(schema: Arc<YangContext>) -> Difference {
        Difference {
            schema,
            changes: Vec::new(),
        }
    }

    /// Reconstruit une différence (par exemple relue du disque par M3) à partir de changements.
    /// L'ordre donné est conservé.
    ///
    /// Vérifie chaque changement : chemin résolu contre le schéma (erreurs de `DataPath::resolve`),
    /// genre cohérent avec le nœud (`ModifiedValue` sur une `Leaf` seulement, `Moved` et
    /// positions sur une entrée de liste `ordered-by user` seulement, `content` / `old` dont le
    /// chemin est celui du changement : sinon `IncompatibleKind`), valeurs conformes (`InvalidValue`),
    /// et unicité : `DuplicatedItem` si deux changements ont le même chemin, `Conflict` si un
    /// changement porte sur un descendant d'un nœud créé ou supprimé. `SchemaDifferent` si un
    /// `Subtree` n'a pas la même empreinte.
    ///
    /// ```no_run
    /// # fn exemple(ctx: std::sync::Arc<nos_yang::context::YangContext>, v: Vec<nos_data::diff::Change>) -> Result<(), nos_data::errors::DataError> {
    /// let d = nos_data::diff::Difference::from_changes(ctx, v)?;
    /// # let _ = d; Ok(()) }
    /// ```
    pub fn from_changes(
        schema: Arc<YangContext>,
        changes: Vec<Change>,
    ) -> Result<Difference, DataError> {
        let mut seen_items = HashSet::new();
        let mut created_or_deleted: Vec<DataPath> = Vec::new();

        // Première passe : vérification de l'unicité et des conflits d'ancêtres
        for c in &changes {
            if !seen_items.insert(&c.path) {
                return Err(DataError::DuplicatedItem {
                    path: c.path.clone(),
                });
            }
            for cs in &created_or_deleted {
                if is_strict_descendant(&c.path, cs) {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "changement sur un descendant d'un nœud créé ou supprimé"
                            .to_owned(),
                    });
                }
                if is_strict_descendant(cs, &c.path) {
                    return Err(DataError::Conflict {
                        path: cs.clone(),
                        reason: "changement sur un descendant d'un nœud créé ou supprimé"
                            .to_owned(),
                    });
                }
            }
            if matches!(
                c.kind,
                ChangeKind::Created { .. } | ChangeKind::Deleted { .. }
            ) {
                created_or_deleted.push(c.path.clone());
            }
        }

        // Deuxième passe : vérification contre le schéma
        for c in &changes {
            let (norm, schema_node) = c.path.resolve(&schema)?;
            if norm != c.path {
                return Err(DataError::UnknownPath {
                    path: c.path.clone(),
                });
            }

            match &c.kind {
                ChangeKind::Created { content, position } => {
                    if content.fingerprint_schema() != schema.fingerprint() {
                        return Err(DataError::SchemaDifferent {
                            expected: schema.fingerprint(),
                            found: content.fingerprint_schema(),
                        });
                    }
                    if content.path() != c.path {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "le chemin du sous-arbre diffère du changement".to_owned(),
                        });
                    }
                    if position.is_some() && !schema_node.ordered_by_user() {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "position sur un nœud non ordonné par l'utilisateur".to_owned(),
                        });
                    }
                }
                ChangeKind::Deleted {
                    old,
                    former_position,
                } => {
                    if old.fingerprint_schema() != schema.fingerprint() {
                        return Err(DataError::SchemaDifferent {
                            expected: schema.fingerprint(),
                            found: old.fingerprint_schema(),
                        });
                    }
                    if old.path() != c.path {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "le chemin du sous-arbre diffère du changement".to_owned(),
                        });
                    }
                    if former_position.is_some() && !schema_node.ordered_by_user() {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "position sur un nœud non ordonné par l'utilisateur".to_owned(),
                        });
                    }
                }
                ChangeKind::ModifiedValue { prior, after } => {
                    if schema_node.kind() != NodeKind::Leaf {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "ValeurModifiee sur un nœud qui n'est pas une feuille"
                                .to_owned(),
                        });
                    }
                    if schema_node.is_key() {
                        return Err(DataError::ImmutableKey {
                            path: c.path.clone(),
                        });
                    }
                    prior
                        .conforms_to(schema_node)
                        .map_err(|e| with_path(e, c.path.clone()))?;
                    after
                        .conforms_to(schema_node)
                        .map_err(|e| with_path(e, c.path.clone()))?;
                }
                ChangeKind::Moved { prior, after } => {
                    if !matches!(
                        schema_node.kind(),
                        NodeKind::List | NodeKind::LeavesList
                    ) || !schema_node.ordered_by_user()
                    {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "Deplace sur un nœud non ordonné par l'utilisateur".to_owned(),
                        });
                    }
                    if matches!(prior, Position::First | Position::After(_))
                        || matches!(after, Position::First | Position::After(_))
                    {
                        return Err(DataError::IncompatibleKind {
                            path: c.path.clone(),
                            reason: "position Premier ou Apres interdite".to_owned(),
                        });
                    }
                }
            }
        }

        Ok(Difference {
            schema,
            changes,
        })
    }

    /// Le schéma de la différence.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _ = d.schema(); }
    /// ```
    pub fn schema(&self) -> &Arc<YangContext> {
        &self.schema
    }

    /// Empreinte du schéma de la différence.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _ = d.fingerprint_schema(); }
    /// ```
    pub fn fingerprint_schema(&self) -> SchemaFingerprint {
        self.schema.fingerprint()
    }

    /// Les changements, dans l'ordre de la documentation du module (pour une différence rendue par
    /// `diff`).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { for c in d.changes() { println!("{}", c.path); } }
    /// ```
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// `true` s'il n'y a aucun changement.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { assert_eq!(d.is_empty(), d.changes().is_empty()); }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// La différence inverse : applique-la à B pour retrouver A.
    ///
    /// `Created` devient `Deleted` (`position` devient `former_position`) et réciproquement ;
    /// `ModifiedValue` échange `prior` et `after` ; `Moved` échange `prior` et `after`. Les
    /// changements sont rendus dans l'ordre **inverse** de la séquence d'origine (l'ordre exact de
    /// `diff(b, a)` n'est pas reconstitué, voir `==`). Vérifie `d.inverse().inverse() == d` ; pour
    /// les feuilles `union`, I9 documente pourquoi cette inversion n'est pas toujours `diff(b, a)`.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _i = d.inverse(); }
    /// ```
    pub fn inverse(&self) -> Difference {
        let mut inv = Vec::with_capacity(self.changes.len());
        for c in self.changes.iter().rev() {
            let kind = match &c.kind {
                ChangeKind::Created { content, position } => ChangeKind::Deleted {
                    old: content.clone(),
                    former_position: position.clone(),
                },
                ChangeKind::Deleted {
                    old,
                    former_position,
                } => ChangeKind::Created {
                    content: old.clone(),
                    position: former_position.clone(),
                },
                ChangeKind::ModifiedValue { prior, after } => {
                    ChangeKind::ModifiedValue {
                        prior: after.clone(),
                        after: prior.clone(),
                    }
                }
                ChangeKind::Moved { prior, after } => ChangeKind::Moved {
                    prior: after.clone(),
                    after: prior.clone(),
                },
            };
            inv.push(Change {
                path: c.path.clone(),
                kind,
            });
        }
        Difference {
            schema: self.schema.clone(),
            changes: inv,
        }
    }

    /// Décompte par genre de changement.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let r = d.summary(); println!("{}", r.created_items + r.deleted_items); }
    /// ```
    pub fn summary(&self) -> DiffSummary {
        let mut r = DiffSummary::default();
        for c in &self.changes {
            match &c.kind {
                ChangeKind::Created { .. } => r.created_items += 1,
                ChangeKind::Deleted { .. } => r.deleted_items += 1,
                ChangeKind::ModifiedValue { .. } => r.modifies += 1,
                ChangeKind::Moved { .. } => r.moved += 1,
            }
        }
        r
    }

    /// Chemins des changements, triés, sans doublon. Le tri est l'ordre `Ord` de `DataPath`, donc
    /// **textuel** sur les valeurs de clés (`[id='10']` avant `[id='9']`).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _c = d.touched_paths(); }
    /// ```
    pub fn touched_paths(&self) -> Vec<DataPath> {
        let mut v: Vec<DataPath> = self.changes.iter().map(|c| c.path.clone()).collect();
        v.sort();
        v.dedup();
        v
    }

    /// Édition `<edit-config>` qui applique cette différence : ce qui sera envoyé à l'équipement.
    ///
    /// L'édition est canonique (voir `merge.rs`) et ne contient que : les nœuds qui changent, leurs
    /// ancêtres (sans opération) et les clés des entrées de liste du chemin — rien d'autre.
    ///
    /// - `Deleted` : le nœud (une entrée de liste n'a que ses clés comme enfants) avec
    ///   `operation = Some(Erasure)` ou `Some(Removal)` selon `deletion` ; une feuille a
    ///   `value: None` ; une entrée de liste de feuilles a sa `value`.
    /// - `Created` : le contenu complet (ordre I5), sans opération (fusion).
    /// - `ModifiedValue` : la feuille avec la nouvelle valeur, sans opération.
    /// - `Moved` : l'entrée avec ses clés seules (ou sa valeur), sans opération, avec `insertion`.
    /// - Dans une liste `ordered-by user`, chaque entrée créée ou déplacée porte `insertion`
    ///   `Before(clusteré or value de l'entrée who current suit inside B)` ou `Last`.
    ///
    /// **Ordre des enfants** d'un même nœud de l'édition : l'ordre du schéma, clés en premier (I5),
    /// comme dans un arbre ; les entrées d'une liste `ordered-by system` par clés croissantes. Deux
    /// règles particulières :
    ///
    /// - parmi les frères qui appartiennent au **même `choice`** (même `NodeSchema::parent_choice`),
    ///   les nœuds supprimés viennent d'abord (la suppression de l'ancien cas précède la création du
    ///   nouveau, sinon le `delete` échouerait en `data-missing`), chaque groupe gardant l'ordre du
    ///   schéma ; hors de ce cas, aucune suppression n'est avancée ;
    /// - pour les entrées d'une même liste `ordered-by user` : d'abord les entrées qui ne sont ni
    ///   créées ni déplacées (supprimées ou n'ayant que des changements internes), dans l'ordre de
    ///   `changes()` ; puis les entrées créées ou déplacées dans l'ordre **inverse** de B,
    ///   c'est-à-dire en respectant la contrainte « une entrée est émise après l'entrée créée ou
    ///   déplacée qui la suit dans B » ; à contraintes égales, l'entrée la plus tardive dans
    ///   `changes()` d'abord. Chaque entrée est ainsi placée devant une entrée déjà à sa place
    ///   finale (RFC 7950 §7.8.6 : traitement un par un, dans l'ordre des éléments).
    ///
    /// Une différence vide donne une édition vide. Complexité O(taille de la différence × profondeur).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) {
    /// use nos_data::merge::Deletion;
    /// let e = d.in_revision(Deletion::Delete);
    /// println!("{}", e.roots.len());
    /// # }
    /// ```
    pub fn in_revision(&self, deletion: Deletion) -> Edition {
        if self.is_empty() {
            return Edition::new_value(self.schema.clone());
        }

        let mut builder = EditBuilder::new(&self.schema, deletion);
        for (i, c) in self.changes.iter().enumerate() {
            builder.add_change(i, c);
        }

        builder.build()
    }
}

impl PartialEq for Difference {
    /// Même empreinte de schéma et même ensemble de changements (l'ordre est ignoré ; chaque chemin
    /// n'apparaît qu'une fois).
    fn eq(&self, other: &Difference) -> bool {
        if self.fingerprint_schema() != other.fingerprint_schema() {
            return false;
        }
        if self.changes.len() != other.changes.len() {
            return false;
        }

        let mut card = HashMap::with_capacity(self.changes.len());
        for c in &self.changes {
            card.insert(&c.path, c);
        }

        for c_autre in &other.changes {
            match card.get(&c_autre.path) {
                Some(&c_self) if c_self == c_autre => {}
                _ => return false,
            }
        }

        true
    }
}

impl Eq for Difference {}

/// Calcule la différence entre `a` (avant) et `b` (après).
///
/// Erreurs : `SchemaDifferent { expected: fingerprint de a, found: fingerprint de b }`. Les nœuds
/// marqués « défaut » comptent comme des nœuds ordinaires. Complexité : O(n log n) sur le nombre de
/// nœuds ; pour une liste `ordered-by user`, O((n + m) · log(n + m)) (départage B1, voir
/// `find_plsc`). L'algorithme de plus longue sous-suite commune est libre ; le nombre de
/// `Moved` est imposé par I10.
///
/// ```no_run
/// # fn exemple(a: &nos_data::tree::DataTree, b: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
/// let d = nos_data::diff::diff(a, b)?;
/// assert_eq!(d.is_empty(), a == b);
/// # Ok(()) }
/// ```
pub fn diff(a: &DataTree, b: &DataTree) -> Result<Difference, DataError> {
    if a.fingerprint_schema() != b.fingerprint_schema() {
        return Err(DataError::SchemaDifferent {
            expected: a.fingerprint_schema(),
            found: b.fingerprint_schema(),
        });
    }

    if a == b {
        return Ok(Difference::empty(a.schema().clone()));
    }

    let mut changes = Vec::new();
    diff_children(a, b, a.roots(), b.roots(), &mut changes)?;

    Ok(Difference {
        schema: a.schema().clone(),
        changes,
    })
}

fn sort_user_changes<'a>(changes: &[&'a Change]) -> Vec<&'a Change> {
    if changes.len() <= 1 {
        return changes.to_vec();
    }

    // Regrouper par parent
    let mut by_parent: HashMap<DataPath, Vec<(usize, &'a Change)>> = HashMap::new();
    for (i, c) in changes.iter().enumerate() {
        let parent = c.path.parent().unwrap_or_else(DataPath::root);
        by_parent.entry(parent).or_default().push((i, *c));
    }

    let mut outcome = Vec::with_capacity(changes.len());

    for (_, group) in by_parent {
        let n = group.len();
        if n == 1 {
            outcome.push(group[0].1);
            continue;
        }

        // Index par (nom_noeud, &predicat) -> index dans groupe
        let mut index_by_node: HashMap<(&str, &Predicate), usize> = HashMap::with_capacity(n);
        for (idx, (_, c)) in group.iter().enumerate() {
            if let Some(latest) = c.path.last_step() {
                index_by_node.insert((&latest.name, &latest.predicate), idx);
            }
        }

        let mut in_degree = vec![0usize; n];
        let mut adj = vec![Vec::new(); n];

        for i in 0..n {
            let (_, ci) = group[i];
            let pos_ref = match &ci.kind {
                ChangeKind::Created {
                    position: Some(Position::Before(p) | Position::After(p)),
                    ..
                } => Some(p),
                ChangeKind::Moved {
                    after: Position::Before(p) | Position::After(p),
                    ..
                } => Some(p),
                _ => None,
            };

            if let Some(pred_ref) = pos_ref
                && let Some(latest) = ci.path.last_step()
                && let Some(&j) = index_by_node.get(&(&latest.name as &str, pred_ref))
                && i != j
            {
                adj[j].push(i);
                in_degree[i] += 1;
            }
        }

        let mut heap = std::collections::BinaryHeap::new();
        for i in 0..n {
            if in_degree[i] == 0 {
                heap.push(std::cmp::Reverse((group[i].0, i)));
            }
        }

        let mut order_group = Vec::with_capacity(n);
        let mut seen_items = vec![false; n];

        while let Some(std::cmp::Reverse((_, u))) = heap.pop() {
            seen_items[u] = true;
            order_group.push(group[u].1);
            for &v in &adj[u] {
                in_degree[v] = in_degree[v].saturating_sub(1);
                if in_degree[v] == 0 && !seen_items[v] {
                    heap.push(std::cmp::Reverse((group[v].0, v)));
                }
            }
        }

        // Si cycle résiduel, ajouter le reste
        for i in 0..n {
            if !seen_items[i] {
                order_group.push(group[i].1);
            }
        }

        outcome.extend(order_group);
    }

    outcome
}

/// Applique `d` à `tree`, strictement.
///
/// Les conditions sont vérifiées sur l'état **initial** de `tree` (avant toute modification) :
/// `Deleted` : le nœud existe et son sous-arbre est égal (I6) à `old` ; `Created` : le nœud n'existe
/// pas (un nœud marqué « défaut » compte comme existant) ; `ModifiedValue` : la feuille existe et sa
/// valeur est `prior` ; `Moved` : l'entrée existe. Sinon `Conflict { path, reason }`. Puis les
/// changements sont appliqués dans un ordre sûr choisi par l'implémentation (suppressions d'abord ;
/// pour une liste `ordered-by user`, les entrées créées ou déplacées dans l'ordre inverse de leur
/// séquence, voir `in_revision`). Aucun nœud n'est supprimé implicitement par la règle des choix (I3) :
/// si le résultat contenait deux cas d'un même choix : `MultipleCases`. Une position qui désigne
/// une entrée absente de l'état final : `Conflict`.
///
/// Erreurs : `SchemaDifferent` (empreintes de `tree` et de `d`), `Conflict`, `MultipleCases`.
/// Atomique (I11) : chaque écriture est journalisée (contenu réel et marques « défaut » des nœuds
/// touchés, ordre d'origine des listes `ordered-by user` dont l'ordre change, relevé une fois par
/// liste) ; en cas d'erreur le journal est rejoué à l'envers, sans copie de l'arbre.
///
/// Complexité : O(taille de la différence × profondeur × log largeur), plus la comparaison et la
/// copie des sous-arbres supprimés, plus O(largeur) une fois par parent concerné (contrôle des
/// choix et des positions de référence) et une fois par liste utilisateur dont l'ordre change.
///
/// ```no_run
/// # fn exemple(a: &mut nos_data::tree::DataTree, d: &nos_data::diff::Difference) -> Result<(), nos_data::errors::DataError> {
/// nos_data::diff::apply(a, d)?;
/// # Ok(()) }
/// ```
pub fn apply(tree: &mut DataTree, d: &Difference) -> Result<(), DataError> {
    if tree.fingerprint_schema() != d.fingerprint_schema() {
        return Err(DataError::SchemaDifferent {
            expected: tree.fingerprint_schema(),
            found: d.fingerprint_schema(),
        });
    }

    if d.is_empty() {
        return Ok(());
    }

    // 1. Validation stricte sur l'état initial
    for c in &d.changes {
        match &c.kind {
            ChangeKind::Deleted { old, .. } => {
                let _view = tree
                    .obtain(&c.path)
                    .ok_or_else(|| DataError::Conflict {
                        path: c.path.clone(),
                        reason: "le nœud à delete n'existe pas".to_owned(),
                    })?;
                let sa = tree
                    .sub_tree(&c.path)
                    .ok_or_else(|| DataError::Conflict {
                        path: c.path.clone(),
                        reason: "impossible d'extraire le sous-arbre".to_owned(),
                    })?;
                if &sa != old {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "le sous-arbre actuel diffère de l'état attendu".to_owned(),
                    });
                }
            }
            ChangeKind::Created { position, .. } => {
                if tree.obtain(&c.path).is_some() {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "le nœud à créer existe déjà".to_owned(),
                    });
                }
                if let Some(Position::Before(pred) | Position::After(pred)) = position
                    && let Some(latest) = c.path.last_step()
                    && latest.predicate == *pred
                {
                    let attr = if matches!(pred, Predicate::DataValue(_)) {
                        "value"
                    } else {
                        "key"
                    };
                    return Err(DataError::InvalidAttribute {
                        path: c.path.clone(),
                        attribute: attr.to_owned(),
                        value: predicate_text(pred),
                    });
                }
            }
            ChangeKind::ModifiedValue { prior, .. } => {
                let view = tree
                    .obtain(&c.path)
                    .ok_or_else(|| DataError::Conflict {
                        path: c.path.clone(),
                        reason: "la feuille à modifier n'existe pas".to_owned(),
                    })?;
                if view.schema().is_key() {
                    return Err(DataError::ImmutableKey {
                        path: c.path.clone(),
                    });
                }
                if !view
                    .value()
                    .is_some_and(|current| equal_for_node(view.schema(), current, prior))
                {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "la valeur actuelle diffère de la valeur attendue".to_owned(),
                    });
                }
            }
            ChangeKind::Moved { after, .. } => {
                if tree.obtain(&c.path).is_none() {
                    return Err(DataError::Conflict {
                        path: c.path.clone(),
                        reason: "l'entrée à déplacer n'existe pas".to_owned(),
                    });
                }
                if let Position::Before(pred) | Position::After(pred) = after
                    && let Some(latest) = c.path.last_step()
                    && latest.predicate == *pred
                {
                    let attr = if matches!(pred, Predicate::DataValue(_)) {
                        "value"
                    } else {
                        "key"
                    };
                    return Err(DataError::InvalidAttribute {
                        path: c.path.clone(),
                        attribute: attr.to_owned(),
                        value: predicate_text(pred),
                    });
                }
            }
        }
    }

    // 2. Choix (I3) : `apply` n'efface jamais un nœud implicitement. Sous chaque parent où un
    //    nœud d'un `case` est créé, les enfants qui restent (non supprimés) et les nœuds créés ne
    //    doivent pas occuper deux cas d'un même choix (choix imbriqués compris). Les enfants d'un
    //    parent (premier niveau compris) sont lus une seule fois.
    let schema_arc = tree.schema().clone();
    let deleted_set: HashSet<DataPath> = d
        .changes
        .iter()
        .filter(|c| matches!(c.kind, ChangeKind::Deleted { .. }))
        .map(|c| c.path.clone())
        .collect();

    let mut chains_created: HashMap<DataPath, Vec<Vec<(u32, u32)>>> = HashMap::new();
    for c in &d.changes {
        if let ChangeKind::Created { .. } = c.kind {
            let (_, schema_node) = c.path.resolve(&schema_arc)?;
            let chain = chain_of_cases(schema_node);
            if !chain.is_empty() {
                let parent = c.path.parent().unwrap_or_else(DataPath::root);
                chains_created.entry(parent).or_default().push(chain);
            }
        }
    }
    for (parent, created_items) in &chains_created {
        let mut occupied_items: HashMap<u32, u32> = HashMap::new();
        let mut by_schema: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
        let mut remaining_entries: Vec<Vec<(u32, u32)>> = Vec::new();
        for child in children_of(tree, parent) {
            let chain = by_schema
                .entry(child.schema().id().rank())
                .or_insert_with(|| chain_of_cases(child.schema()));
            if !chain.is_empty() && !deleted_set.contains(&child.path()) {
                remaining_entries.push(chain.clone());
            }
        }
        for chain in remaining_entries.iter().chain(created_items) {
            for &(choice, case) in chain {
                if *occupied_items.entry(choice).or_insert(case) != case {
                    return Err(DataError::MultipleCases {
                        path: parent.clone(),
                    });
                }
            }
        }
    }

    // 3. Vérification des positions de référence dans l'état final (une lecture des enfants par
    //    parent concerné).
    let mut creations_per_parent: HashMap<DataPath, HashSet<(String, Predicate)>> =
        HashMap::new();
    for c in &d.changes {
        if let ChangeKind::Created { .. } = c.kind {
            let parent_child = c.path.parent().unwrap_or_else(DataPath::root);
            if let Some(latest) = c.path.last_step() {
                creations_per_parent
                    .entry(parent_child)
                    .or_default()
                    .insert((latest.name.clone(), latest.predicate.clone()));
            }
        }
    }

    let mut final_entries_by_parent: HashMap<DataPath, HashSet<(String, Predicate)>> =
        HashMap::new();
    for c in &d.changes {
        let pos_ref = match &c.kind {
            ChangeKind::Created {
                position: Some(Position::Before(pred) | Position::After(pred)),
                ..
            } => Some(pred),
            ChangeKind::Moved {
                after: Position::Before(pred) | Position::After(pred),
                ..
            } => Some(pred),
            _ => None,
        };

        if pos_ref.is_some() {
            let parent_child = c.path.parent().unwrap_or_else(DataPath::root);
            final_entries_by_parent.entry(parent_child).or_default();
        }
    }

    for (parent_child, set) in &mut final_entries_by_parent {
        for e in children_of(tree, parent_child) {
            if !deleted_set.contains(&e.path()) {
                let and = e.step();
                set.insert((and.name, and.predicate));
            }
        }
        if let Some(created_items) = creations_per_parent.get(parent_child) {
            set.extend(created_items.iter().cloned());
        }
    }

    for c in &d.changes {
        let pos_ref = match &c.kind {
            ChangeKind::Created {
                position: Some(Position::Before(pred)),
                ..
            } => Some(pred),
            ChangeKind::Moved {
                after: Position::Before(pred),
                ..
            } => Some(pred),
            _ => None,
        };

        if let Some(pred) = pos_ref {
            let parent_child = c.path.parent().unwrap_or_else(DataPath::root);
            let name = c
                .path
                .last_step()
                .map(|e| e.name.clone())
                .unwrap_or_default();
            if let Some(set) = final_entries_by_parent.get(&parent_child)
                && !set.contains(&(name, pred.clone()))
            {
                return Err(DataError::Conflict {
                    path: c.path.clone(),
                    reason: "l'entrée de référence pour l'insertion n'existe pas dans l'état final"
                        .to_owned(),
                });
            }
        }
    }

    // 4. Application, chaque écriture étant journalisée (voir `merge::LoggedTree` : contenu
    //    réel et marques « défaut » des nœuds touchés, ordre d'origine des listes utilisateur).
    let mut deleted_items: Vec<&Change> = d
        .changes
        .iter()
        .filter(|c| matches!(c.kind, ChangeKind::Deleted { .. }))
        .collect();
    deleted_items.sort_by_key(|c| std::cmp::Reverse(c.path.steps().len()));

    let mut user_changes: Vec<&Change> = Vec::new();
    let mut other_additions: Vec<&Change> = Vec::new();
    for c in &d.changes {
        match &c.kind {
            ChangeKind::Created {
                position: Some(_), ..
            }
            | ChangeKind::Moved { .. } => user_changes.push(c),
            ChangeKind::Created { position: None, .. } => other_additions.push(c),
            _ => {}
        }
    }
    let user_ordered = sort_user_changes(&user_changes);

    let mut log = LoggedTree::new(tree);
    let outcome = execute_changes(
        &mut log,
        &deleted_items,
        &d.changes,
        &other_additions,
        &user_ordered,
    );
    match outcome {
        Ok(()) => {
            log.validate();
            Ok(())
        }
        Err(e) => {
            log.abandon();
            Err(e)
        }
    }
}

/// Étape 4 de [`apply`] : suppressions, valeurs, créations, puis listes utilisateur.
fn execute_changes(
    log: &mut LoggedTree<'_>,
    deleted_items: &[&Change],
    all: &[Change],
    other_additions: &[&Change],
    user_ordered: &[&Change],
) -> Result<(), DataError> {
    for c in deleted_items {
        log.delete(&c.path)?;
    }
    for c in all {
        if let ChangeKind::ModifiedValue { after, .. } = &c.kind {
            log.define_leaf(&c.path, after.clone())?;
        }
    }
    for c in other_additions {
        if let ChangeKind::Created { content, .. } = &c.kind {
            log.graft(&c.path, content.clone())?;
        }
    }
    for c in user_ordered {
        match &c.kind {
            ChangeKind::Created { content, position } => {
                log.graft(&c.path, content.clone())?;
                if let Some(pos) = position
                    && *pos != Position::Last
                {
                    log.place(&c.path, pos.clone())?;
                }
            }
            ChangeKind::Moved { after, .. } => {
                log.place(&c.path, after.clone())?;
            }
            _ => {}
        }
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------
// Comparaison et parcours de deux arbres
// -------------------------------------------------------------------------------------------------

/// Clé de tri des instances pour le départage lexicographique.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SortKey(Vec<DataValue>);

fn compare_keys(node: NodeSchema<'_>, a: &SortKey, b: &SortKey) -> std::cmp::Ordering {
    let schemas = match node.kind() {
        NodeKind::List => node.keys(),
        NodeKind::LeavesList => vec![node],
        _ => Vec::new(),
    };
    for ((va, vb), schema_cle) in a.0.iter().zip(&b.0).zip(schemas) {
        if equal_for_node(schema_cle, va, vb) {
            continue;
        }
        let order = va.cmp(vb);
        if order != std::cmp::Ordering::Equal {
            return order;
        }
    }
    a.0.len().cmp(&b.0.len())
}

fn key_sort_normalized(view: &NodeView<'_>, node: NodeSchema<'_>) -> SortKey {
    let mut key = extract_sort_key(view, node);
    let schemas = match node.kind() {
        NodeKind::List => node.keys(),
        NodeKind::LeavesList => vec![node],
        _ => Vec::new(),
    };
    for (value, schema_cle) in key.0.iter_mut().zip(schemas) {
        *value = normalize_union_key(schema_cle, value);
    }
    key
}

fn normalize_union_key(schema: NodeSchema<'_>, value: &DataValue) -> DataValue {
    if schema
        .leaf_type()
        .is_some_and(|leaf_type| leaf_type.kind() == nos_yang::schema::TypeKind::Union)
        && let Ok(canonical_form) = schema.canonize(&value.canonical_form())
    {
        DataValue::Chain(canonical_form.text)
    } else {
        value.clone()
    }
}

fn extract_sort_key(view: &NodeView<'_>, schema_node: NodeSchema<'_>) -> SortKey {
    match schema_node.kind() {
        NodeKind::List => {
            let keys = schema_node.keys();
            let mut vals = Vec::with_capacity(keys.len());
            for cle_schema in keys {
                if let Some(child) = view.child(&Step::simple(None, cle_schema.name()))
                    && let Some(v) = child.value()
                {
                    vals.push(v.clone());
                }
            }
            SortKey(vals)
        }
        NodeKind::LeavesList => {
            if let Some(v) = view.value() {
                SortKey(vec![v.clone()])
            } else {
                SortKey(Vec::new())
            }
        }
        _ => SortKey(Vec::new()),
    }
}

const LIMIT_KEYS: u64 = 1 << 32;

fn rank_of_key(node: NodeSchema<'_>) -> Option<usize> {
    if !node.is_key() {
        return None;
    }
    node
        .parent_data()?
        .keys()
        .iter()
        .position(|key| *key == node)
}

fn order_schema(node: NodeSchema<'_>) -> u64 {
    match rank_of_key(node) {
        Some(rank) => rank as u64,
        None => LIMIT_KEYS + u64::from(node.id().rank()),
    }
}

fn compute_position_in_list(nodes: &[NodeView<'_>], idx: usize) -> Position {
    if idx + 1 >= nodes.len() {
        Position::Last
    } else {
        Position::Before(nodes[idx + 1].step().predicate)
    }
}

fn is_strict_descendant(parent: &DataPath, descendant: &DataPath) -> bool {
    let ep = parent.steps();
    let ed = descendant.steps();
    ed.len() > ep.len() && ed.starts_with(ep)
}

fn with_path(e: DataError, cur_path: DataPath) -> DataError {
    match e {
        DataError::InvalidValue {
            reason,
            value,
            label_app,
            ..
        } => DataError::InvalidValue {
            path: cur_path,
            reason,
            value,
            label_app,
        },
        other => other,
    }
}

/// Différence récursive entre les enfants de deux nœuds (ou les racines).
fn diff_children(
    a: &DataTree,
    b: &DataTree,
    children_a: Vec<NodeView<'_>>,
    children_b: Vec<NodeView<'_>>,
    changes: &mut Vec<Change>,
) -> Result<(), DataError> {
    let groups_a = group_by_schema_node(children_a);
    let groups_b = group_by_schema_node(children_b);

    let mut ai = 0;
    let mut ib = 0;

    while ai < groups_a.len() && ib < groups_b.len() {
        let (schema_a, ref nodes_a) = groups_a[ai];
        let (schema_b, ref nodes_b) = groups_b[ib];

        let ord_a = order_schema(schema_a);
        let ord_b = order_schema(schema_b);

        if ord_a < ord_b {
            // Le schéma existe dans A seulement -> suppression
            for (idx, na) in nodes_a.iter().enumerate() {
                let pos = if schema_a.ordered_by_user() {
                    Some(compute_position_in_list(nodes_a, idx))
                } else {
                    None
                };
                if let Some(old) = a.sub_tree(&na.path()) {
                    changes.push(Change {
                        path: na.path(),
                        kind: ChangeKind::Deleted {
                            old,
                            former_position: pos,
                        },
                    });
                }
            }
            ai += 1;
        } else if ord_b < ord_a {
            // Le schéma existe dans B seulement -> création
            for (idx, count) in nodes_b.iter().enumerate() {
                let pos = if schema_b.ordered_by_user() {
                    Some(compute_position_in_list(nodes_b, idx))
                } else {
                    None
                };
                if let Some(content) = b.sub_tree(&count.path()) {
                    changes.push(Change {
                        path: count.path(),
                        kind: ChangeKind::Created {
                            content,
                            position: pos,
                        },
                    });
                }
            }
            ib += 1;
        } else {
            // Le même nœud de schéma existe dans les deux
            diff_group_schema(a, b, schema_a, nodes_a, nodes_b, changes)?;
            ai += 1;
            ib += 1;
        }
    }

    while ai < groups_a.len() {
        let (schema_a, ref nodes_a) = groups_a[ai];
        for (idx, na) in nodes_a.iter().enumerate() {
            let pos = if schema_a.ordered_by_user() {
                Some(compute_position_in_list(nodes_a, idx))
            } else {
                None
            };
            if let Some(old) = a.sub_tree(&na.path()) {
                changes.push(Change {
                    path: na.path(),
                    kind: ChangeKind::Deleted {
                        old,
                        former_position: pos,
                    },
                });
            }
        }
        ai += 1;
    }

    while ib < groups_b.len() {
        let (schema_b, ref nodes_b) = groups_b[ib];
        for (idx, count) in nodes_b.iter().enumerate() {
            let pos = if schema_b.ordered_by_user() {
                Some(compute_position_in_list(nodes_b, idx))
            } else {
                None
            };
            if let Some(content) = b.sub_tree(&count.path()) {
                changes.push(Change {
                    path: count.path(),
                    kind: ChangeKind::Created {
                        content,
                        position: pos,
                    },
                });
            }
        }
        ib += 1;
    }

    Ok(())
}

fn group_by_schema_node<'a>(
    children: Vec<NodeView<'a>>,
) -> Vec<(NodeSchema<'a>, Vec<NodeView<'a>>)> {
    let mut groups: Vec<(NodeSchema<'a>, Vec<NodeView<'a>>)> = Vec::new();
    for e in children {
        let s = e.schema();
        if let Some((dernier_schema, list)) = groups.last_mut()
            && *dernier_schema == s
        {
            list.push(e);
            continue;
        }
        groups.push((s, vec![e]));
    }
    groups
}

/// Différence pour un groupe d'instances d'un même nœud de schéma.
fn diff_group_schema(
    a: &DataTree,
    b: &DataTree,
    schema: NodeSchema<'_>,
    nodes_a: &[NodeView<'_>],
    nodes_b: &[NodeView<'_>],
    changes: &mut Vec<Change>,
) -> Result<(), DataError> {
    match schema.kind() {
        NodeKind::Leaf => {
            if let (Some(na), Some(count)) = (nodes_a.first(), nodes_b.first())
                && let (Some(v_a), Some(v_b)) = (na.value(), count.value())
                && !equal_for_diff(schema, v_a, v_b)
            {
                changes.push(Change {
                    path: count.path(),
                    kind: ChangeKind::ModifiedValue {
                        prior: v_a.clone(),
                        after: v_b.clone(),
                    },
                });
            }
        }
        NodeKind::Container { presence } => {
            if let (Some(na), Some(count)) = (nodes_a.first(), nodes_b.first()) {
                let _ = presence;
                diff_children(a, b, na.children(), count.children(), changes)?;
            }
        }
        NodeKind::List | NodeKind::LeavesList => {
            if schema.ordered_by_user() {
                diff_user_list(a, b, schema, nodes_a, nodes_b, changes)?;
            } else {
                diff_system_list(a, b, schema, nodes_a, nodes_b, changes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Compare une feuille dans le sens A → B du diff.
///
/// Une chaîne JSON cible la branche `string` d'une union même si une autre branche accepte le même
/// texte. Cette demande de représentation doit donc être propagée comme `ModifiedValue`. Dans le
/// sens inverse, une valeur chaîne relue ensuite comme branche non-chaîne (par exemple XML) est la
/// même donnée et ne produit aucun diff. Les clés de listes gardent la comparaison canonique
/// symétrique `equal_for_node`, car leur identité ne dépend pas de la branche lexicalement relue.
fn equal_for_diff(node: NodeSchema<'_>, a: &DataValue, b: &DataValue) -> bool {
    if a == b {
        return true;
    }
    if !node
        .leaf_type()
        .is_some_and(|t| t.kind() == nos_yang::schema::TypeKind::Union)
    {
        return false;
    }

    let Ok(canonique_a) = node.canonize(&a.canonical_form()) else {
        return false;
    };
    let Ok(canonique_b) = node.canonize(&b.canonical_form()) else {
        return false;
    };
    if canonique_a.text != canonique_b.text {
        return false;
    }

    !(matches!(b, DataValue::Chain(_)) && !matches!(a, DataValue::Chain(_)))
}

/// Différence d'une liste ou liste de feuilles `ordered-by system`.
fn diff_system_list(
    a: &DataTree,
    b: &DataTree,
    schema: NodeSchema<'_>,
    nodes_a: &[NodeView<'_>],
    nodes_b: &[NodeView<'_>],
    changes: &mut Vec<Change>,
) -> Result<(), DataError> {
    let mut sorted_a: Vec<_> = nodes_a
        .iter()
        .map(|view| (key_sort_normalized(view, schema), view))
        .collect();
    let mut sorted_b: Vec<_> = nodes_b
        .iter()
        .map(|view| (key_sort_normalized(view, schema), view))
        .collect();
    sorted_a.sort_by(|(cle_a, _), (cle_b, _)| compare_keys(schema, cle_a, cle_b));
    sorted_b.sort_by(|(cle_a, _), (cle_b, _)| compare_keys(schema, cle_a, cle_b));

    let mut ai = 0;
    let mut ib = 0;

    while ai < sorted_a.len() && ib < sorted_b.len() {
        let (cle_a, na) = &sorted_a[ai];
        let (cle_b, count) = &sorted_b[ib];

        match compare_keys(schema, cle_a, cle_b) {
            std::cmp::Ordering::Less => {
                if let Some(old) = a.sub_tree(&na.path()) {
                    changes.push(Change {
                        path: na.path(),
                        kind: ChangeKind::Deleted {
                            old,
                            former_position: None,
                        },
                    });
                }
                ai += 1;
            }
            std::cmp::Ordering::Greater => {
                if let Some(content) = b.sub_tree(&count.path()) {
                    changes.push(Change {
                        path: count.path(),
                        kind: ChangeKind::Created {
                            content,
                            position: None,
                        },
                    });
                }
                ib += 1;
            }
            std::cmp::Ordering::Equal => {
                if schema.kind() == NodeKind::List {
                    diff_children(a, b, na.children(), count.children(), changes)?;
                }
                ai += 1;
                ib += 1;
            }
        }
    }

    while ai < sorted_a.len() {
        let na = sorted_a[ai].1;
        if let Some(old) = a.sub_tree(&na.path()) {
            changes.push(Change {
                path: na.path(),
                kind: ChangeKind::Deleted {
                    old,
                    former_position: None,
                },
            });
        }
        ai += 1;
    }

    while ib < sorted_b.len() {
        let count = sorted_b[ib].1;
        if let Some(content) = b.sub_tree(&count.path()) {
            changes.push(Change {
                path: count.path(),
                kind: ChangeKind::Created {
                    content,
                    position: None,
                },
            });
        }
        ib += 1;
    }

    Ok(())
}

#[derive(Debug, Clone)]
struct CommonEntry {
    predicate: Predicate,
    key: SortKey,
    idx_a: usize,
}

/// Différence d'une liste ou liste de feuilles `ordered-by user`.
fn diff_user_list(
    a: &DataTree,
    b: &DataTree,
    schema: NodeSchema<'_>,
    nodes_a: &[NodeView<'_>],
    nodes_b: &[NodeView<'_>],
    changes: &mut Vec<Change>,
) -> Result<(), DataError> {
    let mut map_a: HashMap<Predicate, usize> = HashMap::with_capacity(nodes_a.len());
    for (i, na) in nodes_a.iter().enumerate() {
        map_a.insert(na.step().predicate, i);
    }

    let mut set_b: HashSet<Predicate> = HashSet::with_capacity(nodes_b.len());
    for count in nodes_b {
        set_b.insert(count.step().predicate);
    }

    let mut commons_b = Vec::new();
    for count in nodes_b {
        let pred = count.step().predicate;
        if let Some(&ai) = map_a.get(&pred) {
            commons_b.push(CommonEntry {
                predicate: pred,
                key: extract_sort_key(count, schema),
                idx_a: ai,
            });
        }
    }

    // 1. Calcul de la PLSC avec départage symétrique
    let plsc = find_plsc(&commons_b);

    // 2. Rapprochement des nœuds supprimés par ancres dans A
    // L'ancre est la dernière entrée de A qui précède et qui existe dans B
    let mut deleted_anchors: HashMap<Option<Predicate>, Vec<usize>> = HashMap::new();
    let mut current_anchor: Option<Predicate> = None;

    for (ai, na) in nodes_a.iter().enumerate() {
        let pred = na.step().predicate;
        if set_b.contains(&pred) {
            current_anchor = Some(pred);
        } else {
            deleted_anchors
                .entry(current_anchor.clone())
                .or_default()
                .push(ai);
        }
    }

    // 3. Émission dans l'ordre strict de la documentation
    // D'abord les entrées supprimées n'ayant aucune ancre commune qui les précède dans A
    if let Some(supps_tete) = deleted_anchors.get(&None) {
        for &ai in supps_tete {
            let na = &nodes_a[ai];
            let pos_a = compute_position_in_list(nodes_a, ai);
            if let Some(old) = a.sub_tree(&na.path()) {
                changes.push(Change {
                    path: na.path(),
                    kind: ChangeKind::Deleted {
                        old,
                        former_position: Some(pos_a),
                    },
                });
            }
        }
    }

    // Ensuite parcours dans l'ordre de B
    for (ib, count) in nodes_b.iter().enumerate() {
        let pred_b = count.step().predicate;
        if let Some(&ai) = map_a.get(&pred_b) {
            let na = &nodes_a[ai];
            // Entrée commune : déplacée si hors de la PLSC
            if !plsc.contains(&pred_b) {
                let pos_a = compute_position_in_list(nodes_a, ai);
                let pos_b = compute_position_in_list(nodes_b, ib);
                changes.push(Change {
                    path: count.path(),
                    kind: ChangeKind::Moved {
                        prior: pos_a,
                        after: pos_b,
                    },
                });
            }
            // Changements internes de l'entrée
            if schema.kind() == NodeKind::List {
                diff_children(a, b, na.children(), count.children(), changes)?;
            }
            // Suppressions rattachées à cette ancre
            if let Some(supps) = deleted_anchors.get(&Some(pred_b)) {
                for &ia_supp in supps {
                    let na_delete = &nodes_a[ia_supp];
                    let pos_a = compute_position_in_list(nodes_a, ia_supp);
                    if let Some(old) = a.sub_tree(&na_delete.path()) {
                        changes.push(Change {
                            path: na_delete.path(),
                            kind: ChangeKind::Deleted {
                                old,
                                former_position: Some(pos_a),
                            },
                        });
                    }
                }
            }
        } else {
            // Entrée créée dans B
            let pos_b = compute_position_in_list(nodes_b, ib);
            if let Some(content) = b.sub_tree(&count.path()) {
                changes.push(Change {
                    path: count.path(),
                    kind: ChangeKind::Created {
                        content,
                        position: Some(pos_b),
                    },
                });
            }
        }
    }

    Ok(())
}

/// Entrées qui ne bougent pas : la plus longue sous-suite commune choisie par la règle B1.
///
/// `commons_b` donne, dans l'ordre de B, les entrées présentes des deux côtés avec leur rang dans
/// A (`idx_a`, deux à deux différents). Une sous-suite commune est une sous-suite de `commons_b`
/// dont les `idx_a` croissent. Parmi celles de longueur maximale, on rend celle dont l'ensemble
/// des clés, trié, est le plus petit lexicographiquement (B1).
///
/// Méthode, O(n log n) :
///
/// 1. `end[i]` (longueur de la plus longue sous-suite qui finit par `i`) et `start[i]` (qui commence
///    par `i`) par la méthode des « piles » de patience, avec recherche dichotomique ;
/// 2. `i` est sur une sous-suite maximale (longueur `L`) si et seulement si
///    `end[i] + start[i] - 1 == L`, et il y occupe alors toujours le rang `end[i]` : on range ces
///    entrées en `L` couches. Dans une couche, l'ordre de B fait décroître `idx_a` ;
/// 3. on prend les entrées par clé croissante ; une entrée est gardée si elle est compatible avec
///    les entrées déjà gardées. C'est exact : la plus petite clé compatible est forcément dans
///    l'ensemble minimal (un ensemble qui ne la contient pas a, au premier écart, une clé plus
///    grande). Les entrées compatibles d'une couche forment un intervalle de cette couche ; garder
///    une entrée réduit son intervalle à elle seule, puis on propage vers les couches voisines
///    (successeurs vers le haut, prédécesseurs vers le bas), en s'arrêtant dès qu'un intervalle ne
///    change plus. Chaque pas de propagation qui continue réduit un intervalle d'au moins une
///    entrée : au total O(n) pas, chacun en O(log n).
fn find_plsc(commons_b: &[CommonEntry]) -> HashSet<Predicate> {
    let ranks: Vec<usize> = commons_b.iter().map(|c| c.idx_a).collect();
    let mut by_key: Vec<usize> = (0..commons_b.len()).collect();
    by_key.sort_by(|&i, &j| commons_b[i].key.cmp(&commons_b[j].key).then(i.cmp(&j)));
    plsc_b1(&ranks, &by_key)
        .into_iter()
        .map(|i| commons_b[i].predicate.clone())
        .collect()
}

/// Cœur de [`find_plsc`] : `a` (valeurs deux à deux différentes) et `by_key` (les indices de
/// `a` par clé croissante). Rend les indices gardés.
fn plsc_b1(a: &[usize], by_key: &[usize]) -> Vec<usize> {
    let n = a.len();
    if n == 0 {
        return Vec::new();
    }

    // 1. Longueurs de la plus longue sous-suite croissante qui finit (resp. commence) en i.
    let mut end = vec![0usize; n];
    let mut stacks: Vec<usize> = Vec::new();
    for (i, &x) in a.iter().enumerate() {
        let p = stacks.partition_point(|&t| t < x);
        if p == stacks.len() {
            stacks.push(x);
        } else {
            stacks[p] = x;
        }
        end[i] = p + 1;
    }
    let l = stacks.len();
    let mut start = vec![0usize; n];
    // De droite à gauche : on cherche une suite décroissante, donc croissante sur `MAX - x`.
    let mut stacks: Vec<usize> = Vec::new();
    for i in (0..n).rev() {
        let x = usize::MAX - a[i];
        let p = stacks.partition_point(|&t| t < x);
        if p == stacks.len() {
            stacks.push(x);
        } else {
            stacks[p] = x;
        }
        start[i] = p + 1;
    }

    // 2. Couches des entrées qui sont sur une sous-suite maximale.
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); l];
    let mut layer_rank = vec![usize::MAX; n];
    for i in 0..n {
        if end[i] + start[i] == l + 1 {
            let k = end[i] - 1;
            layer_rank[i] = layers[k].len();
            layers[k].push(i);
        }
    }

    // 3. Intervalles d'entrées encore compatibles, couche par couche.
    let mut low: Vec<usize> = vec![0; l];
    let mut high: Vec<usize> = layers.iter().map(|c| c.len().saturating_sub(1)).collect();
    let mut pinned = vec![false; l];
    let mut remaining_items = l;

    for &y in by_key {
        if remaining_items == 0 {
            break;
        }
        let r = layer_rank[y];
        if r == usize::MAX {
            continue;
        }
        let k = end[y] - 1;
        if pinned[k] || r < low[k] || r > high[k] {
            continue;
        }
        pinned[k] = true;
        remaining_items -= 1;
        low[k] = r;
        high[k] = r;

        // Vers le haut : successeurs de l'intervalle de la couche j - 1 dans la couche j.
        for j in k + 1..l {
            let prev = &layers[j - 1];
            let x_low = prev[low[j - 1]];
            let x_high = prev[high[j - 1]];
            let c = &layers[j];
            // Successeurs de x : plus loin dans B (préfixe exclu) et plus loin dans A (préfixe).
            let g = c.partition_point(|&z| z <= x_low);
            let d = c.partition_point(|&z| a[z] > a[x_high]).saturating_sub(1);
            let (count, nh) = (low[j].max(g), high[j].min(d));
            if (count, nh) == (low[j], high[j]) {
                break;
            }
            low[j] = count;
            high[j] = nh;
        }
        // Vers le bas : prédécesseurs de l'intervalle de la couche j + 1 dans la couche j.
        for j in (0..k).rev() {
            let next_one = &layers[j + 1];
            let z_low = next_one[low[j + 1]];
            let z_high = next_one[high[j + 1]];
            let c = &layers[j];
            let g = c.partition_point(|&x| a[x] > a[z_low]);
            let d = c.partition_point(|&x| x < z_high).saturating_sub(1);
            let (count, nh) = (low[j].max(g), high[j].min(d));
            if (count, nh) == (low[j], high[j]) {
                break;
            }
            low[j] = count;
            high[j] = nh;
        }
    }

    layers
        .iter()
        .zip(&low)
        .filter_map(|(c, &b)| c.get(b).copied())
        .collect()
}

// -------------------------------------------------------------------------------------------------
// Construction de l'édition canonique
// -------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct NodeEditionInternal {
    path: DataPath,
    value: Option<DataValue>,
    operation: Option<OperationKind>,
    insertion: Option<Insertion>,
    is_deleted: bool,
    order_change: usize,
    order_tree: usize,
    children: HashMap<DataPath, NodeEditionInternal>,
}

impl NodeEditionInternal {
    fn new(path: DataPath) -> Self {
        NodeEditionInternal {
            path,
            value: None,
            operation: None,
            insertion: None,
            is_deleted: false,
            order_change: usize::MAX,
            order_tree: 0,
            children: HashMap::new(),
        }
    }
}

fn add_keys_if_list(schema: &YangContext, node: &mut NodeEditionInternal) {
    if let Ok((_, schema_node)) = node.path.resolve(schema)
        && schema_node.kind() == NodeKind::List
        && let Some(latest) = node.path.last_step()
        && let Predicate::Keys(ref kvs) = latest.predicate
    {
        for cle_schema in schema_node.keys() {
            let path_key = node
                .path
                .join(Step::simple(Some(cle_schema.module()), cle_schema.name()));
            if node.children.contains_key(&path_key) {
                continue;
            }
            if let Some((_, val_str)) = kvs.iter().find(|(k, _)| k == cle_schema.name())
                && let Ok(val) = DataValue::from_lexical(cle_schema, val_str)
            {
                node
                    .children
                    .entry(path_key.clone())
                    .or_insert_with(|| NodeEditionInternal {
                        path: path_key,
                        value: Some(val),
                        operation: None,
                        insertion: None,
                        is_deleted: false,
                        order_change: usize::MAX,
                        order_tree: 0,
                        children: HashMap::new(),
                    });
            }
        }
    }
}

fn index_change_min(e: &NodeEditionInternal) -> usize {
    let mut min = e.order_change;
    for enf in e.children.values() {
        min = min.min(index_change_min(enf));
    }
    min
}

fn import_content(dest: &mut NodeEditionInternal, view: NodeView<'_>, counter: &mut usize) {
    dest.value = view.value().cloned();
    for enf in view.children() {
        let mut child_dest = NodeEditionInternal::new(enf.path());
        *counter += 1;
        child_dest.order_tree = *counter;
        import_content(&mut child_dest, enf, counter);
        dest.children.insert(enf.path(), child_dest);
    }
}

fn key_sort_edition(node: &NodeEditionInternal, schema: NodeSchema<'_>) -> SortKey {
    match schema.kind() {
        NodeKind::List => {
            let schema_keys = schema.keys();
            let mut values = Vec::with_capacity(schema_keys.len());
            let latest = node.path.last_step();
            if let Some(d) = latest
                && let Predicate::Keys(ref kvs) = d.predicate
            {
                for c_schema in schema_keys {
                    if let Some((_, v_str)) = kvs.iter().find(|(k, _)| k == c_schema.name())
                        && let Ok(v) = DataValue::from_lexical(c_schema, v_str)
                    {
                        values.push(v);
                    }
                }
            }
            SortKey(values)
        }
        NodeKind::LeavesList => {
            let latest = node.path.last_step();
            if let Some(d) = latest
                && let Predicate::DataValue(ref v_str) = d.predicate
            {
                if let Ok(v) = DataValue::from_lexical(schema, v_str) {
                    SortKey(vec![v])
                } else {
                    SortKey(Vec::new())
                }
            } else {
                SortKey(Vec::new())
            }
        }
        _ => SortKey(Vec::new()),
    }
}

struct EditBuilder {
    schema: Arc<YangContext>,
    deletion: Deletion,
    roots: HashMap<DataPath, NodeEditionInternal>,
}

impl EditBuilder {
    fn new(schema: &Arc<YangContext>, deletion: Deletion) -> Self {
        EditBuilder {
            schema: schema.clone(),
            deletion,
            roots: HashMap::new(),
        }
    }

    fn ensure_ancestors(&mut self, path: &DataPath) -> &mut NodeEditionInternal {
        let steps = path.steps();
        let root_path = match steps.first() {
            Some(e) => DataPath::from_steps(vec![e.clone()]),
            None => DataPath::root(),
        };
        let mut current = self
            .roots
            .entry(root_path.clone())
            .or_insert_with(|| NodeEditionInternal::new(root_path));

        add_keys_if_list(&self.schema, current);

        for len in 2..=steps.len() {
            let sub_path = DataPath::from_steps(steps[..len].to_vec());
            current = current
                .children
                .entry(sub_path.clone())
                .or_insert_with(|| NodeEditionInternal::new(sub_path));
            add_keys_if_list(&self.schema, current);
        }

        current
    }

    fn add_change(&mut self, idx: usize, c: &Change) {
        let del = self.deletion;
        let schema = self.schema.clone();
        let node = self.ensure_ancestors(&c.path);
        node.order_change = idx;

        match &c.kind {
            ChangeKind::Deleted { old, .. } => {
                node.operation = Some(OperationKind::from(del));
                node.is_deleted = true;
                if let Ok((_, schema_node)) = c.path.resolve(&schema)
                    && schema_node.kind() == NodeKind::LeavesList
                {
                    node.value = old.view().value().cloned();
                }
            }
            ChangeKind::Created { content, position } => {
                node.insertion = position.as_ref().map(|p| Insertion {
                    position: p.clone(),
                });
                // Greffer tous les descendants de `content` dans `node`
                let mut counter = 0;
                import_content(node, content.view(), &mut counter);
            }
            ChangeKind::ModifiedValue { after, .. } => {
                node.value = Some(after.clone());
            }
            ChangeKind::Moved { after, .. } => {
                node.insertion = Some(Insertion {
                    position: after.clone(),
                });
                if let Ok((_, schema_node)) = c.path.resolve(&schema)
                    && schema_node.kind() == NodeKind::LeavesList
                    && let Some(latest) = c.path.last_step()
                    && let Predicate::DataValue(ref s) = latest.predicate
                    && let Ok(val) = DataValue::from_lexical(schema_node, s)
                {
                    node.value = Some(val);
                }
            }
        }
    }

    fn convert_node(&self, internal: NodeEditionInternal) -> NodeEdition {
        let mut internal_children: Vec<NodeEditionInternal> = internal.children.into_values().collect();
        self.sort_children(&internal.path, &mut internal_children);

        let children = internal_children
            .into_iter()
            .map(|e| self.convert_node(e))
            .collect();

        NodeEdition {
            path: internal.path,
            value: internal.value,
            operation: internal.operation,
            insertion: internal.insertion,
            children,
        }
    }

    fn sort_children(&self, _parent_child: &DataPath, children: &mut [NodeEditionInternal]) {
        if children.is_empty() {
            return;
        }

        // 1. Regrouper les enfants par nœud de schéma
        let mut schema_groups: Vec<(NodeSchema<'_>, Vec<NodeEditionInternal>)> = Vec::new();
        for e in children.iter().cloned() {
            if let Ok((_, s)) = e.path.resolve(&self.schema) {
                if let Some((_, list)) = schema_groups.iter_mut().find(|(gs, _)| *gs == s) {
                    list.push(e);
                } else {
                    schema_groups.push((s, vec![e]));
                }
            }
        }

        // 2. Trier chaque groupe selon son genre
        for (schema, instances) in &mut schema_groups {
            if schema.ordered_by_user() {
                // Liste ou liste de feuilles ordonnée par l'utilisateur :
                // Groupe 1 : non créées / non déplacées
                // Groupe 2 : créées ou déplacées (portent insertion)
                let mut g1 = Vec::new();
                let mut g2 = Vec::new();

                for inst in instances.drain(..) {
                    if inst.insertion.is_some() {
                        g2.push(inst);
                    } else {
                        g1.push(inst);
                    }
                }

                g1.sort_by(|a, b| {
                    let ca = index_change_min(a);
                    let cb = index_change_min(b);
                    if ca != cb {
                        ca.cmp(&cb)
                    } else {
                        a.order_tree.cmp(&b.order_tree)
                    }
                });

                // Tri topologique sur g2 : émise après l'entrée créée ou déplacée qui la suit dans B,
                // départagée par l'ordre inverse dans changements().
                let n2 = g2.len();
                let mut predicate_index: HashMap<Predicate, usize> = HashMap::with_capacity(n2);
                for (idx, inst) in g2.iter().enumerate() {
                    if let Some(d) = inst.path.last_step() {
                        predicate_index.insert(d.predicate.clone(), idx);
                    }
                }

                let mut in_degree = vec![0usize; n2];
                let mut adj = vec![Vec::new(); n2];

                for i in 0..n2 {
                    if let Some(ref ins) = g2[i].insertion
                        && let Position::Before(ref p_suivante) = ins.position
                        && let Some(&j) = predicate_index.get(p_suivante)
                        && i != j
                    {
                        // j (l'entrée qui la suit dans B) doit être émise avant i
                        adj[j].push(i);
                        in_degree[i] += 1;
                    }
                }

                let mut heap = std::collections::BinaryHeap::new();
                for i in 0..n2 {
                    if in_degree[i] == 0 {
                        heap.push((g2[i].order_change, i));
                    }
                }

                let mut g2_ordered = Vec::with_capacity(n2);
                let mut seen_items = vec![false; n2];

                while let Some((_, u)) = heap.pop() {
                    seen_items[u] = true;
                    for &v in &adj[u] {
                        in_degree[v] = in_degree[v].saturating_sub(1);
                        if in_degree[v] == 0 && !seen_items[v] {
                            heap.push((g2[v].order_change, v));
                        }
                    }
                    g2_ordered.push(u);
                }

                let mut not_seen: Vec<usize> = (0..n2).filter(|&i| !seen_items[i]).collect();
                not_seen.sort_by_key(|&i| std::cmp::Reverse(g2[i].order_change));
                g2_ordered.extend(not_seen);

                let mut g2_opts: Vec<Option<NodeEditionInternal>> =
                    g2.into_iter().map(Some).collect();
                let mut g2_final = Vec::with_capacity(n2);
                for idx in g2_ordered {
                    if let Some(inst) = g2_opts[idx].take() {
                        g2_final.push(inst);
                    }
                }

                instances.extend(g1);
                instances.extend(g2_final);
            } else if matches!(
                schema.kind(),
                NodeKind::List | NodeKind::LeavesList
            ) {
                // Liste ordonnée par le système : triée par clé / valeur (ordre de Valeur)
                instances.sort_by(|a, b| {
                    let ca = key_sort_edition(a, *schema);
                    let cb = key_sort_edition(b, *schema);
                    ca.cmp(&cb)
                });
            }
        }

        // 3. Trier les groupes de schéma entre eux
        schema_groups.sort_by(|(sa, inst_a), (sb, inst_b)| {
            // Choix : frères du même choix -> suppressions d'abord
            if let (Some((ca, _)), Some((cb, _))) = (sa.parent_choice(), sb.parent_choice())
                && ca == cb
            {
                let has_to_delete = inst_a.iter().any(|e| e.is_deleted);
                let b_a_delete = inst_b.iter().any(|e| e.is_deleted);
                if has_to_delete != b_a_delete {
                    return if has_to_delete {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Greater
                    };
                }
            }

            order_schema(*sa).cmp(&order_schema(*sb))
        });

        // 4. Reconstituer la liste aplatie
        let mut outcome = Vec::with_capacity(children.len());
        for (_, instances) in schema_groups {
            outcome.extend(instances);
        }
        if outcome.len() == children.len() {
            children.clone_from_slice(&outcome);
        }
    }

    fn build(mut self) -> Edition {
        let mut internal_roots: Vec<NodeEditionInternal> =
            std::mem::take(&mut self.roots).into_values().collect();
        self.sort_children(&DataPath::root(), &mut internal_roots);

        let roots = internal_roots
            .into_iter()
            .map(|r| self.convert_node(r))
            .collect();

        Edition {
            schema: self.schema.clone(),
            roots,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    const YANG_TEST: &str = r#"
module t-diff {
  yang-version 1.1; namespace "urn:test:diff"; prefix td;
  container racine {
    leaf nom { type string; }
    list regle {
      key id;
      ordered-by user;
      leaf id { type uint32; }
      leaf action { type string; }
    }
    list union-cle {
      key id;
      leaf id { type union { type uint8; type string; } }
    }
  }
}
"#;

    fn test_ctx() -> Arc<YangContext> {
        let ctx = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("module valide")
            .compile()
            .expect("compilation");
        Arc::new(ctx)
    }

    #[test]
    fn normalization_sort_union_aligned_orders_lexical_and_numeric() {
        let ctx = test_ctx();
        let list = ctx.node("/t-diff:racine/union-cle").expect("liste");
        let key = list.keys().into_iter().next().expect("clé");
        let mut keys = [DataValue::Uint8(2), DataValue::Uint8(11), DataValue::Uint8(7)]
            .into_iter()
            .map(|value| normalize_union_key(key, &value))
            .collect::<Vec<_>>();
        keys.sort();

        assert_eq!(
            normalize_union_key(key, &DataValue::Uint8(42)),
            DataValue::Chain("42".to_owned())
        );
        assert_eq!(
            normalize_union_key(key, &DataValue::Chain("42".to_owned())),
            DataValue::Chain("42".to_owned())
        );
        assert_eq!(
            keys,
            vec![
                DataValue::Chain("11".to_owned()),
                DataValue::Chain("2".to_owned()),
                DataValue::Chain("7".to_owned())
            ]
        );
    }

    const T_DATA: &str = r#"
module t-donnees {
  yang-version 1.1; namespace "urn:nos:test:donnees"; prefix td;
  container racine {
    leaf nom-hote { type string; }
    list regle {
      key seq;
      ordered-by user;
      leaf seq { type uint32; }
      leaf action { type enumeration { enum accepter; enum refuser; } }
    }
    list port {
      key id;
      leaf id { type uint32; }
    }
    choice mode {
      case acces { leaf vlan { type uint16; } }
      case tronc { leaf-list vlans { type uint16; } }
    }
  }
}
"#;

    fn t_data_ctx() -> Arc<YangContext> {
        let ctx = ContextBuilder::new()
            .add_module_text(T_DATA, FormatSource::Yang)
            .expect("module valide")
            .compile()
            .expect("compilation");
        Arc::new(ctx)
    }

    #[test]
    fn test_edit_created_list() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let a = DataTree::new(ctx.clone());
        let mut b = DataTree::new(ctx.clone());
        b.place(
            &DataPath::parse("/t-donnees:racine/regle[seq='2']").unwrap(),
            Position::Last,
        )
        .unwrap();
        b.place(
            &DataPath::parse("/t-donnees:racine/regle[seq='3']").unwrap(),
            Position::Last,
        )
        .unwrap();

        let d = diff(&a, &b).unwrap();
        let e = d.in_revision(Deletion::Delete);

        let mut c = a.clone();
        crate::merge::apply_edition(&mut c, &e, crate::merge::DefaultOperation::Merge)
            .unwrap();
        assert_eq!(c, b);
    }

    #[test]
    fn test_plsc_boundary_cases() {
        // exigence: BRIEF-TEST-3
        // 1. Liste vide
        let empties: Vec<CommonEntry> = Vec::new();
        assert!(find_plsc(&empties).is_empty());

        // 2. Éléments identiques
        let cle1 = SortKey(vec![DataValue::Uint32(1)]);
        let cle2 = SortKey(vec![DataValue::Uint32(2)]);
        let pred1 = Predicate::DataValue("1".to_owned());
        let pred2 = Predicate::DataValue("2".to_owned());

        let identical_items = vec![
            CommonEntry {
                predicate: pred1.clone(),
                key: cle1.clone(),
                idx_a: 0,
            },
            CommonEntry {
                predicate: pred2.clone(),
                key: cle2.clone(),
                idx_a: 1,
            },
        ];
        let plsc = find_plsc(&identical_items);
        assert_eq!(plsc.len(), 2);
        assert!(plsc.contains(&pred1));
        assert!(plsc.contains(&pred2));

        // 3. Éléments inversés [2, 1]
        let inverse_items = vec![
            CommonEntry {
                predicate: pred2.clone(),
                key: cle2.clone(),
                idx_a: 1,
            },
            CommonEntry {
                predicate: pred1.clone(),
                key: cle1.clone(),
                idx_a: 0,
            },
        ];
        let plsc_inv = find_plsc(&inverse_items);
        assert_eq!(plsc_inv.len(), 1);
        // Départage : cle 1 est plus petite que cle 2
        assert!(plsc_inv.contains(&pred1));
    }

    #[test]
    fn test_edit_empty() {
        // exigence: BRIEF-TEST-3
        let ctx = test_ctx();
        let d = Difference::empty(ctx.clone());
        let e = d.in_revision(Deletion::Delete);
        assert!(e.is_empty());
        assert_eq!(e.roots.len(), 0);
        assert!(d.is_empty());
        assert_eq!(d.changes().len(), 0);
        assert_eq!(d.touched_paths().len(), 0);
        assert_eq!(d.schema().fingerprint(), ctx.fingerprint());
        assert_eq!(
            d.summary(),
            DiffSummary {
                created_items: 0,
                deleted_items: 0,
                modifies: 0,
                moved: 0,
            }
        );
    }

    #[test]
    fn test_from_changes_and_errors() {
        // exigence: BRIEF-TEST-3
        let ctx = test_ctx();
        let child_name = DataPath::parse("/t-diff:racine/nom").unwrap();
        let child_unknown = DataPath::parse("/t-diff:racine/inconnu").unwrap();

        // 1. Element duplique
        let err_dup = Difference::from_changes(
            ctx.clone(),
            vec![
                Change {
                    path: child_name.clone(),
                    kind: ChangeKind::ModifiedValue {
                        prior: DataValue::Chain("a".to_owned()),
                        after: DataValue::Chain("b".to_owned()),
                    },
                },
                Change {
                    path: child_name.clone(),
                    kind: ChangeKind::ModifiedValue {
                        prior: DataValue::Chain("b".to_owned()),
                        after: DataValue::Chain("c".to_owned()),
                    },
                },
            ],
        );
        assert!(matches!(
            err_dup,
            Err(DataError::DuplicatedItem { .. })
        ));

        // 2. Conflit ancêtre / descendant
        let mut tree_base = DataTree::new(ctx.clone());
        tree_base.define_text(&child_name, "test").unwrap();
        let child_root = DataPath::parse("/t-diff:racine").unwrap();
        let sub_tree_root = tree_base.sub_tree(&child_root).unwrap();
        let sub_tree_name = tree_base.sub_tree(&child_name).unwrap();

        let err_conflict = Difference::from_changes(
            ctx.clone(),
            vec![
                Change {
                    path: child_root.clone(),
                    kind: ChangeKind::Deleted {
                        old: sub_tree_root,
                        former_position: None,
                    },
                },
                Change {
                    path: child_name.clone(),
                    kind: ChangeKind::Created {
                        content: sub_tree_name.clone(),
                        position: None,
                    },
                },
            ],
        );
        assert!(matches!(err_conflict, Err(DataError::Conflict { .. })));

        // 3. Chemin inconnu
        let err_inc = Difference::from_changes(
            ctx.clone(),
            vec![Change {
                path: child_unknown,
                kind: ChangeKind::Created {
                    content: sub_tree_name,
                    position: None,
                },
            }],
        );
        assert!(matches!(err_inc, Err(DataError::UnknownPath { .. })));

        // 4. Succès
        let diff_ok = Difference::from_changes(
            ctx.clone(),
            vec![Change {
                path: child_name.clone(),
                kind: ChangeKind::ModifiedValue {
                    prior: DataValue::Chain("a".to_owned()),
                    after: DataValue::Chain("b".to_owned()),
                },
            }],
        )
        .expect("diff valide");
        assert_eq!(
            diff_ok.summary(),
            DiffSummary {
                created_items: 0,
                deleted_items: 0,
                modifies: 1,
                moved: 0,
            }
        );
        assert_eq!(diff_ok.touched_paths(), vec![child_name.clone()]);
    }

    #[test]
    fn test_invert_all_kinds() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let child_r1 = DataPath::parse("/t-donnees:racine/regle[seq='1']").unwrap();
        let child_r2 = DataPath::parse("/t-donnees:racine/regle[seq='2']").unwrap();
        let mut a = DataTree::new(ctx.clone());
        a.place(&child_r1, Position::Last).unwrap();
        a.place(&child_r2, Position::Last).unwrap();

        let mut b = DataTree::new(ctx.clone());
        b.place(&child_r2, Position::Last).unwrap();
        b.place(&child_r1, Position::Last).unwrap();

        let d = diff(&a, &b).unwrap();
        let inv = d.inverse();
        assert_eq!(inv.changes().len(), 1);
        let mut c = b.clone();
        apply(&mut c, &inv).unwrap();
        assert_eq!(c, a);
    }

    #[test]
    fn test_plsc_10k_30_pairs_exchanged() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        for i in 0..10_000u32 {
            let cur_path =
                DataPath::parse(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            a.place(&cur_path, Position::Last).unwrap();
        }

        let mut b = a.clone();
        // Échanger 30 paires voisines dans b
        for k in 0..30u32 {
            let i = k * 100;
            let child_i =
                DataPath::parse(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            let next_seq = i + 2;
            let pos = if next_seq < 10_000 {
                Position::Before(Predicate::Keys(vec![(
                    "seq".to_owned(),
                    next_seq.to_string(),
                )]))
            } else {
                Position::Last
            };
            b.place(&child_i, pos).unwrap();
        }

        let t0 = std::time::Instant::now();
        let d = diff(&a, &b).unwrap();
        let duration = t0.elapsed();
        assert!(duration.as_secs() < 2, "diff a pris {:?}", duration);

        let mut has_copy = a.clone();
        apply(&mut has_copy, &d).unwrap();
        assert_eq!(has_copy, b);
    }

    #[test]
    fn test_point3_from_changes_refused_value_modified_key() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let child_key = DataPath::parse("/t-donnees:racine/regle[seq='1']/seq").unwrap();
        let err = Difference::from_changes(
            ctx,
            vec![Change {
                path: child_key.clone(),
                kind: ChangeKind::ModifiedValue {
                    prior: DataValue::Uint32(1),
                    after: DataValue::Uint32(2),
                },
            }],
        );
        assert!(matches!(err, Err(DataError::ImmutableKey { path }) if path == child_key));
    }

    #[test]
    fn test_point3_apply_modified_value_key_after_deletion_tree_unchanged() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        let child_r1 = DataPath::parse("/t-donnees:racine/regle[seq='1']").unwrap();
        let child_r2 = DataPath::parse("/t-donnees:racine/regle[seq='2']").unwrap();
        a.place(&child_r1, Position::Last).unwrap();
        a.place(&child_r2, Position::Last).unwrap();
        let copy_before = a.clone();

        let sa_r1 = a.sub_tree(&child_r1).unwrap();
        let child_key_r2 = DataPath::parse("/t-donnees:racine/regle[seq='2']/seq").unwrap();

        // Différence forgée : supprime regle[1], puis ValeurModifiee sur la clé de regle[2]
        let d = Difference {
            schema: ctx,
            changes: vec![
                Change {
                    path: child_r1,
                    kind: ChangeKind::Deleted {
                        old: sa_r1,
                        former_position: Some(Position::Before(Predicate::Keys(vec![(
                            "seq".to_owned(),
                            "2".to_owned(),
                        )]))),
                    },
                },
                Change {
                    path: child_key_r2.clone(),
                    kind: ChangeKind::ModifiedValue {
                        prior: DataValue::Uint32(2),
                        after: DataValue::Uint32(99),
                    },
                },
            ],
        };

        let res = apply(&mut a, &d);
        assert!(matches!(res, Err(DataError::ImmutableKey { .. })));
        assert_eq!(a, copy_before);
    }

    #[test]
    fn test_point3_apply_created_before_itself_tree_unchanged() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        let child_r1 = DataPath::parse("/t-donnees:racine/regle[seq='1']").unwrap();
        a.place(&child_r1, Position::Last).unwrap();
        let copy_before = a.clone();

        let mut b = DataTree::new(ctx.clone());
        let child_r2 = DataPath::parse("/t-donnees:racine/regle[seq='2']").unwrap();
        b.place(&child_r2, Position::Last).unwrap();
        let sa_r2 = b.sub_tree(&child_r2).unwrap();

        // Différence forgée : Cree regle[2] avec Avant([seq='2']) (référence à lui-même)
        let d = Difference {
            schema: ctx,
            changes: vec![Change {
                path: child_r2,
                kind: ChangeKind::Created {
                    content: sa_r2,
                    position: Some(Position::Before(Predicate::Keys(vec![(
                        "seq".to_owned(),
                        "2".to_owned(),
                    )]))),
                },
            }],
        };

        let res = apply(&mut a, &d);
        assert!(matches!(res, Err(DataError::InvalidAttribute { .. })));
        assert_eq!(a, copy_before);
    }

    #[test]
    fn test_point4_two_created_different_cases_multiple_cases() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        let copy_before = a.clone();

        let mut b1 = DataTree::new(ctx.clone());
        let child_vlan = DataPath::parse("/t-donnees:racine/vlan").unwrap();
        b1.define_leaf(&child_vlan, DataValue::Uint16(10)).unwrap();
        let sa_vlan = b1.sub_tree(&child_vlan).unwrap();

        let mut b2 = DataTree::new(ctx.clone());
        let child_vlans = DataPath::parse("/t-donnees:racine/vlans[.='20']").unwrap();
        b2.define_leaf(&child_vlans, DataValue::Uint16(20)).unwrap();
        let sa_vlans = b2.sub_tree(&child_vlans).unwrap();

        let d = Difference {
            schema: ctx,
            changes: vec![
                Change {
                    path: child_vlan,
                    kind: ChangeKind::Created {
                        content: sa_vlan,
                        position: None,
                    },
                },
                Change {
                    path: child_vlans,
                    kind: ChangeKind::Created {
                        content: sa_vlans,
                        position: None,
                    },
                },
            ],
        };

        let res = apply(&mut a, &d);
        assert!(matches!(res, Err(DataError::MultipleCases { .. })));
        assert_eq!(a, copy_before);
    }

    #[test]
    fn test_point4_delete_descendant_sibling_does_not_delete_sibling() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        let child_vlan = DataPath::parse("/t-donnees:racine/vlan").unwrap();
        a.define_leaf(&child_vlan, DataValue::Uint16(10)).unwrap();
        let copy_before = a.clone();

        let mut b = DataTree::new(ctx.clone());
        let child_vlans = DataPath::parse("/t-donnees:racine/vlans[.='20']").unwrap();
        b.define_leaf(&child_vlans, DataValue::Uint16(20)).unwrap();
        let sa_vlans = b.sub_tree(&child_vlans).unwrap();

        let d = Difference {
            schema: ctx,
            changes: vec![Change {
                path: child_vlans,
                kind: ChangeKind::Created {
                    content: sa_vlans,
                    position: None,
                },
            }],
        };

        let res = apply(&mut a, &d);
        assert!(matches!(res, Err(DataError::MultipleCases { .. })));
        assert_eq!(a, copy_before);
    }

    #[test]
    fn test_point5_apply_10k_creations_user_list_perf() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let a = DataTree::new(ctx.clone());
        let mut b = DataTree::new(ctx.clone());

        let mut changes = Vec::with_capacity(10_000);
        for i in 0..10_000u32 {
            let cur_path =
                DataPath::parse(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            b.place(&cur_path, Position::Last).unwrap();
            let sa = b.sub_tree(&cur_path).unwrap();
            changes.push(Change {
                path: cur_path,
                kind: ChangeKind::Created {
                    content: sa,
                    position: Some(Position::Last),
                },
            });
        }

        let d = Difference {
            schema: ctx,
            changes,
        };

        let mut tree = a;
        let t0 = std::time::Instant::now();
        apply(&mut tree, &d).unwrap();
        let duration = t0.elapsed();
        assert!(
            duration.as_secs() < 5,
            "appliquer 10k créations a pris {:?}",
            duration
        );
        assert_eq!(tree, b);
    }

    #[test]
    fn test_point6_topological_edit_counterexample() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx.clone());
        for &s in &[1, 2, 3, 4, 5] {
            let cur_path =
                DataPath::parse(&format!("/t-donnees:racine/regle[seq='{s}']")).unwrap();
            a.place(&cur_path, Position::Last).unwrap();
        }

        let mut b = DataTree::new(ctx.clone());
        for &s in &[3, 4, 5, 1, 2] {
            let cur_path =
                DataPath::parse(&format!("/t-donnees:racine/regle[seq='{s}']")).unwrap();
            b.place(&cur_path, Position::Last).unwrap();
        }

        let d = diff(&a, &b).unwrap();
        let ed_inv = d.inverse().in_revision(Deletion::Delete);

        let mut b_copy = b;
        crate::merge::apply_edition(
            &mut b_copy,
            &ed_inv,
            crate::merge::DefaultOperation::Merge,
        )
        .unwrap();
        assert_eq!(b_copy, a);
    }

    #[test]
    fn test_point8_system_edit_increasing_keys_value_order() {
        // exigence: BRIEF-TEST-3
        let ctx = t_data_ctx();
        let a = DataTree::new(ctx.clone());
        let mut b = DataTree::new(ctx.clone());
        let child_p9 = DataPath::parse("/t-donnees:racine/port[id='9']").unwrap();
        let child_p10 = DataPath::parse("/t-donnees:racine/port[id='10']").unwrap();
        b.create(&child_p9).unwrap();
        b.create(&child_p10).unwrap();

        let d = diff(&a, &b).unwrap();
        let ed = d.in_revision(Deletion::Delete);
        // Les enfants de racine doivent être ordonnés : port[id='9'] avant port[id='10']
        let root_edit = &ed.roots[0];
        assert_eq!(root_edit.children.len(), 2);
        assert_eq!(root_edit.children[0].path, child_p9);
        assert_eq!(root_edit.children[1].path, child_p10);
    }

    // ---------------------------------------------------------------------------------------------
    // Tests ajoutés à la deuxième relecture (départage B1, journal d'annulation, premier niveau).
    // ---------------------------------------------------------------------------------------------

    const T_FIRST: &str = r#"
module t-premier {
  yang-version 1.1; namespace "urn:test:premier"; prefix tp;
  list top { key id; ordered-by user; leaf id { type uint32; } }
  choice c {
    case x { leaf lx { type string; } }
    case y { leaf ly { type string; } }
  }
  container boite {
    leaf mtu { type uint16; default 1500; }
    list liste { key id; ordered-by user; leaf id { type uint32; } }
    choice mode {
      case cas-liste { list entree { key id; ordered-by user; leaf id { type uint32; } } }
      case cas-autre { leaf rien { type string; } }
    }
  }
}
"#;

    fn t_first_ctx() -> Arc<YangContext> {
        let ctx = ContextBuilder::new()
            .add_module_text(T_FIRST, FormatSource::Yang)
            .expect("module valide")
            .compile()
            .expect("compilation");
        Arc::new(ctx)
    }

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin valide")
    }

    fn key_id(id: u32) -> Predicate {
        Predicate::Keys(vec![("id".to_owned(), id.to_string())])
    }

    /// Ordre des entrées d'une liste (valeur de la première clé, ou valeur de l'entrée).
    fn order_list(tree: &DataTree, parent: &str, name: &str) -> Vec<String> {
        let children = if parent.is_empty() {
            tree.roots()
        } else {
            tree
                .obtain(&cur_path(parent))
                .map(|v| v.children())
                .unwrap_or_default()
        };
        children
            .into_iter()
            .filter(|e| e.name() == name)
            .map(|e| match e.step().predicate {
                Predicate::Keys(c) => c[0].1.clone(),
                Predicate::DataValue(v) => v,
                Predicate::NoneValue => String::new(),
            })
            .collect()
    }

    /// Chemin et marque « défaut » de chaque nœud (l'égalité `==` des arbres ignore les marques).
    fn marks(tree: &DataTree) -> Vec<(DataPath, bool)> {
        tree
            .browse()
            .map(|(c, v)| (c, v.is_default()))
            .collect()
    }

    fn entry(key: u32, idx_a: usize) -> CommonEntry {
        CommonEntry {
            predicate: Predicate::DataValue(key.to_string()),
            key: SortKey(vec![DataValue::Uint32(key)]),
            idx_a,
        }
    }

    /// Recherche exhaustive : parmi les sous-suites croissantes (sur `idx_a`) de longueur maximale,
    /// celle dont l'ensemble des clés, trié, est le plus petit.
    fn plsc_exhaustive(commons: &[CommonEntry]) -> Vec<u32> {
        let n = commons.len();
        let mut best: Option<Vec<u32>> = None;
        for masked in 0u32..(1u32 << n) {
            let chosen_items: Vec<usize> = (0..n).filter(|i| masked & (1 << i) != 0).collect();
            if chosen_items
                .windows(2)
                .any(|w| commons[w[0]].idx_a >= commons[w[1]].idx_a)
            {
                continue;
            }
            let mut keys: Vec<u32> = chosen_items
                .iter()
                .map(|&i| match commons[i].key.0[0] {
                    DataValue::Uint32(v) => v,
                    _ => u32::MAX,
                })
                .collect();
            keys.sort_unstable();
            best = match best {
                None => Some(keys),
                Some(m) if keys.len() > m.len() || (keys.len() == m.len() && keys < m) => {
                    Some(keys)
                }
                Some(m) => Some(m),
            };
        }
        best.unwrap_or_default()
    }

    fn keys_of(plsc: &HashSet<Predicate>) -> Vec<u32> {
        let mut v: Vec<u32> = plsc
            .iter()
            .map(|p| match p {
                Predicate::DataValue(s) => s.parse().expect("entier"),
                _ => u32::MAX,
            })
            .collect();
        v.sort_unstable();
        v
    }

    fn permutations(n: usize) -> Vec<Vec<usize>> {
        fn rec(remains: &mut Vec<usize>, current: &mut Vec<usize>, output: &mut Vec<Vec<usize>>) {
            if remains.is_empty() {
                output.push(current.clone());
                return;
            }
            for i in 0..remains.len() {
                let x = remains.remove(i);
                current.push(x);
                rec(remains, current, output);
                current.pop();
                remains.insert(i, x);
            }
        }
        let mut output = Vec::new();
        rec(&mut (0..n).collect(), &mut Vec::new(), &mut output);
        output
    }

    fn rule(seq: u32) -> DataPath {
        cur_path(&format!("/t-donnees:racine/regle[seq='{seq}']"))
    }

    #[test]
    fn b1_counter_example_2341_3124() {
        // exigence: RFC7950-7.8.6-MUST-1
        // A = [2, 3, 4, 1], B = [3, 1, 2, 4] : longueur 2 ; candidats {1, 3}, {2, 4}, {3, 4} ;
        // B1 garde {1, 3}, donc 2 et 4 sont déplacés.
        let a = [2u32, 3, 4, 1];
        let b = [3u32, 1, 2, 4];
        let commons: Vec<CommonEntry> = b
            .iter()
            .map(|k| entry(*k, a.iter().position(|x| x == k).expect("commun")))
            .collect();
        assert_eq!(keys_of(&find_plsc(&commons)), vec![1, 3]);

        // Même chose de bout en bout avec `diff`.
        let ctx = t_data_ctx();
        let mut ta = DataTree::new(ctx.clone());
        let mut tb = DataTree::new(ctx);
        for k in a {
            ta.place(&rule(k), Position::Last).expect("placer");
        }
        for k in b {
            tb.place(&rule(k), Position::Last).expect("placer");
        }
        let d = diff(&ta, &tb).expect("diff");
        let moved: Vec<DataPath> = d
            .changes()
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::Moved { .. }))
            .map(|c| c.path.clone())
            .collect();
        assert_eq!(moved, vec![rule(2), rule(4)]);
        assert_eq!(d.inverse(), diff(&tb, &ta).expect("diff inverse"));
        let mut c = ta.clone();
        apply(&mut c, &d).expect("appliquer");
        assert_eq!(c, tb);
    }

    #[test]
    fn b1_exhaustive_until_7_entries() {
        // exigence: RFC7950-7.8.6-MUST-1
        // Toutes les permutations jusqu'à 7 entrées. Jusqu'à 5 entrées, toutes les attributions de
        // clés sont essayées ; à 6 et 7, trois attributions (identité, inverse, mélangée).
        for n in 0..=7usize {
            let perms = permutations(n);
            let orders_keys: Vec<Vec<usize>> = if n <= 5 {
                perms.clone()
            } else {
                vec![
                    (0..n).collect(),
                    (0..n).rev().collect(),
                    (0..n).map(|i| (i * 5 + 2) % n).collect(),
                ]
            };
            for keys in &orders_keys {
                for perm in &perms {
                    // perm[j] = rang dans A de l'entrée j de B ; l'entrée de rang r a la clé cles[r].
                    let commons: Vec<CommonEntry> =
                        perm.iter().map(|&ai| entry(keys[ai] as u32, ai)).collect();
                    let expected = plsc_exhaustive(&commons);
                    assert_eq!(
                        keys_of(&find_plsc(&commons)),
                        expected,
                        "perm {perm:?}, clés {keys:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn b1_10k_30_pairs_exchanged_moved_and_duration() {
        // exigence: BRIEF-PERF-1
        let ctx = t_data_ctx();
        let mut a = DataTree::new(ctx);
        for i in 0..10_000u32 {
            a.place(&rule(i), Position::Last).expect("placer");
        }
        let mut b = a.clone();
        for k in 0..30u32 {
            let i = k * 300 + 7;
            // Échange de i et i + 1 : i passe avant i + 2.
            b.place(
                &rule(i),
                Position::Before(Predicate::Keys(vec![(
                    "seq".to_owned(),
                    (i + 2).to_string(),
                )])),
            )
            .expect("placer");
        }
        let t0 = std::time::Instant::now();
        let d = diff(&a, &b).expect("diff");
        let duration = t0.elapsed();
        assert_eq!(d.summary().moved, 30);
        assert_eq!(d.changes().len(), 30);
        // B1 : dans chaque paire échangée (i + 1, i), l'entrée de plus petite clé (i) reste ; c'est
        // donc i + 1 qui est déplacée.
        for k in 0..30u32 {
            let i = k * 300 + 7;
            assert_eq!(d.changes()[k as usize].path, rule(i + 1));
        }
        let mut c = a.clone();
        apply(&mut c, &d).expect("appliquer");
        assert_eq!(c, b);
        assert!(duration.as_secs() < 2, "diff a pris {duration:?}");
    }

    fn two_crossed_creations(ctx: &Arc<YangContext>) -> Vec<Change> {
        let mut source = DataTree::new(ctx.clone());
        for i in [10u32, 11] {
            source
                .place(
                    &cur_path(&format!("/t-premier:boite/liste[id='{i}']")),
                    Position::Last,
                )
                .expect("placer");
        }
        [(10u32, 11u32), (11, 10)]
            .into_iter()
            .map(|(i, j)| {
                let path = cur_path(&format!("/t-premier:boite/liste[id='{i}']"));
                Change {
                    kind: ChangeKind::Created {
                        content: source.sub_tree(&path).expect("entrée"),
                        position: Some(Position::Before(key_id(j))),
                    },
                    path,
                }
            })
            .collect()
    }

    #[test]
    fn apply_failure_returns_origin_order() {
        // exigence: RFC7950-7.8.6-MUST-1
        // A = [1, 2, 3] ; la différence supprime 2, met 1 en dernier, puis deux créations qui se
        // désignent l'une l'autre échouent : l'arbre doit revenir à [1, 2, 3].
        let ctx = t_first_ctx();
        let mut a = DataTree::new(ctx.clone());
        for i in 1..=3u32 {
            a.place(
                &cur_path(&format!("/t-premier:boite/liste[id='{i}']")),
                Position::Last,
            )
            .expect("placer");
        }
        let copy = a.clone();
        let mut changes = vec![
            Change {
                path: cur_path("/t-premier:boite/liste[id='2']"),
                kind: ChangeKind::Deleted {
                    old: a
                        .sub_tree(&cur_path("/t-premier:boite/liste[id='2']"))
                        .expect("2"),
                    former_position: Some(Position::Before(key_id(3))),
                },
            },
            Change {
                path: cur_path("/t-premier:boite/liste[id='1']"),
                kind: ChangeKind::Moved {
                    prior: Position::Before(key_id(2)),
                    after: Position::Last,
                },
            },
        ];
        changes.extend(two_crossed_creations(&ctx));
        let d = Difference {
            schema: ctx,
            changes,
        };
        assert!(apply(&mut a, &d).is_err());
        assert_eq!(
            order_list(&a, "/t-premier:boite", "liste"),
            vec!["1", "2", "3"]
        );
        assert_eq!(a, copy);
        assert_eq!(marks(&a), marks(&copy));
    }

    #[test]
    fn apply_failure_guard_brand_default() {
        // exigence: RFC6243-2.3.3-MUST-2
        let ctx = t_first_ctx();
        let mut a = DataTree::new(ctx.clone());
        let mtu = cur_path("/t-premier:boite/mtu");
        a.define_default(&mtu, DataValue::Uint16(1500))
            .expect("défaut");
        a.place(&cur_path("/t-premier:boite/liste[id='1']"), Position::Last)
            .expect("placer");
        let copy = a.clone();
        let mut changes = vec![Change {
            path: mtu.clone(),
            kind: ChangeKind::ModifiedValue {
                prior: DataValue::Uint16(1500),
                after: DataValue::Uint16(9000),
            },
        }];
        changes.extend(two_crossed_creations(&ctx));
        let d = Difference {
            schema: ctx,
            changes,
        };
        assert!(apply(&mut a, &d).is_err());
        let view = a.obtain(&mtu).expect("mtu présent");
        assert_eq!(view.value(), Some(&DataValue::Uint16(1500)));
        assert!(view.is_default());
        assert_eq!(a, copy);
        assert_eq!(marks(&a), marks(&copy));
    }

    #[test]
    fn first_level_before_existing_entry() {
        // exigence: RFC7950-7.8.6-MUST-1
        // Liste utilisateur de premier niveau : A = [1], B = [2, 1] : `Created` de 2 `Before(1)`.
        let ctx = t_first_ctx();
        let mut a = DataTree::new(ctx.clone());
        a.place(&cur_path("/t-premier:top[id='1']"), Position::Last)
            .expect("placer");
        let mut b = DataTree::new(ctx);
        b.place(&cur_path("/t-premier:top[id='2']"), Position::Last)
            .expect("placer");
        b.place(&cur_path("/t-premier:top[id='1']"), Position::Last)
            .expect("placer");
        let d = diff(&a, &b).expect("diff");
        apply(&mut a, &d).expect("appliquer au premier niveau");
        assert_eq!(a, b);
        assert_eq!(order_list(&a, "", "top"), vec!["2", "1"]);
    }

    #[test]
    fn first_level_multiple_cases() {
        // exigence: RFC7950-7.8.6-MUST-1
        // Choix de premier niveau : `lx` existe et n'est pas supprimé ; créer `ly` donne CasMultiples.
        let ctx = t_first_ctx();
        let mut a = DataTree::new(ctx.clone());
        a.define_text(&cur_path("/t-premier:lx"), "x").expect("lx");
        let copy = a.clone();
        let mut source = DataTree::new(ctx.clone());
        source.define_text(&cur_path("/t-premier:ly"), "y").expect("ly");
        let d = Difference {
            schema: ctx,
            changes: vec![Change {
                path: cur_path("/t-premier:ly"),
                kind: ChangeKind::Created {
                    content: source.sub_tree(&cur_path("/t-premier:ly")).expect("ly"),
                    position: None,
                },
            }],
        };
        let res = apply(&mut a, &d);
        assert!(
            matches!(res, Err(DataError::MultipleCases { .. })),
            "{res:?}"
        );
        assert_eq!(a, copy);
    }

    #[test]
    fn list_in_case_many_creations_duration() {
        // exigence: BRIEF-PERF-1
        // Liste utilisateur placée dans un `case` : n entrées existantes, n entrées créées. On
        // compare n = 2 000 et n = 8 000 : un coût linéaire (ou n log n) est multiplié par 4 à 5,
        // un coût quadratique par 16. La comparaison ne dépend pas de la vitesse de la machine.
        fn measure_run(n: u32) -> std::time::Duration {
            let ctx = t_first_ctx();
            let mut a = DataTree::new(ctx);
            for i in 0..n {
                a.place(
                    &cur_path(&format!("/t-premier:boite/entree[id='{i}']")),
                    Position::Last,
                )
                .expect("placer");
            }
            let mut b = a.clone();
            for i in n..2 * n {
                b.place(
                    &cur_path(&format!("/t-premier:boite/entree[id='{i}']")),
                    Position::Last,
                )
                .expect("placer");
            }
            let d = diff(&a, &b).expect("diff");
            assert_eq!(d.summary().created_items, n as usize);
            let t0 = std::time::Instant::now();
            apply(&mut a, &d).expect("appliquer");
            let duration = t0.elapsed();
            assert_eq!(a, b);
            duration
        }
        let small = measure_run(2_000);
        let big = measure_run(8_000);
        assert!(
            big < small * 10,
            "croissance trop forte : {small:?} pour 2 000, {big:?} pour 8 000"
        );
        assert!(big.as_secs() < 10, "appliquer a pris {big:?}");
    }
}
