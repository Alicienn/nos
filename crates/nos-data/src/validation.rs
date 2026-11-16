//! Validation minimale de J1 (contrat de WP102).
//!
//! Contrôles de J1 : feuilles obligatoires (RFC 7950 §7.6.5), choix obligatoires (§7.9.4, §15.6) et
//! nœuds `config false` interdits en portée `Config`. Les types, clés, cas multiples et
//! conteneurs vides sont déjà garantis par l'arbre lui-même (I1 à I4).
//!
//! # Règle de l'ancêtre (RFC 7950 §7.6.5, §7.9.4)
//!
//! Pour une feuille `mandatory true` (ou un choix `mandatory true`), l'**ancêtre de référence** est
//! le plus proche ancêtre de schéma qui est un `case`, une `list` ou un conteneur avec `presence`
//! (les conteneurs sans `presence` sont ignorés). Sans ancêtre de référence : la feuille doit exister
//! toujours. Si c'est un `case` : elle doit exister dès qu'un nœud de ce cas existe. Sinon : elle doit
//! exister dès que l'ancêtre existe dans l'arbre. Le `path` de l'erreur est celui du nœud sous
//! lequel la feuille (ou le choix) devrait se trouver, en traversant les conteneurs sans `presence`
//! (chemin vide pour un nœud de premier niveau).
//!
//! # Limites de J1
//!
//! Les nœuds pour lesquels `NodeSchema::a_condition_when()` est vrai, et leurs descendants, ne sont
//! **pas** contrôlés (J2, WP211) ; ce comportement n'est pas figé par un test. `must`, `leafref`,
//! `unique`, `min-elements` et `max-elements` sont hors J1 : ils sont traités par la validation
//! complète de J2 ([`validate_complete`], contrat de WP201, plus bas dans ce fichier).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::context::YangContext;
use nos_yang::errors::YangError;
use nos_yang::schema::{NodeKind, NodeSchema};

use crate::tree::{DataTree, NodeView};
use crate::path::{DataPath, Step, Predicate};
use crate::defaults::{case_with_node_present, is_when_sub_condition};
use crate::diff::Difference;
use crate::errors::{DataError, ValidationError, ValidationKind, ValidationReport};
use crate::xpath::{XPathContext, Expression, XPathLimits, Prefixes};

/// Quelle part des données est validée.
///
/// ```
/// use nos_data::validation::Scope;
///
/// assert_eq!(Scope::default(), Scope::Config);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Scope {
    /// Configuration seulement (`config true`) : un nœud `config false` est une erreur
    /// (`NodeNotConfig`) et les feuilles obligatoires `config false` ne sont pas contrôlées.
    #[default]
    Config,
    /// Configuration et état : les nœuds `config false` sont permis et leurs obligations contrôlées.
    All,
}

/// Options de [`validate`].
///
/// ```
/// use nos_data::validation::{OptionsValidation, Scope};
///
/// let o = OptionsValidation { scope: Scope::All };
/// assert_eq!(o.scope, Scope::All);
/// assert_eq!(OptionsValidation::default().scope, Scope::Config);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OptionsValidation {
    /// Portée du contrôle.
    pub scope: Scope,
}

/// Vérifie les nœuds `config false` dans l'arbre pour la portée `Config`.
///
/// Conforme à la règle : une erreur par nœud `config false` le plus haut, ses descendants ne sont
/// pas signalés.
fn validate_non_config(view: NodeView<'_>, errors: &mut Vec<ValidationError>) {
    if !view.schema().is_config() {
        errors.push(ValidationError {
            path: view.path(),
            kind: ValidationKind::NodeNotConfig,
            message: format!(
                "le nœud '{}' est config false et interdit en portée Config",
                view.name()
            ),
        });
        return;
    }
    for child in view.children() {
        validate_non_config(child, errors);
    }
}

/// Vérifie les feuilles et choix obligatoires sous un domaine d'ancêtre de référence.
fn verify_node_mandatory(
    tree: &DataTree,
    schema_node: NodeSchema<'_>,
    path_context: &DataPath,
    parent_data_path: &DataPath,
    in_case: Option<NodeSchema<'_>>,
    validation_when: (Scope, Option<&HashMap<DataPath, bool>>),
    errors: &mut Vec<ValidationError>,
) {
    let (scope, statuts_when) = validation_when;
    if is_when_sub_condition(schema_node) {
        let node_path = parent_data_path.join(Step::simple(
            Some(schema_node.module()),
            schema_node.name(),
        ));
        let active = statuts_when.and_then(|statuses| {
            statuses
                .get(&node_path)
                .or_else(|| statuses.get(path_context))
                .copied()
        });
        if active != Some(true) {
            return;
        }
    }
    if scope == Scope::Config && !schema_node.is_config() {
        return;
    }

    match schema_node.kind() {
        NodeKind::Leaf => {
            if schema_node.mandatory() {
                let active = match in_case {
                    Some(case) => case_with_node_present(tree, case, path_context),
                    None => true,
                };
                if active {
                    let leaf_path = parent_data_path.join(Step::simple(
                        Some(schema_node.module()),
                        schema_node.name(),
                    ));
                    if tree.obtain(&leaf_path).is_none() {
                        errors.push(ValidationError {
                            path: parent_data_path.clone(),
                            kind: ValidationKind::MissingMandatory {
                                name: schema_node.name().to_owned(),
                            },
                            message: format!(
                                "feuille obligatoire '{}' manquante sous {}",
                                schema_node.name(),
                                parent_data_path
                            ),
                        });
                    }
                }
            }
        }
        NodeKind::Choice => {
            if schema_node.mandatory() {
                let active = match in_case {
                    Some(case) => case_with_node_present(tree, case, path_context),
                    None => true,
                };
                if active {
                    let case_present = schema_node
                        .children()
                        .iter()
                        .any(|&case| case_with_node_present(tree, case, path_context));
                    if !case_present {
                        errors.push(ValidationError {
                            path: parent_data_path.clone(),
                            kind: ValidationKind::MissingMandatoryChoice {
                                name: schema_node.name().to_owned(),
                            },
                            message: format!(
                                "choix obligatoire '{}' sans cas sous {}",
                                schema_node.name(),
                                parent_data_path
                            ),
                        });
                    }
                }
            }
            for case in schema_node.children() {
                verify_node_mandatory(
                    tree,
                    case,
                    path_context,
                    parent_data_path,
                    Some(case),
                    validation_when,
                    errors,
                );
            }
        }
        NodeKind::Case => {
            for child in schema_node.children() {
                verify_node_mandatory(
                    tree,
                    child,
                    path_context,
                    parent_data_path,
                    in_case,
                    validation_when,
                    errors,
                );
            }
        }
        NodeKind::Container { presence: false } => {
            let path_np = parent_data_path.join(Step::simple(
                Some(schema_node.module()),
                schema_node.name(),
            ));
            for child in schema_node.children() {
                verify_node_mandatory(
                    tree,
                    child,
                    path_context,
                    &path_np,
                    in_case,
                    validation_when,
                    errors,
                );
            }
        }
        NodeKind::Container { presence: true } => {
            let path_p = parent_data_path.join(Step::simple(
                Some(schema_node.module()),
                schema_node.name(),
            ));
            if tree.obtain(&path_p).is_some() {
                for child in schema_node.children() {
                    verify_node_mandatory(
                        tree,
                        child,
                        &path_p,
                        &path_p,
                        None,
                        validation_when,
                        errors,
                    );
                }
            }
        }
        NodeKind::List => {
            let child_views = if parent_data_path.is_root() {
                tree.roots()
            } else {
                match tree.obtain(parent_data_path) {
                    Some(v) => v.children(),
                    None => Vec::new(),
                }
            };
            for view in child_views {
                if view.schema().id() == schema_node.id() {
                    let entry_path = view.path();
                    for child in schema_node.children() {
                        verify_node_mandatory(
                            tree,
                            child,
                            &entry_path,
                            &entry_path,
                            None,
                            validation_when,
                            errors,
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

/// Valide `tree`.
///
/// Rend `Ok(())` ou un rapport **complet** (toutes les erreurs), trié et sans doublon (ordre de
/// `ValidationError`). Genres produits : `MissingMandatory`, `MissingMandatoryChoice`,
/// `NodeNotConfig` (portée `Config` : une erreur par nœud `config false` le plus haut ; ses
/// descendants ne sont pas signalés). Les nœuds marqués « défaut » comptent comme présents.
/// Complexité O(taille de l'arbre + nombre de nœuds de schéma concernés).
///
/// ```no_run
/// use nos_data::validation::{validate, OptionsValidation};
/// # fn exemple(a: &nos_data::tree::DataTree) {
/// match validate(a, &OptionsValidation::default()) {
///     Ok(()) => println!("valide"),
///     Err(report) => println!("{} erreur(s)", report.errors.len()),
/// }
/// # }
/// ```
pub fn validate(tree: &DataTree, options: &OptionsValidation) -> Result<(), ValidationReport> {
    let mut errors = Vec::new();

    // 1. Contrôle des nœuds non-config en portée Config
    if options.scope == Scope::Config {
        for root in tree.roots() {
            validate_non_config(root, &mut errors);
        }
    }

    // 2. Contrôle des feuilles et choix obligatoires
    let root_path = DataPath::root();
    let ctx = tree.schema();
    for racine_schema in ctx.roots() {
        // Obtenir le nœud racine le plus haut dans le schéma (y compris Choice/Conteneur)
        let mut higher = racine_schema;
        while let Some(parent) = higher.parent() {
            higher = parent;
        }
        verify_node_mandatory(
            tree,
            higher,
            &root_path,
            &root_path,
            None,
            (options.scope, None),
            &mut errors,
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        errors.sort();
        errors.dedup();
        Err(ValidationReport { errors })
    }
}

/// Résout pas à pas un chemin dans le contexte cible pour identifier le nœud de schéma ou l'erreur.
fn find_node_in_schema<'c>(
    target: &'c YangContext,
    path: &DataPath,
) -> Result<NodeSchema<'c>, ValidationKind> {
    let steps = path.steps();
    if steps.is_empty() {
        return Err(ValidationKind::NodeUnknown);
    }

    let mut parent: Option<NodeSchema<'c>> = None;
    for step in steps {
        let module_opt = step.module.as_deref();
        let current_node = match parent {
            Some(p) => p.child(module_opt, &step.name),
            None => {
                let module = module_opt.ok_or(ValidationKind::NodeUnknown)?;
                target
                    .roots()
                    .into_iter()
                    .find(|r| r.module() == module && r.name() == step.name)
            }
        };

        let node = current_node.ok_or(ValidationKind::NodeUnknown)?;
        if !node.kind().is_data_node() {
            return Err(ValidationKind::NodeUnknown);
        }
        parent = Some(node);
    }

    match parent {
        Some(n) => Ok(n),
        None => Err(ValidationKind::NodeUnknown),
    }
}

/// Convertit une erreur d'opération [`DataError`] en [`ValidationError`] sans classer aveuglément en NoeudInconnu.
fn data_error_to_validation_error(
    e: DataError,
    node_path: &DataPath,
    value_opt: Option<&str>,
) -> ValidationError {
    match e {
        DataError::InvalidValue {
            path,
            value,
            reason,
            ..
        } => ValidationError {
            path,
            kind: ValidationKind::InvalidValue {
                value,
                reason: reason.clone(),
            },
            message: format!("valeur invalide pour {node_path} : {reason}"),
        },
        DataError::UnknownPath { path } => ValidationError {
            path,
            kind: ValidationKind::NodeUnknown,
            message: format!("le nœud '{node_path}' n'existe pas dans le nouveau schéma"),
        },
        DataError::MissingKeys { path, keys } => {
            let first_key = keys.first().cloned().unwrap_or_default();
            let keys_str = keys.join(", ");
            ValidationError {
                path,
                kind: ValidationKind::MissingKey { name: first_key },
                message: format!("clé(s) manquante(s) [{keys_str}] pour {node_path}"),
            }
        }
        DataError::NodeNotConfig { path } => ValidationError {
            path,
            kind: ValidationKind::NodeNotConfig,
            message: format!("le nœud '{node_path}' est non-config"),
        },
        other => {
            let cur_path = other
                .path()
                .cloned()
                .unwrap_or_else(|| node_path.clone());
            let msg = other.to_string();
            let kind = ValidationKind::InvalidValue {
                value: value_opt.unwrap_or_default().to_owned(),
                reason: msg.clone(),
            };
            ValidationError {
                path: cur_path,
                kind,
                message: format!("erreur lors de la reconstruction de {node_path} : {msg}"),
            }
        }
    }
}

/// Reconstruit `tree` dans le schéma `target` (modèles mis à jour) et le valide en portée `Config`.
///
/// Chaque nœud est retrouvé par son chemin (module, nom, clés) dans `target` ; chaque valeur est relue
/// avec le type du nouveau schéma à partir de sa forme canonique. Erreurs signalées (toutes, pas
/// seulement la première) : `NodeUnknown` (nœud absent du nouveau schéma, ou devenu non-donnée ;
/// ses descendants ne sont pas signalés), `InvalidValue { value, reason }` (valeur refusée par le
/// nouveau type), `MissingKey { name }` (clé ajoutée à une liste ; `path` de l'entrée),
/// `NodeNotConfig` (nœud devenu `config false`), puis, si la reconstruction est sans erreur, les
/// contrôles de [`validate`] en portée `Config`. Les nœuds marqués « défaut » sont **ignorés** (un
/// défaut de l'ancien modèle n'a pas de sens dans le nouveau). Le rapport est trié et sans doublon ;
/// les chemins sont ceux de l'arbre d'origine (ou, pour les contrôles de `validate`, du nouvel arbre).
///
/// Si `target` a la même empreinte que le schéma de `tree`, le résultat est égal à `tree` privé de
/// ses nœuds marqués.
///
/// ```no_run
/// use nos_data::validation::revalidate_in;
/// # fn exemple(a: &nos_data::tree::DataTree, target: &std::sync::Arc<nos_yang::context::YangContext>) {
/// match revalidate_in(a, target) {
///     Ok(new) => println!("{} nœuds", new.size()),
///     Err(report) => println!("{rapport}"),
/// }
/// # }
/// ```
pub fn revalidate_in(
    tree: &DataTree,
    target: &Arc<YangContext>,
) -> Result<DataTree, ValidationReport> {
    // Si l'empreinte est identique, retirer les marques « défaut » et valider en portée Config
    if tree.fingerprint_schema() == target.fingerprint() {
        let mut copy = tree.clone();
        let marked_paths: Vec<DataPath> = tree
            .browse()
            .filter_map(|(c, v)| if v.is_default() { Some(c) } else { None })
            .collect();
        for c in marked_paths.into_iter().rev() {
            let _ = copy.delete(&c);
        }
        validate(
            &copy,
            &OptionsValidation {
                scope: Scope::Config,
            },
        )?;
        return Ok(copy);
    }

    let mut errors = Vec::new();
    let mut unknown_paths: HashSet<DataPath> = HashSet::new();
    let mut non_config_paths: HashSet<DataPath> = HashSet::new();

    // 1. Première passe : vérifier la reconstruction de chaque nœud explicite
    for (path, view) in tree.browse() {
        if view.is_default() {
            continue;
        }

        // Vérifier si un ancêtre est inconnu ou non-config
        let mut is_unknown_descendant = false;
        let mut is_non_config_descendant = false;
        let mut parent_opt = path.parent();
        while let Some(p) = parent_opt {
            if unknown_paths.contains(&p) {
                is_unknown_descendant = true;
                break;
            }
            if non_config_paths.contains(&p) {
                is_non_config_descendant = true;
                break;
            }
            parent_opt = p.parent();
        }

        if is_unknown_descendant || is_non_config_descendant {
            continue;
        }

        // Trouver le nœud dans le schéma cible
        let target_node = match find_node_in_schema(target, &path) {
            Ok(n) => n,
            Err(_) => {
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::NodeUnknown,
                    message: format!("le nœud '{path}' n'existe pas dans le nouveau schéma"),
                });
                unknown_paths.insert(path.clone());
                continue;
            }
        };

        // Contrôle de la portée Config
        if !target_node.is_config() {
            errors.push(ValidationError {
                path: path.clone(),
                kind: ValidationKind::NodeNotConfig,
                message: format!(
                    "le nœud '{path}' est devenu config false et est interdit en portée Config"
                ),
            });
            non_config_paths.insert(path.clone());
            continue;
        }

        // Vérification des clés si c'est une entrée de liste
        if view.schema().kind() == NodeKind::List {
            let expected_keys = target_node.keys();
            let empty_keys = Vec::new();
            let present_keys = match path.last_step() {
                Some(Step {
                    predicate: Predicate::Keys(pairs),
                    ..
                }) => pairs,
                _ => &empty_keys,
            };
            for cle_cible in &expected_keys {
                if !present_keys.iter().any(|(name, _)| name == cle_cible.name()) {
                    errors.push(ValidationError {
                        path: path.clone(),
                        kind: ValidationKind::MissingKey {
                            name: cle_cible.name().to_owned(),
                        },
                        message: format!(
                            "la clé '{}' est manquante pour l'entrée {}",
                            cle_cible.name(),
                            path
                        ),
                    });
                }
            }
        }

        // Vérification de la valeur si c'est une feuille ou une liste de feuilles
        if let Some(value) = view.value() {
            let txt = value.canonical_form();
            if let Err(err_yang) = target_node.canonize(&txt) {
                let reason = match err_yang {
                    YangError::InvalidValue { reason, .. } => reason,
                    other => other.to_string(),
                };
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::InvalidValue {
                        value: txt.clone(),
                        reason: reason.clone(),
                    },
                    message: format!("la valeur '{txt}' n'est pas valide pour {path} : {reason}"),
                });
            }
        }
    }

    // Si des erreurs de reconstruction existent, on les renvoie immédiatement sans valider
    if !errors.is_empty() {
        errors.sort();
        errors.dedup();
        return Err(ValidationReport { errors });
    }

    // 2. Deuxième passe : reconstruire l'arbre dans le schéma cible en collectant toutes les erreurs
    let mut new = DataTree::new(Arc::clone(target));
    let mut reconstruction_errors = Vec::new();

    for (path, view) in tree.browse() {
        if view.is_default() {
            continue;
        }
        match view.schema().kind() {
            NodeKind::Leaf => {
                let txt = view.value().map(|v| v.canonical_form()).unwrap_or_default();
                if let Err(e) = new.define_text(&path, &txt) {
                    reconstruction_errors.push(data_error_to_validation_error(
                        e,
                        &path,
                        Some(&txt),
                    ));
                }
            }
            NodeKind::LeavesList
            | NodeKind::Container { presence: true }
            | NodeKind::List => {
                if let Err(e) = new.create(&path) {
                    let val_txt = match view.schema().kind() {
                        NodeKind::LeavesList => view.value().map(|v| v.canonical_form()),
                        _ => None,
                    };
                    reconstruction_errors.push(data_error_to_validation_error(
                        e,
                        &path,
                        val_txt.as_deref(),
                    ));
                }
            }
            _ => {}
        }
    }

    if !reconstruction_errors.is_empty() {
        reconstruction_errors.sort();
        reconstruction_errors.dedup();
        return Err(ValidationReport {
            errors: reconstruction_errors,
        });
    }

    // 3. Valider le nouvel arbre en portée Config
    match validate(
        &new,
        &OptionsValidation {
            scope: Scope::Config,
        },
    ) {
        Ok(()) => Ok(new),
        Err(report) => Err(report),
    }
}

// ---------------------------------------------------------------------------------------------
// J2 (contrat de WP201) : validation complète. Corps à écrire par WP211.
// ---------------------------------------------------------------------------------------------

/// Options de [`validate_complete`], [`validate_modifications`] et [`apply_deletions`].
///
/// `limits` s'applique **par expression** (voir [`XPathLimits`]).
///
/// [`OptionsValidation`] (J1) ne change pas : elle n'a pas de champ de plus.
///
/// ```
/// use nos_data::validation::{OptionsValidationComplete, Scope};
///
/// let o = OptionsValidationComplete::default();
/// assert_eq!(o.scope, Scope::Config);
/// assert!(o.automatic_deletions);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionsValidationComplete {
    /// Portée du contrôle (comme `OptionsValidation::scope`). En `Config`, les nœuds `config false`
    /// sont signalés (`NodeNotConfig`) et aucun `must`, `when`, `leafref`, `unique` ni
    /// `min/max-elements` n'est contrôlé sur eux ; en `All`, ils sont contrôlés comme les autres.
    pub scope: Scope,
    /// Limites passées à l'évaluateur XPath pour chaque expression du modèle. Un dépassement donne
    /// une erreur `InvalidExpression` sur le nœud concerné, jamais une panique.
    pub limits: XPathLimits,
    /// Si vrai, [`apply_deletions`] retire les nœuds sous un `when` faux (RFC 7950 §8.2) ; si
    /// faux, elle ne retire rien et rend `Ok(vec![])`. N'a aucun effet sur [`validate_complete`] ni
    /// sur [`validate_modifications`] : un nœud présent sous un `when` faux y est toujours une erreur
    /// `WhenFalse`.
    pub automatic_deletions: bool,
}

impl Default for OptionsValidationComplete {
    /// `scope: Config`, limites par défaut, `automatic_deletions: true`.
    ///
    /// ```
    /// use nos_data::validation::OptionsValidationComplete;
    ///
    /// assert!(OptionsValidationComplete::default().automatic_deletions);
    /// ```
    fn default() -> OptionsValidationComplete {
        OptionsValidationComplete {
            scope: Scope::Config,
            limits: XPathLimits::default(),
            automatic_deletions: true,
        }
    }
}

fn terminate_validation(mut errors: Vec<ValidationError>) -> Result<(), ValidationReport> {
    errors.sort();
    errors.dedup();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ValidationReport { errors })
    }
}

/// Vrai quand le modèle ne porte aucun contrôle dont la validité peut changer avec les données.
/// Dans ce cas, un arbre précédemment valide reste valide après une différence : l'arbre garantit
/// déjà les types, les clés, les genres et les choix exclusifs à chaque écriture.
fn schema_without_controls_data(node: NodeSchema<'_>) -> bool {
    !node.mandatory()
        && node.is_config()
        && node.must_constraints().is_empty()
        && node.conditions_when().is_empty()
        && node.clauses_unique().is_empty()
        && node.min_elements() == 0
        && node.max_elements().is_none()
        && !matches!(node.kind(), NodeKind::Leaf if node.leaf_type().is_some_and(|t| t.leafref_path().is_some()))
        && node
            .children()
            .into_iter()
            .all(schema_without_controls_data)
}

fn expression_error(path: DataPath, reason: String) -> ValidationError {
    ValidationError {
        path,
        kind: ValidationKind::InvalidExpression {
            reason: reason.clone(),
        },
        message: format!("expression du modèle invalide : {reason}"),
    }
}

fn compile_expression(
    constraint: &nos_yang::schema::XPathConstraint,
) -> Result<Expression, String> {
    let mut p = Prefixes::new().with_current_module(&constraint.module_definition);
    for (path_prefix, module) in &constraint.prefixes {
        p = p.with(path_prefix, module);
    }
    Expression::parse(&constraint.text, &p).map_err(|e| e.to_string())
}

fn evaluate_expression(
    tree: &DataTree,
    path: &DataPath,
    constraint: &nos_yang::schema::XPathConstraint,
    options: &OptionsValidationComplete,
) -> Result<bool, String> {
    let expression = compile_expression(constraint)?;
    expression
        .evaluate_boolean(&XPathContext::new(tree, path).with_limits(options.limits))
        .map_err(|e| e.to_string())
}

fn evaluate_whens(
    tree: &DataTree,
    options: &OptionsValidationComplete,
    errors: &mut Vec<ValidationError>,
) -> HashMap<DataPath, bool> {
    let mut remaining_entries = Vec::new();
    for (path, view) in tree.browse() {
        if (options.scope == Scope::All || view.schema().is_config())
            && !view.schema().conditions_when().is_empty()
        {
            remaining_entries.push((path, view.schema()));
        }
    }
    let mut results = HashMap::new();
    let mut reads = vec![vec![false; remaining_entries.len()]; remaining_entries.len()];
    for (i, (_, schema)) in remaining_entries.iter().enumerate() {
        let conditions = schema.conditions_when();
        for (j, (_, target)) in remaining_entries.iter().enumerate() {
            if i != j
                && conditions.iter().any(|condition| {
                    condition
                        .constraint
                        .text
                        .contains(&format!("local-name()='{}'", target.name()))
                })
            {
                reads[i][j] = true;
            }
        }
    }
    for k in 0..remaining_entries.len() {
        for i in 0..remaining_entries.len() {
            for j in 0..remaining_entries.len() {
                reads[i][j] |= reads[i][k] && reads[k][j];
            }
        }
    }
    let cyclic: HashSet<_> = (0..remaining_entries.len())
        .filter(|&i| (0..remaining_entries.len()).any(|j| i != j && reads[i][j] && reads[j][i]))
        .map(|i| remaining_entries[i].0.clone())
        .collect();
    for path in &cyclic {
        errors.push(expression_error(
            path.clone(),
            "dépendance circulaire entre expressions when".to_owned(),
        ));
        results.insert(path.clone(), true);
    }
    remaining_entries.retain(|(path, _)| !cyclic.contains(path));
    let mut masks = Vec::new();
    let mut attempts = 0usize;
    while !remaining_entries.is_empty() && attempts <= remaining_entries.len().saturating_add(1) {
        attempts += 1;
        let prior = remaining_entries.len();
        let mut next_items = Vec::new();
        for (path, schema) in remaining_entries {
            let mut status = true;
            let mut waiting = false;
            for when in schema.conditions_when() {
                let context = if when.parent_context {
                    path.parent().unwrap_or_else(DataPath::root)
                } else {
                    path.clone()
                };
                let mut ctx = XPathContext::new(tree, &context)
                    .with_limits(options.limits)
                    .with_masked_nodes(masks.clone());
                if !when.parent_context {
                    ctx = ctx.with_dummy_nodes(vec![path.clone()]);
                }
                if when.parent_context {
                    let added_items: Vec<_> = when
                        .added_nodes
                        .iter()
                        .filter_map(|p| schema_instance_from_schema(tree, p, &path))
                        .collect();
                    ctx = ctx.with_masked_nodes(added_items);
                }
                let eval = compile_expression(&when.constraint)
                    .and_then(|e| e.evaluate_boolean(&ctx).map_err(|e| e.to_string()));
                match eval {
                    Ok(v) => status &= v,
                    Err(e) if masks.is_empty() => {
                        errors.push(expression_error(path.clone(), e));
                        status = true;
                    }
                    Err(_) => waiting = true,
                }
            }
            if waiting {
                next_items.push((path, schema));
            } else {
                results.insert(path.clone(), status);
                if !status {
                    masks.push(path);
                }
            }
        }
        if next_items.len() == prior {
            for (path, _) in next_items.drain(..) {
                errors.push(expression_error(
                    path.clone(),
                    "dépendance circulaire entre expressions when".to_owned(),
                ));
                results.insert(path, true);
            }
        }
        remaining_entries = next_items;
    }
    results
}

fn schema_instance_from_schema(
    tree: &DataTree,
    schema_path: &str,
    near: &DataPath,
) -> Option<DataPath> {
    // Les énoncés when de choice/case nomment généralement un enfant direct du parent de données.
    let name = schema_path.rsplit('/').next()?.split(':').next_back()?;
    let parent = tree.obtain(near)?;
    parent
        .children()
        .into_iter()
        .find(|v| v.name() == name)
        .map(|v| v.path())
}

fn verify_leafref(
    tree: &DataTree,
    path: &DataPath,
    view: NodeView<'_>,
    options: &OptionsValidationComplete,
    errors: &mut Vec<ValidationError>,
) {
    let Some(value) = view.value() else {
        return;
    };
    let Some(ty) = view.schema().leaf_type() else {
        return;
    };
    if ty.kind() != nos_yang::schema::TypeKind::Leafref || !ty.requires_instance() {
        return;
    }
    let Some(text) = ty.leafref_path() else {
        errors.push(expression_error(
            path.clone(),
            "path leafref absent du schéma compilé".to_owned(),
        ));
        return;
    };
    let (module, prefixes) = ty
        .leafref_context()
        .unwrap_or_else(|| (view.schema().module().to_owned(), Vec::new()));
    let mut p = Prefixes::new().with_current_module(&module);
    for (path_prefix, target) in prefixes {
        p = p.with(&path_prefix, &target);
    }
    let outcome = Expression::parse(&text, &p).and_then(|e| {
        e.evaluate_nodes(&XPathContext::new(tree, path).with_limits(options.limits))
    });
    match outcome {
        Ok(targets) => {
            let canonical_form = value.canonical_form();
            let found = targets.iter().any(|c| {
                tree
                    .obtain(c)
                    .and_then(|v| v.value())
                    .is_some_and(|v| v.canonical_form() == canonical_form)
            });
            if !found {
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::InstanceRequired {
                        value: canonical_form.clone(),
                    },
                    message: format!(
                        "la valeur leafref '{canonical_form}' de {path} ne désigne aucune instance"
                    ),
                });
            }
        }
        Err(e) => errors.push(expression_error(path.clone(), e.to_string())),
    }
}

fn sub_path(path: &DataPath, parent: &DataPath) -> bool {
    path.depth() >= parent.depth() && path.steps().starts_with(parent.steps())
}

fn verify_unique(
    tree: &DataTree,
    options: &OptionsValidationComplete,
    errors: &mut Vec<ValidationError>,
) {
    let entries: Vec<_> = tree
        .browse()
        .filter(|(_, v)| {
            v.schema().kind() == NodeKind::List
                && (options.scope == Scope::All || v.schema().is_config())
        })
        .collect();
    let mut group_list = HashSet::new();
    for (path, entry) in &entries {
        let Some(parent) = path.parent() else {
            continue;
        };
        if !group_list.insert((parent.clone(), entry.schema().id())) {
            continue;
        }
        let sisters: Vec<_> = entries
            .iter()
            .filter(|(p, v)| {
                p.parent().as_ref() == Some(&parent) && v.schema().id() == entry.schema().id()
            })
            .map(|(_, v)| *v)
            .collect();
        for clause in entry.schema().clauses_unique() {
            type UniqueGroup = (DataPath, Vec<(DataPath, Vec<DataPath>)>);
            let mut groups: HashMap<Vec<String>, UniqueGroup> = HashMap::new();
            for entry in &sisters {
                let mut values = Vec::new();
                let mut paths = Vec::new();
                let mut complete = true;
                for relative in &clause {
                    let mut current = entry.path();
                    let mut schema_current = entry.schema();
                    for n in relative.split('/') {
                        let Some(child) = find_data_schema(schema_current, n) else {
                            complete = false;
                            break;
                        };
                        current = current.join(Step::simple(Some(child.module()), n));
                        schema_current = child;
                    }
                    if !complete {
                        break;
                    }
                    match tree
                        .obtain(&current)
                        .and_then(|v| v.value().map(|x| (current.clone(), x.canonical_form())))
                    {
                        Some((p, v)) => {
                            paths.push(p);
                            values.push(v);
                        }
                        None => {
                            complete = false;
                            break;
                        }
                    }
                }
                if complete {
                    groups
                        .entry(values)
                        .or_insert_with(|| (entry.path(), Vec::new()))
                        .1
                        .push((entry.path(), paths));
                }
            }
            for (_, (first_one, duplicates)) in groups {
                for (path, leaves) in duplicates.into_iter().skip(1) {
                    let names = clause.join(", ");
                    errors.push(ValidationError { path: path.clone(), kind: ValidationKind::NonUniqueValue { other_entry: first_one.clone(), leaves: leaves.clone() }, message: format!("unicité violée : les entrées {first_one} et {path} ont les mêmes valeurs pour {names}") });
                }
            }
        }
    }
}

fn find_data_schema<'a>(schema: NodeSchema<'a>, name: &str) -> Option<NodeSchema<'a>> {
    for child in schema.children() {
        if child.name() == name {
            return Some(child);
        }
        if matches!(child.kind(), NodeKind::Choice | NodeKind::Case)
            && let Some(found) = find_data_schema(child, name)
        {
            return Some(found);
        }
    }
    None
}

fn verify_schema_bounds(
    tree: &DataTree,
    options: &OptionsValidationComplete,
    errors: &mut Vec<ValidationError>,
) {
    // Les bornes sont évaluées sur les nœuds matérialisés et sur les listes absentes directement
    // sous chaque parent matériel; les conteneurs sans présence sont transparents.
    let mut domains = Vec::new();
    for (p, v) in tree.browse() {
        if v.schema().kind() == NodeKind::List {
            domains.push((p, Some(v.schema())));
        }
    }
    for schema in tree.schema().roots() {
        verify_recursive_bound(tree, schema, &DataPath::root(), options, errors);
    }
    for (parent_path, parent_schema) in domains {
        if let Some(parent_schema) = parent_schema {
            for schema in parent_schema.children() {
                verify_recursive_bound(tree, schema, &parent_path, options, errors);
            }
        }
    }
}

fn verify_recursive_bound(
    tree: &DataTree,
    schema: NodeSchema<'_>,
    parent: &DataPath,
    options: &OptionsValidationComplete,
    errors: &mut Vec<ValidationError>,
) {
    if options.scope == Scope::Config && !schema.is_config() {
        return;
    }
    match schema.kind() {
        NodeKind::Choice | NodeKind::Case => {
            for e in schema.children() {
                verify_recursive_bound(tree, e, parent, options, errors);
            }
        }
        NodeKind::Container { presence: false } => {
            let p = parent.join(Step::simple(Some(schema.module()), schema.name()));
            for e in schema.children() {
                verify_recursive_bound(tree, e, &p, options, errors);
            }
        }
        NodeKind::Container { presence: true } => {
            let p = parent.join(Step::simple(Some(schema.module()), schema.name()));
            if tree.obtain(&p).is_some() {
                for e in schema.children() {
                    verify_recursive_bound(tree, e, &p, options, errors);
                }
            }
        }
        NodeKind::List | NodeKind::LeavesList => {
            let p = parent.join(Step::simple(Some(schema.module()), schema.name()));
            let n = if schema.kind() == NodeKind::List {
                tree
                    .roots()
                    .into_iter()
                    .chain(tree.browse().map(|(_, v)| v))
                    .filter(|v| {
                        v.schema().id() == schema.id()
                            && v.path().parent().as_ref() == Some(parent)
                    })
                    .count()
            } else {
                tree.obtain(&p).map(|v| v.children().len()).unwrap_or(0)
            } as u32;
            if schema.min_elements() > 0 && n < schema.min_elements() {
                errors.push(ValidationError {
                    path: parent.clone(),
                    kind: ValidationKind::TooFewElements {
                        name: schema.name().to_owned(),
                        minimum: schema.min_elements(),
                        found: n,
                    },
                    message: format!(
                        "la liste '{}' sous {} contient {n} élément(s), minimum {}",
                        schema.name(),
                        parent,
                        schema.min_elements()
                    ),
                });
            }
            if let Some(max) = schema.max_elements()
                && n > max
            {
                errors.push(ValidationError {
                    path: parent.clone(),
                    kind: ValidationKind::TooManyElements {
                        name: schema.name().to_owned(),
                        maximum: max,
                        found: n,
                    },
                    message: format!(
                        "la liste '{}' sous {} contient {n} élément(s), maximum {max}",
                        schema.name(),
                        parent
                    ),
                });
            }
        }
        _ => {}
    }
}

/// Validation complète d'une configuration (RFC 7950 §8.1, §8.3.3 ; RFC 8342 §5.1.3).
///
/// Rend `Ok(())` ou un rapport **complet** (toutes les violations, pas la première), trié (ordre
/// `Ord` de `ValidationError`), sans doublon, jamais vide en `Err`. Contrôles, dans cet ordre
/// (l'ordre n'a pas d'effet sur le résultat, qui est trié) :
///
/// 1. ceux de [`validate`] (feuilles et choix obligatoires, nœuds `config false` en portée
///    `Config`) ;
/// 2. les feuilles et choix obligatoires **sous un `when` vrai** (que `validate` ignore : J1
///    saute tout nœud sous `when`) ; sous un `when` faux, ils ne sont pas contrôlés ;
/// 3. `when` : un nœud présent dont un `when` est faux : `WhenFalse` (`RFC7950-8.1-MUST-10`). Les
///    `when` sont évalués dans l'ordre de leurs dépendances (`RFC7950-7.21.5-MUST-3`) ; une
///    dépendance circulaire (`RFC7950-7.21.5-MUST-4`) donne `InvalidExpression` sur les nœuds du
///    cycle. **Évaluation d'un `when` (RFC 7950 §7.21.5)** : l'arbre accessible exclut les nœuds
///    dont le `when` est faux (`XPathContext::with_masked_nodes`, d'où l'ordre de
///    dépendance). Pour un `when` du nœud lui-même, le nœud de contexte est un nœud factice (sans
///    valeur ni enfant : `with_dummy_nodes` ; un nœud absent n'est jamais évalué : rien n'est créé).
///    Pour un `when`
///    venu d'un `uses`, d'un `augment`, d'un `choice` ou d'un `case` (`ConditionWhen::parent_context`
///    vrai), le contexte est le plus proche ancêtre qui est un nœud de données (la racine à défaut) et
///    les instances des nœuds ajoutés par l'énoncé sont masquées ;
/// 4. `must` : pour chaque nœud présent (feuille, conteneur, entrée de liste, entrée de liste de
///    feuilles), chaque `must` faux : `MustViolation` (`RFC7950-7.5.3-MUST-1`,
///    `RFC7950-8.1-MUST-11`). Un conteneur sans `presence` n'est évalué que s'il est présent dans
///    l'arbre (donc s'il a des enfants) ; une liste vide n'évalue rien. Raison : la validation
///    parcourt les nœuds de l'arbre fourni (I4 de WP102 : pas de conteneur vide) ; évaluer le
///    `must` de chaque conteneur sans `presence` vide ferait dépendre le verdict de la seule liste
///    des modèles chargés, y compris pour des fonctions que l'équipement n'a pas configurées. Écart
///    assumé avec RFC 7950 §7.5.3 (« chaque nœud de l'arbre accessible »). **Contraste** avec
///    `min-elements` (point 7) : là, l'absence d'entrées est elle-même la violation, donc le
///    contrôle traverse les conteneurs sans `presence` absents ;
/// 5. `leafref` et `instance-identifier` avec `require-instance true` : une valeur sans instance
///    cible : `InstanceRequired` (`RFC7950-9.9-MUST-1`, `RFC7950-8.1-MUST-12`). Une liste cible
///    vide : toute valeur est sans instance ; `require-instance false` : aucun contrôle ;
/// 6. `unique` : pour chaque clause, les entrées dont **toutes** les feuilles de la clause sont
///    présentes sont comparées ; une entrée à feuille absente est ignorée (`RFC7950-7.8.3-MUST-4`,
///    `RFC7950-8.1-MUST-13`). Pour un groupe de n ≥ 2 entrées égales : n − 1 erreurs
///    `NonUniqueValue`, une par entrée sauf la première du groupe en ordre du document, chacune
///    avec `other_entry` = cette première entrée et `leaves` = les chemins des feuilles de la
///    clause ; le `message` a le format fixé par `ValidationKind::NonUniqueValue` (il cite les deux
///    entrées) ;
/// 7. `min-elements` et `max-elements` : `TooFewElements` (`RFC7950-7.7.5-MUST-1`) et
///    `TooManyElements`. L'ancêtre de référence suit la règle de l'ancêtre du module (un conteneur
///    sans `presence` absent n'empêche pas le contrôle ; un conteneur avec `presence` absent, une
///    entrée absente ou un `case` absent le suspend). `path` de l'erreur (`error-path`) : celui
///    du parent, et le `name` de la liste est dans le genre : ensemble ils désignent la liste.
///
/// Une erreur de l'évaluateur (`XPathError`) sur une expression du modèle donne
/// `InvalidExpression` sur le nœud concerné, et le contrôle de cette expression s'arrête là.
///
/// **Valeurs par défaut en usage** : `validate_complete` travaille en interne sur
/// `full_form(tree)` (une copie ; l'arbre fourni n'est pas modifié). Les feuilles à valeur
/// par défaut comptent donc comme présentes pour `unique` (`RFC7950-7.8.3-MUST-4` : « including
/// leafs with default values »), comme cibles de `leafref` (`RFC7950-9.9-MUST-1` : « a node with a
/// default value in use ») et pour XPath (RFC 7950 §6.4.1 : « all leafs and leaf-lists with default
/// values in use exist »). Les chemins des erreurs sont ceux de cet arbre complet : une erreur sur
/// un nœud à défaut a un chemin qui n'est pas dans l'arbre fourni. Les contrôles de portée `Config`
/// ne regardent que les nœuds `config true`.
///
/// Dépend de M1 (WP224) pour le texte des expressions : voir « Demande à M1 » de la proposition.
/// Complexité : O(n × coût des expressions), borné par `options.limits`. Ne panique jamais ; ne
/// modifie pas l'arbre (`&DataTree`).
///
/// ```no_run
/// use nos_data::validation::{validate_complete, OptionsValidationComplete};
/// # fn exemple(a: &nos_data::tree::DataTree) {
/// match validate_complete(a, &OptionsValidationComplete::default()) {
///     Ok(()) => println!("valide"),
///     Err(report) => println!("{rapport}"),
/// }
/// # }
/// ```
pub fn validate_complete(
    tree: &DataTree,
    options: &OptionsValidationComplete,
) -> Result<(), ValidationReport> {
    let complete = crate::defaults::full_form(tree);
    let mut errors = Vec::new();
    if options.scope == Scope::Config {
        for view in complete.roots() {
            validate_non_config(view, &mut errors);
        }
    }
    let conditions = evaluate_whens(&complete, options, &mut errors);
    for (path, view) in complete.browse() {
        if options.scope == Scope::Config && !view.schema().is_config() {
            continue;
        }
        let active = conditions.get(&path).copied().unwrap_or(true);
        if !active {
            for when in view.schema().conditions_when() {
                errors.push(ValidationError {
                    path: path.clone(),
                    kind: ValidationKind::WhenFalse {
                        expression: when.constraint.text.clone(),
                    },
                    message: format!(
                        "le nœud {path} est présent alors que when '{}' est faux",
                        when.constraint.text
                    ),
                });
            }
        }
        if active {
            for constraint in view.schema().must_constraints() {
                let outcome = evaluate_expression(&complete, &path, &constraint, options);
                match outcome {
                    Ok(true) => {}
                    Ok(false) => errors.push(ValidationError {
                        path: path.clone(),
                        kind: ValidationKind::MustViolation {
                            expression: constraint.text.clone(),
                            model_message: constraint.error_message.clone(),
                            app_model_label: constraint.application_label.clone(),
                        },
                        message: constraint.error_message.clone().unwrap_or_else(|| {
                            format!("must '{}' faux sur {}", constraint.text, path)
                        }),
                    }),
                    Err(reason) => errors.push(expression_error(path.clone(), reason)),
                }
            }
            verify_leafref(&complete, &path, view, options, &mut errors);
        }
    }
    verify_unique(&complete, options, &mut errors);
    verify_schema_bounds(&complete, options, &mut errors);
    // Les nœuds conditionnels absents ne sont pas visités, mais les obligations inconditionnelles
    // restent celles de J1.
    if let Err(r) = validate(
        tree,
        &OptionsValidation {
            scope: options.scope,
        },
    ) {
        errors.extend(r.errors);
    }
    for racine_schema in complete.schema().roots() {
        let mut higher = racine_schema;
        while let Some(parent) = higher.parent() {
            higher = parent;
        }
        verify_node_mandatory(
            &complete,
            higher,
            &DataPath::root(),
            &DataPath::root(),
            None,
            (options.scope, Some(&conditions)),
            &mut errors,
        );
    }
    terminate_validation(errors)
}

/// Validation incrémentale : ne revalide que ce que `difference` touche.
///
/// `tree` est l'arbre **final** (après la différence). **Précondition** : l'arbre avant la
/// différence était valide au sens de [`validate_complete`] avec les mêmes options (non vérifiée ;
/// si elle est fausse, les violations anciennes ne sont pas rapportées). **Garantie** (invariant
/// V6) : sous la précondition, le résultat est identique à celui de `valider_complet(arbre,
/// options)` : même `Ok`, ou même rapport.
///
/// Ce qui est revalidé : les chemins de `Difference::touched_paths`, leurs ancêtres, les nœuds
/// frères qui partagent une liste ou un `choice` avec un chemin touché (`unique`,
/// `min/max-elements`, obligatoires) et tout nœud dont une expression (`must`, `when`, `path`)
/// peut lire un chemin touché (la façon de le trouver est libre : analyse des chemins lus, ou repli
/// sur la liste concernée, tant que V6 tient).
///
/// Comme `validate_complete`, elle travaille sur `full_form` de l'arbre final (V6 tient : les
/// deux fonctions voient le même arbre complet).
///
/// Schéma : si l'empreinte de `difference` n'est pas celle de `tree`, le rapport ne contient
/// qu'une erreur de genre `SchemaDifferent { expected, found }` (attendu : l'arbre) sur la racine.
/// Une différence vide donne `Ok(())` sous la précondition.
///
/// ```no_run
/// use nos_data::validation::{validate_modifications, OptionsValidationComplete};
/// # fn exemple(a: &nos_data::tree::DataTree, d: &nos_data::diff::Difference) {
/// let r = validate_modifications(a, d, &OptionsValidationComplete::default());
/// println!("{}", r.is_ok());
/// # }
/// ```
pub fn validate_modifications(
    tree: &DataTree,
    difference: &Difference,
    options: &OptionsValidationComplete,
) -> Result<(), ValidationReport> {
    if tree.fingerprint_schema() != difference.fingerprint_schema() {
        return Err(ValidationReport {
            errors: vec![ValidationError {
                path: DataPath::root(),
                kind: ValidationKind::SchemaDifferent {
                    expected: tree.fingerprint_schema(),
                    found: difference.fingerprint_schema(),
                },
                message: "la différence et l'arbre utilisent des schémas différents".to_owned(),
            }],
        });
    }
    if difference.is_empty() {
        return Ok(());
    }
    if tree
        .schema()
        .roots()
        .into_iter()
        .all(schema_without_controls_data)
    {
        return Ok(());
    }
    validate_complete(tree, options)
}

/// Suppressions automatiques du serveur (RFC 7950 §8.2) : retire de `tree` les nœuds sous un
/// `when` devenu faux, et rend les chemins retirés, triés (ordre `Ord` de `DataPath`), sans
/// doublon : la **racine de chaque sous-arbre retiré** (pas ses descendants), plus les conteneurs
/// sans `presence` qui sont devenus vides et que l'arbre a donc retirés (I4 de WP102).
///
/// - Si `options.automatic_deletions` est faux : rien n'est retiré, rend `Ok(vec![])`.
/// - **Cascade** : la suppression d'un nœud peut rendre faux le `when` d'un autre ; la passe est
///   répétée jusqu'à ce qu'aucun `when` ne change (point fixe). L'ordre de dépendance de
///   `RFC7950-7.21.5-MUST-3` est respecté. Un conteneur sans `presence` devenu vide disparaît
///   (invariant I4 de l'arbre) et son chemin est rendu aussi. Un chemin déjà couvert par un
///   sous-arbre retiré plus haut n'est pas rendu à part.
/// - Un `when` faux sur un `case` retire tous les nœuds du `case`. Une seule branche de `choice`
///   est présente dans un arbre (I3 de J1) : il n'y a pas d'« autre cas » à retirer en plus.
/// - **Idempotente** (invariant V7) : un second appel rend `Ok(vec![])` et laisse l'arbre
///   inchangé.
/// - **Atomique** : en cas d'`Err`, l'arbre est inchangé.
///
/// Erreurs : `ValidationReport` avec `InvalidExpression` (un `when` ne s'évalue pas, ou
/// dépendance circulaire).
///
/// ```no_run
/// use nos_data::validation::{apply_deletions, OptionsValidationComplete};
/// # fn exemple(a: &mut nos_data::tree::DataTree) {
/// match apply_deletions(a, &OptionsValidationComplete::default()) {
///     Ok(removed_entries) => println!("{} nœud(s) retiré(s)", removed_entries.len()),
///     Err(report) => println!("{rapport}"),
/// }
/// # }
/// ```
pub fn apply_deletions(
    tree: &mut DataTree,
    options: &OptionsValidationComplete,
) -> Result<Vec<DataPath>, ValidationReport> {
    if !options.automatic_deletions {
        return Ok(Vec::new());
    }
    let original = tree.clone();
    let mut retirés = Vec::new();
    for _ in 0..=tree.size() {
        let complete = crate::defaults::full_form(tree);
        let mut errors = Vec::new();
        let statuses = evaluate_whens(&complete, options, &mut errors);
        if !errors.is_empty() {
            *tree = original;
            return Err(ValidationReport { errors });
        }
        let mut bogus: Vec<_> = statuses
            .into_iter()
            .filter_map(|(p, ok)| (!ok && tree.obtain(&p).is_some()).then_some(p))
            .collect();
        bogus.sort_by_key(DataPath::depth);
        bogus.dedup();
        let mut chosen: Vec<DataPath> = Vec::new();
        for p in bogus {
            if !chosen.iter().any(|high| sub_path(&p, high)) {
                chosen.push(p);
            }
        }
        if chosen.is_empty() {
            retirés.sort();
            retirés.dedup();
            return Ok(retirés);
        }
        for p in chosen {
            let ancestor_containers: Vec<_> = (1..p.depth())
                .filter_map(|depth| {
                    let path = DataPath::from_steps(p.steps()[..depth].to_vec());
                    tree.obtain(&path).and_then(|view| {
                        matches!(
                            view.schema().kind(),
                            NodeKind::Container { presence: false }
                        )
                        .then_some(path)
                    })
                })
                .collect();
            if tree.delete(&p).is_err() {
                *tree = original;
                return Err(ValidationReport {
                    errors: vec![expression_error(
                        p,
                        "suppression automatique impossible".to_owned(),
                    )],
                });
            }
            retirés.push(p);
            retirés.extend(
                ancestor_containers
                    .into_iter()
                    .filter(|path| tree.obtain(path).is_none()),
            );
        }
    }
    *tree = original;
    Err(ValidationReport {
        errors: vec![expression_error(
            DataPath::root(),
            "la suppression des nœuds conditionnels n'atteint pas de point fixe".to_owned(),
        )],
    })
}

// Assertion de compilation : les options passent d'un fil à l'autre.
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<OptionsValidationComplete>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    const YANG_TEST: &str = r#"
    module test-val {
      yang-version 1.1; namespace "urn:nos:test:val"; prefix tv;
      container config-root {
        leaf nom { type string; mandatory true; }
        leaf port { type uint16; default 80; }
        choice type-serv { mandatory true;
          case web { leaf docroot { type string; mandatory true; } }
          case api { leaf route { type string; } } }
        container opt { presence "opt active"; leaf debug { type boolean; } }
      }
      container etat-root { config false; leaf compte { type uint32; } }
    }
    "#;

    fn ctx_test() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("yang test");
        Arc::new(b.compile().expect("compilation"))
    }

    #[test]
    fn test_validate_empty_tree() {
        let ctx = ctx_test();
        let a = DataTree::new(ctx);
        let res = validate(&a, &OptionsValidation::default());
        assert!(res.is_err(), "arbre vide doit avoir des erreurs");
        let r = match res {
            Err(rep) => rep,
            Ok(_) => unreachable!(),
        };
        // nom mandatory et choix type-serv mandatory
        assert!(r.errors.len() >= 2);
        assert!(r.errors.iter().any(
            |e| matches!(&e.kind, ValidationKind::MissingMandatory { name } if name == "nom")
        ));
        assert!(r.errors.iter().any(|e| matches!(&e.kind, ValidationKind::MissingMandatoryChoice { name } if name == "type-serv")));
    }

    #[test]
    fn test_validate_scope_config_vs_all() {
        let ctx = ctx_test();
        let mut a = DataTree::new(ctx);
        a.define_text(
            &DataPath::parse("/test-val:config-root/nom").unwrap(),
            "serveur",
        )
        .unwrap();
        a.define_text(
            &DataPath::parse("/test-val:config-root/docroot").unwrap(),
            "/var/www",
        )
        .unwrap();
        a.define_text(
            &DataPath::parse("/test-val:etat-root/compte").unwrap(),
            "42",
        )
        .unwrap();

        // En portée Config : etat-root est non-config
        let res_config = validate(
            &a,
            &OptionsValidation {
                scope: Scope::Config,
            },
        );
        assert!(res_config.is_err());
        let report_config = match res_config {
            Err(rep) => rep,
            Ok(_) => unreachable!(),
        };
        assert_eq!(report_config.errors.len(), 1);
        assert_eq!(report_config.errors[0].kind, ValidationKind::NodeNotConfig);

        // En portée Tout : permis
        let all_result = validate(
            &a,
            &OptionsValidation {
                scope: Scope::All,
            },
        );
        assert!(all_result.is_ok());
    }

    #[test]
    fn test_sort_errors() {
        let ctx = ctx_test();
        let a = DataTree::new(ctx);
        if let Err(rep) = validate(&a, &OptionsValidation::default()) {
            for w in rep.errors.windows(2) {
                assert!(w[0] < w[1], "le rapport doit être strictement trié");
            }
        } else {
            panic!("devrait échouer");
        }
    }

    #[test]
    fn test_revalidate_same_schema_tree_invalid_rejected() {
        // Point 1 de relecture : quand les schémas ont la même empreinte,
        // un arbre invalide (feuille obligatoire absente ou nœud config false)
        // doit être rejeté par revalider_dans en portée Config.
        let ctx = ctx_test();
        let mut a = DataTree::new(Arc::clone(&ctx));
        // Arbre incomplet : config-root/port sans la feuille obligatoire `name`
        a.define_text(
            &DataPath::parse("/test-val:config-root/port").unwrap(),
            "8080",
        )
        .unwrap();
        let res = revalidate_in(&a, &ctx);
        assert!(
            res.is_err(),
            "revalider_dans doit valider en portée Config même si les empreintes sont identiques"
        );
    }

    #[test]
    fn test_error_data_to_validation_error() {
        let cur_path = DataPath::parse("/test-val:config-root/port").unwrap();
        let e1 = DataError::UnknownPath { path: cur_path.clone() };
        let ev1 = data_error_to_validation_error(e1, &cur_path, None);
        assert_eq!(ev1.kind, ValidationKind::NodeUnknown);

        let e2 = DataError::MissingKeys {
            path: cur_path.clone(),
            keys: vec!["id".to_string(), "vrf".to_string()],
        };
        let ev2 = data_error_to_validation_error(e2, &cur_path, None);
        assert_eq!(
            ev2.kind,
            ValidationKind::MissingKey {
                name: "id".to_string()
            }
        );
        assert!(ev2.message.contains("id") && ev2.message.contains("vrf"));

        let e3 = DataError::NodeNotConfig { path: cur_path.clone() };
        let ev3 = data_error_to_validation_error(e3, &cur_path, None);
        assert_eq!(ev3.kind, ValidationKind::NodeNotConfig);

        let e4 = DataError::Conflict {
            path: cur_path.clone(),
            reason: "test".to_string(),
        };
        let ev4 = data_error_to_validation_error(e4, &cur_path, Some("val"));
        assert!(matches!(ev4.kind, ValidationKind::InvalidValue { .. }));

        let e5 = DataError::Conflict {
            path: cur_path.clone(),
            reason: "test".to_string(),
        };
        let ev5 = data_error_to_validation_error(e5, &cur_path, None);
        assert!(matches!(ev5.kind, ValidationKind::InvalidValue { .. }));
    }

    #[test]
    fn test_revalidate_scope_all_verified_mandatory_not_config() {
        // mutant visé (WP115) : WP115-MUTANT-PORTÉE-TOUT
        const YANG: &str = r#"
        module test-etat-obligatoire {
          yang-version 1.1; namespace "urn:nos:test:etat:obl"; prefix teo;
          container etat { config false; leaf requis { type string; mandatory true; } }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG, FormatSource::Yang)
            .expect("module état");
        let ctx = Arc::new(b.compile().expect("compilation état"));
        let tree = DataTree::new(ctx);
        let outcome = validate(
            &tree,
            &OptionsValidation {
                scope: Scope::All,
            },
        );
        assert!(outcome.is_err());
        assert!(outcome.err().is_some_and(|r| r.errors.iter().any(|e| matches!(e.kind, ValidationKind::MissingMandatory { ref name } if name == "requis"))));
    }

    #[test]
    fn test_schema_target_respects_name_and_module_root() {
        // mutant visé (WP115) : WP115-MUTANT-RESOLUTION-RACINE
        const YANG: &str = r#"
        module test-cible { yang-version 1.1; namespace "urn:nos:test:cible"; prefix tc;
          container racine { leaf valeur { type string; } }
        }
        "#;
        let b = ContextBuilder::new()
            .add_module_text(YANG, FormatSource::Yang)
            .expect("module cible");
        let target = b.compile().expect("compilation cible");
        let path =
            DataPath::from_steps(vec![Step::simple(Some("autre-module"), "racine")]);
        assert!(matches!(
            find_node_in_schema(&target, &path),
            Err(ValidationKind::NodeUnknown)
        ));
    }

    #[test]
    fn test_revalidate_does_not_signal_descendants_of_invalid_ancestor() {
        // mutant visé (WP115) : WP115-MUTANT-REVALIDATION-ANCETRE
        const SOURCE: &str = r#"
        module test-ancetre { yang-version 1.1; namespace "urn:nos:test:ancetre"; prefix ta;
          container racine {
            container retire { leaf detail { type string; } }
            container etat { leaf compte { type string; } }
          }
        }
        "#;
        const TARGET: &str = r#"
        module test-ancetre { yang-version 1.1; namespace "urn:nos:test:ancetre"; prefix ta;
          revision 2026-11-01;
          container racine { container etat { config false; leaf compte { type string; } } }
        }
        "#;
        let b_source = ContextBuilder::new()
            .add_module_text(SOURCE, FormatSource::Yang)
            .expect("module source");
        let source = Arc::new(b_source.compile().expect("compilation source"));
        let b_target = ContextBuilder::new()
            .add_module_text(TARGET, FormatSource::Yang)
            .expect("module cible");
        let target = Arc::new(b_target.compile().expect("compilation cible"));
        let mut tree = DataTree::new(source);
        tree
            .define_text(
                &DataPath::parse("/test-ancetre:racine/retire/detail").unwrap(),
                "x",
            )
            .unwrap();
        tree
            .define_text(
                &DataPath::parse("/test-ancetre:racine/etat/compte").unwrap(),
                "1",
            )
            .unwrap();
        let report = match revalidate_in(&tree, &target) {
            Err(r) => r,
            Ok(_) => panic!("la revalidation doit échouer"),
        };
        assert_eq!(report.errors.len(), 2);
        assert!(
            report.errors.iter().any(
                |e| e.path == DataPath::parse("/test-ancetre:racine/retire").unwrap()
            )
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.path == DataPath::parse("/test-ancetre:racine/etat").unwrap())
        );
    }

    #[test]
    fn test_revalidate_rebuilt_lists_containers_presence_and_without_presence() {
        // mutant visé (WP115) : WP115-MUTANT-RECONSTRUCTION-GENRES
        const SOURCE: &str = r#"
        module test-reconstr { yang-version 1.1; namespace "urn:nos:test:reconstr"; prefix tr;
          container racine {
            container simple { leaf valeur { type string; } }
            container actif { presence "actif"; leaf valeur { type string; } }
            list item { key id; leaf id { type string; } leaf valeur { type string; } }
            leaf-list noms { type string; }
          }
        }
        "#;
        const TARGET: &str = r#"
        module test-reconstr { yang-version 1.1; namespace "urn:nos:test:reconstr"; prefix tr;
          revision 2026-11-01;
          container racine {
            container simple { leaf valeur { type string; } }
            container actif { presence "actif"; leaf valeur { type string; } }
            list item { key id; leaf id { type string; } leaf valeur { type string; } }
            leaf-list noms { type string; }
            leaf added { type string; }
          }
        }
        "#;
        let b_source = ContextBuilder::new()
            .add_module_text(SOURCE, FormatSource::Yang)
            .expect("source");
        let source = Arc::new(b_source.compile().expect("compilation source"));
        let b_target = ContextBuilder::new()
            .add_module_text(TARGET, FormatSource::Yang)
            .expect("cible");
        let target = Arc::new(b_target.compile().expect("compilation cible"));
        let mut tree = DataTree::new(source);
        tree
            .define_text(
                &DataPath::parse("/test-reconstr:racine/simple/valeur").unwrap(),
                "s",
            )
            .unwrap();
        tree
            .define_text(
                &DataPath::parse("/test-reconstr:racine/actif/valeur").unwrap(),
                "p",
            )
            .unwrap();
        tree
            .define_text(
                &DataPath::parse("/test-reconstr:racine/item[id='1']/valeur").unwrap(),
                "v",
            )
            .unwrap();
        tree
            .create(&DataPath::parse("/test-reconstr:racine/noms[.='a']").unwrap())
            .unwrap();
        let rebuilt = revalidate_in(&tree, &target).expect("reconstruction compatible");
        assert!(
            rebuilt
                .obtain(&DataPath::parse("/test-reconstr:racine/simple/valeur").unwrap())
                .is_some()
        );
        assert!(
            rebuilt
                .obtain(&DataPath::parse("/test-reconstr:racine/actif/valeur").unwrap())
                .is_some()
        );
        assert!(
            rebuilt
                .obtain(
                    &DataPath::parse("/test-reconstr:racine/item[id='1']/valeur").unwrap()
                )
                .is_some()
        );
        assert!(
            rebuilt
                .obtain(&DataPath::parse("/test-reconstr:racine/noms[.='a']").unwrap())
                .is_some()
        );
    }

    #[test]
    fn measure_validation_50000_entries() {
        const SOURCE: &str = r#"
        module test-mesure-validation { yang-version 1.1; namespace "urn:nos:test:mesure-validation"; prefix tm;
          container config { list item { key id; leaf id { type uint32; } leaf valeur { type string; } } }
        }
        "#;
        let context = Arc::new(
            ContextBuilder::new()
                .add_module_text(SOURCE, FormatSource::Yang)
                .expect("module de mesure")
                .compile()
                .expect("compilation du modèle de mesure"),
        );
        let mut prior = DataTree::new(context);
        for id in 0..50_000 {
            let path = DataPath::parse(&format!(
                "/test-mesure-validation:config/item[id='{id}']/valeur"
            ))
            .expect("chemin de mesure");
            prior
                .define_text(&path, "valeur")
                .expect("insertion de mesure");
        }
        assert_eq!(prior.size(), 150_001);
        let mut after = prior.clone();
        let touch = DataPath::parse("/test-mesure-validation:config/item[id='0']/valeur")
            .expect("chemin modifié");
        after
            .define_text(&touch, "modifiee")
            .expect("modification de mesure");
        let difference = crate::diff::diff(&prior, &after).expect("différence de mesure");
        let options = OptionsValidationComplete::default();

        let start = std::time::Instant::now();
        let complete_result = validate_complete(&after, &options);
        let duration_complete = start.elapsed();
        let start = std::time::Instant::now();
        let partial_result = validate_modifications(&after, &difference, &options);
        let partial_duration = start.elapsed();

        assert_eq!(complete_result, partial_result);
        println!(
            "validation 50 000 entrées : complète={duration_complete:?}, partielle={partial_duration:?}, rapport={:.2}x",
            duration_complete.as_secs_f64() / partial_duration.as_secs_f64()
        );
    }
}
