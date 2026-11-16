//! Migration en ligne des configurations entre deux empreintes de schéma.

use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use nos_data::{
    tree::DataTree, path::DataPath, defaults::full_form, diff::diff, value::DataValue,
};
use nos_yang::context::{YangContext, SchemaFingerprint};
use nos_yang::schema::{NodeKind, TypeKind, NodeSchema};

use crate::{
    errors::StorageError,
    engine::{
        DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
        Operation,
    },
};

const SPACE: &str = "migration";
const KEY: &str = "etat";
const AUTHOR: &str = "migration";
const DEVICE_CAP: usize = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Persistence {
    version: u8,
    old: String,
    new: String,
    ids: Vec<String>,
    cursor: usize,
    done_batches: u64,
    total_batches: u64,
    migrated_devices: u64,
    status: String,
    batch_size: usize,
}

fn error(message: impl Into<String>) -> StorageError {
    StorageError::Engine {
        message: message.into(),
    }
}

fn path(text: &str) -> Result<DataPath, StorageError> {
    DataPath::parse(text).map_err(StorageError::Data)
}

fn label_type(ctx: &YangContext, path: &DataPath) -> String {
    ctx.node(&path.to_string())
        .ok()
        .and_then(|n| n.leaf_type())
        .map(|t| match t.kind() {
            TypeKind::Int8 => "int8",
            TypeKind::Int16 => "int16",
            TypeKind::Int32 => "int32",
            TypeKind::Int64 => "int64",
            TypeKind::Uint8 => "uint8",
            TypeKind::Uint16 => "uint16",
            TypeKind::Uint32 => "uint32",
            TypeKind::Uint64 => "uint64",
            TypeKind::Chain => "string",
            TypeKind::Boolean => "boolean",
            TypeKind::Enumeration => "enumeration",
            TypeKind::Decimal64 { .. } => "decimal64",
            TypeKind::Bits => "bits",
            TypeKind::Binary => "binary",
            TypeKind::Leafref => "leafref",
            TypeKind::Identityref => "identityref",
            TypeKind::Empty => "empty",
            TypeKind::Union => "union",
            TypeKind::InstanceIdentifier => "instance-identifier",
        })
        .unwrap_or("nœud")
        .to_owned()
}

fn rename_path(
    text: &str,
    renames: &[Rename],
) -> Result<Option<DataPath>, StorageError> {
    if renames.is_empty() {
        return Ok(None);
    }
    let segments = segments_instance(text);
    let schema_segments = segments
        .iter()
        .map(|segment| segment_schema(segment).to_owned())
        .collect::<Vec<_>>();
    for r in renames {
        let de = segments_instance(&r.de.to_string());
        let to = segments_instance(&r.to.to_string());
        if schema_segments.len() < de.len()
            || !schema_segments
                .iter()
                .zip(&de)
                .all(|(instance, schema)| *instance == segment_schema(schema))
        {
            continue;
        }
        let mut output = to
            .iter()
            .enumerate()
            .map(|(index, segment)| {
                let selectors = segments
                    .get(index)
                    .map(|source| &source[segment_schema(source).len()..])
                    .unwrap_or("");
                format!("{}{selectors}", segment_schema(segment))
            })
            .collect::<Vec<_>>();
        output.extend(segments.iter().skip(de.len()).cloned());
        return Ok(Some(path(&format!("/{}", output.join("/")))?));
    }
    Ok(None)
}

fn segments_instance(text: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut start = usize::from(text.starts_with('/'));
    let mut brackets = 0_u32;
    for (index, character) in text.char_indices().skip(start) {
        match character {
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            '/' if brackets == 0 => {
                if start < index {
                    segments.push(text[start..index].to_owned());
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        segments.push(text[start..].to_owned());
    }
    segments
}

fn segment_schema(segment: &str) -> &str {
    segment.split_once('[').map_or(segment, |(name, _)| name)
}

#[derive(Default)]
struct CacheSchema<'a> {
    target: HashMap<String, Option<NodeSchema<'a>>>,
}

fn cached_node<'a>(
    cache: &mut HashMap<String, Option<NodeSchema<'a>>>,
    context: &'a YangContext,
    path: &str,
) -> Option<NodeSchema<'a>> {
    *cache
        .entry(path.to_owned())
        .or_insert_with(|| context.node(path).ok())
}

fn schema_instance_path(text: &str) -> String {
    let mut output = String::new();
    let mut brackets = 0_u32;
    for c in text.chars() {
        match c {
            '[' => {
                brackets += 1;
            }
            ']' => {
                brackets = brackets.saturating_sub(1);
            }
            _ if brackets > 0 => {}
            _ => output.push(c),
        }
    }
    output
}

fn convert<'a>(
    tree: &DataTree,
    target: &'a Arc<YangContext>,
    renames: &[Rename],
    device: &DeviceId,
    cache: &mut CacheSchema<'a>,
) -> Result<(DataTree, u64, Vec<MigrationProblem>), StorageError> {
    let complete = full_form(tree);
    let explicit_values = tree
        .browse()
        .map(|(p, _)| p.to_string())
        .collect::<HashSet<_>>();
    let mut output = DataTree::new(Arc::clone(target));
    let mut problems = Vec::new();
    let mut removed_entries = 0_u64;
    for (original, view) in complete.browse() {
        let text = original.to_string();
        let value = view.value().map(DataValue::canonical_form);
        let target_route = rename_path(&text, renames)?.or_else(|| Some(original.clone()));
        let Some(target_route) = target_route else {
            continue;
        };
        let target_schema_path = schema_instance_path(&target_route.to_string());
        let Some(target_node) = cached_node(&mut cache.target, target, &target_schema_path) else {
            removed_entries = removed_entries.saturating_add(1);
            continue;
        };
        if target_node.kind() != NodeKind::Leaf {
            continue;
        }
        let Some(value) = value else { continue };
        let source_node = view.schema();
        let default_source = source_node.defaults().first().cloned();
        let default_target = target_node.defaults().first().cloned();
        let is_explicit = explicit_values.contains(&text);
        let value_text = if !is_explicit
            && default_source.as_deref() == Some(value.as_str())
            && default_target.is_some()
        {
            default_target.unwrap_or(value)
        } else {
            value
        };
        match DataValue::from_lexical(target_node, &value_text) {
            Ok(value) => {
                if target_node.leaf_type().is_some_and(|leaf_type| {
                    leaf_type.kind() == TypeKind::InstanceIdentifier
                }) {
                    output.define_text(&target_route, &value_text)?;
                } else {
                    output.define_leaf(&target_route, value)?;
                }
            }
            Err(_) => {
                problems.push(MigrationProblem {
                    device: device.clone(),
                    path: target_route,
                    kind: ProblemKind::ValueOutOfType {
                        value: value_text,
                    },
                });
            }
        }
    }
    // Toute feuille obligatoire absente et sans défaut bloque la migration.
    for root in target.roots() {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.kind() == NodeKind::Leaf && n.mandatory() && n.defaults().is_empty() {
                let p = n.schema_path();
                if !complete
                    .browse()
                    .any(|(x, _)| x.to_string().ends_with(&p[p.rfind('/').unwrap_or(0)..]))
                {
                    problems.push(MigrationProblem {
                        device: device.clone(),
                        path: path(&p)?,
                        kind: ProblemKind::MandatoryWithoutDefault,
                    });
                }
            }
            stack.extend(n.children_data());
        }
    }
    let lists: Vec<String> = output
        .browse()
        .filter_map(|(p, view)| (view.schema().kind() == NodeKind::List).then(|| p.to_string()))
        .collect();
    for root in target.roots() {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.kind() == NodeKind::Leaf
                && let Some(default_value) = n.defaults().first()
            {
                let schema_path = n.schema_path();
                if let Some((parent_schema, name)) = schema_path.rsplit_once('/') {
                    for instance in &lists {
                        if schema_instance_path(instance) == parent_schema {
                            let destination = path(&format!("{instance}/{name}"))?;
                            if output.obtain(&destination).is_none() {
                                output.define_text(&destination, default_value)?;
                                output.remove_brand(&destination);
                            }
                        }
                    }
                }
            }
            stack.extend(n.children_data());
        }
    }
    Ok((output, removed_entries, problems))
}

fn do_load(store: &Store) -> Result<Persistence, StorageError> {
    let auxiliary = store
        .read_auxiliary(SPACE, KEY)?
        .ok_or(StorageError::MigrationUnknown)?;
    if auxiliary.bytes.len() > 16 * 1024 * 1024 {
        return Err(StorageError::Corrupted {
            table: "annexes".into(),
            key: "migration/etat".into(),
            reason: "état de migration trop volumineux".into(),
        });
    }
    let state: Persistence =
        serde_json::from_slice(&auxiliary.bytes).map_err(|_| StorageError::Corrupted {
            table: "annexes".into(),
            key: "migration/etat".into(),
            reason: "état de migration invalide".into(),
        })?;
    if state.version != 1
        || state.ids.len() > DEVICE_CAP
        || state.cursor > state.ids.len()
        || state.batch_size == 0
        || state.batch_size > 1000
    {
        return Err(StorageError::Corrupted {
            table: "annexes".into(),
            key: "migration/etat".into(),
            reason: "bornes de l'état de migration invalides".into(),
        });
    }
    Ok(state)
}

fn persist(
    store: &Store,
    changes: Vec<DeviceChange>,
    state: &Persistence,
    expected: Option<u64>,
) -> Result<CommitNumber, StorageError> {
    let bytes = serde_json::to_vec(state)
        .map_err(|_| error("encodage de l'état de migration impossible"))?;
    let timestamp = state.done_batches.saturating_add(state.cursor as u64);
    store.validate_commit_with(
        NewCommit {
            author: AUTHOR.into(),
            message: "lot de migration de schéma".into(),
            timestamp: Timestamp(timestamp),
            changes,
        },
        vec![Operation {
            space: SPACE.into(),
            key: KEY.into(),
            value: Some(bytes),
            expected_version: expected,
        }],
    )
}

/// Périmètre des équipements convertis par un plan.
#[derive(Debug, Clone)]
pub enum MigrationScope {
    /// Tous les équipements qui possèdent une configuration.
    All,
    /// La liste exacte des équipements concernés.
    Devices(Vec<DeviceId>),
}

/// Renommage explicite d'un chemin YANG vers un autre.
#[derive(Debug, Clone)]
pub struct Rename {
    /// Chemin présent dans l'ancien schéma.
    pub de: DataPath,
    /// Chemin présent dans le nouveau schéma.
    pub to: DataPath,
}

/// Description immuable de la conversion à préparer.
#[derive(Debug, Clone)]
pub struct PlanMigration {
    /// Empreinte du schéma source.
    pub old: SchemaFingerprint,
    /// Empreinte du schéma cible.
    pub new: SchemaFingerprint,
    /// Équipements inclus dans la migration.
    pub scope: MigrationScope,
    /// Renommages fournis par l'administrateur.
    pub renames: Vec<Rename>,
}

impl PlanMigration {
    /// Crée un plan; un renommage vers un chemin absent du schéma cible est incompatible.
    pub fn new(
        old: SchemaFingerprint,
        new: SchemaFingerprint,
        scope: MigrationScope,
        renames: Vec<Rename>,
    ) -> Result<Self, StorageError> {
        Ok(Self {
            old,
            new,
            scope,
            renames,
        })
    }
}

/// Nature d'un changement entre les deux modèles.
#[derive(Debug, Clone)]
pub enum ChangeKind {
    /// Une nouvelle feuille reçoit sa valeur par défaut.
    AddWithDefault {
        /// Valeur inscrite pour satisfaire le nouveau modèle.
        value: String,
    },
    /// Un chemin a disparu du schéma cible.
    Deletion,
    /// La représentation typée du chemin a changé.
    ConversionType {
        /// Type source.
        de: String,
        /// Type cible.
        to: String,
    },
    /// Le chemin a été déplacé selon le plan.
    Rename {
        /// Chemin cible du renommage explicite.
        to: DataPath,
    },
}

/// Changement de modèle que le rapport présente à l'administrateur.
#[derive(Debug, Clone)]
pub struct ModelChange {
    /// Chemin concerné.
    pub path: DataPath,
    /// Conversion proposée.
    pub kind: ChangeKind,
}

/// Cause qui empêche la conversion d'une configuration.
#[derive(Debug, Clone)]
pub enum ProblemKind {
    /// Une feuille obligatoire n'a pas de valeur par défaut.
    MandatoryWithoutDefault,
    /// La valeur enregistrée ne respecte pas le nouveau type.
    ValueOutOfType {
        /// Valeur textuelle qui ne passe pas la validation cible.
        value: String,
    },
    /// Le nouveau type n'accepte pas la forme textuelle de l'ancienne valeur.
    NonConvertibleType,
    /// Une clé de liste a changé et ne permet plus d'identifier la même entrée.
    ChangedKey,
}

/// Problème de compatibilité identifié pour un équipement et un chemin.
#[derive(Debug, Clone)]
pub struct MigrationProblem {
    /// Équipement dont la configuration est concernée.
    pub device: DeviceId,
    /// Chemin qui ne peut pas être converti.
    pub path: DataPath,
    /// Cause de l'incompatibilité.
    pub kind: ProblemKind,
}

/// Résultat sans écriture de l'analyse de compatibilité.
#[derive(Debug, Clone)]
pub struct CompatibilityReport {
    /// Vrai si toutes les configurations visées sont convertibles.
    pub compatible: bool,
    /// Modifications de schéma relevées.
    pub changes: Vec<ModelChange>,
    /// Problèmes qui bloquent le lancement.
    pub problems: Vec<MigrationProblem>,
    /// Nombre d'équipements dans le périmètre.
    pub affected_devices: u64,
    /// Nombre de nœuds retirés.
    pub removed_nodes: u64,
}

/// Limites appliquées avant chaque lot de conversion.
#[derive(Debug, Clone)]
pub struct OptionsMigration {
    /// Nombre maximal d'équipements dans un lot (défaut 50, maximum 1000).
    pub devices_per_batch: usize,
    /// Pause entre les lots pour réduire la pression sur les écritures nord.
    pub pause_between_batches: Duration,
    /// Durée maximale d'un lot, par défaut une seconde.
    pub batch_max_duration: Duration,
}

impl Default for OptionsMigration {
    /// Rend les limites par défaut du contrat J8.
    fn default() -> Self {
        Self {
            devices_per_batch: 50,
            pause_between_batches: Duration::ZERO,
            batch_max_duration: Duration::from_secs(1),
        }
    }
}

impl OptionsMigration {
    /// Refuse des bornes hors contrat et toute échéance qui déborde avant de commencer un lot.
    pub fn verify(&self) -> Result<(), StorageError> {
        if self.devices_per_batch == 0
            || self.devices_per_batch > 1000
            || self.batch_max_duration.is_zero()
            || self.pause_between_batches > Duration::from_secs(86_400)
        {
            return Err(error(
                "options de migration invalides : lot entre 1 et 1000, durée positive et pause au plus 24 heures",
            ));
        }
        Instant::now()
            .checked_add(self.batch_max_duration)
            .ok_or_else(|| error("échéance du lot de migration hors limites"))?;
        Instant::now()
            .checked_add(self.pause_between_batches)
            .ok_or_else(|| error("échéance de pause de migration hors limites"))?;
        Ok(())
    }
}

/// État durable ou transitoire de la migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationState {
    /// Le contrôle de compatibilité est terminé, aucun lot n'est écrit.
    Prepared,
    /// La migration a commencé et son curseur est persisté.
    InProgress {
        /// Nombre de lots déjà appliqués.
        done_batches: u64,
        /// Nombre total de lots planifiés.
        total_batches: u64,
        /// Nombre d'équipements convertis.
        migrated_devices: u64,
    },
    /// Tous les équipements du périmètre utilisent le nouveau schéma.
    Terminated,
    /// Les équipements déjà migrés ont été reconvertis.
    WasCancelled,
    /// Une interruption a empêché de poursuivre; compteurs durables du dernier lot réussi.
    Interrupted {
        /// Lots convertis et validés avant interruption.
        done_batches: u64,
        /// Nombre total de lots prévus.
        total_batches: u64,
        /// Équipements convertis et validés avant interruption.
        migrated_devices: u64,
    },
    /// Annulation en cours; le curseur désigne les lots inversés durablement.
    CancellationInProgress {
        /// Lots inversés et validés.
        cancelled_batches: u64,
        /// Nombre total de lots à inverser.
        total_batches: u64,
        /// Équipements reconvertis et validés.
        cancelled_devices: u64,
    },
}

/// Contrôle et exécution d'une migration de schéma.
#[derive(Debug)]
pub struct Migration {
    report: CompatibilityReport,
    store: Arc<Store>,
    old: Arc<YangContext>,
    new: Arc<YangContext>,
    plan: PlanMigration,
    ids: Vec<DeviceId>,
    options: OptionsMigration,
    resumption: bool,
}

impl Migration {
    /// Analyse la portée et prépare un rapport sans écrire dans le magasin.
    pub fn prepare(
        store: Arc<Store>,
        old: Arc<YangContext>,
        new: Arc<YangContext>,
        plan: PlanMigration,
    ) -> Result<Self, StorageError> {
        if plan.old != old.fingerprint() || plan.new != new.fingerprint() {
            return Err(error(
                "empreintes de schéma du plan différentes des contextes fournis",
            ));
        }
        for r in &plan.renames {
            if new.node(&r.to.to_string()).is_err() {
                return Err(error(format!(
                    "renommage vers un chemin absent du nouveau schéma : {}",
                    r.to
                )));
            }
        }
        let ids = match &plan.scope {
            MigrationScope::All => store.records()?.into_iter().map(|(id, _)| id).collect(),
            MigrationScope::Devices(ids) => ids.clone(),
        };
        if ids.len() > DEVICE_CAP {
            return Err(error(
                "périmètre de migration supérieur à un million d'équipements",
            ));
        }
        let mut changes = Vec::new();
        let mut problems = Vec::new();
        let mut removals = 0_u64;
        let mut presents = 0_u64;
        let mut cache = CacheSchema::default();
        for id in &ids {
            match store.read_config(id, &old) {
                Ok(Some(c)) => {
                    presents += 1;
                    let (_, count, ps) =
                        convert(&c.tree, &new, &plan.renames, id, &mut cache)?;
                    removals = removals.saturating_add(count);
                    problems.extend(ps);
                }
                Ok(None) => {}
                Err(StorageError::SchemaIncompatible { .. }) => {
                    if store.read_config(id, &new).is_err() {
                        problems.push(MigrationProblem {
                            device: id.clone(),
                            path: path("/")?,
                            kind: ProblemKind::NonConvertibleType,
                        });
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // Les changements de modèle sont présentés à partir des feuilles déclarées dans le schéma source.
        for root in old.roots() {
            let mut stack = vec![root];
            while let Some(n) = stack.pop() {
                if n.kind() == NodeKind::Leaf {
                    let p = path(&n.schema_path())?;
                    if plan.renames.iter().any(|r| r.de == p) {
                        if let Some(r) = plan.renames.iter().find(|r| r.de == p) {
                            changes.push(ModelChange {
                                path: p,
                                kind: ChangeKind::Rename {
                                    to: r.to.clone(),
                                },
                            });
                        }
                    } else if new.node(&p.to_string()).is_ok() {
                        let de = label_type(&old, &p);
                        let to = label_type(&new, &p);
                        if de != to {
                            changes.push(ModelChange {
                                path: p,
                                kind: ChangeKind::ConversionType { de, to },
                            });
                        }
                    } else {
                        changes.push(ModelChange {
                            path: p,
                            kind: ChangeKind::Deletion,
                        });
                    }
                }
                stack.extend(n.children_data());
            }
        }
        let report = CompatibilityReport {
            compatible: problems.is_empty(),
            changes,
            problems,
            affected_devices: presents,
            removed_nodes: removals,
        };
        Ok(Self {
            report,
            store,
            old,
            new,
            plan,
            ids,
            options: OptionsMigration::default(),
            resumption: false,
        })
    }

    /// Rend le rapport calculé par [`Migration::prepare`].
    pub fn report(&self) -> &CompatibilityReport {
        let _ = (&self.old, &self.new, &self.plan);
        &self.report
    }

    /// Lance la migration si le rapport est compatible et persiste son état initial.
    pub fn launch(&self, options: OptionsMigration) -> Result<(), StorageError> {
        options.verify()?;
        if !self.report.compatible {
            return Err(StorageError::MigrationIncompatible {
                problems: self.report.problems.clone(),
            });
        }
        if self.store.read_auxiliary(SPACE, KEY)?.is_some_and(|a| {
            serde_json::from_slice::<Persistence>(&a.bytes)
                .is_ok_and(|p| p.status == "cours" || p.status == "annulation")
        }) && !self.resumption
        {
            return Err(StorageError::MigrationInProgress);
        }
        if self.resumption {
            return Ok(());
        }
        let n = self.ids.len();
        let total = n.div_ceil(options.devices_per_batch) as u64;
        let p = Persistence {
            version: 1,
            old: self.old.fingerprint().to_string(),
            new: self.new.fingerprint().to_string(),
            ids: self.ids.iter().map(ToString::to_string).collect(),
            cursor: 0,
            done_batches: 0,
            total_batches: total,
            migrated_devices: 0,
            status: if n == 0 { "terminee" } else { "cours" }.into(),
            batch_size: options.devices_per_batch,
        };
        if n != 0 {
            persist(&self.store, Vec::new(), &p, None)?;
        }
        Ok(())
    }

    fn changes_device<'a>(
        &'a self,
        id: &DeviceId,
        cache: &mut CacheSchema<'a>,
    ) -> Result<Vec<DeviceChange>, StorageError> {
        let config = self.store.read_config(id, &self.old).or_else(|e| {
            if matches!(e, StorageError::SchemaIncompatible { .. }) {
                self.store.read_config(id, &self.new)
            } else {
                Err(e)
            }
        })?;
        let Some(config) = config else {
            return Ok(Vec::new());
        };
        let tree = if config.fingerprint_schema == self.new.fingerprint() {
            config.tree
        } else {
            convert(
                &config.tree,
                &self.new,
                &self.plan.renames,
                id,
                cache,
            )?
            .0
        };
        let record = self.store.read_record(id)?;
        let empty = DataTree::new(Arc::clone(&self.new));
        Ok(vec![
            DeviceChange::Record {
                device: id.clone(),
                record: None,
            },
            DeviceChange::Record {
                device: id.clone(),
                record,
            },
            DeviceChange::Config {
                device: id.clone(),
                base: None,
                difference: diff(&empty, &tree)?,
            },
        ])
    }

    /// Convertit et valide le prochain lot comme un commit atomique.
    pub fn execute_batch(&self) -> Result<MigrationState, StorageError> {
        if self.ids.is_empty() {
            return Ok(MigrationState::Terminated);
        }
        let mut p = do_load(&self.store)?;
        if p.status == "terminee" {
            return Ok(MigrationState::Terminated);
        }
        if p.status != "cours" {
            return Err(StorageError::MigrationInterrupted);
        }
        let auxiliary = self.store.read_auxiliary(SPACE, KEY)?;
        let Some(auxiliary) = auxiliary else {
            return Err(StorageError::MigrationUnknown);
        };
        let start = p.cursor;
        let end = start.saturating_add(p.batch_size).min(p.ids.len());
        let deadline = Instant::now()
            .checked_add(self.options.batch_max_duration)
            .ok_or_else(|| error("échéance de lot hors limites"))?;
        let mut changes = Vec::new();
        let mut processed = start;
        let mut cache = CacheSchema::default();
        while processed < end && (processed == start || Instant::now() < deadline) {
            let id = DeviceId::new(&p.ids[processed])?;
            changes.extend(self.changes_device(&id, &mut cache)?);
            processed += 1;
        }
        p.cursor = processed;
        p.migrated_devices = p.migrated_devices.saturating_add((processed - start) as u64);
        p.done_batches = p.done_batches.saturating_add(1);
        p.status = if processed == p.ids.len() {
            "terminee"
        } else {
            "cours"
        }
        .into();
        match persist(&self.store, changes, &p, Some(auxiliary.version)) {
            Err(StorageError::BaseObsolete { .. }) => {
                let mut replayed_items = Vec::new();
                let mut cache = CacheSchema::default();
                for texte_id in &p.ids[start..processed] {
                    let id = DeviceId::new(texte_id)?;
                    replayed_items.extend(self.changes_device(&id, &mut cache)?);
                }
                if persist(&self.store, replayed_items, &p, Some(auxiliary.version)).is_err() {
                    return Err(StorageError::MigrationInterrupted);
                }
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        if p.status == "terminee" {
            Ok(MigrationState::Terminated)
        } else {
            Ok(MigrationState::InProgress {
                done_batches: p.done_batches,
                total_batches: p.total_batches,
                migrated_devices: p.migrated_devices,
            })
        }
    }

    /// Rend l'état courant de la migration.
    pub fn state(&self) -> Result<MigrationState, StorageError> {
        if self.ids.is_empty() {
            return Ok(MigrationState::Terminated);
        }
        let p = match do_load(&self.store) {
            Ok(p) => p,
            Err(StorageError::MigrationUnknown) if !self.report.compatible => {
                return Ok(MigrationState::Prepared);
            }
            Err(e) => return Err(e),
        };
        match p.status.as_str() {
            "cours" => Ok(MigrationState::InProgress {
                done_batches: p.done_batches,
                total_batches: p.total_batches,
                migrated_devices: p.migrated_devices,
            }),
            "terminee" => Ok(MigrationState::Terminated),
            "annulee" => Ok(MigrationState::WasCancelled),
            "annulation" => Ok(MigrationState::CancellationInProgress {
                cancelled_batches: p.done_batches,
                total_batches: p.total_batches,
                cancelled_devices: p.migrated_devices,
            }),
            _ => Ok(MigrationState::Prepared),
        }
    }

    /// Recharge l'état durable et prépare la reprise de la migration.
    pub fn resume(
        store: Arc<Store>,
        old: Arc<YangContext>,
        new: Arc<YangContext>,
    ) -> Result<Self, StorageError> {
        let p = do_load(&store)?;
        let ids = p
            .ids
            .iter()
            .map(|s| DeviceId::new(s))
            .collect::<Result<Vec<_>, _>>()?;
        let plan = PlanMigration::new(
            old.fingerprint(),
            new.fingerprint(),
            MigrationScope::Devices(ids.clone()),
            Vec::new(),
        )?;
        let mut migration = Self::prepare(Arc::clone(&store), old, new, plan)?;
        migration.ids = ids;
        migration.options.devices_per_batch = p.batch_size;
        migration.resumption = true;
        Ok(migration)
    }

    /// Reconduit les lots déjà écrits vers l'ancien schéma, lot par lot.
    pub fn cancel(&self) -> Result<(), StorageError> {
        loop {
            let mut p = do_load(&self.store)?;
            if p.status == "annulee" {
                return Ok(());
            }
            if p.status != "cours" && p.status != "terminee" && p.status != "annulation" {
                return Err(StorageError::MigrationInterrupted);
            }
            let auxiliary = self
                .store
                .read_auxiliary(SPACE, KEY)?
                .ok_or(StorageError::MigrationUnknown)?;
            if p.status != "annulation" {
                p.status = "annulation".into();
                p.done_batches = 0;
                p.total_batches = p.cursor.div_ceil(p.batch_size) as u64;
                p.migrated_devices = 0;
            }
            if p.cursor == 0 {
                p.status = "annulee".into();
                persist(&self.store, Vec::new(), &p, Some(auxiliary.version))?;
                return Ok(());
            }

            let start = p.cursor.saturating_sub(p.batch_size);
            let mut changes = Vec::new();
            let mut cache = CacheSchema::default();
            let mut inverse_devices = 0_u64;
            for idtxt in p.ids[start..p.cursor].iter().rev() {
                let id = DeviceId::new(idtxt)?;
                let Some(c) = self.store.read_config(&id, &self.new)? else {
                    continue;
                };
                let (tree, _, problems) =
                    convert(&c.tree, &self.old, &[], &id, &mut cache)?;
                if !problems.is_empty() {
                    return Err(StorageError::MigrationIncompatible { problems });
                }
                let empty = DataTree::new(Arc::clone(&self.old));
                let record = self.store.read_record(&id)?;
                changes.push(DeviceChange::Record {
                    device: id.clone(),
                    record: None,
                });
                changes.push(DeviceChange::Record {
                    device: id.clone(),
                    record,
                });
                changes.push(DeviceChange::Config {
                    device: id,
                    base: None,
                    difference: diff(&empty, &tree)?,
                });
                inverse_devices = inverse_devices.saturating_add(1);
            }
            p.cursor = start;
            p.done_batches = p.done_batches.saturating_add(1);
            p.migrated_devices = p.migrated_devices.saturating_add(inverse_devices);
            if p.cursor == 0 {
                p.status = "annulee".into();
            }
            persist(&self.store, changes, &p, Some(auxiliary.version))?;
            if p.cursor == 0 {
                return Ok(());
            }
        }
    }

    /// Lit une configuration convertie en mémoire dans le schéma cible.
    pub fn read_config_during(
        &self,
        id: &DeviceId,
    ) -> Result<Option<DataTree>, StorageError> {
        if let Some(c) = self.store.read_config(id, &self.new).or_else(|e| {
            if matches!(e, StorageError::SchemaIncompatible { .. }) {
                self.store.read_config(id, &self.old)
            } else {
                Err(e)
            }
        })? {
            if c.fingerprint_schema == self.new.fingerprint() {
                Ok(Some(c.tree))
            } else {
                let mut cache = CacheSchema::default();
                Ok(Some(
                    convert(
                        &c.tree,
                        &self.new,
                        &self.plan.renames,
                        id,
                        &mut cache,
                    )?
                    .0,
                ))
            }
        } else {
            Ok(None)
        }
    }

    /// Rend l'empreinte à utiliser pour écrire la configuration de cet équipement.
    pub fn schema_of(&self, id: &DeviceId) -> Result<SchemaFingerprint, StorageError> {
        if matches!(self.store.read_config(id, &self.new), Ok(Some(_))) {
            Ok(self.new.fingerprint())
        } else {
            Ok(self.old.fingerprint())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OptionsMigration;

    #[test]
    fn options_migration_refused_batch_out_of_limits() {
        let options = OptionsMigration {
            devices_per_batch: 1001,
            ..OptionsMigration::default()
        };
        assert!(options.verify().is_err());
    }
}
