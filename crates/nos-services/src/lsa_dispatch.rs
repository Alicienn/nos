//! Top-node CFS service dispatching across lower RFS nodes for Layered Service Architecture (LSA).
//!
//! Contract: `WP1001` §4. Implementation: `WP1013`. Tests: `WP1012T` (`tests/lsa_dispatch.rs`).
//!
//! [`LsaDispatcher`] groups a top service's target devices by lower node using [`LowerNodeMap`],
//! binds `LOWER_NODE`, `LOWER_DEVICES`, and `LOWER_INSTANCE_KEY` template variables, and evaluates
//! the existing `nos-services` template engine under `/devices/device[name=LOWER_NODE]/config`
//! against each lower node's imported YANG service models.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_devices::lsa::{LowerNodeId, LowerNodeMap, LsaError};
use nos_store::moteur::IdEquipement;
use nos_txn::plan::CibleModification;
use thiserror::Error;

use crate::cycle::{EntreeCycle, PlanService};
use crate::erreurs::{ErreurService, ErreurTemplate};
use crate::memoire::{EtatEquipements, IdInstance};
use crate::previsualisation::FormatPrevisualisation;
use crate::servicepoint::RegistreServicePoint;
use crate::template::Template;
use crate::template::evaluation::{Effets, FournisseurSchemas};

/// Template variable bound to the target lower node identifier.
pub const VAR_LOWER_NODE: &str = "LOWER_NODE";

/// Template variable bound to the comma-separated original device names on that lower node.
pub const VAR_LOWER_DEVICES: &str = "LOWER_DEVICES";

/// Template variable bound to the deterministic lower service instance key derived from the top key.
pub const VAR_LOWER_INSTANCE_KEY: &str = "LOWER_INSTANCE_KEY";

/// Rendered template effects and metadata for a single lower node.
#[derive(Clone, PartialEq, Eq)]
pub struct LowerNodeEffects {
    /// Target lower node identifier.
    pub lower_node: LowerNodeId,
    /// Original device identifiers placed on this lower node, in order of first appearance.
    pub target_devices: Vec<IdEquipement>,
    /// Deterministic instance key derived from the top service instance key.
    pub lower_instance_key: String,
    /// Effects produced by evaluating the service template under this lower node's schema.
    pub effects: Effets,
}

impl fmt::Debug for LowerNodeEffects {
    /// Shows lower node, device count, and effect count without leaking config values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LowerNodeEffects")
            .field("lower_node", &self.lower_node)
            .field("target_devices", &self.target_devices.len())
            .field("lower_instance_key", &self.lower_instance_key)
            .field("effects", &self.effects)
            .finish()
    }
}

/// Complete deterministic dispatch output for one top-node service instance.
#[derive(Clone, PartialEq, Eq)]
pub struct DispatchReport {
    /// Originating top CFS service instance identifier.
    pub top_instance: IdInstance,
    /// Per-lower-node effects in deterministic placement order.
    pub per_node: Vec<LowerNodeEffects>,
}

impl DispatchReport {
    /// Returns `true` if no lower node received any effect.
    pub fn is_empty(&self) -> bool {
        self.per_node.iter().all(|n| n.effects.est_vide())
    }

    /// Merges all per-lower-node effects into a single [`Effets`] value in deterministic order.
    pub fn into_combined_effects(self) -> Effets {
        unimplemented!("WP1013")
    }
}

impl fmt::Debug for DispatchReport {
    /// Shows top instance and lower node count without leaking config values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchReport")
            .field("top_instance", &self.top_instance)
            .field("lower_nodes", &self.per_node.len())
            .finish()
    }
}

/// Inputs required to evaluate a top CFS service template across lower nodes.
pub struct DispatchRequest<'a> {
    /// Top service instance path identifier.
    pub top_instance: &'a IdInstance,
    /// Target network device identifiers requested by the top service.
    pub target_devices: &'a [IdEquipement],
    /// Service template targeting `/devices/device[name={$LOWER_NODE}]/config/...`.
    pub template: &'a Template,
    /// Top datastore view containing the service instance data.
    pub data: &'a ArbreDonnees,
    /// Schema provider supplying the imported lower-node YANG contexts keyed by lower node name.
    pub schemas: Arc<dyn FournisseurSchemas>,
    /// Existing lower-node configurations before the service operation, when available.
    pub configs: Option<&'a EtatEquipements>,
    /// Additional template variables supplied by the caller.
    pub extra_variables: BTreeMap<String, String>,
}

/// Dispatches top-node CFS services onto lower RFS nodes via [`LowerNodeMap`] and `nos-services`.
///
/// ```no_run
/// use nos_devices::lsa::LowerNodeMap;
/// use nos_services::lsa_dispatch::LsaDispatcher;
///
/// let dispatcher = LsaDispatcher::new(LowerNodeMap::default());
/// assert!(dispatcher.map().nodes().is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct LsaDispatcher {
    map: LowerNodeMap,
}

impl LsaDispatcher {
    /// Creates an [`LsaDispatcher`] backed by `map`.
    pub fn new(map: LowerNodeMap) -> Self {
        Self { map }
    }

    /// Returns a reference to the placement map.
    pub fn map(&self) -> &LowerNodeMap {
        &self.map
    }

    /// Deterministically derives the lower service instance key from `top_instance` and
    /// `lower_node` (`NSO-SERVICE-FASTMAP-03`).
    ///
    /// Identical inputs always yield the exact same key across recalculations and processes.
    pub fn derive_lower_instance_key(
        _top_instance: &IdInstance,
        _lower_node: &LowerNodeId,
    ) -> String {
        unimplemented!("WP1013")
    }

    /// Evaluates `request` across every lower node hosting at least one device in
    /// `request.target_devices`.
    ///
    /// Placement is checked atomically before any template evaluation: if any target device has
    /// no lower node or matches multiple lower nodes, fails with [`LsaDispatchError::Placement`]
    /// and produces zero effects.
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`], [`LsaDispatchError::Template`], or
    /// [`LsaDispatchError::Service`].
    pub fn dispatch(
        &self,
        _request: &DispatchRequest<'_>,
    ) -> Result<DispatchReport, LsaDispatchError> {
        unimplemented!("WP1013")
    }

    /// Plans a full FASTMAP service cycle (`Create`, `Modify`, `Delete`) for top instances
    /// targeting lower nodes, reusing [`crate::cycle::CycleServices`] and
    /// [`crate::memoire::MemoireService`].
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`] or [`LsaDispatchError::Service`].
    pub fn plan_cycle(
        &self,
        _registry: &RegistreServicePoint,
        _entry: &EntreeCycle<'_>,
        _targets_by_instance: &BTreeMap<IdInstance, Vec<IdEquipement>>,
    ) -> Result<PlanService, LsaDispatchError> {
        unimplemented!("WP1013")
    }

    /// Converts a [`PlanService`] into per-lower-node [`CibleModification`] targets suitable for
    /// `LsaQueue` or synchronous J2 transactions.
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`] or [`LsaDispatchError::Service`].
    pub fn to_lower_modifications(
        &self,
        _plan: &PlanService,
    ) -> Result<BTreeMap<LowerNodeId, CibleModification>, LsaDispatchError> {
        unimplemented!("WP1013")
    }

    /// Produces a dry-run preview grouped by [`LowerNodeId`] without modifying configs or store.
    ///
    /// # Errors
    ///
    /// Returns [`LsaDispatchError::Placement`] or [`LsaDispatchError::Service`].
    pub fn preview_by_lower_node(
        &self,
        _plan: &PlanService,
        _schemas: &dyn FournisseurSchemas,
        _format: FormatPrevisualisation,
    ) -> Result<BTreeMap<LowerNodeId, String>, LsaDispatchError> {
        unimplemented!("WP1013")
    }
}

/// Typed errors for top-to-lower service dispatching.
#[derive(Debug, Error)]
pub enum LsaDispatchError {
    /// Device placement failed (`NoLowerNode` or `AmbiguousPlacement`); no effects were emitted.
    #[error("LSA placement failed: {0}")]
    Placement(#[from] LsaError),

    /// Template evaluation or lower-model schema validation failed.
    #[error("LSA template evaluation failed: {0}")]
    Template(#[from] ErreurTemplate),

    /// Service lifecycle or FASTMAP memory error.
    #[error("LSA service cycle error: {0}")]
    Service(#[from] ErreurService),
}
