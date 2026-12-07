//! In-memory transactional `AllocationOverlay` for 1-pass FASTMAP evaluation and dry-run previews.
//!
//! `AllocationOverlay` wraps a baseline [`ResourceManagerState`] snapshot:
//! - during `commit dry-run` or `?dry-run`, all allocations, sweeps, and releases occur in memory
//!   and the overlay is dropped without touching `nos-store`;
//! - during an actual commit, [`AllocationOverlay::dirty_annexes`] produces the exact `NOSR`
//!   writes and removals merged into `CycleServices::apply_with_annexes`, while
//!   [`AllocationOverlay::record_freshness`] populates [`ServiceFreshness`] with every pool annex
//!   key read or mutated during `compute_with_resources`.

use std::collections::{BTreeMap, BTreeSet};

use nos_store::engine::CommitNumber;

use crate::memory::{AnnexesService, IdInstance, MemoryAnnex, ServiceFreshness};

use super::id_pool::{IdPool, IdPoolPersisted};
use super::ip_pool::{CidrPrefix, IpPool, IpPoolPersisted};
use super::store::{
    encode_id_pool_state, encode_ip_pool_state, id_pool_annex_key, ip_pool_annex_key,
};
use super::{ResourceManagerError, ResourceManagerState, validate_pool_name};

/// Transactional in-memory overlay tracking per-instance FASTMAP passes, dirty pool annexes,
/// and optimistic concurrency versions (`CommitNumber`).
#[derive(Debug, Clone)]
pub struct AllocationOverlay {
    baseline: ResourceManagerState,
    working: ResourceManagerState,
    pool_versions: BTreeMap<String, Option<CommitNumber>>,
    accessed_annex_keys: BTreeSet<String>,
    active_pass_owner: Option<String>,
    visited_id_keys: BTreeMap<String, BTreeSet<String>>,
    visited_ip_keys: BTreeMap<String, BTreeSet<String>>,
    last_xpath_error: Option<ResourceManagerError>,
}

impl AllocationOverlay {
    /// Creates a new transactional overlay from an immutable baseline [`ResourceManagerState`].
    pub fn new(state: ResourceManagerState) -> Self {
        Self {
            baseline: state.clone(),
            working: state,
            pool_versions: BTreeMap::new(),
            accessed_annex_keys: BTreeSet::new(),
            active_pass_owner: None,
            visited_id_keys: BTreeMap::new(),
            visited_ip_keys: BTreeMap::new(),
            last_xpath_error: None,
        }
    }

    /// Attaches the store [`CommitNumber`] observed for each pool annex key (`None` when the annex
    /// was absent from `nos-store` at snapshot time), enabling optimistic conflict detection.
    pub fn with_pool_versions(mut self, versions: BTreeMap<String, Option<CommitNumber>>) -> Self {
        self.pool_versions = versions;
        self
    }

    /// Current working [`ResourceManagerState`] reflecting all uncommitted allocations and releases.
    pub fn state(&self) -> &ResourceManagerState {
        &self.working
    }

    /// Mutable access to the working [`ResourceManagerState`] (e.g. for administrative RPCs or
    /// declarative pool reconfiguration).
    pub fn state_mut(&mut self) -> &mut ResourceManagerState {
        &mut self.working
    }

    /// Consumes the overlay and returns the final working [`ResourceManagerState`].
    pub fn into_state(self) -> ResourceManagerState {
        self.working
    }

    /// Marks an explicit annex key as accessed for [`ServiceFreshness`] tracking.
    pub fn mark_annex_accessed(&mut self, annex_key: String) {
        self.accessed_annex_keys.insert(annex_key);
    }

    /// Begins a single-pass FASTMAP evaluation for `instance` (`Create` or `Modify`).
    ///
    /// Any allocation already owned by `instance` that is not re-requested before
    /// [`AllocationOverlay::finish_instance_pass`] will be automatically released.
    pub fn begin_instance_pass(&mut self, instance: &IdInstance) {
        let owner = instance.text().to_owned();
        for (pool_name, pool) in self.working.id_pools() {
            if pool
                .allocations()
                .values()
                .any(|a| a.owner.as_deref() == Some(owner.as_str()))
            {
                self.accessed_annex_keys
                    .insert(id_pool_annex_key(pool_name));
            }
        }
        for (pool_name, pool) in self.working.ip_pools() {
            if pool
                .allocations()
                .values()
                .any(|a| a.owner.as_deref() == Some(owner.as_str()))
            {
                self.accessed_annex_keys
                    .insert(ip_pool_annex_key(pool_name));
            }
        }
        self.active_pass_owner = Some(owner);
        self.visited_id_keys.clear();
        self.visited_ip_keys.clear();
        self.last_xpath_error = None;
    }

    /// Completes the FASTMAP evaluation pass for `instance`, sweeping any unrenewed allocations
    /// owned by `instance` across all ID and IP pools.
    pub fn finish_instance_pass(&mut self, instance: &IdInstance) {
        let owner = instance.text();
        let visited_id = std::mem::take(&mut self.visited_id_keys);
        let visited_ip = std::mem::take(&mut self.visited_ip_keys);
        let empty = BTreeSet::new();

        let id_names: Vec<String> = self.working.id_pools().keys().cloned().collect();
        for pool_name in id_names {
            let keep = visited_id.get(&pool_name).unwrap_or(&empty);
            if let Some(pool) = self.working.id_pool_mut(&pool_name) {
                let released = pool.release_unvisited_for_owner(owner, keep);
                if !released.is_empty() {
                    self.accessed_annex_keys
                        .insert(id_pool_annex_key(&pool_name));
                }
            }
        }

        let ip_names: Vec<String> = self.working.ip_pools().keys().cloned().collect();
        for pool_name in ip_names {
            let keep = visited_ip.get(&pool_name).unwrap_or(&empty);
            if let Some(pool) = self.working.ip_pool_mut(&pool_name) {
                let released = pool.release_unvisited_for_owner(owner, keep);
                if !released.is_empty() {
                    self.accessed_annex_keys
                        .insert(ip_pool_annex_key(&pool_name));
                }
            }
        }

        self.active_pass_owner = None;
    }

    /// Releases every ID and IP allocation owned by `instance` (invoked on FASTMAP `Delete`).
    pub fn release_all_for_owner(&mut self, instance: &IdInstance) {
        let owner = instance.text();
        let id_names: Vec<String> = self.working.id_pools().keys().cloned().collect();
        for pool_name in id_names {
            if let Some(pool) = self.working.id_pool_mut(&pool_name) {
                let has_any = pool
                    .allocations()
                    .values()
                    .any(|a| a.owner.as_deref() == Some(owner));
                if has_any {
                    self.accessed_annex_keys
                        .insert(id_pool_annex_key(&pool_name));
                    pool.release_all_for_owner(owner);
                }
            }
        }

        let ip_names: Vec<String> = self.working.ip_pools().keys().cloned().collect();
        for pool_name in ip_names {
            if let Some(pool) = self.working.ip_pool_mut(&pool_name) {
                let has_any = pool
                    .allocations()
                    .values()
                    .any(|a| a.owner.as_deref() == Some(owner));
                if has_any {
                    self.accessed_annex_keys
                        .insert(ip_pool_annex_key(&pool_name));
                    pool.release_all_for_owner(owner);
                }
            }
        }
    }

    /// Allocates (or returns idempotently) an integer from `pool`, marking the key visited when
    /// executing inside [`AllocationOverlay::begin_instance_pass`].
    pub fn allocate_id(
        &mut self,
        owner: Option<&IdInstance>,
        pool: &str,
        key: &str,
        requested: Option<u64>,
    ) -> Result<u64, ResourceManagerError> {
        if validate_pool_name(pool).is_ok() {
            self.accessed_annex_keys.insert(id_pool_annex_key(pool));
        }
        let effective_owner: Option<String> = self
            .active_pass_owner
            .clone()
            .or_else(|| owner.map(|i| i.text().to_owned()));
        let value = self
            .working
            .allocate_id(pool, key, effective_owner.as_deref(), requested)?;
        if self.active_pass_owner.is_some() && self.active_pass_owner == effective_owner {
            self.visited_id_keys
                .entry(pool.to_owned())
                .or_default()
                .insert(key.to_owned());
        }
        Ok(value)
    }

    /// Reads an existing integer allocation from `pool` without creating one.
    pub fn read_id(&mut self, pool: &str, key: &str) -> Result<Option<u64>, ResourceManagerError> {
        if validate_pool_name(pool).is_ok() {
            self.accessed_annex_keys.insert(id_pool_annex_key(pool));
        }
        self.working.read_id(pool, key)
    }

    /// Allocates (or returns idempotently) a CIDR prefix of length `prefix_len` from `pool`,
    /// marking the key visited when executing inside [`AllocationOverlay::begin_instance_pass`].
    pub fn allocate_ip(
        &mut self,
        owner: Option<&IdInstance>,
        pool: &str,
        key: &str,
        prefix_len: u8,
        requested: Option<&str>,
    ) -> Result<CidrPrefix, ResourceManagerError> {
        if validate_pool_name(pool).is_ok() {
            self.accessed_annex_keys.insert(ip_pool_annex_key(pool));
        }
        let effective_owner: Option<String> = self
            .active_pass_owner
            .clone()
            .or_else(|| owner.map(|i| i.text().to_owned()));
        let prefix = self.working.allocate_ip(
            pool,
            key,
            effective_owner.as_deref(),
            prefix_len,
            requested,
        )?;
        if self.active_pass_owner.is_some() && self.active_pass_owner == effective_owner {
            self.visited_ip_keys
                .entry(pool.to_owned())
                .or_default()
                .insert(key.to_owned());
        }
        Ok(prefix)
    }

    /// Reads an existing CIDR allocation from `pool` without creating one.
    pub fn read_ip(
        &mut self,
        pool: &str,
        key: &str,
    ) -> Result<Option<CidrPrefix>, ResourceManagerError> {
        if validate_pool_name(pool).is_ok() {
            self.accessed_annex_keys.insert(ip_pool_annex_key(pool));
        }
        self.working.read_ip(pool, key)
    }

    /// Computes the minimal [`AnnexesService`] diff (`writes` and `removals`) between `working`
    /// and `baseline` in deterministic key order.
    pub fn dirty_annexes(&self) -> Result<AnnexesService, ResourceManagerError> {
        let mut writes = Vec::new();
        let mut removals = BTreeSet::new();

        for name in self.baseline.id_pools().keys() {
            if self.working.id_pool(name).is_none() {
                let key = id_pool_annex_key(name);
                let had_persisted = self
                    .baseline
                    .id_pool(name)
                    .is_some_and(|p| p.to_persisted() != IdPoolPersisted::default())
                    || self.pool_versions.get(&key).copied().flatten().is_some();
                if had_persisted {
                    removals.insert(key);
                }
            }
        }
        for (name, pool) in self.working.id_pools() {
            let current = pool.to_persisted();
            let prior = self.baseline.id_pool(name).map(IdPool::to_persisted);
            if prior.as_ref() != Some(&current) {
                let key = id_pool_annex_key(name);
                if current == IdPoolPersisted::default() {
                    let had_annex = prior
                        .as_ref()
                        .is_some_and(|p| *p != IdPoolPersisted::default())
                        || self.pool_versions.get(&key).copied().flatten().is_some();
                    if had_annex {
                        removals.insert(key);
                    }
                } else {
                    let bytes = encode_id_pool_state(name, &current)?;
                    writes.push(MemoryAnnex { key, bytes });
                }
            }
        }

        for name in self.baseline.ip_pools().keys() {
            if self.working.ip_pool(name).is_none() {
                let key = ip_pool_annex_key(name);
                let had_persisted = self
                    .baseline
                    .ip_pool(name)
                    .is_some_and(|p| p.to_persisted() != IpPoolPersisted::default())
                    || self.pool_versions.get(&key).copied().flatten().is_some();
                if had_persisted {
                    removals.insert(key);
                }
            }
        }
        for (name, pool) in self.working.ip_pools() {
            let current = pool.to_persisted();
            let prior = self.baseline.ip_pool(name).map(IpPool::to_persisted);
            if prior.as_ref() != Some(&current) {
                let key = ip_pool_annex_key(name);
                if current == IpPoolPersisted::default() {
                    let had_annex = prior
                        .as_ref()
                        .is_some_and(|p| *p != IpPoolPersisted::default())
                        || self.pool_versions.get(&key).copied().flatten().is_some();
                    if had_annex {
                        removals.insert(key);
                    }
                } else {
                    let bytes = encode_ip_pool_state(name, &current)?;
                    writes.push(MemoryAnnex { key, bytes });
                }
            }
        }

        writes.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(AnnexesService {
            writes,
            removals: removals.into_iter().collect(),
        })
    }

    /// Sorted set of `rm_*_pool/*` annex keys read or modified during this overlay's lifetime.
    pub fn accessed_annex_keys(&self) -> &BTreeSet<String> {
        &self.accessed_annex_keys
    }

    /// Merges the snapshot [`CommitNumber`] of every accessed pool annex into `freshness` so
    /// concurrent allocations on the same pool fail atomically with `ServiceConflict`.
    pub fn record_freshness(&self, freshness: &mut ServiceFreshness) {
        for key in &self.accessed_annex_keys {
            let version = self.pool_versions.get(key).copied().flatten();
            freshness.annexes.entry(key.clone()).or_insert(version);
        }
    }

    pub(crate) fn set_last_xpath_error(&mut self, err: ResourceManagerError) {
        self.last_xpath_error = Some(err);
    }

    pub(crate) fn take_last_xpath_error(&mut self) -> Option<ResourceManagerError> {
        self.last_xpath_error.take()
    }
}
