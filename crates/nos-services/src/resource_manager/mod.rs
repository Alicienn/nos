//! Transactional Resource Manager (`id-allocator` and `ipaddress-allocator`) coupled to FASTMAP.
//!
//! Allocations execute synchronously in a single pass during `CycleServices::compute_with_resources`
//! via an in-memory `AllocationOverlay` and persist atomically inside the same `nos-store` commit
//! as device configurations and FASTMAP memory (`rm_id_pool/<pool>` and `rm_ip_pool/<pool>`).

pub mod id_pool;
pub mod ip_pool;
pub mod overlay;
pub mod store;
pub mod xpath;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use thiserror::Error;

use self::id_pool::{IdPool, IdPoolConfig, IdPoolPersisted};
use self::ip_pool::{CidrPrefix, IpPool, IpPoolConfig, IpPoolPersisted};

/// Maximum length in bytes of a resource pool identifier.
pub const POOL_NAME_MAX_LEN: usize = 128;

/// Maximum length in bytes of an allocation key within a pool.
pub const ALLOCATION_KEY_MAX_LEN: usize = 512;

/// Kind of resource pool (`id` or `ip`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PoolKind {
    /// Integer identifier pool (`id-allocator`).
    Id,
    /// IPv4 / IPv6 CIDR prefix pool (`ipaddress-allocator`).
    Ip,
}

impl PoolKind {
    /// Stable YANG / CLI token (`"id"` or `"ip"`).
    pub fn as_str(self) -> &'static str {
        match self {
            PoolKind::Id => "id",
            PoolKind::Ip => "ip",
        }
    }
}

impl fmt::Display for PoolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strategy used by an `id-allocator` pool when choosing the next free value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum AllocationStrategy {
    /// Chooses the lowest available integer in the pool.
    #[default]
    FirstFit,
    /// Advances a persistent cursor across allocations and wraps at the end of the pool.
    RoundRobin,
}

impl AllocationStrategy {
    /// Canonical YANG enumeration string (`"first-fit"` or `"round-robin"`).
    pub fn as_yang_str(self) -> &'static str {
        match self {
            AllocationStrategy::FirstFit => "first-fit",
            AllocationStrategy::RoundRobin => "round-robin",
        }
    }

    /// Parses a YANG enumeration string (`"first-fit"` or `"round-robin"`).
    pub fn from_yang_str(value: &str) -> Option<Self> {
        match value {
            "first-fit" => Some(AllocationStrategy::FirstFit),
            "round-robin" => Some(AllocationStrategy::RoundRobin),
            _ => None,
        }
    }
}

impl fmt::Display for AllocationStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_yang_str())
    }
}

/// Policy applied when a pool configuration update narrows its effective ranges or subnets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ShrinkPolicy {
    /// Rejects any configuration change that leaves existing allocations outside the new bounds.
    #[default]
    Reject,
    /// Marks existing out-of-bounds allocations as [`AllocationStatus::Draining`] until released.
    Drain,
}

impl ShrinkPolicy {
    /// Canonical YANG enumeration string (`"reject"` or `"drain"`).
    pub fn as_yang_str(self) -> &'static str {
        match self {
            ShrinkPolicy::Reject => "reject",
            ShrinkPolicy::Drain => "drain",
        }
    }

    /// Parses a YANG enumeration string (`"reject"` or `"drain"`).
    pub fn from_yang_str(value: &str) -> Option<Self> {
        match value {
            "reject" => Some(ShrinkPolicy::Reject),
            "drain" => Some(ShrinkPolicy::Drain),
            _ => None,
        }
    }
}

impl fmt::Display for ShrinkPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_yang_str())
    }
}

/// Lifecycle status of a single allocation inside a pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum AllocationStatus {
    /// Within the pool's current effective bounds.
    #[default]
    Active,
    /// Outside the pool's current effective bounds under [`ShrinkPolicy::Drain`]; cannot be
    /// re-allocated once released.
    Draining,
}

impl AllocationStatus {
    /// Canonical YANG enumeration string (`"active"` or `"draining"`).
    pub fn as_yang_str(self) -> &'static str {
        match self {
            AllocationStatus::Active => "active",
            AllocationStatus::Draining => "draining",
        }
    }
}

impl fmt::Display for AllocationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_yang_str())
    }
}

/// Errors raised by the transactional resource manager.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ResourceManagerError {
    /// Requested pool does not exist.
    #[error("{kind} pool '{pool}' not found")]
    PoolNotFound {
        /// Pool kind (`id` or `ip`).
        kind: PoolKind,
        /// Pool name.
        pool: String,
    },
    /// Pool identifier violates naming bounds.
    #[error("invalid pool name '{pool}': {reason}")]
    InvalidPoolName {
        /// Faulty pool name.
        pool: String,
        /// Validation failure reason.
        reason: String,
    },
    /// Allocation key violates naming bounds.
    #[error("invalid allocation key '{key}': {reason}")]
    InvalidAllocationKey {
        /// Faulty allocation key.
        key: String,
        /// Validation failure reason.
        reason: String,
    },
    /// Integer range in an ID pool is malformed (`start > end` or empty range list).
    #[error("invalid range {start}..={end} in id pool '{pool}': {reason}")]
    InvalidRange {
        /// Pool name.
        pool: String,
        /// Start bound.
        start: u64,
        /// End bound.
        end: u64,
        /// Explanation.
        reason: String,
    },
    /// CIDR prefix or IP host offset is malformed or mismatches the pool family.
    #[error("invalid IP prefix '{input}' in pool '{pool}': {reason}")]
    InvalidPrefix {
        /// Pool name (or `"<xpath>"` for standalone helpers).
        pool: String,
        /// Raw input text.
        input: String,
        /// Explanation.
        reason: String,
    },
    /// Requested prefix length is invalid (`0` when forbidden or greater than family bit width).
    #[error("invalid prefix length /{requested} for ip pool '{pool}' (maximum /{max_bits})")]
    InvalidPrefixLength {
        /// Pool name.
        pool: String,
        /// Requested prefix length.
        requested: u8,
        /// Address family bit width (`32` or `128`).
        max_bits: u8,
    },
    /// No free identifier or aligned CIDR block remains in the pool.
    #[error("{kind} pool '{pool}' exhausted: {detail}")]
    PoolExhausted {
        /// Pool kind.
        kind: PoolKind,
        /// Pool name.
        pool: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// An allocation key is already owned by another service instance (or manual allocation).
    #[error(
        "allocation key '{key}' in {kind} pool '{pool}' belongs to {existing_owner:?}, cannot be claimed by {requested_owner:?}"
    )]
    OwnerMismatch {
        /// Pool kind.
        kind: PoolKind,
        /// Pool name.
        pool: String,
        /// Allocation key.
        key: String,
        /// Current owner (`None` for manual operator allocation).
        existing_owner: Option<String>,
        /// Caller owner (`None` for manual operator allocation).
        requested_owner: Option<String>,
    },
    /// Explicit requested ID or CIDR prefix lies outside the pool's effective bounds.
    #[error("requested value '{requested}' is outside effective bounds of {kind} pool '{pool}'")]
    RequestedOutOfRange {
        /// Pool kind.
        kind: PoolKind,
        /// Pool name.
        pool: String,
        /// Requested value formatted as text.
        requested: String,
    },
    /// Explicit requested ID or CIDR prefix overlaps an existing allocation held by `key`.
    #[error(
        "requested value '{requested}' in {kind} pool '{pool}' is already allocated to key '{key}'"
    )]
    RequestedAlreadyAllocated {
        /// Pool kind.
        kind: PoolKind,
        /// Pool name.
        pool: String,
        /// Requested value formatted as text.
        requested: String,
        /// Conflicting allocation key.
        key: String,
    },
    /// Named allocation key does not exist in the pool.
    #[error("allocation key '{key}' not found in {kind} pool '{pool}'")]
    AllocationNotFound {
        /// Pool kind.
        kind: PoolKind,
        /// Pool name.
        pool: String,
        /// Allocation key.
        key: String,
    },
    /// Attempted manual operator release of an allocation still owned by an active FASTMAP service.
    #[error(
        "allocation '{key}' in {kind} pool '{pool}' is owned by service '{owner}' and cannot be released manually"
    )]
    AllocationOwnedByService {
        /// Pool kind.
        kind: PoolKind,
        /// Pool name.
        pool: String,
        /// Allocation key.
        key: String,
        /// Owning FASTMAP service instance path.
        owner: String,
    },
    /// Attempted deletion of a pool that still holds active or draining allocations.
    #[error(
        "cannot delete {kind} pool '{pool}' with {count} active allocation(s) (owners: {})",
        format_owners(.owners)
    )]
    PoolNotEmptyOnDelete {
        /// Pool kind.
        kind: PoolKind,
        /// Pool name.
        pool: String,
        /// Number of remaining allocations.
        count: usize,
        /// Sorted list of distinct owner labels (`"<manual>"` for unowned allocations).
        owners: Vec<String>,
    },
    /// Pool shrink rejected under [`ShrinkPolicy::Reject`] because existing allocations fall out of bounds.
    #[error(
        "cannot shrink {kind} pool '{pool}' (policy reject): keys [{}] owned by [{}] would fall outside bounds",
        .out_of_range_keys.join(", "),
        format_owners(.owners)
    )]
    PoolShrinkRejected {
        /// Pool kind.
        kind: PoolKind,
        /// Pool name.
        pool: String,
        /// Sorted allocation keys outside the new effective bounds.
        out_of_range_keys: Vec<String>,
        /// Sorted distinct owner labels (`"<manual>"` for unowned allocations).
        owners: Vec<String>,
    },
    /// Persisted `NOSR` annex bytes are truncated, malformed, or carry an unsupported version.
    #[error("corrupted resource pool annex '{key}': {reason}")]
    CorruptedAnnex {
        /// Annex key.
        key: String,
        /// Explanation.
        reason: String,
    },
    /// Resource manager is not attached to the current transaction or read-only context.
    #[error("resource manager unavailable: {reason}")]
    Unavailable {
        /// Explanation.
        reason: String,
    },
}

fn format_owners(owners: &[String]) -> String {
    if owners.is_empty() {
        "none".to_owned()
    } else {
        owners.join(", ")
    }
}

/// Validates a pool identifier (`1..=POOL_NAME_MAX_LEN` ASCII bytes in `[A-Za-z0-9_.:-]`, starting
/// with an ASCII alphanumeric or `'_'`).
pub fn validate_pool_name(pool: &str) -> Result<(), ResourceManagerError> {
    if pool.is_empty() || pool.len() > POOL_NAME_MAX_LEN {
        return Err(ResourceManagerError::InvalidPoolName {
            pool: pool.to_owned(),
            reason: format!("expected 1..={POOL_NAME_MAX_LEN} bytes"),
        });
    }
    let mut bytes = pool.bytes();
    let first = bytes.next().unwrap_or(b'\0');
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return Err(ResourceManagerError::InvalidPoolName {
            pool: pool.to_owned(),
            reason: "must start with an ASCII letter, digit, or '_'".to_owned(),
        });
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')) {
        return Err(ResourceManagerError::InvalidPoolName {
            pool: pool.to_owned(),
            reason: "only ASCII [A-Za-z0-9_.:-] characters are allowed".to_owned(),
        });
    }
    Ok(())
}

/// Validates an allocation key (`1..=ALLOCATION_KEY_MAX_LEN` UTF-8 bytes without control characters).
pub fn validate_allocation_key(key: &str) -> Result<(), ResourceManagerError> {
    if key.is_empty() || key.len() > ALLOCATION_KEY_MAX_LEN {
        return Err(ResourceManagerError::InvalidAllocationKey {
            key: key.to_owned(),
            reason: format!("expected 1..={ALLOCATION_KEY_MAX_LEN} UTF-8 bytes"),
        });
    }
    if key.chars().any(char::is_control) {
        return Err(ResourceManagerError::InvalidAllocationKey {
            key: key.to_owned(),
            reason: "control characters are forbidden".to_owned(),
        });
    }
    Ok(())
}

/// Tuple `(dirty_id_pools, removed_id_pools, dirty_ip_pools, removed_ip_pools)` returned when
/// applying updated declarative pool configurations.
pub type PoolConfigDiff = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
);

/// Complete deterministic snapshot of all configured ID and IP pools and their allocations.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResourceManagerState {
    id_pools: BTreeMap<String, IdPool>,
    ip_pools: BTreeMap<String, IpPool>,
}

impl ResourceManagerState {
    /// Creates an empty resource manager state with no configured pools.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a validated [`ResourceManagerState`] from declarative pool configurations and
    /// optional persisted `NOSR` allocation states.
    pub fn from_configs_and_persisted(
        id_configs: Vec<IdPoolConfig>,
        ip_configs: Vec<IpPoolConfig>,
        mut id_persisted: BTreeMap<String, IdPoolPersisted>,
        mut ip_persisted: BTreeMap<String, IpPoolPersisted>,
    ) -> Result<Self, ResourceManagerError> {
        let mut id_pools = BTreeMap::new();
        for cfg in id_configs {
            let name = cfg.name.clone();
            let persisted = id_persisted.remove(&name).unwrap_or_default();
            let pool = IdPool::from_config_and_state(cfg, persisted)?;
            id_pools.insert(name, pool);
        }
        let mut ip_pools = BTreeMap::new();
        for cfg in ip_configs {
            let name = cfg.name.clone();
            let persisted = ip_persisted.remove(&name).unwrap_or_default();
            let pool = IpPool::from_config_and_state(cfg, persisted)?;
            ip_pools.insert(name, pool);
        }
        Ok(Self { id_pools, ip_pools })
    }

    /// Applies a new set of declarative pool configurations, enforcing non-empty deletion checks
    /// and [`ShrinkPolicy`] rules on every modified pool.
    ///
    /// Returns `(dirty_id_pools, removed_id_pools, dirty_ip_pools, removed_ip_pools)`
    /// for pools whose persisted allocation state changed (e.g. transitions to/from `Draining` or
    /// empty pool deletions).
    pub fn apply_configs(
        &mut self,
        id_configs: Vec<IdPoolConfig>,
        ip_configs: Vec<IpPoolConfig>,
    ) -> Result<PoolConfigDiff, ResourceManagerError> {
        let mut wanted_id = BTreeMap::new();
        for cfg in id_configs {
            validate_pool_name(&cfg.name)?;
            wanted_id.insert(cfg.name.clone(), cfg);
        }
        let mut wanted_ip = BTreeMap::new();
        for cfg in ip_configs {
            validate_pool_name(&cfg.name)?;
            wanted_ip.insert(cfg.name.clone(), cfg);
        }

        // Validate deletions first without mutating `self` on failure.
        for (existing_name, pool) in &self.id_pools {
            if !wanted_id.contains_key(existing_name) && !pool.allocations().is_empty() {
                return Err(ResourceManagerError::PoolNotEmptyOnDelete {
                    kind: PoolKind::Id,
                    pool: existing_name.clone(),
                    count: pool.allocations().len(),
                    owners: pool.distinct_owners(),
                });
            }
        }
        for (existing_name, pool) in &self.ip_pools {
            if !wanted_ip.contains_key(existing_name) && !pool.allocations().is_empty() {
                return Err(ResourceManagerError::PoolNotEmptyOnDelete {
                    kind: PoolKind::Ip,
                    pool: existing_name.clone(),
                    count: pool.allocations().len(),
                    owners: pool.distinct_owners(),
                });
            }
        }

        // Stage updated pools so a failure halfway leaves `self` untouched.
        let mut next_id_pools = BTreeMap::new();
        let mut dirty_id = BTreeSet::new();
        let mut removed_id = BTreeSet::new();
        for (name, old_pool) in &self.id_pools {
            if !wanted_id.contains_key(name) {
                removed_id.insert(name.clone());
            } else {
                let _ = old_pool;
            }
        }
        for (name, cfg) in wanted_id {
            if let Some(existing) = self.id_pools.get(&name) {
                let before = existing.to_persisted();
                let mut updated = existing.clone();
                updated.reconfigure(cfg)?;
                if updated.to_persisted() != before {
                    dirty_id.insert(name.clone());
                }
                next_id_pools.insert(name, updated);
            } else {
                let created = IdPool::new(cfg)?;
                next_id_pools.insert(name, created);
            }
        }

        let mut next_ip_pools = BTreeMap::new();
        let mut dirty_ip = BTreeSet::new();
        let mut removed_ip = BTreeSet::new();
        for name in self.ip_pools.keys() {
            if !wanted_ip.contains_key(name) {
                removed_ip.insert(name.clone());
            }
        }
        for (name, cfg) in wanted_ip {
            if let Some(existing) = self.ip_pools.get(&name) {
                let before = existing.to_persisted();
                let mut updated = existing.clone();
                updated.reconfigure(cfg)?;
                if updated.to_persisted() != before {
                    dirty_ip.insert(name.clone());
                }
                next_ip_pools.insert(name, updated);
            } else {
                let created = IpPool::new(cfg)?;
                next_ip_pools.insert(name, created);
            }
        }

        self.id_pools = next_id_pools;
        self.ip_pools = next_ip_pools;
        Ok((dirty_id, removed_id, dirty_ip, removed_ip))
    }

    /// Configured ID pools indexed by name.
    pub fn id_pools(&self) -> &BTreeMap<String, IdPool> {
        &self.id_pools
    }

    /// Configured IP pools indexed by name.
    pub fn ip_pools(&self) -> &BTreeMap<String, IpPool> {
        &self.ip_pools
    }

    /// Borrows an ID pool by name.
    pub fn id_pool(&self, name: &str) -> Option<&IdPool> {
        self.id_pools.get(name)
    }

    /// Mutably borrows an ID pool by name.
    pub fn id_pool_mut(&mut self, name: &str) -> Option<&mut IdPool> {
        self.id_pools.get_mut(name)
    }

    /// Borrows an IP pool by name.
    pub fn ip_pool(&self, name: &str) -> Option<&IpPool> {
        self.ip_pools.get(name)
    }

    /// Mutably borrows an IP pool by name.
    pub fn ip_pool_mut(&mut self, name: &str) -> Option<&mut IpPool> {
        self.ip_pools.get_mut(name)
    }

    /// Inserts or replaces an ID pool directly.
    pub fn insert_id_pool(&mut self, pool: IdPool) {
        self.id_pools.insert(pool.config().name.clone(), pool);
    }

    /// Inserts or replaces an IP pool directly.
    pub fn insert_ip_pool(&mut self, pool: IpPool) {
        self.ip_pools.insert(pool.config().name.clone(), pool);
    }

    /// Allocates (or returns idempotently) an integer from `pool`.
    pub fn allocate_id(
        &mut self,
        pool: &str,
        key: &str,
        owner: Option<&str>,
        requested: Option<u64>,
    ) -> Result<u64, ResourceManagerError> {
        let id_pool =
            self.id_pools
                .get_mut(pool)
                .ok_or_else(|| ResourceManagerError::PoolNotFound {
                    kind: PoolKind::Id,
                    pool: pool.to_owned(),
                })?;
        id_pool.allocate(key, owner, requested)
    }

    /// Reads an existing ID allocation from `pool`, returning `Ok(None)` if `key` is unallocated.
    pub fn read_id(&self, pool: &str, key: &str) -> Result<Option<u64>, ResourceManagerError> {
        validate_allocation_key(key)?;
        let id_pool =
            self.id_pools
                .get(pool)
                .ok_or_else(|| ResourceManagerError::PoolNotFound {
                    kind: PoolKind::Id,
                    pool: pool.to_owned(),
                })?;
        Ok(id_pool.read(key))
    }

    /// Allocates (or returns idempotently) a CIDR prefix of length `prefix_len` from `pool`.
    pub fn allocate_ip(
        &mut self,
        pool: &str,
        key: &str,
        owner: Option<&str>,
        prefix_len: u8,
        requested: Option<&str>,
    ) -> Result<CidrPrefix, ResourceManagerError> {
        let ip_pool =
            self.ip_pools
                .get_mut(pool)
                .ok_or_else(|| ResourceManagerError::PoolNotFound {
                    kind: PoolKind::Ip,
                    pool: pool.to_owned(),
                })?;
        ip_pool.allocate(key, owner, prefix_len, requested)
    }

    /// Reads an existing IP CIDR allocation from `pool`, returning `Ok(None)` if `key` is unallocated.
    pub fn read_ip(
        &self,
        pool: &str,
        key: &str,
    ) -> Result<Option<CidrPrefix>, ResourceManagerError> {
        validate_allocation_key(key)?;
        let ip_pool =
            self.ip_pools
                .get(pool)
                .ok_or_else(|| ResourceManagerError::PoolNotFound {
                    kind: PoolKind::Ip,
                    pool: pool.to_owned(),
                })?;
        Ok(ip_pool.read(key))
    }
}
