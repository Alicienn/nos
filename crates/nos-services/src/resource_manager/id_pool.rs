//! Pure `id-allocator` engine over canonical sorted disjoint `u64` interval lists.
//!
//! Memory and runtime scale with the number of active ranges and allocations rather than the span
//! of the integer range (`0..=u64::MAX` supported without overflow or bitmap allocation).

use std::collections::{BTreeMap, BTreeSet};

use super::{
    AllocationStatus, AllocationStrategy, PoolKind, ResourceManagerError, ShrinkPolicy,
    validate_allocation_key, validate_pool_name,
};

/// Safe integer percentage `((used * 100) / total)` clamped to `0..=100` without `u128` overflow.
pub(crate) fn percent_u128(used: u128, total: u128) -> u8 {
    if total == 0 || used == 0 {
        return 0;
    }
    if used >= total {
        return 100;
    }
    let max_safe = u128::MAX / 100;
    let (u, t) = if total > max_safe {
        let shift = (total.leading_zeros()).abs_diff(max_safe.leading_zeros()) + 1;
        (used >> shift, (total >> shift).max(1))
    } else {
        (used, total)
    };
    let pct = (u.saturating_mul(100)) / t;
    u8::try_from(pct.min(100)).unwrap_or(100)
}

/// Inclusive integer interval `[start, end]` (`start <= end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdRange {
    /// Inclusive lower bound.
    pub start: u64,
    /// Inclusive upper bound.
    pub end: u64,
}

impl IdRange {
    /// Creates an [`IdRange`] when `start <= end`, returning `None` otherwise.
    pub fn new(start: u64, end: u64) -> Option<Self> {
        (start <= end).then_some(Self { start, end })
    }

    /// Returns `true` if `value` lies within `[self.start, self.end]`.
    pub fn contains(self, value: u64) -> bool {
        self.start <= value && value <= self.end
    }

    /// Exact cardinality `(end - start) + 1` in `u128` (`1..=2^64`).
    pub fn len(self) -> u128 {
        (u128::from(self.end) - u128::from(self.start)) + 1
    }

    /// Always `false` for a valid [`IdRange`] (`start <= end`), provided for clippy completeness.
    pub fn is_empty(self) -> bool {
        self.start > self.end
    }
}

/// Normalizes a slice of valid ranges (`start <= end`) into sorted, disjoint, non-adjacent intervals.
pub fn merge_ranges(ranges: &[IdRange]) -> Vec<IdRange> {
    let mut sorted: Vec<IdRange> = ranges
        .iter()
        .copied()
        .filter(|r| r.start <= r.end)
        .collect();
    sorted.sort_unstable();
    let mut merged: Vec<IdRange> = Vec::with_capacity(sorted.len());
    for next in sorted {
        if let Some(last) = merged.last_mut()
            && last.end.saturating_add(1) >= next.start
        {
            if next.end > last.end {
                last.end = next.end;
            }
        } else {
            merged.push(next);
        }
    }
    merged
}

/// Subtracts `exclusions` from `base`, returning canonical sorted disjoint non-adjacent intervals.
pub fn subtract_ranges(base: &[IdRange], exclusions: &[IdRange]) -> Vec<IdRange> {
    let norm_base = merge_ranges(base);
    let norm_excl = merge_ranges(exclusions);
    if norm_base.is_empty() || norm_excl.is_empty() {
        return norm_base;
    }
    let mut out = Vec::new();
    for range in norm_base {
        let mut current = Some(range);
        for excl in &norm_excl {
            let Some(cur) = current else {
                break;
            };
            if excl.end < cur.start {
                continue;
            }
            if excl.start > cur.end {
                break;
            }
            if excl.start > cur.start {
                out.push(IdRange {
                    start: cur.start,
                    end: excl.start - 1,
                });
            }
            if excl.end < cur.end {
                current = Some(IdRange {
                    start: excl.end + 1,
                    end: cur.end,
                });
            } else {
                current = None;
            }
        }
        if let Some(rem) = current {
            out.push(rem);
        }
    }
    out
}

fn ranges_contain(ranges: &[IdRange], value: u64) -> bool {
    ranges
        .binary_search_by(|r| {
            if value < r.start {
                std::cmp::Ordering::Greater
            } else if value > r.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn ranges_total_len(ranges: &[IdRange]) -> u128 {
    ranges
        .iter()
        .fold(0u128, |acc, r| acc.saturating_add(r.len()))
}

/// Declarative configuration of an `id-allocator` pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdPoolConfig {
    /// Pool identifier.
    pub name: String,
    /// Configured inclusive ranges (`start <= end`).
    pub ranges: Vec<IdRange>,
    /// Excluded inclusive ranges subtracted from `ranges`.
    pub exclusions: Vec<IdRange>,
    /// Allocation strategy (`first-fit` or `round-robin`).
    pub strategy: AllocationStrategy,
    /// Policy enforced when `ranges`/`exclusions` shrink.
    pub shrink_policy: ShrinkPolicy,
}

impl IdPoolConfig {
    /// Validates pool name, range bounds, and non-emptiness, returning canonical effective ranges.
    pub fn validate(&self) -> Result<Vec<IdRange>, ResourceManagerError> {
        validate_pool_name(&self.name)?;
        if self.ranges.is_empty() {
            return Err(ResourceManagerError::InvalidRange {
                pool: self.name.clone(),
                start: 0,
                end: 0,
                reason: "at least one range is required".to_owned(),
            });
        }
        for r in &self.ranges {
            if r.start > r.end {
                return Err(ResourceManagerError::InvalidRange {
                    pool: self.name.clone(),
                    start: r.start,
                    end: r.end,
                    reason: "range start must not exceed end".to_owned(),
                });
            }
        }
        for ex in &self.exclusions {
            if ex.start > ex.end {
                return Err(ResourceManagerError::InvalidRange {
                    pool: self.name.clone(),
                    start: ex.start,
                    end: ex.end,
                    reason: "exclusion start must not exceed end".to_owned(),
                });
            }
        }
        Ok(subtract_ranges(&self.ranges, &self.exclusions))
    }
}

/// Single integer allocation entry inside an [`IdPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdAllocation {
    /// Allocated integer value.
    pub value: u64,
    /// Canonical `IdInstance::text()` of the owning FASTMAP service, or `None` for manual RPC allocations.
    pub owner: Option<String>,
    /// Lifecycle status (`active` or `draining`).
    pub status: AllocationStatus,
}

/// Serializable state of an [`IdPool`] stored inside a `NOSR` annex (`rm_id_pool/<pool>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdPoolPersisted {
    /// Persistent round-robin cursor (`None` before first round-robin allocation).
    pub next_cursor: Option<u64>,
    /// Active and draining allocations keyed by `allocation_key`.
    pub allocations: BTreeMap<String, IdAllocation>,
}

/// Deterministic in-memory `id-allocator` pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdPool {
    config: IdPoolConfig,
    effective_ranges: Vec<IdRange>,
    free_ranges: Vec<IdRange>,
    allocations: BTreeMap<String, IdAllocation>,
    allocated_values: BTreeMap<u64, String>,
    next_cursor: Option<u64>,
}

impl IdPool {
    /// Creates an empty [`IdPool`] from a validated configuration.
    pub fn new(config: IdPoolConfig) -> Result<Self, ResourceManagerError> {
        Self::from_config_and_state(config, IdPoolPersisted::default())
    }

    /// Reconstructs an [`IdPool`] from its declarative configuration and persisted `NOSR` state.
    pub fn from_config_and_state(
        config: IdPoolConfig,
        persisted: IdPoolPersisted,
    ) -> Result<Self, ResourceManagerError> {
        let effective_ranges = config.validate()?;
        let mut allocations = BTreeMap::new();
        let mut allocated_values = BTreeMap::new();
        let mut used_points = Vec::with_capacity(persisted.allocations.len());

        for (key, mut alloc) in persisted.allocations {
            validate_allocation_key(&key)?;
            if let Some(other_key) = allocated_values.insert(alloc.value, key.clone()) {
                return Err(ResourceManagerError::CorruptedAnnex {
                    key: format!("rm_id_pool/{}", config.name),
                    reason: format!(
                        "duplicate value {} assigned to '{other_key}' and '{key}'",
                        alloc.value
                    ),
                });
            }
            if ranges_contain(&effective_ranges, alloc.value) {
                alloc.status = AllocationStatus::Active;
                used_points.push(IdRange {
                    start: alloc.value,
                    end: alloc.value,
                });
            } else {
                alloc.status = AllocationStatus::Draining;
            }
            allocations.insert(key, alloc);
        }

        let free_ranges = subtract_ranges(&effective_ranges, &used_points);
        Ok(Self {
            config,
            effective_ranges,
            free_ranges,
            allocations,
            allocated_values,
            next_cursor: persisted.next_cursor,
        })
    }

    /// Updates the pool's declarative configuration, enforcing [`ShrinkPolicy::Reject`] or
    /// transitioning out-of-bounds allocations to [`AllocationStatus::Draining`] under
    /// [`ShrinkPolicy::Drain`].
    pub fn reconfigure(&mut self, new_config: IdPoolConfig) -> Result<(), ResourceManagerError> {
        let new_effective = new_config.validate()?;
        let mut out_of_range_keys = Vec::new();
        let mut out_owners = BTreeSet::new();

        for (key, alloc) in &self.allocations {
            if !ranges_contain(&new_effective, alloc.value) {
                out_of_range_keys.push(key.clone());
                out_owners.insert(alloc.owner.clone().unwrap_or_else(|| "<manual>".to_owned()));
            }
        }

        if !out_of_range_keys.is_empty() && new_config.shrink_policy == ShrinkPolicy::Reject {
            return Err(ResourceManagerError::PoolShrinkRejected {
                kind: PoolKind::Id,
                pool: self.config.name.clone(),
                out_of_range_keys,
                owners: out_owners.into_iter().collect(),
            });
        }

        let mut used_points = Vec::with_capacity(self.allocations.len());
        for alloc in self.allocations.values_mut() {
            if ranges_contain(&new_effective, alloc.value) {
                alloc.status = AllocationStatus::Active;
                used_points.push(IdRange {
                    start: alloc.value,
                    end: alloc.value,
                });
            } else {
                alloc.status = AllocationStatus::Draining;
            }
        }

        self.free_ranges = subtract_ranges(&new_effective, &used_points);
        self.effective_ranges = new_effective;
        self.config = new_config;
        Ok(())
    }

    /// Declarative configuration of this pool.
    pub fn config(&self) -> &IdPoolConfig {
        &self.config
    }

    /// Canonical effective ranges (`ranges` minus `exclusions`).
    pub fn effective_ranges(&self) -> &[IdRange] {
        &self.effective_ranges
    }

    /// Canonical sorted disjoint intervals currently free for allocation.
    pub fn free_ranges(&self) -> &[IdRange] {
        &self.free_ranges
    }

    /// Current allocations keyed by `allocation_key`.
    pub fn allocations(&self) -> &BTreeMap<String, IdAllocation> {
        &self.allocations
    }

    /// Persistent round-robin cursor, if any.
    pub fn next_cursor(&self) -> Option<u64> {
        self.next_cursor
    }

    /// Exports the persisted state for `NOSR` serialization.
    pub fn to_persisted(&self) -> IdPoolPersisted {
        IdPoolPersisted {
            next_cursor: self.next_cursor,
            allocations: self.allocations.clone(),
        }
    }

    /// Total capacity of `effective_ranges` in `u128`.
    pub fn total_capacity(&self) -> u128 {
        ranges_total_len(&self.effective_ranges)
    }

    /// Remaining free values across `free_ranges` in `u128`.
    pub fn available_count(&self) -> u128 {
        ranges_total_len(&self.free_ranges)
    }

    /// Number of allocations with [`AllocationStatus::Active`].
    pub fn active_allocated_count(&self) -> u64 {
        self.allocations
            .values()
            .filter(|a| a.status == AllocationStatus::Active)
            .count() as u64
    }

    /// Number of allocations with [`AllocationStatus::Draining`].
    pub fn draining_count(&self) -> u64 {
        self.allocations
            .values()
            .filter(|a| a.status == AllocationStatus::Draining)
            .count() as u64
    }

    /// Integer utilization percentage (`0..=100`) of effective capacity.
    pub fn utilization_percent(&self) -> u8 {
        let total = self.total_capacity();
        let used = total.saturating_sub(self.available_count());
        percent_u128(used, total)
    }

    /// Sorted distinct owner identifiers holding allocations (`"<manual>"` for unowned entries).
    pub fn distinct_owners(&self) -> Vec<String> {
        self.allocations
            .values()
            .map(|a| a.owner.clone().unwrap_or_else(|| "<manual>".to_owned()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Reads the value assigned to `key`, if present.
    pub fn read(&self, key: &str) -> Option<u64> {
        self.allocations.get(key).map(|a| a.value)
    }

    /// Allocates an integer for `key` owned by `owner` (idempotent when `(key, owner)` already exists).
    pub fn allocate(
        &mut self,
        key: &str,
        owner: Option<&str>,
        requested: Option<u64>,
    ) -> Result<u64, ResourceManagerError> {
        validate_allocation_key(key)?;
        let wanted_owner = owner.map(str::to_owned);

        if let Some(existing) = self.allocations.get(key).cloned() {
            if existing.owner != wanted_owner {
                return Err(ResourceManagerError::OwnerMismatch {
                    kind: PoolKind::Id,
                    pool: self.config.name.clone(),
                    key: key.to_owned(),
                    existing_owner: existing.owner,
                    requested_owner: wanted_owner,
                });
            }
            match requested {
                None => return Ok(existing.value),
                Some(req) if req == existing.value => return Ok(existing.value),
                Some(req) => {
                    if !ranges_contain(&self.effective_ranges, req) {
                        return Err(ResourceManagerError::RequestedOutOfRange {
                            kind: PoolKind::Id,
                            pool: self.config.name.clone(),
                            requested: req.to_string(),
                        });
                    }
                    if let Some(other_key) = self.allocated_values.get(&req) {
                        return Err(ResourceManagerError::RequestedAlreadyAllocated {
                            kind: PoolKind::Id,
                            pool: self.config.name.clone(),
                            requested: req.to_string(),
                            key: other_key.clone(),
                        });
                    }
                    self.remove_allocation_internal(key);
                    self.consume_free_value(req);
                    self.record_allocation(key.to_owned(), req, wanted_owner);
                    return Ok(req);
                }
            }
        }

        let chosen = if let Some(req) = requested {
            if !ranges_contain(&self.effective_ranges, req) {
                return Err(ResourceManagerError::RequestedOutOfRange {
                    kind: PoolKind::Id,
                    pool: self.config.name.clone(),
                    requested: req.to_string(),
                });
            }
            if let Some(other_key) = self.allocated_values.get(&req) {
                return Err(ResourceManagerError::RequestedAlreadyAllocated {
                    kind: PoolKind::Id,
                    pool: self.config.name.clone(),
                    requested: req.to_string(),
                    key: other_key.clone(),
                });
            }
            req
        } else {
            let Some(first_free) = self.free_ranges.first().copied() else {
                return Err(ResourceManagerError::PoolExhausted {
                    kind: PoolKind::Id,
                    pool: self.config.name.clone(),
                    detail: "no free identifiers remaining".to_owned(),
                });
            };
            match self.config.strategy {
                AllocationStrategy::FirstFit => first_free.start,
                AllocationStrategy::RoundRobin => {
                    let cursor = self.next_cursor.unwrap_or(first_free.start);
                    let picked = self
                        .free_ranges
                        .iter()
                        .find(|r| r.end >= cursor)
                        .map_or(first_free.start, |r| r.start.max(cursor));
                    self.next_cursor = match picked.checked_add(1) {
                        Some(next) => Some(next),
                        None => self.effective_ranges.first().map(|r| r.start),
                    };
                    picked
                }
            }
        };

        self.consume_free_value(chosen);
        self.record_allocation(key.to_owned(), chosen, wanted_owner);
        Ok(chosen)
    }

    /// Releases an allocation owned by a specific FASTMAP service instance.
    pub fn release_owned(&mut self, key: &str, owner: &str) -> Result<u64, ResourceManagerError> {
        validate_allocation_key(key)?;
        let Some(existing) = self.allocations.get(key) else {
            return Err(ResourceManagerError::AllocationNotFound {
                kind: PoolKind::Id,
                pool: self.config.name.clone(),
                key: key.to_owned(),
            });
        };
        if existing.owner.as_deref() != Some(owner) {
            return Err(ResourceManagerError::OwnerMismatch {
                kind: PoolKind::Id,
                pool: self.config.name.clone(),
                key: key.to_owned(),
                existing_owner: existing.owner.clone(),
                requested_owner: Some(owner.to_owned()),
            });
        }
        Ok(self.remove_allocation_internal(key).unwrap_or(0))
    }

    /// Releases a manually created allocation (`owner == None`), refusing to release allocations
    /// owned by an active FASTMAP service instance.
    pub fn release_manual(&mut self, key: &str) -> Result<u64, ResourceManagerError> {
        validate_allocation_key(key)?;
        let Some(existing) = self.allocations.get(key) else {
            return Err(ResourceManagerError::AllocationNotFound {
                kind: PoolKind::Id,
                pool: self.config.name.clone(),
                key: key.to_owned(),
            });
        };
        if let Some(owner) = &existing.owner {
            return Err(ResourceManagerError::AllocationOwnedByService {
                kind: PoolKind::Id,
                pool: self.config.name.clone(),
                key: key.to_owned(),
                owner: owner.clone(),
            });
        }
        Ok(self.remove_allocation_internal(key).unwrap_or(0))
    }

    /// Releases every allocation owned by `owner`, returning sorted `(key, value)` pairs.
    pub fn release_all_for_owner(&mut self, owner: &str) -> Vec<(String, u64)> {
        let keys: Vec<String> = self
            .allocations
            .iter()
            .filter(|(_, a)| a.owner.as_deref() == Some(owner))
            .map(|(k, _)| k.clone())
            .collect();
        let mut released = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(val) = self.remove_allocation_internal(&key) {
                released.push((key, val));
            }
        }
        released
    }

    /// Releases every allocation owned by `owner` whose key is NOT in `visited_keys` (FASTMAP sweep).
    pub fn release_unvisited_for_owner(
        &mut self,
        owner: &str,
        visited_keys: &BTreeSet<String>,
    ) -> Vec<(String, u64)> {
        let keys: Vec<String> = self
            .allocations
            .iter()
            .filter(|(k, a)| a.owner.as_deref() == Some(owner) && !visited_keys.contains(*k))
            .map(|(k, _)| k.clone())
            .collect();
        let mut released = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(val) = self.remove_allocation_internal(&key) {
                released.push((key, val));
            }
        }
        released
    }

    fn record_allocation(&mut self, key: String, value: u64, owner: Option<String>) {
        self.allocated_values.insert(value, key.clone());
        self.allocations.insert(
            key,
            IdAllocation {
                value,
                owner,
                status: AllocationStatus::Active,
            },
        );
    }

    fn consume_free_value(&mut self, value: u64) {
        let Ok(idx) = self.free_ranges.binary_search_by(|r| {
            if value < r.start {
                std::cmp::Ordering::Greater
            } else if value > r.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        }) else {
            return;
        };
        let cur = self.free_ranges[idx];
        match (value > cur.start, value < cur.end) {
            (false, false) => {
                self.free_ranges.remove(idx);
            }
            (true, false) => {
                self.free_ranges[idx].end = value - 1;
            }
            (false, true) => {
                self.free_ranges[idx].start = value + 1;
            }
            (true, true) => {
                self.free_ranges[idx].end = value - 1;
                self.free_ranges.insert(
                    idx + 1,
                    IdRange {
                        start: value + 1,
                        end: cur.end,
                    },
                );
            }
        }
    }

    fn remove_allocation_internal(&mut self, key: &str) -> Option<u64> {
        let removed = self.allocations.remove(key)?;
        self.allocated_values.remove(&removed.value);
        if ranges_contain(&self.effective_ranges, removed.value) {
            self.return_free_value(removed.value);
        }
        Some(removed.value)
    }

    fn return_free_value(&mut self, value: u64) {
        let pos = self.free_ranges.partition_point(|r| r.start < value);
        let merge_left = pos > 0 && self.free_ranges[pos - 1].end.saturating_add(1) == value;
        let merge_right =
            pos < self.free_ranges.len() && value.saturating_add(1) == self.free_ranges[pos].start;

        match (merge_left, merge_right) {
            (true, true) => {
                let right_end = self.free_ranges[pos].end;
                self.free_ranges[pos - 1].end = right_end;
                self.free_ranges.remove(pos);
            }
            (true, false) => {
                self.free_ranges[pos - 1].end = value;
            }
            (false, true) => {
                self.free_ranges[pos].start = value;
            }
            (false, false) => {
                self.free_ranges.insert(
                    pos,
                    IdRange {
                        start: value,
                        end: value,
                    },
                );
            }
        }
    }
}
