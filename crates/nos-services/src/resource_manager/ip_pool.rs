//! Pure `ipaddress-allocator` engine for IPv4 and IPv6 CIDR prefixes.
//!
//! Uses shift-safe `u128` arithmetic (`32` bits for IPv4, `128` bits for IPv6), a *Best-Fit
//! Lowest-Address* buddy allocator over `free_by_len`, and exact recursive buddy coalescing on
//! release so freeing all allocations in any order restores the minimal CIDR decomposition of the
//! pool bit-for-bit.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::id_pool::percent_u128;
use super::{
    AllocationStatus, PoolKind, ResourceManagerError, ShrinkPolicy, validate_allocation_key,
    validate_pool_name,
};

/// IP address family of an `ipaddress-allocator` pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpFamily {
    /// IPv4 (`32`-bit addresses, `/0..=/32`).
    V4,
    /// IPv6 (`128`-bit addresses, `/0..=/128`).
    V6,
}

impl IpFamily {
    /// Total address bit width (`32` for IPv4, `128` for IPv6).
    pub fn max_bits(self) -> u8 {
        match self {
            IpFamily::V4 => 32,
            IpFamily::V6 => 128,
        }
    }

    /// Canonical YANG enumeration string (`"ipv4"` or `"ipv6"`).
    pub fn as_yang_str(self) -> &'static str {
        match self {
            IpFamily::V4 => "ipv4",
            IpFamily::V6 => "ipv6",
        }
    }

    /// Parses a YANG enumeration string (`"ipv4"` or `"ipv6"`).
    pub fn from_yang_str(value: &str) -> Option<Self> {
        match value {
            "ipv4" => Some(IpFamily::V4),
            "ipv6" => Some(IpFamily::V6),
            _ => None,
        }
    }
}

impl fmt::Display for IpFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_yang_str())
    }
}

/// Shift-safe host bitmask for `(max_bits, prefix_len)` (`prefix_len <= max_bits <= 128`).
///
/// Explicitly handles `host_bits == 0` (`0`) and `host_bits == 128` (`u128::MAX`) without
/// executing `1u128 << 128`.
pub fn host_mask(max_bits: u8, prefix_len: u8) -> u128 {
    let host_bits = max_bits.saturating_sub(prefix_len);
    if host_bits == 0 {
        0
    } else if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    }
}

/// Inclusive IP address interval `[start, end]` in `u128` space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpInterval {
    /// First address in the interval.
    pub start: u128,
    /// Last address in the interval (`start <= end`).
    pub end: u128,
}

impl IpInterval {
    /// Returns `true` if `self` completely encloses `other`.
    pub fn contains_interval(self, other: IpInterval) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    /// Returns `true` if `self` and `other` share at least one address.
    pub fn overlaps(self, other: IpInterval) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Saturating address count `(end - start) + 1` (`::/0` saturates to `u128::MAX`).
    pub fn saturating_len(self) -> u128 {
        (self.end - self.start).saturating_add(1)
    }
}

/// Canonical aligned CIDR prefix (`network` has all host bits cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CidrPrefix {
    /// Address family (`V4` or `V6`).
    pub family: IpFamily,
    /// Network base address (`u32` zero-extended for IPv4, full `u128` for IPv6).
    pub network: u128,
    /// Prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u8,
}

impl CidrPrefix {
    /// Parses a strict canonical CIDR string (e.g. `"10.100.0.0/24"` or `"2001:db8::/48"`).
    ///
    /// Rejects missing `/`, invalid prefix lengths, and non-zero host bits.
    pub fn parse(input: &str) -> Result<Self, String> {
        let Some((addr_str, len_str)) = input.split_once('/') else {
            return Err("missing '/<prefix-len>'".to_owned());
        };
        if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid prefix length".to_owned());
        }
        if len_str.len() > 1 && len_str.starts_with('0') {
            return Err("leading zero in prefix length".to_owned());
        }
        let prefix_len: u8 = len_str
            .parse()
            .map_err(|_| "prefix length out of u8 range".to_owned())?;

        let (family, raw) = if let Ok(v4) = addr_str.parse::<Ipv4Addr>() {
            (IpFamily::V4, u128::from(u32::from(v4)))
        } else if let Ok(v6) = addr_str.parse::<Ipv6Addr>() {
            (IpFamily::V6, u128::from(v6))
        } else {
            return Err("invalid IPv4 or IPv6 address".to_owned());
        };

        let max_bits = family.max_bits();
        if prefix_len > max_bits {
            return Err(format!(
                "prefix length /{prefix_len} exceeds /{max_bits} for {family}"
            ));
        }
        let mask = host_mask(max_bits, prefix_len);
        if (raw & mask) != 0 {
            return Err("non-zero host bits in CIDR prefix".to_owned());
        }
        Ok(Self {
            family,
            network: raw,
            prefix_len,
        })
    }

    /// Inclusive address interval `[network, broadcast]` covered by this CIDR prefix.
    pub fn range(self) -> IpInterval {
        let end = self.network | host_mask(self.family.max_bits(), self.prefix_len);
        IpInterval {
            start: self.network,
            end,
        }
    }

    /// Saturating address count (`::/0` saturates at `u128::MAX`).
    pub fn saturating_size(self) -> u128 {
        self.range().saturating_len()
    }

    /// Returns `true` if `self` and `other` share the same family and `self` encloses `other`.
    pub fn contains_prefix(self, other: CidrPrefix) -> bool {
        self.family == other.family && self.range().contains_interval(other.range())
    }

    /// Returns `true` if `self` and `other` share the same family and overlap.
    pub fn overlaps(self, other: CidrPrefix) -> bool {
        self.family == other.family && self.range().overlaps(other.range())
    }

    /// Computes the `offset`-th host IP address within this CIDR block (`0` = network address),
    /// formatted without prefix length (e.g. `"10.100.0.1"` or `"2001:db8::1"`).
    pub fn host_address(self, offset: u128) -> Result<String, ResourceManagerError> {
        let max_offset = host_mask(self.family.max_bits(), self.prefix_len);
        if offset > max_offset {
            return Err(ResourceManagerError::InvalidPrefix {
                pool: "<host>".to_owned(),
                input: self.to_string(),
                reason: format!("host offset {offset} exceeds block maximum {max_offset}"),
            });
        }
        let addr = self.network | offset;
        Ok(match self.family {
            IpFamily::V4 => {
                let v4 = u32::try_from(addr).unwrap_or(u32::MAX);
                Ipv4Addr::from(v4).to_string()
            }
            IpFamily::V6 => Ipv6Addr::from(addr).to_string(),
        })
    }
}

impl fmt::Display for CidrPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.family {
            IpFamily::V4 => {
                let v4 = u32::try_from(self.network).unwrap_or(u32::MAX);
                write!(f, "{}/{}", Ipv4Addr::from(v4), self.prefix_len)
            }
            IpFamily::V6 => write!(f, "{}/{}", Ipv6Addr::from(self.network), self.prefix_len),
        }
    }
}

impl FromStr for CidrPrefix {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Normalizes `IpInterval` entries into sorted, disjoint, non-adjacent intervals.
pub fn merge_ip_intervals(intervals: &[IpInterval]) -> Vec<IpInterval> {
    let mut sorted: Vec<IpInterval> = intervals
        .iter()
        .copied()
        .filter(|r| r.start <= r.end)
        .collect();
    sorted.sort_unstable();
    let mut merged: Vec<IpInterval> = Vec::with_capacity(sorted.len());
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

/// Subtracts `exclusions` from `base` in `u128` IP space.
pub fn subtract_ip_intervals(base: &[IpInterval], exclusions: &[IpInterval]) -> Vec<IpInterval> {
    let norm_base = merge_ip_intervals(base);
    let norm_excl = merge_ip_intervals(exclusions);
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
                out.push(IpInterval {
                    start: cur.start,
                    end: excl.start - 1,
                });
            }
            if excl.end < cur.end {
                current = Some(IpInterval {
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

/// Intersects `interval` with canonical sorted disjoint `effective` intervals.
fn intersect_with_effective(interval: IpInterval, effective: &[IpInterval]) -> Vec<IpInterval> {
    let mut out = Vec::new();
    for eff in effective {
        if eff.end < interval.start {
            continue;
        }
        if eff.start > interval.end {
            break;
        }
        out.push(IpInterval {
            start: interval.start.max(eff.start),
            end: interval.end.min(eff.end),
        });
    }
    out
}

fn intervals_contain(intervals: &[IpInterval], target: IpInterval) -> bool {
    intervals
        .binary_search_by(|r| {
            if target.end < r.start {
                std::cmp::Ordering::Greater
            } else if target.start > r.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok_and(|idx| intervals[idx].contains_interval(target))
}

/// Decomposes an arbitrary inclusive [`IpInterval`] into its unique minimal list of aligned
/// [`CidrPrefix`] blocks (at most `2 * family.max_bits()` blocks, shift-safe across all 128 bits).
pub fn interval_to_cidrs(family: IpFamily, interval: IpInterval) -> Vec<CidrPrefix> {
    if interval.start > interval.end {
        return Vec::new();
    }
    let max_bits = family.max_bits();
    let mut out = Vec::new();
    let mut cur = interval.start;
    loop {
        let tz = if cur == 0 {
            max_bits
        } else {
            u8::try_from(cur.trailing_zeros())
                .unwrap_or(max_bits)
                .min(max_bits)
        };
        let rem = interval.end - cur;
        let max_hb_by_size = if rem == u128::MAX {
            128u8
        } else {
            let count = rem + 1;
            127u8 - u8::try_from(count.leading_zeros()).unwrap_or(127)
        };
        let hb = tz.min(max_hb_by_size);
        let prefix_len = max_bits - hb;
        out.push(CidrPrefix {
            family,
            network: cur,
            prefix_len,
        });
        let block_end = cur | host_mask(max_bits, prefix_len);
        if block_end >= interval.end {
            break;
        }
        cur = block_end + 1;
    }
    out
}

/// Declarative configuration of an `ipaddress-allocator` pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPoolConfig {
    /// Pool identifier.
    pub name: String,
    /// Address family (`ipv4` or `ipv6`).
    pub family: IpFamily,
    /// Configured base CIDR subnets.
    pub subnets: Vec<CidrPrefix>,
    /// Excluded CIDR prefixes subtracted from `subnets`.
    pub exclusions: Vec<CidrPrefix>,
    /// Policy enforced when `subnets`/`exclusions` shrink.
    pub shrink_policy: ShrinkPolicy,
}

impl IpPoolConfig {
    /// Builds and parses an [`IpPoolConfig`] from textual CIDR strings.
    pub fn from_cidr_strings(
        name: &str,
        family: IpFamily,
        subnets: &[String],
        exclusions: &[String],
        shrink_policy: ShrinkPolicy,
    ) -> Result<Self, ResourceManagerError> {
        validate_pool_name(name)?;
        let mut parsed_subnets = Vec::with_capacity(subnets.len());
        for text in subnets {
            let cidr =
                CidrPrefix::parse(text).map_err(|reason| ResourceManagerError::InvalidPrefix {
                    pool: name.to_owned(),
                    input: text.clone(),
                    reason,
                })?;
            parsed_subnets.push(cidr);
        }
        let mut parsed_excl = Vec::with_capacity(exclusions.len());
        for text in exclusions {
            let cidr =
                CidrPrefix::parse(text).map_err(|reason| ResourceManagerError::InvalidPrefix {
                    pool: name.to_owned(),
                    input: text.clone(),
                    reason,
                })?;
            parsed_excl.push(cidr);
        }
        let cfg = Self {
            name: name.to_owned(),
            family,
            subnets: parsed_subnets,
            exclusions: parsed_excl,
            shrink_policy,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates pool name, address family consistency, and non-empty subnet list, returning
    /// canonical effective IP intervals.
    pub fn validate(&self) -> Result<Vec<IpInterval>, ResourceManagerError> {
        validate_pool_name(&self.name)?;
        if self.subnets.is_empty() {
            return Err(ResourceManagerError::InvalidPrefix {
                pool: self.name.clone(),
                input: String::new(),
                reason: "at least one subnet is required".to_owned(),
            });
        }
        let max_bits = self.family.max_bits();
        let addr_max = host_mask(max_bits, 0);
        let mut base = Vec::with_capacity(self.subnets.len());
        for s in &self.subnets {
            if s.family != self.family {
                return Err(ResourceManagerError::InvalidPrefix {
                    pool: self.name.clone(),
                    input: s.to_string(),
                    reason: format!("expected {} prefix, got {}", self.family, s.family),
                });
            }
            if s.prefix_len > max_bits
                || s.network > addr_max
                || (s.network & host_mask(max_bits, s.prefix_len)) != 0
            {
                return Err(ResourceManagerError::InvalidPrefix {
                    pool: self.name.clone(),
                    input: s.to_string(),
                    reason: "misaligned or out-of-bounds CIDR prefix".to_owned(),
                });
            }
            base.push(s.range());
        }
        let mut excl = Vec::with_capacity(self.exclusions.len());
        for ex in &self.exclusions {
            if ex.family != self.family {
                return Err(ResourceManagerError::InvalidPrefix {
                    pool: self.name.clone(),
                    input: ex.to_string(),
                    reason: format!("expected {} exclusion, got {}", self.family, ex.family),
                });
            }
            if ex.prefix_len > max_bits
                || ex.network > addr_max
                || (ex.network & host_mask(max_bits, ex.prefix_len)) != 0
            {
                return Err(ResourceManagerError::InvalidPrefix {
                    pool: self.name.clone(),
                    input: ex.to_string(),
                    reason: "misaligned or out-of-bounds exclusion prefix".to_owned(),
                });
            }
            excl.push(ex.range());
        }
        Ok(subtract_ip_intervals(&base, &excl))
    }
}

/// Single CIDR allocation entry inside an [`IpPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAllocation {
    /// Allocated CIDR prefix.
    pub prefix: CidrPrefix,
    /// Canonical `IdInstance::text()` of the owning FASTMAP service, or `None` for manual RPC allocations.
    pub owner: Option<String>,
    /// Lifecycle status (`active` or `draining`).
    pub status: AllocationStatus,
}

/// Serializable state of an [`IpPool`] stored inside a `NOSR` annex (`rm_ip_pool/<pool>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpPoolPersisted {
    /// Active and draining CIDR allocations keyed by `allocation_key`.
    pub allocations: BTreeMap<String, IpAllocation>,
}

/// Deterministic *Best-Fit Lowest-Address* buddy CIDR allocator with exact coalescing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPool {
    config: IpPoolConfig,
    effective_intervals: Vec<IpInterval>,
    free_by_len: BTreeMap<u8, BTreeSet<u128>>,
    allocations: BTreeMap<String, IpAllocation>,
}

impl IpPool {
    /// Creates an empty [`IpPool`] from a validated configuration.
    pub fn new(config: IpPoolConfig) -> Result<Self, ResourceManagerError> {
        Self::from_config_and_state(config, IpPoolPersisted::default())
    }

    /// Reconstructs an [`IpPool`] from its declarative configuration and persisted `NOSR` state.
    pub fn from_config_and_state(
        config: IpPoolConfig,
        persisted: IpPoolPersisted,
    ) -> Result<Self, ResourceManagerError> {
        let effective_intervals = config.validate()?;
        let mut allocations: BTreeMap<String, IpAllocation> = BTreeMap::new();
        let mut occupied = Vec::with_capacity(persisted.allocations.len());

        // Track `(start, end, key)` sorted to reject overlapping persisted allocations in O(N log N).
        let mut seen_ranges: Vec<(IpInterval, String)> =
            Vec::with_capacity(persisted.allocations.len());

        for (key, mut alloc) in persisted.allocations {
            validate_allocation_key(&key)?;
            if alloc.prefix.family != config.family {
                return Err(ResourceManagerError::CorruptedAnnex {
                    key: format!("rm_ip_pool/{}", config.name),
                    reason: format!(
                        "family mismatch for key '{key}': pool is {}, prefix is {}",
                        config.family, alloc.prefix.family
                    ),
                });
            }
            let r = alloc.prefix.range();
            seen_ranges.push((r, key.clone()));
            occupied.push(r);
            if intervals_contain(&effective_intervals, r) {
                alloc.status = AllocationStatus::Active;
            } else {
                alloc.status = AllocationStatus::Draining;
            }
            allocations.insert(key, alloc);
        }

        seen_ranges.sort_by_key(|(r, _)| (r.start, r.end));
        for pair in seen_ranges.windows(2) {
            if pair[0].0.overlaps(pair[1].0) {
                return Err(ResourceManagerError::CorruptedAnnex {
                    key: format!("rm_ip_pool/{}", config.name),
                    reason: format!(
                        "overlapping allocations '{}' and '{}'",
                        pair[0].1, pair[1].1
                    ),
                });
            }
        }

        let free_by_len = build_free_by_len(config.family, &effective_intervals, &occupied);
        Ok(Self {
            config,
            effective_intervals,
            free_by_len,
            allocations,
        })
    }

    /// Updates the pool's declarative configuration, enforcing [`ShrinkPolicy::Reject`] or
    /// transitioning out-of-bounds allocations to [`AllocationStatus::Draining`] under
    /// [`ShrinkPolicy::Drain`].
    pub fn reconfigure(&mut self, new_config: IpPoolConfig) -> Result<(), ResourceManagerError> {
        if new_config.family != self.config.family && !self.allocations.is_empty() {
            return Err(ResourceManagerError::InvalidPrefix {
                pool: self.config.name.clone(),
                input: new_config.family.to_string(),
                reason: "cannot change IP family of a pool with existing allocations".to_owned(),
            });
        }
        let new_effective = new_config.validate()?;
        let mut out_of_range_keys = Vec::new();
        let mut out_owners = BTreeSet::new();

        for (key, alloc) in &self.allocations {
            if !intervals_contain(&new_effective, alloc.prefix.range()) {
                out_of_range_keys.push(key.clone());
                out_owners.insert(alloc.owner.clone().unwrap_or_else(|| "<manual>".to_owned()));
            }
        }

        if !out_of_range_keys.is_empty() && new_config.shrink_policy == ShrinkPolicy::Reject {
            return Err(ResourceManagerError::PoolShrinkRejected {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                out_of_range_keys,
                owners: out_owners.into_iter().collect(),
            });
        }

        let mut occupied = Vec::with_capacity(self.allocations.len());
        for alloc in self.allocations.values_mut() {
            let r = alloc.prefix.range();
            occupied.push(r);
            if intervals_contain(&new_effective, r) {
                alloc.status = AllocationStatus::Active;
            } else {
                alloc.status = AllocationStatus::Draining;
            }
        }

        self.free_by_len = build_free_by_len(new_config.family, &new_effective, &occupied);
        self.effective_intervals = new_effective;
        self.config = new_config;
        Ok(())
    }

    /// Declarative configuration of this pool.
    pub fn config(&self) -> &IpPoolConfig {
        &self.config
    }

    /// Canonical effective address intervals (`subnets` minus `exclusions`).
    pub fn effective_intervals(&self) -> &[IpInterval] {
        &self.effective_intervals
    }

    /// Internal buddy free table indexed by prefix length.
    pub fn free_by_len(&self) -> &BTreeMap<u8, BTreeSet<u128>> {
        &self.free_by_len
    }

    /// Canonical free CIDR blocks sorted in ascending network address order.
    pub fn free_blocks(&self) -> Vec<CidrPrefix> {
        let mut blocks = Vec::new();
        for (&prefix_len, nets) in &self.free_by_len {
            for &network in nets {
                blocks.push(CidrPrefix {
                    family: self.config.family,
                    network,
                    prefix_len,
                });
            }
        }
        blocks.sort_by_key(|b| (b.network, b.prefix_len));
        blocks
    }

    /// Current allocations keyed by `allocation_key`.
    pub fn allocations(&self) -> &BTreeMap<String, IpAllocation> {
        &self.allocations
    }

    /// Exports the persisted state for `NOSR` serialization.
    pub fn to_persisted(&self) -> IpPoolPersisted {
        IpPoolPersisted {
            allocations: self.allocations.clone(),
        }
    }

    /// Total effective address capacity (saturating at `u128::MAX` for IPv6 `::/0`).
    pub fn total_capacity(&self) -> u128 {
        self.effective_intervals
            .iter()
            .fold(0u128, |acc, r| acc.saturating_add(r.saturating_len()))
    }

    /// Total free address capacity across `free_by_len` (saturating at `u128::MAX`).
    pub fn available_count(&self) -> u128 {
        let mut total = 0u128;
        for (&prefix_len, nets) in &self.free_by_len {
            let block_size = CidrPrefix {
                family: self.config.family,
                network: 0,
                prefix_len,
            }
            .saturating_size();
            let count = u128::try_from(nets.len()).unwrap_or(u128::MAX);
            total = total.saturating_add(block_size.saturating_mul(count));
        }
        total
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

    /// Integer utilization percentage (`0..=100`) of effective address space.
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

    /// Reads the CIDR prefix assigned to `key`, if present.
    pub fn read(&self, key: &str) -> Option<CidrPrefix> {
        self.allocations.get(key).map(|a| a.prefix)
    }

    /// Allocates a CIDR block of length `prefix_len` for `key` owned by `owner`.
    pub fn allocate(
        &mut self,
        key: &str,
        owner: Option<&str>,
        prefix_len: u8,
        requested: Option<&str>,
    ) -> Result<CidrPrefix, ResourceManagerError> {
        validate_allocation_key(key)?;
        let max_bits = self.config.family.max_bits();
        if prefix_len > max_bits {
            return Err(ResourceManagerError::InvalidPrefixLength {
                pool: self.config.name.clone(),
                requested: prefix_len,
                max_bits,
            });
        }
        let parsed_req = match requested {
            Some(text) => {
                let cidr = CidrPrefix::parse(text).map_err(|reason| {
                    ResourceManagerError::InvalidPrefix {
                        pool: self.config.name.clone(),
                        input: text.to_owned(),
                        reason,
                    }
                })?;
                if cidr.family != self.config.family {
                    return Err(ResourceManagerError::InvalidPrefix {
                        pool: self.config.name.clone(),
                        input: text.to_owned(),
                        reason: format!(
                            "expected {} prefix, got {}",
                            self.config.family, cidr.family
                        ),
                    });
                }
                if cidr.prefix_len != prefix_len {
                    return Err(ResourceManagerError::InvalidPrefix {
                        pool: self.config.name.clone(),
                        input: text.to_owned(),
                        reason: format!(
                            "requested prefix length /{} does not match prefix_len /{}",
                            cidr.prefix_len, prefix_len
                        ),
                    });
                }
                Some(cidr)
            }
            None => None,
        };

        let wanted_owner = owner.map(str::to_owned);
        if let Some(existing) = self.allocations.get(key).cloned() {
            if existing.owner != wanted_owner {
                return Err(ResourceManagerError::OwnerMismatch {
                    kind: PoolKind::Ip,
                    pool: self.config.name.clone(),
                    key: key.to_owned(),
                    existing_owner: existing.owner,
                    requested_owner: wanted_owner,
                });
            }
            match parsed_req {
                None if existing.prefix.prefix_len == prefix_len => return Ok(existing.prefix),
                Some(req) if req == existing.prefix => return Ok(existing.prefix),
                Some(req) => {
                    self.validate_requested_available(req, Some(key))?;
                    self.remove_allocation_internal(key);
                    self.carve_specific_prefix(req)?;
                    self.record_allocation(key.to_owned(), req, wanted_owner);
                    return Ok(req);
                }
                None => {
                    // Same owner changed `prefix_len` on an existing key (e.g. /30 -> /29):
                    // stage on a clone so `self` stays intact if the pool cannot satisfy the new size.
                    let mut staged = self.clone();
                    staged.remove_allocation_internal(key);
                    let chosen = staged.carve_best_fit(prefix_len)?;
                    staged.record_allocation(key.to_owned(), chosen, wanted_owner);
                    *self = staged;
                    return Ok(chosen);
                }
            }
        }

        let chosen = if let Some(req) = parsed_req {
            self.validate_requested_available(req, None)?;
            self.carve_specific_prefix(req)?;
            req
        } else {
            self.carve_best_fit(prefix_len)?
        };

        self.record_allocation(key.to_owned(), chosen, wanted_owner);
        Ok(chosen)
    }

    /// Releases an allocation owned by a specific FASTMAP service instance, coalescing buddies.
    pub fn release_owned(
        &mut self,
        key: &str,
        owner: &str,
    ) -> Result<CidrPrefix, ResourceManagerError> {
        validate_allocation_key(key)?;
        let Some(existing) = self.allocations.get(key) else {
            return Err(ResourceManagerError::AllocationNotFound {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                key: key.to_owned(),
            });
        };
        if existing.owner.as_deref() != Some(owner) {
            return Err(ResourceManagerError::OwnerMismatch {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                key: key.to_owned(),
                existing_owner: existing.owner.clone(),
                requested_owner: Some(owner.to_owned()),
            });
        }
        Ok(self.remove_allocation_internal(key).unwrap_or(CidrPrefix {
            family: self.config.family,
            network: 0,
            prefix_len: 0,
        }))
    }

    /// Releases a manually created allocation (`owner == None`), refusing to release allocations
    /// owned by an active FASTMAP service instance.
    pub fn release_manual(&mut self, key: &str) -> Result<CidrPrefix, ResourceManagerError> {
        validate_allocation_key(key)?;
        let Some(existing) = self.allocations.get(key) else {
            return Err(ResourceManagerError::AllocationNotFound {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                key: key.to_owned(),
            });
        };
        if let Some(owner) = &existing.owner {
            return Err(ResourceManagerError::AllocationOwnedByService {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                key: key.to_owned(),
                owner: owner.clone(),
            });
        }
        Ok(self.remove_allocation_internal(key).unwrap_or(CidrPrefix {
            family: self.config.family,
            network: 0,
            prefix_len: 0,
        }))
    }

    /// Releases every allocation owned by `owner`, returning sorted `(key, prefix)` pairs.
    pub fn release_all_for_owner(&mut self, owner: &str) -> Vec<(String, CidrPrefix)> {
        let keys: Vec<String> = self
            .allocations
            .iter()
            .filter(|(_, a)| a.owner.as_deref() == Some(owner))
            .map(|(k, _)| k.clone())
            .collect();
        let mut released = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(prefix) = self.remove_allocation_internal(&key) {
                released.push((key, prefix));
            }
        }
        released
    }

    /// Releases every allocation owned by `owner` whose key is NOT in `visited_keys` (FASTMAP sweep).
    pub fn release_unvisited_for_owner(
        &mut self,
        owner: &str,
        visited_keys: &BTreeSet<String>,
    ) -> Vec<(String, CidrPrefix)> {
        let keys: Vec<String> = self
            .allocations
            .iter()
            .filter(|(k, a)| a.owner.as_deref() == Some(owner) && !visited_keys.contains(*k))
            .map(|(k, _)| k.clone())
            .collect();
        let mut released = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(prefix) = self.remove_allocation_internal(&key) {
                released.push((key, prefix));
            }
        }
        released
    }

    fn record_allocation(&mut self, key: String, prefix: CidrPrefix, owner: Option<String>) {
        self.allocations.insert(
            key,
            IpAllocation {
                prefix,
                owner,
                status: AllocationStatus::Active,
            },
        );
    }

    fn validate_requested_available(
        &self,
        req: CidrPrefix,
        ignore_key: Option<&str>,
    ) -> Result<(), ResourceManagerError> {
        if !intervals_contain(&self.effective_intervals, req.range()) {
            return Err(ResourceManagerError::RequestedOutOfRange {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                requested: req.to_string(),
            });
        }
        for (other_key, alloc) in &self.allocations {
            if ignore_key.is_some_and(|ig| ig == other_key.as_str()) {
                continue;
            }
            if alloc.prefix.overlaps(req) {
                return Err(ResourceManagerError::RequestedAlreadyAllocated {
                    kind: PoolKind::Ip,
                    pool: self.config.name.clone(),
                    requested: req.to_string(),
                    key: other_key.clone(),
                });
            }
        }
        Ok(())
    }

    /// Best-Fit Lowest-Address buddy allocation: picks the largest `k <= target_len` (`free_by_len`
    /// has a smaller block closer in size to `target_len`), extracts the lowest address, and splits
    /// down to `target_len`.
    fn carve_best_fit(&mut self, target_len: u8) -> Result<CidrPrefix, ResourceManagerError> {
        let max_bits = self.config.family.max_bits();
        let found_len = self
            .free_by_len
            .range(..=target_len)
            .rev()
            .find(|(_, set)| !set.is_empty())
            .map(|(&k, _)| k);

        let Some(k) = found_len else {
            return Err(ResourceManagerError::PoolExhausted {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                detail: format!("no free /{target_len} block available"),
            });
        };

        let net = self
            .pop_first_free(k)
            .ok_or_else(|| ResourceManagerError::PoolExhausted {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                detail: format!("no free /{target_len} block available"),
            })?;

        for cur_len in k..target_len {
            let next_len = cur_len + 1;
            let bit_pos = max_bits - next_len;
            let right_buddy = net | (1u128 << bit_pos);
            self.insert_free_raw(next_len, right_buddy);
        }

        Ok(CidrPrefix {
            family: self.config.family,
            network: net,
            prefix_len: target_len,
        })
    }

    /// Carves an explicit `req` CIDR prefix from the unique enclosing free buddy block `(k, block_net)`.
    fn carve_specific_prefix(&mut self, req: CidrPrefix) -> Result<(), ResourceManagerError> {
        let max_bits = self.config.family.max_bits();
        let mut enclosing: Option<(u8, u128)> = None;
        for (&k, nets) in self.free_by_len.range(..=req.prefix_len).rev() {
            let candidate_net = req.network & !host_mask(max_bits, k);
            if nets.contains(&candidate_net) {
                enclosing = Some((k, candidate_net));
                break;
            }
        }
        let Some((k, mut cur_net)) = enclosing else {
            return Err(ResourceManagerError::PoolExhausted {
                kind: PoolKind::Ip,
                pool: self.config.name.clone(),
                detail: format!("requested prefix {req} is not free"),
            });
        };
        self.remove_free_raw(k, cur_net);
        for cur_len in k..req.prefix_len {
            let next_len = cur_len + 1;
            let bit_pos = max_bits - next_len;
            let bit = 1u128 << bit_pos;
            let left = cur_net;
            let right = cur_net | bit;
            if (req.network & bit) == 0 {
                self.insert_free_raw(next_len, right);
                cur_net = left;
            } else {
                self.insert_free_raw(next_len, left);
                cur_net = right;
            }
        }
        Ok(())
    }

    fn remove_allocation_internal(&mut self, key: &str) -> Option<CidrPrefix> {
        let removed = self.allocations.remove(key)?;
        // Intersect with `effective_intervals` so active blocks coalesce completely, while
        // completely or partially drained blocks only return their still-effective sub-blocks!
        for sub_interval in
            intersect_with_effective(removed.prefix.range(), &self.effective_intervals)
        {
            for cidr in interval_to_cidrs(self.config.family, sub_interval) {
                self.coalesce_and_insert(cidr.network, cidr.prefix_len);
            }
        }
        Some(removed.prefix)
    }

    fn coalesce_and_insert(&mut self, mut net: u128, mut len: u8) {
        let max_bits = self.config.family.max_bits();
        while len > 0 {
            let bit_pos = max_bits - len;
            let bit = 1u128 << bit_pos;
            let buddy = net ^ bit;
            let parent_net = net & !bit;
            let parent = CidrPrefix {
                family: self.config.family,
                network: parent_net,
                prefix_len: len - 1,
            };
            if !intervals_contain(&self.effective_intervals, parent.range()) {
                break;
            }
            let buddy_is_free = self
                .free_by_len
                .get(&len)
                .is_some_and(|nets| nets.contains(&buddy));
            if !buddy_is_free {
                break;
            }
            self.remove_free_raw(len, buddy);
            net = parent_net;
            len -= 1;
        }
        self.insert_free_raw(len, net);
    }

    fn pop_first_free(&mut self, len: u8) -> Option<u128> {
        let set = self.free_by_len.get_mut(&len)?;
        let first = set.pop_first();
        if set.is_empty() {
            self.free_by_len.remove(&len);
        }
        first
    }

    fn insert_free_raw(&mut self, len: u8, net: u128) {
        self.free_by_len.entry(len).or_default().insert(net);
    }

    fn remove_free_raw(&mut self, len: u8, net: u128) {
        if let Some(set) = self.free_by_len.get_mut(&len) {
            set.remove(&net);
            if set.is_empty() {
                self.free_by_len.remove(&len);
            }
        }
    }
}

fn build_free_by_len(
    family: IpFamily,
    effective: &[IpInterval],
    occupied: &[IpInterval],
) -> BTreeMap<u8, BTreeSet<u128>> {
    let free_intervals = subtract_ip_intervals(effective, occupied);
    let mut free_by_len: BTreeMap<u8, BTreeSet<u128>> = BTreeMap::new();
    for interval in free_intervals {
        for cidr in interval_to_cidrs(family, interval) {
            free_by_len
                .entry(cidr.prefix_len)
                .or_default()
                .insert(cidr.network);
        }
    }
    free_by_len
}
