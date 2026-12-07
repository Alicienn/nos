//! Integration and property-based tests for `nos_services::resource_manager` (`WP-F3-1`).

use std::collections::{BTreeMap, BTreeSet};

use nos_services::errors::ServiceError;
use nos_services::resource_manager::id_pool::{
    IdAllocation, IdPool, IdPoolConfig, IdPoolPersisted, IdRange, merge_ranges, subtract_ranges,
};
use nos_services::resource_manager::ip_pool::{
    CidrPrefix, IpAllocation, IpFamily, IpInterval, IpPool, IpPoolConfig, IpPoolPersisted,
    host_mask, interval_to_cidrs,
};
use nos_services::resource_manager::store::{
    RM_ANNEX_MAGIC, RM_ANNEX_VERSION, decode_id_pool_state, decode_ip_pool_state,
    encode_id_pool_state, encode_ip_pool_state, id_pool_annex_key, ip_pool_annex_key,
    parse_pool_annex_key,
};
use nos_services::resource_manager::{
    ALLOCATION_KEY_MAX_LEN, AllocationStatus, AllocationStrategy, POOL_NAME_MAX_LEN, PoolKind,
    ResourceManagerError, ResourceManagerState, ShrinkPolicy, validate_allocation_key,
    validate_pool_name,
};
use proptest::prelude::*;

trait Must<T> {
    fn must(self, msg: &str) -> T;
}

impl<T, E: std::fmt::Debug> Must<T> for Result<T, E> {
    fn must(self, msg: &str) -> T {
        match self {
            Ok(val) => val,
            Err(err) => panic!("{msg}: {err:?}"),
        }
    }
}

impl<T> Must<T> for Option<T> {
    fn must(self, msg: &str) -> T {
        match self {
            Some(val) => val,
            None => panic!("{msg}"),
        }
    }
}

trait MustErr<E> {
    fn must_err(self, msg: &str) -> E;
}

impl<T: std::fmt::Debug, E> MustErr<E> for Result<T, E> {
    fn must_err(self, msg: &str) -> E {
        match self {
            Ok(val) => panic!("{msg}: unexpected Ok({val:?})"),
            Err(err) => err,
        }
    }
}

#[test]
fn enum_conversions_and_identifier_validations() {
    assert_eq!(PoolKind::Id.as_str(), "id");
    assert_eq!(PoolKind::Ip.as_str(), "ip");
    assert_eq!(PoolKind::Id.to_string(), "id");
    assert_eq!(PoolKind::Ip.to_string(), "ip");

    assert_eq!(
        AllocationStrategy::from_yang_str("first-fit"),
        Some(AllocationStrategy::FirstFit)
    );
    assert_eq!(
        AllocationStrategy::from_yang_str("round-robin"),
        Some(AllocationStrategy::RoundRobin)
    );
    assert_eq!(AllocationStrategy::from_yang_str("random"), None);
    assert_eq!(AllocationStrategy::FirstFit.to_string(), "first-fit");
    assert_eq!(AllocationStrategy::RoundRobin.to_string(), "round-robin");

    assert_eq!(
        ShrinkPolicy::from_yang_str("reject"),
        Some(ShrinkPolicy::Reject)
    );
    assert_eq!(
        ShrinkPolicy::from_yang_str("drain"),
        Some(ShrinkPolicy::Drain)
    );
    assert_eq!(ShrinkPolicy::from_yang_str("force"), None);
    assert_eq!(ShrinkPolicy::Reject.to_string(), "reject");
    assert_eq!(ShrinkPolicy::Drain.to_string(), "drain");

    assert_eq!(AllocationStatus::Active.to_string(), "active");
    assert_eq!(AllocationStatus::Draining.to_string(), "draining");

    assert_eq!(IpFamily::from_yang_str("ipv4"), Some(IpFamily::V4));
    assert_eq!(IpFamily::from_yang_str("ipv6"), Some(IpFamily::V6));
    assert_eq!(IpFamily::from_yang_str("ipv5"), None);
    assert_eq!(IpFamily::V4.max_bits(), 32);
    assert_eq!(IpFamily::V6.max_bits(), 128);
    assert_eq!(IpFamily::V4.to_string(), "ipv4");
    assert_eq!(IpFamily::V6.to_string(), "ipv6");

    assert!(validate_pool_name("vlans_core-01.pe:a").is_ok());
    assert!(validate_pool_name("_internal").is_ok());
    let max_pool = "p".repeat(POOL_NAME_MAX_LEN);
    assert!(validate_pool_name(&max_pool).is_ok());
    assert!(matches!(
        validate_pool_name(""),
        Err(ResourceManagerError::InvalidPoolName { .. })
    ));
    assert!(matches!(
        validate_pool_name(&"p".repeat(POOL_NAME_MAX_LEN + 1)),
        Err(ResourceManagerError::InvalidPoolName { .. })
    ));
    assert!(matches!(
        validate_pool_name("-bad"),
        Err(ResourceManagerError::InvalidPoolName { .. })
    ));
    assert!(matches!(
        validate_pool_name("bad/slash"),
        Err(ResourceManagerError::InvalidPoolName { .. })
    ));

    let max_key = "k".repeat(ALLOCATION_KEY_MAX_LEN);
    assert!(validate_allocation_key(&max_key).is_ok());
    assert!(matches!(
        validate_allocation_key(""),
        Err(ResourceManagerError::InvalidAllocationKey { .. })
    ));
    assert!(matches!(
        validate_allocation_key(&"k".repeat(ALLOCATION_KEY_MAX_LEN + 1)),
        Err(ResourceManagerError::InvalidAllocationKey { .. })
    ));
    assert!(matches!(
        validate_allocation_key("bad\nkey"),
        Err(ResourceManagerError::InvalidAllocationKey { .. })
    ));

    let se = ServiceError::ResourceManager(Box::new(ResourceManagerError::Unavailable {
        reason: "no overlay".to_owned(),
    }));
    assert_eq!(se.error_code(), "GestionnaireRessources");
    assert!(se.to_string().contains("no overlay"));
}

#[test]
fn id_range_arithmetic_and_u64_max_bounds() {
    assert!(IdRange::new(10, 5).is_none());
    let full = IdRange::new(0, u64::MAX).must("valid full range");
    assert!(!full.is_empty());
    assert!(full.contains(0));
    assert!(full.contains(u64::MAX));
    assert_eq!(full.len(), u128::from(u64::MAX) + 1);

    let merged = merge_ranges(&[
        IdRange { start: 10, end: 20 },
        IdRange { start: 1, end: 4 },
        IdRange { start: 5, end: 9 },
        IdRange {
            start: u64::MAX - 2,
            end: u64::MAX,
        },
        IdRange {
            start: u64::MAX,
            end: u64::MAX,
        },
    ]);
    assert_eq!(
        merged,
        vec![
            IdRange { start: 1, end: 20 },
            IdRange {
                start: u64::MAX - 2,
                end: u64::MAX
            }
        ]
    );

    let sub = subtract_ranges(
        &[IdRange { start: 1, end: 20 }],
        &[
            IdRange { start: 1, end: 2 },
            IdRange { start: 10, end: 12 },
            IdRange { start: 19, end: 25 },
        ],
    );
    assert_eq!(
        sub,
        vec![IdRange { start: 3, end: 9 }, IdRange { start: 13, end: 18 }]
    );
}

#[test]
fn id_pool_first_fit_round_robin_idempotence_and_shrink_policies() {
    let bad_cfg = IdPoolConfig {
        name: "empty".to_owned(),
        ranges: Vec::new(),
        exclusions: Vec::new(),
        strategy: AllocationStrategy::FirstFit,
        shrink_policy: ShrinkPolicy::Reject,
    };
    assert!(matches!(
        IdPool::new(bad_cfg),
        Err(ResourceManagerError::InvalidRange { .. })
    ));

    let inverted_cfg = IdPoolConfig {
        name: "inv".to_owned(),
        ranges: vec![IdRange { start: 20, end: 10 }],
        exclusions: Vec::new(),
        strategy: AllocationStrategy::FirstFit,
        shrink_policy: ShrinkPolicy::Reject,
    };
    assert!(matches!(
        IdPool::new(inverted_cfg),
        Err(ResourceManagerError::InvalidRange { .. })
    ));

    let inverted_excl = IdPoolConfig {
        name: "inv-ex".to_owned(),
        ranges: vec![IdRange { start: 1, end: 10 }],
        exclusions: vec![IdRange { start: 8, end: 4 }],
        strategy: AllocationStrategy::FirstFit,
        shrink_policy: ShrinkPolicy::Reject,
    };
    assert!(matches!(
        IdPool::new(inverted_excl),
        Err(ResourceManagerError::InvalidRange { .. })
    ));

    // Round-robin pool with exclusions and u64::MAX boundary wrap.
    let rr_cfg = IdPoolConfig {
        name: "vlans".to_owned(),
        ranges: vec![IdRange {
            start: 100,
            end: 104,
        }],
        exclusions: vec![IdRange {
            start: 102,
            end: 102,
        }],
        strategy: AllocationStrategy::RoundRobin,
        shrink_policy: ShrinkPolicy::Reject,
    };
    let mut pool = IdPool::new(rr_cfg.clone()).must("valid pool");
    assert_eq!(pool.total_capacity(), 4);
    assert_eq!(pool.available_count(), 4);
    assert_eq!(pool.utilization_percent(), 0);

    let v1 = pool
        .allocate("k1", Some("/vpn[name='a']"), None)
        .must("alloc k1");
    assert_eq!(v1, 100);
    let cursor_after_k1 = pool.next_cursor();
    assert_eq!(cursor_after_k1, Some(101));

    // Idempotent call MUST return 100 and MUST NOT advance round-robin cursor!
    let v1_again = pool
        .allocate("k1", Some("/vpn[name='a']"), None)
        .must("idempotent k1");
    assert_eq!(v1_again, 100);
    assert_eq!(pool.next_cursor(), cursor_after_k1);

    // Owner mismatch rejected.
    assert!(matches!(
        pool.allocate("k1", Some("/vpn[name='b']"), None),
        Err(ResourceManagerError::OwnerMismatch { .. })
    ));

    // Next round-robin picks 101, then skips excluded 102 -> 103.
    assert_eq!(
        pool.allocate("k2", Some("/vpn[name='a']"), None)
            .must("alloc k2"),
        101
    );
    assert_eq!(
        pool.allocate("k3", Some("/vpn[name='b']"), None)
            .must("alloc k3"),
        103
    );
    assert_eq!(pool.utilization_percent(), 75);

    // Release k1 (100); round-robin should still pick 104 BEFORE wrapping back to 100!
    assert_eq!(
        pool.release_owned("k1", "/vpn[name='a']")
            .must("release k1"),
        100
    );
    assert_eq!(pool.allocate("k4", None, None).must("alloc k4"), 104);
    assert_eq!(pool.allocate("k5", None, None).must("wrap to 100"), 100);
    assert_eq!(pool.utilization_percent(), 100);
    assert!(matches!(
        pool.allocate("k6", None, None),
        Err(ResourceManagerError::PoolExhausted { .. })
    ));

    // Manual release cannot drop service-owned allocation k2, but can drop manual k4.
    assert!(matches!(
        pool.release_manual("k2"),
        Err(ResourceManagerError::AllocationOwnedByService { .. })
    ));
    assert_eq!(pool.release_manual("k4").must("release manual k4"), 104);
    assert!(matches!(
        pool.release_manual("unknown"),
        Err(ResourceManagerError::AllocationNotFound { .. })
    ));

    // Explicit requested ID updates & conflict checks.
    assert!(matches!(
        pool.allocate("k2", Some("/vpn[name='a']"), Some(102)),
        Err(ResourceManagerError::RequestedOutOfRange { .. })
    ));
    assert!(matches!(
        pool.allocate("k2", Some("/vpn[name='a']"), Some(103)),
        Err(ResourceManagerError::RequestedAlreadyAllocated { .. })
    ));
    assert_eq!(
        pool.allocate("k2", Some("/vpn[name='a']"), Some(104))
            .must("move k2 to 104"),
        104
    );
    assert_eq!(pool.read("k2"), Some(104));

    // Shrink with Reject fails when 104 is allocated.
    let shrunk_reject = IdPoolConfig {
        ranges: vec![IdRange {
            start: 100,
            end: 103,
        }],
        shrink_policy: ShrinkPolicy::Reject,
        ..rr_cfg.clone()
    };
    assert!(matches!(
        pool.reconfigure(shrunk_reject),
        Err(ResourceManagerError::PoolShrinkRejected { .. })
    ));

    // Shrink with Drain marks k2 (104) as Draining while keeping others Active.
    let shrunk_drain = IdPoolConfig {
        ranges: vec![IdRange {
            start: 100,
            end: 103,
        }],
        shrink_policy: ShrinkPolicy::Drain,
        ..rr_cfg.clone()
    };
    pool.reconfigure(shrunk_drain).must("drain shrink ok");
    assert_eq!(pool.draining_count(), 1);
    assert_eq!(pool.active_allocated_count(), 2); // k3=103, k5=100; 101 is free!
    assert_eq!(pool.available_count(), 1);

    // Releasing Draining k2 removes it without inflating free_ranges!
    assert_eq!(
        pool.release_owned("k2", "/vpn[name='a']")
            .must("release draining k2"),
        104
    );
    assert_eq!(pool.draining_count(), 0);
    assert_eq!(pool.available_count(), 1);
}

#[test]
fn ip_pool_best_fit_lowest_address_and_host_helpers() {
    assert_eq!(host_mask(32, 32), 0);
    assert_eq!(host_mask(32, 30), 3);
    assert_eq!(host_mask(32, 0), u128::from(u32::MAX));
    assert_eq!(host_mask(128, 128), 0);
    assert_eq!(host_mask(128, 127), 1);
    assert_eq!(host_mask(128, 0), u128::MAX);

    // Strict CIDR parsing & host offset resolution.
    assert!(CidrPrefix::parse("10.100.0.1/24").is_err());
    assert!(CidrPrefix::parse("10.100.0.0/08").is_err());
    assert!(CidrPrefix::parse("10.100.0.0/33").is_err());
    assert!(CidrPrefix::parse("2001:db8::/129").is_err());
    assert!(CidrPrefix::parse("10.100.0.0").is_err());

    let p2p = CidrPrefix::parse("10.100.0.0/30").must("valid /30");
    assert_eq!(p2p.host_address(0).must("net"), "10.100.0.0");
    assert_eq!(p2p.host_address(1).must("pe"), "10.100.0.1");
    assert_eq!(p2p.host_address(2).must("ce"), "10.100.0.2");
    assert_eq!(p2p.host_address(3).must("bcast"), "10.100.0.3");
    assert!(p2p.host_address(4).is_err());

    let v6_p2p = CidrPrefix::parse("2001:db8:10::/127").must("valid /127");
    assert_eq!(v6_p2p.host_address(0).must("a"), "2001:db8:10::");
    assert_eq!(v6_p2p.host_address(1).must("b"), "2001:db8:10::1");
    assert!(v6_p2p.host_address(2).is_err());

    // Best-Fit Lowest-Address check on 10.100.0.0/24:
    let cfg = IpPoolConfig::from_cidr_strings(
        "pe-ce-v4",
        IpFamily::V4,
        &["10.100.0.0/24".to_owned()],
        &[],
        ShrinkPolicy::Reject,
    )
    .must("valid v4 pool");
    let mut pool = IpPool::new(cfg.clone()).must("pool created");
    assert_eq!(pool.total_capacity(), 256);

    // 1) Allocate /30 -> splits 10.100.0.0/24 down to 10.100.0.0/30, leaving 10.100.0.128/25 intact!
    let a1 = pool
        .allocate("s1-p2p", Some("/vpn[name='v1']"), 30, None)
        .must("alloc /30");
    assert_eq!(a1.to_string(), "10.100.0.0/30");

    // 2) Allocate /25 -> gets the intact 10.100.0.128/25!
    let a2 = pool
        .allocate("lan-block", Some("/vpn[name='v1']"), 25, None)
        .must("alloc /25");
    assert_eq!(a2.to_string(), "10.100.0.128/25");

    // 3) Next /30 -> Best-Fit reuses the existing /30 buddy 10.100.0.4/30 rather than splitting /26!
    let a3 = pool
        .allocate("s2-p2p", Some("/vpn[name='v1']"), 30, None)
        .must("alloc second /30");
    assert_eq!(a3.to_string(), "10.100.0.4/30");

    // 4) Explicit requested prefix 10.100.0.64/29.
    let a4 = pool
        .allocate(
            "reserved",
            Some("/vpn[name='v2']"),
            29,
            Some("10.100.0.64/29"),
        )
        .must("explicit /29");
    assert_eq!(a4.to_string(), "10.100.0.64/29");

    // Overlapping explicit request is rejected.
    assert!(matches!(
        pool.allocate("conflict", None, 30, Some("10.100.0.64/30")),
        Err(ResourceManagerError::RequestedAlreadyAllocated { .. })
    ));

    // Sweep unvisited keys for v1 (keep s1-p2p, sweep lan-block & s2-p2p).
    let mut kept = BTreeSet::new();
    kept.insert("s1-p2p".to_owned());
    let swept = pool.release_unvisited_for_owner("/vpn[name='v1']", &kept);
    assert_eq!(swept.len(), 2);

    // Release remaining allocations -> exact coalescing back to single 10.100.0.0/24 block!
    pool.release_all_for_owner("/vpn[name='v1']");
    pool.release_all_for_owner("/vpn[name='v2']");
    assert_eq!(
        pool.free_blocks(),
        vec![CidrPrefix::parse("10.100.0.0/24").must("cidr")]
    );
    assert_eq!(pool.available_count(), 256);
    assert_eq!(pool.utilization_percent(), 0);
}

#[test]
fn state_reconfigure_delete_protection_and_nosr_codec() {
    let id_cfg = IdPoolConfig {
        name: "rd-pool".to_owned(),
        ranges: vec![IdRange { start: 1, end: 100 }],
        exclusions: Vec::new(),
        strategy: AllocationStrategy::FirstFit,
        shrink_policy: ShrinkPolicy::Reject,
    };
    let ip_cfg = IpPoolConfig::from_cidr_strings(
        "v6-wan",
        IpFamily::V6,
        &["2001:db8:abcd::/48".to_owned()],
        &["2001:db8:abcd::/64".to_owned()],
        ShrinkPolicy::Drain,
    )
    .must("valid v6 pool");

    let mut state = ResourceManagerState::from_configs_and_persisted(
        vec![id_cfg.clone()],
        vec![ip_cfg.clone()],
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .must("build state");

    assert_eq!(
        state
            .allocate_id("rd-pool", "vpn1", Some("/l3vpn:vpn[name='vpn1']"), None)
            .must("rd"),
        1
    );
    let sub64 = state
        .allocate_ip(
            "v6-wan",
            "vpn1-site1",
            Some("/l3vpn:vpn[name='vpn1']"),
            64,
            None,
        )
        .must("v6 /64");
    assert_eq!(sub64.to_string(), "2001:db8:abcd:1::/64");
    assert_eq!(state.read_id("rd-pool", "vpn1").must("read id"), Some(1));
    assert_eq!(state.read_id("rd-pool", "absent").must("absent"), None);
    assert_eq!(
        state.read_ip("v6-wan", "vpn1-site1").must("read ip"),
        Some(sub64)
    );
    assert!(matches!(
        state.allocate_id("missing", "k", None, None),
        Err(ResourceManagerError::PoolNotFound {
            kind: PoolKind::Id,
            ..
        })
    ));
    assert!(matches!(
        state.allocate_ip("missing", "k", None, 30, None),
        Err(ResourceManagerError::PoolNotFound {
            kind: PoolKind::Ip,
            ..
        })
    ));

    // Attempting to delete non-empty ID or IP pool fails and names owning service!
    let err_del_id = state
        .apply_configs(Vec::new(), vec![ip_cfg.clone()])
        .must_err("must refuse deleting non-empty id pool");
    assert!(err_del_id.to_string().contains("/l3vpn:vpn[name='vpn1']"));
    let err_del_ip = state
        .apply_configs(vec![id_cfg.clone()], Vec::new())
        .must_err("must refuse deleting non-empty ip pool");
    assert!(err_del_ip.to_string().contains("/l3vpn:vpn[name='vpn1']"));

    // NOSR encode -> decode determinism & corruption detection.
    let id_key = id_pool_annex_key("rd-pool");
    let ip_key = ip_pool_annex_key("v6-wan");
    assert_eq!(
        parse_pool_annex_key(&id_key),
        Some((PoolKind::Id, "rd-pool"))
    );
    assert_eq!(
        parse_pool_annex_key(&ip_key),
        Some((PoolKind::Ip, "v6-wan"))
    );
    assert_eq!(parse_pool_annex_key("service_memoire/x"), None);

    let id_persisted = state.id_pool("rd-pool").must("id pool").to_persisted();
    let id_bytes = encode_id_pool_state("rd-pool", &id_persisted).must("encode id");
    assert_eq!(&id_bytes[..4], RM_ANNEX_MAGIC);
    assert_eq!(
        u16::from_be_bytes([id_bytes[4], id_bytes[5]]),
        RM_ANNEX_VERSION
    );
    assert_eq!(
        decode_id_pool_state(&id_key, &id_bytes).must("decode id"),
        id_persisted
    );

    let ip_persisted = state.ip_pool("v6-wan").must("ip pool").to_persisted();
    let ip_bytes = encode_ip_pool_state("v6-wan", &ip_persisted).must("encode ip");
    assert_eq!(
        decode_ip_pool_state(&ip_key, &ip_bytes).must("decode ip"),
        ip_persisted
    );

    // Cross-kind tag mismatch, bad magic, bad version, truncated header, bad JSON:
    assert!(matches!(
        decode_ip_pool_state(&ip_key, &id_bytes),
        Err(ResourceManagerError::CorruptedAnnex { .. })
    ));
    assert!(matches!(
        decode_id_pool_state(&id_key, b"NOS"),
        Err(ResourceManagerError::CorruptedAnnex { .. })
    ));
    let mut bad_magic = id_bytes.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        decode_id_pool_state(&id_key, &bad_magic),
        Err(ResourceManagerError::CorruptedAnnex { .. })
    ));
    let mut bad_ver = id_bytes.clone();
    bad_ver[5] = 99;
    assert!(matches!(
        decode_id_pool_state(&id_key, &bad_ver),
        Err(ResourceManagerError::CorruptedAnnex { .. })
    ));
    let mut bad_json = id_bytes.clone();
    bad_json.truncate(8);
    assert!(matches!(
        decode_id_pool_state(&id_key, &bad_json),
        Err(ResourceManagerError::CorruptedAnnex { .. })
    ));

    // Corrupted duplicate ID allocations & overlapping IP allocations rejected on load:
    let mut dup_id = IdPoolPersisted::default();
    dup_id.allocations.insert(
        "a".to_owned(),
        IdAllocation {
            value: 5,
            owner: None,
            status: AllocationStatus::Active,
        },
    );
    dup_id.allocations.insert(
        "b".to_owned(),
        IdAllocation {
            value: 5,
            owner: None,
            status: AllocationStatus::Active,
        },
    );
    assert!(matches!(
        IdPool::from_config_and_state(id_cfg, dup_id),
        Err(ResourceManagerError::CorruptedAnnex { .. })
    ));

    let mut ov_ip = IpPoolPersisted::default();
    ov_ip.allocations.insert(
        "a".to_owned(),
        IpAllocation {
            prefix: CidrPrefix::parse("2001:db8:abcd:1::/64").must("p1"),
            owner: None,
            status: AllocationStatus::Active,
        },
    );
    ov_ip.allocations.insert(
        "b".to_owned(),
        IpAllocation {
            prefix: CidrPrefix::parse("2001:db8:abcd:1::/80").must("p2"),
            owner: None,
            status: AllocationStatus::Active,
        },
    );
    assert!(matches!(
        IpPool::from_config_and_state(ip_cfg, ov_ip),
        Err(ResourceManagerError::CorruptedAnnex { .. })
    ));
}

#[derive(Debug, Clone)]
enum IdOp {
    AllocDynamic {
        key_idx: u8,
        owner_idx: u8,
    },
    AllocExplicit {
        key_idx: u8,
        owner_idx: u8,
        offset: u64,
    },
    Release {
        key_idx: u8,
    },
}

fn id_op_strategy() -> impl Strategy<Value = IdOp> {
    prop_oneof![
        (0u8..16, 0u8..4)
            .prop_map(|(key_idx, owner_idx)| IdOp::AllocDynamic { key_idx, owner_idx }),
        (0u8..16, 0u8..4, 0u64..40).prop_map(|(key_idx, owner_idx, offset)| {
            IdOp::AllocExplicit {
                key_idx,
                owner_idx,
                offset,
            }
        }),
        (0u8..16).prop_map(|key_idx| IdOp::Release { key_idx }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_id_pool_invariants(
        use_round_robin in any::<bool>(),
        near_u64_max in any::<bool>(),
        excl_offset in 2u64..15,
        ops in prop::collection::vec(id_op_strategy(), 1..120),
    ) {
        let base_start = if near_u64_max { u64::MAX - 30 } else { 1_000 };
        let base_end = if near_u64_max { u64::MAX } else { 1_030 };
        let excl = IdRange {
            start: base_start + excl_offset,
            end: (base_start + excl_offset + 2).min(base_end),
        };
        let cfg = IdPoolConfig {
            name: "prop-id".to_owned(),
            ranges: vec![IdRange { start: base_start, end: base_end }],
            exclusions: vec![excl],
            strategy: if use_round_robin {
                AllocationStrategy::RoundRobin
            } else {
                AllocationStrategy::FirstFit
            },
            shrink_policy: ShrinkPolicy::Reject,
        };
        let mut pool = IdPool::new(cfg.clone()).must("valid prop id pool");
        let total = pool.total_capacity();

        for op in ops {
            match op {
                IdOp::AllocDynamic { key_idx, owner_idx } => {
                    let key = format!("k{key_idx}");
                    let owner = format!("/svc[id='{owner_idx}']");
                    let cursor_before = pool.next_cursor();
                    let existed_same_owner = pool
                        .allocations()
                        .get(&key)
                        .is_some_and(|a| a.owner.as_deref() == Some(owner.as_str()));
                    if let Ok(v) = pool.allocate(&key, Some(&owner), None) {
                        prop_assert!(!excl.contains(v));
                        prop_assert!(v >= base_start && v <= base_end);
                        if existed_same_owner {
                            prop_assert_eq!(pool.next_cursor(), cursor_before);
                        }
                    }
                }
                IdOp::AllocExplicit { key_idx, owner_idx, offset } => {
                    let key = format!("k{key_idx}");
                    let owner = format!("/svc[id='{owner_idx}']");
                    let req = base_start.saturating_add(offset);
                    if let Ok(v) = pool.allocate(&key, Some(&owner), Some(req)) {
                        prop_assert_eq!(v, req);
                        prop_assert!(!excl.contains(v));
                    }
                }
                IdOp::Release { key_idx } => {
                    let key = format!("k{key_idx}");
                    if let Some(owner) = pool.allocations().get(&key).and_then(|a| a.owner.clone()) {
                        let _ = pool.release_owned(&key, &owner);
                    }
                }
            }

            // Invariant 1: No two keys share the same allocated value.
            let mut seen = BTreeSet::new();
            for alloc in pool.allocations().values() {
                prop_assert!(seen.insert(alloc.value));
                prop_assert!(!excl.contains(alloc.value));
            }

            // Invariant 2: Exact capacity conservation.
            prop_assert_eq!(
                pool.available_count() + u128::from(pool.active_allocated_count()),
                total
            );

            // Invariant 3: Canonical disjoint non-adjacent free ranges.
            for pair in pool.free_ranges().windows(2) {
                prop_assert!(pair[0].start <= pair[0].end);
                prop_assert!(pair[0].end.saturating_add(1) < pair[1].start);
            }
        }

        // Invariant 4: Deterministic NOSR round-trip.
        let persisted = pool.to_persisted();
        let bytes1 = encode_id_pool_state("prop-id", &persisted).must("encode 1");
        let bytes2 = encode_id_pool_state("prop-id", &persisted).must("encode 2");
        prop_assert_eq!(&bytes1, &bytes2);
        let decoded = decode_id_pool_state("rm_id_pool/prop-id", &bytes1).must("decode");
        let rebuilt = IdPool::from_config_and_state(cfg, decoded).must("rebuild");
        prop_assert_eq!(rebuilt, pool);
    }

    #[test]
    fn prop_ip_pool_coalescing_exact(
        is_v6 in any::<bool>(),
        has_exclusion in any::<bool>(),
        req_lens in prop::collection::vec(0u8..5, 1..40),
        perm_seed in prop::collection::vec(0usize..100, 1..40),
    ) {
        let (cfg, base_len) = if is_v6 {
            let excl = if has_exclusion {
                vec!["2001:db8:100::/53".to_owned()]
            } else {
                Vec::new()
            };
            (
                IpPoolConfig::from_cidr_strings(
                    "prop-v6",
                    IpFamily::V6,
                    &["2001:db8:100::/48".to_owned()],
                    &excl,
                    ShrinkPolicy::Reject,
                )
                .must("v6 cfg"),
                48u8,
            )
        } else {
            let excl = if has_exclusion {
                vec!["10.200.0.0/29".to_owned()]
            } else {
                Vec::new()
            };
            (
                IpPoolConfig::from_cidr_strings(
                    "prop-v4",
                    IpFamily::V4,
                    &["10.200.0.0/24".to_owned()],
                    &excl,
                    ShrinkPolicy::Reject,
                )
                .must("v4 cfg"),
                24u8,
            )
        };

        let mut pool = IpPool::new(cfg.clone()).must("ip pool");
        let initial_free = pool.free_blocks();
        let initial_cap = pool.total_capacity();
        let mut allocated_keys = Vec::new();

        for (idx, delta) in req_lens.into_iter().enumerate() {
            // Mix prefix lengths (e.g. /25..=/32 for v4, /49..=/128 for v6).
            let target_len = if is_v6 && delta == 4 {
                127
            } else if !is_v6 && delta == 4 {
                32
            } else {
                base_len + 1 + (delta * 2)
            };
            let key = format!("alloc-{idx}");
            if let Ok(prefix) = pool.allocate(&key, Some("/svc[name='s']"), target_len, None) {
                prop_assert_eq!(prefix.prefix_len, target_len);
                allocated_keys.push(key);
            }
        }

        // Check zero overlap among all active allocations + free blocks, and exact capacity sum.
        let mut all_blocks: Vec<CidrPrefix> =
            pool.allocations().values().map(|a| a.prefix).collect();
        all_blocks.extend(pool.free_blocks());
        all_blocks.sort_by_key(|b| (b.range().start, b.range().end));
        for pair in all_blocks.windows(2) {
            prop_assert!(!pair[0].overlaps(pair[1]));
        }
        let allocated_sum: u128 = pool
            .allocations()
            .values()
            .fold(0u128, |acc, a| acc.saturating_add(a.prefix.saturating_size()));
        prop_assert_eq!(pool.available_count() + allocated_sum, initial_cap);

        // Deterministically permute release order and verify exact coalescing back to initial_free!
        for &seed in perm_seed.iter().cycle() {
            if allocated_keys.is_empty() {
                break;
            }
            let pick = seed % allocated_keys.len();
            let key = allocated_keys.swap_remove(pick);
            let _ = pool.release_owned(&key, "/svc[name='s']");
        }

        prop_assert_eq!(pool.free_blocks(), initial_free);
        prop_assert_eq!(pool.available_count(), initial_cap);
    }

    #[test]
    fn prop_ip_no_panic_fuzz(
        arbitrary_text in "\\PC{0,64}",
        arbitrary_bytes in prop::collection::vec(any::<u8>(), 0..96),
        offset in any::<u16>(),
        start in any::<u32>(),
        span in 0u32..2048,
    ) {
        if let Ok(cidr) = CidrPrefix::parse(&arbitrary_text) {
            let _ = cidr.host_address(u128::from(offset));
            let round = CidrPrefix::parse(&cidr.to_string()).must("canonical reparse");
            prop_assert_eq!(round, cidr);
        }
        let _ = decode_id_pool_state("rm_id_pool/fuzz", &arbitrary_bytes);
        let _ = decode_ip_pool_state("rm_ip_pool/fuzz", &arbitrary_bytes);

        let end = start.saturating_add(span);
        let interval = IpInterval {
            start: u128::from(start),
            end: u128::from(end),
        };
        let cidrs = interval_to_cidrs(IpFamily::V4, interval);
        prop_assert!(!cidrs.is_empty());
        prop_assert_eq!(cidrs.first().map(|c| c.range().start), Some(interval.start));
        prop_assert_eq!(cidrs.last().map(|c| c.range().end), Some(interval.end));
    }
}
