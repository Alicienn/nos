//! Acceptance tests (WP1010T) for the LSA placement map: which lower NOS node owns which
//! network device, uniqueness rules, hot reload and top-node checks.
//!
//! Written against contract `WP1001` section 4 and the skeleton of `nos_devices::lsa`.
//! All identifiers are drawn at random at run time.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_devices::inventory::{CredentialsSource, Device};
use nos_devices::lsa::{
    DeviceRule, LowerNodeId, LowerNodeMap, LsaError, NOS_LOWER_PROFILE, ReloadableLowerNodeMap,
    check_cluster_names, validate_top_inventory,
};
use nos_store::engine::DeviceId;

const FINGERPRINT: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

/// Random lowercase hexadecimal token (16 characters) drawn at run time.
fn random() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    h.write_u128(nanos);
    format!("{:016x}", h.finish())
}

/// Unwraps a `Result`, citing the context.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context}: {e:?}"))
}

fn dev(name: &str) -> DeviceId {
    ok(DeviceId::new(name), "device id")
}

fn lower_id(name: &str) -> LowerNodeId {
    ok(LowerNodeId::new(name), "lower node id")
}

fn device_with_profile(name: &str, profile: &str) -> Device {
    ok(
        Device::new(
            name,
            "192.0.2.10",
            profile,
            CredentialsSource::Environment {
                user: "NOS_TEST_USER".to_owned(),
                password: "NOS_TEST_PASSWORD".to_owned(),
            },
            FINGERPRINT,
        ),
        "device",
    )
}

/// One YAML node block with its cluster and its rules (`kind: value` lines).
fn node_yaml(name: &str, cluster: &str, address: Option<&str>, rules: &[(&str, &str)]) -> String {
    let mut out = format!("  - name: {name}\n    cluster: {cluster}\n");
    if let Some(a) = address {
        out.push_str(&format!("    address: {a}\n"));
    }
    if rules.is_empty() {
        out.push_str("    devices: []\n");
    } else {
        out.push_str("    devices:\n");
        for (kind, value) in rules {
            out.push_str(&format!("      - {kind}: \"{value}\"\n"));
        }
    }
    out
}

fn map_yaml(nodes: &[String]) -> String {
    format!("lower_nodes:\n{}", nodes.concat())
}

fn parse(yaml: &str) -> LowerNodeMap {
    ok(LowerNodeMap::from_yaml(yaml), "map parse")
}

#[test]
fn lmp_map_with_two_lower_nodes_is_parsed() {
    // requirement: NSO-HA-LSA-02
    let (a, b) = (
        format!("lower-a{}", random()),
        format!("lower-b{}", random()),
    );
    let (ca, cb) = (format!("ca{}", random()), format!("cb{}", random()));
    let exact = format!("pe{}", random());
    let prefix = format!("e{}-", random());
    let yaml = map_yaml(&[
        node_yaml(&a, &ca, Some("192.0.2.21"), &[("exact", &exact)]),
        node_yaml(&b, &cb, None, &[("prefix", &prefix)]),
    ]);
    let map = parse(&yaml);
    let nodes = map.nodes();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].id.as_str(), a);
    assert_eq!(nodes[1].id.as_str(), b);
    assert_eq!(nodes[0].cluster, ca);
    assert_eq!(nodes[1].cluster, cb);
    assert_eq!(nodes[0].address.as_deref(), Some("192.0.2.21"));
    assert_eq!(nodes[1].address, None);
    assert_eq!(nodes[0].rules, vec![DeviceRule::Exact(exact)]);
    assert_eq!(nodes[1].rules, vec![DeviceRule::Prefix(prefix)]);
    assert_eq!(nodes[0].inventory_device.as_str(), a);
    assert!(map.node(&lower_id(&b)).is_some());
    assert!(
        map.node(&lower_id(&format!("missing{}", random())))
            .is_none()
    );
}

#[test]
fn lmp_device_matches_an_exact_name() {
    // requirement: NSO-HA-LSA-03
    let (a, b) = (format!("la{}", random()), format!("lb{}", random()));
    let (x, y) = (format!("pe{}", random()), format!("pe{}", random()));
    let yaml = map_yaml(&[
        node_yaml(&a, "c1", None, &[("exact", &x)]),
        node_yaml(&b, "c2", None, &[("exact", &y)]),
    ]);
    let map = parse(&yaml);
    let entry = ok(map.lower_node_for(&dev(&y)), "placement");
    assert_eq!(entry.id.as_str(), b);
    let entry = ok(map.lower_node_for(&dev(&x)), "placement");
    assert_eq!(entry.id.as_str(), a);
}

#[test]
fn lmp_device_matches_a_prefix_pattern() {
    // requirement: NSO-HA-LSA-03
    let (a, b) = (format!("la{}", random()), format!("lb{}", random()));
    let r = random();
    let edge = format!("edge{r}-");
    let core = format!("core{r}-?");
    let yaml = map_yaml(&[
        node_yaml(&a, "c1", None, &[("prefix", &edge)]),
        node_yaml(&b, "c2", None, &[("pattern", &core)]),
    ]);
    let map = parse(&yaml);
    let e1 = dev(&format!("{edge}{}", random()));
    assert_eq!(ok(map.lower_node_for(&e1), "prefix").id.as_str(), a);
    let c1 = dev(&format!("core{r}-7"));
    assert_eq!(ok(map.lower_node_for(&c1), "pattern").id.as_str(), b);
    // `?` is exactly one character: zero or two characters are not placed.
    for name in [format!("core{r}-"), format!("core{r}-77")] {
        assert!(
            matches!(
                map.lower_node_for(&dev(&name)),
                Err(LsaError::NoLowerNode { .. })
            ),
            "{name} must not be placed"
        );
    }
    // A name outside every pattern is not placed.
    let other = dev(&format!("other{}", random()));
    assert!(matches!(
        map.lower_node_for(&other),
        Err(LsaError::NoLowerNode { .. })
    ));
}

#[test]
fn lmp_device_without_a_lower_node_is_an_error() {
    // requirement: NSO-HA-LSA-03
    let exact = format!("pe{}", random());
    let map = parse(&map_yaml(&[node_yaml(
        "lower-1",
        "c1",
        None,
        &[("exact", &exact)],
    )]));
    let missing = format!("unknown{}", random());
    match map.lower_node_for(&dev(&missing)) {
        Err(LsaError::NoLowerNode { device }) => assert_eq!(device.as_str(), missing),
        other => panic!("expected NoLowerNode, got {other:?}"),
    }
    let message = match map.lower_node_for(&dev(&missing)) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("must fail"),
    };
    assert!(message.contains(&missing));
    // An empty map places nothing.
    let empty = parse("lower_nodes: []\n");
    assert!(matches!(
        empty.lower_node_for(&dev(&missing)),
        Err(LsaError::NoLowerNode { .. })
    ));
}

#[test]
fn lmp_device_matching_two_lower_nodes_is_an_error() {
    // requirement: NSO-HA-LSA-02
    let (a, b) = (format!("la{}", random()), format!("lb{}", random()));
    let r = random();
    let name = format!("edge{r}-1");
    let yaml = map_yaml(&[
        node_yaml(&a, "c1", None, &[("prefix", &format!("edge{r}-"))]),
        node_yaml(&b, "c2", None, &[("exact", &name)]),
    ]);
    let map = parse(&yaml);
    match map.lower_node_for(&dev(&name)) {
        Err(LsaError::AmbiguousPlacement {
            device,
            first,
            second,
        }) => {
            assert_eq!(device.as_str(), name);
            assert_eq!(first.as_str(), a);
            assert_eq!(second.as_str(), b);
        }
        other => panic!("expected AmbiguousPlacement, got {other:?}"),
    }
    // The grouping fails as a whole when one device is ambiguous.
    let fine = dev(&format!("edge{r}-2"));
    let grouped = map.group_by_lower_node(&[fine, dev(&name)]);
    assert!(matches!(grouped, Err(LsaError::AmbiguousPlacement { .. })));
}

#[test]
fn lmp_duplicate_lower_node_name_is_rejected() {
    // requirement: NSO-HA-LSA-02
    let n = format!("lower{}", random());
    let yaml = map_yaml(&[
        node_yaml(&n, "c1", None, &[("exact", "x1")]),
        node_yaml(&n, "c2", None, &[("exact", "x2")]),
    ]);
    match LowerNodeMap::from_yaml(&yaml) {
        Err(LsaError::DuplicateLowerNode { lower_node }) => assert_eq!(lower_node, n),
        other => panic!("expected DuplicateLowerNode, got {other:?}"),
    }
}

#[test]
fn lmp_top_inventory_refuses_a_direct_device() {
    // requirement: NSO-HA-LSA-02
    let good = format!("lower{}", random());
    let direct = format!("router{}", random());
    let ok_list = [device_with_profile(&good, NOS_LOWER_PROFILE)];
    assert!(validate_top_inventory(&ok_list).is_ok());
    assert!(validate_top_inventory(&[]).is_ok());
    let list = [
        device_with_profile(&good, NOS_LOWER_PROFILE),
        device_with_profile(&direct, "some-router-profile"),
    ];
    match validate_top_inventory(&list) {
        Err(LsaError::DirectDeviceInTopInventory { device, profile }) => {
            assert_eq!(device.as_str(), direct);
            assert_eq!(profile, "some-router-profile");
        }
        other => panic!("expected DirectDeviceInTopInventory, got {other:?}"),
    }
}

#[test]
fn lmp_group_by_lower_node_keeps_the_order_of_first_appearance() {
    // requirement: NSO-HA-LSA-04
    let (a, b) = (format!("la{}", random()), format!("lb{}", random()));
    let r = random();
    let yaml = map_yaml(&[
        node_yaml(&a, "c1", None, &[("prefix", &format!("a{r}-"))]),
        node_yaml(&b, "c2", None, &[("prefix", &format!("b{r}-"))]),
    ]);
    let map = parse(&yaml);
    // Devices of `b` appear first, `a` second; a repeated id is deduplicated.
    let b1 = dev(&format!("b{r}-9"));
    let a2 = dev(&format!("a{r}-2"));
    let b0 = dev(&format!("b{r}-1"));
    let a1 = dev(&format!("a{r}-1"));
    let input = [b1.clone(), a2.clone(), b0.clone(), a1.clone(), b1.clone()];
    let placements = ok(map.group_by_lower_node(&input), "grouping");
    assert_eq!(placements.len(), 2);
    assert_eq!(placements[0].lower_node.as_str(), b);
    assert_eq!(placements[0].devices, vec![b1, b0]);
    assert_eq!(placements[1].lower_node.as_str(), a);
    assert_eq!(placements[1].devices, vec![a2, a1]);
    assert_eq!(ok(map.group_by_lower_node(&input), "again"), placements);
    assert!(ok(map.group_by_lower_node(&[]), "empty").is_empty());
}

#[test]
fn lmp_invalid_reload_keeps_the_old_map() {
    // requirement: NSO-HA-LSA-03
    let x = format!("pe{}", random());
    let valid = map_yaml(&[node_yaml("lower-old", "c1", None, &[("exact", &x)])]);
    let mut map = parse(&valid);
    let before = map.clone();
    let broken = format!(
        "lower_nodes:\n  - name: lower-new\n    unknown_{}: 1\n",
        random()
    );
    assert!(map.reload_from_yaml(&broken).is_err());
    assert!(map.reload_from_yaml("invalid: [").is_err());
    assert_eq!(map, before);
    // A valid reload replaces the map atomically.
    let y = format!("pe{}", random());
    let next = map_yaml(&[node_yaml("lower-new", "c9", None, &[("exact", &y)])]);
    ok(map.reload_from_yaml(&next), "valid reload");
    assert_eq!(map.nodes().len(), 1);
    assert_eq!(map.nodes()[0].id.as_str(), "lower-new");
    // Same behaviour for the shared holder.
    let holder = ReloadableLowerNodeMap::new(before.clone());
    assert!(holder.reload_from_yaml(&broken).is_err());
    assert_eq!(holder.current(), before);
    ok(holder.reload_from_yaml(&next), "holder reload");
    assert_eq!(holder.current().nodes()[0].id.as_str(), "lower-new");
}

#[test]
fn lmp_map_file_with_a_secret_is_rejected() {
    // requirement: BRIEF-SEC-1
    for key in ["password", "secret", "token", "key"] {
        let value = format!("v{}", random());
        let yaml = format!(
            "lower_nodes:\n  - name: lower-1\n    cluster: c1\n    {key}: {value}\n    devices: []\n"
        );
        match LowerNodeMap::from_yaml(&yaml) {
            Err(e @ LsaError::ForbiddenSecretKey { .. }) => {
                if let LsaError::ForbiddenSecretKey { key: reported } = &e {
                    assert!(
                        reported.eq_ignore_ascii_case(key),
                        "reported key {reported}"
                    );
                }
                assert!(!e.to_string().contains(&value), "Display leaks the value");
                assert!(!format!("{e:?}").contains(&value), "Debug leaks the value");
            }
            other => panic!("expected ForbiddenSecretKey for {key}, got {other:?}"),
        }
    }
}

#[test]
fn lmp_top_and_lower_cluster_names_must_differ() {
    // requirement: NSO-HA-LSA-06
    let (ca, cb) = (format!("ca{}", random()), format!("cb{}", random()));
    let yaml = map_yaml(&[
        node_yaml("lower-a", &ca, None, &[("exact", "x1")]),
        node_yaml("lower-b", &cb, None, &[("exact", "x2")]),
    ]);
    let map = parse(&yaml);
    let top = format!("top{}", random());
    assert!(check_cluster_names(&top, &map).is_ok());
    match check_cluster_names(&cb, &map) {
        Err(LsaError::DuplicateClusterName {
            cluster,
            lower_node,
        }) => {
            assert_eq!(cluster, cb);
            assert_eq!(lower_node.as_str(), "lower-b");
        }
        other => panic!("expected DuplicateClusterName, got {other:?}"),
    }
    assert!(matches!(
        check_cluster_names("", &map),
        Err(LsaError::InvalidMap { .. })
    ));
}
