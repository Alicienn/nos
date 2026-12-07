//! Integration tests for `AllocationOverlay`, 1-pass FASTMAP coupling, `ServiceFreshness`,
//! `ServiceTransactionAccess`, and XML template XPath functions (`WP-F3-2`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_xml};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_services::cycle::{CycleEntry, CycleServices, OperationService};
use nos_services::errors::ServiceError;
use nos_services::memory::{
    DevicesState, IdInstance, ServiceFreshness, ServiceMemory, plan_annexes,
};
use nos_services::resource_manager::id_pool::{IdPoolConfig, IdRange};
use nos_services::resource_manager::ip_pool::{CidrPrefix, IpFamily, IpPoolConfig};
use nos_services::resource_manager::overlay::AllocationOverlay;
use nos_services::resource_manager::store::{
    RM_ID_POOL_ANNEX_PREFIX, RM_IP_POOL_ANNEX_PREFIX, decode_id_pool_state, decode_ip_pool_state,
    id_pool_annex_key, ip_pool_annex_key,
};
use nos_services::resource_manager::{
    AllocationStrategy, PoolKind, ResourceManagerError, ResourceManagerState, ShrinkPolicy,
};
use nos_services::servicepoint::{
    CallbackContext, CallbackResult, ExternalCallbackError, ExternalServiceCallback,
    FutureCallback, Implementation, KeyBatch, NodeDescription, ServicePointRegistry,
    ServiceTransactionAccess, TemplateParameters, create_read_only_sandbox_with_resources,
};
use nos_services::template::Template;
use nos_services::template::evaluation::SchemasProvider;
use nos_store::engine::{CommitNumber, DeviceChange, Store, Timestamp};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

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

const MODULE_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

const MODULE_DEVICE: &str = r#"module pe-router {
  yang-version 1.1;
  namespace "urn:nos:test:pe";
  prefix pe;
  container router {
    leaf rd { type string; }
    list subinterface {
      key "name";
      leaf name { type string; }
      leaf vlan-id { type uint32; }
      leaf ipv4-cidr { type string; }
      leaf pe-ip { type string; }
      leaf ce-ip { type string; }
      leaf seen-vlan { type string; }
      leaf seen-cidr { type string; }
    }
  }
}
"#;

const MODULE_SERVICE: &str = r#"module l3vpn-rm {
  yang-version 1.1;
  namespace "urn:nos:test:l3vpn-rm";
  prefix vpn;
  import tailf-ncs { prefix ncs; }

  list l3vpn {
    key "name";
    ncs:servicepoint "l3vpn-xml";
    leaf name { type string; }
    leaf requested-rd { type string; }
    list site {
      key "id";
      leaf id { type string; }
      leaf device { type string; mandatory true; }
      leaf requested-vlan { type string; }
      leaf requested-p2p { type string; }
    }
  }

  list pyvpn {
    key "name";
    ncs:servicepoint "l3vpn-py";
    leaf name { type string; }
    leaf pool-override { type string; }
    list site {
      key "id";
      leaf id { type string; }
      leaf device { type string; mandatory true; }
    }
  }
}
"#;

const L3VPN_XML_TEMPLATE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
  <?set RD_VAL = {rm-id('rd-pool', concat('rd-', string(name)), string(requested-rd))}?>
  <devices xmlns="http://tail-f.com/ns/ncs">
    <?foreach {site}?>
      <?set VLAN = {rm-id('vlans', concat(string(../name), '-', string(id), '-vlan'), string(requested-vlan))}?>
      <?set P2P = {rm-ip('pe-ce-v4', concat(string(../name), '-', string(id), '-p2p'), 30, string(requested-p2p))}?>
      <device>
        <name>{device}</name>
        <config>
          <router xmlns="urn:nos:test:pe">
            <rd>65000:{$RD_VAL}</rd>
            <subinterface>
              <name>Gi0/0.{$VLAN}</name>
              <vlan-id>{$VLAN}</vlan-id>
              <ipv4-cidr>{$P2P}</ipv4-cidr>
              <pe-ip>{rm-ip-host($P2P, 1)}</pe-ip>
              <ce-ip>{rm-ip-host($P2P, 2)}</ce-ip>
              <seen-vlan>{rm-read-id('vlans', concat(string(../name), '-', string(id), '-vlan'))}</seen-vlan>
              <seen-cidr>{rm-read-ip('pe-ce-v4', concat(string(../name), '-', string(id), '-p2p'))}</seen-cidr>
            </subinterface>
          </router>
        </config>
      </device>
    <?end?>
  </devices>
</config-template>"#;

struct TestSchemas {
    device_schema: Arc<YangContext>,
    devices: Vec<String>,
}

impl SchemasProvider for TestSchemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.devices
            .iter()
            .any(|d| d == device)
            .then(|| Arc::clone(&self.device_schema))
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.devices
            .iter()
            .any(|d| d == device)
            .then(|| "test-pe".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.devices.clone()
    }
}

fn compile_schema(modules: &[&str]) -> Arc<YangContext> {
    let mut b = ContextBuilder::new();
    for m in modules {
        b = b.add_module_text(m, FormatSource::Yang).must("yang text");
    }
    Arc::new(b.compile().must("compile yang"))
}

fn default_pool_configs() -> (Vec<IdPoolConfig>, Vec<IpPoolConfig>) {
    let id_configs = vec![
        IdPoolConfig {
            name: "rd-pool".to_owned(),
            ranges: vec![IdRange { start: 1, end: 50 }],
            exclusions: Vec::new(),
            strategy: AllocationStrategy::FirstFit,
            shrink_policy: ShrinkPolicy::Reject,
        },
        IdPoolConfig {
            name: "vlans".to_owned(),
            ranges: vec![IdRange {
                start: 100,
                end: 110,
            }],
            exclusions: Vec::new(),
            strategy: AllocationStrategy::FirstFit,
            shrink_policy: ShrinkPolicy::Reject,
        },
    ];
    let ip_configs = vec![
        IpPoolConfig::from_cidr_strings(
            "pe-ce-v4",
            IpFamily::V4,
            &["10.100.0.0/24".to_owned()],
            &[],
            ShrinkPolicy::Reject,
        )
        .must("v4 pool"),
    ];
    (id_configs, ip_configs)
}

/// Loads `AllocationOverlay` from `Store` with exact `CommitNumber` versions per pool annex.
fn load_overlay_from_store(
    store: &Store,
    id_configs: Vec<IdPoolConfig>,
    ip_configs: Vec<IpPoolConfig>,
) -> AllocationOverlay {
    let mut id_persisted = BTreeMap::new();
    let mut ip_persisted = BTreeMap::new();
    let mut versions: BTreeMap<String, Option<CommitNumber>> = BTreeMap::new();

    for cfg in &id_configs {
        let key = id_pool_annex_key(&cfg.name);
        let ver = store.commit_number_annex(&key).must("commit num");
        versions.insert(key.clone(), ver);
        if let Some(bytes) = store.read_annex(&key).must("read annex") {
            id_persisted.insert(
                cfg.name.clone(),
                decode_id_pool_state(&key, &bytes).must("decode id"),
            );
        }
    }
    for cfg in &ip_configs {
        let key = ip_pool_annex_key(&cfg.name);
        let ver = store.commit_number_annex(&key).must("commit num");
        versions.insert(key.clone(), ver);
        if let Some(bytes) = store.read_annex(&key).must("read annex") {
            ip_persisted.insert(
                cfg.name.clone(),
                decode_ip_pool_state(&key, &bytes).must("decode ip"),
            );
        }
    }

    let state = ResourceManagerState::from_configs_and_persisted(
        id_configs,
        ip_configs,
        id_persisted,
        ip_persisted,
    )
    .must("state");
    AllocationOverlay::new(state).with_pool_versions(versions)
}

/// Commits service annexes + resource annexes atomically into `store`, enforcing `ServiceFreshness`.
fn commit_plan_to_store(
    store: &Store,
    plan: &nos_services::cycle::PlanService,
    freshness: &ServiceFreshness,
    ts: u64,
) -> Result<CommitNumber, ServiceError> {
    for (key, expected) in &freshness.annexes {
        let actual = store
            .commit_number_annex(key)
            .map_err(|e| ServiceError::MemoryStorage {
                reason: e.to_string(),
            })?;
        if actual != *expected {
            return Err(ServiceError::ServiceConflict {
                element: format!("annex {key}"),
            });
        }
    }
    let mut annexes = plan_annexes(plan)?;
    for write in &plan.resource_annexes().writes {
        annexes.removals.retain(|k| k != &write.key);
        annexes.writes.retain(|w| w.key != write.key);
        annexes.writes.push(write.clone());
    }
    for rem in &plan.resource_annexes().removals {
        annexes.writes.retain(|w| w.key != *rem);
        if !annexes.removals.contains(rem) {
            annexes.removals.push(rem.clone());
        }
    }

    let mut tx = store.writing().map_err(|e| ServiceError::MemoryStorage {
        reason: e.to_string(),
    })?;
    for w in annexes.writes {
        tx.add(DeviceChange::Annex {
            key: w.key,
            bytes: Some(w.bytes),
        })
        .map_err(|e| ServiceError::MemoryStorage {
            reason: e.to_string(),
        })?;
    }
    for r in annexes.removals {
        tx.add(DeviceChange::Annex {
            key: r,
            bytes: None,
        })
        .map_err(|e| ServiceError::MemoryStorage {
            reason: e.to_string(),
        })?;
    }
    tx.validate("noc".to_owned(), "service+rm".to_owned(), Timestamp(ts))
        .map_err(|e| ServiceError::MemoryStorage {
            reason: e.to_string(),
        })
}

fn setup_xml_cycle() -> (CycleServices, Arc<YangContext>, Arc<YangContext>) {
    let dev_schema = compile_schema(&[MODULE_DEVICE]);
    let svc_schema = compile_schema(&[MODULE_NCS, MODULE_SERVICE]);
    let registry = Arc::new(ServicePointRegistry::new());
    let tpl = Template::parse("l3vpn-xml.xml", L3VPN_XML_TEMPLATE).must("parse xml template");
    registry
        .record("l3vpn-xml", Implementation::OnlyTemplate(Arc::new(tpl)))
        .must("register template");
    let provider: Arc<dyn SchemasProvider> = Arc::new(TestSchemas {
        device_schema: Arc::clone(&dev_schema),
        devices: vec!["pe1".to_owned(), "pe2".to_owned(), "pe3".to_owned()],
    });
    (
        CycleServices::new(registry, provider),
        dev_schema,
        svc_schema,
    )
}

#[test]
fn dry_run_allocates_without_persisting_and_full_fastmap_lifecycle_sweeps_and_coalesces() {
    let store = Store::in_memory().must("in-memory store");
    let (cycle, _dev_schema, svc_schema) = setup_xml_cycle();
    let (id_cfgs, ip_cfgs) = default_pool_configs();

    let xml_create = r#"
      <l3vpn xmlns="urn:nos:test:l3vpn-rm">
        <name>ACME</name>
        <site><id>paris</id><device>pe1</device></site>
        <site><id>lyon</id><device>pe2</device></site>
        <site><id>marseille</id><device>pe3</device></site>
      </l3vpn>
    "#;
    let data_create = decoder_xml(
        &svc_schema,
        xml_create.as_bytes(),
        &DecodingOptions::default(),
    )
    .must("xml");
    let inst =
        IdInstance::from_path(&DataPath::parse("/l3vpn-rm:l3vpn[name='ACME']").must("inst path"));
    let configs = DevicesState::new();
    let memory = ServiceMemory::new_value();

    // 1. DRY-RUN: evaluate in 1 pass, inspect real VLANs & /30s on PE1..PE3, drop overlay -> 0 bytes in store!
    {
        let dry_overlay = Arc::new(Mutex::new(load_overlay_from_store(
            &store,
            id_cfgs.clone(),
            ip_cfgs.clone(),
        )));
        let dry_plan = cycle
            .compute_with_resources(
                &CycleEntry {
                    data: &data_create,
                    configs: &configs,
                    memory: &memory,
                    operations: &[OperationService::Create {
                        instance: inst.clone(),
                        point: "l3vpn-xml".to_owned(),
                    }],
                },
                &dry_overlay,
            )
            .must("dry-run compute");

        let pe1_xml = encoder_xml(
            dry_plan.targets().get("pe1").must("pe1 target"),
            &EncodingOptions::default(),
        );
        // Sites sorted alphabetically by key `id`: lyon(pe2)=100/.0, marseille(pe3)=101/.4, paris(pe1)=102/.8
        assert!(pe1_xml.contains("<rd>65000:1</rd>"), "got: {pe1_xml}");
        assert!(pe1_xml.contains("<vlan-id>102</vlan-id>"), "got: {pe1_xml}");
        assert!(
            pe1_xml.contains("<ipv4-cidr>10.100.0.8/30</ipv4-cidr>"),
            "got: {pe1_xml}"
        );
        assert!(
            pe1_xml.contains("<pe-ip>10.100.0.9</pe-ip>"),
            "got: {pe1_xml}"
        );
        assert!(
            pe1_xml.contains("<ce-ip>10.100.0.10</ce-ip>"),
            "got: {pe1_xml}"
        );
        assert!(
            pe1_xml.contains("<seen-vlan>102</seen-vlan>"),
            "got: {pe1_xml}"
        );
        assert!(
            pe1_xml.contains("<seen-cidr>10.100.0.8/30</seen-cidr>"),
            "got: {pe1_xml}"
        );
    }
    assert!(
        store
            .annex_keys(RM_ID_POOL_ANNEX_PREFIX)
            .must("keys")
            .is_empty()
    );
    assert!(
        store
            .annex_keys(RM_IP_POOL_ANNEX_PREFIX)
            .must("keys")
            .is_empty()
    );

    // 2. REAL COMMIT (Create): deterministic identical allocation, persisted atomically.
    let overlay_c1 = Arc::new(Mutex::new(load_overlay_from_store(
        &store,
        id_cfgs.clone(),
        ip_cfgs.clone(),
    )));
    let plan_c1 = cycle
        .compute_with_resources(
            &CycleEntry {
                data: &data_create,
                configs: &configs,
                memory: &memory,
                operations: &[OperationService::Create {
                    instance: inst.clone(),
                    point: "l3vpn-xml".to_owned(),
                }],
            },
            &overlay_c1,
        )
        .must("commit compute");
    assert_eq!(plan_c1.resource_annexes().writes.len(), 3); // rd-pool, vlans, pe-ce-v4
    let mut freshness_c1 = ServiceFreshness::default();
    overlay_c1
        .lock()
        .must("lock")
        .record_freshness(&mut freshness_c1);
    commit_plan_to_store(&store, &plan_c1, &freshness_c1, 1_000).must("commit 1");

    let configs_after_c1 = plan_c1.targets().clone();
    let mem_after_c1 = plan_c1.memory_after().clone();

    // 3. MODIFY: remove site `marseille` (101, 10.100.0.4/30) and keep `lyon` + `paris`.
    let xml_modify = r#"
      <l3vpn xmlns="urn:nos:test:l3vpn-rm">
        <name>ACME</name>
        <site><id>paris</id><device>pe1</device></site>
        <site><id>lyon</id><device>pe2</device></site>
      </l3vpn>
    "#;
    let data_modify = decoder_xml(
        &svc_schema,
        xml_modify.as_bytes(),
        &DecodingOptions::default(),
    )
    .must("xml");
    let overlay_m = Arc::new(Mutex::new(load_overlay_from_store(
        &store,
        id_cfgs.clone(),
        ip_cfgs.clone(),
    )));
    let plan_m = cycle
        .compute_with_resources(
            &CycleEntry {
                data: &data_modify,
                configs: &configs_after_c1,
                memory: &mem_after_c1,
                operations: &[OperationService::Modify {
                    instance: inst.clone(),
                    point: "l3vpn-xml".to_owned(),
                }],
            },
            &overlay_m,
        )
        .must("modify compute");

    {
        let ov = overlay_m.lock().must("lock");
        // Lyon (100, .0/30) and Paris (102, .8/30) kept their exact IDs/IPs; Marseille (101, .4/30) swept!
        assert_eq!(ov.state().read_id("vlans", "ACME-lyon-vlan"), Ok(Some(100)));
        assert_eq!(ov.state().read_id("vlans", "ACME-marseille-vlan"), Ok(None));
        assert_eq!(
            ov.state().read_id("vlans", "ACME-paris-vlan"),
            Ok(Some(102))
        );
        assert_eq!(
            ov.state().read_ip("pe-ce-v4", "ACME-marseille-p2p"),
            Ok(None)
        );
    }
    let mut freshness_m = ServiceFreshness::default();
    overlay_m
        .lock()
        .must("lock")
        .record_freshness(&mut freshness_m);
    commit_plan_to_store(&store, &plan_m, &freshness_m, 2_000).must("commit modify");

    let mut configs_after_m = configs_after_c1;
    for (dev, target) in plan_m.targets() {
        configs_after_m.insert(dev.clone(), target.clone());
    }
    let mem_after_m = plan_m.memory_after().clone();

    // 4. DELETE: releases all remaining allocations for ACME, coalesces 10.100.0.0/24 completely,
    // and removes the now-empty pool annexes from `store`.
    let empty_data = DataTree::new(Arc::clone(&svc_schema));
    let overlay_d = Arc::new(Mutex::new(load_overlay_from_store(
        &store,
        id_cfgs.clone(),
        ip_cfgs.clone(),
    )));
    let plan_d = cycle
        .compute_with_resources(
            &CycleEntry {
                data: &empty_data,
                configs: &configs_after_m,
                memory: &mem_after_m,
                operations: &[OperationService::Delete {
                    instance: inst.clone(),
                }],
            },
            &overlay_d,
        )
        .must("delete compute");

    {
        let ov = overlay_d.lock().must("lock");
        let v4_pool = ov.state().ip_pool("pe-ce-v4").must("pe-ce-v4");
        assert_eq!(
            v4_pool.free_blocks(),
            vec![CidrPrefix::parse("10.100.0.0/24").must("cidr")]
        );
        assert_eq!(v4_pool.available_count(), 256);
    }
    assert_eq!(plan_d.resource_annexes().removals.len(), 3);
    let mut freshness_d = ServiceFreshness::default();
    overlay_d
        .lock()
        .must("lock")
        .record_freshness(&mut freshness_d);
    commit_plan_to_store(&store, &plan_d, &freshness_d, 3_000).must("commit delete");

    assert!(
        store
            .annex_keys(RM_ID_POOL_ANNEX_PREFIX)
            .must("keys")
            .is_empty()
    );
    assert!(
        store
            .annex_keys(RM_IP_POOL_ANNEX_PREFIX)
            .must("keys")
            .is_empty()
    );
}

#[test]
fn concurrent_pool_conflict_detected_by_freshness_and_owner_mismatch_rejected() {
    let store = Store::in_memory().must("in-memory store");
    let (cycle, _dev_schema, svc_schema) = setup_xml_cycle();
    let (id_cfgs, ip_cfgs) = default_pool_configs();

    let mk_data = |name: &str| {
        let xml = format!(
            r#"<l3vpn xmlns="urn:nos:test:l3vpn-rm">
                 <name>{name}</name>
                 <site><id>s1</id><device>pe1</device></site>
               </l3vpn>"#
        );
        decoder_xml(&svc_schema, xml.as_bytes(), &DecodingOptions::default()).must("xml")
    };

    // Two concurrent transactions snapshot `store` at commit 0 (before any pool annex exists).
    let ov_a = Arc::new(Mutex::new(load_overlay_from_store(
        &store,
        id_cfgs.clone(),
        ip_cfgs.clone(),
    )));
    let ov_b = Arc::new(Mutex::new(load_overlay_from_store(
        &store,
        id_cfgs.clone(),
        ip_cfgs.clone(),
    )));

    let data_a = mk_data("VPN-A");
    let inst_a =
        IdInstance::from_path(&DataPath::parse("/l3vpn-rm:l3vpn[name='VPN-A']").must("path"));
    let plan_a = cycle
        .compute_with_resources(
            &CycleEntry {
                data: &data_a,
                configs: &DevicesState::new(),
                memory: &ServiceMemory::new_value(),
                operations: &[OperationService::Create {
                    instance: inst_a,
                    point: "l3vpn-xml".to_owned(),
                }],
            },
            &ov_a,
        )
        .must("compute A");

    let data_b = mk_data("VPN-B");
    let inst_b =
        IdInstance::from_path(&DataPath::parse("/l3vpn-rm:l3vpn[name='VPN-B']").must("path"));
    let plan_b = cycle
        .compute_with_resources(
            &CycleEntry {
                data: &data_b,
                configs: &DevicesState::new(),
                memory: &ServiceMemory::new_value(),
                operations: &[OperationService::Create {
                    instance: inst_b.clone(),
                    point: "l3vpn-xml".to_owned(),
                }],
            },
            &ov_b,
        )
        .must("compute B");

    // Both snapshots chose RD=1 and VLAN=100; commit A wins, commit B MUST fail ServiceFreshness!
    let mut fresh_a = ServiceFreshness::default();
    ov_a.lock().must("lock").record_freshness(&mut fresh_a);
    commit_plan_to_store(&store, &plan_a, &fresh_a, 1_000).must("commit A succeeds");

    let mut fresh_b = ServiceFreshness::default();
    ov_b.lock().must("lock").record_freshness(&mut fresh_b);
    let conflict = commit_plan_to_store(&store, &plan_b, &fresh_b, 1_001)
        .must_err("commit B must fail freshness check");
    assert!(matches!(conflict, ServiceError::ServiceConflict { .. }));

    // Also verify OwnerMismatch surfaces as typed ServiceError::ResourceManager from XML template:
    let mut ov_mismatch = load_overlay_from_store(&store, id_cfgs, ip_cfgs);
    // Pre-seed key `rd-VPN-B` owned by `/other` so `VPN-B`'s template hits OwnerMismatch!
    let other_inst =
        IdInstance::from_path(&DataPath::parse("/l3vpn-rm:l3vpn[name='OTHER']").must("path"));
    ov_mismatch
        .allocate_id(Some(&other_inst), "rd-pool", "rd-VPN-B", None)
        .must("seed other owner");
    let shared_ov = Arc::new(Mutex::new(ov_mismatch));
    let err = cycle
        .compute_with_resources(
            &CycleEntry {
                data: &data_b,
                configs: &DevicesState::new(),
                memory: &ServiceMemory::new_value(),
                operations: &[OperationService::Create {
                    instance: inst_b,
                    point: "l3vpn-xml".to_owned(),
                }],
            },
            &shared_ov,
        )
        .must_err("must reject owner mismatch");
    assert!(matches!(
        err,
        ServiceError::ResourceManager(ref rm)
            if matches!(**rm, ResourceManagerError::OwnerMismatch { kind: PoolKind::Id, .. })
    ));
}

struct MockPythonCallback;

impl ExternalServiceCallback for MockPythonCallback {
    fn create(
        &self,
        ctx: CallbackContext,
    ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
        Box::pin(async move {
            let mk_err = |cls: &str, e: ServiceError| ExternalCallbackError::Exception {
                class_name: cls.to_owned(),
                message: e.to_string(),
                trace: String::new(),
            };
            let vlan = ctx
                .access
                .allocate_id("vlans", "py-vlan-1", Some(105))
                .await
                .map_err(|e| mk_err("ResourceError", e))?;
            assert_eq!(vlan, 105);
            let read_back = ctx
                .access
                .read_id_allocation("vlans", "py-vlan-1")
                .await
                .map_err(|e| mk_err("ResourceError", e))?;
            assert_eq!(read_back, Some(105));

            let cidr = ctx
                .access
                .allocate_ip("pe-ce-v4", "py-ip-1", 31, None)
                .await
                .map_err(|e| mk_err("ResourceError", e))?;
            assert_eq!(cidr, "10.100.0.0/31");
            let read_ip = ctx
                .access
                .read_ip_allocation("pe-ce-v4", "py-ip-1")
                .await
                .map_err(|e| mk_err("ResourceError", e))?;
            assert_eq!(read_ip.as_deref(), Some("10.100.0.0/31"));

            ctx.access
                .write(
                    "/ncs:devices/device{pe1}/config/pe:router/subinterface{Gi0/0.105}/vlan-id",
                    &vlan.to_string(),
                )
                .await
                .map_err(|e| mk_err("DataError", e))?;
            ctx.access
                .write(
                    "/ncs:devices/device{pe1}/config/pe:router/subinterface{Gi0/0.105}/ipv4-cidr",
                    &cidr,
                )
                .await
                .map_err(|e| mk_err("DataError", e))?;
            Ok(CallbackResult::default())
        })
    }
}

struct DummyAccess;

impl ServiceTransactionAccess for DummyAccess {
    fn read<'a>(
        &'a self,
        _path: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>> {
        Box::pin(async { Ok(None) })
    }
    fn write<'a>(
        &'a self,
        _path: &'a str,
        _value: &'a str,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn create<'a>(&'a self, _path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn delete<'a>(&'a self, _path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn exists<'a>(&'a self, _path: &'a str) -> FutureCallback<'a, Result<bool, ServiceError>> {
        Box::pin(async { Ok(false) })
    }
    fn list_keys<'a>(
        &'a self,
        _path: &'a str,
        _since: Option<&'a [String]>,
        _batch_size: u32,
    ) -> FutureCallback<'a, Result<KeyBatch, ServiceError>> {
        Box::pin(async { Ok(KeyBatch::default()) })
    }
    fn schema<'a>(
        &'a self,
        _path: &'a str,
    ) -> FutureCallback<'a, Result<NodeDescription, ServiceError>> {
        unreachable!("not called")
    }
    fn apply_template<'a>(
        &'a self,
        _parameters: &'a TemplateParameters,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn validate<'a>(&'a self) -> FutureCallback<'a, Result<Vec<String>, ServiceError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[test]
fn external_callback_sandbox_and_read_only_sandbox_resource_access() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .must("multi-thread runtime");

    let dev_schema = compile_schema(&[MODULE_DEVICE]);
    let svc_schema = compile_schema(&[MODULE_NCS, MODULE_SERVICE]);
    let registry = Arc::new(ServicePointRegistry::new());
    registry
        .record_external_callback("l3vpn-py", Arc::new(MockPythonCallback))
        .must("register external callback");
    let provider: Arc<dyn SchemasProvider> = Arc::new(TestSchemas {
        device_schema: Arc::clone(&dev_schema),
        devices: vec!["pe1".to_owned()],
    });
    let cycle = CycleServices::new(registry, Arc::clone(&provider));

    let store = Store::in_memory().must("store");
    let (id_cfgs, ip_cfgs) = default_pool_configs();
    let overlay = Arc::new(Mutex::new(load_overlay_from_store(
        &store, id_cfgs, ip_cfgs,
    )));

    let xml = r#"<pyvpn xmlns="urn:nos:test:l3vpn-rm"><name>PY1</name><site><id>s1</id><device>pe1</device></site></pyvpn>"#;
    let data = decoder_xml(&svc_schema, xml.as_bytes(), &DecodingOptions::default()).must("xml");
    let inst = IdInstance::from_path(&DataPath::parse("/l3vpn-rm:pyvpn[name='PY1']").must("path"));

    let plan = rt.block_on(async {
        // Default trait methods on DummyAccess return ResourceManager(Unavailable).
        let dummy = DummyAccess;
        assert!(matches!(
            dummy.allocate_id("vlans", "k", None).await,
            Err(ServiceError::ResourceManager(_))
        ));
        assert!(matches!(
            dummy.read_id_allocation("vlans", "k").await,
            Err(ServiceError::ResourceManager(_))
        ));
        assert!(matches!(
            dummy.allocate_ip("pe-ce-v4", "k", 30, None).await,
            Err(ServiceError::ResourceManager(_))
        ));
        assert!(matches!(
            dummy.read_ip_allocation("pe-ce-v4", "k").await,
            Err(ServiceError::ResourceManager(_))
        ));

        tokio::task::spawn_blocking({
            let overlay = Arc::clone(&overlay);
            let data = data.clone();
            move || {
                cycle.compute_with_resources(
                    &CycleEntry {
                        data: &data,
                        configs: &DevicesState::new(),
                        memory: &ServiceMemory::new_value(),
                        operations: &[OperationService::Create {
                            instance: inst,
                            point: "l3vpn-py".to_owned(),
                        }],
                    },
                    &overlay,
                )
            }
        })
        .await
        .must("join")
        .must("compute py")
    });

    let pe1_xml = encoder_xml(
        plan.targets().get("pe1").must("pe1"),
        &EncodingOptions::default(),
    );
    assert!(pe1_xml.contains("<vlan-id>105</vlan-id>"));
    assert!(pe1_xml.contains("<ipv4-cidr>10.100.0.0/31</ipv4-cidr>"));

    // Read-only sandbox allows reading allocations from overlay while rejecting new allocations.
    let ro = create_read_only_sandbox_with_resources(
        data,
        DevicesState::new(),
        provider,
        Some(Arc::clone(&overlay)),
    );
    rt.block_on(async {
        assert_eq!(
            ro.read_id_allocation("vlans", "py-vlan-1")
                .await
                .must("read id"),
            Some(105)
        );
        assert_eq!(
            ro.read_ip_allocation("pe-ce-v4", "py-ip-1")
                .await
                .must("read ip")
                .as_deref(),
            Some("10.100.0.0/31")
        );
        assert!(matches!(
            ro.allocate_id("vlans", "blocked", None).await,
            Err(ServiceError::ResourceManager(_))
        ));
        assert!(matches!(
            ro.allocate_ip("pe-ce-v4", "blocked", 30, None).await,
            Err(ServiceError::ResourceManager(_))
        ));
    });
}

#[test]
fn xpath_functions_edge_cases_and_overlay_pool_deletion_diff() {
    let dev_schema = compile_schema(&[MODULE_DEVICE]);
    let svc_schema = compile_schema(&[MODULE_NCS, MODULE_SERVICE]);
    let provider: Arc<dyn SchemasProvider> = Arc::new(TestSchemas {
        device_schema: Arc::clone(&dev_schema),
        devices: vec!["pe1".to_owned()],
    });
    let store = Store::in_memory().must("store");
    let (id_cfgs, ip_cfgs) = default_pool_configs();

    // Test explicit requested_rd, requested_vlan, requested_p2p in XML template + unallocated rm-read-*
    let xml = r#"
      <l3vpn xmlns="urn:nos:test:l3vpn-rm">
        <name>EXP</name>
        <requested-rd>42</requested-rd>
        <site>
          <id>hq</id>
          <device>pe1</device>
          <requested-vlan>108</requested-vlan>
          <requested-p2p>10.100.0.64/30</requested-p2p>
        </site>
      </l3vpn>
    "#;
    let data = decoder_xml(&svc_schema, xml.as_bytes(), &DecodingOptions::default()).must("xml");
    let inst = IdInstance::from_path(&DataPath::parse("/l3vpn-rm:l3vpn[name='EXP']").must("path"));
    let overlay = Arc::new(Mutex::new(load_overlay_from_store(
        &store,
        id_cfgs.clone(),
        ip_cfgs.clone(),
    )));

    let registry = Arc::new(ServicePointRegistry::new());
    let tpl = Template::parse("l3vpn-xml.xml", L3VPN_XML_TEMPLATE).must("tpl");
    registry
        .record("l3vpn-xml", Implementation::OnlyTemplate(Arc::new(tpl)))
        .must("reg");
    let cycle = CycleServices::new(registry, Arc::clone(&provider));
    let plan = cycle
        .compute_with_resources(
            &CycleEntry {
                data: &data,
                configs: &DevicesState::new(),
                memory: &ServiceMemory::new_value(),
                operations: &[OperationService::Create {
                    instance: inst,
                    point: "l3vpn-xml".to_owned(),
                }],
            },
            &overlay,
        )
        .must("explicit request compute");
    let pe1_xml = encoder_xml(
        plan.targets().get("pe1").must("pe1"),
        &EncodingOptions::default(),
    );
    assert!(pe1_xml.contains("<rd>65000:42</rd>"));
    assert!(pe1_xml.contains("<vlan-id>108</vlan-id>"));
    assert!(pe1_xml.contains("<ipv4-cidr>10.100.0.64/30</ipv4-cidr>"));
    assert!(pe1_xml.contains("<pe-ip>10.100.0.65</pe-ip>"));

    // Verify all invalid XPath invocations fail cleanly without panicking:
    let bad_exprs = [
        "{rm-id('vlans')}",
        "{rm-id('vlans', 'k', 'not-a-u64')}",
        "{rm-ip('pe-ce-v4', 'k')}",
        "{rm-ip('pe-ce-v4', 'k', 'bad-len')}",
        "{rm-read-id('vlans')}",
        "{rm-read-ip('pe-ce-v4')}",
        "{rm-ip-host('10.100.0.0/30')}",
        "{rm-ip-host('not-a-cidr', 1)}",
        "{rm-ip-host('10.100.0.0/30', -1)}",
        "{rm-ip-host('10.100.0.0/30', 99)}",
    ];
    for expr in bad_exprs {
        let bad_tpl_xml = format!(
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
                 <devices xmlns="http://tail-f.com/ns/ncs">
                   <device><name>pe1</name>
                     <config><router xmlns="urn:nos:test:pe"><rd>{expr}</rd></router></config>
                   </device>
                 </devices>
               </config-template>"#
        );
        let parsed = Template::parse("bad.xml", &bad_tpl_xml).must("parse bad");
        let ctx = nos_services::template::evaluation::TemplateContext::new(
            &data,
            DataPath::parse("/l3vpn-rm:l3vpn[name='EXP']").must("path"),
            Arc::clone(&provider),
        )
        .with_resource_overlay(Arc::clone(&overlay));
        assert!(parsed.apply(&ctx).is_err(), "expected failure for {expr}");
    }

    // Test overlay dirty_annexes when an empty pool with an existing stored annex version is deleted:
    let mut versions = BTreeMap::new();
    versions.insert(id_pool_annex_key("rd-pool"), Some(CommitNumber::FIRST));
    versions.insert(ip_pool_annex_key("pe-ce-v4"), Some(CommitNumber::FIRST));
    let base_state = ResourceManagerState::from_configs_and_persisted(
        id_cfgs,
        ip_cfgs,
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .must("base");
    let mut ov_del = AllocationOverlay::new(base_state).with_pool_versions(versions);
    ov_del
        .state_mut()
        .apply_configs(Vec::new(), Vec::new())
        .must("delete empty pools");
    let diff = ov_del.dirty_annexes().must("dirty");
    assert_eq!(
        diff.removals,
        vec![id_pool_annex_key("rd-pool"), ip_pool_annex_key("pe-ce-v4")]
    );
}
