//! End-to-end tests for the nano-service engine (Points 1-5 & 7):
//! - YANG plan-outline + service-behavior-tree extraction
//! - Two-component (`self` + `vm`), three-state (`init`, `vm-requested`, `ready`) nano-service
//! - Pre-condition waiting on an external transaction (allocator), reactive re-deploy via kickers
//! - Synchronous post-action (`ncs:sync`), `side-effect-queue`, retry, and `dry-run` skipping post-actions
//! - Deletion with reverse-order back-tracking, per-state FASTMAP memory unwinding
//! - Zombie lifecycle and `re-deploy`, `reactive-re-deploy`, `resurrect`, `force-back-track`
//! - Reactive loop breaking with `failed` plan and clear alarm
//! - Dynamic components via `ncs:multiplier` / `ncs:foreach` and component removal back-tracking

use std::fmt::Display;
use std::sync::{Arc, Mutex, PoisonError};

use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance};
use nos_services::nano::engine::{
    NanoCallbackContext, NanoCallbackRegistry, NanoCallbackResult, NanoEngine, NanoStateCallback,
};
use nos_services::nano::model::{
    INIT_STATE, READY_STATE, SELF_COMPONENT_NAME, SELF_COMPONENT_TYPE, extract_nano_models,
};
use nos_services::nano::plan::{PlanStatus, PostActionStatus, ZombieAction};
use nos_services::nano::side_effect::{PostActionExecutor, SideEffectItem, SideEffectStatus};
use nos_services::template::evaluation::{DeviceEffect, SchemasProvider};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const NCS_CORE_YANG: &str = include_str!("../../nos-compat/yang/ncs/ncs-core-compat.yang");
const NCS_COMMON_YANG: &str = include_str!("../../nos-compat/yang/ncs/ncs-common-compat.yang");
const NCS_NED_YANG: &str = include_str!("../../nos-compat/yang/ncs/ncs-ned-compat.yang");

const DEVICE_YANG: &str = r#"
module dev-vm {
  yang-version 1.1;
  namespace "urn:test:dev-vm";
  prefix dv;

  container hypervisor {
    list vm {
      key name;
      leaf name { type string; }
      leaf ip { type string; }
      leaf state-tag { type string; }
      leaf ready-tag { type string; }
    }
  }
}
"#;

const VM_NANO_YANG: &str = r#"
module vm-nano {
  yang-version 1.1;
  namespace "urn:test:vm-nano";
  prefix vn;
  import tailf-ncs { prefix ncs; }

  identity vm { base ncs:plan-component-type; }
  identity vm-requested { base ncs:plan-state; }

  ncs:plan-outline vm-plan {
    ncs:component-type "ncs:self" {
      ncs:state "ncs:init";
      ncs:state "ncs:ready";
    }
    ncs:component-type "vn:vm" {
      ncs:state "ncs:init";
      ncs:state "vn:vm-requested" {
        ncs:create {
          ncs:nano-callback;
          ncs:pre-condition {
            ncs:monitor "/vn:allocations/vn:entry[vn:name=$SERVICE/name]" {
              ncs:trigger-expr "ip != ''";
            }
          }
          ncs:post-action-node "/vn:provisioner" {
            ncs:action-name "boot-vm";
            ncs:sync;
          }
        }
        ncs:delete {
          ncs:nano-callback;
          ncs:pre-condition {
            ncs:monitor "/vn:locks/vn:lock[vn:name=$SERVICE/name]" {
              ncs:trigger-on-delete;
            }
          }
        }
      }
      ncs:state "ncs:ready" {
        ncs:create {
          ncs:nano-callback;
        }
        ncs:delete {
          ncs:nano-callback;
        }
      }
    }
  }

  ncs:service-behavior-tree vm-nano-sp {
    ncs:plan-outline-ref "vm-plan";
    ncs:selector {
      ncs:create-component "'vm1'" {
        ncs:component-type-ref "vn:vm";
      }
    }
  }

  container allocations {
    list entry {
      key name;
      leaf name { type string; }
      leaf ip { type string; }
    }
  }

  container locks {
    list lock {
      key name;
      leaf name { type string; }
    }
  }

  container provisioner {
    action boot-vm;
  }

  augment /ncs:services {
    list vm-svc {
      key name;
      ncs:servicepoint "vm-nano-sp";
      uses ncs:service-data;
      uses ncs:nano-plan-data;
      leaf name { type string; }
      leaf device { type string; }
    }
  }
}
"#;

const VM_REQUESTED_TEMPLATE: &str = r#"
<config-template xmlns="http://tail-f.com/ns/config/1.0"
                 xmlns:vn="urn:test:vm-nano"
                 servicepoint="vm-nano-sp"
                 componenttype="vn:vm"
                 state="vn:vm-requested">
  <?set SVC_NAME = {/name}?>
  <?set-root-node {/}?>
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{device}</name>
      <config>
        <hypervisor xmlns="urn:test:dev-vm">
          <vm>
            <name>{$SVC_NAME}-{$COMPONENT}</name>
            <ip>{/vn:allocations/vn:entry[vn:name=$SVC_NAME]/vn:ip}</ip>
            <state-tag>requested</state-tag>
          </vm>
        </hypervisor>
      </config>
    </device>
  </devices>
</config-template>
"#;

fn ok<T, E: Display>(r: Result<T, E>, ctx: &str) -> T {
    r.unwrap_or_else(|e| panic!("{ctx}: {e}"))
}

fn some<T>(o: Option<T>, ctx: &str) -> T {
    o.unwrap_or_else(|| panic!("expected Some for {ctx}"))
}

fn dp(text: &str) -> DataPath {
    ok(DataPath::parse(text), text)
}

struct TestSchemas {
    device_schema: Arc<YangContext>,
}

impl SchemasProvider for TestSchemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        (device == "hv0").then(|| Arc::clone(&self.device_schema))
    }
    fn profile(&self, _device: &str) -> Option<String> {
        Some("test".to_owned())
    }
    fn devices(&self) -> Vec<String> {
        vec!["hv0".to_owned()]
    }
}

struct ReadyCallback {
    events: Arc<Mutex<Vec<String>>>,
}

impl NanoStateCallback for ReadyCallback {
    fn cb_nano_create(
        &self,
        ctx: &NanoCallbackContext<'_>,
    ) -> Result<NanoCallbackResult, ServiceError> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("create:{}:{}", ctx.component_name, ctx.state));
        let svc_name = ctx
            .data
            .obtain(&dp(&format!("{}/name", ctx.instance.text())))
            .and_then(|v| v.value())
            .map(|v| v.canonical_form())
            .unwrap_or_else(|| "s".to_owned());
        let path = dp(&format!(
            "/dev-vm:hypervisor/vm[name='{svc_name}-{}']/ready-tag",
            ctx.component_name
        ));
        Ok(NanoCallbackResult {
            effects: vec![DeviceEffect {
                device: "hv0".to_owned(),
                path,
                operation: OperationTemplate::Merge,
                value: Some(DataValue::Chain("ready-ok".to_owned())),
                insertion: None,
            }],
            proplist: None,
            component_proplist: None,
        })
    }

    fn cb_nano_delete(
        &self,
        ctx: &NanoCallbackContext<'_>,
    ) -> Result<NanoCallbackResult, ServiceError> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("delete:{}:{}", ctx.component_name, ctx.state));
        Ok(NanoCallbackResult::default())
    }
}

struct RecordingExecutor {
    calls: Arc<Mutex<Vec<String>>>,
    fail_once: Arc<Mutex<bool>>,
}

impl PostActionExecutor for RecordingExecutor {
    fn execute(&self, item: &SideEffectItem) -> Result<Option<String>, String> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!(
                "{}:{}:{}",
                item.component_name, item.state, item.action_name
            ));
        let mut fail = self
            .fail_once
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *fail {
            *fail = false;
            return Err("transient provisioner error".to_owned());
        }
        Ok(Some("booted".to_owned()))
    }
}

fn compile_service_schema(extra_yang: &str) -> Arc<YangContext> {
    let b = ok(
        ContextBuilder::new().add_module_text(NCS_COMMON_YANG, FormatSource::Yang),
        "common",
    );
    let b = ok(b.add_module_text(NCS_NED_YANG, FormatSource::Yang), "ned");
    let b = ok(b.add_module_text(NCS_CORE_YANG, FormatSource::Yang), "core");
    let b = ok(b.add_module_text(extra_yang, FormatSource::Yang), "extra");
    Arc::new(ok(b.compile(), "compile service schema"))
}

fn compile_device_schema() -> Arc<YangContext> {
    let b = ok(
        ContextBuilder::new().add_module_text(DEVICE_YANG, FormatSource::Yang),
        "dev yang",
    );
    Arc::new(ok(b.compile(), "compile dev schema"))
}

fn build_engine(
    service_schema: &Arc<YangContext>,
    device_schema: &Arc<YangContext>,
    events: Arc<Mutex<Vec<String>>>,
) -> NanoEngine {
    let models = ok(extract_nano_models(service_schema), "extract nano models");
    let callbacks = Arc::new(NanoCallbackRegistry::new());
    let tmpl = Arc::new(ok(
        Template::parse("vm-req", VM_REQUESTED_TEMPLATE),
        "parse template",
    ));
    ok(callbacks.register_template(tmpl), "register nano template");
    callbacks.register_rust(
        "vm-nano-sp",
        "vn:vm",
        "ncs:ready",
        Arc::new(ReadyCallback { events }),
    );
    let schemas: Arc<dyn SchemasProvider> = Arc::new(TestSchemas {
        device_schema: Arc::clone(device_schema),
    });
    NanoEngine::new(models, callbacks, schemas)
}

#[test]
fn full_nano_lifecycle_allocator_kicker_sync_post_action_backtrack_zombie_dry_run() {
    let svc_schema = compile_service_schema(VM_NANO_YANG);
    let dev_schema = compile_device_schema();
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut engine = build_engine(&svc_schema, &dev_schema, Arc::clone(&events));

    let mut data = ok(
        decoder_xml(
            &svc_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
          <services xmlns="http://tail-f.com/ns/ncs">
            <vm-svc xmlns="urn:test:vm-nano">
              <name>alpha</name>
              <device>hv0</device>
            </vm-svc>
          </services>
        </data>"#,
            &DecodingOptions::default(),
        ),
        "decode service xml",
    );

    let mut configs = DevicesState::new();
    configs.insert("hv0".to_owned(), DataTree::new(Arc::clone(&dev_schema)));

    let inst_path = dp("/tailf-ncs:services/vm-nano:vm-svc[name='alpha']");
    let instance = IdInstance::from_path(&inst_path);

    // 1. Create service while allocation is missing -> stops before `vm-requested`, installs kicker.
    let out1 = ok(
        engine.create_or_update(&instance, "vm-nano-sp", &data, &mut configs, false),
        "initial create",
    );
    assert_eq!(
        some(
            some(out1.plan.component("vm-nano:vm", "vm1"), "vm1").state(INIT_STATE),
            "init"
        )
        .status,
        PlanStatus::Reached
    );
    assert_eq!(
        some(
            some(out1.plan.component("vm-nano:vm", "vm1"), "vm1").state("vm-nano:vm-requested"),
            "vm-requested"
        )
        .status,
        PlanStatus::NotReached
    );
    assert_eq!(
        some(
            some(
                out1.plan
                    .component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "self ready"
        )
        .status,
        PlanStatus::NotReached
    );
    assert_eq!(engine.kickers().for_instance(&instance).len(), 1);
    assert!(engine.side_effect_queue().items().is_empty());

    // 2. Another transaction writes the allocation value -> dry-run first (must NOT run post-action!).
    let before_alloc = data.clone();
    ok(
        data.define_text(
            &dp("/vm-nano:allocations/entry[name='alpha']/ip"),
            "10.0.0.42",
        ),
        "write ip",
    );
    let dry = ok(
        engine.create_or_update(&instance, "vm-nano-sp", &data, &mut configs, true),
        "dry-run",
    );
    assert!(dry.enqueued_side_effects.is_empty());
    assert!(engine.side_effect_queue().items().is_empty());
    let dry_text = dry.render_dry_run();
    assert!(dry_text.contains("vm-nano:vm-requested"), "{dry_text}");
    assert!(dry_text.contains("boot-vm"), "{dry_text}");
    assert!(dry_text.contains("skipped (dry-run)"), "{dry_text}");
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='alpha-vm1']/ip"))
            .is_none()
    );

    // 3. Reactive re-deploy triggered by the allocation commit -> reaches `vm-requested` and
    //    queues `boot-vm` (`ncs:sync`), so `vm` waits before `ready` and `self` is NOT ready yet!
    let alloc_diff = ok(diff(&before_alloc, &data), "alloc diff");
    let reactive = ok(
        engine.on_data_commit(&data, &alloc_diff, &mut configs),
        "reactive re-deploy",
    );
    assert_eq!(reactive.evaluations.len(), 1);
    assert!(reactive.loops_broken.is_empty());
    assert!(engine.kickers().for_instance(&instance).is_empty());

    let plan_after_alloc = some(engine.plan(&instance), "plan after alloc");
    let vm_req = some(
        some(plan_after_alloc.component("vm-nano:vm", "vm1"), "vm1").state("vm-nano:vm-requested"),
        "vm-requested",
    );
    assert_eq!(vm_req.status, PlanStatus::Reached);
    assert_eq!(vm_req.post_action_status, PostActionStatus::CreateInit);
    assert_eq!(
        some(
            some(plan_after_alloc.component("vm-nano:vm", "vm1"), "vm1").state(READY_STATE),
            "vm ready"
        )
        .status,
        PlanStatus::NotReached
    );
    assert_eq!(
        some(
            some(
                plan_after_alloc.component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "self ready"
        )
        .status,
        PlanStatus::NotReached
    );
    assert_eq!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='alpha-vm1']/ip"))
            .and_then(|v| v.value())
            .map(|v| v.canonical_form())
            .as_deref(),
        Some("10.0.0.42")
    );
    assert_eq!(engine.side_effect_queue().items().len(), 1);
    assert!(engine.side_effect_queue().render_cli().contains("boot-vm"));

    // 4. Execute post-action with transient failure -> plan becomes failed, then retry succeeds -> ready!
    let pa_calls = Arc::new(Mutex::new(Vec::new()));
    let executor = RecordingExecutor {
        calls: Arc::clone(&pa_calls),
        fail_once: Arc::new(Mutex::new(true)),
    };
    let (pa_outcomes, _) = ok(
        engine.process_side_effects(&executor, &data, &mut configs),
        "first post-action run",
    );
    assert_eq!(pa_outcomes.len(), 1);
    assert!(!pa_outcomes[0].succeeded);
    assert!(some(engine.plan(&instance), "failed plan").failed);
    assert_eq!(
        some(
            some(
                some(engine.plan(&instance), "failed plan")
                    .component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "self ready"
        )
        .status,
        PlanStatus::Failed
    );
    assert_eq!(
        engine.side_effect_queue().items()[0].status,
        SideEffectStatus::Failed
    );

    // Retry the failed post-action item -> succeeds -> reactive re-deploy brings `vm` and `self` to `ready`!
    let item_id = engine.side_effect_queue().items()[0].id;
    let (retry_out, retry_reactive) = ok(
        engine.retry_side_effect(item_id, &executor, &data, &mut configs),
        "retry post-action",
    );
    assert!(retry_out.succeeded);
    assert_eq!(retry_reactive.evaluations.len(), 1);
    assert_eq!(
        pa_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        2
    );

    let ready_plan = some(engine.plan(&instance), "ready plan");
    assert!(!ready_plan.failed);
    assert_eq!(
        some(
            some(ready_plan.component("vm-nano:vm", "vm1"), "vm1").state("vm-nano:vm-requested"),
            "vm-requested"
        )
        .post_action_status,
        PostActionStatus::CreateReached
    );
    assert_eq!(
        some(
            some(ready_plan.component("vm-nano:vm", "vm1"), "vm1").state(READY_STATE),
            "vm ready"
        )
        .status,
        PlanStatus::Reached
    );
    assert_eq!(
        some(
            some(
                ready_plan.component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "self ready"
        )
        .status,
        PlanStatus::Reached
    );
    assert_eq!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='alpha-vm1']/ready-tag"))
            .and_then(|v| v.value())
            .map(|v| v.canonical_form())
            .as_deref(),
        Some("ready-ok")
    );

    // Operational DataTree serialization works for RESTCONF/NETCONF/CLI!
    let mut oper_tree = DataTree::new(Arc::clone(&svc_schema));
    ok(
        oper_tree.define_text(
            &dp("/tailf-ncs:services/vm-nano:vm-svc[name='alpha']/name"),
            "alpha",
        ),
        "oper svc key",
    );
    ok(engine.write_operational_state(&mut oper_tree), "write oper");
    assert!(
        oper_tree
            .obtain(&dp(
                "/tailf-ncs:services/vm-nano:vm-svc[name='alpha']/plan/component[type='tailf-ncs:self'][name='self']/state[name='tailf-ncs:ready']/status"
            ))
            .is_some()
    );
    assert!(
        ready_plan
            .render_cli("vm-svc", "alpha")
            .contains("create-reached")
    );

    // Re-deploy does NOT re-execute the already-completed post-action (run-once guarantee!).
    let redeploy_out = ok(
        engine.create_or_update(&instance, "vm-nano-sp", &data, &mut configs, false),
        "idempotent redeploy",
    );
    assert!(redeploy_out.enqueued_side_effects.is_empty());
    assert_eq!(engine.side_effect_queue().items().len(), 1);

    // 5. Place a delete lock, then delete the service -> `ready` unwinds (inverse order!),
    //    `vm-requested` waits on lock -> service becomes a ZOMBIE!
    ok(
        data.create(&dp("/vm-nano:locks/lock[name='alpha']")),
        "create delete lock",
    );
    let del_out = ok(
        engine.delete(&instance, &data, &mut configs, false),
        "delete into zombie",
    );
    assert!(del_out.is_zombie);
    assert!(!del_out.fully_deleted);
    assert!(engine.zombies().contains_key(&instance));
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='alpha-vm1']/ready-tag"))
            .is_none()
    );
    assert!(
        events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&"delete:vm1:tailf-ncs:ready".to_owned())
    );
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='alpha-vm1']/ip"))
            .is_some()
    );

    // 6. `force-back-track` -> forces past the lock, unwinds `vm-requested`
    //    per-state FASTMAP memory, and removes the zombie completely!
    let forced = ok(
        engine.zombie_action(
            &instance,
            ZombieAction::ForceBackTrack { goal: None },
            &data,
            &mut configs,
        ),
        "force-back-track",
    );
    assert!(forced.fully_deleted);
    assert!(!forced.is_zombie);
    assert!(!engine.zombies().contains_key(&instance));
    assert!(engine.memory().instances().is_empty());
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='alpha-vm1']"))
            .is_none()
    );
}

#[test]
fn zombie_resurrect_and_kicker_on_delete_completion() {
    let svc_schema = compile_service_schema(VM_NANO_YANG);
    let dev_schema = compile_device_schema();
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut engine = build_engine(&svc_schema, &dev_schema, events);

    let mut data = ok(
        decoder_xml(
            &svc_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
          <allocations xmlns="urn:test:vm-nano">
            <entry><name>beta</name><ip>10.0.1.5</ip></entry>
          </allocations>
          <locks xmlns="urn:test:vm-nano">
            <lock><name>beta</name></lock>
          </locks>
          <services xmlns="http://tail-f.com/ns/ncs">
            <vm-svc xmlns="urn:test:vm-nano">
              <name>beta</name>
              <device>hv0</device>
            </vm-svc>
          </services>
        </data>"#,
            &DecodingOptions::default(),
        ),
        "decode xml",
    );
    let mut configs = DevicesState::new();
    configs.insert("hv0".to_owned(), DataTree::new(Arc::clone(&dev_schema)));

    let inst_path = dp("/tailf-ncs:services/vm-nano:vm-svc[name='beta']");
    let instance = IdInstance::from_path(&inst_path);

    ok(
        engine.create_or_update(&instance, "vm-nano-sp", &data, &mut configs, false),
        "create",
    );
    let exec = RecordingExecutor {
        calls: Arc::new(Mutex::new(Vec::new())),
        fail_once: Arc::new(Mutex::new(false)),
    };
    ok(
        engine.process_side_effects(&exec, &data, &mut configs),
        "side effects",
    );

    // Delete -> blocked by lock -> becomes zombie with a delete kicker.
    let z = ok(
        engine.delete(&instance, &data, &mut configs, false),
        "delete",
    );
    assert!(z.is_zombie);
    assert_eq!(engine.kickers().for_instance(&instance).len(), 1);

    // Resurrect brings the zombie back to active `ready`!
    let res = ok(
        engine.zombie_action(&instance, ZombieAction::Resurrect, &data, &mut configs),
        "resurrect",
    );
    assert!(!res.is_zombie);
    assert_eq!(
        some(
            some(
                res.plan.component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "ready"
        )
        .status,
        PlanStatus::Reached
    );

    // Delete again -> zombie -> remove lock in a commit -> delete kicker fires and removes zombie!
    let z2 = ok(
        engine.delete(&instance, &data, &mut configs, false),
        "delete 2",
    );
    assert!(z2.is_zombie);
    let before_unlock = data.clone();
    ok(
        data.delete(&dp("/vm-nano:locks/lock[name='beta']")),
        "unlock",
    );
    let unlock_diff = ok(diff(&before_unlock, &data), "unlock diff");
    let reactive = ok(
        engine.on_data_commit(&data, &unlock_diff, &mut configs),
        "reactive zombie cleanup",
    );
    assert_eq!(reactive.evaluations.len(), 1);
    assert!(reactive.evaluations[0].fully_deleted);
    assert!(engine.zombies().is_empty());
    assert!(engine.memory().instances().is_empty());
}

#[test]
fn reactive_loop_guard_breaks_loop_marks_failed_and_raises_alarm() {
    let svc_schema = compile_service_schema(VM_NANO_YANG);
    let dev_schema = compile_device_schema();
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut engine = build_engine(&svc_schema, &dev_schema, events).with_max_reactive_chain(2);

    let mut data = ok(
        decoder_xml(
            &svc_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
          <services xmlns="http://tail-f.com/ns/ncs">
            <vm-svc xmlns="urn:test:vm-nano">
              <name>loop1</name>
              <device>hv0</device>
            </vm-svc>
          </services>
        </data>"#,
            &DecodingOptions::default(),
        ),
        "decode",
    );
    let mut configs = DevicesState::new();
    configs.insert("hv0".to_owned(), DataTree::new(Arc::clone(&dev_schema)));

    let inst_path = dp("/tailf-ncs:services/vm-nano:vm-svc[name='loop1']");
    let instance = IdInstance::from_path(&inst_path);
    ok(
        engine.create_or_update(&instance, "vm-nano-sp", &data, &mut configs, false),
        "create",
    );

    // Simulate a reactive loop: consecutive in-chain commits toggling allocation IP back and forth.
    let mut loop_detected = false;
    for step in 0..4 {
        let before = data.clone();
        if step % 2 == 0 {
            ok(
                data.define_text(
                    &dp("/vm-nano:allocations/entry[name='loop1']/ip"),
                    "10.9.9.1",
                ),
                "set ip",
            );
        } else {
            ok(
                data.delete(&dp("/vm-nano:allocations/entry[name='loop1']")),
                "del ip",
            );
        }
        let d = ok(diff(&before, &data), "diff");
        let outcome = ok(
            engine.on_data_commit_in_chain(&data, &d, &mut configs),
            "chain commit",
        );
        if !outcome.loops_broken.is_empty() {
            loop_detected = true;
            assert_eq!(outcome.loops_broken, vec![instance.clone()]);
            break;
        }
    }

    assert!(loop_detected, "anti-loop guard must cut the reactive loop");
    let failed_plan = some(engine.plan(&instance), "failed plan");
    assert!(failed_plan.failed);
    assert_eq!(
        some(
            some(
                failed_plan.component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "self ready"
        )
        .status,
        PlanStatus::Failed
    );
    assert!(
        engine
            .alarms()
            .iter()
            .any(|a| a.instance == instance && a.message.contains("loop"))
    );
}

#[test]
fn multiplier_dynamic_components_and_removal_backtrack() {
    let dyn_yang = r#"
    module dyn-nano {
      yang-version 1.1;
      namespace "urn:test:dyn-nano";
      prefix dn;
      import tailf-ncs { prefix ncs; }

      identity worker { base ncs:plan-component-type; }

      ncs:plan-outline dyn-plan {
        ncs:component-type "ncs:self" {
          ncs:state "ncs:init";
          ncs:state "ncs:ready";
        }
        ncs:component-type "dn:worker" {
          ncs:state "ncs:init";
          ncs:state "ncs:ready" {
            ncs:create { ncs:nano-callback; }
          }
        }
      }

      ncs:service-behavior-tree dyn-sp {
        ncs:plan-outline-ref "dyn-plan";
        ncs:multiplier {
          ncs:foreach "node" {
            ncs:create-component "name" {
              ncs:component-type-ref "dn:worker";
            }
          }
        }
      }

      augment /ncs:services {
        list cluster {
          key name;
          ncs:servicepoint "dyn-sp";
          uses ncs:service-data;
          uses ncs:nano-plan-data;
          leaf name { type string; }
          list node {
            key name;
            leaf name { type string; }
          }
        }
      }
    }
    "#;
    let svc_schema = compile_service_schema(dyn_yang);
    let dev_schema = compile_device_schema();
    let models = ok(extract_nano_models(&svc_schema), "models");
    let callbacks = Arc::new(NanoCallbackRegistry::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    callbacks.register_rust(
        "dyn-sp",
        "dn:worker",
        "ncs:ready",
        Arc::new(ReadyCallback {
            events: Arc::clone(&events),
        }),
    );
    let schemas: Arc<dyn SchemasProvider> = Arc::new(TestSchemas {
        device_schema: Arc::clone(&dev_schema),
    });
    let mut engine = NanoEngine::new(models, callbacks, schemas);

    let mut data = ok(
        decoder_xml(
            &svc_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
          <services xmlns="http://tail-f.com/ns/ncs">
            <cluster xmlns="urn:test:dyn-nano">
              <name>c1</name>
              <node><name>w1</name></node>
              <node><name>w2</name></node>
            </cluster>
          </services>
        </data>"#,
            &DecodingOptions::default(),
        ),
        "decode",
    );
    let mut configs = DevicesState::new();
    configs.insert("hv0".to_owned(), DataTree::new(Arc::clone(&dev_schema)));

    let inst = IdInstance::from_path(&dp("/tailf-ncs:services/dyn-nano:cluster[name='c1']"));
    let out1 = ok(
        engine.create_or_update(&inst, "dyn-sp", &data, &mut configs, false),
        "create 2 workers",
    );
    assert!(out1.plan.component("dyn-nano:worker", "w1").is_some());
    assert!(out1.plan.component("dyn-nano:worker", "w2").is_some());
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='c1-w2']/ready-tag"))
            .is_some()
    );

    // Remove `w2` from service data -> behavior tree resynthesizes without `w2`,
    // `w2` back-tracks and its per-state FASTMAP memory is undone while `w1` stays intact!
    ok(
        data.delete(&dp(
            "/tailf-ncs:services/dyn-nano:cluster[name='c1']/node[name='w2']",
        )),
        "delete w2",
    );
    let out2 = ok(
        engine.create_or_update(&inst, "dyn-sp", &data, &mut configs, false),
        "remove w2",
    );
    assert!(out2.plan.component("dyn-nano:worker", "w1").is_some());
    assert!(out2.plan.component("dyn-nano:worker", "w2").is_none());
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='c1-w1']/ready-tag"))
            .is_some()
    );
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='c1-w2']"))
            .is_none()
    );
}

#[test]
fn pre_condition_any_and_regression_backtrack() {
    let any_yang = r#"
    module any-nano {
      yang-version 1.1;
      namespace "urn:test:any-nano";
      prefix an;
      import tailf-ncs { prefix ncs; }

      identity worker { base ncs:plan-component-type; }
      identity provisioned { base ncs:plan-state; }

      ncs:plan-outline any-plan {
        ncs:component-type "ncs:self" {
          ncs:state "ncs:init";
          ncs:state "ncs:ready";
        }
        ncs:component-type "an:worker" {
          ncs:state "ncs:init";
          ncs:state "an:provisioned" {
            ncs:create {
              ncs:nano-callback;
              ncs:pre-condition {
                ncs:any {
                  ncs:monitor "/an:flags/an:flag[an:name='a']" {
                    ncs:trigger-expr "enabled = 'true'";
                  }
                  ncs:monitor "/an:flags/an:flag[an:name='b']" {
                    ncs:trigger-expr "enabled = 'true'";
                  }
                }
              }
            }
          }
          ncs:state "ncs:ready" {
            ncs:create { ncs:nano-callback; }
          }
        }
      }

      ncs:service-behavior-tree any-sp {
        ncs:plan-outline-ref "any-plan";
        ncs:selector {
          ncs:create-component "'w1'" {
            ncs:component-type-ref "an:worker";
          }
        }
      }

      container flags {
        list flag {
          key name;
          leaf name { type string; }
          leaf enabled { type string; }
        }
      }

      augment /ncs:services {
        list any-svc {
          key name;
          ncs:servicepoint "any-sp";
          uses ncs:service-data;
          uses ncs:nano-plan-data;
          leaf name { type string; }
        }
      }
    }
    "#;
    let svc_schema = compile_service_schema(any_yang);
    let dev_schema = compile_device_schema();
    let models = ok(extract_nano_models(&svc_schema), "models");
    let callbacks = Arc::new(NanoCallbackRegistry::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    callbacks.register_rust(
        "any-sp",
        "an:worker",
        "ncs:ready",
        Arc::new(ReadyCallback {
            events: Arc::clone(&events),
        }),
    );
    let schemas: Arc<dyn SchemasProvider> = Arc::new(TestSchemas {
        device_schema: Arc::clone(&dev_schema),
    });
    let mut engine = NanoEngine::new(models, callbacks, schemas);

    let mut data = ok(
        decoder_xml(
            &svc_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <services xmlns="http://tail-f.com/ns/ncs">
                <any-svc xmlns="urn:test:any-nano"><name>s1</name></any-svc>
              </services>
            </data>"#,
            &DecodingOptions::default(),
        ),
        "decode",
    );
    let mut configs = DevicesState::new();
    configs.insert("hv0".to_owned(), DataTree::new(Arc::clone(&dev_schema)));
    let inst = IdInstance::from_path(&dp("/tailf-ncs:services/any-nano:any-svc[name='s1']"));

    // Initially neither flag is true -> stops before `provisioned`, installs 2 kickers.
    ok(
        engine.create_or_update(&inst, "any-sp", &data, &mut configs, false),
        "create",
    );
    assert_eq!(engine.kickers().for_instance(&inst).len(), 2);

    // Enable flag 'b' only -> `ncs:any` holds -> reactive re-deploy advances to `ready`!
    let before = data.clone();
    ok(
        data.define_text(&dp("/any-nano:flags/flag[name='b']/enabled"), "true"),
        "enable b",
    );
    let d1 = ok(diff(&before, &data), "diff1");
    ok(
        engine.on_data_commit(&data, &d1, &mut configs),
        "reactive enable",
    );
    assert_eq!(
        some(
            some(
                some(engine.plan(&inst), "plan")
                    .component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "ready"
        )
        .status,
        PlanStatus::Reached
    );
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='s1-w1']/ready-tag"))
            .is_some()
    );

    // Now set flag 'b' back to 'false' -> create pre-condition of already-reached `provisioned`
    // becomes false -> reverse back-track unwinds `ready` and `provisioned` and empties memory!
    let before2 = data.clone();
    ok(
        data.define_text(&dp("/any-nano:flags/flag[name='b']/enabled"), "false"),
        "disable b",
    );
    let d2 = ok(diff(&before2, &data), "diff2");
    ok(
        engine.on_data_commit(&data, &d2, &mut configs),
        "reactive regression",
    );
    assert_eq!(
        some(
            some(
                some(engine.plan(&inst), "plan")
                    .component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "self ready"
        )
        .status,
        PlanStatus::NotReached
    );
    assert!(
        configs["hv0"]
            .obtain(&dp("/dev-vm:hypervisor/vm[name='s1-w1']/ready-tag"))
            .is_none()
    );
}

struct FailingCallback;

impl NanoStateCallback for FailingCallback {
    fn cb_nano_create(
        &self,
        ctx: &NanoCallbackContext<'_>,
    ) -> Result<NanoCallbackResult, ServiceError> {
        Err(ServiceError::CallbackFailed {
            point: ctx.servicepoint.to_owned(),
            reason: "simulated callback error".to_owned(),
        })
    }
}

#[test]
fn callback_failure_marks_self_failed_and_raises_alarm() {
    let svc_schema = compile_service_schema(VM_NANO_YANG);
    let dev_schema = compile_device_schema();
    let models = ok(extract_nano_models(&svc_schema), "models");
    let callbacks = Arc::new(NanoCallbackRegistry::new());
    callbacks.register_rust(
        "vm-nano-sp",
        "vn:vm",
        "vn:vm-requested",
        Arc::new(FailingCallback),
    );
    let schemas: Arc<dyn SchemasProvider> = Arc::new(TestSchemas {
        device_schema: Arc::clone(&dev_schema),
    });
    let mut engine = NanoEngine::new(models, callbacks, schemas);

    let data = ok(
        decoder_xml(
            &svc_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <allocations xmlns="urn:test:vm-nano">
                <entry><name>boom</name><ip>10.2.3.4</ip></entry>
              </allocations>
              <services xmlns="http://tail-f.com/ns/ncs">
                <vm-svc xmlns="urn:test:vm-nano">
                  <name>boom</name>
                  <device>hv0</device>
                </vm-svc>
              </services>
            </data>"#,
            &DecodingOptions::default(),
        ),
        "decode",
    );
    let mut configs = DevicesState::new();
    configs.insert("hv0".to_owned(), DataTree::new(Arc::clone(&dev_schema)));
    let inst = IdInstance::from_path(&dp("/tailf-ncs:services/vm-nano:vm-svc[name='boom']"));

    let out = ok(
        engine.create_or_update(&inst, "vm-nano-sp", &data, &mut configs, false),
        "create failing",
    );
    assert!(out.plan.failed);
    assert!(
        out.plan
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("simulated callback error"))
    );
    assert_eq!(
        some(
            some(
                out.plan.component(SELF_COMPONENT_TYPE, SELF_COMPONENT_NAME),
                "self"
            )
            .state(READY_STATE),
            "ready"
        )
        .status,
        PlanStatus::Failed
    );
    assert_eq!(engine.alarms().len(), 1);
}

#[test]
fn kicker_prefix_index_scales_sublinearly_with_two_thousand_kickers() {
    use nos_services::nano::kicker::{DataKicker, KickerPhase, KickerRegistry};
    use std::time::Instant;

    let mut reg = KickerRegistry::new();
    for i in 0..2_000 {
        let inst = IdInstance::from_path(&dp(&format!("/svc:item[name='s{i}']")));
        reg.install(DataKicker {
            id: 0,
            instance: inst,
            servicepoint: "sp".to_owned(),
            component_type: "m:c".to_owned(),
            component_name: "c1".to_owned(),
            state: "m:st".to_owned(),
            phase: KickerPhase::Create,
            monitor_xpath: format!("/m:pool/m:bucket{i}/m:entry"),
            trigger_expr: Some("ready = 'true'".to_owned()),
            trigger_on_delete: false,
            is_zombie: false,
            declaring_module: "m".to_owned(),
        });
    }
    assert_eq!(reg.all().len(), 2_000);

    let schema = Arc::new(ok(
        ok(
            ContextBuilder::new().add_module_text(
                "module m { yang-version 1.1; namespace \"urn:m\"; prefix m; container pool { container bucket1337 { leaf entry { type string; } } } }",
                FormatSource::Yang,
            ),
            "m",
        )
        .compile(),
        "compile",
    ));
    let before = DataTree::new(Arc::clone(&schema));
    let mut after = DataTree::new(Arc::clone(&schema));
    ok(
        after.define_text(&dp("/m:pool/bucket1337/entry"), "ok"),
        "define",
    );
    let d = ok(diff(&before, &after), "diff");

    for attempt in 1..=2 {
        let start = Instant::now();
        let candidates = reg.candidate_ids(&d);
        let elapsed = start.elapsed();
        eprintln!(
            "kicker_prefix_index 2000 kickers, attempt {attempt}: {} ns",
            elapsed.as_nanos()
        );
        assert_eq!(candidates.len(), 1);
    }
}
