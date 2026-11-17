//! Measurements of the recalculation engine on an in-memory world, without network connection.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use nos_data::tree::DataTree;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::diff;
use nos_data::value::DataValue;
use nos_services::cycle::{CycleServices, CycleEntry};
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::recalculation::RecalculationEngine;
use nos_services::servicepoint::{Implementation, ServiceCallback, ServicePointRegistry};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::DeviceEffect;
use nos_services::template::evaluation::{TemplateContext, Effects, SchemasProvider};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const FLEET: usize = 500;
const LINES_PER_DEVICE: usize = 200;
const POINT: &str = "bench-vpn";
const YANG_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}"#;
const YANG_SERVICE: &str = r#"module bench-service {
  yang-version 1.1;
  namespace "urn:bench:service";
  prefix s;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key name;
    ncs:servicepoint "bench-vpn";
    leaf name { type string; }
    container global { leaf as { type uint32; } }
    container other { leaf value { type uint32; } }
  }
}"#;
const YANG_EQUIPMENT: &str = r#"module bench-equipment {
  yang-version 1.1;
  namespace "urn:bench:equipment";
  prefix e;
  container conf {
    list interface { key name; leaf name { type string; } leaf value { type string; } }
  }
}"#;

struct Callback {
    targets: BTreeMap<String, Vec<String>>,
}

impl ServiceCallback for Callback {
    fn create(
        &self,
        context: &TemplateContext<'_>,
    ) -> Result<Effects, nos_services::errors::ServiceError> {
        let targets = self
            .targets
            .get(&context.instance().to_string())
            .cloned()
            .unwrap_or_default();
        let instance_name = context.instance().to_string();
        let value = instance_name
            .split("name='")
            .nth(1)
            .and_then(|sequence| sequence.split('\'').next())
            .unwrap_or("vpn")
            .to_owned();
        let effects = targets
            .into_iter()
            .map(|device| DeviceEffect {
                device,
                path: nos_data::path::DataPath::parse(
                    "/bench-equipment:conf/interface[name='if-000']/value",
                )
                .unwrap_or_else(|error| panic!("chemin d'effet invalide : {error}")),
                operation: OperationTemplate::Merge,
                value: Some(DataValue::Chain(value.clone())),
                insertion: None,
            })
            .collect();
        Ok(Effects::new(effects))
    }

    fn dependencies(&self) -> Vec<String> {
        vec!["/bench-service:global/as".to_owned()]
    }
}

struct Provider {
    schema: Arc<YangContext>,
    names: Vec<String>,
}

impl SchemasProvider for Provider {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.names
            .iter()
            .any(|name| name == device)
            .then(|| Arc::clone(&self.schema))
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.names
            .iter()
            .any(|name| name == device)
            .then(|| "bench".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.names.clone()
    }
}

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for module in modules {
        builder = builder
            .add_module_text(module, FormatSource::Yang)
            .unwrap_or_else(|error| panic!("module YANG invalide : {error}"));
    }
    Arc::new(
        builder
            .compile()
            .unwrap_or_else(|error| panic!("schéma invalide : {error}")),
    )
}

fn decoder(schema: &Arc<YangContext>, xml: &str) -> DataTree {
    decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default())
        .unwrap_or_else(|error| panic!("données XML invalides : {error}"))
}

struct World {
    engine: RecalculationEngine,
    cycle: CycleServices,
    data_after: DataTree,
    configs: DevicesState,
    memory: ServiceMemory,
    difference: nos_data::diff::Difference,
    operations: Vec<nos_services::cycle::OperationService>,
}

fn world(count: usize, equipped: usize, change_five: bool, creation: bool) -> World {
    let schema_service = compile(&[YANG_NCS, YANG_SERVICE]);
    let schema_device = compile(&[YANG_EQUIPMENT]);
    let names: Vec<String> = (0..equipped).map(|n| format!("r{n:03}")).collect();
    let provider: Arc<dyn SchemasProvider> = Arc::new(Provider {
        schema: Arc::clone(&schema_device),
        names: names.clone(),
    });
    let registry = Arc::new(ServicePointRegistry::new());
    let targets = if change_five {
        (0..count)
            .map(|n| {
                (
                    format!("/bench-service:vpn[name='vpn-{n:05}']"),
                    vec![format!("r{:03}", n % equipped)],
                )
            })
            .collect()
    } else {
        BTreeMap::from([(
            "/bench-service:vpn[name='vpn-00000']".to_owned(),
            (0..equipped).map(|n| format!("r{n:03}")).collect(),
        )])
    };
    registry
        .record(POINT, Implementation::Callback(Arc::new(Callback { targets })))
        .unwrap_or_else(|error| panic!("point de service invalide : {error}"));
    let cycle = CycleServices::new(registry, provider);

    let mut xml_before = String::new();
    let mut xml_after = String::new();
    for n in 0..count {
        let content = if !change_five || n < 5 {
            "<global><as>64512</as></global>"
        } else {
            "<other><value>1</value></other>"
        };
        let value_after = if !change_five || n < 5 {
            "<global><as>64513</as></global>"
        } else {
            "<other><value>1</value></other>"
        };
        xml_before.push_str(&format!(
            "<vpn xmlns=\"urn:bench:service\"><name>vpn-{n:05}</name>{content}</vpn>"
        ));
        xml_after.push_str(&format!(
            "<vpn xmlns=\"urn:bench:service\"><name>vpn-{n:05}</name>{value_after}</vpn>"
        ));
    }
    let data_before = decoder(&schema_service, &xml_before);
    let data_after = decoder(&schema_service, &xml_after);
    let difference = diff(&data_before, &data_after)
        .unwrap_or_else(|error| panic!("différence invalide : {error}"));

    let mut configs = BTreeMap::new();
    for name in names {
        let mut xml = String::from("<conf xmlns=\"urn:bench:equipment\">");
        for line in 0..LINES_PER_DEVICE {
            xml.push_str(&format!(
                "<interface><name>if-{line:03}</name><value>{name}-{line:03}</value></interface>"
            ));
        }
        xml.push_str("</conf>");
        configs.insert(name, decoder(&schema_device, &xml));
    }

    let mut engine = RecalculationEngine::new();
    let mut memory = ServiceMemory::new_value();
    let mut operations = Vec::new();
    for n in 0..count {
        let text = format!("/bench-service:vpn[name='vpn-{n:05}']");
        let path = nos_data::path::DataPath::parse(&text)
            .unwrap_or_else(|error| panic!("instance invalide : {error}"));
        let instance = IdInstance::from_path(&path);
        let dependency = if !change_five || n < 5 {
            vec!["/bench-service:vpn/global/as".to_owned()]
        } else {
            vec!["/bench-service:vpn/other/value".to_owned()]
        };
        engine.index(&instance, &dependency);
        if creation {
            operations.push(nos_services::cycle::OperationService::Create {
                instance,
                point: POINT.to_owned(),
            });
            continue;
        }
        let mut memory_configs = DevicesState::new();
        memory
            .record(
                &instance,
                &mut memory_configs,
                &Effects::new(Vec::new()),
            )
            .unwrap_or_else(|error| panic!("mémoire invalide : {error}"));
    }
    World {
        engine,
        cycle,
        data_after,
        configs,
        memory,
        difference,
        operations,
    }
}

fn benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("recalcul");
    let creation = world(1, FLEET, false, true);
    let plan_creation = creation
        .engine
        .recalculate(
            &creation.cycle,
            &CycleEntry {
                data: &creation.data_after,
                configs: &creation.configs,
                memory: &creation.memory,
                operations: &creation.operations,
            },
            &creation.difference,
        )
        .unwrap_or_else(|error| panic!("recalcul échoué : {error}"));
    assert!(!plan_creation.is_empty());
    group.bench_function("creation_500", |b| {
        b.iter(|| {
            let plan = creation.engine.recalculate(
                &creation.cycle,
                &CycleEntry {
                    data: &creation.data_after,
                    configs: &creation.configs,
                    memory: &creation.memory,
                    operations: &creation.operations,
                },
                black_box(&creation.difference),
            );
            black_box(plan.unwrap_or_else(|error| panic!("recalcul échoué : {error}")));
        });
    });

    let modification = world(FLEET, FLEET, true, false);
    let touched = modification
        .engine
        .touched_instances(&modification.difference, &modification.memory);
    assert_eq!(touched.len(), 5);
    let plan_modification = modification
        .engine
        .recalculate(
            &modification.cycle,
            &CycleEntry {
                data: &modification.data_after,
                configs: &modification.configs,
                memory: &modification.memory,
                operations: &modification.operations,
            },
            &modification.difference,
        )
        .unwrap_or_else(|error| panic!("recalcul échoué : {error}"));
    assert!(!plan_modification.is_empty());
    group.bench_function("modification_5_sur_500", |b| {
        b.iter(|| {
            let plan = modification.engine.recalculate(
                &modification.cycle,
                &CycleEntry {
                    data: &modification.data_after,
                    configs: &modification.configs,
                    memory: &modification.memory,
                    operations: &modification.operations,
                },
                black_box(&modification.difference),
            );
            black_box(plan.unwrap_or_else(|error| panic!("recalcul échoué : {error}")));
        });
    });

    for count in [100, 1_000, 5_000] {
        let scale = world(count, 1, true, false);
        group.bench_with_input(
            BenchmarkId::new("instances_touchees", count),
            &scale,
            |b, world| {
                b.iter(|| {
                    black_box(
                        world
                            .engine
                            .touched_instances(black_box(&world.difference), &world.memory),
                    )
                });
            },
        );
    }
    group.finish();
}

criterion_group!(recalculation, benchmarks);
criterion_main!(recalculation);
