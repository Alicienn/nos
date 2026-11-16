//! Propriétés (WP316T) du calcul du cycle de vie d'un service : `CycleServices::compute`, sans réseau,
//! sans magasin, sans simulateur. Une instance `vpn` pose une interface par équipement ; la config
//! réseau de départ est tirée au hasard (1 à 4 équipements).
//!
//! Le module `tailf-ncs` ci-dessous est une écriture minimale inventée (il ne définit que l'extension
//! `servicepoint`) ; aucun modèle de Cisco n'est lu ni versionné.
//!
//! Ces propriétés dépendent de WP316 (corps du cycle), de WP315 (mémoire), de WP313 / WP314 (templates),
//! de WP319 (registre) et de WP310 (`service_point`) : elles échouent tant qu'un de ces corps est en
//! `unimplemented!`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_services::cycle::{CycleServices, CycleEntry, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::servicepoint::{Implementation, ServicePointRegistry};
use nos_services::template::Template;
use nos_services::template::evaluation::SchemasProvider;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const NS: &str = "urn:nos:wp316t";
const NS_SVC: &str = "urn:nos:wp316t:svc";

const MODULE_YANG: &str = r#"module nos-wp316t {
  yang-version 1.1;
  namespace "urn:nos:wp316t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu {
        type uint32;
        must ". <= 9000" { error-message "mtu trop grand"; }
      }
    }
  }
}
"#;

/// Écriture minimale inventée du module qui définit `servicepoint` (aucun modèle de Cisco).
const MODULE_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

const MODULE_SVC: &str = r#"module svc-wp316t {
  yang-version 1.1;
  namespace "urn:nos:wp316t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key "name";
    ncs:servicepoint "vpn-p1";
    leaf name { type string; }
    leaf desc { type string; }
    list ep {
      key "device";
      leaf device { type string; }
      leaf iface { type string; }
      leaf mtu { type uint32; }
    }
  }
}
"#;

const TEMPLATE_VPN: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-p1">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <?foreach {ep}?>
    <device>
      <name>{device}</name>
      <config>
        <conf xmlns="urn:nos:wp316t">
          <interface>
            <nom>{iface}</nom>
            <description>{../desc}</description>
            <mtu>{mtu}</mtu>
          </interface>
        </conf>
      </config>
    </device>
    <?end?>
  </devices>
</config-template>
"#;

/// Interfaces possibles d'une instance : les deux premières préexistent dans la config de départ.
const INTERFACES: [&str; 4] = ["eth0", "eth1", "svc1", "svc2"];
const DESCRIPTIONS: [&str; 3] = ["ancienne", "fibre", "x"];
const MTUS: [u32; 2] = [1500, 9000];
const DESC_SERVICE: [&str; 3] = ["ancienne", "vpn-a", "d2"];

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for text in modules {
        builder = ok(
            builder.add_module_text(text, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(ok(builder.compile(), "compilation des modules"))
}

fn decoder(schema: &Arc<YangContext>, xml: &str) -> DataTree {
    if xml.is_empty() {
        return DataTree::new(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default()),
        "décodage",
    )
}

struct SchemasTest {
    schema: Arc<YangContext>,
    names: Vec<String>,
}

impl SchemasProvider for SchemasTest {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.names
            .iter()
            .any(|n| n == device)
            .then(|| Arc::clone(&self.schema))
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.names
            .iter()
            .any(|n| n == device)
            .then(|| "p-test".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.names.clone()
    }
}

/// Config d'un équipement : une entrée par (interface, description, mtu).
fn tree_conf(schema: &Arc<YangContext>, interfaces: &[(String, String, u32)]) -> DataTree {
    let mut xml = format!("<conf xmlns=\"{NS}\">");
    for (n, d, m) in interfaces {
        xml.push_str(&format!(
            "<interface><nom>{n}</nom><description>{d}</description><mtu>{m}</mtu></interface>"
        ));
    }
    xml.push_str("</conf>");
    decoder(schema, &xml)
}

/// La config réseau tirée au hasard : pour chaque équipement, (description, mtu) de `eth0` et `eth1`.
type Network = Vec<[(usize, usize); 2]>;

/// Une instance : description et, par équipement (indice), (interface, mtu).
#[derive(Debug, Clone)]
struct Parameters {
    desc: usize,
    eps: BTreeMap<usize, (usize, u32)>,
}

struct World {
    cycle: CycleServices,
    eq: Arc<YangContext>,
    svc: Arc<YangContext>,
    n: usize,
    network: Network,
}

fn device_name(i: usize) -> String {
    format!("r{}", i + 1)
}

fn world(network: &Network) -> World {
    let eq = compile(&[MODULE_YANG]);
    let names: Vec<String> = (0..network.len()).map(device_name).collect();
    let schemas: Arc<dyn SchemasProvider> = Arc::new(SchemasTest {
        schema: Arc::clone(&eq),
        names,
    });
    let registry = ServicePointRegistry::new();
    let template = ok(Template::parse("vpn", TEMPLATE_VPN), "template");
    ok(
        registry.record("vpn-p1", Implementation::OnlyTemplate(Arc::new(template))),
        "enregistrement du point",
    );
    World {
        cycle: CycleServices::new(Arc::new(registry), schemas),
        eq,
        svc: compile(&[MODULE_NCS, MODULE_SVC]),
        n: network.len(),
        network: network.clone(),
    }
}

impl World {
    /// Configs de départ : eth0 et eth1 de chaque équipement.
    fn configs(&self) -> DevicesState {
        (0..self.n)
            .map(|i| {
                let [(d0, m0), (d1, m1)] = self.network[i];
                let interfaces = vec![
                    ("eth0".to_owned(), DESCRIPTIONS[d0].to_owned(), MTUS[m0]),
                    ("eth1".to_owned(), DESCRIPTIONS[d1].to_owned(), MTUS[m1]),
                ];
                (device_name(i), tree_conf(&self.eq, &interfaces))
            })
            .collect()
    }

    /// Terminaisons effectives d'une instance : l'indice tiré est ramené à un équipement du
    /// monde (`% n`) ; `device` est la clé de la liste `ep`, donc la première terminaison
    /// gagne quand deux indices tombent sur le même équipement.
    fn eps(&self, p: &Parameters) -> BTreeMap<usize, (usize, u32)> {
        let mut eps = BTreeMap::new();
        for (device, ep) in &p.eps {
            eps.entry(device % self.n).or_insert(*ep);
        }
        eps
    }

    /// Vue de données avec ces instances `(name, paramètres)`.
    fn data(&self, instances: &[(&str, &Parameters)]) -> DataTree {
        let mut xml = String::new();
        for (name, p) in instances {
            xml.push_str(&format!(
                "<vpn xmlns=\"{NS_SVC}\"><name>{name}</name><desc>{}</desc>",
                DESC_SERVICE[p.desc]
            ));
            for (device, (iface, mtu)) in &self.eps(p) {
                xml.push_str(&format!(
                    "<ep><device>{}</device><iface>{}</iface><mtu>{mtu}</mtu></ep>",
                    device_name(device % self.n),
                    INTERFACES[*iface]
                ));
            }
            xml.push_str("</vpn>");
        }
        decoder(&self.svc, &xml)
    }

    fn compute(
        &self,
        data: &DataTree,
        configs: &DevicesState,
        memory: &ServiceMemory,
        operations: &[OperationService],
    ) -> Result<PlanService, ServiceError> {
        self.cycle.compute(&CycleEntry {
            data,
            configs,
            memory,
            operations,
        })
    }
}

fn id(name: &str) -> IdInstance {
    IdInstance::from_path(&ok(
        DataPath::parse(&format!("/svc-wp316t:vpn[name='{name}']")),
        "chemin",
    ))
}

fn create(name: &str) -> OperationService {
    OperationService::Create {
        instance: id(name),
        point: "vpn-p1".to_owned(),
    }
}

fn modify(name: &str) -> OperationService {
    OperationService::Modify {
        instance: id(name),
        point: "vpn-p1".to_owned(),
    }
}

fn delete(name: &str) -> OperationService {
    OperationService::Delete { instance: id(name) }
}

/// Les cibles remplacent les copies, comme le fait l'application sur les équipements.
fn with_targets(configs: &DevicesState, plan: &PlanService) -> DevicesState {
    let mut sequence = configs.clone();
    for (device, target) in plan.targets() {
        sequence.insert(device.clone(), target.clone());
    }
    sequence
}

// ---------------------------------------------------------------------------------------
// Stratégies
// ---------------------------------------------------------------------------------------

fn network() -> impl Strategy<Value = Network> {
    proptest::collection::vec([(0usize..3, 0usize..2), (0usize..3, 0usize..2)], 1..=4)
}

fn parameters() -> impl Strategy<Value = Parameters> {
    (
        0usize..3,
        proptest::collection::btree_map(0usize..4, (0usize..4, 1u32..=9000), 1..=4),
    )
        .prop_map(|(desc, eps)| Parameters { desc, eps })
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    // exigence: BRIEF-TEST-2
    // exigence: NSO-SERVICE-DELETE-01
    #[test]
    fn prop_cycle_creer_supprimer_identite(r in network(), p in parameters()) {
        let m = world(&r);
        let departure = m.configs();
        let memory = ServiceMemory::new_value();
        let creation = ok(
            m.compute(&m.data(&[("v", &p)]), &departure, &memory, &[create("v")]),
            "création",
        );
        let after_creation = with_targets(&departure, &creation);
        // la suppression défait tout : configs et mémoire
        let deletion = ok(
            m.compute(
                &m.data(&[]),
                &after_creation,
                creation.memory_after(),
                &[delete("v")],
            ),
            "suppression",
        );
        prop_assert_eq!(with_targets(&after_creation, &deletion), departure);
        prop_assert!(deletion.memory_after() == &memory);
    }

    // exigence: BRIEF-TEST-2
    // exigence: NSO-SERVICE-FASTMAP-04
    #[test]
    fn prop_cycle_modifier_equivalent_recreation(
        r in network(),
        p1 in parameters(),
        p2 in parameters(),
    ) {
        let m = world(&r);
        let departure = m.configs();
        let empty = ServiceMemory::new_value();
        let first_one = ok(
            m.compute(&m.data(&[("v", &p1)]), &departure, &empty, &[create("v")]),
            "création avec P1",
        );
        let apres_p1 = with_targets(&departure, &first_one);
        // modifier de P1 à P2
        let donnees_p2 = m.data(&[("v", &p2)]);
        let modification = ok(
            m.compute(&donnees_p2, &apres_p1, first_one.memory_after(), &[modify("v")]),
            "modification",
        );
        // créer directement avec P2
        let directe = ok(
            m.compute(&donnees_p2, &departure, &empty, &[create("v")]),
            "création avec P2",
        );
        prop_assert_eq!(
            with_targets(&apres_p1, &modification),
            with_targets(&departure, &directe)
        );
    }

    // exigence: BRIEF-TEST-2
    // exigence: NSO-SERVICE-FASTMAP-03
    #[test]
    fn prop_cycle_calcul_deterministe(r in network(), p1 in parameters(), p2 in parameters()) {
        let m = world(&r);
        let departure = m.configs();
        let memory = ServiceMemory::new_value();
        let data = m.data(&[("va", &p1), ("vb", &p2)]);
        let operations = [create("vb"), create("va")];
        let a = ok(m.compute(&data, &departure, &memory, &operations), "premier calcul");
        let b = ok(m.compute(&data, &departure, &memory, &operations), "second calcul");
        prop_assert_eq!(a.operations(), b.operations());
        prop_assert_eq!(a.targets(), b.targets());
        prop_assert!(a.memory_after() == b.memory_after());
        prop_assert_eq!(a.memory_modified(), b.memory_modified());
        prop_assert_eq!(a.warnings(), b.warnings());
        prop_assert_eq!(a.data_instances(), b.data_instances());
        prop_assert_eq!(a.differences().len(), b.differences().len());
        for (device, difference) in a.differences() {
            let other = b.differences().get(device);
            prop_assert!(other.is_some_and(|d| d.changes() == difference.changes()));
        }
    }

    // exigence: BRIEF-TEST-2
    // exigence: BRIEF-PERF-5
    #[test]
    fn prop_cycle_equipements_touches_ssi_delta_non_vide(r in network(), p in parameters()) {
        let m = world(&r);
        let departure = m.configs();
        let plan = ok(
            m.compute(
                &m.data(&[("v", &p)]),
                &departure,
                &ServiceMemory::new_value(),
                &[create("v")],
            ),
            "création",
        );
        // oracle : un équipement est touché si une de ses terminaisons diffère de sa config de départ
        let mut expected_all = BTreeSet::new();
        for (device, (iface, mtu)) in &m.eps(&p) {
            let i = device % m.n;
            let identical = INTERFACES[*iface]
                .strip_prefix("eth")
                .and_then(|s| s.parse::<usize>().ok())
                .is_some_and(|k| {
                    let (d, mt) = m.network[i][k];
                    DESCRIPTIONS[d] == DESC_SERVICE[p.desc] && MTUS[mt] == *mtu
                });
            if !identical {
                expected_all.insert(device_name(i));
            }
        }
        prop_assert_eq!(plan.touched_devices(), expected_all.clone());
        prop_assert_eq!(plan.is_empty(), expected_all.is_empty());
        // exactement les équipements dont la différence nette n'est pas vide
        let avec_difference: BTreeSet<String> = plan
            .differences()
            .iter()
            .filter(|(_, d)| !d.is_empty())
            .map(|(e, _)| e.clone())
            .collect();
        prop_assert_eq!(&avec_difference, &expected_all);
        prop_assert_eq!(plan.differences().len(), expected_all.len());
        let targets: BTreeSet<String> = plan.targets().keys().cloned().collect();
        prop_assert_eq!(targets, expected_all);
    }
}
