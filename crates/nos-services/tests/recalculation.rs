//! Tests d'acceptation (WP318T) du recalcul partiel des services : `MoteurRecalcul::{indexer, retirer,
//! instances_touchees, recalculer}` (contrat WP302, §7 and invariants `R1`, `R2`).
//!
//! Écrits contre les signatures et la documentation du contrat final, sans lire `recalculation.rs`.
//!
//! Notes de conception :
//!
//! - **Services de test** : des rappels Rust (`ServiceCallback`) qui déclarent leurs dépendances comme le
//!   ferait `Template::dependencies()` (§3.2 et §7) : `vpn` (lit `/global_values/as`), `tunnel` (change de
//!   racine : dépendance « tout »), `bridge` (lit une entrée d'une liste désignée par sa clé), `opaque`
//!   (ne déclare rien : `"/"` par défaut).
//! - **« Touché »** : un équipement est touché dès qu'il reçoit un message NETCONF. `nos-services` n'a pas
//!   `nos-connect` (donc pas de `TransactionContext`) : le plan de `recalculate` est appliqué par une
//!   aide du test qui ouvre une session du client de `nos-testkit` sur **chaque équipement du plan et
//!   sur aucun autre** (verrou, remplacement de la config, déverrouillage). Les compteurs sont ceux du
//!   journal du simulateur ; un équipement non concerné doit avoir un journal vide.
//! - Les tests qui ont besoin d'équipements démarrent une flotte (`Fleet::start`) dans le test ;
//!   ceux à 500 équipements tiennent dans un seul processus.
//! - Chaque test appelle `RecalculationEngine::index` avant toute autre étape du service : tant que WP318
//!   n'est pas fait, c'est lui qui fait échouer le test.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_xml};
use nos_data::diff::{Difference, diff};
use nos_data::value::DataValue;
use nos_services::cycle::{CycleServices, CycleEntry, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::recalculation::RecalculationEngine;
use nos_services::servicepoint::{Implementation, ServiceCallback, ServicePointRegistry};
use nos_services::template::OperationTemplate;
use nos_services::template::Template;
use nos_services::template::evaluation::{
    TemplateContext, DeviceEffect, Effects, SchemasProvider,
};
use nos_testkit::client_netconf::{
    ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret, SessionNetconf,
};
use nos_testkit::sim_behaviors::{Behaviors, Trigger, Effect, Failure, Repetition};
use nos_testkit::sim_fleet::{ConfigFleet, Fleet, FleetHandle};
use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, Direction, VersionBase};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const MODULE_SVC: &str = "nos-wp318t-svc";
const MODULE_DEVICE: &str = "nos-wp318t-eq";
const POINT_VPN: &str = "wp318t-vpn";
const POINT_TUNNEL: &str = "wp318t-tunnel";
const BRIDGE_PROBE: &str = "wp318t-pont";
const POINT_OPAQUE: &str = "wp318t-opaque";

/// Seuil de `BRIEF-PERF-5` : modifier un paramètre sur 500 équipements.
const MODIFICATION_THRESHOLD: Duration = Duration::from_secs(30);
/// Seuil de `BRIEF-PERF-4` : déployer un service sur 500 équipements (3 minutes).
const DEPLOYMENT_THRESHOLD: Duration = Duration::from_secs(180);
/// Taille de la flotte des tests d'échelle.
const FLEET_SCALE: usize = 500;

const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp318t:eq}conf/{urn:nos:wp318t:eq}interface\n    keys: [nom]\n";

const YANG_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

const YANG_SVC: &str = r#"module nos-wp318t-svc {
  yang-version 1.1;
  namespace "urn:nos:wp318t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  container globaux { leaf as { type uint32; } }
  container politiques {
    container qos {
      list classe { key nom; leaf nom { type string; } leaf debit { type uint32; } }
    }
  }
  container reserve { leaf note { type string; } }
  container liens {
    list lien { key nom; leaf nom { type string; } leaf debit { type uint32; } }
  }
  list vpn {
    key name;
    ncs:servicepoint "wp318t-vpn";
    leaf name { type string; }
    list lien { key equipement; leaf equipement { type string; } leaf debit { type uint32; } }
  }
  list tunnel {
    key name;
    ncs:servicepoint "wp318t-tunnel";
    leaf name { type string; }
    leaf equipement { type string; }
    leaf classe { type string; }
  }
  list pont {
    key name;
    ncs:servicepoint "wp318t-pont";
    leaf name { type string; }
    leaf equipement { type string; }
    leaf lien { type string; }
  }
  list opaque {
    key name;
    ncs:servicepoint "wp318t-opaque";
    leaf name { type string; }
    leaf equipement { type string; }
  }
}
"#;

const YANG_DEV: &str = r#"module nos-wp318t-eq {
  yang-version 1.1;
  namespace "urn:nos:wp318t:eq";
  prefix e;
  container conf {
    leaf as { type uint32; }
    list interface { key nom; leaf nom { type string; } leaf debit { type uint32; } }
  }
}
"#;

/// Template dont le contexte change (`set-root-node`) : le contrat (§3.2 et §7) veut que ses
/// dépendances contiennent `"/"`.
const TEMPLATE_ROOT_CHANGE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="wp318t-tunnel">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device tags="nocreate">
      <name>{device}</name>
      <config tags="merge">
        <?set-root-node {/politiques/qos}?>
        <conf xmlns="urn:nos:wp318t:eq">
          <interface>
            <nom>{name}</nom>
            <debit>{classe/debit}</debit>
          </interface>
        </conf>
      </config>
    </device>
  </devices>
</config-template>
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), text)
}

fn id_of(list: &str, name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/{MODULE_SVC}:{list}[name='{name}']")))
}

fn set(ids: &[&IdInstance]) -> BTreeSet<IdInstance> {
    ids.iter().map(|i| (*i).clone()).collect()
}

fn devices(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// `r00001`, `r00002`... comme les noms que donne la flotte du simulateur.
fn fleet_names(count: usize) -> Vec<String> {
    (1..=count).map(|i| format!("r{i:05}")).collect()
}

fn dependencies_text(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|t| (*t).to_owned()).collect()
}

// ---------------------------------------------------------------------------------------
// Services de test (rappels Rust)
// ---------------------------------------------------------------------------------------

fn failure(point: &str, reason: impl std::fmt::Display) -> ServiceError {
    ServiceError::CallbackFailed {
        point: point.to_owned(),
        reason: reason.to_string(),
    }
}

fn effect(
    point: &str,
    device: &str,
    text: &str,
    value: Option<DataValue>,
) -> Result<DeviceEffect, ServiceError> {
    Ok(DeviceEffect {
        device: device.to_owned(),
        path: DataPath::parse(text).map_err(|e| failure(point, e))?,
        operation: OperationTemplate::Merge,
        value,
        insertion: None,
    })
}

fn read_u32(
    point: &str,
    data: &DataTree,
    text: &str,
) -> Result<Option<u32>, ServiceError> {
    let c = DataPath::parse(text).map_err(|e| failure(point, e))?;
    Ok(
        match data.obtain(&c).and_then(|v| v.value().cloned()) {
            Some(DataValue::Uint32(n)) => Some(n),
            _ => None,
        },
    )
}

/// Valeurs texte des feuilles `name`, `device`, `class_name`, `link` de l'instance.
fn leaves_text(
    point: &str,
    context: &TemplateContext<'_>,
) -> Result<BTreeMap<String, String>, ServiceError> {
    let view = context
        .data()
        .obtain(context.instance())
        .ok_or_else(|| failure(point, "instance absente des données"))?;
    let mut leaves = BTreeMap::new();
    for child in view.children() {
        if let Some(DataValue::Chain(text)) = child.value() {
            leaves.insert(child.name().to_owned(), text.clone());
        }
    }
    Ok(leaves)
}

fn field<'a>(
    point: &str,
    leaves: &'a BTreeMap<String, String>,
    name: &str,
) -> Result<&'a String, ServiceError> {
    leaves
        .get(name)
        .ok_or_else(|| failure(point, format!("feuille {name} absente")))
}

/// `vpn` : une interface `<name du vpn>` par équipement de ses `link`, plus l'AS commun. Lit
/// `/global_values/as`.
struct VpnCallback;

impl ServiceCallback for VpnCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let data = context.data();
        let view = data
            .obtain(context.instance())
            .ok_or_else(|| failure(POINT_VPN, "instance absente des données"))?;
        let mut name = None;
        let mut links = Vec::new();
        for child in view.children() {
            match (child.name(), child.value()) {
                ("name", Some(DataValue::Chain(text))) => name = Some(text.clone()),
                ("lien", _) => {
                    let mut device = None;
                    let mut throughput = None;
                    for f in child.children() {
                        match (f.name(), f.value()) {
                            ("equipement", Some(DataValue::Chain(t))) => device = Some(t.clone()),
                            ("debit", Some(DataValue::Uint32(n))) => throughput = Some(*n),
                            _ => {}
                        }
                    }
                    if let Some(e) = device {
                        links.push((e, throughput));
                    }
                }
                _ => {}
            }
        }
        let name = name.ok_or_else(|| failure(POINT_VPN, "nom absent"))?;
        let as_global = read_u32(POINT_VPN, data, &format!("/{MODULE_SVC}:globaux/as"))?;
        let mut effects = Vec::new();
        for (device, throughput) in links {
            if let Some(a) = as_global {
                effects.push(effect(
                    POINT_VPN,
                    &device,
                    &format!("/{MODULE_DEVICE}:conf/as"),
                    Some(DataValue::Uint32(a)),
                )?);
            }
            let interface = format!("/{MODULE_DEVICE}:conf/interface[nom='{name}']");
            effects.push(effect(POINT_VPN, &device, &interface, None)?);
            if let Some(d) = throughput {
                effects.push(effect(
                    POINT_VPN,
                    &device,
                    &format!("{interface}/debit"),
                    Some(DataValue::Uint32(d)),
                )?);
            }
        }
        Ok(Effects::new(effects))
    }

    fn dependencies(&self) -> Vec<String> {
        dependencies_text(&["/globaux/as", "debit"])
    }
}

/// `tunnel` : lit la classe `/politiques/qos/class_name[name=<class_name>]/throughput` après un changement de
/// racine. Un template qui fait cela déclare la dépendance « tout » (`"/"`, §7, décision B3).
struct TunnelCallback;

impl ServiceCallback for TunnelCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let leaves = leaves_text(POINT_TUNNEL, context)?;
        let name = field(POINT_TUNNEL, &leaves, "name")?;
        let device = field(POINT_TUNNEL, &leaves, "equipement")?;
        let class_name = field(POINT_TUNNEL, &leaves, "classe")?;
        let throughput = read_u32(
            POINT_TUNNEL,
            context.data(),
            &format!("/{MODULE_SVC}:politiques/qos/classe[nom='{class_name}']/debit"),
        )?;
        let interface = format!("/{MODULE_DEVICE}:conf/interface[nom='t-{name}']");
        let mut effects = vec![effect(POINT_TUNNEL, device, &interface, None)?];
        if let Some(d) = throughput {
            effects.push(effect(
                POINT_TUNNEL,
                device,
                &format!("{interface}/debit"),
                Some(DataValue::Uint32(d)),
            )?);
        }
        Ok(Effects::new(effects))
    }

    fn dependencies(&self) -> Vec<String> {
        dependencies_text(&["classe", "/"])
    }
}

/// `bridge` : lit `throughput` dans l'entrée `/links/link[name=<link>]` désignée par sa clé. Le template
/// équivalent lit la clé `/links/link/name` (le contexte passe à l'entrée) puis `throughput` en relatif.
struct BridgeCallback;

impl ServiceCallback for BridgeCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let leaves = leaves_text(BRIDGE_PROBE, context)?;
        let name = field(BRIDGE_PROBE, &leaves, "name")?;
        let device = field(BRIDGE_PROBE, &leaves, "equipement")?;
        let link = field(BRIDGE_PROBE, &leaves, "lien")?;
        let throughput = read_u32(
            BRIDGE_PROBE,
            context.data(),
            &format!("/{MODULE_SVC}:liens/lien[nom='{link}']/debit"),
        )?;
        let interface = format!("/{MODULE_DEVICE}:conf/interface[nom='p-{name}']");
        let mut effects = vec![effect(BRIDGE_PROBE, device, &interface, None)?];
        if let Some(d) = throughput {
            effects.push(effect(
                BRIDGE_PROBE,
                device,
                &format!("{interface}/debit"),
                Some(DataValue::Uint32(d)),
            )?);
        }
        Ok(Effects::new(effects))
    }

    fn dependencies(&self) -> Vec<String> {
        dependencies_text(&["/liens/lien/nom", "lien"])
    }
}

/// `opaque` : ne déclare **aucune** dépendance (valeur par défaut du trait : `["/"]`) ; écrit toujours
/// la même chose.
struct OpaqueCallback;

impl ServiceCallback for OpaqueCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let leaves = leaves_text(POINT_OPAQUE, context)?;
        let name = field(POINT_OPAQUE, &leaves, "name")?;
        let device = field(POINT_OPAQUE, &leaves, "equipement")?;
        let interface = format!("/{MODULE_DEVICE}:conf/interface[nom='o-{name}']");
        Ok(Effects::new(vec![
            effect(POINT_OPAQUE, device, &interface, None)?,
            effect(
                POINT_OPAQUE,
                device,
                &format!("{interface}/debit"),
                Some(DataValue::Uint32(1)),
            )?,
        ]))
    }
}

// ---------------------------------------------------------------------------------------
// Les données de service, sous forme d'une description qu'on modifie puis qu'on construit
// ---------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Data {
    as_global: Option<u32>,
    classes: BTreeMap<String, u32>,
    links: BTreeMap<String, u32>,
    note: Option<String>,
    vpns: BTreeMap<String, BTreeMap<String, u32>>,
    tunnels: BTreeMap<String, (String, String)>,
    bridges: BTreeMap<String, (String, String)>,
    opaque_items: BTreeMap<String, String>,
}

impl Data {
    /// Ajoute le vpn `name` sur les `devices`, tous avec le même débit.
    fn with_vpn(mut self, name: &str, devices: &[String], throughput: u32) -> Data {
        let links = devices.iter().map(|e| (e.clone(), throughput)).collect();
        self.vpns.insert(name.to_owned(), links);
        self
    }

    fn with_as(mut self, value: u32) -> Data {
        self.as_global = Some(value);
        self
    }

    fn with_note(mut self, text: &str) -> Data {
        self.note = Some(text.to_owned());
        self
    }

    fn with_class(mut self, name: &str, throughput: u32) -> Data {
        self.classes.insert(name.to_owned(), throughput);
        self
    }

    fn with_global_link(mut self, name: &str, throughput: u32) -> Data {
        self.links.insert(name.to_owned(), throughput);
        self
    }

    fn with_tunnel(mut self, name: &str, device: &str, class_name: &str) -> Data {
        self.tunnels
            .insert(name.to_owned(), (device.to_owned(), class_name.to_owned()));
        self
    }

    fn with_bridge(mut self, name: &str, device: &str, link: &str) -> Data {
        self.bridges
            .insert(name.to_owned(), (device.to_owned(), link.to_owned()));
        self
    }

    fn with_opaque(mut self, name: &str, device: &str) -> Data {
        self.opaque_items.insert(name.to_owned(), device.to_owned());
        self
    }

    /// Arbre de la vue de données.
    fn tree(&self, svc: &Arc<YangContext>) -> DataTree {
        let mut a = DataTree::new(Arc::clone(svc));
        if let Some(v) = self.as_global {
            ok(
                a.define_leaf(
                    &path(&format!("/{MODULE_SVC}:globaux/as")),
                    DataValue::Uint32(v),
                ),
                "as",
            );
        }
        for (class_name, throughput) in &self.classes {
            let c = path(&format!(
                "/{MODULE_SVC}:politiques/qos/classe[nom='{class_name}']/debit"
            ));
            ok(a.define_leaf(&c, DataValue::Uint32(*throughput)), "classe");
        }
        for (link, throughput) in &self.links {
            let c = path(&format!("/{MODULE_SVC}:liens/lien[nom='{link}']/debit"));
            ok(a.define_leaf(&c, DataValue::Uint32(*throughput)), "lien global");
        }
        if let Some(note) = &self.note {
            let c = path(&format!("/{MODULE_SVC}:reserve/note"));
            ok(a.define_leaf(&c, DataValue::Chain(note.clone())), "note");
        }
        for (name, links) in &self.vpns {
            ok(
                a.create(&path(&format!("/{MODULE_SVC}:vpn[name='{name}']"))),
                "vpn",
            );
            for (device, throughput) in links {
                let c = path(&format!(
                    "/{MODULE_SVC}:vpn[name='{name}']/lien[equipement='{device}']/debit"
                ));
                ok(a.define_leaf(&c, DataValue::Uint32(*throughput)), "lien du vpn");
            }
        }
        for (name, (device, class_name)) in &self.tunnels {
            let base = format!("/{MODULE_SVC}:tunnel[name='{name}']");
            ok(
                a.define_leaf(
                    &path(&format!("{base}/equipement")),
                    DataValue::Chain(device.clone()),
                ),
                "tunnel",
            );
            ok(
                a.define_leaf(
                    &path(&format!("{base}/classe")),
                    DataValue::Chain(class_name.clone()),
                ),
                "tunnel",
            );
        }
        for (name, (device, link)) in &self.bridges {
            let base = format!("/{MODULE_SVC}:pont[name='{name}']");
            ok(
                a.define_leaf(
                    &path(&format!("{base}/equipement")),
                    DataValue::Chain(device.clone()),
                ),
                "pont",
            );
            ok(
                a.define_leaf(
                    &path(&format!("{base}/lien")),
                    DataValue::Chain(link.clone()),
                ),
                "pont",
            );
        }
        for (name, device) in &self.opaque_items {
            let c = path(&format!("/{MODULE_SVC}:opaque[name='{name}']/equipement"));
            ok(
                a.define_leaf(&c, DataValue::Chain(device.clone())),
                "opaque",
            );
        }
        a
    }

    /// Instances de service décrites, avec leur point.
    fn instances(&self) -> Vec<(IdInstance, &'static str)> {
        let mut v = Vec::new();
        v.extend(self.vpns.keys().map(|n| (id_of("vpn", n), POINT_VPN)));
        v.extend(
            self.tunnels
                .keys()
                .map(|n| (id_of("tunnel", n), POINT_TUNNEL)),
        );
        v.extend(self.bridges.keys().map(|n| (id_of("pont", n), BRIDGE_PROBE)));
        v.extend(
            self.opaque_items
                .keys()
                .map(|n| (id_of("opaque", n), POINT_OPAQUE)),
        );
        v
    }

    /// Les opérations `Create` de toutes les instances.
    fn operations_create(&self) -> Vec<OperationService> {
        self.instances()
            .into_iter()
            .map(|(instance, point)| OperationService::Create {
                instance,
                point: point.to_owned(),
            })
            .collect()
    }

    /// Dépendances déclarées par l'implémentation de chaque instance.
    fn dependencies(&self) -> Vec<(IdInstance, Vec<String>)> {
        let mut v = Vec::new();
        v.extend(
            self.vpns
                .keys()
                .map(|n| (id_of("vpn", n), VpnCallback.dependencies())),
        );
        v.extend(
            self.tunnels
                .keys()
                .map(|n| (id_of("tunnel", n), TunnelCallback.dependencies())),
        );
        v.extend(
            self.bridges
                .keys()
                .map(|n| (id_of("pont", n), BridgeCallback.dependencies())),
        );
        v.extend(
            self.opaque_items
                .keys()
                .map(|n| (id_of("opaque", n), OpaqueCallback.dependencies())),
        );
        v
    }
}

/// Moteur dont l'index suit les dépendances déclarées par les rappels des instances décrites. Premier
/// appel du service dans chaque test.
fn engine_for(data: &Data) -> RecalculationEngine {
    let mut engine = RecalculationEngine::new();
    for (instance, dependencies) in data.dependencies() {
        engine.index(&instance, &dependencies);
    }
    engine
}

// ---------------------------------------------------------------------------------------
// Le monde : schémas, registre, cycle
// ---------------------------------------------------------------------------------------

struct Provider {
    schema: Arc<YangContext>,
    names: Vec<String>,
}

impl SchemasProvider for Provider {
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
            .then(|| "profil-wp318t".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.names.clone()
    }
}

fn yang_context(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for text in modules {
        builder = ok(
            builder.add_module_text(text, FormatSource::Yang),
            "module YANG",
        );
    }
    Arc::new(ok(builder.compile(), "compilation YANG"))
}

struct World {
    svc: Arc<YangContext>,
    eq: Arc<YangContext>,
    cycle: CycleServices,
    names: Vec<String>,
}

impl World {
    fn new(names: Vec<String>) -> World {
        let svc = yang_context(&[YANG_NCS, YANG_SVC]);
        let eq = yang_context(&[YANG_DEV]);
        let registry = Arc::new(ServicePointRegistry::new());
        ok(
            registry.record(POINT_VPN, Implementation::Callback(Arc::new(VpnCallback))),
            "point vpn",
        );
        ok(
            registry.record(POINT_TUNNEL, Implementation::Callback(Arc::new(TunnelCallback))),
            "point tunnel",
        );
        ok(
            registry.record(BRIDGE_PROBE, Implementation::Callback(Arc::new(BridgeCallback))),
            "point pont",
        );
        ok(
            registry.record(POINT_OPAQUE, Implementation::Callback(Arc::new(OpaqueCallback))),
            "point opaque",
        );
        let schemas: Arc<dyn SchemasProvider> = Arc::new(Provider {
            schema: Arc::clone(&eq),
            names: names.clone(),
        });
        World {
            svc,
            eq,
            cycle: CycleServices::new(registry, schemas),
            names,
        }
    }

    /// Une config vide par équipement.
    fn empty_configs(&self) -> DevicesState {
        self.names
            .iter()
            .map(|n| (n.clone(), DataTree::new(Arc::clone(&self.eq))))
            .collect()
    }

    fn empty_config(&self) -> DataTree {
        DataTree::new(Arc::clone(&self.eq))
    }
}

/// Copie des configs `base` où les équipements du plan prennent leur config voulue.
fn with_targets(base: &DevicesState, plan: &PlanService) -> DevicesState {
    let mut configs = base.clone();
    for (device, target) in plan.targets() {
        configs.insert(device.clone(), target.clone());
    }
    configs
}

/// État du service après un cycle : données, configs et mémoire.
struct State {
    data: DataTree,
    spec: Data,
    configs: DevicesState,
    memory: ServiceMemory,
}

/// Crée toutes les instances de `spec` (un seul `compute`), sans cible externe.
fn create_all(world: &World, spec: Data) -> (State, PlanService) {
    let data = spec.tree(&world.svc);
    let configs = world.empty_configs();
    let memory = ServiceMemory::new_value();
    let operations = spec.operations_create();
    let plan = ok(
        world.cycle.compute(&CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        }),
        "calculer (création)",
    );
    let state = State {
        configs: with_targets(&configs, &plan),
        memory: plan.memory_after().clone(),
        data,
        spec,
    };
    (state, plan)
}

/// Résultat d'un changement de données.
struct Change {
    difference: Difference,
    after: DataTree,
    touched: BTreeSet<IdInstance>,
    plan: PlanService,
}

fn change(world: &World, engine: &RecalculationEngine, state: &State, after: &Data) -> Change {
    change_with(world, engine, state, after, &[])
}

fn change_with(
    world: &World,
    engine: &RecalculationEngine,
    state: &State,
    after: &Data,
    operations: &[OperationService],
) -> Change {
    let tree = after.tree(&world.svc);
    let difference = ok(diff(&state.data, &tree), "différence des données");
    let touched = engine.touched_instances(&difference, &state.memory);
    let plan = ok(
        engine.recalculate(
            &world.cycle,
            &CycleEntry {
                data: &tree,
                configs: &state.configs,
                memory: &state.memory,
                operations,
            },
            &difference,
        ),
        "recalculer",
    );
    Change {
        difference,
        after: tree,
        touched,
        plan,
    }
}

/// Seulement `touched_instances`, pour les tests qui ne calculent pas de plan.
fn touched_by(
    world: &World,
    engine: &RecalculationEngine,
    state: &State,
    after: &Data,
) -> BTreeSet<IdInstance> {
    let tree = after.tree(&world.svc);
    let difference = ok(diff(&state.data, &tree), "différence des données");
    engine.touched_instances(&difference, &state.memory)
}

/// Recalcul **complet** de référence : `compute` de toutes les instances de la mémoire (opération
/// `Modify`), sur les mêmes données.
fn recalculation_complete(world: &World, state: &State, after: &DataTree) -> PlanService {
    let operations: Vec<OperationService> = state
        .spec
        .instances()
        .into_iter()
        .map(|(instance, point)| OperationService::Modify {
            instance,
            point: point.to_owned(),
        })
        .collect();
    ok(
        world.cycle.compute(&CycleEntry {
            data: after,
            configs: &state.configs,
            memory: &state.memory,
            operations: &operations,
        }),
        "calculer (recalcul complet)",
    )
}

fn value_u32(tree: &DataTree, text: &str) -> Option<u32> {
    match tree
        .obtain(&path(text))
        .and_then(|v| v.value().cloned())
    {
        Some(DataValue::Uint32(n)) => Some(n),
        _ => None,
    }
}

fn throughput_interface(configs: &DevicesState, device: &str, interface: &str) -> Option<u32> {
    configs.get(device).and_then(|c| {
        value_u32(
            c,
            &format!("/{MODULE_DEVICE}:conf/interface[nom='{interface}']/debit"),
        )
    })
}

// ---------------------------------------------------------------------------------------
// Flotte de simulateurs : application du plan, compteurs, relecture
// ---------------------------------------------------------------------------------------

struct Credentials {
    user: String,
    password: String,
}

fn random_pick() -> u64 {
    use std::hash::{BuildHasher, Hasher, RandomState};
    let mut h = RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(nanos);
    h.finish()
}

fn identifiers() -> Credentials {
    Credentials {
        user: format!("u{:016x}", random_pick()),
        password: format!("m{:016x}{:016x}", random_pick(), random_pick()),
    }
}

async fn open(address: SocketAddr, id: &Credentials) -> Result<SessionNetconf, String> {
    ClientNetconf::connect(ConnectionParameters {
        host: address.ip().to_string(),
        port: address.port(),
        user: id.user.clone(),
        secret: Secret::Password(id.password.clone()),
        host_key: HostKeyPolicy::AcceptEverything,
        timeout: Duration::from_secs(60),
        versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    })
    .await
    .map_err(|e| format!("connexion à {address} : {e:?}"))
}

/// Pose la config `xml` sur l'équipement : verrou, remplacement du contenu de `running`, déverrouillage.
async fn send(address: SocketAddr, id: &Credentials, xml: &str) -> Result<(), String> {
    let mut session = open(address, id).await?;
    let lock = session
        .lock(Datastore::Running)
        .await
        .map_err(|e| format!("lock : {e:?}"))?;
    if !lock.ok {
        return Err(format!("lock refusé : {}", lock.raw));
    }
    let copy = session
        .copy_config(Datastore::Running, &format!("<config>{xml}</config>"))
        .await
        .map_err(|e| format!("copy-config : {e:?}"))?;
    if !copy.ok {
        return Err(format!("copy-config refusé : {}", copy.raw));
    }
    let released = session
        .unlock(Datastore::Running)
        .await
        .map_err(|e| format!("unlock : {e:?}"))?;
    if !released.ok {
        return Err(format!("unlock refusé : {}", released.raw));
    }
    session
        .close_session()
        .await
        .map_err(|e| format!("close-session : {e:?}"))?;
    Ok(())
}

/// Lit la config courante de l'équipement.
async fn read(
    address: SocketAddr,
    id: &Credentials,
    schema: &Arc<YangContext>,
) -> Result<DataTree, String> {
    let mut session = open(address, id).await?;
    let response = session
        .get_config(Datastore::Running, None)
        .await
        .map_err(|e| format!("get-config : {e:?}"))?;
    let data: NodeXml = response
        .data
        .ok_or_else(|| format!("get-config sans données : {}", response.raw))?;
    let mut bytes = String::new();
    for child in &data.children {
        bytes.push_str(&child.serialize());
    }
    let tree = decoder_xml(schema, bytes.as_bytes(), &DecodingOptions::default())
        .map_err(|e| format!("décodage de la config lue : {e:?}"))?;
    session
        .close_session()
        .await
        .map_err(|e| format!("close-session : {e:?}"))?;
    Ok(tree)
}

/// Une flotte de simulateurs sans latence, dans le processus du test.
struct Bench {
    world: World,
    fleet: FleetHandle,
    id: Credentials,
}

impl Bench {
    async fn start(count: usize, overloads: BTreeMap<usize, Behaviors>) -> Bench {
        let id = identifiers();
        let initial = Arc::new(ok(
            NodeXml::parse(&format!("<data xmlns=\"{NS_NETCONF_BASE}\"/>")),
            "config initiale",
        ));
        let mut template = ConfigSimulator::new_value(
            "gabarit",
            Authentication::Password {
                user: id.user.clone(),
                password: id.password.clone(),
            },
        );
        template.config_initial = Some(initial);
        template.schema = ok(LightSchema::from_yaml(LIGHT_SCHEMA), "schéma léger");
        let fleet = ok(
            Fleet::start(ConfigFleet {
                prefix_name: "r".to_owned(),
                count,
                template,
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port_base: 0,
                overloads,
            })
            .await,
            "démarrage de la flotte",
        );
        Bench {
            world: World::new(fleet_names(count)),
            fleet,
            id,
        }
    }

    fn addresses(&self) -> BTreeMap<String, SocketAddr> {
        self.fleet.devices().into_iter().collect()
    }

    /// Applique le plan : une session sur chaque équipement de `plan.targets()` et sur aucun autre, 32 au
    /// plus en même temps.
    async fn deploy(&self, plan: &PlanService) -> Result<(), String> {
        let addresses = self.addresses();
        let limit = Arc::new(tokio::sync::Semaphore::new(32));
        let mut tasks = tokio::task::JoinSet::new();
        for (device, target) in plan.targets() {
            let address = *addresses
                .get(device)
                .ok_or_else(|| format!("équipement {device} absent de la flotte"))?;
            let xml = encoder_xml(
                target,
                &EncodingOptions {
                    indentation: None,
                    envelope: None,
                    mark_defaults: false,
                },
            );
            let id = Credentials {
                user: self.id.user.clone(),
                password: self.id.password.clone(),
            };
            let limit = Arc::clone(&limit);
            let name = device.clone();
            tasks.spawn(async move {
                let _permitted = limit.acquire_owned().await.map_err(|e| e.to_string())?;
                send(address, &id, &xml)
                    .await
                    .map_err(|e| format!("{name} : {e}"))
            });
        }
        while let Some(end) = tasks.join_next().await {
            end.map_err(|e| e.to_string())??;
        }
        Ok(())
    }

    /// Relit la config de chaque équipement de `devices` (concurrence limitée) et la compare à la
    /// config voulue ; rend les noms des équipements dont la config relue diffère.
    async fn verify(
        &self,
        devices: &BTreeSet<String>,
        requested: &DevicesState,
    ) -> Result<Vec<String>, String> {
        let addresses = self.addresses();
        let limit = Arc::new(tokio::sync::Semaphore::new(32));
        let mut tasks = tokio::task::JoinSet::new();
        for device in devices {
            let address = *addresses
                .get(device)
                .ok_or_else(|| format!("équipement {device} absent de la flotte"))?;
            let desired = requested
                .get(device)
                .cloned()
                .unwrap_or_else(|| self.world.empty_config());
            let id = Credentials {
                user: self.id.user.clone(),
                password: self.id.password.clone(),
            };
            let schema = Arc::clone(&self.world.eq);
            let limit = Arc::clone(&limit);
            let name = device.clone();
            tasks.spawn(async move {
                let _permitted = limit.acquire_owned().await.map_err(|e| e.to_string())?;
                let reread_entry = read(address, &id, &schema)
                    .await
                    .map_err(|e| format!("{name} : {e}"))?;
                Ok::<Option<String>, String>((reread_entry != desired).then_some(name))
            });
        }
        let mut differing = Vec::new();
        while let Some(end) = tasks.join_next().await {
            if let Some(name) = end.map_err(|e| e.to_string())?? {
                differing.push(name);
            }
        }
        differing.sort();
        Ok(differing)
    }

    /// Vide le journal de tous les simulateurs (les compteurs repartent de zéro).
    fn clear_logs(&self) {
        for (name, _) in self.fleet.devices() {
            if let Some(sim) = self.fleet.simulator(&name) {
                sim.clear_log();
            }
        }
    }

    /// Messages (hors `hello`) reçus par l'équipement.
    fn requests(&self, device: &str) -> usize {
        present(self.fleet.simulator(device), device)
            .log()
            .iter()
            .filter(|m| m.direction == Direction::Received && !m.xml.contains("hello"))
            .count()
    }

    /// Aucun message d'aucune sorte (`hello` compris) et aucune session ouverte.
    fn silent(&self, device: &str) -> bool {
        let sim = present(self.fleet.simulator(device), device);
        sim.log().is_empty() && sim.sessions_open() == 0
    }

    /// Équipements du simulateur qui ont reçu au moins un message.
    fn touches(&self) -> BTreeSet<String> {
        self.fleet
            .devices()
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| !self.silent(name))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------
// Tests d'acceptation (spec WP318T)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalculation_parameter_local_only_one_touched() {
    let names = fleet_names(10);
    let prior = Data::default()
        .with_as(65000)
        .with_vpn("v1", &names, 100)
        .with_vpn("v2", &names, 200);
    let engine = engine_for(&prior);
    let bench = Bench::start(10, BTreeMap::new()).await;
    let (state, creation) = create_all(&bench.world, prior.clone());
    ok(bench.deploy(&creation).await, "déploiement initial");
    bench.clear_logs();

    // La bande passante du vpn v1 change sur r00003 seulement.
    let mut after = prior.clone();
    if let Some(links) = after.vpns.get_mut("v1") {
        links.insert("r00003".to_owned(), 150);
    }
    let c = change(&bench.world, &engine, &state, &after);

    let (v1, v2) = (id_of("vpn", "v1"), id_of("vpn", "v2"));
    assert_eq!(
        c.touched,
        set(&[&v1]),
        "seule l'instance v1 est touchée"
    );
    assert_eq!(c.plan.touched_devices(), devices(&["r00003"]));
    assert_eq!(
        c.plan.operations(),
        &[OperationService::Modify {
            instance: v1,
            point: POINT_VPN.to_owned()
        }],
        "v2 n'est pas réévaluée"
    );
    assert!(!c.touched.contains(&v2));
    assert_eq!(
        throughput_interface(c.plan.targets(), "r00003", "v1"),
        Some(150),
        "la config voulue de r00003 porte la nouvelle bande passante"
    );

    ok(bench.deploy(&c.plan).await, "application du plan");
    assert_eq!(bench.touches(), devices(&["r00003"]));
    for name in fleet_names(10).iter().filter(|n| *n != "r00003") {
        assert!(bench.silent(name), "{name} ne doit recevoir aucun message");
    }
    let differing = ok(
        bench.verify(&devices(&["r00003"]), c.plan.targets())
            .await,
        "relecture",
    );
    assert!(
        differing.is_empty(),
        "config de r00003 différente : {differing:?}"
    );
}

// exigence: BRIEF-PERF-4
#[test]
fn recalculation_parameter_global_all_touched() {
    let names = fleet_names(10);
    let prior = Data::default()
        .with_as(65000)
        .with_vpn("v1", &names, 100)
        .with_vpn("v2", &names[..5], 200);
    let engine = engine_for(&prior);
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());

    // L'AS commun change : toutes les instances qui le lisent, donc tous les équipements.
    let mut after = prior.clone();
    after.as_global = Some(65001);
    let c = change(&world, &engine, &state, &after);

    let (v1, v2) = (id_of("vpn", "v1"), id_of("vpn", "v2"));
    assert_eq!(c.touched, set(&[&v1, &v2]));
    assert_eq!(
        c.plan.touched_devices(),
        devices(&[
            "r00001", "r00002", "r00003", "r00004", "r00005", "r00006", "r00007", "r00008",
            "r00009", "r00010"
        ])
    );
    for device in fleet_names(10) {
        assert_eq!(
            value_u32(
                &c.plan.targets()[&device],
                &format!("/{MODULE_DEVICE}:conf/as")
            ),
            Some(65001),
            "{device}"
        );
    }

    // Le plan est celui d'un recalcul complet.
    let complete = recalculation_complete(&world, &state, &c.after);
    assert_eq!(c.plan.touched_devices(), complete.touched_devices());
    assert_eq!(c.plan.targets(), complete.targets());
    assert_eq!(c.plan.differences(), complete.differences());
    assert_eq!(c.plan.operations(), complete.operations());
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalculation_add_device_service() {
    let ten = fleet_names(10);
    let prior = Data::default().with_as(65000).with_vpn("v1", &ten, 100);
    let engine = engine_for(&prior);
    let bench = Bench::start(11, BTreeMap::new()).await;
    let (state, creation) = create_all(&bench.world, prior.clone());
    ok(bench.deploy(&creation).await, "déploiement initial");
    bench.clear_logs();

    // Un 11e équipement entre dans l'instance.
    let mut after = prior.clone();
    if let Some(links) = after.vpns.get_mut("v1") {
        links.insert("r00011".to_owned(), 100);
    }
    let c = change(&bench.world, &engine, &state, &after);

    assert_eq!(c.touched, set(&[&id_of("vpn", "v1")]));
    assert_eq!(c.plan.touched_devices(), devices(&["r00011"]));
    assert_eq!(throughput_interface(c.plan.targets(), "r00011", "v1"), Some(100));
    assert_eq!(
        value_u32(&c.plan.targets()["r00011"], &format!("/{MODULE_DEVICE}:conf/as")),
        Some(65000)
    );

    ok(bench.deploy(&c.plan).await, "application du plan");
    assert_eq!(bench.touches(), devices(&["r00011"]));
    for name in &ten {
        assert!(bench.silent(name), "{name} ne doit recevoir aucun message");
    }
    let differing = ok(
        bench.verify(&devices(&["r00011"]), c.plan.targets())
            .await,
        "relecture",
    );
    assert!(
        differing.is_empty(),
        "config de r00011 différente : {differing:?}"
    );
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalculation_removal_device_service() {
    let names = fleet_names(10);
    let prior = Data::default().with_as(65000).with_vpn("v1", &names, 100);
    let engine = engine_for(&prior);
    let bench = Bench::start(10, BTreeMap::new()).await;
    let (state, creation) = create_all(&bench.world, prior.clone());
    ok(bench.deploy(&creation).await, "déploiement initial");
    bench.clear_logs();

    // r00004 sort de l'instance : seul cet équipement doit être nettoyé.
    let mut after = prior.clone();
    if let Some(links) = after.vpns.get_mut("v1") {
        links.remove("r00004");
    }
    let c = change(&bench.world, &engine, &state, &after);

    assert_eq!(c.touched, set(&[&id_of("vpn", "v1")]));
    assert_eq!(c.plan.touched_devices(), devices(&["r00004"]));
    assert!(
        c.plan.targets()["r00004"].is_empty(),
        "r00004 n'a plus rien de l'instance : l'inverse est complet"
    );
    assert!(c.plan.memory_modified());

    ok(bench.deploy(&c.plan).await, "application du plan");
    assert_eq!(bench.touches(), devices(&["r00004"]));
    for name in names.iter().filter(|n| *n != "r00004") {
        assert!(bench.silent(name), "{name} ne doit recevoir aucun message");
    }
    let differing = ok(
        bench.verify(&devices(&["r00004"]), c.plan.targets())
            .await,
        "relecture",
    );
    assert!(
        differing.is_empty(),
        "r00004 n'est pas nettoyé : {differing:?}"
    );
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalculation_device_unreachable_neutral() {
    // r00007 accepte la connexion du déploiement initial, puis refuse toute connexion.
    let mut overloads = BTreeMap::new();
    overloads.insert(
        7,
        Behaviors {
            outages: vec![Failure {
                trigger: Trigger::AfterConnections(1),
                effect: Effect::RefuseConnection,
                repetition: Repetition::Always,
            }],
            ..Behaviors::default()
        },
    );
    let names = fleet_names(10);
    let prior = Data::default().with_as(65000).with_vpn("v1", &names, 100);
    let engine = engine_for(&prior);
    let bench = Bench::start(10, overloads).await;
    let (state, creation) = create_all(&bench.world, prior.clone());
    ok(bench.deploy(&creation).await, "déploiement initial");
    bench.clear_logs();

    let mut after = prior.clone();
    if let Some(links) = after.vpns.get_mut("v1") {
        links.insert("r00002".to_owned(), 250);
    }
    let c = change(&bench.world, &engine, &state, &after);

    // Le plan ne touche pas r00007 : l'application réussit sans le contacter.
    assert_eq!(c.plan.touched_devices(), devices(&["r00002"]));
    let outcome = bench.deploy(&c.plan).await;
    assert_eq!(outcome, Ok(()), "aucune erreur de connexion attendue");
    assert!(
        bench.silent("r00007"),
        "l'équipement hors ligne n'est pas contacté"
    );
    assert_eq!(bench.touches(), devices(&["r00002"]));
}

// exigence: NSO-SERVICE-REDEPLOY-05
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalculation_data_without_reader_nothing_to_do() {
    let names = fleet_names(4);
    let prior = Data::default()
        .with_as(65000)
        .with_note("a")
        .with_vpn("v1", &names, 100);
    let engine = engine_for(&prior);
    let bench = Bench::start(4, BTreeMap::new()).await;
    let (state, creation) = create_all(&bench.world, prior.clone());
    ok(bench.deploy(&creation).await, "déploiement initial");
    bench.clear_logs();

    // `/reserve/note` n'est lue par aucun service.
    let mut after = prior.clone();
    after.note = Some("b".to_owned());
    let c = change(&bench.world, &engine, &state, &after);

    assert!(c.touched.is_empty(), "personne ne lit /reserve/note");
    assert!(c.plan.is_empty());
    assert!(c.plan.operations().is_empty());
    assert!(c.plan.touched_devices().is_empty());
    assert!(!c.plan.memory_modified());
    ok(bench.deploy(&c.plan).await, "application d'un plan vide");
    for name in &names {
        assert!(bench.silent(name), "{name} ne doit recevoir aucun message");
    }
}

// exigence: NSO-SERVICE-REDEPLOY-11
#[test]
fn recalculation_dependencies_conservative_by_default() {
    assert_eq!(
        OpaqueCallback.dependencies(),
        dependencies_text(&["/"]),
        "un rappel qui ne déclare rien dépend de tout"
    );
    let names = fleet_names(3);
    let prior = Data::default()
        .with_as(65000)
        .with_note("a")
        .with_vpn("v1", &names, 100)
        .with_opaque("o1", "r00001");
    let engine = engine_for(&prior);
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());
    let (v1, o1) = (id_of("vpn", "v1"), id_of("opaque", "o1"));

    // Une donnée que personne ne lit touche tout de même l'instance opaque, et elle seule ; la
    // différence nette est vide : le plan ne touche aucun équipement.
    let mut without_reader = prior.clone();
    without_reader.note = Some("b".to_owned());
    let c = change(&world, &engine, &state, &without_reader);
    assert_eq!(c.touched, set(&[&o1]));
    assert_eq!(
        c.plan.operations(),
        &[OperationService::Modify {
            instance: o1.clone(),
            point: POINT_OPAQUE.to_owned()
        }]
    );
    assert!(c.plan.is_empty());
    assert!(c.plan.touched_devices().is_empty());

    // Une donnée lue par vpn les touche tous les deux.
    let mut with_reader = prior.clone();
    with_reader.as_global = Some(65001);
    let c = change(&world, &engine, &state, &with_reader);
    assert_eq!(c.touched, set(&[&v1, &o1]));
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalculation_prefix_and_descendant() {
    let names = fleet_names(2);
    let prior = Data::default()
        .with_class("c0", 10)
        .with_note("a")
        .with_vpn("v1", &names, 100);
    let v1 = id_of("vpn", "v1");
    let mut engine = RecalculationEngine::new();
    engine.index(&v1, &dependencies_text(&["/politiques/qos"]));
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());

    // `/politiques` : préfixe de la dépendance.
    let mut without_policies = prior.clone();
    without_policies.classes.clear();
    assert_eq!(
        touched_by(&world, &engine, &state, &without_policies),
        set(&[&v1]),
        "la suppression de /politiques touche l'instance"
    );

    // `/politiques/qos/class_name/...` : descendant de la dépendance.
    let mut class_modified = prior.clone();
    class_modified.classes.insert("c0".to_owned(), 20);
    assert_eq!(
        touched_by(&world, &engine, &state, &class_modified),
        set(&[&v1]),
        "la modification d'une classe touche l'instance"
    );

    // `/reserve` : sans rapport.
    let mut other = prior.clone();
    other.note = Some("b".to_owned());
    assert!(
        touched_by(&world, &engine, &state, &other).is_empty(),
        "une donnée hors de la dépendance ne touche pas l'instance"
    );
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn recalculation_scale_five_hundred_devices_modification() {
    let names = fleet_names(FLEET_SCALE);
    let prior = Data::default().with_as(65000).with_vpn("v1", &names, 100);
    let engine = engine_for(&prior);
    let bench = Bench::start(FLEET_SCALE, BTreeMap::new()).await;
    let (state, creation) = create_all(&bench.world, prior.clone());
    ok(
        bench.deploy(&creation).await,
        "déploiement initial des 500 équipements",
    );
    bench.clear_logs();

    // Le débit ne change que sur 5 équipements.
    let five = devices(&["r00010", "r00020", "r00030", "r00040", "r00050"]);
    let mut after = prior.clone();
    if let Some(links) = after.vpns.get_mut("v1") {
        for device in &five {
            links.insert(device.clone(), 175);
        }
    }

    // De bout en bout : données, différence, instances touchées, calcul, application, relecture.
    let start = Instant::now();
    let c = change(&bench.world, &engine, &state, &after);
    ok(bench.deploy(&c.plan).await, "application du plan");
    let differing = ok(
        bench.verify(&c.plan.touched_devices(), c.plan.targets())
            .await,
        "relecture",
    );
    let duration = start.elapsed();

    assert!(
        duration < MODIFICATION_THRESHOLD,
        "modification sur 500 équipements : {duration:?}, seuil {MODIFICATION_THRESHOLD:?} (30 s)"
    );
    assert_eq!(c.touched, set(&[&id_of("vpn", "v1")]));
    assert_eq!(c.plan.touched_devices(), five);
    assert!(
        differing.is_empty(),
        "configs relues différentes : {differing:?}"
    );
    assert_eq!(
        bench.touches(),
        five,
        "les 495 autres équipements ont un journal vide"
    );
    let muted = names.iter().filter(|n| bench.silent(n)).count();
    assert_eq!(muted, FLEET_SCALE - 5);
}

// exigence: BRIEF-PERF-4, NSO-SERVICE-MULTI-01
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn recalculation_scale_five_hundred_devices_deployment() {
    let names = fleet_names(FLEET_SCALE);
    let spec = Data::default().with_as(65000).with_vpn("v1", &names, 100);
    let engine = engine_for(&spec);
    let bench = Bench::start(FLEET_SCALE, BTreeMap::new()).await;

    // Création de l'instance sur les 500 simulateurs, de bout en bout.
    let start = Instant::now();
    let (state, creation) = create_all(&bench.world, spec.clone());
    let deployment = bench.deploy(&creation).await;
    let duration = start.elapsed();

    assert_eq!(deployment, Ok(()), "la transaction doit réussir");
    assert!(
        duration < DEPLOYMENT_THRESHOLD,
        "déploiement sur 500 équipements : {duration:?}, seuil {DEPLOYMENT_THRESHOLD:?} (180 s)"
    );
    assert_eq!(creation.touched_devices().len(), FLEET_SCALE);

    // Les 500 configs sont celles voulues.
    let all: BTreeSet<String> = names.iter().cloned().collect();
    let differing = ok(bench.verify(&all, creation.targets()).await, "relecture");
    assert!(
        differing.is_empty(),
        "{} configs différentes",
        differing.len()
    );
    for name in &names {
        assert_eq!(
            throughput_interface(creation.targets(), name, "v1"),
            Some(100),
            "{name}"
        );
    }

    // Un recalcul sur une différence vide ne fait plus rien.
    let empty = ok(diff(&state.data, &state.data), "différence vide");
    assert!(engine.touched_instances(&empty, &state.memory).is_empty());
    let plan = ok(
        engine.recalculate(
            &bench.world.cycle,
            &CycleEntry {
                data: &state.data,
                configs: &state.configs,
                memory: &state.memory,
                operations: &[],
            },
            &empty,
        ),
        "recalculer sans changement",
    );
    assert!(plan.is_empty());
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalculation_touched_definition_by_message_or_lock() {
    let names = fleet_names(10);
    let prior = Data::default().with_as(65000).with_vpn("v1", &names, 100);
    let engine = engine_for(&prior);
    let bench = Bench::start(10, BTreeMap::new()).await;
    let (state, creation) = create_all(&bench.world, prior.clone());
    ok(bench.deploy(&creation).await, "déploiement initial");
    // Après le déploiement initial, tout le monde a été touché ; les compteurs repartent de zéro.
    assert_eq!(bench.touches().len(), 10);

    // Le client a reçu toutes les réponses, mais le simulateur termine la fermeture dans sa tâche
    // serveur. Attendre un état réellement stable évite qu'un dernier message de fermeture soit
    // compté après la remise à zéro des journaux.
    let rest = tokio::time::timeout(Duration::from_secs(10), async {
        let calm_required = Duration::from_millis(250);
        let mut previous_messages = None;
        let mut calm_since = None;
        loop {
            let mut sessions_open = 0;
            let mut messages = 0;
            for (name, _) in bench.fleet.devices() {
                if let Some(sim) = bench.fleet.simulator(&name) {
                    sessions_open += sim.sessions_open();
                    messages += sim.log().len();
                }
            }

            let now = Instant::now();
            if sessions_open == 0 && previous_messages == Some(messages) {
                let calm_start = calm_since.get_or_insert(now);
                if now.duration_since(*calm_start) >= calm_required {
                    break;
                }
            } else {
                calm_since = None;
            }
            previous_messages = Some(messages);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        rest.is_ok(),
        "les simulateurs ne sont pas restés au repos avant la remise à zéro des journaux"
    );
    bench.clear_logs();
    assert!(bench.touches().is_empty());

    let mut after = prior.clone();
    if let Some(links) = after.vpns.get_mut("v1") {
        links.insert("r00003".to_owned(), 300);
    }
    let c = change(&bench.world, &engine, &state, &after);
    // La transaction que construirait `apply` ne porte que les équipements du plan.
    ok(
        bench.world.cycle.build_transaction(&c.plan),
        "construire_transaction",
    );
    ok(bench.deploy(&c.plan).await, "application du plan");

    assert!(bench.requests("r00003") > 0, "r00003 reçoit des messages");
    for name in names.iter().filter(|n| *n != "r00003") {
        let sim = present(bench.fleet.simulator(name), name);
        assert!(sim.log().is_empty(), "{name} : message reçu");
        assert_eq!(
            sim.sessions_open(),
            0,
            "{name} : session ouverte (verrou possible)"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Tests du contrat final (§7) : « tout », entrée de liste, retirer, remplacement
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalculation_dependency_all_after_context_change() {
    let prior = Data::default()
        .with_note("a")
        .with_class("c0", 10)
        .with_tunnel("t1", "r00001", "c0");
    let t1 = id_of("tunnel", "t1");
    let mut engine = RecalculationEngine::new();
    // Ce que déclare un template qui change de racine : ses chemins relatifs ne sont plus analysables,
    // donc `"/"` s'ajoute à ses dépendances (décision B3).
    engine.index(&t1, &TunnelCallback.dependencies());
    let world = World::new(fleet_names(1));
    let (state, _) = create_all(&world, prior.clone());

    // Une donnée sans aucun rapport avec les textes de dépendance touche tout de même l'instance.
    let mut other = prior.clone();
    other.note = Some("b".to_owned());
    let c = change(&world, &engine, &state, &other);
    assert_eq!(c.touched, set(&[&t1]), "dépendance « tout »");
    assert!(
        c.plan.is_empty(),
        "faux recalcul : la différence nette est vide"
    );

    // La classe lue après le changement de racine : l'instance est touchée et son équipement mis à jour.
    let mut class_name = prior.clone();
    class_name.classes.insert("c0".to_owned(), 40);
    let c = change(&world, &engine, &state, &class_name);
    assert_eq!(c.touched, set(&[&t1]));
    assert_eq!(c.plan.touched_devices(), devices(&["r00001"]));
    assert_eq!(throughput_interface(c.plan.targets(), "r00001", "t-t1"), Some(40));
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalculation_template_root_change_depends_on_all() {
    let t = ok(
        Template::parse("wp318t-racine", TEMPLATE_ROOT_CHANGE),
        "analyse du template",
    );
    let dependencies = t.dependencies();
    assert!(
        dependencies.iter().any(|d| d == "/"),
        "set-root-node : dépendance « tout » attendue, obtenu {dependencies:?}"
    );

    let prior = Data::default()
        .with_note("a")
        .with_class("c0", 10)
        .with_tunnel("t1", "r00001", "c0");
    let t1 = id_of("tunnel", "t1");
    let mut engine = RecalculationEngine::new();
    engine.index(&t1, &dependencies);
    let world = World::new(fleet_names(1));
    let (state, _) = create_all(&world, prior.clone());

    let mut other = prior.clone();
    other.note = Some("b".to_owned());
    assert_eq!(
        touched_by(&world, &engine, &state, &other),
        set(&[&t1])
    );
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalculation_dependency_on_list_entry() {
    let names = fleet_names(2);
    let prior = Data::default()
        .with_as(65000)
        .with_note("a")
        .with_global_link("l1", 100)
        .with_bridge("p1", "r00001", "l1")
        .with_vpn("v1", &names, 100);
    let engine = engine_for(&prior);
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());
    let (p1, v1) = (id_of("pont", "p1"), id_of("vpn", "v1"));
    let _ = v1;

    // Le pont lit la clé `/links/link/name` : la dépendance est l'entrée de liste, donc la
    // modification d'une autre feuille de l'entrée (`throughput`) le touche.
    let mut throughput = prior.clone();
    throughput.links.insert("l1".to_owned(), 200);
    let c = change(&world, &engine, &state, &throughput);
    assert_eq!(c.touched, set(&[&p1]), "seul le pont lit l'entrée l1");
    assert_eq!(c.plan.touched_devices(), devices(&["r00001"]));
    assert_eq!(
        throughput_interface(c.plan.targets(), "r00001", "p-p1"),
        Some(200)
    );

    // Une entrée voisine de la même liste : l'instance est touchée aussi (dépendance conservatrice),
    // mais rien ne change sur les équipements.
    let mut adjacent = prior.clone();
    adjacent.links.insert("l2".to_owned(), 50);
    let c = change(&world, &engine, &state, &adjacent);
    assert_eq!(c.touched, set(&[&p1]));
    assert!(c.plan.is_empty());

    // Une donnée sans rapport ne touche personne.
    let mut other = prior.clone();
    other.note = Some("b".to_owned());
    assert!(touched_by(&world, &engine, &state, &other).is_empty());
}

// exigence: BRIEF-TEST-1, NSO-SERVICE-REDEPLOY-05
#[test]
fn recalculation_remove_instance() {
    let names = fleet_names(2);
    let prior = Data::default()
        .with_as(65000)
        .with_vpn("v1", &names, 100)
        .with_vpn("v2", &names, 200);
    let mut engine = engine_for(&prior);
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());
    let (v1, v2) = (id_of("vpn", "v1"), id_of("vpn", "v2"));
    let mut after = prior.clone();
    after.as_global = Some(65001);
    assert_eq!(
        touched_by(&world, &engine, &state, &after),
        set(&[&v1, &v2])
    );

    // Après `remove`, l'instance n'est plus jamais rendue.
    engine.remove(&v1);
    assert_eq!(
        touched_by(&world, &engine, &state, &after),
        set(&[&v2])
    );
    let mut note = prior.clone();
    note.note = Some("x".to_owned());
    assert!(touched_by(&world, &engine, &state, &note).is_empty());

    // Retirer une instance inconnue ou déjà retirée : rien.
    engine.remove(&v1);
    engine.remove(&id_of("vpn", "inconnu"));
    assert_eq!(
        touched_by(&world, &engine, &state, &after),
        set(&[&v2])
    );

    // Une instance retirée de l'index puis de nouveau indexée revient.
    engine.index(&v1, &dependencies_text(&["/globaux/as"]));
    assert_eq!(
        touched_by(&world, &engine, &state, &after),
        set(&[&v1, &v2])
    );
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalculation_index_replaces_dependencies() {
    let names = fleet_names(2);
    let prior = Data::default()
        .with_as(65000)
        .with_class("c0", 10)
        .with_vpn("v1", &names, 100);
    let mut engine = engine_for(&prior);
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());
    let v1 = id_of("vpn", "v1");
    let mut as_change = prior.clone();
    as_change.as_global = Some(65001);
    let mut class_changed = prior.clone();
    class_changed.classes.insert("c0".to_owned(), 11);
    assert_eq!(
        touched_by(&world, &engine, &state, &as_change),
        set(&[&v1])
    );
    assert!(touched_by(&world, &engine, &state, &class_changed).is_empty());

    // Nouvelles dépendances : les anciennes ne comptent plus.
    engine.index(&v1, &dependencies_text(&["/politiques/qos/classe/debit"]));
    assert!(touched_by(&world, &engine, &state, &as_change).is_empty());
    assert_eq!(
        touched_by(&world, &engine, &state, &class_changed),
        set(&[&v1])
    );
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalculation_touched_limited_to_memory_instances() {
    let names = fleet_names(1);
    let prior = Data::default().with_as(65000).with_vpn("v1", &names, 100);
    let mut engine = engine_for(&prior);
    // Une instance indexée mais inconnue de la mémoire, qui dépend de tout.
    let ghost = id_of("vpn", "fantome");
    engine.index(&ghost, &dependencies_text(&["/"]));
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());

    let mut after = prior.clone();
    after.as_global = Some(65001);
    let touched = touched_by(&world, &engine, &state, &after);
    assert_eq!(touched, set(&[&id_of("vpn", "v1")]));
    assert!(!touched.contains(&ghost));
}

// exigence: NSO-SERVICE-FASTMAP-05
#[test]
fn recalculation_instance_deleted_from_data() {
    let names = fleet_names(3);
    let prior = Data::default()
        .with_as(65000)
        .with_vpn("v1", &names, 100)
        .with_vpn("v2", &names, 200);
    let engine = engine_for(&prior);
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());
    let (v1, v2) = (id_of("vpn", "v1"), id_of("vpn", "v2"));

    // Le nœud de v2 disparaît des données : `Delete`, et l'inverse n'atteint que ses équipements.
    let mut after = prior.clone();
    after.vpns.remove("v2");
    let c = change(&world, &engine, &state, &after);
    assert_eq!(c.touched, set(&[&v2]));
    assert_eq!(
        c.plan.operations(),
        &[OperationService::Delete {
            instance: v2.clone()
        }]
    );
    assert_eq!(c.plan.modified_instances(), set(&[&v2]));
    assert_eq!(
        c.plan.touched_devices(),
        devices(&["r00001", "r00002", "r00003"])
    );
    assert!(!c.plan.memory_after().contains(&v2));
    assert!(c.plan.memory_after().contains(&v1));
    for device in fleet_names(3) {
        assert_eq!(throughput_interface(c.plan.targets(), &device, "v2"), None);
        assert_eq!(
            throughput_interface(c.plan.targets(), &device, "v1"),
            Some(100)
        );
    }
}

// exigence: NSO-SERVICE-REDEPLOY-11
#[test]
fn recalculation_explicit_operation_not_duplicated() {
    let names = fleet_names(2);
    let prior = Data::default()
        .with_as(65000)
        .with_vpn("v1", &names, 100)
        .with_vpn("v2", &names, 200);
    let engine = engine_for(&prior);
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());
    let (v1, v2) = (id_of("vpn", "v1"), id_of("vpn", "v2"));

    // v1 est déjà nommée par l'appelant : le recalcul n'ajoute que v2 (sinon `OperationsConflict`).
    let mut after = prior.clone();
    after.as_global = Some(65001);
    let explicit = [OperationService::Modify {
        instance: v1.clone(),
        point: POINT_VPN.to_owned(),
    }];
    let c = change_with(&world, &engine, &state, &after, &explicit);
    assert_eq!(c.touched, set(&[&v1, &v2]));
    assert_eq!(
        c.plan.operations(),
        &[
            OperationService::Modify {
                instance: v1,
                point: POINT_VPN.to_owned()
            },
            OperationService::Modify {
                instance: v2,
                point: POINT_VPN.to_owned()
            }
        ]
    );
}

// exigence: NSO-SERVICE-REDEPLOY-11, NSO-SERVICE-REDEPLOY-05
#[test]
fn recalculation_replayable_and_idempotent() {
    let names = fleet_names(4);
    let prior = Data::default()
        .with_as(65000)
        .with_vpn("v1", &names, 100)
        .with_vpn("v2", &names[..2], 200);
    let engine = engine_for(&prior);
    let world = World::new(names);
    let (state, _) = create_all(&world, prior.clone());
    let mut after = prior.clone();
    after.as_global = Some(65002);

    // Rejouer le même recalcul donne le même plan.
    let a = change(&world, &engine, &state, &after);
    let b = change(&world, &engine, &state, &after);
    assert_eq!(a.touched, b.touched);
    assert_eq!(a.plan.operations(), b.plan.operations());
    assert_eq!(a.plan.differences(), b.plan.differences());
    assert_eq!(a.plan.targets(), b.plan.targets());
    assert_eq!(a.plan.memory_after(), b.plan.memory_after());
    assert_eq!(a.plan.warnings(), b.plan.warnings());
    assert!(!a.plan.is_empty());

    // Une fois le plan appliqué, la même différence ne change plus rien.
    let applied = State {
        configs: with_targets(&state.configs, &a.plan),
        memory: a.plan.memory_after().clone(),
        data: a.after.clone(),
        spec: after.clone(),
    };
    let still = ok(
        engine.recalculate(
            &world.cycle,
            &CycleEntry {
                data: &applied.data,
                configs: &applied.configs,
                memory: &applied.memory,
                operations: &[],
            },
            &a.difference,
        ),
        "recalculer après application",
    );
    assert!(still.is_empty());
    assert!(still.touched_devices().is_empty());
}
