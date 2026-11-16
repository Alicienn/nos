//! Tests d'acceptation verrouillés (WP513T) : profil déclaratif Arista EOS (gNMI, OpenConfig).
//!
//! Aucun banc requis : le simulateur gNMI de `nos-testkit` (WP502, réalisé par WP511) joue un EOS
//! qui annonce des modèles OpenConfig, sous TLS (certificat de test `rcgen`). Le profil lu est celui
//! du dépôt, `profiles/arista-eos/` (écrit par WP513). Données, modèles YANG et noms : inventés ou
//! publics (noms de modèles OpenConfig), aucun contenu constructeur.
//!
//! Les tests `p01` à `p07` jugent le profil et le client. Les tests `b01` à `b09` y rejouent « à
//! blanc », contre le simulateur, les neuf scénarios du banc (`banc_eos.rs`) : même enchaînement,
//! mêmes vérifications, sans EOS. Ils portent les mêmes noms que ceux du banc parce que la ligne
//! `done_when` de la spec les cherche dans ce fichier-ci (voir le rapport).
//!
//! Choix de lecture :
//! - une erreur rendue par `ClientGnmi` est enveloppée (`Operation { .. }`) : on teste par `cause()` ;
//! - le simulateur n'a pas de modèle YANG : son schéma léger est écrit ici, avec des noms locaux
//!   OpenConfig ; le schéma `nos-yang` des tests `p03` et `p04` est un module inventé ;
//! - `serde_json` n'est pas une dépendance de test de la crate : un `Value` s'obtient par
//!   `ControlValue::to_json` et se compare par son texte canonique (clés triées) ;
//! - les tests qui attendent un délai ont des marges larges (machine chargée).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_connect::errors::{WriteEffect, ConnectionError};
use nos_connect::gnmi::{
    GnmiPath, ClientGnmi, GnmiEncoding, GnmiMessageKind, MaskedValues, MessageGnmi,
    GnmiUpdate, NotificationGnmi, GnmiObserver, OperationGnmi, OptionsProjection,
    GnmiOrigin, GnmiParameters, PlanSet, GnmiDataType, GnmiValue, VerificationTls,
    decoder_message_gnmi,
};
use nos_connect::netconf_transport::{TransportTimeouts, Secret};
use nos_connect::profile::{
    SupportLevel, DeviceProfile, ProfileRegistry, WriteStrategy, ProfileTransport,
};
use nos_data::path::DataPath;
use nos_data::merge::Edition;
use nos_data::value::DataValue;
use nos_testkit::sim_behaviors::Repetition;
use nos_testkit::sim_gnmi::{
    GnmiAuthentication, ControlPath, ConfigGnmiSimulator, GnmiTrigger, GnmiEffect,
    ControlItem, ControlEncoding, SimulatedLeaf, FixtureTls, GnmiIdentifier, SimulatedList,
    ModelControl, OptionsFixtureTls, GnmiFailure, GnmiSimulatorHandle, RpcGnmi, LightGnmiSchema,
    SecretGnmi, GnmiSimulator, LeafType, ControlValue,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

// ---------------------------------------------------------------------------------------
// Constantes et aides (sans unwrap ni expect : le lint du workspace vise aussi les tests)
// ---------------------------------------------------------------------------------------

const USER: &str = "nos-test";
const PASSWORD: &str = "nos-test-mdp-invente-513";
const OPENCONFIG_MODELS: [&str; 3] = [
    "openconfig-interfaces",
    "openconfig-vlan",
    "openconfig-network-instance",
];

/// État initial du faux équipement (noms locaux OpenConfig). `Ethernet1` sert aux tests de lecture
/// et d'écriture simples, `Ethernet2` et `Ethernet3` restent nus pour les scénarios `b03` à `b09`.
const INITIAL: &str = r#"{
  "interfaces": {"interface": [
    {"name": "Ethernet1", "config": {"name": "Ethernet1", "description": "initial", "mtu": 1500, "enabled": true}},
    {"name": "Ethernet2", "config": {"name": "Ethernet2", "enabled": true}},
    {"name": "Ethernet3", "config": {"name": "Ethernet3", "enabled": true}}
  ]},
  "network-instances": {"network-instance": [
    {"name": "default", "config": {"name": "default"}}
  ]}
}"#;

const INSTANCE: &str = "/network-instances/network-instance[name=default]";

/// Exécute une expression JSON et rend un `serde_json::Value` sans nommer la crate.
macro_rules! json {
    ($text:expr) => {
        ok(
            ControlValue::JsonIetf($text.as_bytes().to_vec()).to_json(),
            "JSON de test",
        )
    };
}

fn root_repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    match outcome {
        Ok(v) => v,
        Err(e) => panic!("{context} : {e:?}"),
    }
}

fn error_of<T: std::fmt::Debug>(
    outcome: Result<T, ConnectionError>,
    context: &str,
) -> ConnectionError {
    match outcome {
        Ok(v) => panic!("{context} : succès inattendu ({v:?})"),
        Err(e) => e,
    }
}

fn some<T>(option: Option<T>, context: &str) -> T {
    match option {
        Some(v) => v,
        None => panic!("{context} : absent"),
    }
}

fn repository_profile() -> DeviceProfile {
    ok(
        DeviceProfile::do_load(&root_repository().join("profils/arista-eos")),
        "profil arista-eos",
    )
}

/// Tous les fichiers sous `root` (récursif, ordre stable). Un dossier absent donne une liste vide.
fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut outcome = Vec::new();
    let mut to_see = vec![root.to_path_buf()];
    while let Some(folder) = to_see.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                to_see.push(path);
            } else {
                outcome.push(path);
            }
        }
    }
    outcome.sort();
    outcome
}

fn path(text: &str) -> GnmiPath {
    ok(GnmiPath::parse(text, GnmiOrigin::Openconfig), text)
}

fn control_path(elements: &[(&str, Option<(&str, &str)>)]) -> ControlPath {
    ControlPath {
        origin: Some("openconfig".to_owned()),
        elements: elements
            .iter()
            .map(|(name, key)| ControlItem {
                name: (*name).to_owned(),
                keys: key
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect::<BTreeMap<_, _>>(),
            })
            .collect(),
    }
}

fn update(path_text: &str, json: &str) -> GnmiUpdate {
    GnmiUpdate {
        path: path(path_text),
        value: GnmiValue::JsonIetf(json.as_bytes().to_vec()),
    }
}

fn plan_update(updates: Vec<GnmiUpdate>) -> PlanSet {
    PlanSet {
        updates,
        ..PlanSet::default()
    }
}

/// Texte canonique (clés triées) d'une charge JSON.
fn canonical(bytes: &[u8]) -> String {
    ok(
        ControlValue::JsonIetf(bytes.to_vec()).to_json(),
        "charge JSON",
    )
    .to_string()
}

/// Concatène le texte de toutes les valeurs d'une lecture.
fn notifications_text(notifications: &[NotificationGnmi]) -> String {
    let mut text = String::new();
    for n in notifications {
        for m in &n.updates {
            match &m.value {
                GnmiValue::JsonIetf(o) | GnmiValue::Json(o) => {
                    text.push_str(&String::from_utf8_lossy(o));
                }
                other => text.push_str(&format!("{other:?}")),
            }
            text.push('\n');
        }
    }
    text
}

fn data_canonical(sim: &GnmiSimulatorHandle) -> String {
    some(sim.data("openconfig"), "données openconfig").to_string()
}

/// Observateur qui garde les octets exacts envoyés.
#[derive(Default)]
struct Capture {
    sent_all: Mutex<Vec<(OperationGnmi, Vec<u8>)>>,
}

impl Capture {
    fn sets(&self) -> Vec<Vec<u8>> {
        let guard = match self.sent_all.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        guard
            .iter()
            .filter(|(op, _)| *op == OperationGnmi::Set)
            .map(|(_, o)| o.clone())
            .collect()
    }
}

impl GnmiObserver for Capture {
    fn sent(&self, operation: OperationGnmi, message: &[u8]) {
        let mut guard = match self.sent_all.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        guard.push((operation, message.to_vec()));
    }

    fn received(&self, _operation: OperationGnmi, _message: &[u8]) {}
}

// ---------------------------------------------------------------------------------------
// Faux EOS : schéma léger, données, simulateur, client
// ---------------------------------------------------------------------------------------

fn list(path: &str, keys: &[&str]) -> SimulatedList {
    SimulatedList {
        path: path.to_owned(),
        keys: keys.iter().map(|c| (*c).to_owned()).collect(),
    }
}

fn leaf(path: &str, leaf_type: LeafType) -> SimulatedLeaf {
    SimulatedLeaf {
        path: path.to_owned(),
        leaf_type,
        config: true,
    }
}

fn free_text() -> LeafType {
    LeafType::Chain { max_length: None }
}

fn integer(min: i64, max: i64) -> LeafType {
    LeafType::Integer { min, max }
}

/// Schéma léger OpenConfig du faux équipement : interfaces, VLAN, BGP, routes statiques.
fn schema_light() -> LightGnmiSchema {
    let i = "/interfaces/interface";
    let sub = "/interfaces/interface/subinterfaces/subinterface";
    let nor = "/network-instances/network-instance";
    let proto = "/network-instances/network-instance/protocols/protocol";
    let lists = vec![
        list(i, &["name"]),
        list(sub, &["index"]),
        list(&format!("{sub}/ipv4/addresses/address"), &["ip"]),
        list(nor, &["name"]),
        list(&format!("{nor}/vlans/vlan"), &["vlan-id"]),
        list(proto, &["identifier", "name"]),
        list(
            &format!("{proto}/bgp/neighbors/neighbor"),
            &["neighbor-address"],
        ),
        list(&format!("{proto}/static-routes/static"), &["prefix"]),
        list(
            &format!("{proto}/static-routes/static/next-hops/next-hop"),
            &["index"],
        ),
    ];
    let mut leaves = vec![
        leaf(&format!("{i}/name"), free_text()),
        leaf(&format!("{i}/config/name"), free_text()),
        leaf(
            &format!("{i}/config/description"),
            LeafType::Chain {
                max_length: Some(80),
            },
        ),
        leaf(&format!("{i}/config/mtu"), integer(68, 9216)),
        leaf(&format!("{i}/config/enabled"), LeafType::Boolean),
        leaf(&format!("{sub}/index"), integer(0, 65535)),
        leaf(&format!("{sub}/config/index"), integer(0, 65535)),
        leaf(&format!("{sub}/ipv4/addresses/address/ip"), free_text()),
        leaf(
            &format!("{sub}/ipv4/addresses/address/config/ip"),
            free_text(),
        ),
        leaf(
            &format!("{sub}/ipv4/addresses/address/config/prefix-length"),
            integer(0, 32),
        ),
        leaf(
            &format!("{i}/ethernet/switched-vlan/config/interface-mode"),
            LeafType::Enumeration(vec!["ACCESS".to_owned(), "TRUNK".to_owned()]),
        ),
        leaf(
            &format!("{i}/ethernet/switched-vlan/config/access-vlan"),
            integer(1, 4094),
        ),
        leaf(&format!("{nor}/name"), free_text()),
        leaf(&format!("{nor}/config/name"), free_text()),
        leaf(&format!("{nor}/vlans/vlan/vlan-id"), integer(1, 4094)),
        leaf(&format!("{nor}/vlans/vlan/config/vlan-id"), integer(1, 4094)),
        leaf(&format!("{nor}/vlans/vlan/config/name"), free_text()),
        leaf(
            &format!("{nor}/vlans/vlan/config/status"),
            LeafType::Enumeration(vec!["ACTIVE".to_owned(), "SUSPENDED".to_owned()]),
        ),
        leaf(&format!("{proto}/identifier"), free_text()),
        leaf(&format!("{proto}/name"), free_text()),
        leaf(&format!("{proto}/config/identifier"), free_text()),
        leaf(&format!("{proto}/config/name"), free_text()),
        leaf(
            &format!("{proto}/bgp/global/config/as"),
            integer(1, 4_294_967_295),
        ),
        leaf(
            &format!("{proto}/bgp/global/config/router-id"),
            free_text(),
        ),
        leaf(
            &format!("{proto}/bgp/neighbors/neighbor/neighbor-address"),
            free_text(),
        ),
        leaf(
            &format!("{proto}/bgp/neighbors/neighbor/config/neighbor-address"),
            free_text(),
        ),
        leaf(
            &format!("{proto}/bgp/neighbors/neighbor/config/peer-as"),
            integer(1, 4_294_967_295),
        ),
    ];
    let fixed = format!("{proto}/static-routes/static");
    for f in [
        format!("{fixed}/prefix"),
        format!("{fixed}/config/prefix"),
        format!("{fixed}/next-hops/next-hop/config/next-hop"),
    ] {
        leaves.push(leaf(&f, free_text()));
    }
    for f in [
        format!("{fixed}/next-hops/next-hop/index"),
        format!("{fixed}/next-hops/next-hop/config/index"),
    ] {
        leaves.push(leaf(&f, free_text()));
    }
    LightGnmiSchema { lists, leaves }
}

fn control_models(names: &[&str]) -> Vec<ModelControl> {
    names.iter()
        .map(|name| ModelControl {
            name: (*name).to_owned(),
            organization: "OpenConfig working group".to_owned(),
            version: "1.0.0".to_owned(),
        })
        .collect()
}

struct Fake {
    sim: GnmiSimulatorHandle,
    fixture: FixtureTls,
}

/// Démarre un faux EOS qui annonce `models` et `encodings`, exige `OpenConfig` en origine.
async fn start_fake(
    models: &[&str],
    encodings: Vec<ControlEncoding>,
    details_set_precise: bool,
) -> Fake {
    let fixture = ok(
        FixtureTls::generate(&OptionsFixtureTls::by_default()),
        "certificat de test",
    );
    let mut config = ConfigGnmiSimulator::new_value("eos-sim-513", fixture.identity_server());
    config.authentication = GnmiAuthentication::Credentials(vec![GnmiIdentifier {
        user: USER.to_owned(),
        password: SecretGnmi::new(PASSWORD),
    }]);
    config.encodings = encodings;
    config.models = control_models(models);
    config.origin_by_default = "openconfig".to_owned();
    config
        .schemas
        .insert("openconfig".to_owned(), schema_light());
    config
        .data_initial
        .insert("openconfig".to_owned(), json!(INITIAL));
    config.quirks.origin_mandatory = true;
    config.quirks.details_set_precise = details_set_precise;
    config.timestamp_fixed_ns = Some(1_700_000_000_000_000_000);
    let sim = ok(
        GnmiSimulator::start(config).await,
        "démarrage du simulateur",
    );
    Fake { sim, fixture }
}

async fn fake_complete() -> Fake {
    start_fake(
        &OPENCONFIG_MODELS,
        vec![ControlEncoding::JsonIetf, ControlEncoding::Json],
        true,
    )
    .await
}

fn parameters(bogus: &Fake) -> GnmiParameters {
    GnmiParameters::new(
        "eos-sim",
        "127.0.0.1",
        "localhost",
        VerificationTls::Authority(bogus.fixture.pem_authority.clone()),
        USER,
        Secret::new(PASSWORD.to_owned()),
    )
    .with_port(bogus.sim.address().port())
}

const MODULE_INTERFACES: &str = r#"
module nos-test-interfaces {
  yang-version 1.1;
  namespace "urn:nos:test:interfaces";
  prefix nti;
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      container config {
        leaf name { type string; }
        leaf description { type string { length "0..80"; } }
        leaf mtu { type uint16 { range "68..9216"; } }
        leaf enabled { type boolean; }
      }
    }
  }
}
"#;

fn schema_yang() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_INTERFACES, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du schéma de test"))
}

/// Faux EOS + client connecté (schéma, observateur).
struct Bench {
    bogus: Fake,
    client: ClientGnmi,
    capture: Arc<Capture>,
}

impl Bench {
    async fn new() -> Bench {
        let bogus = fake_complete().await;
        let capture = Arc::new(Capture::default());
        let client = ok(
            ClientGnmi::connect(parameters(&bogus)).await,
            "connexion au faux EOS",
        )
        .with_schema(schema_yang())
        .with_observer(capture.clone());
        Bench {
            bogus,
            client,
            capture,
        }
    }

    async fn end(self) {
        let _ = self.client.close().await;
        self.bogus.sim.stop().await;
    }

    /// Lecture de configuration d'un chemin, rendue en texte.
    async fn read_text(&mut self, path_text: &str) -> String {
        let notifications = ok(
            self.client
                .read_notifications(&[path(path_text)], GnmiDataType::Config)
                .await,
            "lecture",
        );
        notifications_text(&notifications)
    }

    async fn apply(&mut self, plan: &PlanSet) {
        let outcome = ok(self.client.apply(plan).await, "application du plan");
        assert_eq!(outcome.operations.len(), plan.operation_count());
    }
}

// ---------------------------------------------------------------------------------------
// Tests sans banc
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
// exigence: BRIEF-PROD-4
#[test]
fn p01_loading_arista_profile() {
    let folder = root_repository().join("profils/arista-eos");
    let profile = repository_profile();
    assert_eq!(profile.name, "arista-eos");
    assert!(profile.brand.eq_ignore_ascii_case("arista"));
    assert_eq!(profile.support_level, SupportLevel::Simulator);
    assert!(
        matches!(profile.transport_principal(), ProfileTransport::Gnmi(_)),
        "le transport principal doit être gNMI"
    );
    assert!(profile.validate_structure().is_ok());
    assert_eq!(
        ok(
            profile.effective_write_strategy(),
            "stratégie d'écriture"
        ),
        WriteStrategy::SetGnmi
    );
    let gnmi = some(profile.parameters_gnmi(), "paramètres gNMI");
    assert_eq!(gnmi.encoding, GnmiEncoding::JsonIetf);
    assert_eq!(gnmi.origin, GnmiOrigin::Openconfig);
    assert_eq!(gnmi.port, 6030);
    assert!(!gnmi.read_paths.is_empty());
    for module in OPENCONFIG_MODELS {
        assert!(
            gnmi.required_models.iter().any(|m| m == module),
            "modèle requis absent du profil : {module}"
        );
    }
    let openconfig = some(profile.extensions.openconfig.as_ref(), "section openconfig");
    for module in OPENCONFIG_MODELS {
        assert!(openconfig.modules.iter().any(|m| m == module), "{module}");
    }
    // Éligibilité au kit de conformité : au moins un fragment, et il existe sous le dossier du profil.
    let kit = some(profile.extensions.conformance_kit.as_ref(), "kit_conformite");
    assert!(!kit.fragments.is_empty());
    for fragment in &kit.fragments {
        assert!(
            folder.join(fragment).is_file(),
            "fragment absent : {fragment}"
        );
    }
    // Le registre du dépôt connaît le profil et le registre central le cite.
    let registry = ok(
        ProfileRegistry::from_directory(&root_repository().join("profils")),
        "registre des profils",
    );
    assert!(registry.obtain("arista-eos").is_some());
    let registry_text = ok(
        std::fs::read_to_string(root_repository().join("profils/registre.yaml")),
        "profils/registre.yaml",
    );
    assert!(registry_text.contains("arista-eos"));
}

// exigence: gNMI-spec-3.2-MUST-1
#[tokio::test]
async fn p02_validation_models_openconfig_required() {
    let profile = repository_profile();

    // Équipement complet : le profil le reconnaît et rend ses réglages.
    let complete = fake_complete().await;
    let client = ok(
        ClientGnmi::connect(parameters(&complete)).await,
        "connexion",
    );
    let capabilities = client.capabilities_negotiated().clone();
    assert!(profile.recognizes_gnmi(&capabilities));
    let settings = ok(profile.gnmi_settings(&capabilities), "réglages gNMI");
    assert_eq!(settings.encoding, GnmiEncoding::JsonIetf);
    assert_eq!(settings.origin, GnmiOrigin::Openconfig);
    let mut registry = ProfileRegistry::new();
    ok(registry.add(profile.clone()), "ajout au registre");
    let recognized = ok(registry.recognize_gnmi(&capabilities), "reconnaissance");
    assert_eq!(recognized.name, "arista-eos");
    let _ = client.close().await;
    complete.sim.stop().await;

    // Un module obligatoire manque : refus typé qui le nomme, avant toute écriture.
    let without_vlan = start_fake(
        &["openconfig-interfaces", "openconfig-network-instance"],
        vec![ControlEncoding::JsonIetf],
        true,
    )
    .await;
    let client = ok(
        ClientGnmi::connect(parameters(&without_vlan)).await,
        "connexion",
    );
    let error = error_of(
        profile.gnmi_settings(client.capabilities_negotiated()),
        "module OpenConfig absent",
    );
    assert!(
        matches!(&error, ConnectionError::ModelAbsent { module, .. } if module.contains("vlan")),
        "attendu ModeleAbsent(vlan), reçu : {error:?}"
    );
    let _ = client.close().await;
    without_vlan.sim.stop().await;

    // Un équipement qui n'annonce pas JSON_IETF est refusé dès la connexion.
    let without_ietf = start_fake(&OPENCONFIG_MODELS, vec![ControlEncoding::Json], true).await;
    let error = error_of(
        ClientGnmi::connect(parameters(&without_ietf)).await,
        "encodage JSON_IETF absent",
    );
    assert!(
        matches!(error.cause(), ConnectionError::UnsupportedFunction { function, .. } if function.contains("JSON_IETF")),
        "attendu FonctionNonSupportee(JSON_IETF), reçu : {error:?}"
    );
    without_ietf.sim.stop().await;
}

// exigence: gNMI-spec-3.3-MUST-1
#[tokio::test]
async fn p03_read_get_tree_openconfig() {
    let mut bench = Bench::new().await;
    let tree = ok(
        bench.client
            .read(&[path("/interfaces")], GnmiDataType::Config)
            .await,
        "lecture de /interfaces",
    );
    let base = "/nos-test-interfaces:interfaces/interface[name='Ethernet1']/config";
    let read = |suffix: &str| {
        let c = ok(
            DataPath::parse(&format!("{base}/{suffix}")),
            suffix,
        );
        tree.obtain(&c).and_then(|v| v.value().cloned())
    };
    assert_eq!(read("mtu"), Some(DataValue::Uint16(1500)));
    assert_eq!(
        read("description"),
        Some(DataValue::Chain("initial".to_owned()))
    );
    assert_eq!(read("enabled"), Some(DataValue::Boolean(true)));
    let other = ok(
        DataPath::parse(
            "/nos-test-interfaces:interfaces/interface[name='Ethernet3']/config/enabled",
        ),
        "chemin Ethernet3",
    );
    assert!(tree.obtain(&other).is_some());
    // Une lecture est sans effet : aucun Set n'est parti.
    assert_eq!(bench.bogus.sim.counter_requests(RpcGnmi::Set), 0);
    bench.end().await;
}

// exigence: gNMI-spec-3.4-MUST-1
// exigence: BRIEF-SIG-1
#[tokio::test]
async fn p04_projection_plan_set_unique() {
    let mut bench = Bench::new().await;
    let schema = schema_yang();
    let mut edition = Edition::new_value(Arc::clone(&schema));
    let base = "/nos-test-interfaces:interfaces/interface[name='Ethernet1']/config";
    for (suffix, value) in [
        ("description", DataValue::Chain("nos-test-p04".to_owned())),
        ("mtu", DataValue::Uint16(9000)),
    ] {
        let c = ok(
            DataPath::parse(&format!("{base}/{suffix}")),
            suffix,
        );
        ok(edition.add(&c, None, Some(value), None), "édition");
    }

    let plan = ok(
        PlanSet::from_edition(
            &edition,
            &OptionsProjection::new_items(GnmiOrigin::Openconfig),
        ),
        "projection de l'édition",
    );
    // Une seule opération `update`, au plus profond chemin à enfant unique, rien d'autre.
    assert!(plan.deletions.is_empty());
    assert!(plan.replacements.is_empty());
    assert_eq!(plan.updates.len(), 1);
    assert_eq!(
        plan.updates[0].path,
        path("/interfaces/interface[name=Ethernet1]/config")
    );
    let GnmiValue::JsonIetf(bytes) = &plan.updates[0].value else {
        panic!("la valeur d'un update doit être en JSON_IETF");
    };
    assert_eq!(
        canonical(bytes),
        json!(r#"{"description": "nos-test-p04", "mtu": 9000}"#).to_string()
    );

    // Le plan affiché : une ligne par opération, l'update annoncé.
    let displayed = plan.describe(Some(&schema), &MaskedValues::by_default());
    assert_eq!(displayed.lines().count(), 1);
    assert!(displayed.starts_with("update "), "plan affiché : {displayed}");

    // Ce qui part est le plan : un seul Set, octets identiques côté client et côté équipement.
    bench.apply(&plan).await;
    let sent_all = bench.capture.sets();
    assert_eq!(sent_all.len(), 1);
    let received_list: Vec<Vec<u8>> = bench
        .bogus
        .sim
        .log_requests()
        .into_iter()
        .filter(|r| r.rpc == RpcGnmi::Set)
        .map(|r| r.bytes)
        .collect();
    assert_eq!(received_list, sent_all);
    let decode = ok(
        decoder_message_gnmi(&sent_all[0], GnmiMessageKind::WriteRequest),
        "décodage du Set envoyé",
    );
    assert!(matches!(&decode, MessageGnmi::WriteRequest(p) if *p == plan));

    // La fusion a laissé le reste de l'interface intact.
    let data = data_canonical(&bench.bogus.sim);
    assert!(data.contains("nos-test-p04"));
    assert!(data.contains("9000"));
    assert!(data.contains("Ethernet2"));
    bench.end().await;
}

// exigence: gNMI-spec-3.4.3-MUST-1
// exigence: gNMI-spec-3.4-MUST-1
#[tokio::test]
async fn p05_failure_transaction_set_rollback() {
    let mut bench = Bench::new().await;
    let prior = data_canonical(&bench.bogus.sim);
    // Première opération valide, seconde hors plage (MTU) : le tout est refusé, rien n'est appliqué.
    let plan = plan_update(vec![
        update(
            "/interfaces/interface[name=Ethernet1]/config/description",
            "\"nos-test-p05\"",
        ),
        update("/interfaces/interface[name=Ethernet1]/config/mtu", "100000"),
    ]);
    let error = error_of(
        bench.client.apply(&plan).await,
        "Set avec valeur hors plage",
    );
    assert!(
        matches!(error.cause(), ConnectionError::GnmiStatus { code: 3, .. }),
        "attendu INVALID_ARGUMENT (3), reçu : {error:?}"
    );
    assert_eq!(error.effect_writing(), WriteEffect::Unchanged);
    // L'équipement n'a pas bougé d'un octet et le message ne montre aucun secret.
    assert_eq!(data_canonical(&bench.bogus.sim), prior);
    assert!(!format!("{error:?}").contains(PASSWORD));
    assert!(!error.to_string().contains(PASSWORD));
    // Le refus nomme le chemin fautif (détails précis activés sur ce faux équipement).
    assert!(format!("{error:?}").contains("mtu"));
    bench.end().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn p06_simulator_arista_silent() {
    let bogus = fake_complete().await;
    let timeouts = TransportTimeouts {
        connection: Duration::from_secs(10),
        response: Duration::from_millis(1500),
    };
    let mut client = ok(
        ClientGnmi::connect(parameters(&bogus).with_timeouts(timeouts)).await,
        "connexion",
    );
    let prior = data_canonical(&bogus.sim);

    // Lecture sans réponse : le délai configuré est respecté (marges larges).
    bogus.sim.define_failures(vec![GnmiFailure {
        trigger: GnmiTrigger::Rpc(RpcGnmi::Get),
        effect: GnmiEffect::Silent,
        repetition: Repetition::Always,
    }]);
    let start = Instant::now();
    let error = error_of(
        client
            .read_notifications(&[path("/interfaces")], GnmiDataType::Config)
            .await,
        "Get d'un équipement muet",
    );
    let elapsed = start.elapsed();
    assert!(
        matches!(error.cause(), ConnectionError::TimeoutExceeded { operation, .. } if operation == "get"),
        "attendu DelaiDepasse(get), reçu : {error:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(1000),
        "trop court : {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(30), "trop long : {elapsed:?}");
    assert_eq!(error.effect_writing(), WriteEffect::Unchanged);

    // Écriture sans réponse : résultat incertain, session inutilisable, aucun nouvel essai.
    bogus.sim.define_failures(vec![GnmiFailure {
        trigger: GnmiTrigger::Rpc(RpcGnmi::Set),
        effect: GnmiEffect::Silent,
        repetition: Repetition::Always,
    }]);
    let plan = plan_update(vec![update(
        "/interfaces/interface[name=Ethernet2]/config/description",
        "\"nos-test-p06\"",
    )]);
    let start = Instant::now();
    let error = error_of(client.apply(&plan).await, "Set d'un équipement muet");
    let elapsed = start.elapsed();
    assert!(
        matches!(error.cause(), ConnectionError::TimeoutExceeded { operation, .. } if operation == "set"),
        "attendu DelaiDepasse(set), reçu : {error:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(1000),
        "trop court : {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(30), "trop long : {elapsed:?}");
    assert_eq!(error.effect_writing(), WriteEffect::Uncertain);
    assert!(!client.is_usable());
    assert_eq!(data_canonical(&bogus.sim), prior);
    let _ = client.close().await;
    bogus.sim.stop().await;
}

// exigence: BRIEF-PROD-3
#[test]
fn p07_absence_files_yang_builder() {
    let folder = root_repository().join("profils/arista-eos");
    let files = files_under(&folder);
    // Un dossier vide ou absent ne prouve rien : le profil et sa documentation doivent exister.
    assert!(files.iter().any(|f| f.ends_with("profil.yaml")));
    assert!(files.iter().any(|f| f.ends_with("LISEZMOI.md")));
    for file in &files {
        let extension = file
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(
            extension != "yang" && extension != "yin",
            "modèle YANG dans le profil : {}",
            file.display()
        );
    }
    // Aucun texte de modèle YANG collé dans un autre fichier (ni mot de passe littéral).
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        assert!(
            !text
                .lines()
                .any(|l| l.trim_start().starts_with("module ") && l.trim_end().ends_with('{')),
            "texte de modèle YANG dans {}",
            file.display()
        );
        assert!(
            !text.lines().any(|l| {
                let low = l.to_ascii_lowercase();
                (low.trim_start().starts_with("mot_de_passe:")
                    || low.trim_start().starts_with("password:")
                    || low.trim_start().starts_with("secret:"))
                    && !low.contains(": ~")
                    && !low.trim_end().ends_with(':')
            }),
            "secret littéral dans {}",
            file.display()
        );
    }
}

// ---------------------------------------------------------------------------------------
// Répétition à blanc des scénarios du banc, contre le simulateur (mêmes noms que `banc_eos.rs`)
// ---------------------------------------------------------------------------------------

// exigence: gNMI-spec-3.2-MUST-1
// exigence: BRIEF-TEST-4
#[tokio::test]
async fn b01_connection_gnmi_tls_eos() {
    let mut bench = Bench::new().await;
    assert!(bench.client.is_usable());
    assert!(
        bench.client
            .capabilities_negotiated()
            .takes_charge(GnmiEncoding::JsonIetf)
    );
    for module in OPENCONFIG_MODELS {
        assert!(
            bench.client.capabilities_negotiated().has_model(module),
            "{module}"
        );
    }
    let new_items = ok(
        bench.client.capabilities().await,
        "nouvelle demande Capabilities",
    );
    assert_eq!(
        new_items.encodings,
        bench.client.capabilities_negotiated().encodings
    );
    assert_eq!(new_items.models.len(), OPENCONFIG_MODELS.len());

    // Mauvaise empreinte de certificat : refus de sécurité typé, jamais de repli.
    let bad_value = GnmiParameters {
        verification: VerificationTls::Fingerprint("00".repeat(32)),
        ..parameters(&bench.bogus)
    };
    let error = error_of(ClientGnmi::connect(bad_value).await, "empreinte fausse");
    assert!(
        matches!(error.cause(), ConnectionError::InvalidCertificate { .. }),
        "attendu CertificatInvalide, reçu : {error:?}"
    );
    bench.end().await;
}

// exigence: gNMI-spec-3.3-MUST-1
#[tokio::test]
async fn b02_idempotent_read_eos() {
    let mut bench = Bench::new().await;
    let first_one = bench.read_text("/interfaces").await;
    let second = bench.read_text("/interfaces").await;
    assert!(first_one.contains("Ethernet1"));
    assert_eq!(first_one, second);
    let instances_1 = bench.read_text("/network-instances").await;
    let instances_2 = bench.read_text("/network-instances").await;
    assert_eq!(instances_1, instances_2);
    assert_eq!(bench.bogus.sim.counter_requests(RpcGnmi::Set), 0);
    bench.end().await;
}

// exigence: BRIEF-PROD-5
#[tokio::test]
async fn b03_configuration_interface_openconfig() {
    let mut bench = Bench::new().await;
    let plan = plan_update(vec![update(
        "/interfaces/interface[name=Ethernet2]",
        r#"{"name": "Ethernet2",
            "config": {"name": "Ethernet2", "description": "nos-test-b03", "mtu": 9000, "enabled": true},
            "subinterfaces": {"subinterface": [{"index": 0, "config": {"index": 0},
              "ipv4": {"addresses": {"address": [{"ip": "192.0.2.1",
                "config": {"ip": "192.0.2.1", "prefix-length": 30}}]}}}]}}"#,
    )]);
    bench.apply(&plan).await;
    let reread = bench
        .read_text("/interfaces/interface[name=Ethernet2]")
        .await;
    assert!(reread.contains("nos-test-b03"));
    assert!(reread.contains("9000"));
    assert!(reread.contains("192.0.2.1"));
    bench.end().await;
}

// exigence: BRIEF-PROD-5
#[tokio::test]
async fn b04_configuration_vlan_openconfig() {
    let mut bench = Bench::new().await;
    let plan = plan_update(vec![
        update(
            &format!("{INSTANCE}/vlans/vlan[vlan-id=100]"),
            r#"{"vlan-id": 100, "config": {"vlan-id": 100, "name": "nos-test-vlan100", "status": "ACTIVE"}}"#,
        ),
        update(
            "/interfaces/interface[name=Ethernet3]/ethernet/switched-vlan/config",
            r#"{"interface-mode": "ACCESS", "access-vlan": 100}"#,
        ),
    ]);
    bench.apply(&plan).await;
    let vlan = bench.read_text(&format!("{INSTANCE}/vlans")).await;
    assert!(vlan.contains("nos-test-vlan100"));
    let access = bench
        .read_text("/interfaces/interface[name=Ethernet3]")
        .await;
    assert!(access.contains("ACCESS"));
    assert!(access.contains("100"));
    bench.end().await;
}

// exigence: BRIEF-PROD-5
#[tokio::test]
async fn b05_configuration_bgp_openconfig() {
    let mut bench = Bench::new().await;
    let plan = plan_update(vec![update(
        &format!("{INSTANCE}/protocols/protocol[identifier=BGP][name=BGP]"),
        r#"{"identifier": "BGP", "name": "BGP",
            "config": {"identifier": "BGP", "name": "BGP"},
            "bgp": {"global": {"config": {"as": 65001, "router-id": "192.0.2.1"}},
              "neighbors": {"neighbor": [{"neighbor-address": "192.0.2.2",
                "config": {"neighbor-address": "192.0.2.2", "peer-as": 65002}}]}}}"#,
    )]);
    bench.apply(&plan).await;
    let reread = bench.read_text(&format!("{INSTANCE}/protocols")).await;
    assert!(reread.contains("65001"));
    assert!(reread.contains("192.0.2.1"));
    assert!(reread.contains("192.0.2.2"));
    assert!(reread.contains("65002"));
    bench.end().await;
}

// exigence: BRIEF-PROD-5
#[tokio::test]
async fn b06_configuration_static_route_openconfig() {
    let mut bench = Bench::new().await;
    let plan = plan_update(vec![update(
        &format!("{INSTANCE}/protocols/protocol[identifier=STATIC][name=static]"),
        r#"{"identifier": "STATIC", "name": "static",
            "config": {"identifier": "STATIC", "name": "static"},
            "static-routes": {"static": [{"prefix": "198.51.100.0/24",
              "config": {"prefix": "198.51.100.0/24"},
              "next-hops": {"next-hop": [{"index": "1",
                "config": {"index": "1", "next-hop": "192.0.2.2"}}]}}]}}"#,
    )]);
    bench.apply(&plan).await;
    let reread = bench.read_text(&format!("{INSTANCE}/protocols")).await;
    assert!(reread.contains("198.51.100.0/24"));
    assert!(reread.contains("192.0.2.2"));
    bench.end().await;
}

// exigence: gNMI-spec-3.4.3-MUST-1
#[tokio::test]
async fn b07_rejection_invalid_value_eos() {
    let mut bench = Bench::new().await;
    let prior = data_canonical(&bench.bogus.sim);
    let plan = plan_update(vec![update(
        "/interfaces/interface[name=Ethernet2]/config/mtu",
        "100000",
    )]);
    let error = error_of(bench.client.apply(&plan).await, "MTU hors plage");
    assert!(
        matches!(error.cause(), ConnectionError::GnmiStatus { code, .. } if *code != 0),
        "attendu un statut gRPC d'erreur, reçu : {error:?}"
    );
    assert_eq!(error.effect_writing(), WriteEffect::Unchanged);
    assert_eq!(data_canonical(&bench.bogus.sim), prior);
    bench.end().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test]
async fn b08_external_change_detection() {
    let mut bench = Bench::new().await;
    let prior = bench
        .read_text("/interfaces/interface[name=Ethernet2]")
        .await;
    assert!(!prior.contains("nos-test-externe"));

    // Modification faite hors du client (console de l'équipement) : aucun Set n'est passé par lui.
    let target = control_path(&[
        ("interfaces", None),
        ("interface", Some(("name", "Ethernet2"))),
        ("config", None),
        ("description", None),
    ]);
    ok(
        bench.bogus
            .sim
            .write_out_of_band(&target, json!("\"nos-test-externe\"")),
        "écriture hors bande",
    );
    let after = bench
        .read_text("/interfaces/interface[name=Ethernet2]")
        .await;
    assert!(after.contains("nos-test-externe"));
    assert_ne!(prior, after);
    assert_eq!(bench.bogus.sim.counter_requests(RpcGnmi::Set), 0);
    assert!(bench.capture.sets().is_empty());
    bench.end().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test]
async fn b09_delete_and_return_initial_state() {
    let mut bench = Bench::new().await;
    let initial = data_canonical(&bench.bogus.sim);

    // Injections des scénarios b03 à b06 en un seul Set (une transaction).
    let injection = plan_update(vec![
        update(
            "/interfaces/interface[name=Ethernet2]",
            r#"{"name": "Ethernet2",
                "config": {"name": "Ethernet2", "description": "nos-test-b09", "mtu": 9000},
                "subinterfaces": {"subinterface": [{"index": 0, "config": {"index": 0}}]}}"#,
        ),
        update(
            &format!("{INSTANCE}/vlans/vlan[vlan-id=100]"),
            r#"{"vlan-id": 100, "config": {"vlan-id": 100, "name": "nos-test-vlan100"}}"#,
        ),
        update(
            &format!("{INSTANCE}/protocols/protocol[identifier=BGP][name=BGP]"),
            r#"{"identifier": "BGP", "name": "BGP", "config": {"identifier": "BGP", "name": "BGP"},
                "bgp": {"global": {"config": {"as": 65001}}}}"#,
        ),
        update(
            &format!("{INSTANCE}/protocols/protocol[identifier=STATIC][name=static]"),
            r#"{"identifier": "STATIC", "name": "static",
                "config": {"identifier": "STATIC", "name": "static"}}"#,
        ),
    ]);
    bench.apply(&injection).await;
    assert_ne!(data_canonical(&bench.bogus.sim), initial);

    // Élagage : ce que les scénarios ont ajouté, et seulement cela, puis retour strict à l'initial.
    let pruning = PlanSet {
        deletions: vec![
            path("/interfaces/interface[name=Ethernet2]/config/description"),
            path("/interfaces/interface[name=Ethernet2]/config/mtu"),
            path("/interfaces/interface[name=Ethernet2]/subinterfaces"),
            path(&format!("{INSTANCE}/vlans")),
            path(&format!("{INSTANCE}/protocols")),
        ],
        ..PlanSet::default()
    };
    bench.apply(&pruning).await;
    assert_eq!(data_canonical(&bench.bogus.sim), initial);
    let sets = bench.capture.sets();
    assert_eq!(sets.len(), 2);
    bench.end().await;
}
