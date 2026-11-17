//! Locked acceptance tests (WP1002T): the `nos-lower` device profile, i.e. a lower NOS node seen
//! by an upper NOS node as an ordinary NETCONF device (contract WP1001, section 3).
//!
//! The profile read is the one of the repository, `profils/nos-lower/` (written by WP1003). The
//! simulator of `nos-testkit` plays a lower node and serves invented YANG modules only: a service
//! model `example-rfs-vlan` that imports `example-rfs-types`, plus invented "internal" modules
//! (`tailf-example-ext`, `nos-lsa`, `ietf-example-inet`) that the upper node must not implement.
//!
//! Reading choices:
//! - every test starts from the repository profile, so that all of them fail while it is absent;
//! - the service-model patterns of the profile are free (WP1003): tests only assume that
//!   `example-rfs-vlan` is kept and that no `tailf-*`, `nos-*` or `ietf-*` module is kept;
//! - the "hello" of a lower node is built from capability URIs (`Capabilities::from_uris`).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{Capabilities, ClientNetconf, Connector, NetconfConnector};
use nos_connect::netconf_transport::{
    Authentication, HostVerification, Secret, SshTarget, TransportTimeouts,
};
use nos_connect::profile::{
    DeviceProfile, ModelSource, ProfileRegistry, ProfileTransport, SupportLevel,
};
use nos_connect::schemas::{CacheSchemas, read_library};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_yang::context::{ContextBuilder, YangContext};
use nos_yang::library::{Conformance, ModuleSet, SourceModules};

const NS_TYPES: &str = "urn:example:rfs-types";
const NS_VLAN: &str = "urn:example:rfs-vlan";
const NS_EXT: &str = "urn:example:tailf-ext";
const NS_LSA: &str = "urn:nos:params:xml:ns:yang:nos-lsa";
const NS_INET: &str = "urn:example:ietf-inet";
const REV_TYPES: &str = "2026-03-01";
const REV_EXT: &str = "2026-03-02";
const REV_LSA: &str = "2026-11-16";
const REV_INET: &str = "2026-03-03";
const REV_VLAN_A: &str = "2026-04-01";
const REV_VLAN_B: &str = "2026-09-01";

// ---------------------------------------------------------------------------------------
// Helpers (no unwrap or expect: the workspace lint also targets tests)
// ---------------------------------------------------------------------------------------

fn random() -> String {
    let mut h = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    format!("{:016x}", h.finish())
}

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    match outcome {
        Ok(v) => v,
        Err(e) => panic!("{context} : {e:?}"),
    }
}

fn some<T>(option: Option<T>, context: &str) -> T {
    match option {
        Some(v) => v,
        None => panic!("{context} : absent"),
    }
}

fn error_of<T: std::fmt::Debug, E>(outcome: Result<T, E>, context: &str) -> E {
    match outcome {
        Ok(v) => panic!("{context} : succès inattendu ({v:?})"),
        Err(e) => e,
    }
}

fn root_repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn registry() -> ProfileRegistry {
    ok(
        ProfileRegistry::from_directory(&root_repository().join("profils")),
        "registre des profils",
    )
}

fn lower_profile() -> DeviceProfile {
    some(registry().obtain("nos-lower"), "profil nos-lower").clone()
}

fn module_text(name: &str, ns: &str, revision: &str, links: &str, body: &str) -> String {
    format!(
        "module {name} {{\n  yang-version 1.1;\n  namespace \"{ns}\";\n  prefix p;\n{links}  revision {revision};\n{body}}}\n"
    )
}

fn module_sim(name: &str, ns: &str, revision: &str, links: &str, body: &str) -> ModuleYang {
    ModuleYang {
        name: name.to_owned(),
        revision: revision.to_owned(),
        namespace_names: ns.to_owned(),
        text: module_text(name, ns, revision, links, body),
    }
}

fn import(name: &str, prefix: &str, revision: &str) -> String {
    format!("  import {name} {{ prefix {prefix}; revision-date {revision}; }}\n")
}

/// The modules served by an invented lower node, the service model carrying the revision `rev`
/// and one extra leaf `leaf` (to tell two revisions apart).
fn lower_modules(rev: &str, leaf: &str) -> Vec<ModuleYang> {
    let links = [
        import("example-rfs-types", "t", REV_TYPES),
        import("tailf-example-ext", "x", REV_EXT),
        import("nos-lsa", "l", REV_LSA),
        import("ietf-example-inet", "i", REV_INET),
    ]
    .concat();
    let body = format!(
        "  container vlan-service {{\n    list vlan {{\n      key id;\n      leaf id {{ type t:vlan-id; }}\n      leaf tag {{ type x:tag; }}\n      leaf queue {{ type l:queue-id; }}\n      leaf host {{ type i:host; }}\n      leaf {leaf} {{ type string; }}\n    }}\n  }}\n"
    );
    vec![
        module_sim("example-rfs-vlan", NS_VLAN, rev, &links, &body),
        module_sim(
            "example-rfs-types",
            NS_TYPES,
            REV_TYPES,
            "",
            "  typedef vlan-id { type uint16 { range \"1..4094\"; } }\n",
        ),
        module_sim(
            "tailf-example-ext",
            NS_EXT,
            REV_EXT,
            "",
            "  typedef tag { type string; }\n",
        ),
        module_sim(
            "nos-lsa",
            NS_LSA,
            REV_LSA,
            "",
            "  typedef queue-id { type uint64; }\n",
        ),
        module_sim(
            "ietf-example-inet",
            NS_INET,
            REV_INET,
            "",
            "  typedef host { type string; }\n",
        ),
    ]
}

struct Bench {
    sim: SimulatorHandle,
    user: String,
    password: String,
}

impl Bench {
    async fn start(modules: Vec<ModuleYang>) -> Bench {
        let user = format!("u{}", random());
        let password = format!("p{}{}", random(), random());
        let mut config = ConfigSimulator::new_value(
            "sim-wp1002t-lower",
            AuthSim::Password {
                user: user.clone(),
                password: password.clone(),
            },
        );
        config.modules = modules;
        let sim = ok(Simulator::start(config).await, "simulateur");
        Bench {
            sim,
            user,
            password,
        }
    }

    async fn open(&self) -> ClientNetconf {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.user,
            Authentication::Password(Secret::new(self.password.clone())),
            HostVerification::Fingerprint(self.sim.fingerprint_host_key()),
        );
        target.port = self.sim.address().port();
        let connector = NetconfConnector::new().with_timeouts(TransportTimeouts {
            connection: Duration::from_secs(10),
            response: Duration::from_secs(10),
        });
        ok(connector.open(&target, None).await, "ouverture de session")
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        Folder(std::env::temp_dir().join(format!("wp1002t-cache-{}", random())))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn files(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .map(|it| {
            it.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// What the upper node does with a lower node: read its library, apply the profile selection,
/// fill the cache by `get-schema`, compile the context. Returns the context and the cache.
async fn compile_lower(
    profile: &DeviceProfile,
    bench: &Bench,
    folder: &Folder,
) -> (YangContext, CacheSchemas, ModuleSet) {
    let mut session = bench.open().await;
    let mut set = ok(
        read_library(&mut session).await,
        "lecture de la bibliothèque",
    );
    ok(profile.apply_selection(&mut set), "sélection du profil");
    let mut cache = ok(CacheSchemas::new(folder.0.clone()), "cache");
    ok(cache.fill(&mut session, &set).await, "remplissage du cache");
    let builder = ok(ContextBuilder::from_set(&set, &cache), "jeu de modules");
    let ctx = ok(builder.compile(), "compilation");
    (ctx, cache, set)
}

fn lower_hello() -> Capabilities {
    let uris = vec![
        "urn:ietf:params:netconf:base:1.0".to_owned(),
        "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
        "urn:ietf:params:netconf:capability:validate:1.1".to_owned(),
        "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring?module=ietf-netconf-monitoring&revision=2010-10-04"
            .to_owned(),
        format!("{NS_LSA}?module=nos-lsa&revision={REV_LSA}"),
        format!("{NS_VLAN}?module=example-rfs-vlan&revision={REV_VLAN_A}"),
    ];
    ok(Capabilities::from_uris(&uris), "capacités du bas")
}

fn other_device_hello() -> Capabilities {
    let uris = vec![
        "urn:ietf:params:netconf:base:1.0".to_owned(),
        "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
        "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring?module=ietf-netconf-monitoring&revision=2010-10-04"
            .to_owned(),
        "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01".to_owned(),
    ];
    ok(
        Capabilities::from_uris(&uris),
        "capacités d'un autre équipement",
    )
}

// ======================================================================================
// Tests
// ======================================================================================

// exigence: NSO-DEVICE-ARBRE-05
#[test]
fn nlp_profile_nos_lower_is_in_the_registry() {
    let profile = lower_profile();
    assert_eq!(profile.name, "nos-lower");
    assert_eq!(profile.support_level, SupportLevel::Simulator);
    assert_eq!(profile.modules.source, ModelSource::GetSchema);
    let transport = profile.transport_principal();
    assert_eq!(transport.name(), "netconf");
    match transport {
        ProfileTransport::Netconf(parameters) => assert_eq!(parameters.port, 830),
        other => panic!("transport NETCONF attendu, reçu {other:?}"),
    }
}

// exigence: NSO-HA-LSA-01
#[test]
fn nlp_profile_recognises_a_lower_node_by_its_capabilities() {
    let registry = registry();
    let capabilities = lower_hello();
    let recognized = ok(registry.recognize(&capabilities), "reconnaissance du bas");
    assert_eq!(recognized.name, "nos-lower");
    assert!(lower_profile().recognizes(&capabilities));
}

// exigence: NSO-HA-LSA-02
#[test]
fn nlp_profile_does_not_claim_other_devices() {
    let profile = lower_profile();
    let capabilities = other_device_hello();
    assert!(!profile.recognizes(&capabilities));
    if let Ok(found) = registry().recognize(&capabilities) {
        assert_ne!(found.name, "nos-lower");
    }
    // The lower hello without the `nos-lsa` capability is not a lower node either.
    let without_lsa: Vec<String> = lower_hello()
        .all_of_them
        .into_iter()
        .filter(|c| !c.contains("nos-lsa"))
        .collect();
    let bare = ok(
        Capabilities::from_uris(&without_lsa),
        "capacités sans nos-lsa",
    );
    assert!(!profile.recognizes(&bare));
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[tokio::test]
async fn nlp_service_model_is_downloaded_by_get_schema_and_compiled() {
    let profile = lower_profile();
    let bench = Bench::start(lower_modules(REV_VLAN_A, "alpha")).await;
    let folder = Folder::new();
    let (ctx, cache, _set) = compile_lower(&profile, &bench, &folder).await;
    assert!(
        ok(
            cache.module_text("example-rfs-vlan", Some(REV_VLAN_A)),
            "lecture du cache"
        )
        .is_some(),
        "le modèle de service est dans le cache"
    );
    let root = ok(
        ctx.node("/example-rfs-vlan:vlan-service"),
        "conteneur du service",
    );
    assert_eq!(root.name(), "vlan-service");
    let module = some(ctx.module("example-rfs-vlan"), "module du service");
    assert!(module.implemented);
    assert_eq!(module.revision.as_deref(), Some(REV_VLAN_A));
}

// exigence: NSO-DEVICE-SCHEMAS-01
#[tokio::test]
async fn nlp_import_only_module_is_downloaded_for_compilation() {
    let profile = lower_profile();
    let bench = Bench::start(lower_modules(REV_VLAN_A, "alpha")).await;
    let folder = Folder::new();
    let (ctx, cache, set) = compile_lower(&profile, &bench, &folder).await;
    assert!(
        !set.entries().iter().any(|e| e.name == "tailf-example-ext"),
        "le module interne n'est pas dans le jeu retenu"
    );
    let ext_file = format!("tailf-example-ext@{REV_EXT}.yang");
    assert!(
        files(cache.directory()).contains(&ext_file),
        "le module importé est téléchargé : {:?}",
        files(cache.directory())
    );
    let ext = some(ctx.module("tailf-example-ext"), "module importé");
    assert!(!ext.implemented, "importé, jamais implémenté");
}

// exigence: NSO-HA-LSA-04
#[tokio::test]
async fn nlp_selection_keeps_service_models_and_drops_lower_internals() {
    let profile = lower_profile();
    let bench = Bench::start(lower_modules(REV_VLAN_A, "alpha")).await;
    let mut session = bench.open().await;
    let mut set = ok(
        read_library(&mut session).await,
        "lecture de la bibliothèque",
    );
    assert!(
        set.entries().iter().any(|e| e.name == "nos-lsa"),
        "avant sélection, nos-lsa est annoncé"
    );
    ok(profile.apply_selection(&mut set), "sélection du profil");
    let names: Vec<&str> = set.entries().iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"example-rfs-vlan"), "{names:?}");
    for name in &names {
        assert!(
            !name.starts_with("tailf-") && !name.starts_with("nos-") && !name.starts_with("ietf-"),
            "module interne conservé : {name}"
        );
        assert!(
            name.starts_with("example-rfs-"),
            "module inattendu : {name}"
        );
    }
    assert!(
        set.entries()
            .iter()
            .all(|e| e.conformance == Conformance::Implemented)
    );
    // Removed from the implemented set, still resolvable as imports.
    let folder = Folder::new();
    let mut cache = ok(CacheSchemas::new(folder.0.clone()), "cache");
    ok(cache.fill(&mut session, &set).await, "remplissage du cache");
    let ctx = ok(
        ok(ContextBuilder::from_set(&set, &cache), "jeu de modules").compile(),
        "compilation",
    );
    for internal in ["tailf-example-ext", "nos-lsa", "ietf-example-inet"] {
        let module = some(ctx.module(internal), "import résolu");
        assert!(
            !module.implemented,
            "{internal} ne doit pas être implémenté"
        );
    }
}

// exigence: NSO-DEVICE-ARBRE-07
#[tokio::test]
async fn nlp_two_lower_nodes_keep_isolated_schemas() {
    let profile = lower_profile();
    let bench_a = Bench::start(lower_modules(REV_VLAN_A, "alpha")).await;
    let bench_b = Bench::start(lower_modules(REV_VLAN_B, "beta")).await;
    let folder_a = Folder::new();
    let folder_b = Folder::new();
    let (ctx_a, _cache_a, _set_a) = compile_lower(&profile, &bench_a, &folder_a).await;
    let (ctx_b, _cache_b, _set_b) = compile_lower(&profile, &bench_b, &folder_b).await;
    assert_ne!(ctx_a.fingerprint(), ctx_b.fingerprint());
    let rev_a = some(ctx_a.module("example-rfs-vlan"), "module du nœud A").revision;
    let rev_b = some(ctx_b.module("example-rfs-vlan"), "module du nœud B").revision;
    assert_eq!(rev_a.as_deref(), Some(REV_VLAN_A));
    assert_eq!(rev_b.as_deref(), Some(REV_VLAN_B));
    assert!(
        ctx_a
            .node("/example-rfs-vlan:vlan-service/vlan/alpha")
            .is_ok()
    );
    assert!(
        ctx_a
            .node("/example-rfs-vlan:vlan-service/vlan/beta")
            .is_err()
    );
    assert!(
        ctx_b
            .node("/example-rfs-vlan:vlan-service/vlan/beta")
            .is_ok()
    );
    assert!(
        ctx_b
            .node("/example-rfs-vlan:vlan-service/vlan/alpha")
            .is_err()
    );
}

// exigence: NSO-DEVICE-SCHEMAS-01
#[tokio::test]
async fn nlp_missing_monitoring_capability_is_reported() {
    let profile = lower_profile();
    assert_eq!(profile.modules.source, ModelSource::GetSchema);
    // A node that serves no module does not announce `ietf-netconf-monitoring`.
    let bench = Bench::start(Vec::new()).await;
    let mut session = bench.open().await;
    let request = ok(
        ModuleSet::from_capabilities(&[format!(
            "{NS_VLAN}?module=example-rfs-vlan&revision={REV_VLAN_A}"
        )]),
        "jeu de modules demandé",
    );
    let folder = Folder::new();
    let mut cache = ok(CacheSchemas::new(folder.0.clone()), "cache");
    let e = error_of(cache.fill(&mut session, &request).await, "remplissage");
    assert!(
        matches!(
            e.cause(),
            ConnectionError::AbsentCapability { capability }
                if capability.contains("ietf-netconf-monitoring")
        ),
        "{e}"
    );
    assert!(
        files(cache.directory()).is_empty(),
        "aucun contexte vide : rien n'est écrit dans le cache"
    );
}

// exigence: BRIEF-SEC-1
#[test]
fn nlp_profile_file_holds_no_secret() {
    let path = root_repository().join("profils/nos-lower/profil.yaml");
    let text = ok(std::fs::read_to_string(&path), "profil.yaml de nos-lower");
    let forbidden = [
        "password",
        "passphrase",
        "secret",
        "token",
        "private",
        "key",
    ];
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim_start_matches("- ").to_lowercase();
            let value = value.trim();
            let literal = !value.is_empty() && value != "~" && value != "null";
            assert!(
                !(literal && forbidden.iter().any(|f| key.contains(f))),
                "clé secrète dans le profil : {key}"
            );
        }
    }
    // The profile itself loads, and an added secret key is refused (unknown key).
    ok(DeviceProfile::from_yaml(&text), "chargement du profil");
    let with_secret = format!("{text}\npassword: {}\n", random());
    let e = error_of(DeviceProfile::from_yaml(&with_secret), "clé inconnue");
    assert!(!format!("{e}").is_empty());
}
