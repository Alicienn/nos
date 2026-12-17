//! The YANG models of the loaded service packages are part of the schema the northbound gates
//! serve (J10 bench, defect D1).
//!
//! The fixtures are the two invented packages of the J10 bench (`testbed/configs/lsa/packages-lower`
//! and `packages-top`). A server loads one of them, then:
//! - its module is announced in the NETCONF `<hello>`;
//! - `get-schema` serves the module and the module it only imports;
//! - the module is listed by `netconf-state/schemas`;
//! - an `edit-config` on its namespace is decoded (it was refused with `unknown-namespace`).

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_compat::loader::{ConfigLoader, Loader};
use nos_north::errors::NorthError;
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::RpcProcessing;
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_server::server_schema;
use nos_store::engine::Timestamp;

static NEXT_FOLDER: AtomicUsize = AtomicUsize::new(0);

struct NoAuthentication;

impl Authenticator for NoAuthentication {
    fn verify_password(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "unused".to_owned(),
        })
    }

    fn verify_public_key(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "unused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _: &[u8],
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "unused".to_owned(),
        })
    }
}

fn work_folder(label: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!(
        "nos-service-schema-{label}-{}-{}",
        std::process::id(),
        NEXT_FOLDER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("work folder: {e}"));
    folder
}

fn bench_packages(which: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../testbed/configs/lsa/{which}"))
}

/// Every `*.yang` text under `folder`, by module name (what `main` hands to the core for `get-schema`).
fn yang_sources(
    folder: &Path,
    sources: &mut std::collections::HashMap<(String, Option<String>), String>,
) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            yang_sources(&path, sources);
        } else if path.extension().and_then(|e| e.to_str()) == Some("yang")
            && let (Some(stem), Ok(text)) = (
                path.file_stem().and_then(|s| s.to_str()),
                std::fs::read_to_string(&path),
            )
        {
            sources.entry((stem.to_owned(), None)).or_insert(text);
        }
    }
}

struct Bench {
    ops: OperationsNetconf,
    session: InfoSession,
}

/// A server that loaded the bench packages `which`, behind the NETCONF operations layer.
async fn bench(which: &str) -> Bench {
    let folder = work_folder(which);
    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: folder.join("state"),
        ..ConfigLoader::default()
    }));
    let packages = bench_packages(which);
    loader
        .do_load(std::slice::from_ref(&packages))
        .await
        .unwrap_or_else(|e| panic!("load packages: {e}"));
    server.attach_loader_j6(loader);
    let served = server_schema::build(None, &server.package_yang_files())
        .unwrap_or_else(|e| panic!("served schema: {e}"));
    assert!(
        served.refused.is_empty(),
        "no package may be left out: {:?}",
        served.refused
    );
    let mut sources = std::collections::HashMap::new();
    yang_sources(&packages, &mut sources);
    let core: Arc<dyn Core> = Arc::new(
        ServerCore::with_sources(server, Arc::new(served.schema), sources)
            .with_package_modules(served.package_modules),
    );
    let context = Arc::new(ListenersContext::new(
        core,
        Arc::new(NoAuthentication),
        ListenerLimits::default(),
    ));
    let identity = Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Netconf,
    )
    .with_session(7);
    let session = InfoSession {
        id: 7,
        identity,
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    Bench {
        ops: OperationsNetconf::new_items(context),
        session,
    }
}

impl Bench {
    async fn rpc(&self, content: &str) -> String {
        let message = format!(
            "<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">{content}</rpc>"
        );
        let reply = self
            .ops
            .process_rpc(message.as_bytes(), &self.session)
            .await;
        String::from_utf8_lossy(&reply.xml).into_owned()
    }
}

const MONITORING_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";

// exigence: NSO-HA-LSA-04
#[tokio::test]
async fn sps_the_service_module_is_announced_in_the_hello() {
    let lower = bench("packages-lower").await;
    let capabilities = lower.ops.module_capabilities();
    assert!(
        capabilities
            .iter()
            .any(|c| c.starts_with("urn:example:rfs-vlan?module=example-rfs-vlan")),
        "example-rfs-vlan must be announced: {capabilities:?}"
    );
    let top = bench("packages-top").await;
    let capabilities = top.ops.module_capabilities();
    assert!(
        capabilities
            .iter()
            .any(|c| c.starts_with("urn:example:cfs-vlan?module=example-cfs-vlan")),
        "example-cfs-vlan must be announced: {capabilities:?}"
    );
}

// exigence: NSO-HA-LSA-04
#[tokio::test]
async fn sps_get_schema_serves_the_service_module_and_its_import() {
    let lower = bench("packages-lower").await;
    for module in ["example-rfs-vlan", "example-rfs-types"] {
        let reply = lower
            .rpc(&format!(
                "<get-schema xmlns=\"{MONITORING_NS}\"><identifier>{module}</identifier></get-schema>"
            ))
            .await;
        assert!(!reply.contains("<rpc-error"), "{module}: {reply}");
        assert!(
            reply.contains(&format!("module {module}")),
            "{module}: {reply}"
        );
    }
}

// exigence: NSO-HA-LSA-04
#[tokio::test]
async fn sps_the_service_module_is_listed_among_the_schemas() {
    let lower = bench("packages-lower").await;
    let reply = lower
        .rpc(&format!(
            "<get><filter type=\"subtree\"><netconf-state xmlns=\"{MONITORING_NS}\"><schemas/></netconf-state></filter></get>"
        ))
        .await;
    assert!(
        reply.contains("<identifier>example-rfs-vlan</identifier>"),
        "{reply}"
    );
}

// exigence: NSO-HA-LSA-03
#[tokio::test]
async fn sps_an_edit_config_on_the_service_namespace_is_decoded() {
    // Decoding only: the application of a service write through the server tree is a separate gap
    // (the core answers `operation-not-supported` once the data is decoded, see the report).
    let top = bench("packages-top").await;
    let reply = top
        .rpc(
            "<edit-config><target><candidate/></target><config>\
             <vlan-cfs xmlns=\"urn:example:cfs-vlan\"><name>v100</name><vlan-id>100</vlan-id></vlan-cfs>\
             </config></edit-config>",
        )
        .await;
    assert!(
        !reply.contains("unknown-namespace"),
        "the namespace of a loaded package must be known: {reply}"
    );
    // Control: a namespace that no package declares is still refused.
    let reply = top
        .rpc(
            "<edit-config><target><candidate/></target><config>\
             <x xmlns=\"urn:example:absent\"/></config></edit-config>",
        )
        .await;
    assert!(reply.contains("unknown-namespace"), "{reply}");
}
