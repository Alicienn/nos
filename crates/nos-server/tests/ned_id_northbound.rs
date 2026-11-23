//! End-to-end northbound tests for reading and writing `/ncs:devices/device/device-type/netconf/ned-id`
//! across NETCONF, RESTCONF (JSON & XML), and JSON-RPC.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_compat::loader::{ConfigLoader, Loader};
use nos_compat::ncs_models::NcsModelSource;
use nos_devices::inventory::{CredentialsSource, Device, Inventory};
use nos_north::errors::NorthError;
use nos_north::jsonrpc::{self, HttpRequest, JsonRpcState};
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::RpcProcessing;
use nos_north::restconf::data::{self as restconf_data, RestconfRequest};
use nos_north::restconf::request::HttpMethod;
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_server::server_schema;
use nos_store::engine::{DeviceId, Timestamp};

static NEXT_BENCH: AtomicUsize = AtomicUsize::new(0);

const NS_V1: &str = "http://tail-f.com/ns/ned-id/x-nc-1.0";
const NS_V2: &str = "http://tail-f.com/ns/ned-id/x-nc-2.0";

const YANG_V1: &str = r#"module x-router {
  yang-version 1.1;
  namespace "urn:example:x-router:1.0";
  prefix xr;
  container router {
    leaf hostname { type string; }
  }
}
"#;

const YANG_V2: &str = r#"module x-router {
  yang-version 1.1;
  namespace "urn:example:x-router:2.0";
  prefix xr;
  container system {
    leaf host-name { type string; }
  }
}
"#;

const YANG_DUPLICATE_ID: &str = r#"module x-duplicate {
  yang-version 1.1;
  namespace "urn:example:x-duplicate";
  prefix xd;
  import tailf-ncs { prefix ncs; }
  identity x-nc-1.0 { base ncs:netconf-ned-id; }
}
"#;

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{context}: {error:?}"),
    }
}

struct StaticAuth;

impl Authenticator for StaticAuth {
    fn verify_password(
        &self,
        user: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        if user == "alice" && password == "secret-ned-test" {
            Ok(Identity::new_value(
                user,
                Method::Password,
                address,
                listener,
            ))
        } else {
            Err(NorthError::Authentication {
                reason: "invalid credentials".to_owned(),
            })
        }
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

fn test_work_dir(label: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let seq = NEXT_BENCH.fetch_add(1, Ordering::SeqCst);
    let dir = base
        .join("test-ned-id-northbound")
        .join(format!("{label}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    ok(std::fs::create_dir_all(&dir), "create test workspace dir");
    dir
}

fn write_ned_package(
    packages_dir: &Path,
    pkg_name: &str,
    ned_name: &str,
    ns: &str,
    yang_text: &str,
) {
    let pkg = packages_dir.join(pkg_name);
    ok(
        std::fs::create_dir_all(pkg.join("src/yang")),
        "create ned yang dir",
    );
    let meta = format!(
        r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>{pkg_name}</name>
  <package-version>1.0</package-version>
  <component>
    <name>driver</name>
    <ned>
      <netconf>
        <ned-id xmlns:n="{ns}">n:{ned_name}</ned-id>
      </netconf>
      <device><vendor>Example</vendor></device>
    </ned>
  </component>
</ncs-package>
"#
    );
    ok(
        std::fs::write(pkg.join("package-meta-data.xml"), meta),
        "write package-meta-data.xml",
    );
    ok(
        std::fs::write(pkg.join("src/yang/x-router.yang"), yang_text),
        "write yang",
    );
}

struct NorthBench {
    dir: PathBuf,
    server: Arc<Server>,
    context: Arc<ListenersContext>,
    ops: OperationsNetconf,
    netconf_session: InfoSession,
}

impl Drop for NorthBench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn build_bench(label: &str) -> NorthBench {
    let dir = test_work_dir(label);
    let profiles = dir.join("profiles");
    ok(std::fs::create_dir_all(&profiles), "create profiles dir");
    ok(
        std::fs::write(
            profiles.join("registre.yaml"),
            "version_format: 1\nprofiles: {}\n",
        ),
        "write profile registry",
    );

    let packages = dir.join("packages");
    write_ned_package(&packages, "ned-v1", "x-nc-1.0", NS_V1, YANG_V1);
    write_ned_package(&packages, "ned-v2", "x-nc-2.0", NS_V2, YANG_V2);
    if label == "ambiguous" {
        write_ned_package(
            &packages,
            "ned-duplicate",
            "x-nc-1.0",
            "urn:example:ned-id:duplicate",
            YANG_DUPLICATE_ID,
        );
    }

    let config = Configuration {
        data: dir.join("data"),
        cache_schemas: dir.join("cache-schemas"),
        profiles,
        ..Configuration::default()
    };
    let server = Arc::new(ok(Server::open(&config), "open server"));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: dir.join("loader-state"),
        ..ConfigLoader::default()
    }));
    let loaded = ok(
        loader.do_load(std::slice::from_ref(&packages)).await,
        "load NED packages",
    );
    assert_eq!(
        loaded.ned_schemas.len(),
        if label == "ambiguous" { 3 } else { 2 },
        "unexpected loaded NED schema count, states: {:?}",
        loaded
            .packages
            .iter()
            .map(|p| (&p.state.name, &p.state.status, &p.state.error))
            .collect::<Vec<_>>()
    );
    server.attach_loader_j6(loader);

    let ncs = NcsModelSource::embedded();
    let served = ok(
        server_schema::build_with_ned_identities(
            Some(&ncs),
            &server.package_yang_files(),
            &server.ned_identities(),
        ),
        "build server schema with NED identities",
    );
    assert!(served.refused.is_empty(), "refused: {:?}", served.refused);

    // Add devices r1 and r2 in inventory with the implicit NETCONF profile (no ned-id yet).
    let store = server.shared_store();
    let inventory = Inventory::on(&store);
    let known_profiles = vec![nos_connect::profile::NED_ID_DEFAULT_PROFILE.to_owned()];
    for (name, port) in [("r1", 10830u16), ("r2", 10831u16)] {
        let device = ok(
            Device::new(
                name,
                "127.0.0.1",
                nos_connect::profile::NED_ID_DEFAULT_PROFILE,
                CredentialsSource::Environment {
                    user: "CARGO_PKG_NAME".to_owned(),
                    password: "CARGO_MANIFEST_DIR".to_owned(),
                },
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            "device",
        )
        .with_port(port);
        ok(
            inventory.add(device, &known_profiles, "alice", Timestamp(1)),
            "add device",
        );
    }

    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
            .with_package_modules(served.package_modules),
    );
    let core_dyn: Arc<dyn Core> = core;
    let context = Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(StaticAuth),
        ListenerLimits::default(),
    ));
    let ops = OperationsNetconf::new_items(Arc::clone(&context));
    let netconf_session = InfoSession {
        id: 1,
        identity: Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1),
        opened_at: Timestamp(1),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    NorthBench {
        dir,
        server,
        context,
        ops,
        netconf_session,
    }
}

#[tokio::test]
async fn server_starts_with_metadata_named_ned_and_isolates_an_invalid_package() {
    let dir = test_work_dir("pilot-package-name");
    let profiles = dir.join("profiles");
    ok(std::fs::create_dir_all(&profiles), "create profiles dir");
    ok(
        std::fs::write(
            profiles.join("registre.yaml"),
            "version_format: 1\nprofiles: {}\n",
        ),
        "write profile registry",
    );
    let packages = dir.join("packages");
    write_ned_package(
        &packages,
        "ned_t",
        "x-nc-1.0",
        "http://tail-f.com/ns/ned-id/x-nc-1.0",
        YANG_V1,
    );
    write_ned_package(
        &packages,
        "ned-lsa",
        "lsa-netconf",
        "http://tail-f.com/ns/ncs-ned",
        YANG_V1,
    );
    let metadata = packages.join("ned_t/package-meta-data.xml");
    let text = std::fs::read_to_string(&metadata).expect("metadata is readable");
    std::fs::write(
        &metadata,
        text.replace("<name>ned_t</name>", "<name>ned_t-nc-1.0</name>"),
    )
    .expect("metadata name updated");
    let broken = packages.join("ned-bad");
    ok(
        std::fs::create_dir_all(broken.join("src/yang")),
        "create broken package",
    );
    std::fs::write(
        broken.join("package-meta-data.xml"),
        format!(
            "<ncs-package xmlns=\"http://tail-f.com/ns/ncs-packages\"><name>ned-bad</name><package-version>1.0</package-version><component><name>driver</name><ned><netconf><ned-id xmlns:n=\"{NS_V2}\">n:x-nc-2.0</ned-id></netconf></ned></component></ncs-package>"
        ),
    )
    .expect("broken package metadata written");
    std::fs::write(
        broken.join("src/yang/broken.yang"),
        "module broken { broken",
    )
    .expect("invalid YANG written");

    let configuration = Configuration {
        data: dir.join("data"),
        cache_schemas: dir.join("cache-schemas"),
        profiles,
        ..Configuration::default()
    };
    let server = Arc::new(ok(Server::open(&configuration), "server starts"));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: dir.join("loader-state"),
        ..ConfigLoader::default()
    }));
    let identity = nos_compat::meta_package::NedIdentity::new(
        "http://tail-f.com/ns/ned-id/x-nc-1.0",
        "x-nc-1.0",
    );
    loader.associate_ned_id(identity.clone(), "netconf-standard");
    loader.associate_ned_id(
        nos_compat::meta_package::NedIdentity::new(
            "http://tail-f.com/ns/ned-id/x-nc-2.0",
            "x-nc-2.0",
        ),
        "netconf-standard",
    );
    let set = ok(
        loader.do_load(std::slice::from_ref(&packages)).await,
        "package load keeps the server available",
    );
    assert!(set.ned_schemas.contains_key(&identity));
    assert!(set.packages.iter().any(|package| {
        package.state.name == "ned_t-nc-1.0"
            && package.state.status == nos_compat::loader::PackageStatus::Active
    }));
    assert!(set.packages.iter().any(|package| {
        package.state.name == "ned-bad"
            && package.state.status == nos_compat::loader::PackageStatus::Error
            && package.state.error.is_some()
    }));
    server.attach_loader_j6(loader);
    assert!(server.ned_identities().contains(&identity));
    let source = NcsModelSource::embedded();
    let served = server_schema::build_with_ned_identities(
        Some(&source),
        &server.package_yang_files(),
        &server.ned_identities(),
    )
    .expect("server schema includes loaded identities");
    let core = ServerCore::new(Arc::clone(&server), Arc::new(served.schema));
    let known = core.list_ned_ids().await.expect("known ned-ids");
    assert!(
        known
            .iter()
            .any(|identity| identity == "tailf-ncs-ned:lsa-netconf"),
        "the identity prefix must come from its defining module namespace: {known:?}"
    );
}

fn restconf_identity() -> Identity {
    Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Restconf,
    )
}

async fn send_netconf(bench: &NorthBench, body: &str) -> String {
    let rpc = format!(
        r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">{body}</rpc>"#
    );
    let reply = bench
        .ops
        .process_rpc(rpc.as_bytes(), &bench.netconf_session)
        .await;
    ok(String::from_utf8(reply.xml), "UTF-8 NETCONF reply")
}

async fn send_jsonrpc(
    bench: &NorthBench,
    state: &JsonRpcState,
    cookie: Option<&str>,
    body: &str,
) -> (u16, Vec<(String, String)>, String) {
    let mut headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    if let Some(cookie) = cookie {
        headers.push(("Cookie".to_owned(), format!("sessionid={cookie}")));
    }
    let req = HttpRequest {
        method: "POST".to_owned(),
        path: "/jsonrpc".to_owned(),
        in_headers: headers,
        body: body.as_bytes().to_vec(),
        address: IpAddr::from([127, 0, 0, 1]),
    };
    let resp = jsonrpc::process(&bench.context, state, &req).await;
    let text = ok(String::from_utf8(resp.body), "UTF-8 JSON-RPC response");
    (resp.status, resp.in_headers, text)
}

#[tokio::test]
async fn netconf_reads_and_writes_ned_id_running_and_candidate_with_validation() {
    let bench = build_bench("netconf").await;
    let r1 = DeviceId::new("r1").expect("r1");
    let store = bench.server.shared_store();
    let inv = Inventory::on(&store);
    let commits_before = store.last_commit().expect("last commit");

    // 1. edit-config on running sets ned-id atomically in one commit.
    let edit_v1 = format!(
        r#"<edit-config><target><running/></target><config>
            <devices xmlns="http://tail-f.com/ns/ncs">
              <device>
                <name>r1</name>
                <device-type>
                  <netconf>
                    <ned-id xmlns:x1="{NS_V1}">x1:x-nc-1.0</ned-id>
                  </netconf>
                </device-type>
              </device>
            </devices>
          </config></edit-config>"#
    );
    let reply = send_netconf(&bench, &edit_v1).await;
    assert!(reply.contains("<ok"), "edit-config running reply: {reply}");
    assert_eq!(
        inv.ned_id(&r1).expect("read ned-id").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
    );
    let after_v1 = store.last_commit().expect("last commit");
    assert_eq!(
        after_v1.map(|c| c.0),
        Some(commits_before.map_or(1, |c| c.0 + 1)),
        "edit-config must update inventory in one atomic commit"
    );

    // 2. get-config with subtree filter reads back the ned-id.
    let get_subtree = r#"<get-config><source><running/></source>
        <filter type="subtree">
          <devices xmlns="http://tail-f.com/ns/ncs">
            <device><name>r1</name><device-type><netconf><ned-id/></netconf></device-type></device>
          </devices>
        </filter></get-config>"#;
    let reply = send_netconf(&bench, get_subtree).await;
    assert!(
        reply.contains("x-nc-1.0:x-nc-1.0"),
        "subtree reply: {reply}"
    );

    // 3. get-config with XPath filter reads back the ned-id.
    let get_xpath = r#"<get-config><source><running/></source>
        <filter type="xpath" select="/ncs:devices/ncs:device[ncs:name='r1']/ncs:device-type/ncs:netconf/ncs:ned-id"/>
        </get-config>"#;
    let reply = send_netconf(&bench, get_xpath).await;
    assert!(reply.contains("x-nc-1.0:x-nc-1.0"), "xpath reply: {reply}");

    // 4. edit-config on candidate + get-config candidate + discard-changes leaves running untouched.
    let edit_v2_cand = format!(
        r#"<edit-config><target><candidate/></target><config>
            <devices xmlns="http://tail-f.com/ns/ncs">
              <device>
                <name>r1</name>
                <device-type>
                  <netconf>
                    <ned-id xmlns:x2="{NS_V2}">x2:x-nc-2.0</ned-id>
                  </netconf>
                </device-type>
              </device>
            </devices>
          </config></edit-config>"#
    );
    let reply = send_netconf(&bench, &edit_v2_cand).await;
    assert!(reply.contains("<ok"), "candidate edit reply: {reply}");
    let get_cand = r#"<get-config><source><candidate/></source>
        <filter type="subtree">
          <devices xmlns="http://tail-f.com/ns/ncs">
            <device><name>r1</name><device-type><netconf><ned-id/></netconf></device-type></device>
          </devices>
        </filter></get-config>"#;
    let cand_reply = send_netconf(&bench, get_cand).await;
    assert!(
        cand_reply.contains("x-nc-2.0:x-nc-2.0"),
        "candidate reply: {cand_reply}"
    );
    assert_eq!(
        inv.ned_id(&r1).expect("running unchanged").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
    );
    let discard = send_netconf(&bench, "<discard-changes/>").await;
    assert!(discard.contains("<ok"), "discard reply: {discard}");
    let cand_after_discard = send_netconf(&bench, get_cand).await;
    assert!(
        cand_after_discard.contains("x-nc-1.0:x-nc-1.0"),
        "candidate after discard: {cand_after_discard}"
    );

    // 5. edit-config on candidate + commit promotes x-nc-2.0 atomically.
    let reply = send_netconf(&bench, &edit_v2_cand).await;
    assert!(reply.contains("<ok"), "candidate edit 2: {reply}");
    let commit = send_netconf(&bench, "<commit/>").await;
    assert!(commit.contains("<ok"), "commit reply: {commit}");
    assert_eq!(
        inv.ned_id(&r1).expect("read committed ned-id").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );
    let after_v2 = store.last_commit().expect("last commit");
    assert_eq!(after_v2.map(|c| c.0), after_v1.map(|c| c.0 + 1));

    // 6. Unknown ned-id returns a clear rpc-error listing known ned-ids and leaves inventory intact.
    let edit_unknown = r#"<edit-config><target><running/></target><config>
            <devices xmlns="http://tail-f.com/ns/ncs">
              <device>
                <name>r1</name>
                <device-type>
                  <netconf>
                    <ned-id xmlns:bad="urn:bad">bad:unknown</ned-id>
                  </netconf>
                </device-type>
              </device>
            </devices>
          </config></edit-config>"#;
    let err_reply = send_netconf(&bench, edit_unknown).await;
    assert!(
        err_reply.contains("<rpc-error>"),
        "expected rpc-error: {err_reply}"
    );
    assert!(
        err_reply.contains("bad:unknown"),
        "missing input name: {err_reply}"
    );
    assert!(
        err_reply.contains("x-nc-1.0:x-nc-1.0"),
        "missing known v1: {err_reply}"
    );
    assert!(
        err_reply.contains("x-nc-2.0:x-nc-2.0"),
        "missing known v2: {err_reply}"
    );

    // Base identity (valid in YANG schema, not a loaded NETCONF NED) is also rejected with known list.
    let edit_base = r#"<edit-config><target><running/></target><config>
            <devices xmlns="http://tail-f.com/ns/ncs">
              <device>
                <name>r1</name>
                <device-type>
                  <netconf>
                    <ned-id xmlns:ncs="http://tail-f.com/ns/ncs">ncs:netconf-ned-id</ned-id>
                  </netconf>
                </device-type>
              </device>
            </devices>
          </config></edit-config>"#;
    let base_err = send_netconf(&bench, edit_base).await;
    assert!(
        base_err.contains("<rpc-error>"),
        "expected rpc-error: {base_err}"
    );
    assert!(
        base_err.contains("x-nc-1.0:x-nc-1.0"),
        "missing known v1: {base_err}"
    );
    assert!(
        base_err.contains("x-nc-2.0:x-nc-2.0"),
        "missing known v2: {base_err}"
    );
    assert_eq!(
        inv.ned_id(&r1).expect("unchanged after errors").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );
    assert_eq!(store.last_commit().expect("last commit"), after_v2);

    let short_edit = r#"<edit-config><target><running/></target><config>
            <devices xmlns="http://tail-f.com/ns/ncs"><device><name>r2</name>
              <device-type><netconf><ned-id>x-nc-2.0</ned-id></netconf></device-type>
            </device></devices>
          </config></edit-config>"#;
    let short_reply = send_netconf(&bench, short_edit).await;
    assert!(
        short_reply.contains("<ok"),
        "short ned-id edit: {short_reply}"
    );
    assert_eq!(
        inv.ned_id(&DeviceId::new("r2").expect("r2"))
            .expect("r2 ned-id")
            .as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );
}

#[tokio::test]
async fn restconf_put_patch_get_ned_id_json_and_xml_with_validation() {
    let bench = build_bench("restconf").await;
    let r1 = DeviceId::new("r1").expect("r1");
    let r2 = DeviceId::new("r2").expect("r2");
    let store = bench.server.shared_store();
    let inv = Inventory::on(&store);
    let uri_r1 = "/restconf/data/tailf-ncs:devices/device=r1/device-type/netconf/ned-id";
    let uri_r2 = "/restconf/data/tailf-ncs:devices/device=r2/device-type/netconf/ned-id";

    // 1. PUT JSON sets ned-id atomically (201 Created).
    let before = store.last_commit().expect("last commit");
    let put_json = RestconfRequest {
        method: HttpMethod::Put,
        uri: uri_r1.to_owned(),
        in_headers: vec![
            (
                "Content-Type".to_owned(),
                "application/yang-data+json".to_owned(),
            ),
            ("Accept".to_owned(), "application/yang-data+json".to_owned()),
        ],
        body: br#"{"tailf-ncs:ned-id":"x-nc-1.0:x-nc-1.0"}"#.to_vec(),
        identity: restconf_identity(),
    };
    let resp = restconf_data::process(&bench.context, &put_json).await;
    assert_eq!(
        resp.status,
        201,
        "PUT JSON failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        inv.ned_id(&r1).expect("read r1").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
    );
    let after_put = store.last_commit().expect("last commit");
    assert_eq!(after_put.map(|c| c.0), Some(before.map_or(1, |c| c.0 + 1)));

    // 2. GET JSON & GET XML both return prefix:identity form.
    let get_json = RestconfRequest {
        method: HttpMethod::Get,
        uri: uri_r1.to_owned(),
        in_headers: vec![("Accept".to_owned(), "application/yang-data+json".to_owned())],
        body: Vec::new(),
        identity: restconf_identity(),
    };
    let resp = restconf_data::process(&bench.context, &get_json).await;
    assert_eq!(resp.status, 200);
    let json_text = String::from_utf8(resp.body).expect("UTF-8 JSON");
    assert!(
        json_text.contains("x-nc-1.0:x-nc-1.0"),
        "GET JSON: {json_text}"
    );

    let get_xml = RestconfRequest {
        method: HttpMethod::Get,
        uri: uri_r1.to_owned(),
        in_headers: vec![("Accept".to_owned(), "application/yang-data+xml".to_owned())],
        body: Vec::new(),
        identity: restconf_identity(),
    };
    let resp = restconf_data::process(&bench.context, &get_xml).await;
    assert_eq!(resp.status, 200);
    let xml_text = String::from_utf8(resp.body).expect("UTF-8 XML");
    assert!(
        xml_text.contains("x-nc-1.0:x-nc-1.0"),
        "GET XML: {xml_text}"
    );

    // 3. PATCH JSON updates r1 to x-nc-2.0 (204) and PATCH JSON sets unset r2 to x-nc-1.0 (204).
    let patch_json = RestconfRequest {
        method: HttpMethod::Patch,
        uri: uri_r1.to_owned(),
        in_headers: vec![
            (
                "Content-Type".to_owned(),
                "application/yang-data+json".to_owned(),
            ),
            ("Accept".to_owned(), "application/yang-data+json".to_owned()),
        ],
        body: br#"{"tailf-ncs:ned-id":"x-nc-2.0:x-nc-2.0"}"#.to_vec(),
        identity: restconf_identity(),
    };
    let resp = restconf_data::process(&bench.context, &patch_json).await;
    assert_eq!(
        resp.status,
        204,
        "PATCH JSON failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        inv.ned_id(&r1).expect("read r1").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );

    let patch_r2 = RestconfRequest {
        method: HttpMethod::Patch,
        uri: uri_r2.to_owned(),
        in_headers: vec![
            (
                "Content-Type".to_owned(),
                "application/yang-data+json".to_owned(),
            ),
            ("Accept".to_owned(), "application/yang-data+json".to_owned()),
        ],
        body: br#"{"tailf-ncs:ned-id":"x-nc-1.0:x-nc-1.0"}"#.to_vec(),
        identity: restconf_identity(),
    };
    let resp = restconf_data::process(&bench.context, &patch_r2).await;
    assert_eq!(
        resp.status,
        204,
        "PATCH r2 failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        inv.ned_id(&r2).expect("read r2").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
    );

    // 4. PUT XML and PATCH XML both work with prefix:identity form.
    let put_xml = RestconfRequest {
        method: HttpMethod::Put,
        uri: uri_r1.to_owned(),
        in_headers: vec![
            (
                "Content-Type".to_owned(),
                "application/yang-data+xml".to_owned(),
            ),
            ("Accept".to_owned(), "application/yang-data+xml".to_owned()),
        ],
        body: format!(
            r#"<ned-id xmlns="http://tail-f.com/ns/ncs" xmlns:v1="{NS_V1}">v1:x-nc-1.0</ned-id>"#
        )
        .into_bytes(),
        identity: restconf_identity(),
    };
    let resp = restconf_data::process(&bench.context, &put_xml).await;
    assert_eq!(
        resp.status,
        204,
        "PUT XML failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        inv.ned_id(&r1).expect("read r1").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
    );

    let short_json = RestconfRequest {
        method: HttpMethod::Put,
        uri: uri_r2.to_owned(),
        in_headers: vec![
            (
                "Content-Type".to_owned(),
                "application/yang-data+json".to_owned(),
            ),
            ("Accept".to_owned(), "application/yang-data+json".to_owned()),
        ],
        body: br#"{"tailf-ncs:ned-id":"x-nc-1.0"}"#.to_vec(),
        identity: restconf_identity(),
    };
    let short_json_resp = restconf_data::process(&bench.context, &short_json).await;
    assert_eq!(
        short_json_resp.status,
        204,
        "short JSON ned-id: {}",
        String::from_utf8_lossy(&short_json_resp.body)
    );
    assert_eq!(
        inv.ned_id(&r2).expect("short JSON r2").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
    );

    let short_xml = RestconfRequest {
        method: HttpMethod::Put,
        uri: uri_r2.to_owned(),
        in_headers: vec![
            (
                "Content-Type".to_owned(),
                "application/yang-data+xml".to_owned(),
            ),
            ("Accept".to_owned(), "application/yang-data+xml".to_owned()),
        ],
        body: r#"<ned-id xmlns="http://tail-f.com/ns/ncs">x-nc-2.0</ned-id>"#
            .as_bytes()
            .to_vec(),
        identity: restconf_identity(),
    };
    let short_xml_resp = restconf_data::process(&bench.context, &short_xml).await;
    assert_eq!(
        short_xml_resp.status,
        204,
        "short XML ned-id: {}",
        String::from_utf8_lossy(&short_xml_resp.body)
    );
    assert_eq!(
        inv.ned_id(&r2).expect("short XML r2").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );

    let patch_xml = RestconfRequest {
        method: HttpMethod::Patch,
        uri: uri_r1.to_owned(),
        in_headers: vec![
            (
                "Content-Type".to_owned(),
                "application/yang-data+xml".to_owned(),
            ),
            ("Accept".to_owned(), "application/yang-data+xml".to_owned()),
        ],
        body: format!(
            r#"<ned-id xmlns="http://tail-f.com/ns/ncs" xmlns:v2="{NS_V2}">v2:x-nc-2.0</ned-id>"#
        )
        .into_bytes(),
        identity: restconf_identity(),
    };
    let resp = restconf_data::process(&bench.context, &patch_xml).await;
    assert_eq!(
        resp.status,
        204,
        "PATCH XML failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        inv.ned_id(&r1).expect("read r1").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );
    let last_valid_commit = store.last_commit().expect("last commit");

    // 5. Unknown ned-id in JSON (undeclared & base identity) and XML returns HTTP 400 listing known ned-ids.
    for (label, content_type, body) in [
        (
            "json-unknown",
            "application/yang-data+json",
            br#"{"tailf-ncs:ned-id":"bad:unknown"}"#.to_vec(),
        ),
        (
            "json-base",
            "application/yang-data+json",
            br#"{"tailf-ncs:ned-id":"tailf-ncs:netconf-ned-id"}"#.to_vec(),
        ),
        (
            "xml-unknown",
            "application/yang-data+xml",
            br#"<ned-id xmlns="http://tail-f.com/ns/ncs" xmlns:u="urn:u">u:unknown</ned-id>"#
                .to_vec(),
        ),
    ] {
        let req = RestconfRequest {
            method: HttpMethod::Put,
            uri: uri_r1.to_owned(),
            in_headers: vec![
                ("Content-Type".to_owned(), content_type.to_owned()),
                ("Accept".to_owned(), content_type.to_owned()),
            ],
            body,
            identity: restconf_identity(),
        };
        let resp = restconf_data::process(&bench.context, &req).await;
        let text = String::from_utf8(resp.body).expect("UTF-8 error");
        assert_eq!(resp.status, 400, "{label} expected 400: {text}");
        assert!(
            text.contains("x-nc-1.0:x-nc-1.0"),
            "{label} missing v1: {text}"
        );
        assert!(
            text.contains("x-nc-2.0:x-nc-2.0"),
            "{label} missing v2: {text}"
        );
    }
    assert_eq!(store.last_commit().expect("last commit"), last_valid_commit);
}

#[tokio::test]
async fn jsonrpc_set_value_and_get_value_ned_id_with_validation() {
    let bench = build_bench("jsonrpc").await;
    let state = JsonRpcState::new();
    let r1 = DeviceId::new("r1").expect("r1");
    let store = bench.server.shared_store();
    let inv = Inventory::on(&store);

    // 1. Login.
    let (status, headers, body) = send_jsonrpc(
        &bench,
        &state,
        None,
        r#"{"jsonrpc":"2.0","id":1,"method":"login","params":{"user":"alice","passwd":"secret-ned-test"}}"#,
    )
    .await;
    assert_eq!(status, 200, "login failed: {body}");
    let cookie = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .and_then(|(_, v)| v.strip_prefix("sessionid="))
        .and_then(|v| v.split(';').next())
        .expect("session cookie")
        .to_owned();

    // 2. Open read_write transaction and set ned-id on /ncs:devices/device{r1}/device-type/netconf/ned-id.
    let (_, _, new_tx) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        r#"{"jsonrpc":"2.0","id":2,"method":"new_trans","params":{"db":"running","mode":"read_write"}}"#,
    )
    .await;
    let parsed: yaml_serde::Value = yaml_serde::from_str(&new_tx).expect("parse new_trans");
    let th = parsed["result"]["th"].as_u64().expect("th");

    let before = store.last_commit().expect("last commit");
    let (_, _, set_resp) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"set_value","params":{{"th":{th},"path":"/ncs:devices/device{{r1}}/device-type/netconf/ned-id","value":"x-nc-1.0:x-nc-1.0"}}}}"#
        ),
    )
    .await;
    assert!(
        set_resp.contains("\"result\""),
        "set_value failed: {set_resp}"
    );
    let (_, _, set_short) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":15,"method":"set_value","params":{{"th":{th},"path":"/ncs:devices/device{{r2}}/device-type/netconf/ned-id","value":"x-nc-2.0"}}}}"#
        ),
    )
    .await;
    assert!(
        set_short.contains("\"result\""),
        "short set_value: {set_short}"
    );

    let (_, _, get_in_tx) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"get_value","params":{{"th":{th},"path":"/ncs:devices/device{{r1}}/device-type/netconf/ned-id"}}}}"#
        ),
    )
    .await;
    assert!(
        get_in_tx.contains("x-nc-1.0:x-nc-1.0"),
        "get_value in tx: {get_in_tx}"
    );

    let (_, _, val_resp) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(r#"{{"jsonrpc":"2.0","id":5,"method":"validate_commit","params":{{"th":{th}}}}}"#),
    )
    .await;
    assert!(
        val_resp.contains("\"valid\":true"),
        "validate_commit: {val_resp}"
    );

    let (_, _, commit_resp) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(r#"{{"jsonrpc":"2.0","id":6,"method":"commit","params":{{"th":{th}}}}}"#),
    )
    .await;
    assert!(commit_resp.contains("\"result\""), "commit: {commit_resp}");
    assert_eq!(
        inv.ned_id(&r1).expect("read r1").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
    );
    assert_eq!(
        inv.ned_id(&DeviceId::new("r2").expect("r2"))
            .expect("r2 short ned-id")
            .as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );
    let after_commit = store.last_commit().expect("last commit");
    assert_eq!(
        after_commit.map(|c| c.0),
        Some(before.map_or(1, |c| c.0 + 1))
    );
    assert_eq!(
        inv.ned_id(&DeviceId::new("r2").expect("r2"))
            .expect("short JSON-RPC r2")
            .as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );

    // 3. New transaction reads committed ned-id via get_value, then updates to x-nc-2.0.
    let (_, _, new_tx2) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        r#"{"jsonrpc":"2.0","id":7,"method":"new_trans","params":{"db":"running","mode":"read_write"}}"#,
    )
    .await;
    let parsed2: yaml_serde::Value = yaml_serde::from_str(&new_tx2).expect("parse new_trans 2");
    let th2 = parsed2["result"]["th"].as_u64().expect("th2");
    let (_, _, get_committed) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"get_value","params":{{"th":{th2},"path":"/ncs:devices/device{{r1}}/device-type/netconf/ned-id"}}}}"#
        ),
    )
    .await;
    assert!(
        get_committed.contains("x-nc-1.0:x-nc-1.0"),
        "get_value committed: {get_committed}"
    );

    // 4. Unknown ned-id is rejected with a clear error listing known ned-ids.
    let (_, _, err_unknown) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"set_value","params":{{"th":{th2},"path":"/ncs:devices/device{{r1}}/device-type/netconf/ned-id","value":"bad:unknown"}}}}"#
        ),
    )
    .await;
    assert!(
        err_unknown.contains("\"error\""),
        "expected error: {err_unknown}"
    );
    assert!(
        err_unknown.contains("bad:unknown"),
        "missing input: {err_unknown}"
    );
    assert!(
        err_unknown.contains("x-nc-1.0:x-nc-1.0"),
        "missing v1: {err_unknown}"
    );
    assert!(
        err_unknown.contains("x-nc-2.0:x-nc-2.0"),
        "missing v2: {err_unknown}"
    );

    // Base identity fails at validate_commit with the same clear error listing known ned-ids.
    let (_, _, set_base) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"set_value","params":{{"th":{th2},"path":"/ncs:devices/device{{r1}}/device-type/netconf/ned-id","value":"tailf-ncs:netconf-ned-id"}}}}"#
        ),
    )
    .await;
    assert!(set_base.contains("\"result\""), "set base: {set_base}");
    let (_, _, val_base) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"validate_commit","params":{{"th":{th2}}}}}"#
        ),
    )
    .await;
    assert!(
        val_base.contains("\"error\""),
        "expected validation error: {val_base}"
    );
    assert!(
        val_base.contains("x-nc-1.0:x-nc-1.0"),
        "missing v1: {val_base}"
    );
    assert!(
        val_base.contains("x-nc-2.0:x-nc-2.0"),
        "missing v2: {val_base}"
    );

    // Now set x-nc-2.0 and commit cleanly.
    let (_, _, set_v2) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":12,"method":"set_value","params":{{"th":{th2},"path":"/ncs:devices/device{{r1}}/device-type/netconf/ned-id","value":"x-nc-2.0:x-nc-2.0"}}}}"#
        ),
    )
    .await;
    assert!(set_v2.contains("\"result\""), "set_v2: {set_v2}");
    let (_, _, val_v2) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(
            r#"{{"jsonrpc":"2.0","id":13,"method":"validate_commit","params":{{"th":{th2}}}}}"#
        ),
    )
    .await;
    assert!(val_v2.contains("\"valid\":true"), "val_v2: {val_v2}");
    let (_, _, commit_v2) = send_jsonrpc(
        &bench,
        &state,
        Some(&cookie),
        &format!(r#"{{"jsonrpc":"2.0","id":14,"method":"commit","params":{{"th":{th2}}}}}"#),
    )
    .await;
    assert!(commit_v2.contains("\"result\""), "commit_v2: {commit_v2}");
    assert_eq!(
        inv.ned_id(&r1).expect("read r1 v2").as_deref(),
        Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
    );
}

#[tokio::test]
async fn ambiguous_short_ned_id_is_rejected() {
    let bench = build_bench("ambiguous").await;
    let request = RestconfRequest {
        method: HttpMethod::Put,
        uri: "/restconf/data/tailf-ncs:devices/device=r1/device-type/netconf/ned-id".to_owned(),
        in_headers: vec![
            (
                "Content-Type".to_owned(),
                "application/yang-data+json".to_owned(),
            ),
            ("Accept".to_owned(), "application/yang-data+json".to_owned()),
        ],
        body: br#"{"tailf-ncs:ned-id":"x-nc-1.0"}"#.to_vec(),
        identity: restconf_identity(),
    };
    let response = restconf_data::process(&bench.context, &request).await;
    let body = String::from_utf8(response.body).expect("UTF-8 ambiguity response");
    assert_eq!(response.status, 400, "ambiguous short ned-id: {body}");
    assert!(
        body.contains("x-nc-1.0"),
        "ambiguity response should identify the rejected local name: {body}"
    );
    assert_eq!(
        Inventory::on(&bench.server.shared_store())
            .ned_id(&DeviceId::new("r1").expect("r1"))
            .expect("read unchanged ned-id"),
        None,
        "ambiguous input must not change inventory"
    );
}
