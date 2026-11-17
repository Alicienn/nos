//! Locked acceptance tests (WP1004T): `/netconf-state/schemas` (RFC 6022) lists the modules that the
//! server schema only **imports**, each module revision once (WP1001 §3, J10).
//!
//! The tests go through the real SSH/NETCONF server of `nos-north` on the loopback interface, with the
//! `nos-testkit` client. The core is a **test double** written in this file (`ListingCore`): only its
//! schema matters. That schema holds `example-rfs-vlan` and `example-rfs-extra` (both implemented, the
//! second imports the first) and `example-rfs-types` (import only, found through a search path).
//!
//! # Interpretation choices (detail in `agentwork/reports/wp1004t.md`)
//!
//! - "Stable order" means that two identical `get` give the same sequence of entries, and that the
//!   `get` of the whole `/netconf-state` and the `get` of `<schemas/>` give the same sequence.
//! - The server must list the three modules by itself: the double refuses `source_module`.

use std::collections::BTreeSet;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_data::codec_json::OperationTree;
use nos_data::tree::DataTree;
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{
    ConfigSsh, HostKey, RpcProcessing, SshAlgorithms, SshServer, Subsystem, start_ssh_server,
};
use nos_north::tls::{
    AccessAction, Authenticator, Core, Datastore, FutureCore, Identity, Listener, ListenerLimits,
    ListenersContext, Method, NorthCommitOptions, NorthConfirmationState, NorthPlan,
    NorthboundCommitResult, NorthboundLock, NorthboundModification, NorthboundTarget, ReadVersion,
};
use nos_store::engine::DeviceId;
use nos_store::history_log::CommitSummary;
use nos_testkit::client_netconf::{
    ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret, SessionNetconf,
};
use nos_testkit::sim_netconf::VersionBase;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

// ---------------------------------------------------------------------------------- constants

const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const PASSWORD: &str = "test-secret-wp1004t";

const TYPES_YANG: &str = r#"module example-rfs-types {
  yang-version 1.1;
  namespace "urn:example:rfs-types";
  prefix ert;
  revision 2025-06-01;
  typedef vlan-id {
    type uint16 { range "1..4094"; }
  }
}
"#;

const VLAN_YANG: &str = r#"module example-rfs-vlan {
  yang-version 1.1;
  namespace "urn:example:rfs-vlan";
  prefix erv;
  import example-rfs-types { prefix ert; }
  revision 2025-06-01;
  container vlans {
    list vlan {
      key "id";
      leaf id { type ert:vlan-id; }
    }
  }
}
"#;

/// Implemented, and imports a module that is itself implemented.
const EXTRA_YANG: &str = r#"module example-rfs-extra {
  yang-version 1.1;
  namespace "urn:example:rfs-extra";
  prefix ere;
  import example-rfs-vlan { prefix erv; }
  revision 2025-07-01;
  container extra {
    leaf label { type string; }
  }
}
"#;

fn schema() -> Arc<YangContext> {
    static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let folder = std::env::temp_dir().join(format!(
                "nos-wp1004t-schema-{}-{:x}",
                std::process::id(),
                random()
            ));
            std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("schema folder: {e}"));
            std::fs::write(folder.join("example-rfs-types@2025-06-01.yang"), TYPES_YANG)
                .unwrap_or_else(|e| panic!("write types module: {e}"));
            let context = ContextBuilder::new()
                .search_path(&folder)
                .add_module_text(VLAN_YANG, FormatSource::Yang)
                .and_then(|c| c.add_module_text(EXTRA_YANG, FormatSource::Yang))
                .and_then(ContextBuilder::compile);
            match context {
                Ok(c) => Arc::new(c),
                Err(e) => panic!("invalid example modules: {e:?}"),
            }
        })
        .clone()
}

// ---------------------------------------------------------------------------------- random values

/// A random 64-bit value (no dependency: std hasher seeds are random per process and per instance).
fn random() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::SeqCst));
    hasher.finish()
}

fn random_name(prefix: &str) -> String {
    format!("{prefix}-{:x}", random() & 0xffff_ffff_ffff)
}

// ---------------------------------------------------------------------------------- core test double

fn protocol_error(label: ErrorLabel, message: &str, app_tag: Option<&str>) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label,
        path: None,
        message: message.to_owned(),
        app_tag: app_tag.map(str::to_owned),
        info: Vec::new(),
    }
}

fn not_connected<T: Send + 'static>() -> FutureCore<'static, T> {
    Box::pin(async {
        Err(protocol_error(
            ErrorLabel::OperationNotSupported,
            "double: operation not used by these tests",
            None,
        ))
    })
}

struct ListingCore;

impl Core for ListingCore {
    fn schema_server(&self) -> Arc<YangContext> {
        schema()
    }

    fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
        not_connected()
    }

    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_config(
        &self,
        _identity: &Identity,
        _datastore: Datastore,
        _target: &NorthboundTarget,
        _version: ReadVersion,
    ) -> FutureCore<'_, Option<DataTree>> {
        Box::pin(async { Ok(None) })
    }

    fn read_state(
        &self,
        _identity: &Identity,
        _target: &NorthboundTarget,
    ) -> FutureCore<'_, Option<DataTree>> {
        Box::pin(async { Ok(None) })
    }

    fn prepare_plan(
        &self,
        _identity: &Identity,
        _modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, NorthPlan> {
        not_connected()
    }

    fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
        not_connected()
    }

    fn apply_plan(
        &self,
        _identity: &Identity,
        _plan: &NorthPlan,
        _options: &NorthCommitOptions,
    ) -> FutureCore<'_, NorthboundCommitResult> {
        not_connected()
    }

    fn modify_candidate(
        &self,
        _identity: &Identity,
        _modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn set_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn release_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn session_terminated(&self, _session: u32) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn holding_lock(&self, _datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
        Box::pin(async { Ok(None) })
    }

    fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
        Box::pin(async { Ok(None) })
    }

    fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn cancel_confirmation(
        &self,
        _identity: &Identity,
        _persist_id: Option<&str>,
    ) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn execute_operation(
        &self,
        _identity: &Identity,
        _device: Option<&DeviceId>,
        _entry: OperationTree,
    ) -> FutureCore<'_, Option<OperationTree>> {
        not_connected()
    }

    /// Refuses every module, `nos-lsa` included: the server must serve that one itself.
    fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
        not_connected()
    }

    fn history_log(
        &self,
        _identity: &Identity,
        _limit: usize,
    ) -> FutureCore<'_, Vec<CommitSummary>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn authorize(
        &self,
        _identity: &Identity,
        _action: AccessAction,
        _target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------- authentication

struct TestAuthenticator;

impl Authenticator for TestAuthenticator {
    fn verify_password(
        &self,
        name: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        if password == PASSWORD {
            Ok(Identity::new_value(
                name,
                Method::Password,
                address,
                listener,
            ))
        } else {
            Err(NorthError::Authentication {
                reason: "refused".to_owned(),
            })
        }
    }

    fn verify_public_key(
        &self,
        _name: &str,
        _openssh_key: &str,
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _der: &[u8],
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }
}

// ---------------------------------------------------------------------------------- SSH testbed

struct SshBench {
    server: SshServer,
    folder: PathBuf,
}

fn write_host_key() -> (PathBuf, PathBuf) {
    let folder =
        std::env::temp_dir().join(format!("nos-wp1004t-{}-{:x}", std::process::id(), random()));
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("key folder: {e}"));
    let pair = Ed25519Keypair::from_seed(&[9_u8; 32]);
    let key = PrivateKey::new(KeypairData::Ed25519(pair), "wp1004t")
        .unwrap_or_else(|e| panic!("host key: {e}"));
    let text = key
        .to_openssh(LineEnding::LF)
        .unwrap_or_else(|e| panic!("host key OpenSSH format: {e}"));
    let path = folder.join("host_ed25519");
    std::fs::write(&path, text.as_bytes()).unwrap_or_else(|e| panic!("write: {e}"));
    (folder, path)
}

impl SshBench {
    async fn start() -> SshBench {
        let context = Arc::new(ListenersContext::new(
            Arc::new(ListingCore) as Arc<dyn Core>,
            Arc::new(TestAuthenticator),
            ListenerLimits::default(),
        ));
        let ops = Arc::new(OperationsNetconf::new_items(Arc::clone(&context)));
        let (folder, path) = write_host_key();
        let mut config = ConfigSsh::new_value(
            ([127, 0, 0, 1], 0).into(),
            vec![HostKey {
                algorithm: "ssh-ed25519".to_owned(),
                path,
            }],
        );
        config.algorithms = SshAlgorithms::by_default()
            .restrict(None, None, Some(&["ssh-ed25519".to_owned()]), None)
            .unwrap_or_else(|e| panic!("algorithms: {e:?}"));
        let processing: Arc<dyn RpcProcessing> = ops as Arc<dyn RpcProcessing>;
        let server = start_ssh_server(
            &config,
            Arc::new(TestAuthenticator),
            Subsystem::Netconf(processing),
            Arc::clone(&context.sessions),
            &context.limits,
        )
        .await
        .unwrap_or_else(|e| panic!("SSH server start: {e:?}"));
        SshBench { server, folder }
    }

    async fn connect(&self, user: &str) -> SessionNetconf {
        ClientNetconf::connect(ConnectionParameters {
            host: "127.0.0.1".to_owned(),
            port: self.server.local_address().port(),
            user: user.to_owned(),
            secret: Secret::Password(PASSWORD.to_owned()),
            host_key: HostKeyPolicy::AcceptEverything,
            timeout: Duration::from_secs(10),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        })
        .await
        .unwrap_or_else(|e| panic!("NETCONF connection of {user}: {e:?}"))
    }

    async fn stop(self) {
        self.server.stop().await;
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// Sends `content` as an RPC and returns the raw reply.
async fn rpc(s: &mut SessionNetconf, content: &str) -> String {
    s.rpc(content)
        .await
        .unwrap_or_else(|e| panic!("NETCONF exchange: {e:?}"))
        .raw
}

// ---------------------------------------------------------------------------------- reading XML replies

fn decode_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The inner text of every element whose local name is `local` (prefix and attributes ignored), in
/// document order. A self-closing element gives an empty text.
fn inner_all(xml: &str, local: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(offset) = xml.get(from..).and_then(|rest| rest.find('<')) {
        let start = from + offset + 1;
        let Some(rest) = xml.get(start..) else { break };
        let token_len = rest
            .find(|c: char| c == '>' || c == '/' || c.is_whitespace())
            .unwrap_or(rest.len());
        let token = rest.get(..token_len).unwrap_or("");
        from = start;
        let matches =
            !token.starts_with('/') && (token == local || token.ends_with(&format!(":{local}")));
        if !matches {
            continue;
        }
        let Some(tag_end) = rest.find('>') else { break };
        if rest.get(..tag_end).is_some_and(|t| t.ends_with('/')) {
            found.push(String::new());
            continue;
        }
        let body_start = start + tag_end + 1;
        let closing = format!("</{token}>");
        let Some(body) = xml.get(body_start..) else {
            break;
        };
        let Some(end) = body.find(&closing) else {
            break;
        };
        found.push(decode_entities(body.get(..end).unwrap_or("")));
    }
    found
}

fn first(xml: &str, local: &str) -> Option<String> {
    inner_all(xml, local).into_iter().next()
}

fn error_tags(raw: &str) -> Vec<String> {
    inner_all(raw, "error-tag")
}

// ---------------------------------------------------------------------------------- tests

/// `(identifier, version, format, namespace)` of each `<schema>` of a reply, in document order.
fn entries(raw: &str) -> Vec<(String, String, String, String)> {
    inner_all(raw, "schema")
        .into_iter()
        .map(|s| {
            (
                first(&s, "identifier").unwrap_or_default(),
                first(&s, "version").unwrap_or_default(),
                first(&s, "format").unwrap_or_default(),
                first(&s, "namespace").unwrap_or_default(),
            )
        })
        .collect()
}

fn get_state(inner: &str) -> String {
    format!(
        "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MONITORING}\">{inner}</netconf-state></filter></get>"
    )
}

// exigence: NSO-DEVICE-SCHEMAS-03
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nsl_netconf_state_schemas_lists_import_only_modules() {
    let ssh = SshBench::start().await;
    let mut a = ssh.connect(&random_name("alice")).await;
    // Guard: the fixture makes the types module import-only.
    let types = schema()
        .module("example-rfs-types")
        .unwrap_or_else(|| panic!("example-rfs-types must be in the schema"));
    assert!(
        !types.implemented,
        "fixture: the types module is import-only"
    );
    let raw = rpc(&mut a, &get_state("<schemas/>")).await;
    assert!(error_tags(&raw).is_empty(), "get refused: {raw}");
    let listed = entries(&raw);
    let types_entry = listed
        .iter()
        .find(|e| e.0 == "example-rfs-types")
        .unwrap_or_else(|| panic!("import-only module missing from the list: {listed:?}"));
    assert_eq!(
        types_entry,
        &(
            "example-rfs-types".to_owned(),
            "2025-06-01".to_owned(),
            "yang".to_owned(),
            "urn:example:rfs-types".to_owned()
        ),
        "identifier, version, format and namespace of the import-only module"
    );
    // The implemented modules are still there.
    for (name, version) in [
        ("example-rfs-vlan", "2025-06-01"),
        ("example-rfs-extra", "2025-07-01"),
    ] {
        assert!(
            listed.iter().any(|e| e.0 == name && e.1 == version),
            "{name}@{version} missing: {listed:?}"
        );
    }
    ssh.stop().await;
}

// exigence: NSO-DEVICE-SCHEMAS-08
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nsl_each_module_revision_is_listed_once() {
    let ssh = SshBench::start().await;
    let mut a = ssh.connect(&random_name("alice")).await;
    let raw = rpc(&mut a, &get_state("<schemas/>")).await;
    assert!(error_tags(&raw).is_empty(), "get refused: {raw}");
    let listed = entries(&raw);
    // Every module of the schema is listed, implemented or not (the types module is a witness).
    for m in schema().modules() {
        let version = m.revision.clone().unwrap_or_default();
        let count = listed
            .iter()
            .filter(|e| e.0 == m.name && e.1 == version)
            .count();
        assert_eq!(
            count, 1,
            "{}@{version} must appear exactly once: {listed:?}",
            m.name
        );
    }
    // No (identifier, version) pair appears twice, whatever the module.
    let pairs: Vec<(&str, &str)> = listed
        .iter()
        .map(|e| (e.0.as_str(), e.1.as_str()))
        .collect();
    let unique: BTreeSet<&(&str, &str)> = pairs.iter().collect();
    assert_eq!(unique.len(), pairs.len(), "duplicate entry: {pairs:?}");
    // The order is stable: same request, same sequence; and the whole `/netconf-state` agrees.
    let again = entries(&rpc(&mut a, &get_state("<schemas/>")).await);
    assert_eq!(again, listed, "the order must not change between two calls");
    let whole = entries(&rpc(&mut a, &get_state("")).await);
    assert_eq!(
        whole, listed,
        "`get` of the whole /netconf-state lists the same entries in the same order"
    );
    ssh.stop().await;
}
