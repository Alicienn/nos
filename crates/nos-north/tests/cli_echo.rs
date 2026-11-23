//! Locked tests of the echo and of the key editing of the interactive CLI.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_data::codec_json::OperationTree;
use nos_data::tree::DataTree;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::session::{SessionBytes, TerminalParameters};
use nos_north::tls::{
    Authenticator, Core, Datastore, FutureCore, Identity, InfoSession, Listener, ListenerLimits,
    ListenersContext, Method, NorthCommitOptions, NorthConfirmationState, NorthPlan,
    NorthboundCommitResult, NorthboundLock, NorthboundModification, NorthboundTarget, ReadVersion,
};
use nos_store::engine::DeviceId;
use nos_store::history_log::CommitSummary;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const MODEL: &str = r#"
module echo-test {
  yang-version 1.1;
  namespace "urn:nos:test:echo";
  prefix et;
  container test;
}
"#;

fn schema() -> Arc<YangContext> {
    static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let context = ContextBuilder::new()
                .add_module_text(MODEL, FormatSource::Yang)
                .and_then(ContextBuilder::compile);
            match context {
                Ok(context) => Arc::new(context),
                Err(error) => panic!("test YANG model invalid: {error}"),
            }
        })
        .clone()
}

struct TestCore;

impl Core for TestCore {
    fn schema_server(&self) -> Arc<YangContext> {
        schema()
    }

    fn schema_device(&self, _: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
        Box::pin(std::future::ready(Ok(schema())))
    }

    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    fn packages_state(&self) -> FutureCore<'_, Vec<nos_north::commands::PackageSummary>> {
        Box::pin(std::future::ready(Ok(vec![
            nos_north::commands::PackageSummary {
                name: "alpha".to_owned(),
                version: "1.2".to_owned(),
                active: true,
                error: None,
                warnings: Vec::new(),
                components: vec![nos_north::commands::ComponentSummary {
                    name: "svc".to_owned(),
                    kind: "service".to_owned(),
                    class_name: None,
                    status: "active".to_owned(),
                }],
            },
            nos_north::commands::PackageSummary {
                name: "broken".to_owned(),
                version: "0.0".to_owned(),
                active: false,
                error: Some("invalid descriptor".to_owned()),
                warnings: Vec::new(),
                components: Vec::new(),
            },
        ])))
    }

    fn package_detail(&self, name: &str) -> FutureCore<'_, Option<String>> {
        let name = name.to_owned();
        Box::pin(async move {
            if name == "slow" {
                tokio::time::sleep(Duration::from_millis(2_100)).await;
            }
            Ok(match name.as_str() {
                "alpha" => Some("Package: alpha\nVersion: 1.2\nComponent: svc (service)\nTemplate: svc/main\nPython VM: -".to_owned()),
                "broken" => Some("Package: broken\nVersion: 0.0\nOper-status: error\nError: invalid descriptor".to_owned()),
                _ => None,
            })
        })
    }

    fn read_config(
        &self,
        _: &Identity,
        _: Datastore,
        _: &NorthboundTarget,
        _: ReadVersion,
    ) -> FutureCore<'_, Option<DataTree>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn read_state(&self, _: &Identity, _: &NorthboundTarget) -> FutureCore<'_, Option<DataTree>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn prepare_plan(
        &self,
        _: &Identity,
        _: Vec<NorthboundModification>,
    ) -> FutureCore<'_, NorthPlan> {
        Box::pin(std::future::ready(Err(NorthError::Usage {
            message: "out of scope for this test".to_owned(),
        })))
    }

    fn prepare_candidate_plan(&self, _: &Identity) -> FutureCore<'_, NorthPlan> {
        Box::pin(std::future::ready(Err(NorthError::Usage {
            message: "out of scope for this test".to_owned(),
        })))
    }

    fn apply_plan(
        &self,
        _: &Identity,
        _: &NorthPlan,
        _: &NorthCommitOptions,
    ) -> FutureCore<'_, NorthboundCommitResult> {
        Box::pin(std::future::ready(Err(NorthError::Usage {
            message: "out of scope for this test".to_owned(),
        })))
    }

    fn modify_candidate(&self, _: &Identity, _: Vec<NorthboundModification>) -> FutureCore<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn validate(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn cancel_candidate(&self, _: &Identity) -> FutureCore<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn set_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn release_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn session_terminated(&self, _: u32) -> FutureCore<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn holding_lock(&self, _: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn confirm(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn cancel_confirmation(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn execute_operation(
        &self,
        _: &Identity,
        _: Option<&DeviceId>,
        _: OperationTree,
    ) -> FutureCore<'_, Option<OperationTree>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn source_module(&self, _: &str, _: Option<&str>) -> FutureCore<'_, String> {
        Box::pin(std::future::ready(Ok(String::new())))
    }

    fn history_log(&self, _: &Identity, _: usize) -> FutureCore<'_, Vec<CommitSummary>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }
}

struct AuthTest;

impl Authenticator for AuthTest {
    fn verify_password(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Usage {
            message: "authentication unused".to_owned(),
        })
    }

    fn verify_public_key(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Usage {
            message: "authentication unused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _: &[u8],
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Usage {
            message: "authentication unused".to_owned(),
        })
    }
}

fn session() -> SessionCli {
    let context = Arc::new(ListenersContext::new(
        Arc::new(TestCore),
        Arc::new(AuthTest),
        ListenerLimits::default(),
    ));
    let identity = Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Cli,
    )
    .with_session(1);
    let info = InfoSession {
        id: 1,
        identity,
        opened_at: nos_store::engine::Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    SessionCli::new_value(context, info, TerminalParameters::by_default())
}

async fn receive(session: &mut SessionCli, bytes: &[u8]) -> String {
    let output =
        match tokio::time::timeout(Duration::from_secs(2), session.receive_bytes(bytes)).await {
            Ok(output) => output,
            Err(_) => panic!("recevoir_octets must end within the test timeout"),
        };
    match String::from_utf8(output.bytes) {
        Ok(text) => text,
        Err(error) => panic!("the CLI output must be UTF-8: {error}"),
    }
}

#[tokio::test]
async fn echo_printable_characters() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let output = receive(&mut session, b"sh").await;
    assert!(
        output.contains("sh"),
        "the input must be echoed back: {output:?}"
    );
}

#[tokio::test]
async fn show_packages_lists_loaded_and_failed_packages() {
    let mut session = session();
    let output = receive(&mut session, b"show packages\r").await;
    assert!(
        output.contains("NAME  VERSION  OPER-STATUS  COMPONENTS"),
        "table header missing: {output:?}"
    );
    assert!(
        output.contains("alpha  1.2  up  svc"),
        "active package missing: {output:?}"
    );
    assert!(
        output.contains("broken  0.0  error"),
        "failed package missing: {output:?}"
    );
    assert!(
        output.contains("invalid descriptor"),
        "package failure cause missing: {output:?}"
    );
}

#[tokio::test]
async fn show_packages_package_displays_detail_in_configuration_mode() {
    let mut session = session();
    let _ = receive(&mut session, b"configure\r").await;
    let list = receive(&mut session, b"do show packages\r").await;
    assert!(
        list.contains("alpha  1.2  up  svc"),
        "configuration-mode package list missing: {list:?}"
    );
    let output = receive(&mut session, b"do show packages package alpha\r").await;
    assert!(
        output.contains("Package: alpha"),
        "package detail missing: {output:?}"
    );
    assert!(
        output.contains("Template: svc/main"),
        "template missing: {output:?}"
    );
    let output = receive(&mut session, b"do show packages package broken\r").await;
    assert!(
        output.contains("invalid descriptor"),
        "failed package detail missing its cause: {output:?}"
    );
}

#[tokio::test]
async fn package_and_package_names_are_completable() {
    let mut session = session();
    let output = receive(&mut session, b"show pa\t").await;
    assert!(
        output.contains("show packages"),
        "Tab should complete the command: {output:?}"
    );
    let output = receive(&mut session, b"\x15show packages package al\t").await;
    assert!(
        output.contains("alpha"),
        "Tab should complete a package name: {output:?}"
    );
    let output = receive(&mut session, b"\x15show ?").await;
    assert!(
        output.contains("packages"),
        "help should propose packages: {output:?}"
    );
    let output = receive(&mut session, b"\x15show packages package ?").await;
    assert!(
        output.contains("alpha"),
        "help should propose package names: {output:?}"
    );
}

#[tokio::test]
async fn enter_is_sent_before_a_slow_command_finishes() {
    let session = session();
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    let receiving = tokio::spawn(async move {
        let mut session = session;
        session
            .receive_incremental(b"show packages package slow\r", sender)
            .await
    });
    let first = tokio::time::timeout(Duration::from_millis(100), receiver.recv())
        .await
        .expect("Enter output should arrive while the command is still running")
        .expect("the CLI must emit output for Enter");
    let first = String::from_utf8(first).expect("output should be UTF-8");
    assert!(
        first.ends_with("\r\n"),
        "Enter return must be sent first: {first:?}"
    );
    let result = receiving.await.expect("CLI receive task should finish");
    assert!(
        String::from_utf8(result.bytes)
            .expect("final output should be UTF-8")
            .contains("No package named slow")
    );
}

#[tokio::test]
async fn echo_rollback() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let _ = receive(&mut session, b"shx").await;
    let output = receive(&mut session, &[0x7f]).await;
    assert!(
        output.contains("sh"),
        "the corrected line must be echoed back: {output:?}"
    );
    assert!(
        !output.contains('x'),
        "the erased character must no longer be visible: {output:?}"
    );
}

#[tokio::test]
async fn echo_question_mark_redisplays_line() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let output = receive(&mut session, b"sho?").await;
    let line_start = output
        .rfind("nos# ")
        .expect("the prompt must follow the help");
    assert!(
        output[line_start..].contains("sho"),
        "the prompt must be followed by the kept line: {output:?}"
    );
}

#[tokio::test]
async fn echo_tab_completion_and_displayed() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let output = receive(&mut session, b"conf\t").await;
    assert!(
        output.contains("configure"),
        "completion must be visible: {output:?}"
    );
}

#[tokio::test]
async fn echo_utf8() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let output = receive(&mut session, "é".as_bytes()).await;
    assert!(
        output.contains('é'),
        "the UTF-8 character must be echoed back: {output:?}"
    );
}

#[tokio::test]
async fn echo_never_shows_password() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let secret = "hunter2-must-not-leak";
    let output = receive(&mut session, format!("set password {secret}").as_bytes()).await;
    assert!(
        !output.contains(secret),
        "a line containing a secret must not be echoed back: {output:?}"
    );
    assert!(
        !output.is_empty(),
        "the masked input must produce a terminal return without revealing the secret"
    );
}
