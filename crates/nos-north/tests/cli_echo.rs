//! Locked tests of the echo and of the key editing of the interactive CLI.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_data::codec_json::OperationTree;
use nos_data::tree::DataTree;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::session::TerminalParameters;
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
                Err(error) => panic!("modèle YANG de test invalide : {error}"),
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
            message: "hors portée de ce test".to_owned(),
        })))
    }

    fn prepare_candidate_plan(&self, _: &Identity) -> FutureCore<'_, NorthPlan> {
        Box::pin(std::future::ready(Err(NorthError::Usage {
            message: "hors portée de ce test".to_owned(),
        })))
    }

    fn apply_plan(
        &self,
        _: &Identity,
        _: &NorthPlan,
        _: &NorthCommitOptions,
    ) -> FutureCore<'_, NorthboundCommitResult> {
        Box::pin(std::future::ready(Err(NorthError::Usage {
            message: "hors portée de ce test".to_owned(),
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
            message: "authentification inutilisée".to_owned(),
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
            message: "authentification inutilisée".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _: &[u8],
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Usage {
            message: "authentification inutilisée".to_owned(),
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
            Err(_) => panic!("recevoir_octets doit terminer dans le délai du test"),
        };
    match String::from_utf8(output.bytes) {
        Ok(text) => text,
        Err(error) => panic!("la sortie de la CLI doit être en UTF-8 : {error}"),
    }
}

#[tokio::test]
async fn echo_printable_characters() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let output = receive(&mut session, b"sh").await;
    assert!(
        output.contains("sh"),
        "la saisie doit être réaffichée : {output:?}"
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
        "la ligne corrigée doit être réaffichée : {output:?}"
    );
    assert!(
        !output.contains('x'),
        "le caractère effacé ne doit plus être visible : {output:?}"
    );
}

#[tokio::test]
async fn echo_question_mark_redisplays_line() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let output = receive(&mut session, b"sho?").await;
    let line_start = output.rfind("nos# ").expect("l'invite doit suivre l'aide");
    assert!(
        output[line_start..].contains("sho"),
        "l'invite doit être suivie de la ligne conservée : {output:?}"
    );
}

#[tokio::test]
async fn echo_tab_completion_and_displayed() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let output = receive(&mut session, b"conf\t").await;
    assert!(
        output.contains("configure"),
        "la complétion doit être visible : {output:?}"
    );
}

#[tokio::test]
async fn echo_utf8() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let output = receive(&mut session, "é".as_bytes()).await;
    assert!(
        output.contains('é'),
        "le caractère UTF-8 doit être réaffiché : {output:?}"
    );
}

#[tokio::test]
async fn echo_never_shows_password() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let secret = "hunter2-ne-doit-pas-sortir";
    let output = receive(&mut session, format!("set password {secret}").as_bytes()).await;
    assert!(
        !output.contains(secret),
        "une ligne contenant un secret ne doit pas être réaffichée : {output:?}"
    );
    assert!(
        !output.is_empty(),
        "la saisie masquée doit produire un retour terminal sans révéler le secret"
    );
}
