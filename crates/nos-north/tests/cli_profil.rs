//! Tests d'acceptation verrouillés (WP834T) : commande CLI `devices device <name> generate-profile <name-profile>`.
//!
//! Écrits contre `SessionCli` et la façade `Core` (`generer_profil` et `OptionsProfilNord` de
//! `nos_north::tls`), avec une doublure locale recopiée de `cli_equipements.rs`.
//! Tous les tests doivent compiler et échouer tant que WP834 n'est pas implémenté.

use std::collections::BTreeSet;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use nos_data::tree::DataTree;
use nos_data::codec_json::OperationTree;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
use nos_north::netconf_server::session::TerminalParameters;
use nos_north::tls::{
    AccessAction, Authenticator, NorthboundTarget, Core, ListenersContext, Datastore,
    NorthConfirmationState, FutureCore, Identity, InfoSession, ListenerLimits, Method,
    NorthboundModification, NorthCommitOptions, OptionsProfilNord, NorthPlan, Listener, NorthboundCommitResult,
    DeviceResult, NorthboundLock, ReadVersion,
};
use nos_store::history_log::CommitSummary;
use nos_store::engine::{Timestamp, DeviceId};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

// ---------------------------------------------------------------------------------- YANG model

const YANG: &str = r#"
module ex-eq {
  yang-version 1.1;
  namespace "urn:nos:test:ex-eq";
  prefix exq;
  container ex {
    container top {
      leaf name { type string; }
    }
  }
}
"#;

fn schema() -> Arc<YangContext> {
    static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let context = ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile);
            match context {
                Ok(c) => Arc::new(c),
                Err(e) => panic!("invalid example YANG model: {e}"),
            }
        })
        .clone()
}

fn device_id(name: &str) -> DeviceId {
    match DeviceId::new(name) {
        Ok(i) => i,
        Err(e) => panic!("invalid test device id {name}: {e}"),
    }
}

// ---------------------------------------------------------------------------------- mock core

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfileCall {
    user: String,
    gate: Listener,
    session: Option<u32>,
    device: DeviceId,
    options: OptionsProfilNord,
}

struct MockCore {
    calls: Mutex<Vec<ProfileCall>>,
    devices: Mutex<BTreeSet<String>>,
    denied: Mutex<Vec<(String, AccessAction)>>,
    reply_text: Mutex<Option<String>>,
    error_message: Mutex<Option<String>>,
}

fn protocol_error(tag: ErrorLabel, message: &str) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label: tag,
        path: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn unimplemented_op<T: Send + 'static>() -> FutureCore<'static, T> {
    Box::pin(async {
        Err(protocol_error(
            ErrorLabel::OperationNotSupported,
            "mock: operation unused in cli_profil tests",
        ))
    })
}

impl MockCore {
    fn new() -> Arc<MockCore> {
        Arc::new(MockCore {
            calls: Mutex::new(Vec::new()),
            devices: Mutex::new(BTreeSet::new()),
            denied: Mutex::new(Vec::new()),
            reply_text: Mutex::new(None),
            error_message: Mutex::new(None),
        })
    }

    fn calls(&self) -> Vec<ProfileCall> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn add_device(&self, name: &str) {
        self.devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned());
    }

    fn deny(&self, user: &str, action: AccessAction) {
        self.denied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((user.to_owned(), action));
    }

    fn set_reply(&self, text: &str) {
        *self
            .reply_text
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(text.to_owned());
    }

    fn fail_with(&self, message: &str) {
        *self
            .error_message
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(message.to_owned());
    }
}

impl Core for MockCore {
    fn schema_server(&self) -> Arc<YangContext> {
        schema()
    }

    fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
        unimplemented_op()
    }

    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
        let names: Vec<String> = self
            .devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        Box::pin(async move { Ok(names.iter().map(|n| device_id(n)).collect()) })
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
        unimplemented_op()
    }

    fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
        unimplemented_op()
    }

    fn apply_plan(
        &self,
        _identity: &Identity,
        _plan: &NorthPlan,
        _options: &NorthCommitOptions,
    ) -> FutureCore<'_, NorthboundCommitResult> {
        unimplemented_op()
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
        unimplemented_op()
    }

    fn release_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        unimplemented_op()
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
        unimplemented_op()
    }

    fn cancel_confirmation(
        &self,
        _identity: &Identity,
        _persist_id: Option<&str>,
    ) -> FutureCore<'_, ()> {
        unimplemented_op()
    }

    fn execute_operation(
        &self,
        _identity: &Identity,
        _device: Option<&DeviceId>,
        _entry: OperationTree,
    ) -> FutureCore<'_, Option<OperationTree>> {
        unimplemented_op()
    }

    fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
        unimplemented_op()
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
        identity: &Identity,
        action: AccessAction,
        _target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        let is_denied = self
            .denied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(u, a)| *u == identity.name && *a == action);
        if is_denied {
            Err(protocol_error(
                ErrorLabel::AccessDenied,
                "accès refusé",
            ))
        } else {
            Ok(())
        }
    }

    fn generer_profil(
        &self,
        identity: &Identity,
        device: &DeviceId,
        options: &OptionsProfilNord,
    ) -> FutureCore<'_, DeviceResult> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ProfileCall {
                user: identity.name.clone(),
                gate: identity.listener,
                session: identity.session,
                device: device.clone(),
                options: options.clone(),
            });
        let err = self
            .error_message
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let reply = self
            .reply_text
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let profile_name = options.name.clone();
        Box::pin(async move {
            if let Some(msg) = err {
                Err(protocol_error(ErrorLabel::OperationFailed, &msg))
            } else {
                let text = reply.unwrap_or_else(|| {
                    format!("profil proposé : profils/{profile_name}/profil.yaml\n")
                });
                Ok(DeviceResult {
                    text,
                    succeeded: true,
                })
            }
        })
    }
}

// ---------------------------------------------------------------------------------- session bench

struct RejectAllAuth;

impl Authenticator for RejectAllAuth {
    fn verify_password(
        &self,
        _name: &str,
        _password: &str,
        _address: std::net::IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refusée".to_owned(),
        })
    }

    fn verify_public_key(
        &self,
        _name: &str,
        _openssh_key: &str,
        _address: std::net::IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refusée".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _der: &[u8],
        _address: std::net::IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refusée".to_owned(),
        })
    }
}

static NEXT_SESSION: AtomicU32 = AtomicU32::new(700);

struct Bench {
    core: Arc<MockCore>,
    ctx: Arc<ListenersContext>,
}

impl Bench {
    fn new() -> Bench {
        let core = MockCore::new();
        let ctx = Arc::new(ListenersContext::new(
            core.clone(),
            Arc::new(RejectAllAuth),
            ListenerLimits::default(),
        ));
        Bench { core, ctx }
    }

    fn operational(&self, user: &str) -> Terminal {
        let number = NEXT_SESSION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let info = InfoSession {
            id: number,
            identity: Identity::new_value(
                user,
                Method::Password,
                std::net::IpAddr::from([127, 0, 0, 1]),
                Listener::Cli,
            )
            .with_session(number),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let mut session =
            SessionCli::new_value(self.ctx.clone(), info, TerminalParameters::by_default());
        let _ = session.opening_bytes();
        Terminal {
            session,
            session_id: number,
        }
    }

    async fn configuration(&self, user: &str) -> Terminal {
        let mut term = self.operational(user);
        term.line("configure").await;
        term
    }
}

struct Terminal {
    session: SessionCli,
    session_id: u32,
}

fn clean_ansi(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                while let Some(&d) = it.peek() {
                    it.next();
                    if d.is_ascii_alphabetic() || d == '~' {
                        break;
                    }
                }
            } else {
                it.next();
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn command_body(output: &str) -> String {
    let after = match output.find('\n') {
        Some(i) => &output[i + 1..],
        None => "",
    };
    match after.rfind('\n') {
        Some(i) => after[..=i].to_owned(),
        None => String::new(),
    }
}

impl Terminal {
    async fn line(&mut self, text: &str) -> String {
        let out = self
            .session
            .receive_bytes(format!("{text}\r").as_bytes())
            .await;
        clean_ansi(&out.bytes)
    }

    async fn command(&mut self, text: &str) -> String {
        let s = self.line(text).await;
        command_body(&s)
    }

    async fn bytes(&mut self, input: &[u8]) -> String {
        let out = self.session.receive_bytes(input).await;
        clean_ansi(&out.bytes)
    }
}

// ---------------------------------------------------------------------------------- tests

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_generate_profile_appelle_le_coeur_avec_le_nom_du_profil() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    let mut term = bench.operational("alice");
    let out = term
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    let calls = bench.core.calls();
    assert_eq!(
        calls,
        vec![ProfileCall {
            user: "alice".to_owned(),
            gate: Listener::Cli,
            session: Some(term.session_id),
            device: device_id("sros1"),
            options: OptionsProfilNord {
                name: "mon-profil".to_owned(),
                brand: None,
                model: None,
                family: None,
                overwrite: false,
            },
        }]
    );
    assert!(out.contains("mon-profil"), "output: {out:?}");
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_la_sortie_du_coeur_est_rendue_avec_retours_de_ligne_de_terminal() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    bench.core.set_reply(
        "profil proposé : profils/mon-profil/profil.yaml\navertissement : filtres à compléter\n",
    );
    let mut term = bench.operational("alice");
    let raw = term
        .session
        .receive_bytes(b"devices device sros1 generate-profile mon-profil\r")
        .await
        .bytes;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        text.contains(
            "profil proposé : profils/mon-profil/profil.yaml\r\navertissement : filtres à compléter\r\n"
        ),
        "each line must end with CR LF: {text:?}"
    );
    assert!(
        !text.contains("profil.yaml\navertissement"),
        "bare LF must not appear: {text:?}"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_nom_de_profil_manquant_donne_une_erreur_d_usage_sans_appel() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    let mut term = bench.operational("alice");
    for bad in [
        "devices device sros1 generate-profile",
        "devices device sros1 generate-profile un deux",
    ] {
        let out = term.command(bad).await;
        assert!(
            out.contains("Erreur") && out.contains("usage :"),
            "expected usage error for {bad:?}, got: {out:?}"
        );
    }
    assert!(bench.core.calls().is_empty(), "no call to core expected");
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn cprof_nom_de_profil_invalide_est_refuse_sans_appel() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    let mut term = bench.operational("alice");
    for invalid in ["../x", "Majuscule"] {
        let cmd = format!("devices device sros1 generate-profile {invalid}");
        let out = term.command(&cmd).await;
        assert!(
            out.contains("Erreur") && out.to_lowercase().contains("profil"),
            "expected invalid profile name error for {invalid:?}, got: {out:?}"
        );
    }
    assert!(bench.core.calls().is_empty(), "no call to core expected");
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_droit_d_ecriture_refuse_aucun_appel_au_coeur() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    bench.core.deny("stagiaire", AccessAction::Write);
    let mut intern = bench.operational("stagiaire");
    let refused = intern
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    assert!(
        refused.contains("Erreur : accès refusé"),
        "expected access denied message: {refused:?}"
    );
    assert!(bench.core.calls().is_empty(), "no call when denied");

    let mut alice = bench.operational("alice");
    let ok = alice
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    assert!(
        ok.contains("mon-profil"),
        "authorized user succeeds: {ok:?}"
    );
    assert_eq!(bench.core.calls().len(), 1);
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_erreur_du_coeur_affichee_avec_le_prefixe_erreur() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    bench.core.fail_with("le profil existe déjà");
    let mut term = bench.operational("alice");
    let out = term
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    assert_eq!(bench.core.calls().len(), 1);
    assert!(
        out.contains("Erreur : ") && out.contains("le profil existe déjà"),
        "expected 'Erreur : <message>', got: {out:?}"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_disponible_en_operationnel_et_en_configuration() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    let mut op = bench.operational("alice");
    let mut cfg = bench.configuration("alice").await;
    let out_op = op
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    let out_cfg = cfg
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    assert_eq!(out_op, out_cfg);
    assert!(out_op.contains("mon-profil"), "output: {out_op:?}");
    assert_eq!(bench.core.calls().len(), 2);
}

// exigence: NSO-CLI-COMPLETION-01
#[tokio::test]
async fn cprof_l_aide_propose_generate_profile() {
    let bench = Bench::new();
    bench.core.add_device("sros1");

    let mut op = bench.operational("alice");
    let _ = op.bytes(b"devices device sros1 ").await;
    let help_op = op.bytes(b"?").await;
    assert!(
        help_op.contains("generate-profile"),
        "operational help must propose generate-profile: {help_op:?}"
    );

    let mut cfg = bench.configuration("alice").await;
    let _ = cfg.bytes(b"devices device sros1 ").await;
    let help_cfg = cfg.bytes(b"?").await;
    assert!(
        help_cfg.contains("generate-profile"),
        "configuration help must propose generate-profile: {help_cfg:?}"
    );
}
