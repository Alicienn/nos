//! Tests d'acceptation verrouillés (WP829T) : gérer les équipements depuis la CLI interactive pendant
//! que le serveur tourne (ajouter, `ssh fetch-host-keys`, `sync-from`, `check-sync`, `compare-config`).
//!
//! Écrits contre la façade `Core` (méthode `manage_device`, types `DeviceRequest`,
//! `NorthDeviceRecord`, `DeviceResult` de `nos_north::tls`) et contre `SessionCli`. Le cœur est une
//! **doublure** écrite dans ce fichier : elle note chaque appel (identité, porte, demande), garde la liste
//! des équipements connus, refuse les droits à la demande et simule un suiveur de grappe.
//!
//! Chaque test contient au moins une attente qui échoue tant que WP829 n'est pas fait (un appel au cœur
//! après `commit`, ou une action qui doit atteindre le cœur) : `rouge.sh` exige que tous les tests soient
//! rouges.
//!
//! Aucun secret n'est employé : les identifiants sont des **noms** de variables d'environnement.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_json::OperationTree;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
use nos_north::netconf_server::session::TerminalParameters;
use nos_north::tls::{
    AccessAction, Authenticator, NorthboundTarget, Core, ListenersContext, Datastore, DeviceRequest,
    NorthConfirmationState, NorthDeviceRecord, FutureCore, Identity, InfoSession, ListenerLimits,
    Method, NorthboundModification, NorthCommitOptions, NorthPlan, Listener, NorthboundCommitResult,
    DeviceResult, NorthboundLock, ReadVersion,
};
use nos_store::history_log::CommitSummary;
use nos_store::engine::{Timestamp, DeviceId};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

// ---------------------------------------------------------------------------------- modèle YANG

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
                Err(e) => panic!("modèle d'exemple invalide : {e}"),
            }
        })
        .clone()
}

fn config_device() -> DataTree {
    let mut tree = DataTree::new(schema());
    let path = match DataPath::parse("/ex-eq:ex/top/name") {
        Ok(c) => c,
        Err(e) => panic!("chemin de test invalide : {e}"),
    };
    if let Err(e) = tree.define_text(&path, "ROUTEUR-SIM") {
        panic!("préparation impossible : {e}");
    }
    tree
}

fn id(name: &str) -> DeviceId {
    match DeviceId::new(name) {
        Ok(i) => i,
        Err(e) => panic!("identifiant de test invalide {name} : {e}"),
    }
}

// ---------------------------------------------------------------------------------- doublure du cœur

const TEST_FINGERPRINT: &str = "SHA256:EMPREINTE-DE-TEST-0123456789ABCDEFGHIJKLMNOP";
const LEADER_ADDRESS: &str = "10.77.0.2:4571";

/// Un appel reçu par `manage_device`.
#[derive(Debug, Clone)]
struct Call {
    name: String,
    listener: Listener,
    session: Option<u32>,
    request: DeviceRequest,
}

struct DeviceCore {
    calls: Mutex<Vec<Call>>,
    existing_nodes: Mutex<BTreeSet<String>>,
    synchronized: Mutex<BTreeSet<String>>,
    /// Droits refusés pour cette action et cet utilisateur (nom, action).
    denial: Mutex<Vec<(String, AccessAction)>>,
    follower: Mutex<bool>,
    candidate_calls: AtomicU32,
}

fn protocol_error(
    label: ErrorLabel,
    message: &str,
    app_tag: Option<&str>,
) -> NorthError {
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
            "doublure : opération non utilisée par ces tests",
            None,
        ))
    })
}

impl DeviceCore {
    fn new() -> Arc<DeviceCore> {
        Arc::new(DeviceCore {
            calls: Mutex::new(Vec::new()),
            existing_nodes: Mutex::new(BTreeSet::new()),
            synchronized: Mutex::new(BTreeSet::new()),
            denial: Mutex::new(Vec::new()),
            follower: Mutex::new(false),
            candidate_calls: AtomicU32::new(0),
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn requests(&self) -> Vec<DeviceRequest> {
        self.calls().into_iter().map(|a| a.request).collect()
    }

    fn know(&self, name: &str) {
        self.existing_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned());
    }

    fn refuse(&self, name: &str, action: AccessAction) {
        self.denial
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((name.to_owned(), action));
    }

    fn become_follower(&self) {
        *self.follower.lock().unwrap_or_else(PoisonError::into_inner) = true;
    }
}

impl Core for DeviceCore {
    fn schema_server(&self) -> Arc<YangContext> {
        schema()
    }

    fn schema_device(&self, id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
        let known = self
            .synchronized
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id.as_str());
        Box::pin(async move {
            if known {
                Ok(schema())
            } else {
                Err(protocol_error(
                    ErrorLabel::DataMissing,
                    "modèles de l'équipement absents : lancer sync-from",
                    None,
                ))
            }
        })
    }

    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
        let names: Vec<String> = self
            .existing_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        Box::pin(async move { Ok(names.iter().map(|n| id(n)).collect()) })
    }

    fn read_config(
        &self,
        _identity: &Identity,
        _datastore: Datastore,
        target: &NorthboundTarget,
        _version: ReadVersion,
    ) -> FutureCore<'_, Option<DataTree>> {
        let outcome = match target {
            NorthboundTarget::Device { id, .. }
                if self
                    .synchronized
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(id.as_str()) =>
            {
                Ok(Some(config_device()))
            }
            _ => Ok(None),
        };
        Box::pin(async move { outcome })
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
        self.candidate_calls.fetch_add(1, Ordering::SeqCst);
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
        identity: &Identity,
        action: AccessAction,
        _target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        let refused = self
            .denial
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(name, a)| *name == identity.name && *a == action);
        if refused {
            Err(protocol_error(
                ErrorLabel::AccessDenied,
                "accès refusé",
                None,
            ))
        } else {
            Ok(())
        }
    }

    fn manage_device(
        &self,
        identity: &Identity,
        request: DeviceRequest,
    ) -> FutureCore<'_, DeviceResult> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Call {
                name: identity.name.clone(),
                listener: identity.listener,
                session: identity.session,
                request: request.clone(),
            });
        let follower = *self.follower.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = if follower {
            Err(protocol_error(
                ErrorLabel::OperationFailed,
                &format!("opération impossible, ressource indisponible; meneur : {LEADER_ADDRESS}"),
                Some("pas-meneur"),
            ))
        } else {
            self.process(request)
        };
        Box::pin(async move { outcome })
    }
}

impl DeviceCore {
    fn process(&self, request: DeviceRequest) -> Result<DeviceResult, NorthError> {
        let mut existing_nodes = self
            .existing_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ok = |text: String| {
            Ok(DeviceResult {
                text,
                succeeded: true,
            })
        };
        match request {
            DeviceRequest::Declare(record) => {
                let name = record.id.as_str().to_owned();
                let new = !existing_nodes.contains(&name);
                if new
                    && (record.address.is_none()
                        || record.profile.is_none()
                        || record.identifiers.is_none())
                {
                    return Err(protocol_error(
                        ErrorLabel::MissingElement,
                        &format!("{name} : adresse, profil et identifiants sont obligatoires"),
                        None,
                    ));
                }
                existing_nodes.insert(name.clone());
                ok(format!(
                    "{name} : {}\n",
                    if new { "ajouté" } else { "modifié" }
                ))
            }
            DeviceRequest::Remove(i) => {
                existing_nodes.remove(i.as_str());
                ok(format!("{i} : retiré\n"))
            }
            DeviceRequest::RecoverHostKeys(i) => {
                ok(format!("{i} : clé d'hôte enregistrée {TEST_FINGERPRINT}\n"))
            }
            DeviceRequest::SyncFrom(i) => {
                self.synchronized
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(i.as_str().to_owned());
                ok(format!(
                    "{i} : synchronisé (version 7 : 3 créé(s), 0 supprimé(s), 0 modifié(s), 0 déplacé(s) ; 3 nœud(s))\n"
                ))
            }
            DeviceRequest::CheckSync(i) => ok(format!("{i} : en phase\n")),
            DeviceRequest::CompareConfig(i) => Ok(DeviceResult {
                text: format!("{i} : écart\n- ex top name ANCIEN\n+ ex top name ROUTEUR-SIM\n"),
                succeeded: false,
            }),
        }
    }
}

// ---------------------------------------------------------------------------------- banc de session

struct AuthDenied;

impl Authenticator for AuthDenied {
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

static NEXT_SESSION: AtomicU32 = AtomicU32::new(500);

struct Bench {
    core: Arc<DeviceCore>,
    ctx: Arc<ListenersContext>,
}

impl Bench {
    fn new() -> Bench {
        let core = DeviceCore::new();
        let ctx = Arc::new(ListenersContext::new(
            core.clone(),
            Arc::new(AuthDenied),
            ListenerLimits::default(),
        ));
        Bench { core, ctx }
    }

    fn terminal(&self, name: &str) -> Terminal {
        let number_value = NEXT_SESSION.fetch_add(1, Ordering::SeqCst);
        let info = InfoSession {
            id: number_value,
            identity: Identity::new_value(
                name,
                Method::Password,
                std::net::IpAddr::from([127, 0, 0, 1]),
                Listener::Cli,
            )
            .with_session(number_value),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let mut session =
            SessionCli::new_value(self.ctx.clone(), info, TerminalParameters::by_default());
        let _ = session.opening_bytes();
        Terminal { session, number_value }
    }

    /// Terminal déjà en mode configuration.
    async fn configuration(&self, name: &str) -> Terminal {
        let mut t = self.terminal(name);
        t.line("configure").await;
        t
    }
}

struct Terminal {
    session: SessionCli,
    number_value: u32,
}

/// Texte lisible : séquences d'échappement et retours chariot retirés.
fn clean(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut s = String::new();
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
            s.push(c);
        }
    }
    s
}

/// Le corps d'une réponse : sans la ligne d'écho de la commande ni l'invite finale.
fn body(output: &str) -> String {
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
        let output = self
            .session
            .receive_bytes(format!("{text}\r").as_bytes())
            .await;
        clean(&output.bytes)
    }

    async fn command(&mut self, text: &str) -> String {
        let s = self.line(text).await;
        body(&s)
    }
}

fn record(
    name: &str,
    address: Option<&str>,
    port: Option<u16>,
    profile: Option<&str>,
    identifiers: Option<(&str, &str)>,
) -> DeviceRequest {
    DeviceRequest::Declare(NorthDeviceRecord {
        id: id(name),
        address: address.map(str::to_owned),
        port,
        profile: profile.map(str::to_owned),
        identifiers: identifiers.map(|(u, m)| (u.to_owned(), m.to_owned())),
    })
}

/// Les quatre lignes qui décrivent `sros1`, comme dans la documentation de NSO.
async fn describe_sros1(t: &mut Terminal) {
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("devices device sros1 port 830").await;
    t.line("devices device sros1 profil nokia-sros").await;
    t.line("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
}

fn sros1_complete() -> DeviceRequest {
    record(
        "sros1",
        Some("10.77.140.10"),
        Some(830),
        Some("nokia-sros"),
        Some(("SROS_USER", "SROS_MDP")),
    )
}

// ---------------------------------------------------------------------------------- tests

// exigence: NSO-DEVICE-ARBRE-08
// exigence: NSO-DEVICE-ARBRE-03
// exigence: NSO-DEVICE-SCHEMAS-08
#[tokio::test]
async fn ceq_create_device_then_commit_sends_complete_declaration() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    describe_sros1(&mut t).await;
    let output = t.command("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![sros1_complete()],
        "le commit envoie une seule déclaration complète au cœur"
    );
    assert!(output.contains("sros1 : ajouté"), "sortie : {output:?}");
    assert!(output.contains("Commit terminé"), "sortie : {output:?}");
    assert_eq!(
        bench.core.candidate_calls.load(Ordering::SeqCst),
        0,
        "rien n'a changé dans candidate : le commit ne touche pas à candidate"
    );
}

// exigence: NSO-DEVICE-ARBRE-04
#[tokio::test]
async fn ceq_unentered_port_remains_empty_for_core_to_take_830() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address sros1.exemple.test")
        .await;
    t.line("devices device sros1 profil nokia-sros").await;
    t.line("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
    t.line("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![record(
            "sros1",
            Some("sros1.exemple.test"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        )]
    );
}

// exigence: NSO-CLI-MODE-04
#[tokio::test]
async fn ceq_nothing_is_sent_before_commit() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    describe_sros1(&mut t).await;
    assert!(
        bench.core.calls().is_empty(),
        "aucun appel avant le commit : {:?}",
        bench.core.calls()
    );
    t.line("commit").await;
    assert_eq!(bench.core.calls().len(), 1, "un appel au commit");
}

// exigence: NSO-CLI-CONFIG-08
#[tokio::test]
async fn ceq_abort_erases_pending_changes() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("abort").await;
    t.line("configure").await;
    t.line("devices device sros2 address 10.77.140.11").await;
    t.line("devices device sros2 profil nokia-sros").await;
    t.line("devices device sros2 identifiants SROS_USER SROS_MDP")
        .await;
    t.line("commit").await;
    let requests = bench.core.requests();
    assert_eq!(requests.len(), 1, "seul sros2 est envoyé : {requests:?}");
    assert_eq!(
        requests[0],
        record(
            "sros2",
            Some("10.77.140.11"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        ),
        "sros1 a été abandonné par abort"
    );
}

// exigence: NSO-CLI-CONFIG-03
#[tokio::test]
async fn ceq_commit_dry_run_sends_nothing_and_keeps_changes() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    describe_sros1(&mut t).await;
    let attempt = t.command("commit dry-run").await;
    assert!(attempt.contains("sros1"), "le plan cite sros1 : {attempt:?}");
    assert!(
        bench.core.calls().is_empty(),
        "dry-run n'appelle pas le cœur"
    );
    t.line("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![sros1_complete()],
        "les changements étaient encore en attente après dry-run"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn ceq_modify_existing_device_sends_only_entered_fields() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.99").await;
    let output = t.command("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![record("sros1", Some("10.77.140.99"), None, None, None)]
    );
    assert!(output.contains("sros1 : modifié"), "sortie : {output:?}");
}

// exigence: NSO-CLI-CONFIG-04
#[tokio::test]
async fn ceq_commit_refused_by_core_keeps_pending_changes() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.10").await;
    let denial = t.command("commit").await;
    assert!(denial.contains("Erreur"), "le refus est affiché : {denial:?}");
    assert!(
        denial.contains("obligatoires"),
        "le message du cœur est repris : {denial:?}"
    );
    t.line("devices device sros1 profil nokia-sros").await;
    t.line("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
    let output = t.command("commit").await;
    assert!(output.contains("sros1 : ajouté"), "sortie : {output:?}");
    let requests = bench.core.requests();
    assert_eq!(requests.len(), 2, "deux essais : {requests:?}");
    assert_eq!(
        requests[1],
        record(
            "sros1",
            Some("10.77.140.10"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        ),
        "l'adresse saisie avant le refus est restée en attente"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn ceq_delete_device_then_commit() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.configuration("alice").await;
    t.line("no devices device sros1").await;
    let output = t.command("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![DeviceRequest::Remove(id("sros1"))]
    );
    assert!(output.contains("sros1 : retiré"), "sortie : {output:?}");
}

// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
#[tokio::test]
async fn ceq_secret_typed_instead_of_variable_name_refused_without_echo_or_history() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("devices device sros1 profil nokia-sros").await;
    let denial = t
        .command("devices device sros1 identifiants SROS_USER hunter2-mdp!")
        .await;
    assert!(denial.contains("Erreur"), "refus affiché : {denial:?}");
    assert!(
        !denial.contains("hunter2"),
        "le secret n'est pas répété dans la réponse : {denial:?}"
    );
    let history_log = t.command("show history").await;
    assert!(
        !history_log.contains("hunter2"),
        "le secret n'entre pas dans l'historique : {history_log:?}"
    );
    assert!(
        history_log.contains("profil nokia-sros"),
        "l'historique garde les autres lignes : {history_log:?}"
    );
    t.line("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
    t.line("commit").await;
    let calls = format!("{:?}", bench.core.calls());
    assert!(
        !calls.contains("hunter2"),
        "le cœur ne reçoit pas le secret : {calls}"
    );
    assert_eq!(
        bench.core.requests().len(),
        1,
        "le commit réussit avec les noms de variables valides"
    );
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn ceq_valid_variable_names_remain_in_history() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
    let history_log = t.command("show history").await;
    assert!(
        history_log.contains("identifiants SROS_USER SROS_MDP"),
        "historique : {history_log:?}"
    );
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("devices device sros1 profil nokia-sros").await;
    t.line("commit").await;
    assert_eq!(bench.core.requests().len(), 1);
}

// exigence: NSO-DEVICE-HOSTKEY-01
// exigence: NSO-DEVICE-HOSTKEY-03
#[tokio::test]
async fn ceq_ssh_fetch_host_keys_requests_fingerprint_from_core() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.terminal("alice");
    let output = t
        .command("devices device sros1 ssh fetch-host-keys")
        .await;
    assert_eq!(
        bench.core.requests(),
        vec![DeviceRequest::RecoverHostKeys(id("sros1"))]
    );
    assert!(output.contains(TEST_FINGERPRINT), "sortie : {output:?}");
}

// exigence: NSO-DEVICE-SYNCFROM-02
// exigence: NSO-CLI-COMMANDE-14
#[tokio::test]
async fn ceq_sync_from_check_sync_and_compare_config_go_through_core() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.terminal("alice");
    let sync = t.command("devices device sros1 sync-from").await;
    let check = t.command("devices device sros1 check-sync").await;
    let drift = t.command("devices device sros1 compare-config").await;
    assert_eq!(
        bench.core.requests(),
        vec![
            DeviceRequest::SyncFrom(id("sros1")),
            DeviceRequest::CheckSync(id("sros1")),
            DeviceRequest::CompareConfig(id("sros1")),
        ]
    );
    assert!(sync.contains("sros1 : synchronisé"), "sync : {sync:?}");
    assert!(check.contains("sros1 : en phase"), "check : {check:?}");
    assert!(
        drift.contains("- ex top name ANCIEN") && drift.contains("+ ex top name ROUTEUR-SIM"),
        "écart : {drift:?}"
    );
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test]
async fn ceq_core_lines_are_rendered_with_terminal_line_returns() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.terminal("alice");
    let raw = t
        .session
        .receive_bytes(b"devices device sros1 compare-config\r")
        .await
        .bytes;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        text.contains("sros1 : écart\r\n- ex top name ANCIEN\r\n"),
        "chaque ligne finit par CR LF : {text:?}"
    );
    assert!(!text.contains("écart\n-"), "pas de LF seul : {text:?}");
}

// exigence: NSO-DEVICE-SCHEMAS-08
#[tokio::test]
async fn ceq_full_scenario_declare_keys_sync_then_display_config() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    describe_sros1(&mut t).await;
    t.line("commit").await;
    t.line("end").await;
    t.command("devices device sros1 ssh fetch-host-keys")
        .await;
    let prior = t.command("show devices device sros1 config ex top").await;
    assert!(
        !prior.contains("ROUTEUR-SIM"),
        "avant sync-from, pas de config : {prior:?}"
    );
    t.command("devices device sros1 sync-from").await;
    t.command("devices device sros1 check-sync").await;
    t.command("devices device sros1 compare-config").await;
    let after = t.command("show devices device sros1 config ex top").await;
    assert!(
        after.contains("ROUTEUR-SIM"),
        "après sync-from, la config copiée est affichée : {after:?}"
    );
    let requests = bench.core.requests();
    assert_eq!(requests.len(), 5, "demandes : {requests:?}");
    assert_eq!(requests[0], sros1_complete());
    assert_eq!(
        requests[1],
        DeviceRequest::RecoverHostKeys(id("sros1"))
    );
    assert_eq!(requests[2], DeviceRequest::SyncFrom(id("sros1")));
}

// exigence: NSO-OPS-NACM-01
#[tokio::test]
async fn ceq_write_permission_denied_no_call_to_core() {
    let bench = Bench::new();
    bench.core.know("sros1");
    bench.core.refuse("stagiaire", AccessAction::Write);
    let mut intern = bench.terminal("stagiaire");
    let denial = intern.command("devices device sros1 sync-from").await;
    assert!(denial.contains("refusé"), "refus affiché : {denial:?}");
    let key_denial = intern
        .command("devices device sros1 ssh fetch-host-keys")
        .await;
    assert!(
        key_denial.contains("refusé"),
        "refus affiché : {key_denial:?}"
    );
    assert!(
        bench.core.calls().is_empty(),
        "un refus ne doit pas atteindre le cœur : {:?}",
        bench.core.calls()
    );
    let mut alice = bench.terminal("alice");
    alice.command("devices device sros1 sync-from").await;
    assert_eq!(
        bench.core.calls().len(),
        1,
        "un autre utilisateur, autorisé, atteint le cœur"
    );
}

// exigence: NSO-OPS-NACM-01
#[tokio::test]
async fn ceq_write_permission_denied_also_blocks_inventory_commit() {
    let bench = Bench::new();
    bench.core.refuse("stagiaire", AccessAction::Write);
    let mut t = bench.configuration("stagiaire").await;
    describe_sros1(&mut t).await;
    let denial = t.command("commit").await;
    assert!(denial.contains("refusé"), "refus affiché : {denial:?}");
    assert!(bench.core.calls().is_empty(), "le cœur n'est pas appelé");
    let mut alice = bench.configuration("alice").await;
    describe_sros1(&mut alice).await;
    alice.line("commit").await;
    assert_eq!(bench.core.requests(), vec![sros1_complete()]);
}

// exigence: NSO-OPS-NACM-06
#[tokio::test]
async fn ceq_read_only_allows_check_sync_but_not_sync_from() {
    let bench = Bench::new();
    bench.core.know("sros1");
    bench.core.refuse("lecteur", AccessAction::Write);
    let mut t = bench.terminal("lecteur");
    let sync = t.command("devices device sros1 sync-from").await;
    let check = t.command("devices device sros1 check-sync").await;
    let drift = t.command("devices device sros1 compare-config").await;
    assert!(sync.contains("refusé"), "sync-from refusé : {sync:?}");
    assert!(check.contains("en phase"), "check-sync permis : {check:?}");
    assert!(drift.contains("écart"), "compare-config permis : {drift:?}");
    assert_eq!(
        bench.core.requests(),
        vec![
            DeviceRequest::CheckSync(id("sros1")),
            DeviceRequest::CompareConfig(id("sros1")),
        ]
    );
}

// exigence: NSO-HA-REPLICATION-02
#[tokio::test]
async fn ceq_write_on_follower_displays_leader_address() {
    let bench = Bench::new();
    bench.core.know("sros1");
    bench.core.become_follower();
    let mut t = bench.terminal("alice");
    let output = t.command("devices device sros1 sync-from").await;
    assert_eq!(
        bench.core.requests(),
        vec![DeviceRequest::SyncFrom(id("sros1"))],
        "la demande atteint le cœur, qui décide du refus"
    );
    assert!(output.contains("Erreur"), "erreur affichée : {output:?}");
    assert!(
        output.contains(LEADER_ADDRESS),
        "l'adresse du meneur est dite : {output:?}"
    );
}

// exigence: BRIEF-TRACE-1
#[tokio::test]
async fn ceq_identity_and_listener_are_transmitted_to_core() {
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut t = bench.terminal("alice");
    t.command("devices device sros1 check-sync").await;
    let calls = bench.core.calls();
    assert_eq!(calls.len(), 1, "appels : {calls:?}");
    assert_eq!(calls[0].name, "alice");
    assert_eq!(calls[0].listener, Listener::Cli);
    assert_eq!(calls[0].session, Some(t.number_value));
}

// exigence: NSO-CLI-CONFIG-01
#[tokio::test]
async fn ceq_incomplete_commands_give_usage_error_without_call() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    for line in [
        "devices device sros1 address",
        "devices device sros1 port",
        "devices device sros1 port abc",
        "devices device sros1 port 0",
        "devices device sros1 port 70000",
        "devices device sros1 identifiants SROS_USER",
        "devices device sros1 ssh",
        "devices device sros1 ssh inconnue",
    ] {
        let r = t.command(line).await;
        assert!(r.contains("Erreur"), "« {line} » doit échouer : {r:?}");
    }
    assert!(bench.core.calls().is_empty(), "aucun appel au cœur");
    describe_sros1(&mut t).await;
    t.line("commit").await;
    assert_eq!(
        bench.core.requests(),
        vec![sros1_complete()],
        "les lignes en erreur n'ont rien laissé en attente"
    );
}

// exigence: NSO-DEVICE-ARBRE-02
#[tokio::test]
async fn ceq_invalid_device_name_refused() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    let denial = t.command("devices device sr/sim1 address 10.0.0.1").await;
    assert!(denial.contains("Erreur"), "refus affiché : {denial:?}");
    let action_denial = t.command("devices device sr/sim1 sync-from").await;
    assert!(
        action_denial.contains("Erreur"),
        "refus affiché : {action_denial:?}"
    );
    assert!(bench.core.calls().is_empty());
    describe_sros1(&mut t).await;
    t.line("commit").await;
    assert_eq!(bench.core.requests(), vec![sros1_complete()]);
}

// exigence: NSO-CLI-MODE-04
#[tokio::test]
async fn ceq_close_signals_uncommitted_inventory_changes() {
    let bench = Bench::new();
    let mut t = bench.configuration("alice").await;
    t.line("devices device sros1 address 10.77.140.10").await;
    t.line("end").await;
    let output = t.line("exit").await;
    assert!(
        output.contains("inventaire") && output.contains("non commit"),
        "la fermeture dit que l'inventaire n'a pas été commité : {output:?}"
    );
    assert!(bench.core.calls().is_empty());
}
