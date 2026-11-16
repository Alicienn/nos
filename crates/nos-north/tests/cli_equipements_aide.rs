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
    NorthConfirmationState, FutureCore, Identity, InfoSession, ListenerLimits, Method,
    NorthboundModification, NorthCommitOptions, NorthPlan, Listener, NorthboundCommitResult, DeviceResult,
    NorthboundLock, ReadVersion,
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
    erreur_liste: Mutex<bool>,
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
            erreur_liste: Mutex::new(false),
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

    fn echouer_liste(&self) {
        *self
            .erreur_liste
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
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
        let error = *self
            .erreur_liste
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let names: Vec<String> = self
            .existing_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        Box::pin(async move {
            if error {
                Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "inventaire indisponible",
                    None,
                ))
            } else {
                Ok(names.iter().map(|n| id(n)).collect())
            }
        })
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
        Terminal { session }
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
}

impl Terminal {
    async fn line(&mut self, text: &str) -> String {
        let output = self
            .session
            .receive_bytes(format!("{text}\r").as_bytes())
            .await;
        clean(&output.bytes)
    }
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

async fn bytes(t: &mut Terminal, input: &[u8]) -> String {
    let output = t.session.receive_bytes(input).await;
    clean(&output.bytes)
}

fn contient_tous(text: &str, words: &[&str]) -> bool {
    words.iter().all(|word| text.contains(word))
}

#[tokio::test]
async fn ceqa_aide_apres_devices_device_liste_les_equipements_du_coeur() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        help.contains("sros1"),
        "l'aide doit lister l'équipement connu : {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_no_devices_device_liste_les_equipements() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.configuration("alice").await;
    let _ = bytes(&mut terminal, b"no devices device ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        help.contains("sros1"),
        "l'aide de suppression doit lister les équipements : {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_le_nom_en_configuration_liste_champs_et_actions() {
    // exigence: NSO-DEVICE-ARBRE-08
    let bench = Bench::new();
    let mut terminal = bench.configuration("alice").await;
    let _ = bytes(&mut terminal, b"devices device sros1 ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        contient_tous(
            &help,
            &[
                "address",
                "port",
                "profil",
                "identifiants",
                "ssh",
                "sync-from",
                "check-sync",
                "compare-config",
                "config"
            ]
        ),
        "champs et actions attendus : {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_le_nom_en_operationnel_ne_liste_que_les_actions() {
    // exigence: NSO-DEVICE-ARBRE-08
    let bench = Bench::new();
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sros1 ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        contient_tous(&help, &["ssh", "sync-from", "check-sync", "compare-config"])
            && !contient_tous(
                &help,
                &["address", "port", "profil", "identifiants", "config"]
            ),
        "seules les actions sont permises en mode opérationnel : {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_ssh_propose_fetch_host_keys() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sros1 ssh ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        help.contains("fetch-host-keys"),
        "la commande SSH doit être proposée : {help:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_pour_un_nom_nouveau_propose_les_champs_de_declaration() {
    // exigence: NSO-DEVICE-ARBRE-08
    let bench = Bench::new();
    let mut terminal = bench.configuration("alice").await;
    let _ = bytes(&mut terminal, b"devices device nouveau ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        contient_tous(&help, &["address", "port", "profil", "identifiants", "ssh"]),
        "l'aide de déclaration ne dépend pas de l'existence préalable : {help:?}"
    );
}

#[tokio::test]
async fn ceqa_tab_complete_un_nom_d_equipement_unique() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sr\t sync-from\r").await;
    assert!(
        matches!(bench.core.requests().as_slice(), [DeviceRequest::SyncFrom(id)] if id.as_str() == "sros1"),
        "Tab doit compléter le nom avant l'action : {:?}",
        bench.core.requests()
    );
}

#[tokio::test]
async fn ceqa_tab_complete_une_action_puis_entree_appelle_le_coeur() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    bench.core.know("sros1");
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sros1 sync\t\r").await;
    let calls = bench.core.calls();
    assert!(
        matches!(
            calls.as_slice(),
            [Call { name, listener: Listener::Cli, session: Some(_), request: DeviceRequest::SyncFrom(_) }] if name == "alice"
        ),
        "Tab puis Entrée doit appeler SyncFrom avec l'identité CLI : {calls:?}"
    );
}

#[tokio::test]
async fn ceqa_tab_ne_complete_pas_un_mot_ambigu() {
    // exigence: NSO-CLI-COMPLETION-01
    let bench = Bench::new();
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device sros1 c").await;
    let tab = bytes(&mut terminal, b"\t").await;
    assert!(
        tab.contains("devices device sros1 c"),
        "Tab on an ambiguous prefix must redraw the unchanged input: {tab:?}"
    );
    let _ = bytes(&mut terminal, b"\r").await;
    assert!(
        bench.core.requests().is_empty(),
        "an ambiguous prefix must not invoke an action"
    );
}

#[tokio::test]
async fn ceqa_droit_d_ecriture_refuse_masque_les_commandes_d_ecriture() {
    // exigence: NSO-OPS-NACM-12
    let bench = Bench::new();
    bench.core.refuse("alice", AccessAction::Write);
    let mut terminal = bench.configuration("alice").await;
    let _ = bytes(&mut terminal, b"devices device sros1 ").await;
    let help = bytes(&mut terminal, b"?").await;
    assert!(
        contient_tous(&help, &["check-sync", "compare-config", "config"])
            && !contient_tous(
                &help,
                &[
                    "address",
                    "port",
                    "profil",
                    "identifiants",
                    "ssh",
                    "sync-from"
                ]
            ),
        "l'aide doit respecter le droit d'écriture : {help:?}"
    );
}

#[tokio::test]
async fn ceqa_erreur_de_liste_d_equipements_n_empeche_pas_la_saisie() {
    // exigence: BRIEF-SEC-1
    let bench = Bench::new();
    bench.core.echouer_liste();
    let mut terminal = bench.terminal("alice");
    let _ = bytes(&mut terminal, b"devices device ").await;
    let help = bytes(&mut terminal, b"?").await;
    let _ = bytes(&mut terminal, b"\x15").await;
    let sequence = bytes(&mut terminal, b"configure\r").await;
    assert!(
        !help.contains("inventaire indisponible")
            && !help.contains("sros1")
            && sequence.contains("configure")
            && sequence.contains("(config)#"),
        "une erreur d'inventaire reste silencieuse et la session accepte la suite : aide={help:?}, suite={sequence:?}"
    );
}
