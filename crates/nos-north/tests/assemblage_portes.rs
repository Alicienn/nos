//! Locked acceptance tests (WP427T): assembly of the `nos-north` entry gates
//! (RESTCONF router, NETCONF server, interactive CLI, grouped startup and shutdown).
//!
//! Written against the WP402 contract (§ 2 to § 6, point no. 15) and against the assembly
//! interface described in the `agentwork/reports/wp427t.md` report (the contract does not fix the names of the assembly:
//! indicative form `fn router(Arc<ListenersContext>) -> axum::Router`). Interface used:
//!
//! - `restconf::router(Arc<ListenersContext>) -> axum::Router`;
//! - `restconf::start_https(SocketAddr, &ConfigTls, Arc<ListenersContext>) -> Result<HttpsServer, NorthError>`,
//!   `HttpsServer::{local_address, stop}`;
//! - `netconf_server::start(&ConfigSsh, Arc<ListenersContext>) -> Result<SshServer, NorthError>`;
//! - `cli_interactive::start(&ConfigSsh, Arc<ListenersContext>) -> Result<SshServer, NorthError>`;
//! - `restconf::start_listeners(&ConfigListeners, Arc<ListenersContext>) -> Result<Listeners, NorthError>`,
//!   `Listeners::{https_address, netconf_address, cli_address, stop}`.
//!
//! Testbed: a fake in-memory core (`FakeCore`, it records each call), a test `Authenticator`
//! (a single user), a TLS certificate and an SSH host key generated during the test (`rcgen`,
//! `russh`), written to a temporary folder deleted by a `Drop` guard. Clients: raw HTTPS
//! (`tokio-rustls`), NETCONF client from `nos-testkit`, SSH client `russh` for the CLI.
//!
//! As long as the assembly (WP427) and the submodules (WP412 to WP419) are not coded, these tests
//! fail (`unimplemented!` of the contract): this is expected.

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::net::{IpAddr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::Duration;

    use nos_data::codec_json::OperationTree;
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_north::errors::NorthError;
    use nos_north::netconf_server::operations::capabilities_announced;
    use nos_north::netconf_server::session::{ConfigSsh, HostKey};
    use nos_north::restconf::{
        ConfigListeners, HttpsServer, Listeners, start_https, start_listeners,
    };
    use nos_north::tls::{
        Authenticator, ConfigTls, Core, Datastore, FutureCore, Identity, Listener, ListenerLimits,
        ListenersContext, Method, NorthCommitOptions, NorthConfirmationState, NorthPlan,
        NorthboundCommitResult, NorthboundLock, NorthboundModification, NorthboundTarget,
        ReadVersion,
    };
    use nos_store::engine::DeviceId;
    use nos_store::history_log::CommitSummary;
    use nos_testkit::client_netconf::{
        ClientError, ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret, SessionNetconf,
    };
    use nos_testkit::sim_netconf::VersionBase;
    use nos_testkit::sim_store::Datastore as DatastoreClient;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use russh::client;
    use russh::keys::PublicKeyOrCertificate;
    use russh::{ChannelMsg, Disconnect};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    // ---------------------------------------------------------------------------------------
    // Constants and small helpers
    // ---------------------------------------------------------------------------------------

    /// Test user and password (test values, specific to this file).
    const USER: &str = "alice";
    const PASSWORD: &str = "test-password-427";
    /// Value of the leaf served by the fake core.
    const HOST_NAME: &str = "routeur-test-427";
    /// Maximum duration of a test wait.
    const TIMEOUT: Duration = Duration::from_secs(20);

    const MODULE_EXAMPLE: &str = r#"
module ex {
  yang-version 1.1;
  namespace "urn:nos:test:ex";
  prefix ex;
  container systeme {
    leaf nom-hote { type string; }
  }
  rpc reset { }
}
"#;

    /// Waits until a condition becomes true (at most `TIMEOUT`), otherwise fails with `what`.
    async fn wait(what: &str, mut condition: impl FnMut() -> bool) {
        let limit = tokio::time::Instant::now() + TIMEOUT;
        while !condition() {
            assert!(
                tokio::time::Instant::now() < limit,
                "timeout exceeded: {what}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// A free TCP port on 127.0.0.1 (returned immediately: it can be reused by the assembly).
    fn port_free() -> u16 {
        let listen = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("port libre");
        listen.local_addr().expect("adresse locale").port()
    }

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn is_tls<T>(r: &Result<T, NorthError>) -> bool {
        matches!(r, Err(NorthError::Tls { .. }))
    }

    fn acquire_lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn base64(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut output = String::new();
        for block in bytes.chunks(3) {
            let b = [
                block[0],
                *block.get(1).unwrap_or(&0),
                *block.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= block.len() {
                    output.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    output.push('=');
                }
            }
        }
        output
    }

    /// Unique temporary folder, deleted at the end of the test.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            static N: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "nos-wp427t-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path).expect("temporary folder");
            Folder(path)
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_private(path: &PathBuf, content: &[u8]) {
        std::fs::write(path, content).expect("writing a test file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("droits 0600");
        }
    }

    // ---------------------------------------------------------------------------------------
    // Fake core and fake authenticator
    // ---------------------------------------------------------------------------------------

    /// What the fake core saw.
    #[derive(Default)]
    struct State {
        reads_config: usize,
        last_read: Option<(Datastore, NorthboundTarget, String, Listener, Option<u32>)>,
        plans: usize,
        operations: usize,
        last_operation: String,
        locks: Vec<(u32, Datastore)>,
        terminated_items: Vec<u32>,
    }

    /// In-memory fake core: serves a `/example:system/name-host` leaf, records each call, holds the session
    /// locks and releases them at `session_terminated`. Off-topic operations refuse.
    struct FakeCore {
        schema: Arc<YangContext>,
        state: Mutex<State>,
    }

    impl FakeCore {
        fn new() -> Arc<FakeCore> {
            let schema = ContextBuilder::new()
                .add_module_text(MODULE_EXAMPLE, FormatSource::Yang)
                .expect("module ex")
                .compile()
                .expect("compilation of the test schema");
            Arc::new(FakeCore {
                schema: Arc::new(schema),
                state: Mutex::new(State::default()),
            })
        }

        fn reads_config(&self) -> usize {
            acquire_lock(&self.state).reads_config
        }

        fn plans(&self) -> usize {
            acquire_lock(&self.state).plans
        }

        fn operations(&self) -> usize {
            acquire_lock(&self.state).operations
        }

        fn locks(&self) -> Vec<(u32, Datastore)> {
            acquire_lock(&self.state).locks.clone()
        }

        fn terminated_items(&self) -> Vec<u32> {
            acquire_lock(&self.state).terminated_items.clone()
        }

        fn tree(&self) -> Result<DataTree, NorthError> {
            let mut tree = DataTree::new(self.schema.clone());
            let path = DataPath::parse("/ex:systeme/nom-hote").map_err(not_expected_for)?;
            tree.define_text(&path, HOST_NAME)
                .map_err(not_expected_for)?;
            Ok(tree)
        }
    }

    fn not_expected_for<E: std::fmt::Debug>(e: E) -> NorthError {
        NorthError::Usage {
            message: format!("fake core: {e:?}"),
        }
    }

    fn denial<T: Send + 'static>(what: &'static str) -> FutureCore<'static, T> {
        Box::pin(async move {
            Err(NorthError::Usage {
                message: format!("fake core: {what} not expected"),
            })
        })
    }

    impl Core for FakeCore {
        fn schema_server(&self) -> Arc<YangContext> {
            self.schema.clone()
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            denial("schema_device")
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            Box::pin(async move { Ok(Vec::new()) })
        }

        fn read_config(
            &self,
            identity: &Identity,
            datastore: Datastore,
            target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let view = (
                datastore,
                target.clone(),
                identity.name.clone(),
                identity.listener,
                identity.session,
            );
            Box::pin(async move {
                {
                    let mut state = acquire_lock(&self.state);
                    state.reads_config += 1;
                    state.last_read = Some(view);
                }
                self.tree().map(Some)
            })
        }

        fn read_state(
            &self,
            _identity: &Identity,
            _target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            Box::pin(async move { Ok(None) })
        }

        fn prepare_plan(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            Box::pin(async move {
                acquire_lock(&self.state).plans += 1;
                Err(NorthError::Usage {
                    message: "fake core: write not expected".to_owned(),
                })
            })
        }

        fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
            Box::pin(async move {
                acquire_lock(&self.state).plans += 1;
                Err(NorthError::Usage {
                    message: "fake core: write not expected".to_owned(),
                })
            })
        }

        fn apply_plan(
            &self,
            _identity: &Identity,
            _plan: &NorthPlan,
            _options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            denial("apply_plan")
        }

        fn modify_candidate(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            denial("modifier_candidate")
        }

        fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            Box::pin(async move { Ok(()) })
        }

        fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
            Box::pin(async move { Ok(()) })
        }

        fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let session = identity.session;
            Box::pin(async move {
                let Some(session) = session else {
                    return Err(NorthError::Usage {
                        message: "fake core: lock without session".to_owned(),
                    });
                };
                acquire_lock(&self.state).locks.push((session, datastore));
                Ok(())
            })
        }

        fn release_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let session = identity.session;
            Box::pin(async move {
                acquire_lock(&self.state)
                    .locks
                    .retain(|(s, d)| !(Some(*s) == session && *d == datastore));
                Ok(())
            })
        }

        fn session_terminated(&self, session: u32) -> FutureCore<'_, ()> {
            Box::pin(async move {
                let mut state = acquire_lock(&self.state);
                state.locks.retain(|(s, _)| *s != session);
                if !state.terminated_items.contains(&session) {
                    state.terminated_items.push(session);
                }
                Ok(())
            })
        }

        fn holding_lock(&self, datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            Box::pin(async move {
                let state = acquire_lock(&self.state);
                Ok(state
                    .locks
                    .iter()
                    .find(|(_, d)| *d == datastore)
                    .map(|(session, d)| NorthboundLock {
                        datastore: *d,
                        session: *session,
                        user: USER.to_owned(),
                    }))
            })
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            Box::pin(async move { Ok(None) })
        }

        fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
            denial("confirm")
        }

        fn cancel_confirmation(
            &self,
            _identity: &Identity,
            _persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            denial("annuler_confirmation")
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            let path = format!("{:?}", entry.operation);
            Box::pin(async move {
                let mut state = acquire_lock(&self.state);
                state.operations += 1;
                state.last_operation = path;
                Ok(None)
            })
        }

        fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            Box::pin(async move { Ok(MODULE_EXAMPLE.to_owned()) })
        }

        fn history_log(
            &self,
            _identity: &Identity,
            _limit: usize,
        ) -> FutureCore<'_, Vec<CommitSummary>> {
            Box::pin(async move { Ok(Vec::new()) })
        }
    }

    /// A single user, by password only.
    struct FakeAuth;

    impl Authenticator for FakeAuth {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if name == USER && password == PASSWORD {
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

    // ---------------------------------------------------------------------------------------
    // Testbed: encryption material, context, startups
    // ---------------------------------------------------------------------------------------

    struct Bench {
        folder: Folder,
        core: Arc<FakeCore>,
        context: Arc<ListenersContext>,
        tls: ConfigTls,
        der: Vec<u8>,
        host_key: HostKey,
    }

    impl Bench {
        fn config_ssh(&self, port: u16) -> ConfigSsh {
            ConfigSsh::new_value(address(port), vec![self.host_key.clone()])
        }

        fn config_listeners(&self, https: u16, netconf: u16, cli: u16) -> ConfigListeners {
            ConfigListeners {
                https_address: address(https),
                tls: self.tls.clone(),
                netconf: self.config_ssh(netconf),
                cli: self.config_ssh(cli),
            }
        }
    }

    fn bench() -> Bench {
        bench_with_limits(ListenerLimits::default())
    }

    fn bench_with_limits(limits: ListenerLimits) -> Bench {
        let folder = Folder::new();
        // TLS server certificate (self-signed, valid for "localhost").
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("certificat de test");
        let path_cert = folder.file("serveur.pem");
        let key_path = folder.file("serveur.cle");
        write_private(&path_cert, ck.cert.pem().as_bytes());
        write_private(&key_path, ck.signing_key.serialize_pem().as_bytes());
        let der = ck.cert.der().to_vec();
        // SSH Ed25519 host key, in OpenSSH format.
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("host key");
        let key = russh::keys::decode_secret_key(&pair.serialize_pem(), None)
            .expect("reading the host key");
        let openssh = key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .expect("host key in OpenSSH format");
        let host_path = folder.file("hote_ed25519");
        write_private(&host_path, openssh.as_bytes());

        let core = FakeCore::new();
        let context = Arc::new(ListenersContext::new(
            core.clone(),
            Arc::new(FakeAuth),
            limits,
        ));
        Bench {
            tls: ConfigTls::new_value(path_cert, key_path),
            der,
            host_key: HostKey {
                algorithm: "ssh-ed25519".to_owned(),
                path: host_path,
            },
            core,
            context,
            folder,
        }
    }

    async fn https(b: &Bench) -> HttpsServer {
        start_https(address(0), &b.tls, b.context.clone())
            .await
            .expect("start of the HTTPS gate")
    }

    async fn netconf_starts(b: &Bench) -> nos_north::netconf_server::session::SshServer {
        nos_north::netconf_server::start(&b.config_ssh(0), b.context.clone())
            .await
            .expect("start of the NETCONF gate")
    }

    async fn cli_started(b: &Bench) -> nos_north::netconf_server::session::SshServer {
        nos_north::cli_interactive::start(&b.config_ssh(0), b.context.clone())
            .await
            .expect("start of the CLI gate")
    }

    // ---------------------------------------------------------------------------------------
    // Raw HTTPS client
    // ---------------------------------------------------------------------------------------

    struct HttpResponse {
        status: u16,
        in_headers: Vec<(String, String)>,
        body: String,
    }

    impl HttpResponse {
        fn in_header(&self, name: &str) -> Option<&str> {
            self.in_headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    fn decode_chunks(raw: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        let mut remains = raw;
        while let Some(end) = remains.windows(2).position(|f| {
            f == b"
"
        }) {
            let size = usize::from_str_radix(
                String::from_utf8_lossy(&remains[..end])
                    .split(';')
                    .next()
                    .unwrap_or("0")
                    .trim(),
                16,
            )
            .unwrap_or(0);
            if size == 0 || remains.len() < end + 2 + size {
                break;
            }
            output.extend_from_slice(&remains[end + 2..end + 2 + size]);
            remains = remains.get(end + 2 + size + 2..).unwrap_or(&[]);
        }
        output
    }

    fn parse_response(raw: &[u8]) -> HttpResponse {
        let cut = raw
            .windows(4)
            .position(|f| f == b"\r\n\r\n")
            .unwrap_or(raw.len());
        let head = String::from_utf8_lossy(&raw[..cut]).into_owned();
        let raw_body = raw.get(cut + 4..).unwrap_or(&[]);
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let in_headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .collect();
        let split = in_headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
        let body = if split {
            decode_chunks(raw_body)
        } else {
            raw_body.to_vec()
        };
        HttpResponse {
            status,
            in_headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    /// An HTTPS request (TLS verified against the testbed certificate); late write or read errors
    /// are ignored (the server may respond then cut the connection).
    async fn send_request(
        b: &Bench,
        port: u16,
        method: &str,
        path: &str,
        auth: Option<(&str, &str)>,
        in_headers: &[(&str, &str)],
        body: &[u8],
    ) -> HttpResponse {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(b.der.clone()))
            .expect("root certificate of the client");
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("TCP connection to the HTTPS gate");
        let name = rustls::pki_types::ServerName::try_from("localhost").expect("nom du serveur");
        let mut flow = connector.connect(name, tcp).await.expect("TLS handshake");
        let mut text =
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if let Some((n, m)) = auth {
            text.push_str(&format!(
                "Authorization: Basic {}\r\n",
                base64(format!("{n}:{m}").as_bytes())
            ));
        }
        for (n, v) in in_headers {
            text.push_str(&format!("{n}: {v}\r\n"));
        }
        if !body.is_empty() {
            text.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        text.push_str("\r\n");
        let mut bytes = text.into_bytes();
        bytes.extend_from_slice(body);
        let _ = flow.write_all(&bytes).await;
        let _ = flow.flush().await;
        let mut received = Vec::new();
        let _ = tokio::time::timeout(TIMEOUT, flow.read_to_end(&mut received)).await;
        parse_response(&received)
    }

    const ACCEPTED_JSON: (&str, &str) = ("Accept", "application/yang-data+json");

    fn identifiers() -> Option<(&'static str, &'static str)> {
        Some((USER, PASSWORD))
    }

    fn is_restconf_error(r: &HttpResponse) -> bool {
        r.body.contains("ietf-restconf:errors")
            && r.in_header("content-type")
                .is_some_and(|t| t.starts_with("application/yang-data"))
    }

    // ---------------------------------------------------------------------------------------
    // Clients SSH
    // ---------------------------------------------------------------------------------------

    struct AcceptAll;

    impl client::Handler for AcceptAll {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// SSH connection authenticated by password; `Err(reason)` if it fails.
    async fn ssh_connection(
        port: u16,
        name: &str,
        password: &str,
    ) -> Result<client::Handle<AcceptAll>, String> {
        let config = Arc::new(client::Config::default());
        let mut handle = tokio::time::timeout(
            TIMEOUT,
            client::connect(config, ("127.0.0.1", port), AcceptAll),
        )
        .await
        .map_err(|_| "connection timeout".to_owned())?
        .map_err(|e| e.to_string())?;
        let outcome = tokio::time::timeout(
            TIMEOUT,
            handle.authenticate_password(name.to_owned(), password.to_owned()),
        )
        .await
        .map_err(|_| "authentication timeout".to_owned())?
        .map_err(|e| e.to_string())?;
        if outcome.success() {
            Ok(handle)
        } else {
            Err("authentication refused".to_owned())
        }
    }

    /// CLI terminal: `shell` channel with `pty`.
    struct Terminal {
        handle: client::Handle<AcceptAll>,
        channel: russh::Channel<client::Msg>,
        received: String,
    }

    async fn terminal(port: u16) -> Result<Terminal, String> {
        let handle = ssh_connection(port, USER, PASSWORD).await?;
        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| e.to_string())?;
        channel
            .request_pty(false, "xterm", 80, 24, 0, 0, &[])
            .await
            .map_err(|e| e.to_string())?;
        channel
            .request_shell(false)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Terminal {
            handle,
            channel,
            received: String::new(),
        })
    }

    impl Terminal {
        /// Reads until the received text contains `pattern`; `Err(received text)` otherwise.
        async fn read_until(&mut self, pattern: &str) -> Result<(), String> {
            let limit = tokio::time::Instant::now() + TIMEOUT;
            while !self.received.contains(pattern) {
                let remains = limit.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(remains, self.channel.wait()).await {
                    Ok(Some(ChannelMsg::Data { data })) => {
                        self.received.push_str(&String::from_utf8_lossy(&data));
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => return Err(self.received.clone()),
                }
            }
            Ok(())
        }

        async fn send(&mut self, text: &str) {
            self.received.clear();
            self.channel
                .data(text.as_bytes())
                .await
                .expect("sending a line to the CLI");
        }

        /// `true` if the channel is closed (end or close) before the timeout.
        async fn wait_end(&mut self) -> bool {
            let limit = tokio::time::Instant::now() + TIMEOUT;
            loop {
                let remains = limit.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(remains, self.channel.wait()).await {
                    Ok(Some(ChannelMsg::Eof | ChannelMsg::Close)) | Ok(None) => return true,
                    Ok(Some(_)) => {}
                    Err(_) => return false,
                }
            }
        }

        async fn close(self) {
            let _ = self
                .handle
                .disconnect(Disconnect::ByApplication, "fin du test", "fr")
                .await;
        }
    }

    /// `true` if the server refuses the request already sent on this channel (failure, close), `false`
    /// if it accepts it (success) or does not respond.
    async fn request_denied(channel: &mut russh::Channel<client::Msg>) -> bool {
        let limit = tokio::time::Instant::now() + TIMEOUT;
        loop {
            let remains = limit.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remains, channel.wait()).await {
                Ok(Some(ChannelMsg::Success)) => return false,
                Ok(Some(ChannelMsg::Failure | ChannelMsg::Eof | ChannelMsg::Close)) | Ok(None) => {
                    return true;
                }
                Ok(Some(_)) => {}
                Err(_) => return false,
            }
        }
    }

    async fn netconf(port: u16, name: &str, password: &str) -> Result<SessionNetconf, ClientError> {
        ClientNetconf::connect(ConnectionParameters {
            host: "127.0.0.1".to_owned(),
            port,
            user: name.to_owned(),
            secret: Secret::Password(password.to_owned()),
            host_key: HostKeyPolicy::AcceptEverything,
            timeout: Duration::from_secs(10),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        })
        .await
    }

    async fn netconf_ok(port: u16) -> SessionNetconf {
        netconf(port, USER, PASSWORD)
            .await
            .expect("session NETCONF")
    }

    /// Runs a future with the general timeout.
    async fn bound<T>(what: &str, future: impl Future<Output = T>) -> T {
        match tokio::time::timeout(TIMEOUT, future).await {
            Ok(v) => v,
            Err(_) => panic!("timeout exceeded: {what}"),
        }
    }

    // ---------------------------------------------------------------------------------------
    // RESTCONF
    // ---------------------------------------------------------------------------------------

    // A-01: `host-meta` carries only one `restconf` link, to the root, and is readable without authentication.
    // exigence: RFC8040-3.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_host_meta_to_root() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        let r = send_request(&b, port, "GET", "/.well-known/host-meta", None, &[], &[]).await;
        assert_eq!(
            r.status, 200,
            "host-meta without authentication: {}",
            r.body
        );
        let links =
            r.body.matches("rel='restconf'").count() + r.body.matches("rel=\"restconf\"").count();
        assert_eq!(links, 1, "exactly one restconf link: {}", r.body);
        assert!(
            r.body.contains("href='/restconf'") || r.body.contains("href=\"/restconf\""),
            "the link points to the root: {}",
            r.body
        );
        assert_eq!(
            b.core.reads_config(),
            0,
            "host-meta does not touch the core"
        );
        server.stop().await;
    }

    // A-02: `GET <root>/data` is relayed to `data::process`: the fake core's data is served.
    // exigence: RFC8040-4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_data_relays_to_data() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        let r = send_request(
            &b,
            port,
            "GET",
            "/restconf/data",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(r.status, 200, "GET data: {}", r.body);
        assert!(
            r.body.contains(HOST_NAME),
            "the data of the fake core is served: {}",
            r.body
        );
        assert!(
            r.in_header("content-type")
                .is_some_and(|t| t.starts_with("application/yang-data+json")),
            "content type of the data"
        );
        assert_eq!(b.core.reads_config(), 1, "a single read of the core");
        let view = acquire_lock(&b.core.state).last_read.clone();
        let (datastore, target, name, listener, session) = view.expect("a read recorded");
        assert_eq!(datastore, Datastore::Running);
        assert!(target.device().is_none() && target.path().is_root());
        assert_eq!(
            name, USER,
            "the authenticated identity accompanies the call"
        );
        assert_eq!(listener, Listener::Restconf);
        assert_eq!(session, None, "RESTCONF has no session");
        server.stop().await;
    }

    // A-03: `POST <root>/operations/example:reset` is relayed to `operations::process`, and the
    // list of `/operations` announces the module's
    // RPC. exigence: RFC8040-3.3.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_operations_relayed() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        let list = send_request(
            &b,
            port,
            "GET",
            "/restconf/operations",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(list.status, 200, "GET operations: {}", list.body);
        assert!(
            list.body.contains("ex:reset"),
            "the RPC appears under /operations: {}",
            list.body
        );
        assert_eq!(b.core.operations(), 0, "listing executes nothing");
        let r = send_request(
            &b,
            port,
            "POST",
            "/restconf/operations/ex:reset",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert!(
            r.status == 200 || r.status == 204,
            "POST reset: {} {}",
            r.status,
            r.body
        );
        assert_eq!(b.core.operations(), 1, "the fake core counts the call");
        assert!(
            acquire_lock(&b.core.state).last_operation.contains("reset"),
            "the relayed operation is reset"
        );
        server.stop().await;
    }

    // A-04: an unknown path returns `404` with a body `ietf-restconf:errors` of type `yang-data`.
    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_unknown_path_404_error_body() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        for path in [
            "/inconnu",
            "/restconf/inconnu",
            "/restconf/operations/ex:absente",
        ] {
            let r = send_request(&b, port, "GET", path, identifiers(), &[ACCEPTED_JSON], &[]).await;
            let r = if path.ends_with("absente") {
                send_request(&b, port, "POST", path, identifiers(), &[ACCEPTED_JSON], &[]).await
            } else {
                r
            };
            assert_eq!(r.status, 404, "{path}: {}", r.body);
            assert!(
                is_restconf_error(&r),
                "RESTCONF error body for {path}: {}",
                r.body
            );
        }
        assert_eq!(b.core.operations(), 0, "nothing is executed");
        server.stop().await;
    }

    // A-05: a method not allowed returns `405`, `Allow` and the RESTCONF error body.
    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_method_not_permitted_405() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        let patch = send_request(
            &b,
            port,
            "PATCH",
            "/restconf/operations/ex:reset",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(patch.status, 405, "PATCH on /operations: {}", patch.body);
        let permitted = patch.in_header("allow").expect("Allow header on a 405");
        assert!(
            permitted.contains("POST") && !permitted.contains("PATCH"),
            "Allow: {permitted}"
        );
        assert!(
            is_restconf_error(&patch),
            "RESTCONF error body: {}",
            patch.body
        );
        let trace = send_request(
            &b,
            port,
            "TRACE",
            "/restconf/data",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(trace.status, 405, "TRACE: {}", trace.body);
        let permitted = trace.in_header("allow").expect("Allow header on a 405");
        assert!(
            permitted.contains("GET") && !permitted.contains("TRACE"),
            "Allow: {permitted}"
        );
        assert!(
            is_restconf_error(&trace),
            "RESTCONF error body: {}",
            trace.body
        );
        assert_eq!(b.core.operations(), 0, "nothing is executed");
        server.stop().await;
    }

    // A-06: without authentication `401` (with `WWW-Authenticate`) for data, operations and
    // restconf-state; `host-meta` remains accessible; the core is never called.
    // exigence: RFC8040-2.5-MUST-1, RFC8040-12-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_authentication_except_host_meta() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        let protected_items = [
            ("GET", "/restconf/data"),
            ("GET", "/restconf/operations"),
            ("POST", "/restconf/operations/ex:reset"),
            (
                "GET",
                "/restconf/data/ietf-restconf-monitoring:restconf-state",
            ),
        ];
        for (method, path) in protected_items {
            let r = send_request(&b, port, method, path, None, &[ACCEPTED_JSON], &[]).await;
            assert_eq!(
                r.status, 401,
                "{method} {path} without authentication: {}",
                r.body
            );
            assert!(
                r.in_header("www-authenticate")
                    .is_some_and(|v| v.to_lowercase().contains("basic")),
                "{path}: WWW-Authenticate"
            );
            let bogus = send_request(
                &b,
                port,
                method,
                path,
                Some((USER, "wrong")),
                &[ACCEPTED_JSON],
                &[],
            )
            .await;
            assert_eq!(bogus.status, 401, "{method} {path} with a wrong password");
            let unknown = send_request(
                &b,
                port,
                method,
                path,
                Some(("unknown", PASSWORD)),
                &[ACCEPTED_JSON],
                &[],
            )
            .await;
            assert_eq!(unknown.status, 401, "{method} {path} with an unknown user");
        }
        assert_eq!(b.core.reads_config(), 0, "no read without authentication");
        assert_eq!(
            b.core.operations(),
            0,
            "no operation without authentication"
        );
        let is_open = send_request(&b, port, "GET", "/.well-known/host-meta", None, &[], &[]).await;
        assert_eq!(is_open.status, 200, "host-meta without authentication");
        let good = send_request(
            &b,
            port,
            "GET",
            "/restconf/data",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(good.status, 200, "with authentication: {}", good.body);
        server.stop().await;
    }

    // A-07: plain HTTP bytes sent to the HTTPS port return no data.
    // exigence: RFC8040-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_plain_http_refused() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        let mut flow = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connexion TCP");
        let request = "GET /.well-known/host-meta HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n\
                       GET /restconf/data HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic YWxpY2U6eA==\r\n\r\n";
        let _ = flow.write_all(request.as_bytes()).await;
        let mut received = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), flow.read_to_end(&mut received)).await;
        let text = String::from_utf8_lossy(&received).to_lowercase();
        for forbidden in ["http/1", "xrd", "restconf", "link", HOST_NAME] {
            assert!(
                !text.contains(forbidden),
                "no plain data comes back ({forbidden}): {text}"
            );
        }
        assert_eq!(b.core.reads_config(), 0, "the core is not called");
        // The gate continues to serve over TLS.
        let r = send_request(&b, port, "GET", "/.well-known/host-meta", None, &[], &[]).await;
        assert_eq!(r.status, 200, "the HTTPS gate remains in service");
        server.stop().await;
    }

    // A-08: an unknown parameter returns `400` (decision of `request::parse`), without reading the core.
    // exigence: RFC8040-4.8-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_unknown_parameter_400() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        let r = send_request(
            &b,
            port,
            "GET",
            "/restconf/data?foo=1",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(r.status, 400, "unknown parameter: {}", r.body);
        assert!(is_restconf_error(&r), "RESTCONF error body: {}", r.body);
        assert_eq!(
            b.core.reads_config(),
            0,
            "the request is not relayed to the core"
        );
        let correct = send_request(
            &b,
            port,
            "GET",
            "/restconf/data?depth=1",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(correct.status, 200, "known parameter: {}", correct.body);
        server.stop().await;
    }

    // A-09: the root, `yang-library-version` and `restconf-state` are relayed to `discovery::process`
    // (the core reads no data for them).
    // exigence: RFC8040-3.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_discovery_relayed() {
        let b = bench();
        let server = https(&b).await;
        let port = server.local_address().port();
        let root = send_request(
            &b,
            port,
            "GET",
            "/restconf",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(root.status, 200, "GET racine: {}", root.body);
        for expected in [
            "ietf-restconf:restconf",
            "data",
            "operations",
            "yang-library-version",
        ] {
            assert!(
                root.body.contains(expected),
                "the root announces {expected}: {}",
                root.body
            );
        }
        let version = send_request(
            &b,
            port,
            "GET",
            "/restconf/yang-library-version",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(
            version.status, 200,
            "yang-library-version: {}",
            version.body
        );
        assert!(
            version.body.contains("2019-01-04"),
            "YANG library version: {}",
            version.body
        );
        let state = send_request(
            &b,
            port,
            "GET",
            "/restconf/data/ietf-restconf-monitoring:restconf-state",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(state.status, 200, "restconf-state: {}", state.body);
        assert!(
            state
                .body
                .contains("urn:ietf:params:restconf:capability:depth:1.0"),
            "announced capabilities: {}",
            state.body
        );
        assert_eq!(
            b.core.reads_config(),
            0,
            "discovery does not go through donnees"
        );
        server.stop().await;
    }

    // A-10: a body larger than the limit returns `413` and nothing is relayed; the gate stays in service.
    // The limit is lowered to 4 KiB so as not to send 16 MiB (contract default value).
    // exigence: BRIEF-TEST-7
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_body_too_large_413() {
        let limits = ListenerLimits {
            message_max_size: 4096,
            ..ListenerLimits::default()
        };
        let b = bench_with_limits(limits);
        let server = https(&b).await;
        let port = server.local_address().port();
        let bulk = format!(
            "{{\"ex:systeme\":{{\"nom-hote\":\"{}\"}}}}",
            "x".repeat(8000)
        );
        let types = [
            ("Content-Type", "application/yang-data+json"),
            ACCEPTED_JSON,
        ];
        let writing = send_request(
            &b,
            port,
            "PUT",
            "/restconf/data/ex:systeme",
            identifiers(),
            &types,
            bulk.as_bytes(),
        )
        .await;
        assert_eq!(
            writing.status, 413,
            "body too large on data: {}",
            writing.body
        );
        let operation = send_request(
            &b,
            port,
            "POST",
            "/restconf/operations/ex:reset",
            identifiers(),
            &types,
            bulk.as_bytes(),
        )
        .await;
        assert_eq!(
            operation.status, 413,
            "body too large on operations: {}",
            operation.body
        );
        assert_eq!(b.core.plans(), 0, "no write relayed");
        assert_eq!(b.core.operations(), 0, "no operation relayed");
        let after = send_request(
            &b,
            port,
            "GET",
            "/restconf/data",
            identifiers(),
            &[ACCEPTED_JSON],
            &[],
        )
        .await;
        assert_eq!(
            after.status, 200,
            "the gate remains in service: {}",
            after.body
        );
        server.stop().await;
    }

    // ---------------------------------------------------------------------------------------
    // NETCONF server
    // ---------------------------------------------------------------------------------------

    // N-01: an SSH session on the subsystem `netconf`: `hello`, then `get-config` relayed to the
    // operations (the fake core is read with the identity and the session number).
    // exigence: RFC6241-2.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_get_config_relays() {
        let b = bench();
        let server = netconf_starts(&b).await;
        let port = server.local_address().port();
        let mut session = netconf_ok(port).await;
        assert_ne!(session.id_session(), 0, "the server gives a session-id");
        let r = session
            .get_config(DatastoreClient::Running, None)
            .await
            .expect("get-config");
        assert!(r.ok, "get-config succeeds: {}", r.raw);
        assert!(
            r.raw.contains(HOST_NAME),
            "the data of the fake core is served: {}",
            r.raw
        );
        assert!(b.core.reads_config() >= 1, "the fake core is called");
        let view = acquire_lock(&b.core.state).last_read.clone();
        let (datastore, _target, name, listener, id) = view.expect("a read recorded");
        assert_eq!(datastore, Datastore::Running);
        assert_eq!((name.as_str(), listener), (USER, Listener::Netconf));
        assert_eq!(
            id,
            Some(session.id_session()),
            "the identity carries the session number"
        );
        let _ = session.close_session().await;
        server.stop().await;
    }

    // N-02: the `hello` advertises `base:1.1`, `:candidate` and `:confirmed-commit:1.1` (intended deviation,
    // decision J4-netconf-capacites) and the whole contract list, without `:url` or `:startup`.
    // exigence: RFC6241-8.1-MUST-2, NSO-NB-NCCAPA-02
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_hello_candidate_and_confirmed_commit() {
        let b = bench();
        let server = netconf_starts(&b).await;
        let port = server.local_address().port();
        let session = netconf_ok(port).await;
        let announced_items = session.capabilities_server().to_vec();
        for expected_value in [
            "urn:ietf:params:netconf:base:1.1",
            "urn:ietf:params:netconf:capability:candidate:1.0",
            "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
        ] {
            assert!(
                announced_items.iter().any(|c| c == expected_value),
                "{expected_value} announced: {announced_items:?}"
            );
        }
        for contract in capabilities_announced("0") {
            if contract.contains("yang-library") {
                continue;
            }
            assert!(
                announced_items.contains(&contract),
                "contract capability missing: {contract}"
            );
        }
        assert!(
            announced_items.iter().any(|c| c.starts_with(
                "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id="
            )),
            "YANG library announced: {announced_items:?}"
        );
        assert_eq!(
            session.version_base(),
            VersionBase::V1_1,
            "base 1.1 negotiated"
        );
        for prohibited in [":url", ":startup", ":notification", ":interleave"] {
            assert!(
                !announced_items
                    .iter()
                    .any(|c| c.contains(&format!("capability{prohibited}"))),
                "{prohibited} is not announced in J4: {announced_items:?}"
            );
        }
        assert_eq!(
            announced_items.len(),
            capabilities_announced("0").len(),
            "neither added nor removed: {announced_items:?}"
        );
        let _ = session.close_session().await;
        server.stop().await;
    }

    // N-03: an unknown user is rejected by SSH, without any NETCONF exchange or open session.
    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_unknown_user_refused() {
        let b = bench();
        let server = netconf_starts(&b).await;
        let port = server.local_address().port();
        let unknown = netconf(port, "unknown", PASSWORD).await;
        assert!(
            matches!(unknown, Err(ClientError::Authentication { .. })),
            "unknown user refused at authentication"
        );
        let bogus = netconf(port, USER, "wrong").await;
        assert!(
            matches!(bogus, Err(ClientError::Authentication { .. })),
            "wrong password refused at authentication"
        );
        assert_eq!(b.context.sessions.count(), 0, "no session is open");
        assert_eq!(b.core.reads_config(), 0, "no exchange with the core");
        // The server always serves a known user.
        let session = netconf_ok(port).await;
        let _ = session.close_session().await;
        server.stop().await;
    }

    // N-04: `shell` and `exec` are rejected on the NETCONF port.
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_shell_and_exec_refused() {
        let b = bench();
        let server = netconf_starts(&b).await;
        let port = server.local_address().port();
        let handle = ssh_connection(port, USER, PASSWORD)
            .await
            .expect("authenticated SSH connection");
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("canal de session");
        channel.request_shell(true).await.expect("demande de shell");
        assert!(
            request_denied(&mut channel).await,
            "shell refused on the NETCONF port"
        );
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("canal de session");
        channel
            .exec(true, "show version")
            .await
            .expect("demande d'exec");
        assert!(
            request_denied(&mut channel).await,
            "exec refused on the NETCONF port"
        );
        assert_eq!(b.core.operations(), 0, "nothing was executed");
        let _ = handle
            .disconnect(Disconnect::ByApplication, "fin du test", "fr")
            .await;
        server.stop().await;
    }

    // N-05: at the end of a session (close-session, then abrupt disconnect) the locks of the fake core
    // are released and the session leaves the registry.
    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_session_end_releases_resources() {
        let b = bench();
        let server = netconf_starts(&b).await;
        let port = server.local_address().port();

        let mut session = netconf_ok(port).await;
        let id = session.id_session();
        let lock = session.lock(DatastoreClient::Running).await.expect("lock");
        assert!(lock.ok, "lock accepted: {}", lock.raw);
        assert_eq!(
            b.core.locks(),
            vec![(id, Datastore::Running)],
            "the lock is held by the session"
        );
        let end = session.close_session().await.expect("close-session");
        assert!(end.ok, "close-session accepted: {}", end.raw);
        wait("lock released after close-session", || {
            b.core.locks().is_empty()
        })
        .await;
        wait("session_terminee after close-session", || {
            b.core.terminated_items().contains(&id)
        })
        .await;
        wait("registry empty after close-session", || {
            b.context.sessions.count() == 0
        })
        .await;

        // Disconnect without close-session: the connection is simply dropped.
        let mut cut_entry = netconf_ok(port).await;
        let id2 = cut_entry.id_session();
        assert_ne!(id, id2, "session number never reused while it lives");
        let lock = cut_entry
            .lock(DatastoreClient::Running)
            .await
            .expect("lock");
        assert!(lock.ok, "lock accepted: {}", lock.raw);
        assert_eq!(b.core.locks(), vec![(id2, Datastore::Running)]);
        drop(cut_entry);
        wait("lock released after outage", || b.core.locks().is_empty()).await;
        wait("session_terminee after outage", || {
            b.core.terminated_items().contains(&id2)
        })
        .await;
        wait("registre vide after outage", || {
            b.context.sessions.count() == 0
        })
        .await;
        server.stop().await;
    }

    // ---------------------------------------------------------------------------------------
    // CLI interactive
    // ---------------------------------------------------------------------------------------

    // L-01: the operational mode prompt is displayed; `show configuration` is relayed to the fake core.
    // The grammar of the contract (§ 6) says `show configuration`: that is the one which is used.
    // exigence: NSO-CLI-MODE-02
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_prompt_and_show_relayed() {
        let b = bench();
        let server = cli_started(&b).await;
        let port = server.local_address().port();
        let mut t = terminal(port).await.expect("session CLI");
        t.read_until("nos# ")
            .await
            .expect("operational mode prompt");
        assert!(
            !t.received.contains("nos(config)#"),
            "the CLI starts in operational mode: {}",
            t.received
        );
        t.send("show configuration\r").await;
        t.read_until(HOST_NAME)
            .await
            .expect("the data of the fake core is displayed");
        assert!(b.core.reads_config() >= 1, "the fake core is called");
        let view = acquire_lock(&b.core.state).last_read.clone();
        let (datastore, _target, name, listener, session) = view.expect("a read recorded");
        assert_eq!(datastore, Datastore::Running);
        assert_eq!((name.as_str(), listener), (USER, Listener::Cli));
        assert!(
            session.is_some_and(|s| s != 0),
            "the CLI has a session number"
        );
        t.close().await;
        server.stop().await;
    }

    // L-02: an unknown user is rejected by SSH, without prompt or session.
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_unknown_user_refused() {
        let b = bench();
        let server = cli_started(&b).await;
        let port = server.local_address().port();
        let denial = ssh_connection(port, "unknown", PASSWORD).await;
        assert!(denial.is_err(), "unknown user refused");
        let denial = ssh_connection(port, USER, "wrong").await;
        assert!(denial.is_err(), "wrong password refused");
        assert_eq!(b.context.sessions.count(), 0, "no session open");
        assert_eq!(b.core.reads_config(), 0, "no call to the core");
        let mut t = terminal(port).await.expect("a known user is served");
        t.read_until("nos# ")
            .await
            .expect("prompt for a known user");
        t.close().await;
        server.stop().await;
    }

    // L-03: `exit` closes the session cleanly: the client sees the end of the channel, the registry and the
    // fake core are notified.
    // exigence: NSO-CLI-MODE-08
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_exit_closed_cleanly() {
        let b = bench();
        let server = cli_started(&b).await;
        let port = server.local_address().port();
        let mut t = terminal(port).await.expect("session CLI");
        t.read_until("nos# ").await.expect("invite");
        let opened_items = b.context.sessions.list_entries();
        assert_eq!(opened_items.len(), 1, "one session open");
        let id = opened_items[0].id;
        t.send("exit\r").await;
        assert!(t.wait_end().await, "the channel is closed after exit");
        wait("session_terminee after exit", || {
            b.core.terminated_items().contains(&id)
        })
        .await;
        wait("registre vide after exit", || {
            b.context.sessions.count() == 0
        })
        .await;
        t.close().await;
        server.stop().await;
    }

    // L-04: NETCONF and CLI started together with the same SSH configuration (same host key, same
    // algorithms), one session of each at the same time, without interference.
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_and_cli_same_ssh_configuration() {
        let b = bench();
        let model = b.config_ssh(0);
        let server_netconf = nos_north::netconf_server::start(&model, b.context.clone())
            .await
            .expect("NETCONF gate");
        let server_cli = nos_north::cli_interactive::start(&model, b.context.clone())
            .await
            .expect("CLI gate");
        let (port_netconf, port_cli) = (
            server_netconf.local_address().port(),
            server_cli.local_address().port(),
        );
        assert_ne!(port_netconf, port_cli, "deux ports distincts");

        let mut netconf = netconf_ok(port_netconf).await;
        let mut t = terminal(port_cli).await.expect("session CLI");
        t.read_until("nos# ").await.expect("invite");
        assert_eq!(
            b.context.sessions.count(),
            2,
            "two sessions at the same time"
        );
        let ids: Vec<u32> = b
            .context
            .sessions
            .list_entries()
            .iter()
            .map(|i| i.id)
            .collect();
        assert_ne!(ids[0], ids[1], "distinct session numbers (shared registry)");

        let r = netconf
            .get_config(DatastoreClient::Running, None)
            .await
            .expect("get-config");
        assert!(
            r.ok && r.raw.contains(HOST_NAME),
            "NETCONF responds: {}",
            r.raw
        );
        t.send("show configuration\r").await;
        t.read_until(HOST_NAME)
            .await
            .expect("the CLI responds at the same time");

        // Closing one does not affect the other.
        let _ = netconf.close_session().await;
        wait("NETCONF session removed", || {
            b.context.sessions.count() == 1
        })
        .await;
        t.send("show configuration\r").await;
        t.read_until(HOST_NAME)
            .await
            .expect("the CLI still responds");
        t.close().await;
        server_netconf.stop().await;
        server_cli.stop().await;
    }

    // ---------------------------------------------------------------------------------------
    // Common lifecycle
    // ---------------------------------------------------------------------------------------

    // S-01: on shutdown, the sessions of the three listeners are closed (locks released), the listeners
    // released, and no more connections accepted.
    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_clean_all_listeners() {
        let b = bench();
        let listeners: Listeners = bound(
            "start of the gates",
            start_listeners(&b.config_listeners(0, 0, 0), b.context.clone()),
        )
        .await
        .expect("start of the three gates");
        let (https_a, netconf_a, cli_a) = (
            listeners.https_address(),
            listeners.netconf_address(),
            listeners.cli_address(),
        );
        let is_open = send_request(
            &b,
            https_a.port(),
            "GET",
            "/.well-known/host-meta",
            None,
            &[],
            &[],
        )
        .await;
        assert_eq!(is_open.status, 200, "the HTTPS gate serves before shutdown");
        let mut session = netconf_ok(netconf_a.port()).await;
        let id_netconf = session.id_session();
        let lock = session.lock(DatastoreClient::Running).await.expect("lock");
        assert!(lock.ok, "lock accepted: {}", lock.raw);
        let mut t = terminal(cli_a.port()).await.expect("session CLI");
        t.read_until("nos# ").await.expect("invite");
        assert_eq!(b.context.sessions.count(), 2);
        let id_cli = b
            .context
            .sessions
            .list_entries()
            .iter()
            .map(|i| i.id)
            .find(|i| *i != id_netconf)
            .expect("CLI session");

        bound("shutdown of the gates", listeners.stop()).await;

        for (name, a) in [("HTTPS", https_a), ("NETCONF", netconf_a), ("CLI", cli_a)] {
            assert!(
                TcpStream::connect(a).await.is_err(),
                "no connection accepted any more on the gate {name}"
            );
            assert!(
                std::net::TcpListener::bind(a).is_ok(),
                "the listener of the gate {name} is released"
            );
        }
        assert!(
            session
                .get_config(DatastoreClient::Running, None)
                .await
                .is_err(),
            "the NETCONF session is closed"
        );
        assert!(t.wait_end().await, "the CLI session is closed");
        wait("sessions terminated", || {
            let end = b.core.terminated_items();
            end.contains(&id_netconf) && end.contains(&id_cli)
        })
        .await;
        assert!(b.core.locks().is_empty(), "the locks are released");
        wait("registre vide", || b.context.sessions.count() == 0).await;
    }

    // S-02: a listener without its encryption material (certificate, private key or host key missing)
    // refuses to start, with a typed error, without ever listening in clear.
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn listener_without_encryption_hardware_denied() {
        let b = bench();
        let absent = b.folder.file("absent");

        // HTTPS: certificate missing, then private key missing.
        let mut without_certificate = b.tls.clone();
        without_certificate.certificate = absent.clone();
        let mut without_key = b.tls.clone();
        without_key.private_key = absent.clone();
        for (what, tls) in [
            ("certificat", without_certificate),
            ("private key", without_key),
        ] {
            let port = port_free();
            let r = start_https(address(port), &tls, b.context.clone()).await;
            assert!(is_tls(&r), "HTTPS without {what}: Tls error expected");
            assert!(
                TcpStream::connect(address(port)).await.is_err(),
                "no plain fallback on HTTPS without {what}"
            );
        }

        // SSH: no host key, then unreadable host key, for NETCONF and for the CLI.
        let without_host_key = ConfigSsh::new_value(address(port_free()), Vec::new());
        let absent_key = ConfigSsh::new_value(
            address(port_free()),
            vec![HostKey {
                algorithm: "ssh-ed25519".to_owned(),
                path: absent.clone(),
            }],
        );
        for (what, config) in [
            ("no host key", without_host_key),
            ("absent host key", absent_key),
        ] {
            let r = nos_north::netconf_server::start(&config, b.context.clone()).await;
            assert!(is_tls(&r), "NETCONF with {what}: Tls error expected");
            assert!(
                TcpStream::connect(config.address).await.is_err(),
                "no listening on NETCONF with {what}"
            );
            let r = nos_north::cli_interactive::start(&config, b.context.clone()).await;
            assert!(is_tls(&r), "CLI with {what}: Tls error expected");
            assert!(
                TcpStream::connect(config.address).await.is_err(),
                "no listening on la CLI with {what}"
            );
        }

        // Grouped start: the CLI host key is missing; the listeners already open are stopped.
        let (p_https, p_netconf, p_cli) = (port_free(), port_free(), port_free());
        let mut config = b.config_listeners(p_https, p_netconf, p_cli);
        config.cli = ConfigSsh::new_value(address(p_cli), Vec::new());
        let r = start_listeners(&config, b.context.clone()).await;
        assert!(
            is_tls(&r),
            "grouped start without the CLI host key: Tls error expected"
        );
        for (name, p) in [("HTTPS", p_https), ("NETCONF", p_netconf), ("CLI", p_cli)] {
            assert!(
                TcpStream::connect(address(p)).await.is_err(),
                "the gate {name} does not listen after the failed grouped start"
            );
        }
    }

    // S-03: a port already taken returns a typed error that names the listener, and the listeners already started
    // are stopped (their ports are free).
    // exigence: BRIEF-TEST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn port_already_taken_stops_others() {
        let b = bench();

        // The CLI is the last listener started: HTTPS and NETCONF must be stopped.
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("port in use");
        let p_cli = occupied
            .local_addr()
            .expect("address of the port in use")
            .port();
        let (p_https, p_netconf) = (port_free(), port_free());
        let r = start_listeners(
            &b.config_listeners(p_https, p_netconf, p_cli),
            b.context.clone(),
        )
        .await;
        match r {
            Err(NorthError::Tls { reason }) => assert!(
                reason.to_lowercase().contains("cli"),
                "the error names the gate CLI: {reason}"
            ),
            Err(other) => panic!("Tls error expected for a port already taken: {other}"),
            Ok(_) => panic!("startup on a port already taken must fail"),
        }
        for (name, p) in [("HTTPS", p_https), ("NETCONF", p_netconf)] {
            assert!(
                TcpStream::connect(address(p)).await.is_err(),
                "the gate {name} already started is stopped"
            );
            assert!(
                std::net::TcpListener::bind(address(p)).is_ok(),
                "the port of the gate {name} is released"
            );
        }
        drop(occupied);

        // NETCONF taken: HTTPS, started before, is stopped; the CLI is not started.
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("port in use");
        let p_netconf = occupied
            .local_addr()
            .expect("address of the port in use")
            .port();
        let (p_https, p_cli) = (port_free(), port_free());
        let r = start_listeners(
            &b.config_listeners(p_https, p_netconf, p_cli),
            b.context.clone(),
        )
        .await;
        match r {
            Err(NorthError::Tls { reason }) => assert!(
                reason.to_lowercase().contains("netconf"),
                "the error names the gate NETCONF: {reason}"
            ),
            Err(other) => panic!("Tls error expected for a port already taken: {other}"),
            Ok(_) => panic!("startup on a port already taken must fail"),
        }
        for (name, p) in [("HTTPS", p_https), ("CLI", p_cli)] {
            assert!(
                TcpStream::connect(address(p)).await.is_err(),
                "the gate {name} does not listen after the failure"
            );
        }
        drop(occupied);
    }

    // S-04: beyond the SSH session limit, the excess connection is refused cleanly and the existing
    // sessions continue; a freed slot can be taken again.
    // exigence: BRIEF-TEST-7
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ssh_session_limit() {
        let limits = ListenerLimits {
            sessions_max: 2,
            ..ListenerLimits::default()
        };
        let b = bench_with_limits(limits);
        let server = netconf_starts(&b).await;
        let port = server.local_address().port();

        let mut first_one = netconf_ok(port).await;
        let second = netconf_ok(port).await;
        assert_eq!(b.context.sessions.count(), 2, "deux sessions ouvertes");
        let too_many = netconf(port, USER, PASSWORD).await;
        assert!(too_many.is_err(), "the third session is refused");
        assert_eq!(
            b.context.sessions.count(),
            2,
            "the extra session is not counted"
        );
        let r = first_one
            .get_config(DatastoreClient::Running, None)
            .await
            .expect("existing sessions continue");
        assert!(r.ok, "get-config on an existing session: {}", r.raw);

        let _ = second.close_session().await;
        wait("freed slot", || b.context.sessions.count() == 1).await;
        let resumption = netconf_ok(port).await;
        assert_eq!(b.context.sessions.count(), 2, "the freed slot is reused");
        let _ = resumption.close_session().await;
        let _ = first_one.close_session().await;
        server.stop().await;
    }
}
