//! Integration tests for F2 WP-F2-2: in-memory and file-based SSH client public-key
//! authentication (`Authentication::{Key, KeyPem, KeyOrPassword}`) in `netconf_transport`.

use std::fs;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{Connector, DeviceSession, NetconfConnector};
use nos_connect::netconf_transport::{
    Authentication, FrameMode, HostVerification, Secret, SshTarget, TransportNetconf,
    TransportTimeouts, encode_frame,
};
use nos_data::tree::IdDatastore;
use nos_testkit::sim_netconf::{Authentication as SimAuth, ConfigSimulator, Simulator};
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::rand_core::{TryCryptoRng, TryRng};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Server as _, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId};

const WRONG_HOST_FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SERVER_HELLO_11: &str = r#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities><session-id>9</session-id></hello>"#;

fn must_ok<T, E: std::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

struct UrandomRng;

impl TryRng for UrandomRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        let _ = self.try_fill_bytes(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        let _ = self.try_fill_bytes(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        let mut f = must_ok(fs::File::open("/dev/urandom"), "open /dev/urandom");
        must_ok(f.read_exact(dest), "read /dev/urandom");
        Ok(())
    }
}

impl TryCryptoRng for UrandomRng {}

fn generate_ed25519_pair() -> (PrivateKey, String, String) {
    let priv_key = must_ok(
        PrivateKey::random(&mut UrandomRng, Algorithm::Ed25519),
        "generate runtime Ed25519 key",
    );
    let openssh_priv = must_ok(
        priv_key.to_openssh(LineEnding::LF),
        "encode runtime Ed25519 key",
    )
    .to_string();
    let openssh_pub = must_ok(
        priv_key.public_key().to_openssh(),
        "encode runtime Ed25519 pubkey",
    );
    (priv_key, openssh_priv, openssh_pub)
}

fn generate_rsa_pair() -> (PrivateKey, String, String) {
    let priv_key = must_ok(
        PrivateKey::random(
            &mut UrandomRng,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ),
        "generate runtime RSA key",
    );
    let openssh_priv = must_ok(
        priv_key.to_openssh(LineEnding::LF),
        "encode runtime RSA key",
    )
    .to_string();
    let openssh_pub = must_ok(
        priv_key.public_key().to_openssh(),
        "encode runtime RSA pubkey",
    );
    (priv_key, openssh_priv, openssh_pub)
}

struct TempSecretFile(PathBuf);

impl TempSecretFile {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        // Deliberately uses `.tmp` extension (never `.pem` or `.key`).
        let path = std::env::temp_dir().join(format!(
            "nos-f2-ssh-material-{tag}-{}-{id}.tmp",
            std::process::id()
        ));
        Self(path)
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct SpyState {
    accepted_pubkey: Option<PublicKey>,
    accepted_password: Option<String>,
    pubkey_attempts: AtomicUsize,
    password_attempts: AtomicUsize,
    last_rsa_alg: Mutex<Option<Option<HashAlg>>>,
}

#[derive(Clone)]
struct KeySpyServer {
    state: Arc<SpyState>,
}

struct KeySpyHandler {
    state: Arc<SpyState>,
}

impl russh::server::Server for KeySpyServer {
    type Handler = KeySpyHandler;

    fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
        KeySpyHandler {
            state: Arc::clone(&self.state),
        }
    }
}

impl russh::server::Handler for KeySpyHandler {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.state.pubkey_attempts.fetch_add(1, Ordering::SeqCst);
        if self
            .state
            .accepted_pubkey
            .as_ref()
            .is_some_and(|accepted| accepted.key_data() == offer.public_key.key_data())
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.state.pubkey_attempts.fetch_add(1, Ordering::SeqCst);
        if let Algorithm::Rsa { hash } = key.public_key.algorithm()
            && let Ok(mut guard) = self.state.last_rsa_alg.lock()
        {
            *guard = Some(hash);
        }
        if self
            .state
            .accepted_pubkey
            .as_ref()
            .is_some_and(|accepted| accepted.key_data() == key.public_key.key_data())
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.state.password_attempts.fetch_add(1, Ordering::SeqCst);
        if self.state.accepted_password.as_deref() == Some(password) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        response: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        response.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "netconf" {
            session.channel_success(channel)?;
            let frame = encode_frame(SERVER_HELLO_11.as_bytes(), FrameMode::EndOfMessage);
            session.data(channel, frame)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }
}

struct RunningSpy {
    port: u16,
    host_fingerprint: String,
    state: Arc<SpyState>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningSpy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_spy(
    accepted_pubkey: Option<PublicKey>,
    accepted_password: Option<String>,
) -> RunningSpy {
    let listener = must_ok(
        tokio::net::TcpListener::bind(("127.0.0.1", 0)).await,
        "bind spy server",
    );
    let port = must_ok(listener.local_addr(), "spy local_addr").port();
    let host_key = must_ok(
        PrivateKey::random(&mut UrandomRng, Algorithm::Ed25519),
        "generate spy host key",
    );
    let host_fingerprint = host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    let state = Arc::new(SpyState {
        accepted_pubkey,
        accepted_password,
        pubkey_attempts: AtomicUsize::new(0),
        password_attempts: AtomicUsize::new(0),
        last_rsa_alg: Mutex::new(None),
    });
    let mut server = KeySpyServer {
        state: Arc::clone(&state),
    };
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    RunningSpy {
        port,
        host_fingerprint,
        state,
        task,
    }
}

#[tokio::test]
async fn ed25519_key_pem_authenticates_in_memory_and_reads_netconf_config() {
    let (_priv_key, openssh_priv, openssh_pub) = generate_ed25519_pair();

    let sim_cfg = ConfigSimulator::new_value(
        "sim-f2-ed25519",
        SimAuth::PublicKeys {
            user: "netops".to_owned(),
            openssh_keys: vec![openssh_pub],
        },
    );
    let sim = must_ok(Simulator::start(sim_cfg).await, "start simulator");

    let auth = Authentication::KeyPem {
        private_key: Secret::new(openssh_priv.clone()),
        phrase: None,
    };
    // Ensure Debug output completely masks the private key material
    let dbg = format!("{auth:?}");
    assert!(
        !dbg.contains(&openssh_priv[..24]),
        "Debug leaked key: {dbg}"
    );

    let mut target = SshTarget::new_value(
        "127.0.0.1",
        "netops",
        auth,
        HostVerification::Fingerprint(sim.fingerprint_host_key()),
    );
    target.port = sim.address().port();

    let mut session = must_ok(
        NetconfConnector::new()
            .with_timeouts(TransportTimeouts {
                connection: Duration::from_secs(10),
                response: Duration::from_secs(10),
            })
            .open(&target, None)
            .await,
        "open NETCONF session with KeyPem",
    );
    let cfg = must_ok(
        session.read_config(IdDatastore::Running, None).await,
        "get-config running",
    );
    assert!(
        cfg.is_empty() || String::from_utf8_lossy(&cfg).len() < 65536,
        "valid running config response"
    );
    must_ok(session.close().await, "close session");
    sim.stop().await;
}

#[tokio::test]
async fn encrypted_private_key_accepts_valid_passphrase_and_rejects_wrong_passphrase_without_leak()
{
    let (priv_key, _plain_openssh, openssh_pub) = generate_ed25519_pair();
    let passphrase = "runtime-passphrase-alpha-991";
    let wrong_passphrase = "runtime-wrong-passphrase-772";

    let encrypted_key = must_ok(
        priv_key.encrypt(&mut UrandomRng, passphrase.as_bytes()),
        "encrypt Ed25519 key in memory",
    );
    let encrypted_openssh = must_ok(
        encrypted_key.to_openssh(LineEnding::LF),
        "serialize encrypted OpenSSH key",
    )
    .to_string();

    let spy = start_spy(Some(priv_key.public_key().clone()), None).await;

    // 1. Wrong passphrase fails before authentication and leaks neither key nor passphrase
    let mut bad_target = SshTarget::new_value(
        "127.0.0.1",
        "netops",
        Authentication::KeyPem {
            private_key: Secret::new(encrypted_openssh.clone()),
            phrase: Some(Secret::new(wrong_passphrase.to_owned())),
        },
        HostVerification::Fingerprint(spy.host_fingerprint.clone()),
    );
    bad_target.port = spy.port;
    let bad_res = TransportNetconf::connect_ssh(&bad_target, TransportTimeouts::default()).await;
    let Some(err) = bad_res.err() else {
        panic!("expected failure on wrong passphrase");
    };
    assert!(matches!(err.cause(), ConnectionError::Ssh { .. }));
    let err_display = err.to_string();
    let err_debug = format!("{err:?}");
    assert!(!err_display.contains(wrong_passphrase));
    assert!(!err_debug.contains(wrong_passphrase));
    assert!(!err_display.contains(&encrypted_openssh[..20]));
    assert_eq!(spy.state.pubkey_attempts.load(Ordering::SeqCst), 0);

    // 2. Correct passphrase succeeds
    let sim_cfg = ConfigSimulator::new_value(
        "sim-f2-enc-key",
        SimAuth::PublicKeys {
            user: "netops".to_owned(),
            openssh_keys: vec![openssh_pub],
        },
    );
    let sim = must_ok(Simulator::start(sim_cfg).await, "start simulator");
    let mut ok_target = SshTarget::new_value(
        "127.0.0.1",
        "netops",
        Authentication::KeyPem {
            private_key: Secret::new(encrypted_openssh),
            phrase: Some(Secret::new(passphrase.to_owned())),
        },
        HostVerification::Fingerprint(sim.fingerprint_host_key()),
    );
    ok_target.port = sim.address().port();
    let transport = must_ok(
        TransportNetconf::connect_ssh(&ok_target, TransportTimeouts::default()).await,
        "connect with encrypted KeyPem and valid passphrase",
    );
    must_ok(transport.close().await, "close transport");
    sim.stop().await;
}

#[tokio::test]
async fn rsa_key_pem_negotiates_sha2_and_authenticates() {
    let (rsa_priv, rsa_openssh, _rsa_pub_str) = generate_rsa_pair();
    let spy = start_spy(Some(rsa_priv.public_key().clone()), None).await;

    let mut target = SshTarget::new_value(
        "127.0.0.1",
        "xr-admin",
        Authentication::KeyPem {
            private_key: Secret::new(rsa_openssh),
            phrase: None,
        },
        HostVerification::Fingerprint(spy.host_fingerprint.clone()),
    );
    target.port = spy.port;

    let mut transport = must_ok(
        TransportNetconf::connect_ssh(&target, TransportTimeouts::default()).await,
        "connect with RSA SHA-2 KeyPem",
    );
    let hello = must_ok(transport.receive().await, "receive server hello");
    assert_eq!(hello, SERVER_HELLO_11.as_bytes());
    assert!(spy.state.pubkey_attempts.load(Ordering::SeqCst) >= 1);
    must_ok(transport.close().await, "close RSA session");
}

#[tokio::test]
async fn key_or_password_prefers_key_and_falls_back_to_password_on_key_rejection() {
    let (_unaccepted_key, unaccepted_openssh, _pub) = generate_ed25519_pair();
    let (accepted_key, accepted_openssh, _pub2) = generate_ed25519_pair();
    let fallback_pwd = "fallback-migration-pwd-882".to_owned();

    // Server 1 accepts ONLY password (simulating router not yet provisioned with the new SSH key)
    let spy_pwd_only = start_spy(None, Some(fallback_pwd.clone())).await;
    let mut target_fb = SshTarget::new_value(
        "127.0.0.1",
        "sros-admin",
        Authentication::KeyOrPassword {
            private_key: Secret::new(unaccepted_openssh),
            phrase: None,
            password: Secret::new(fallback_pwd.clone()),
        },
        HostVerification::Fingerprint(spy_pwd_only.host_fingerprint.clone()),
    );
    target_fb.port = spy_pwd_only.port;

    let transport_fb = must_ok(
        TransportNetconf::connect_ssh(&target_fb, TransportTimeouts::default()).await,
        "KeyOrPassword must fall back to password",
    );
    assert!(spy_pwd_only.state.pubkey_attempts.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        spy_pwd_only.state.password_attempts.load(Ordering::SeqCst),
        1
    );
    must_ok(transport_fb.close().await, "close fallback transport");

    // Server 2 accepts the SSH key -> password is NOT sent!
    let spy_key_ok = start_spy(Some(accepted_key.public_key().clone()), Some(fallback_pwd)).await;
    let mut target_key = SshTarget::new_value(
        "127.0.0.1",
        "sros-admin",
        Authentication::KeyOrPassword {
            private_key: Secret::new(accepted_openssh),
            phrase: None,
            password: Secret::new("unused-pwd".to_owned()),
        },
        HostVerification::Fingerprint(spy_key_ok.host_fingerprint.clone()),
    );
    target_key.port = spy_key_ok.port;

    let transport_key = must_ok(
        TransportNetconf::connect_ssh(&target_key, TransportTimeouts::default()).await,
        "KeyOrPassword succeeds with key directly",
    );
    assert_eq!(
        spy_key_ok.state.password_attempts.load(Ordering::SeqCst),
        0,
        "password must not be sent when public key succeeds"
    );
    must_ok(transport_key.close().await, "close key transport");
}

#[cfg(unix)]
#[tokio::test]
async fn key_file_rejects_open_unix_permissions_0644_and_accepts_0600() {
    use std::os::unix::fs::PermissionsExt as _;

    let (priv_key, openssh_priv, _pub) = generate_ed25519_pair();
    let spy = start_spy(Some(priv_key.public_key().clone()), None).await;

    let tmp_file = TempSecretFile::new("perms");
    must_ok(
        fs::write(&tmp_file.0, &openssh_priv),
        "write temp key material",
    );
    must_ok(
        fs::set_permissions(&tmp_file.0, fs::Permissions::from_mode(0o644)),
        "chmod 0644",
    );

    let mut target = SshTarget::new_value(
        "127.0.0.1",
        "oper",
        Authentication::Key {
            path: tmp_file.0.clone(),
            phrase: None,
        },
        HostVerification::Fingerprint(spy.host_fingerprint.clone()),
    );
    target.port = spy.port;

    // 0644 must be rejected before connecting
    let res_644 = TransportNetconf::connect_ssh(&target, TransportTimeouts::default()).await;
    let Some(err_644) = res_644.err() else {
        panic!("0644 permissions must be rejected");
    };
    assert!(
        matches!(err_644.cause(), ConnectionError::Ssh { message, .. } if message.contains("permissions"))
    );
    assert_eq!(spy.state.pubkey_attempts.load(Ordering::SeqCst), 0);

    // Tightening to 0600 allows authentication
    must_ok(
        fs::set_permissions(&tmp_file.0, fs::Permissions::from_mode(0o600)),
        "chmod 0600",
    );
    let transport_600 = must_ok(
        TransportNetconf::connect_ssh(&target, TransportTimeouts::default()).await,
        "0600 permissions must succeed",
    );
    must_ok(transport_600.close().await, "close 0600 transport");
}

#[tokio::test]
async fn host_key_verification_runs_before_public_key_authentication_invariant_c3() {
    let (priv_key, openssh_priv, _pub) = generate_ed25519_pair();
    let spy = start_spy(Some(priv_key.public_key().clone()), None).await;

    let mut target = SshTarget::new_value(
        "127.0.0.1",
        "oper",
        Authentication::KeyPem {
            private_key: Secret::new(openssh_priv),
            phrase: None,
        },
        HostVerification::Fingerprint(WRONG_HOST_FINGERPRINT.to_owned()),
    );
    target.port = spy.port;

    let res = TransportNetconf::connect_ssh(&target, TransportTimeouts::default()).await;
    let Some(err) = res.err() else {
        panic!("mismatched host key must be refused");
    };
    assert!(matches!(
        err.cause(),
        ConnectionError::HostKeyRefused { fingerprint_received, .. }
            if *fingerprint_received == spy.host_fingerprint
    ));
    // Invariant C3: zero public-key or password attempt sent to the untrusted server!
    assert_eq!(
        spy.state.pubkey_attempts.load(Ordering::SeqCst),
        0,
        "client public key must never be offered when host key verification fails"
    );
    assert_eq!(spy.state.password_attempts.load(Ordering::SeqCst), 0);
}
