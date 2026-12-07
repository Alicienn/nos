//! Locked acceptance tests (WP411T): TLS base (`rustls`) and authentication of the HTTPS
//! listeners of `nos-north` (`tls.rs`).
//!
//! Written against the FINAL WP402 CONTRACT (§ 2 "Common base", § 10): `config_server`,
//! `name_from_certificate`, `ConfigTls`, `Identity`, `Authenticator`.
//!
//! # Setup
//!
//! - Certificates and keys **generated during the test** by `rcgen` (authority, server certificate,
//!   client certificates), written to a unique temporary folder deleted by a `Drop` guard
//!   (private key in `0600`). No secret in the repository; passwords drawn at random.
//! - A small test HTTPS server (`tokio-rustls`, minimal HTTP/1.1 written here) is set up with
//!   `config_server`: it reads the `Authorization` header (Basic) or the client certificate, calls
//!   a `Authenticator`, and answers `200` or `401` (`WWW-Authenticate: Basic`). It hands to a
//!   "handler" (the list `identities`) each `Identity` obtained. All tests that set it up
//!   go through `config_server`: they are red as long as WP411 is not written.
//! - The client is `tokio-rustls` (TLS 1.2 or 1.3 at choice); TLS 1.0 and 1.1, which `rustls` cannot
//!   speak, are tested with a `ClientHello` written by hand.
//!
//! # Deviations and choices (see also the report `agentwork/reports/wp411t.md`)
//!
//! - The HTTP tests use a **test authenticator** (`AuthTest`, in memory): the body of
//!   `LocalAuthenticator` is written by WP425, which comes **after** WP411. The name taken from the
//!   certificate, however, goes through the real `name_from_certificate`.
//! - T-22 and T-23 (identity cache) are taken over by WP425T (the cache lives in
//!   `LocalAuthenticator`): their code is in the report `agentwork/reports/wp411t.md`.

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_north::errors::NorthError;
    use nos_north::tls::{
        Authenticator, CertificateNameRule, ConfigTls, Identity, Listener, Method, PlaintextKind,
        config_server, name_from_certificate,
    };
    use proptest::prelude::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ProtocolVersion, RootCertStore, SupportedProtocolVersion};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    // ------------------------------------------------------------------------------------------
    // General tools
    // ------------------------------------------------------------------------------------------

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Unique temporary folder, deleted at the end of the test.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path =
                std::env::temp_dir().join(format!("nos-tls-{}-{n}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Folder(path)
        }

        fn write(&self, name: &str, content: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, content).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// "Random" hexadecimal text (clock, process, counter): passwords and test markers,
    /// never written to the repository.
    fn random_hex(bytes: usize) -> String {
        let mut state = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
            ^ (u64::from(std::process::id()) << 32)
            ^ COUNTER
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut output = String::new();
        for _ in 0..bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            output.push_str(&format!("{:02x}", (state >> 24) as u8));
        }
        output
    }

    fn fingerprint_hex(der: &[u8]) -> String {
        Sha256::digest(der)
            .iter()
            .map(|o| format!("{o:02x}"))
            .collect()
    }

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn base64_encoder(bytes: &[u8]) -> String {
        let mut output = String::new();
        for block in bytes.chunks(3) {
            let b = [
                block[0],
                block.get(1).copied().unwrap_or(0),
                block.get(2).copied().unwrap_or(0),
            ];
            let v = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            output.push(ALPHABET[(v >> 18) as usize & 63] as char);
            output.push(ALPHABET[(v >> 12) as usize & 63] as char);
            output.push(if block.len() > 1 {
                ALPHABET[(v >> 6) as usize & 63] as char
            } else {
                '='
            });
            output.push(if block.len() > 2 {
                ALPHABET[v as usize & 63] as char
            } else {
                '='
            });
        }
        output
    }

    /// Strict decoding (no whitespace); `None` if invalid.
    fn base64_decoder(text: &str) -> Option<Vec<u8>> {
        let bytes = text.as_bytes();
        if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
            return None;
        }
        let mut output = Vec::new();
        for block in bytes.chunks(4) {
            let mut v = 0u32;
            let mut padding = 0;
            for &c in block {
                let x = if c == b'=' {
                    padding += 1;
                    0
                } else {
                    if padding > 0 {
                        return None;
                    }
                    ALPHABET.iter().position(|&a| a == c)? as u32
                };
                v = (v << 6) | x;
            }
            output.push((v >> 16) as u8);
            if padding < 2 {
                output.push((v >> 8) as u8);
            }
            if padding < 1 {
                output.push(v as u8);
            }
        }
        Some(output)
    }

    // ------------------------------------------------------------------------------------------
    // Test certificates (rcgen)
    // ------------------------------------------------------------------------------------------

    struct Authority {
        cert: rcgen::Certificate,
        emitter: Issuer<'static, KeyPair>,
    }

    fn new_authority(cn: &str) -> Authority {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, cn);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        Authority {
            cert,
            emitter: Issuer::new(params, key),
        }
    }

    type Date = (i32, u8, u8);
    type Period = (Date, Date);

    /// A leaf certificate and its private key (PKCS#8, DER).
    struct Leaf {
        pem: String,
        der: Vec<u8>,
        pem_key: String,
        der_key: Vec<u8>,
    }

    fn leaf(
        ca: &Authority,
        cn: Option<&str>,
        without: Vec<SanType>,
        client: bool,
        validity: Option<Period>,
    ) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        match cn {
            Some(cn) => params.distinguished_name.push(DnType::CommonName, cn),
            None => params
                .distinguished_name
                .push(DnType::OrganizationName, "Test without common name"),
        }
        params.subject_alt_names = without;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![if client {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        if let Some((start, end)) = validity {
            params.not_before = date_time_ymd(start.0, start.1, start.2);
            params.not_after = date_time_ymd(end.0, end.1, end.2);
        }
        let cert = params.signed_by(&key, &ca.emitter).unwrap();
        Leaf {
            pem: cert.pem(),
            der: cert.der().as_ref().to_vec(),
            pem_key: key.serialize_pem(),
            der_key: key.serialize_der(),
        }
    }

    fn san_dns(name: &str) -> SanType {
        SanType::DnsName(name.try_into().unwrap())
    }

    fn san_mail(name: &str) -> SanType {
        SanType::Rfc822Name(name.try_into().unwrap())
    }

    /// Environment of a server: config files and what the client needs.
    struct Env {
        _folder: Folder,
        config: ConfigTls,
        root: CertificateDer<'static>,
        cert_server_der: Vec<u8>,
        clients: Option<Authority>,
    }

    fn env_server() -> Env {
        let folder = Folder::new();
        let ca = new_authority("Test authority");
        let server = leaf(
            &ca,
            Some("localhost"),
            vec![san_dns("localhost")],
            false,
            None,
        );
        let certificate = folder.write("serveur.pem", server.pem.as_bytes(), 0o644);
        let key = folder.write("serveur.cle", server.pem_key.as_bytes(), 0o600);
        Env {
            config: ConfigTls::new_value(certificate, key),
            root: ca.cert.der().clone(),
            cert_server_der: server.der,
            clients: None,
            _folder: folder,
        }
    }

    /// Server that accepts client certificates signed by an authority specific to this test.
    fn env_with_clients(rules: Vec<CertificateNameRule>, require: bool) -> Env {
        let mut env = env_server();
        let ca_clients = new_authority("Client authority");
        let path = env
            ._folder
            .write("clients.pem", ca_clients.cert.pem().as_bytes(), 0o644);
        env.config.client_authorities = Some(path);
        env.config.name_rules = rules;
        env.config.require_client_certificate = require;
        env.clients = Some(ca_clients);
        env
    }

    fn client_tls(
        roots: &[CertificateDer<'static>],
        versions: &[&'static SupportedProtocolVersion],
        certificate: Option<&Leaf>,
    ) -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut store = RootCertStore::empty();
        for root in roots {
            store.add(root.clone()).unwrap();
        }
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(store);
        let config = match certificate {
            Some(f) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from(f.der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(f.der_key.clone())),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        Arc::new(config)
    }

    fn all_clients(env: &Env, certificate: Option<&Leaf>) -> Arc<ClientConfig> {
        client_tls(
            std::slice::from_ref(&env.root),
            rustls::ALL_VERSIONS,
            certificate,
        )
    }

    // ------------------------------------------------------------------------------------------
    // Test authenticator (in memory) and test HTTPS server
    // ------------------------------------------------------------------------------------------

    /// In-memory authenticator: passwords in clear text (test values), certificate name taken
    /// by the real `name_from_certificate`.
    struct AuthTest {
        users: Vec<(String, String)>,
        rules: Vec<CertificateNameRule>,
    }

    fn denial() -> NorthError {
        NorthError::Authentication {
            reason: "refused".to_owned(),
        }
    }

    impl Authenticator for AuthTest {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if self.users.iter().any(|(n, m)| n == name && m == password) {
                Ok(Identity::new_value(
                    name,
                    Method::Password,
                    address,
                    listener,
                ))
            } else {
                Err(denial())
            }
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denial())
        }

        fn identity_from_certificate(
            &self,
            der: &[u8],
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            let name = name_from_certificate(der, &self.rules).ok_or_else(denial)?;
            if self.users.iter().any(|(n, _)| *n == name) {
                Ok(Identity::new_value(
                    &name,
                    Method::Certificate,
                    address,
                    listener,
                ))
            } else {
                Err(denial())
            }
        }
    }

    fn auth_test(users: &[(&str, &str)], rules: &[CertificateNameRule]) -> Arc<dyn Authenticator> {
        Arc::new(AuthTest {
            users: users
                .iter()
                .map(|(n, m)| ((*n).to_owned(), (*m).to_owned()))
                .collect(),
            rules: rules.to_vec(),
        })
    }

    struct Server {
        address: SocketAddr,
        identities: Arc<Mutex<Vec<Identity>>>,
        task: JoinHandle<()>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Server {
        fn identities(&self) -> Vec<Identity> {
            self.identities.lock().unwrap().clone()
        }
    }

    /// Sets up the server with `config_server(&env.config)`: `None` for `auth` gives an open route
    /// (metrics listener), `Some` a protected route.
    async fn serve(env: &Env, auth: Option<Arc<dyn Authenticator>>) -> Server {
        let config = config_server(&env.config).unwrap();
        serve_config(config, auth).await
    }

    async fn serve_config(
        config: Arc<rustls::ServerConfig>,
        auth: Option<Arc<dyn Authenticator>>,
    ) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let identities = Arc::new(Mutex::new(Vec::new()));
        let accepting = TlsAcceptor::from(config);
        let ids = identities.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, pair)) = listener.accept().await else {
                    break;
                };
                let accepting = accepting.clone();
                let auth = auth.clone();
                let ids = ids.clone();
                tokio::spawn(async move {
                    let Ok(flow) = accepting.accept(tcp).await else {
                        return;
                    };
                    process(flow, pair.ip(), auth, ids).await;
                });
            }
        });
        Server {
            address,
            identities,
            task,
        }
    }

    fn find(boot: &[u8], needle: &[u8]) -> Option<usize> {
        boot.windows(needle.len()).position(|f| f == needle)
    }

    /// Value (bytes) of the header `name` (in lower case) of the request, if it exists.
    fn value_header<'a>(head: &'a [u8], name: &str) -> Option<&'a [u8]> {
        let mut lines = head.split(|&o| o == b'\n');
        lines.next()?;
        for line in lines {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let Some(two_points) = line.iter().position(|&o| o == b':') else {
                continue;
            };
            if line[..two_points].eq_ignore_ascii_case(name.as_bytes()) {
                let value = &line[two_points + 1..];
                let start = value
                    .iter()
                    .position(|&o| o != b' ' && o != b'\t')
                    .unwrap_or(value.len());
                return Some(&value[start..]);
            }
        }
        None
    }

    async fn authenticate(
        auth: &Arc<dyn Authenticator>,
        authorization: Option<&[u8]>,
        certificate: Option<Vec<u8>>,
        ip: IpAddr,
    ) -> Option<Identity> {
        if let Some(value) = authorization {
            let value = std::str::from_utf8(value).ok()?;
            let (schema, remains) = value.split_once(' ')?;
            if !schema.eq_ignore_ascii_case("basic") {
                return None;
            }
            let decode = base64_decoder(remains.trim())?;
            let text = String::from_utf8(decode).ok()?;
            let (name, password) = text.split_once(':')?;
            let (name, password) = (name.to_owned(), password.to_owned());
            let auth = auth.clone();
            // A crash of the tested code must make the test fail, not pass as a refusal.
            return tokio::task::spawn_blocking(move || {
                auth.verify_password(&name, &password, ip, Listener::Restconf)
                    .ok()
            })
            .await
            .unwrap();
        }
        let der = certificate?;
        let auth = auth.clone();
        tokio::task::spawn_blocking(move || {
            auth.identity_from_certificate(&der, ip, Listener::Restconf)
                .ok()
        })
        .await
        .unwrap()
    }

    async fn process(
        mut flow: tokio_rustls::server::TlsStream<TcpStream>,
        ip: IpAddr,
        auth: Option<Arc<dyn Authenticator>>,
        identities: Arc<Mutex<Vec<Identity>>>,
    ) {
        let certificate = flow
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|d| d.as_ref().to_vec());
        let mut head = Vec::new();
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            if let Some(pos) = find(&head, b"\r\n\r\n") {
                head.truncate(pos);
                break;
            }
            if head.len() > 8 * 1024 * 1024 {
                return;
            }
            match flow.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(n) => head.extend_from_slice(&buffer[..n]),
            }
        }
        let (status, supplement, body) = match auth {
            None => (200, "", "metrics".to_owned()),
            Some(a) => {
                let authorization = value_header(&head, "authorization");
                match authenticate(&a, authorization, certificate, ip).await {
                    Some(identity) => {
                        let body = format!("nom={}", identity.name);
                        identities.lock().unwrap().push(identity);
                        (200, "", body)
                    }
                    None => (
                        401,
                        "WWW-Authenticate: Basic realm=\"nos\"\r\n",
                        "authentification requise".to_owned(),
                    ),
                }
            }
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\n{supplement}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = flow.write_all(response.as_bytes()).await;
        let _ = flow.flush().await;
        let _ = flow.shutdown().await;
    }

    // ------------------------------------------------------------------------------------------
    // Test client
    // ------------------------------------------------------------------------------------------

    struct Response {
        bytes: Vec<u8>,
        version: Option<ProtocolVersion>,
        certificates_server: Vec<Vec<u8>>,
    }

    impl Response {
        fn status(&self) -> Option<u16> {
            let text = std::str::from_utf8(self.bytes.get(..12)?).ok()?;
            text.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()
        }

        fn header(&self, name: &str) -> Option<String> {
            let end = find(&self.bytes, b"\r\n\r\n").unwrap_or(self.bytes.len());
            let head = String::from_utf8_lossy(&self.bytes[..end]).into_owned();
            head.lines().skip(1).find_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
            })
        }

        fn body(&self) -> String {
            let start = find(&self.bytes, b"\r\n\r\n").map_or(self.bytes.len(), |p| p + 4);
            String::from_utf8_lossy(&self.bytes[start..]).into_owned()
        }
    }

    /// TLS connection, sending of `request`, reading until the end. `Err`: handshake refused.
    /// A read error afterwards (alert received after a TLS 1.3 handshake) simply leaves
    /// `bytes` empty.
    async fn exchange(
        address: SocketAddr,
        client: Arc<ClientConfig>,
        request: &[u8],
    ) -> io::Result<Response> {
        timeout(Duration::from_secs(30), async {
            let tcp = TcpStream::connect(address).await?;
            let connector = TlsConnector::from(client);
            let name = ServerName::try_from("localhost").unwrap();
            let mut flow = connector.connect(name, tcp).await?;
            let version = flow.get_ref().1.protocol_version();
            let certificates_server = flow
                .get_ref()
                .1
                .peer_certificates()
                .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
                .unwrap_or_default();
            let _ = flow.write_all(request).await;
            let _ = flow.flush().await;
            let mut bytes = Vec::new();
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                match flow.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => bytes.extend_from_slice(&buffer[..n]),
                }
            }
            Ok(Response {
                bytes,
                version,
                certificates_server,
            })
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timeout exceeded"))?
    }

    fn get(authorization: Option<&[u8]>) -> Vec<u8> {
        let mut request = b"GET /restconf/ HTTP/1.1\r\nHost: localhost\r\n".to_vec();
        if let Some(value) = authorization {
            request.extend_from_slice(b"Authorization: ");
            request.extend_from_slice(value);
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"Connection: close\r\n\r\n");
        request
    }

    fn basic(name: &str, password: &str) -> Vec<u8> {
        format!(
            "Basic {}",
            base64_encoder(format!("{name}:{password}").as_bytes())
        )
        .into_bytes()
    }

    /// `true` if the connection was refused: handshake in error, or no HTTP data.
    fn denied(outcome: &io::Result<Response>) -> bool {
        match outcome {
            Err(_) => true,
            Ok(r) => r.bytes.is_empty(),
        }
    }

    const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    // ------------------------------------------------------------------------------------------
    // Encryption
    // ------------------------------------------------------------------------------------------

    // exigence: RFC8040-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_handshake_tls13() {
        let env = env_server();
        let server = serve(&env, None).await;
        let client = client_tls(
            std::slice::from_ref(&env.root),
            &[&rustls::version::TLS13],
            None,
        );
        let response = exchange(server.address, client, &get(None)).await.unwrap();
        assert_eq!(response.version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(response.status(), Some(200));
    }

    // exigence: RFC8040-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_handshake_tls12() {
        let env = env_server();
        let server = serve(&env, None).await;
        let client = client_tls(
            std::slice::from_ref(&env.root),
            &[&rustls::version::TLS12],
            None,
        );
        let response = exchange(server.address, client, &get(None)).await.unwrap();
        assert_eq!(response.version, Some(ProtocolVersion::TLSv1_2));
        assert_eq!(response.status(), Some(200));
    }

    /// `ClientHello` written by hand: `version` is the version announced by the client (TLS 1.0:
    /// `0x0301`, TLS 1.1: `0x0302`), without the `supported_versions` extension.
    fn client_hello(version: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&version.to_be_bytes());
        body.extend_from_slice(&[0x42; 32]);
        body.push(0);
        let sequences: [u16; 6] = [0xc013, 0xc014, 0x002f, 0x0035, 0xc02f, 0xc030];
        body.extend_from_slice(&((sequences.len() * 2) as u16).to_be_bytes());
        for s in sequences {
            body.extend_from_slice(&s.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]);
        let mut extensions = Vec::new();
        let mut ext = |type_ext: u16, data: &[u8]| {
            extensions.extend_from_slice(&type_ext.to_be_bytes());
            extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(data);
        };
        let name = b"localhost";
        let mut sni = vec![0u8];
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        let mut list_sni = (sni.len() as u16).to_be_bytes().to_vec();
        list_sni.extend_from_slice(&sni);
        ext(0x0000, &list_sni);
        ext(0x000a, &[0, 2, 0, 0x17]);
        ext(0x000b, &[1, 0]);
        ext(0x000d, &[0, 6, 4, 1, 4, 3, 8, 4]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handle = vec![0x01];
        handle.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handle.extend_from_slice(&body);
        let mut recording = vec![0x16, 0x03, 0x01];
        recording.extend_from_slice(&(handle.len() as u16).to_be_bytes());
        recording.extend_from_slice(&handle);
        recording
    }

    // exigence: RFC8040-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_refused_tls10_and_tls11() {
        let env = env_server();
        let server = serve(&env, None).await;
        for (version, name) in [(0x0301u16, "TLS 1.0"), (0x0302, "TLS 1.1")] {
            let mut tcp = TcpStream::connect(server.address).await.unwrap();
            tcp.write_all(&client_hello(version)).await.unwrap();
            let mut received = Vec::new();
            let mut buffer = [0u8; 1024];
            let reading = timeout(Duration::from_secs(10), async {
                while received.len() < 7 {
                    match tcp.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => received.extend_from_slice(&buffer[..n]),
                    }
                }
            })
            .await;
            assert!(reading.is_ok(), "{name}: no response within 10 s");
            assert!(
                received.len() >= 7,
                "{name}: alert expected, received {received:?}"
            );
            assert_eq!(received[0], 0x15, "{name}: an alert record is expected");
            assert_eq!(received[5], 2, "{name}: the alert must be fatal");
            assert_eq!(
                received[6], 70,
                "{name} : protocol_version alert (70) expected"
            );
        }
    }

    // exigence: RFC8040-2.1-MUST-2
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_refused_http_plain() {
        let env = env_server();
        let server = serve(&env, Some(auth_test(&[("alice", "x")], &[]))).await;
        let mut tcp = TcpStream::connect(server.address).await.unwrap();
        tcp.write_all(b"GET /restconf/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        let reading = timeout(Duration::from_secs(10), async {
            loop {
                match tcp.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buffer[..n]),
                }
            }
        })
        .await;
        assert!(
            reading.is_ok(),
            "the connection must be closed by the server"
        );
        assert!(
            !received.starts_with(b"HTTP/"),
            "no plaintext HTTP response: {received:?}"
        );
        assert!(find(&received, b"200").is_none() || !received.starts_with(b"HTTP"));
        assert!(find(&received, b"metrics").is_none());
        assert!(find(&received, b"nom=").is_none());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn tls_startup_refused_without_hardware() {
        // Neither certificate nor key: files absent.
        let folder = Folder::new();
        let config = ConfigTls::new_value(folder.0.join("absent.pem"), folder.0.join("absent.cle"));
        assert!(matches!(
            config_server(&config).err(),
            Some(NorthError::Tls { .. })
        ));

        // Files present but empty: no fallback.
        let empty_cert = folder.write("vide.pem", b"", 0o644);
        let empty_key = folder.write("vide.cle", b"", 0o600);
        let config = ConfigTls::new_value(empty_cert, empty_key);
        assert!(matches!(
            config_server(&config).err(),
            Some(NorthError::Tls { .. })
        ));

        // Certificate without key, and key without certificate.
        let env = env_server();
        let mut without_key = env.config.clone();
        without_key.private_key = folder.0.join("absente.cle");
        assert!(matches!(
            config_server(&without_key).err(),
            Some(NorthError::Tls { .. })
        ));
        let mut without_cert = env.config.clone();
        without_cert.certificate = folder.0.join("absent.pem");
        assert!(matches!(
            config_server(&without_cert).err(),
            Some(NorthError::Tls { .. })
        ));

        // Contradictory config (`ConfigTls::verify` is called first): typed refusal.
        let mut contradictory = env.config.clone();
        contradictory.require_client_certificate = true;
        assert!(matches!(
            config_server(&contradictory).err(),
            Some(NorthError::Tls { .. })
        ));

        // The valid material, for its part, is accepted.
        assert!(config_server(&env.config).is_ok());
    }

    // exigence: RFC8040-2.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_certificate_x509_v3() {
        let env = env_server();
        let server = serve(&env, None).await;
        let client = all_clients(&env, None);
        let response = exchange(server.address, client, &get(None)).await.unwrap();
        let present = response
            .certificates_server
            .first()
            .expect("the server presents a certificate");
        assert!(
            *present == env.cert_server_der,
            "the presented certificate must be the one from the config"
        );
        let (_, analysis) = x509_parser::parse_x509_certificate(present).unwrap();
        assert_eq!(analysis.version(), x509_parser::x509::X509Version::V3);
    }

    // exigence: RFC8040-2.2-MUST-2
    #[test]
    fn tls_certificate_expired_refused() {
        let folder = Folder::new();
        let ca = new_authority("Test authority");
        let expire = leaf(
            &ca,
            Some("localhost"),
            vec![san_dns("localhost")],
            false,
            Some(((2019, 1, 1), (2020, 1, 1))),
        );
        let certificate = folder.write("expire.pem", expire.pem.as_bytes(), 0o644);
        let key = folder.write("expire.cle", expire.pem_key.as_bytes(), 0o600);
        let config = ConfigTls::new_value(certificate, key);
        match config_server(&config).err() {
            Some(NorthError::Tls { reason }) => assert!(
                reason.to_lowercase().contains("expir"),
                "the message must say « expired » : {reason}"
            ),
            other => panic!("ErreurNord::Tls expected, received {other:?}"),
        }
    }

    // exigence: RFC8040-2.2-MUST-2
    #[test]
    fn tls_private_key_mismatched() {
        let folder = Folder::new();
        let ca = new_authority("Test authority");
        let server = leaf(
            &ca,
            Some("localhost"),
            vec![san_dns("localhost")],
            false,
            None,
        );
        let other = leaf(
            &ca,
            Some("localhost"),
            vec![san_dns("localhost")],
            false,
            None,
        );
        let certificate = folder.write("serveur.pem", server.pem.as_bytes(), 0o644);
        let other_key = folder.write("autre.cle", other.pem_key.as_bytes(), 0o600);
        let config = ConfigTls::new_value(certificate.clone(), other_key);
        assert!(matches!(
            config_server(&config).err(),
            Some(NorthError::Tls { .. })
        ));
        // Control: with the right key, the same certificate is accepted.
        let correct = folder.write("bonne.cle", server.pem_key.as_bytes(), 0o600);
        assert!(config_server(&ConfigTls::new_value(certificate, correct)).is_ok());
    }

    // ------------------------------------------------------------------------------------------
    // Client authentication
    // ------------------------------------------------------------------------------------------

    // exigence: RFC8040-2.5-MUST-1
    // exigence: RFC8040-12-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_without_header_401() {
        let env = env_server();
        let server = serve(&env, Some(auth_test(&[("alice", "x")], &[]))).await;
        let client = all_clients(&env, None);
        let response = exchange(server.address, client, &get(None)).await.unwrap();
        assert_eq!(response.status(), Some(401));
        let challenge = response.header("www-authenticate");
        assert!(
            challenge.is_some(),
            "WWW-Authenticate is required with a 401"
        );
        assert!(
            challenge
                .unwrap_or_default()
                .to_lowercase()
                .starts_with("basic")
        );
        assert!(server.identities().is_empty());
    }

    // exigence: RFC8040-2.5-MUST-2
    // exigence: RFC8040-2.5-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_basic_ok_identity() {
        let password = format!("mdp-{}", random_hex(8));
        let env = env_server();
        let server = serve(&env, Some(auth_test(&[("alice", &password)], &[]))).await;
        let client = all_clients(&env, None);
        let response = exchange(
            server.address,
            client,
            &get(Some(&basic("alice", &password))),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), Some(200));
        assert_eq!(response.body(), "nom=alice");
        let identities = server.identities();
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].name, "alice");
    }

    // exigence: RFC8040-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_basic_bad_password() {
        let password = format!("mdp-{}", random_hex(8));
        let env = env_server();
        let server = serve(&env, Some(auth_test(&[("alice", &password)], &[]))).await;
        let client = all_clients(&env, None);
        let bogus = format!("faux-{}", random_hex(8));
        let wrong_password = exchange(
            server.address,
            client.clone(),
            &get(Some(&basic("alice", &bogus))),
        )
        .await
        .unwrap();
        let unknown_name = exchange(
            server.address,
            client.clone(),
            &get(Some(&basic("unknown", &password))),
        )
        .await
        .unwrap();
        assert_eq!(wrong_password.status(), Some(401));
        assert_eq!(unknown_name.status(), Some(401));
        assert!(wrong_password.header("www-authenticate").is_some());
        // Nothing distinguishes "unknown name" from "wrong password".
        assert_eq!(wrong_password.body(), unknown_name.body());
        assert_eq!(
            wrong_password.header("www-authenticate"),
            unknown_name.header("www-authenticate")
        );
        // And the authenticator's error is the same in both cases.
        let auth = auth_test(&[("alice", &password)], &[]);
        let e1 = auth.verify_password("alice", &bogus, LOCAL, Listener::Restconf);
        let e2 = auth.verify_password("unknown", &password, LOCAL, Listener::Restconf);
        match (e1, e2) {
            (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string()),
            _ => panic!("both checks must fail"),
        }
        assert!(server.identities().is_empty());
    }

    // exigence: RFC8040-2.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_schema_unknown() {
        let password = format!("mdp-{}", random_hex(8));
        let env = env_server();
        let server = serve(&env, Some(auth_test(&[("alice", &password)], &[]))).await;
        let client = all_clients(&env, None);
        let identifiers = base64_encoder(format!("alice:{password}").as_bytes());
        for value in [
            "Foo xyz".to_owned(),
            format!("Foo {identifiers}"),
            format!("Bearer {identifiers}"),
            format!("Digest {identifiers}"),
        ] {
            let response = exchange(server.address, client.clone(), &get(Some(value.as_bytes())))
                .await
                .unwrap();
            assert_eq!(response.status(), Some(401), "scheme refused: {value:.12}");
            assert!(response.header("www-authenticate").is_some());
        }
        assert!(server.identities().is_empty());
    }

    // exigence: RFC8040-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_basic_malformed() {
        let password = format!("mdp-{}", random_hex(8));
        let env = env_server();
        let server = serve(&env, Some(auth_test(&[("alice", &password)], &[]))).await;
        let client = all_clients(&env, None);
        let without_colon = base64_encoder(b"alicesansdeuxpoints");
        for value in [
            "Basic !!!not-base64!!!".to_owned(),
            format!("Basic {without_colon}"),
            "Basic".to_owned(),
            "Basic ".to_owned(),
            "Basic =".to_owned(),
            String::new(),
        ] {
            let response = exchange(server.address, client.clone(), &get(Some(value.as_bytes())))
                .await
                .unwrap();
            assert_eq!(response.status(), Some(401), "malformed header: {value:?}");
        }
        // No crash: a correct request then succeeds.
        let response = exchange(
            server.address,
            client,
            &get(Some(&basic("alice", &password))),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), Some(200));
    }

    // exigence: RFC8040-2.5-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_certificate_client_associated() {
        // "Common name" rule: the certificate with CN `alice` gives the user `alice`.
        let env = env_with_clients(vec![CertificateNameRule::CommonName], false);
        let ca = env.clients.as_ref().unwrap();
        let alice = leaf(ca, Some("alice"), vec![], true, None);
        let auth = auth_test(&[("alice", "x")], &env.config.name_rules);
        let server = serve(&env, Some(auth)).await;
        let client = all_clients(&env, Some(&alice));
        let response = exchange(server.address, client, &get(None)).await.unwrap();
        assert_eq!(response.status(), Some(200));
        let identities = server.identities();
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].name, "alice");
        assert_eq!(identities[0].method, Method::Certificate);

        // "Fingerprint" rule: the name comes from the config, not from the certificate.
        let other = leaf(ca, Some("zzz"), vec![], true, None);
        let mut env2 = env_with_clients(
            vec![CertificateNameRule::Fingerprint {
                fingerprint_hex: fingerprint_hex(&other.der),
                name: "alice".to_owned(),
            }],
            false,
        );
        // The client certificate must be signed by the authority of THIS server.
        let other = leaf(
            env2.clients.as_ref().unwrap(),
            Some("zzz"),
            vec![],
            true,
            None,
        );
        env2.config.name_rules = vec![CertificateNameRule::Fingerprint {
            fingerprint_hex: fingerprint_hex(&other.der),
            name: "alice".to_owned(),
        }];
        let auth2 = auth_test(&[("alice", "x")], &env2.config.name_rules);
        let serveur2 = serve(&env2, Some(auth2)).await;
        let client2 = all_clients(&env2, Some(&other));
        let reponse2 = exchange(serveur2.address, client2, &get(None))
            .await
            .unwrap();
        assert_eq!(reponse2.status(), Some(200));
        assert_eq!(serveur2.identities()[0].name, "alice");
    }

    // exigence: RFC8040-2.5-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_certificate_authority_unknown() {
        for require in [false, true] {
            let env = env_with_clients(vec![CertificateNameRule::CommonName], require);
            let unknown_entry = new_authority("Authority unknown to the server");
            let intruder = leaf(&unknown_entry, Some("alice"), vec![], true, None);
            let server = serve(
                &env,
                Some(auth_test(&[("alice", "x")], &env.config.name_rules)),
            )
            .await;
            let client = all_clients(&env, Some(&intruder));
            let outcome = exchange(server.address, client, &get(None)).await;
            assert!(
                denied(&outcome),
                "certificate from an unknown authority accepted"
            );
            assert!(server.identities().is_empty());
        }
    }

    // exigence: RFC8040-2.5-MUST-3
    // exigence: RFC8040-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_certificate_without_rule() {
        // No rule matches (fingerprint of another certificate): no identity, `401`.
        let env = env_with_clients(
            vec![CertificateNameRule::Fingerprint {
                fingerprint_hex: "00".repeat(32),
                name: "zoe".to_owned(),
            }],
            false,
        );
        let ca = env.clients.as_ref().unwrap();
        let alice = leaf(ca, Some("alice"), vec![], true, None);
        let auth = auth_test(&[("alice", "x"), ("zoe", "x")], &env.config.name_rules);
        let server = serve(&env, Some(auth)).await;
        let client = all_clients(&env, Some(&alice));
        let response = exchange(server.address, client, &get(None)).await.unwrap();
        assert_eq!(response.status(), Some(401));
        assert!(response.header("www-authenticate").is_some());
        assert!(server.identities().is_empty());

        // "Common name" rule that gives a name the server does not know: `401` too.
        let env = env_with_clients(vec![CertificateNameRule::CommonName], false);
        let ca = env.clients.as_ref().unwrap();
        let mallory = leaf(ca, Some("mallory"), vec![], true, None);
        let auth = auth_test(&[("alice", "x")], &env.config.name_rules);
        let server = serve(&env, Some(auth)).await;
        let client = all_clients(&env, Some(&mallory));
        let response = exchange(server.address, client, &get(None)).await.unwrap();
        assert_eq!(response.status(), Some(401));
        assert!(server.identities().is_empty());
    }

    // exigence: RFC8040-2.5-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_certificate_required_without_certificate() {
        let env = env_with_clients(vec![CertificateNameRule::CommonName], true);
        let server = serve(
            &env,
            Some(auth_test(&[("alice", "x")], &env.config.name_rules)),
        )
        .await;
        let without_certificate = all_clients(&env, None);
        let outcome = exchange(
            server.address,
            without_certificate,
            &get(Some(&basic("alice", "x"))),
        )
        .await;
        assert!(
            denied(&outcome),
            "a client without a certificate must be refused"
        );
        assert!(server.identities().is_empty());

        // Control: with a valid certificate, the same server responds.
        let ca = env.clients.as_ref().unwrap();
        let alice = leaf(ca, Some("alice"), vec![], true, None);
        let with = all_clients(&env, Some(&alice));
        let response = exchange(server.address, with, &get(None)).await.unwrap();
        assert_eq!(response.status(), Some(200));
    }

    /// Test certificate: CN, SAN in the order given.
    fn certificate_for_names(cn: Option<&str>, without: Vec<SanType>) -> Vec<u8> {
        let ca = new_authority("Names authority");
        leaf(&ca, cn, without, true, None).der
    }

    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn auth_rule_fingerprint_order() {
        let der = certificate_for_names(Some("alice"), vec![san_mail("alice@example.org")]);
        let correct = fingerprint_hex(&der);
        let other = "ab".repeat(32);
        let fingerprint = |hex: &str, name: &str| CertificateNameRule::Fingerprint {
            fingerprint_hex: hex.to_owned(),
            name: name.to_owned(),
        };

        // "Fingerprint" rule: the name from the config.
        assert_eq!(
            name_from_certificate(&der, &[fingerprint(&correct, "compte-ops")]),
            Some("compte-ops".to_owned())
        );
        // A fingerprint that does not match: no identity.
        assert_eq!(
            name_from_certificate(&der, &[fingerprint(&other, "intruder")]),
            None
        );
        // No rule: no identity.
        assert_eq!(name_from_certificate(&der, &[]), None);
        // The first rule that matches wins.
        assert_eq!(
            name_from_certificate(
                &der,
                &[
                    fingerprint(&correct, "first"),
                    fingerprint(&correct, "second")
                ]
            ),
            Some("first".to_owned())
        );
        assert_eq!(
            name_from_certificate(
                &der,
                &[
                    fingerprint(&correct, "first"),
                    CertificateNameRule::CommonName
                ]
            ),
            Some("first".to_owned())
        );
        assert_eq!(
            name_from_certificate(
                &der,
                &[
                    CertificateNameRule::CommonName,
                    fingerprint(&correct, "first")
                ]
            ),
            Some("alice".to_owned())
        );
        // A rule that does not match is skipped: the next one gives the name.
        assert_eq!(
            name_from_certificate(
                &der,
                &[
                    fingerprint(&other, "intruder"),
                    fingerprint(&correct, "ops")
                ]
            ),
            Some("ops".to_owned())
        );
        assert_eq!(
            name_from_certificate(
                &der,
                &[
                    fingerprint(&other, "intruder"),
                    CertificateNameRule::CommonName
                ]
            ),
            Some("alice".to_owned())
        );
    }

    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn auth_rule_common_name() {
        let alice = certificate_for_names(Some("alice"), vec![]);
        assert_eq!(
            name_from_certificate(&alice, &[CertificateNameRule::CommonName]),
            Some("alice".to_owned())
        );
        // A different common name gives another name, never `alice`.
        let bob = certificate_for_names(Some("bob"), vec![]);
        let name = name_from_certificate(&bob, &[CertificateNameRule::CommonName]);
        assert_eq!(name, Some("bob".to_owned()));
        assert!(name != Some("alice".to_owned()));
        // No common name: no identity.
        let without_cn = certificate_for_names(None, vec![san_dns("alice")]);
        assert_eq!(
            name_from_certificate(&without_cn, &[CertificateNameRule::CommonName]),
            None
        );
    }

    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn auth_rule_san() {
        let der = certificate_for_names(
            Some("cn-ignore"),
            vec![
                san_dns("host.example.org"),
                san_mail("alice@example.org"),
                san_mail("second@example.org"),
                SanType::IpAddress(IpAddr::from([192, 0, 2, 7])),
            ],
        );
        let san = |g| CertificateNameRule::FirstSan(g);
        // The first SAN of the requested kind.
        assert_eq!(
            name_from_certificate(&der, &[san(PlaintextKind::Rfc822)]),
            Some("alice@example.org".to_owned())
        );
        assert_eq!(
            name_from_certificate(&der, &[san(PlaintextKind::Dns)]),
            Some("host.example.org".to_owned())
        );
        assert_eq!(
            name_from_certificate(&der, &[san(PlaintextKind::Ip)]),
            Some("192.0.2.7".to_owned())
        );
        // The first SAN, whatever its kind: in the order of the certificate.
        assert_eq!(
            name_from_certificate(&der, &[CertificateNameRule::AlternativeName]),
            Some("host.example.org".to_owned())
        );

        // No SAN of the kind: the following rule applies.
        let without_mail = certificate_for_names(Some("alice"), vec![san_dns("host.example.org")]);
        assert_eq!(
            name_from_certificate(&without_mail, &[san(PlaintextKind::Rfc822)]),
            None
        );
        assert_eq!(
            name_from_certificate(
                &without_mail,
                &[san(PlaintextKind::Rfc822), CertificateNameRule::CommonName]
            ),
            Some("alice".to_owned())
        );
        assert_eq!(
            name_from_certificate(
                &without_mail,
                &[san(PlaintextKind::Rfc822), san(PlaintextKind::Dns)]
            ),
            Some("host.example.org".to_owned())
        );
        // No SAN at all.
        let bare = certificate_for_names(Some("alice"), vec![]);
        assert_eq!(
            name_from_certificate(&bare, &[CertificateNameRule::AlternativeName]),
            None
        );
    }

    // exigence: RFC6241-2.2-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identity_provided_to_manager() {
        let password = format!("mdp-{}", random_hex(8));
        let env = env_with_clients(vec![CertificateNameRule::CommonName], false);
        let ca = env.clients.as_ref().unwrap();
        let bob = leaf(ca, Some("bob"), vec![], true, None);
        let auth = auth_test(
            &[("alice", &password), ("bob", "useless")],
            &env.config.name_rules,
        );
        let server = serve(&env, Some(auth)).await;

        let without_certificate = all_clients(&env, None);
        let r1 = exchange(
            server.address,
            without_certificate,
            &get(Some(&basic("alice", &password))),
        )
        .await
        .unwrap();
        assert_eq!(r1.status(), Some(200));
        let with_certificate = all_clients(&env, Some(&bob));
        let r2 = exchange(server.address, with_certificate, &get(None))
            .await
            .unwrap();
        assert_eq!(r2.status(), Some(200));

        let identities = server.identities();
        assert_eq!(identities.len(), 2);
        let expected_password =
            Identity::new_value("alice", Method::Password, LOCAL, Listener::Restconf);
        assert!(
            identities[0] == expected_password,
            "identity received: {:?}",
            identities[0]
        );
        let expected_cert =
            Identity::new_value("bob", Method::Certificate, LOCAL, Listener::Restconf);
        assert!(
            identities[1] == expected_cert,
            "identity received: {:?}",
            identities[1]
        );
        // RESTCONF has no session.
        assert_eq!(identities[0].session, None);
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn identity_and_config_debug_masked() {
        let brand = format!("CLE-SECRETE-{}", random_hex(6));
        let secret = format!("mdp-{}", random_hex(8));
        let mut config = ConfigTls::new_value(
            PathBuf::from("/etc/nos/serveur.pem"),
            PathBuf::from(format!("/etc/nos/{brand}/serveur.cle")),
        );
        config.client_authorities = Some(PathBuf::from("/etc/nos/clients.pem"));
        config.name_rules = vec![CertificateNameRule::Fingerprint {
            fingerprint_hex: "ab".repeat(32),
            name: "alice".to_owned(),
        }];
        let display = format!("{config:?}");
        assert!(display.contains("ConfigTls"), "type missing: {display}");
        assert!(
            !display.contains(&brand),
            "the private key path must not appear: {display}"
        );
        assert!(!display.contains("serveur.cle"));
        assert!(!display.to_lowercase().contains("begin private key"));
        let copy = config.clone();
        assert!(copy == config);

        let identity = Identity::new_value("alice", Method::Password, LOCAL, Listener::Restconf)
            .with_session(7);
        let display = format!("{identity:?}");
        assert!(display.contains("alice"));
        assert!(!display.contains(&secret));
        for forbidden in ["passwd", "mot_de_passe", "secret", "token", "jeton"] {
            assert!(
                !display.to_lowercase().contains(forbidden),
                "suspicious field \"{forbidden}\" in {display}"
            );
        }
        let other = Identity::new_value("alice", Method::Password, LOCAL, Listener::Restconf)
            .with_session(7);
        assert!(identity == other);
    }

    // ------------------------------------------------------------------------------------------
    // Robustness
    // ------------------------------------------------------------------------------------------

    struct Bench {
        rt: tokio::runtime::Runtime,
        address: SocketAddr,
        client: Arc<ClientConfig>,
        _server: Server,
        _env: Env,
    }

    static BENCH: OnceLock<Bench> = OnceLock::new();

    /// A server and a client shared by all cases of the properties.
    fn bench() -> &'static Bench {
        BENCH.get_or_init(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let env = env_server();
            let server = rt.block_on(serve(&env, Some(auth_test(&[("alice", "x")], &[]))));
            let client = all_clients(&env, None);
            Bench {
                rt,
                address: server.address,
                client,
                _server: server,
                _env: env,
            }
        })
    }

    static OWN_CERTIFICATE: OnceLock<Vec<u8>> = OnceLock::new();

    fn certificate_prop() -> &'static Vec<u8> {
        OWN_CERTIFICATE
            .get_or_init(|| certificate_for_names(Some("alice"), vec![san_mail("a@example.org")]))
    }

    fn all_rules() -> Vec<CertificateNameRule> {
        vec![
            CertificateNameRule::Fingerprint {
                fingerprint_hex: "00".repeat(32),
                name: "x".to_owned(),
            },
            CertificateNameRule::CommonName,
            CertificateNameRule::AlternativeName,
            CertificateNameRule::FirstSan(PlaintextKind::Dns),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 24,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn auth_en_tetes_aleatoires(
            bytes in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..512),
                proptest::collection::vec(any::<u8>(), 8_000..70_000),
            ]
        ) {
            // CR and LF would break the header: the rest is arbitrary.
            let value: Vec<u8> = bytes
                .into_iter()
                .map(|o| if o == b'\r' || o == b'\n' { b' ' } else { o })
                .collect();
            let bench = bench();
            let response = bench
                .rt
                .block_on(exchange(bench.address, bench.client.clone(), &get(Some(&value))));
            let response = response.map_err(|e| TestCaseError::fail(format!("exchange: {e}")))?;
            let status = response.status();
            prop_assert!(status == Some(401) || status == Some(400), "status {status:?}");
        }

        // exigence: BRIEF-TEST-7
        #[test]
        fn nom_certificat_octets_quelconques(der in proptest::collection::vec(any::<u8>(), 0..4096)) {
            prop_assert_eq!(name_from_certificate(&der, &all_rules()), None);
        }

        // exigence: BRIEF-TEST-7
        #[test]
        fn nom_certificat_tronque(cut in 0usize..2048) {
            let der = certificate_prop();
            let cut = cut % der.len();
            prop_assert_eq!(name_from_certificate(&der[..cut], &all_rules()), None);
        }
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_name_1_mib_bound() {
        let env = env_server();
        let server = serve(&env, Some(auth_test(&[("alice", "x")], &[]))).await;
        let client = all_clients(&env, None);
        let mib = 1024 * 1024;
        let long_name = "a".repeat(mib);
        let start = std::time::Instant::now();
        let response = exchange(
            server.address,
            client.clone(),
            &get(Some(&basic(&long_name, "x"))),
        )
        .await
        .unwrap();
        let status = response.status();
        assert!(
            status == Some(400) || status == Some(401),
            "status {status:?}"
        );
        assert!(response.bytes.len() < 4096, "bounded response");
        // Same thing for a 1 MiB password.
        let long_password = "b".repeat(mib);
        let response = exchange(
            server.address,
            client.clone(),
            &get(Some(&basic("alice", &long_password))),
        )
        .await
        .unwrap();
        let status = response.status();
        assert!(
            status == Some(400) || status == Some(401),
            "status {status:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(25),
            "refusal too slow"
        );
        assert!(server.identities().is_empty());
        // The server still responds afterwards.
        let ok = exchange(server.address, client, &get(Some(&basic("alice", "x"))))
            .await
            .unwrap();
        assert_eq!(ok.status(), Some(200));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_metrics_refused_plain_accepted_tls() {
        // Metrics listener set up with the same TLS config, without authentication.
        let env = env_server();
        let server = serve(&env, None).await;

        // In clear: no HTTP data, connection closed.
        let mut tcp = TcpStream::connect(server.address).await.unwrap();
        tcp.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        let reading = timeout(Duration::from_secs(10), async {
            loop {
                match tcp.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buffer[..n]),
                }
            }
        })
        .await;
        assert!(reading.is_ok(), "plaintext connection not closed");
        assert!(
            !received.starts_with(b"HTTP/"),
            "plaintext HTTP response: {received:?}"
        );
        assert!(find(&received, b"metrics").is_none());

        // In TLS with the test certificate: accepted.
        let client = all_clients(&env, None);
        let response = exchange(server.address, client, &get(None)).await.unwrap();
        assert_eq!(response.status(), Some(200));
        assert_eq!(response.body(), "metrics");
        assert!(
            response.version == Some(ProtocolVersion::TLSv1_2)
                || response.version == Some(ProtocolVersion::TLSv1_3)
        );
    }

    struct BearerOnlyAuth;

    impl Authenticator for BearerOnlyAuth {
        fn verify_password(
            &self,
            _name: &str,
            _password: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denial())
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denial())
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denial())
        }

        fn verify_bearer(
            &self,
            token: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if token == "valid-token" {
                Ok(
                    Identity::new_value("sso-alice", Method::Bearer, address, listener)
                        .with_external_groups(vec!["noc-n1".to_owned(), "admins".to_owned()]),
                )
            } else {
                Err(denial())
            }
        }

        fn supports_bearer(&self) -> bool {
            true
        }
    }

    #[test]
    fn identity_external_groups_and_bearer_default_trait_methods() {
        let ip = IpAddr::from([192, 0, 2, 42]);
        let base = Identity::new_value("alice", Method::Bearer, ip, Listener::Restconf);
        assert_eq!(base.method, Method::Bearer);
        assert_ne!(base.method, Method::Password);
        assert!(base.external_groups().is_empty());

        let with_groups = base
            .clone()
            .with_session(9)
            .with_external_groups(vec!["noc-n1".to_owned(), "ing-reseau".to_owned()]);
        assert_eq!(with_groups.session, Some(9));
        assert_eq!(
            with_groups.external_groups(),
            &["noc-n1".to_owned(), "ing-reseau".to_owned()]
        );
        assert_ne!(base, with_groups);

        let default_auth = auth_test(&[("alice", "secret")], &[]);
        assert!(!default_auth.supports_bearer());
        let err = default_auth
            .verify_bearer("any-jwt", ip, Listener::Restconf)
            .expect_err("default Authenticator must reject bearer tokens");
        match err {
            NorthError::Authentication { reason } => {
                assert!(
                    reason.contains("bearer"),
                    "unexpected default bearer reason: {reason}"
                );
            }
            other => panic!("expected Authentication error, got {other:?}"),
        }

        let bearer_auth: Arc<dyn Authenticator> = Arc::new(BearerOnlyAuth);
        assert!(bearer_auth.supports_bearer());
        let verified = bearer_auth
            .verify_bearer("valid-token", ip, Listener::JsonRpc)
            .expect("custom bearer authenticator should succeed");
        assert_eq!(verified.name, "sso-alice");
        assert_eq!(verified.method, Method::Bearer);
        assert_eq!(verified.listener, Listener::JsonRpc);
        assert_eq!(
            verified.external_groups(),
            &["noc-n1".to_owned(), "admins".to_owned()]
        );
        assert!(
            bearer_auth
                .verify_bearer("invalid-token", ip, Listener::JsonRpc)
                .is_err()
        );
    }
}
