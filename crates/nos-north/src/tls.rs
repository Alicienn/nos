//! Common base of the four listeners (contract of WP402, J4): TLS, identity, authentication
//! and facade toward the core.
//!
//! The types and signatures of this file follow the WP402 contract. The TLS base and the
//! certificate identity extraction are implemented here; the local authenticator belongs to WP425.
//!
//! # What the file fixes
//!
//! - **No plaintext listener** (`RFC8040-2.1-MUST-2`, `BRIEF-SEC-1`): [`ConfigTls`] has no option
//!   "without TLS"; TLS 1.2 is the minimum, not configurable.
//! - **A single authentication**: [`Authenticator`] serves the four listeners; each call to the
//!   core carries a [`Identity`].
//! - **A single facade**: [`Core`] is the only access of the listeners to modules M1 to M7 (as
//!   `Engine` in J1). [`ListenersContext`] groups it with the authenticator and the limits.
//! - **Two tree levels**: [`NorthboundTarget`] distinguishes the server tree from the configuration of a
//!   device (schema specific to the device).
//!
//! # Warnings
//!
//! - **No NACM in J4**: every authenticated user has **all** rights on the four
//!   listeners. The call point [`Core::authorize`] exists, but it accepts everything until J7.
//! - **Device secrets never leave**: no listener serves in plaintext the
//!   credentials of `nos-devices` (passwords, keys, `authgroups`). The [`Core`] masks them or
//!   omits them in `read_config` and `read_state`, and no operation returns them.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_north::tls::{Core, ListenersContext, ListenerLimits};
//!
//! # fn example(core: Arc<dyn Core>, auth: Arc<dyn nos_north::tls::Authenticator>) {
//! let context = ListenersContext::new(core, auth, ListenerLimits::default());
//! assert_eq!(context.limits.sessions_max, 1_000);
//! # }
//! ```

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_data::codec_json::OperationTree;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
use nos_store::history_log::CommitSummary;
use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint};
use nos_txn::tracked::IdTransaction;
use nos_yang::context::YangContext;
use rustls::pki_types::pem::PemObject;
use sha2::Digest;

use crate::errors::{ErrorLabel, ErrorType, NorthError};

const CERTIFICATES_SIZE_MAX: u64 = 16 * 1024 * 1024;
const KEY_SIZE_MAX: u64 = 1024 * 1024;
const CERTIFICATE_DER_SIZE_MAX: usize = 1024 * 1024;

#[cfg(any(target_os = "linux", target_os = "android"))]
const OPENING_NOT_BLOCKING: i32 = 0o4000;
// `O_NOFOLLOW` depends on the Linux architecture: 0o400000 on x86, x86_64, RISC-V, s390x and
// LoongArch; 0o100000 on ARM (32 and 64 bit) and PowerPC.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const OPENING_WITHOUT_LINK: i32 = 0o400000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const OPENING_WITHOUT_LINK: i32 = 0o100000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OPENING_NOT_BLOCKING: i32 = 0x4;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OPENING_WITHOUT_LINK: i32 = 0x100;

/// Default NETCONF port over SSH (RFC 6242 §3, `RFC6242-3-MUST-2`).
pub const PORT_NETCONF: u16 = 830;

/// Project compatibility default for HTTPS (RESTCONF and JSON-RPC).
pub const PORT_HTTPS: u16 = 8888;

/// Project compatibility default for the interactive SSH CLI.
pub const PORT_CLI: u16 = 2024;

/// The listener through which a client entered.
///
/// ```
/// use nos_north::tls::Listener;
///
/// assert_eq!(Listener::Netconf.name(), "netconf");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Listener {
    /// RESTCONF (HTTPS).
    Restconf,
    /// NETCONF server (SSH, port 830).
    Netconf,
    /// JSON-RPC (HTTPS).
    JsonRpc,
    /// CLI interactive (SSH).
    Cli,
    /// Model Context Protocol (HTTPS, `POST /mcp`): read-only access and plan previews for AI
    /// assistants.
    Mcp,
}

impl Listener {
    /// Short name, used in the commit message (`<listener> <operation>`). Written function.
    ///
    /// ```
    /// use nos_north::tls::Listener;
    ///
    /// assert_eq!(Listener::JsonRpc.name(), "jsonrpc");
    /// ```
    pub fn name(self) -> &'static str {
        match self {
            Listener::Restconf => "restconf",
            Listener::Netconf => "netconf",
            Listener::JsonRpc => "jsonrpc",
            Listener::Cli => "cli",
            Listener::Mcp => "mcp",
        }
    }
}

/// How the client proved its identity.
///
/// ```
/// use nos_north::tls::Method;
///
/// assert_ne!(Method::Password, Method::Certificate);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// Name and password (SSH, HTTP Basic, `login` JSON-RPC).
    Password,
    /// SSH public key.
    PublicKey,
    /// TLS client certificate (RFC 7589 §7).
    Certificate,
    /// OIDC / OAuth 2.0 JWT Bearer token (`Authorization: Bearer <jwt>`, RFC 6750 / RFC 9068).
    Bearer,
}

/// Who is calling: accompanies **every** call of the [`Core`]. Contains neither password nor token.
///
/// `session` is the session number assigned by the [`SessionRegistry`] (shared by NETCONF, CLI, JSON-RPC);
/// `None` for a RESTCONF request, which has no session. The core uses it to assign
/// locks and confirmed commits to the right session (RFC 6241 §7.5, §8.4).
///
/// The `Debug` is written by hand: it lists the fields, never
/// a secret (even if a field received one later).
///
/// ```
/// use nos_north::tls::{Identity, Method, Listener};
///
/// let id = Identity::new_value("alice", Method::Password, std::net::IpAddr::from([192, 0, 2, 7]), Listener::Cli);
/// assert_eq!(id.name, "alice");
/// assert!(!format!("{id:?}").contains("passwd"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    /// Authenticated user name (author of commits).
    pub name: String,
    /// Authentication method.
    pub method: Method,
    /// Client address.
    pub address: IpAddr,
    /// Listener (entry point).
    pub listener: Listener,
    /// Session number (`None`: no session, RESTCONF case).
    pub session: Option<u32>,
    /// External NACM groups resolved by the transport / AAA provider (RFC 8341).
    external_groups: Vec<String>,
    /// OAuth 2.0 scopes granted by a Bearer token (`scope` / `scp` claims), empty otherwise.
    scopes: Vec<String>,
}

impl Identity {
    /// Builds an identity. Written function.
    ///
    /// ```
    /// use nos_north::tls::{Identity, Method, Listener};
    ///
    /// let id = Identity::new_value("bob", Method::Certificate, std::net::Ipv6Addr::LOCALHOST.into(), Listener::Restconf);
    /// assert_eq!(id.listener, Listener::Restconf);
    /// ```
    pub fn new_value(name: &str, method: Method, address: IpAddr, listener: Listener) -> Identity {
        Identity {
            name: name.to_owned(),
            method,
            address,
            listener,
            session: None,
            external_groups: Vec::new(),
            scopes: Vec::new(),
        }
    }

    /// Same identity attached to session `session`. Written function.
    ///
    /// ```
    /// use nos_north::tls::{Identity, Method, Listener};
    ///
    /// let id = Identity::new_value("bob", Method::PublicKey, std::net::IpAddr::from([127, 0, 0, 1]), Listener::Netconf);
    /// assert_eq!(id.with_session(7).session, Some(7));
    /// ```
    pub fn with_session(mut self, session: u32) -> Identity {
        self.session = Some(session);
        self
    }

    /// Attaches external NACM groups resolved by the transport or AAA provider (RFC 8341).
    ///
    /// ```
    /// use nos_north::tls::{Identity, Method, Listener};
    ///
    /// let id = Identity::new_value("alice", Method::Bearer, std::net::IpAddr::from([192, 0, 2, 1]), Listener::Restconf)
    ///     .with_external_groups(vec!["noc-n1".to_owned()]);
    /// assert_eq!(id.external_groups(), &["noc-n1".to_owned()]);
    /// ```
    pub fn with_external_groups(mut self, groups: Vec<String>) -> Identity {
        self.external_groups = groups;
        self
    }

    /// Returns the external NACM groups resolved by the transport or AAA provider (empty by default).
    pub fn external_groups(&self) -> &[String] {
        &self.external_groups
    }

    /// Attaches the OAuth 2.0 scopes granted by a verified Bearer token (sorted, deduplicated).
    ///
    /// ```
    /// use nos_north::tls::{Identity, Method, Listener};
    ///
    /// let id = Identity::new_value("alice", Method::Bearer, std::net::IpAddr::from([192, 0, 2, 1]), Listener::Mcp)
    ///     .with_scopes(vec!["nos:read".to_owned(), "nos:read".to_owned()]);
    /// assert_eq!(id.scopes(), &["nos:read".to_owned()]);
    /// ```
    pub fn with_scopes(mut self, mut scopes: Vec<String>) -> Identity {
        scopes.sort();
        scopes.dedup();
        self.scopes = scopes;
        self
    }

    /// Returns the OAuth 2.0 scopes granted by the Bearer token (empty for other methods).
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }
}

impl std::fmt::Debug for Identity {
    /// Name, method, address and listener.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identite")
            .field("nom", &self.name)
            .field("methode", &self.method)
            .field("adresse", &self.address)
            .field("porte", &self.listener)
            .field("session", &self.session)
            .field("scopes", &self.scopes.len())
            .finish()
    }
}

/// Kind of alternative name (`SAN`) from which a user name is derived (RFC 7589 §7).
///
/// ```
/// use nos_north::tls::PlaintextKind;
///
/// assert_ne!(PlaintextKind::Rfc822, PlaintextKind::Dns);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaintextKind {
    /// `rfc822Name` (email address).
    Rfc822,
    /// `dNSName`.
    Dns,
    /// `iPAddress`.
    Ip,
}

/// A rule that derives a user name from a client certificate. Rules
/// are tried in config order; the first one that yields a name wins.
///
/// ```
/// use nos_north::tls::{PlaintextKind, CertificateNameRule};
///
/// let rules = vec![CertificateNameRule::FirstSan(PlaintextKind::Rfc822), CertificateNameRule::CommonName];
/// assert_eq!(rules.len(), 2);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateNameRule {
    /// SHA-256 fingerprint of the certificate (64 hexadecimal
    /// digits) given in the config, and associated name.
    Fingerprint {
        /// Expected fingerprint, in hexadecimal.
        fingerprint_hex: String,
        /// User name returned when the fingerprint matches.
        name: String,
    },
    /// The subject's common name (`CN`).
    CommonName,
    /// The first alternative name (`SAN`), whatever its kind.
    AlternativeName,
    /// The first `SAN` of a given kind.
    FirstSan(PlaintextKind),
}

/// TLS configuration of an HTTPS server. **There is no option
/// to disable TLS**, and TLS 1.2 is the minimum (`RFC8040-2.1-MUST-2`).
///
/// ```
/// use std::path::PathBuf;
/// use nos_north::tls::ConfigTls;
///
/// let c = ConfigTls::new_value(PathBuf::from("serveur.pem"), PathBuf::from("serveur.cle"));
/// assert!(!c.require_client_certificate);
/// assert_eq!(c.cache_duration.as_secs(), 300);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigTls {
    /// Server certificate chain (PEM), X.509v3 certificate first (`RFC8040-2.2-MUST-2`).
    pub certificate: PathBuf,
    /// Server private key (PEM). Never written to a message or to a log.
    pub private_key: PathBuf,
    /// Authorities that sign client certificates
    /// (PEM); `None`: no certificate authentication.
    pub client_authorities: Option<PathBuf>,
    /// `true`: a valid client certificate is required; `false`: it is optional.
    pub require_client_certificate: bool,
    /// Rules for deriving the user name from the client certificate, in order.
    pub name_rules: Vec<CertificateNameRule>,
    /// How long a successful password check is cached; `0`: never.
    pub cache_duration: Duration,
}

impl std::fmt::Debug for ConfigTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigTls")
            .field("certificat", &self.certificate)
            .field("cle_privee", &"[masked]")
            .field("autorites_clients", &self.client_authorities)
            .field("exiger_certificat_client", &self.require_client_certificate)
            .field("regles_nom", &self.name_rules)
            .field("duree_cache", &self.cache_duration)
            .finish()
    }
}

impl ConfigTls {
    /// Minimal config: no client authority, optional client
    /// certificate, no name rule, 5-minute cache. Written function.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_north::tls::ConfigTls;
    ///
    /// let c = ConfigTls::new_value(PathBuf::from("a.pem"), PathBuf::from("a.cle"));
    /// assert!(c.name_rules.is_empty());
    /// ```
    pub fn new_value(certificate: PathBuf, private_key: PathBuf) -> ConfigTls {
        ConfigTls {
            certificate,
            private_key,
            client_authorities: None,
            require_client_certificate: false,
            name_rules: Vec::new(),
            cache_duration: Duration::from_secs(300),
        }
    }
}

impl ConfigTls {
    /// Rejects a contradictory configuration. Written function.
    ///
    /// - `require_client_certificate` without `client_authorities`: cannot be satisfied;
    /// - `name_rules` non-empty without `client_authorities`: the rules would never be used;
    /// - `client_authorities` without any name rule: a valid certificate would have no name.
    ///
    /// # Errors
    ///
    /// [`NorthError::Tls`].
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_north::tls::ConfigTls;
    ///
    /// let mut c = ConfigTls::new_value(PathBuf::from("a.pem"), PathBuf::from("a.cle"));
    /// assert!(c.verify().is_ok());
    /// c.require_client_certificate = true;
    /// assert!(c.verify().is_err());
    /// ```
    pub fn verify(&self) -> Result<(), NorthError> {
        let denial = |reason: &str| {
            Err(NorthError::Tls {
                reason: reason.to_owned(),
            })
        };
        if self.client_authorities.is_none() {
            if self.require_client_certificate {
                return denial("client certificate required but no client authority given");
            }
            if !self.name_rules.is_empty() {
                return denial("certificate name rules without client authority");
            }
        } else if self.name_rules.is_empty() {
            return denial("client authority given but no certificate name rule");
        }
        for rule in &self.name_rules {
            if let CertificateNameRule::Fingerprint {
                fingerprint_hex,
                name,
            } = rule
                && (decode_fingerprint(fingerprint_hex).is_none() || !certificate_name_valid(name))
            {
                return denial("invalid fingerprint rule or certificate name");
            }
        }
        Ok(())
    }
}

/// Builds the server `rustls` configuration: TLS 1.2 minimum, certificate and key read from
/// `config`, client certificate verifier if `client_authorities` is given.
///
/// # Errors
///
/// [`NorthError::Tls`]: [`ConfigTls::verify`] refuses, unreadable file, invalid certificate or key, empty chain. The message
/// names the certificate and authority files; to protect secrets, the private key is
/// designated by the fixed label "private key", without its path. The POSIX permission check
/// is applied on Unix; outside Unix, the platform does not provide this mode check.
///
/// ```no_run
/// use std::path::PathBuf;
/// use nos_north::tls::{config_server, ConfigTls};
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let config = ConfigTls::new_value(PathBuf::from("serveur.pem"), PathBuf::from("serveur.cle"));
/// let _rustls = config_server(&config)?;
/// # Ok(()) }
/// ```
pub fn config_server(config: &ConfigTls) -> Result<Arc<rustls::ServerConfig>, NorthError> {
    config.verify()?;

    let certificates_pem = read_bounded_file(
        &config.certificate,
        CERTIFICATES_SIZE_MAX,
        "certificate chain",
    )?;
    let mut certificates = Vec::new();
    for item in rustls::pki_types::CertificateDer::pem_slice_iter(&certificates_pem) {
        match item {
            Ok(certificate) => certificates.push(certificate),
            Err(_) => {
                return Err(tls_file_error(
                    &config.certificate,
                    "invalid PEM certificate chain",
                ));
            }
        }
    }
    let Some(_) = certificates.first() else {
        return Err(tls_file_error(
            &config.certificate,
            "no PEM certificate found",
        ));
    };
    for certificate in &certificates {
        verify_server_certificate(certificate.as_ref(), &config.certificate)?;
    }
    if let Some(leaf) = certificates.first()
        && let Ok((_, cert)) = x509_parser::parse_x509_certificate(leaf.as_ref())
    {
        tracing::info!(
            deadline = %cert.validity().not_after,
            "server certificate at head of chain"
        );
    }

    let mut pem_key = read_private_key(&config.private_key)?;
    let key_result = rustls::pki_types::PrivateKeyDer::from_pem_slice(&pem_key);
    pem_key.fill(0);
    drop(pem_key);
    let key = key_result.map_err(|_| tls_key_error("PEM private key missing or invalid"))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client_verify: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>> =
        if let Some(chemin_autorites) = &config.client_authorities {
            let pem = read_bounded_file(
                chemin_autorites,
                CERTIFICATES_SIZE_MAX,
                "client authorities",
            )?;
            let mut roots = rustls::RootCertStore::empty();
            let mut count = 0usize;
            for item in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                let certificate = item.map_err(|_| {
                    tls_file_error(chemin_autorites, "invalid PEM client authorities")
                })?;
                verify_authority_validity(certificate.as_ref(), chemin_autorites)?;
                roots.add(certificate).map_err(|_| {
                    tls_file_error(chemin_autorites, "invalid client authority certificate")
                })?;
                count = count.saturating_add(1);
            }
            if count == 0 {
                return Err(tls_file_error(
                    chemin_autorites,
                    "no PEM authority certificate found",
                ));
            }
            let verify = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            );
            let verify = if config.require_client_certificate {
                verify.build().map_err(|e| {
                    tls_file_error(
                        chemin_autorites,
                        &format!("invalid client authorities : {e}"),
                    )
                })?
            } else {
                verify.allow_unauthenticated().build().map_err(|e| {
                    tls_file_error(
                        chemin_autorites,
                        &format!("invalid client authorities : {e}"),
                    )
                })?
            };
            Some(verify)
        } else {
            None
        };

    let versions = [&rustls::version::TLS13, &rustls::version::TLS12];
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| tls_key_error(&format!("versions TLS indisponibles : {e}")))?;
    let builder = if let Some(verify) = client_verify {
        builder.with_client_cert_verifier(verify)
    } else {
        builder.with_no_client_auth()
    };
    let server = builder
        .with_single_cert(certificates, key)
        .map_err(|e| tls_key_error(&format!("certificate or key incompatible : {e}")))?;
    let mut server = server;
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(server))
}

/// Reads a private key file after verifying it is a regular file (not a symlink or FIFO),
/// owned by the current process user on Unix with mode `0600` or stricter, and bounded to 1 MiB.
pub fn read_private_key_secure(path: &std::path::Path) -> Result<Vec<u8>, NorthError> {
    read_private_key(path)
}

/// Extracts the user name from a client certificate (DER) according to the `rules` (RFC 7589 §7, via
/// `RFC8040-2.5-MUST-3`). `None` if no rule yields a name. The DER must already have been validated by the TLS
/// handshake; revocation lists (CRL) are not checked in J4. Any CN/SAN syntax anomaly stops
/// identification. Read by `x509-parser`.
/// Body: WP411.
///
/// ```no_run
/// use nos_north::tls::{name_from_certificate, CertificateNameRule};
///
/// # fn example(der: &[u8]) {
/// let name = name_from_certificate(der, &[CertificateNameRule::CommonName]);
/// println!("{name:?}");
/// # }
/// ```
pub fn name_from_certificate(der: &[u8], rules: &[CertificateNameRule]) -> Option<String> {
    if der.is_empty() || der.len() > CERTIFICATE_DER_SIZE_MAX {
        return None;
    }
    let (remains, certificate) = x509_parser::parse_x509_certificate(der).ok()?;
    if !remains.is_empty() {
        return None;
    }
    for rule in rules {
        let name = match rule {
            CertificateNameRule::Fingerprint {
                fingerprint_hex,
                name,
            } => {
                let expected_value = decode_fingerprint(fingerprint_hex)?;
                let computed = sha2::Sha256::digest(der);
                if equality_constant_time(&computed, &expected_value) {
                    Some(name.clone())
                } else {
                    None
                }
            }
            CertificateNameRule::CommonName => common_name(&certificate)?,
            CertificateNameRule::AlternativeName => {
                let without = certificate.subject_alternative_name().ok()?;
                match first_san(without.map(|e| e.value.general_names.as_slice()), None) {
                    Ok(name) => name,
                    Err(()) => return None,
                }
            }
            CertificateNameRule::FirstSan(kind) => {
                let without = certificate.subject_alternative_name().ok()?;
                match first_san(
                    without.map(|e| e.value.general_names.as_slice()),
                    Some(*kind),
                ) {
                    Ok(name) => name,
                    Err(()) => return None,
                }
            }
        };
        if let Some(name) = name {
            if !certificate_name_valid(&name) {
                return None;
            }
            return Some(name);
        }
    }
    None
}

fn first_san(
    names: Option<&[x509_parser::extensions::GeneralName<'_>]>,
    kind: Option<PlaintextKind>,
) -> Result<Option<String>, ()> {
    let Some(names) = names else { return Ok(None) };
    for name in names {
        if let x509_parser::extensions::GeneralName::IPAddress(bytes) = name
            && bytes.len() != 4
            && bytes.len() != 16
        {
            return Err(());
        }
        if matches!(
            name,
            x509_parser::extensions::GeneralName::RFC822Name("")
                | x509_parser::extensions::GeneralName::DNSName("")
                | x509_parser::extensions::GeneralName::URI("")
        ) {
            return Err(());
        }
        let candidate = match (kind, name) {
            (None, x509_parser::extensions::GeneralName::RFC822Name(s))
            | (None, x509_parser::extensions::GeneralName::DNSName(s)) => Some((*s).to_owned()),
            (Some(PlaintextKind::Rfc822), x509_parser::extensions::GeneralName::RFC822Name(s)) => {
                Some((*s).to_owned())
            }
            (Some(PlaintextKind::Dns), x509_parser::extensions::GeneralName::DNSName(s)) => {
                Some((*s).to_owned())
            }
            (
                None | Some(PlaintextKind::Ip),
                x509_parser::extensions::GeneralName::IPAddress(bytes),
            ) => {
                let address = match bytes.len() {
                    4 => IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]),
                    16 => {
                        let mut addr_bytes = [0u8; 16];
                        addr_bytes.copy_from_slice(bytes);
                        IpAddr::from(addr_bytes)
                    }
                    _ => return Err(()),
                };
                Some(address.to_string())
            }
            _ => None,
        };
        if let Some(value) = candidate {
            if value.is_empty() {
                return Err(());
            }
            if !certificate_name_valid(&value) {
                return Err(());
            }
            return Ok(Some(value));
        }
        if kind.is_none() {
            return Err(());
        }
    }
    Ok(None)
}

fn common_name(
    certificate: &x509_parser::certificate::X509Certificate<'_>,
) -> Option<Option<String>> {
    let mut names = certificate.subject().iter_common_name();
    let Some(first) = names.next() else {
        return Some(None);
    };
    if !cn_singular(1 + names.count()) {
        return None;
    }
    Some(Some(first.as_str().ok()?.to_owned()))
}

fn cn_singular(count: usize) -> bool {
    count == 1
}

fn certificate_name_valid(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && !name.chars().any(char::is_control)
}

fn decode_fingerprint(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut output = [0u8; 32];
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for (i, pair) in pairs.iter().enumerate() {
        output[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(output)
}

fn nibble(o: u8) -> Option<u8> {
    match o {
        b'0'..=b'9' => Some(o - b'0'),
        b'a'..=b'f' => Some(o - b'a' + 10),
        b'A'..=b'F' => Some(o - b'A' + 10),
        _ => None,
    }
}

fn equality_constant_time(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    std::hint::black_box(
        left.iter()
            .zip(right)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b)),
    ) == 0
}

fn read_private_key(path: &std::path::Path) -> Result<Vec<u8>, NorthError> {
    let link =
        std::fs::symlink_metadata(path).map_err(|_| tls_key_error("private key unreadable"))?;
    if link.file_type().is_symlink() || !link.file_type().is_file() {
        return Err(tls_key_error("private key : regular file required"));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK avoids blocking on a FIFO replacement; O_NOFOLLOW makes the opening
        // itself resistant to a concurrent replacement of the path by a symbolic link.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        options.custom_flags(OPENING_NOT_BLOCKING | OPENING_WITHOUT_LINK);
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        options.custom_flags(OPENING_NOT_BLOCKING | OPENING_WITHOUT_LINK);
    }
    let mut file = options
        .open(path)
        .map_err(|_| tls_key_error("private key unreadable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| tls_key_error("private key unreadable"))?;
    if !metadata.is_file() {
        return Err(tls_key_error("private key : regular file required"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid_process = uid_process().ok_or_else(|| tls_key_error("private key unreadable"))?;
        if metadata.uid() != uid_process {
            return Err(tls_key_error(
                "private key : wrong owner (it must belong to the server user : copy it with cp, then chmod 600)",
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(tls_key_error(
                "private key : permissions too open (0600 required ; fix with `chmod 600` on the key)",
            ));
        }
    }
    let size = metadata.len();
    if size > KEY_SIZE_MAX {
        return Err(tls_key_error(&format!(
            "private key too large (maximum {KEY_SIZE_MAX} bytes)"
        )));
    }
    let capability = usize::try_from(size).unwrap_or(KEY_SIZE_MAX as usize);
    let mut content = Vec::with_capacity(capability);
    file.by_ref()
        .take(KEY_SIZE_MAX.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(|_| tls_key_error("private key unreadable"))?;
    if content.len() as u64 > KEY_SIZE_MAX {
        content.fill(0);
        return Err(tls_key_error("private key too large"));
    }
    Ok(content)
}

/// Process user identifier. On Linux, the owner of `/proc/self` is the effective
/// user of the process: no external command, no direct system call.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn uid_process() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// Process user identifier outside Linux (without dependency on `libc`): `id -u`.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn uid_process() -> Option<u32> {
    let output = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn read_bounded_file(
    path: &std::path::Path,
    limit: u64,
    label: &str,
) -> Result<Vec<u8>, NorthError> {
    let file = File::open(path).map_err(|e| file_error(path, label, &e.to_string()))?;
    let mut content = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(|e| file_error(path, label, &e.to_string()))?;
    if content.len() as u64 > limit {
        return Err(tls_file_error(
            path,
            &format!("{label} too large (maximum {limit} bytes)"),
        ));
    }
    Ok(content)
}

fn tls_file_error(path: &std::path::Path, reason: &str) -> NorthError {
    NorthError::Tls {
        reason: format!("{} « {} »", reason, path.display()),
    }
}

fn tls_key_error(reason: &str) -> NorthError {
    NorthError::Tls {
        reason: reason.to_owned(),
    }
}

fn file_error(path: &std::path::Path, label: &str, cause: &str) -> NorthError {
    tls_file_error(path, &format!("{label} unreadable : {cause}"))
}

fn verify_server_certificate(der: &[u8], path: &std::path::Path) -> Result<(), NorthError> {
    let (remains, certificate) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| tls_file_error(path, "invalid X.509 certificate"))?;
    if !remains.is_empty() {
        return Err(tls_file_error(path, "X.509 certificate with trailing data"));
    }
    if certificate.version() != x509_parser::x509::X509Version::V3 {
        return Err(tls_file_error(
            path,
            "the server certificate must be X.509v3",
        ));
    }
    if !certificate.validity().is_valid() {
        return Err(tls_file_error(
            path,
            "server certificate expired or not yet valid",
        ));
    }
    Ok(())
}

fn verify_authority_validity(der: &[u8], path: &std::path::Path) -> Result<(), NorthError> {
    let (remains, certificate) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| tls_file_error(path, "invalid client authority X.509 certificate"))?;
    if !remains.is_empty() || !certificate.validity().is_valid() {
        return Err(tls_file_error(
            path,
            "client authority certificate expired or invalid",
        ));
    }
    Ok(())
}

/// The **single** authenticator for the four listeners
/// (`RFC8040-2.5-MUST-1`). Synchronous methods (the `argon2` computation is heavy:
/// the caller runs them in `spawn_blocking`), object-safe (`Arc<dyn Authenticator>`).
///
/// Common rules: on failure the error is [`NorthError::Authentication`], without saying whether the
/// name or the secret was wrong; an unknown name costs **the same
/// computation** as a wrong password; no method writes a secret to a log.
///
/// ```no_run
/// use nos_north::tls::{Authenticator, Listener};
///
/// # fn example(a: &dyn Authenticator) -> Result<(), nos_north::errors::NorthError> {
/// let id = a.verify_password("alice", "secret", std::net::IpAddr::from([192, 0, 2, 7]), Listener::Cli)?;
/// println!("{}", id.name);
/// # Ok(()) }
/// ```
pub trait Authenticator: Send + Sync {
    /// Checks a name and a password (SSH, HTTP Basic, `login` JSON-RPC).
    fn verify_password(
        &self,
        name: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError>;

    /// Checks an SSH public key presented by `name` (`openssh_key`: line in the
    /// `authorized_keys` format, without mandatory comment).
    fn verify_public_key(
        &self,
        name: &str,
        openssh_key: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError>;

    /// Extracts the identity of a client certificate (DER) already validated by TLS, according to the rules of
    /// [`ConfigTls::name_rules`]. The name must be a known user.
    fn identity_from_certificate(
        &self,
        der: &[u8],
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError>;

    /// Verifies an OIDC / OAuth 2.0 Bearer token (`Authorization: Bearer <jwt>`).
    ///
    /// Refused by default when no external bearer verifier is configured.
    fn verify_bearer(
        &self,
        _token: &str,
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "bearer authentication is not enabled".to_owned(),
        })
    }

    /// Whether this authenticator accepts `Bearer` tokens on HTTPS listeners.
    fn supports_bearer(&self) -> bool {
        false
    }

    /// Verifies an OAuth 2.0 Bearer token issued **for one protected resource** (RFC 8707): the
    /// `aud` claim must contain `audience` (instead of the listener-wide configured audience),
    /// and the returned [`Identity`] carries the granted scopes ([`Identity::scopes`]). Used by
    /// the MCP endpoint, whose tokens must never be accepted elsewhere and vice versa.
    ///
    /// Refused by default when no external bearer verifier is configured.
    fn verify_bearer_for_audience(
        &self,
        _token: &str,
        _audience: &str,
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "bearer authentication is not enabled".to_owned(),
        })
    }
}

/// An exposed NETCONF datastore. `startup` does not exist.
///
/// ```
/// use nos_north::tls::Datastore;
///
/// assert_eq!(Datastore::Candidate.name(), "candidate");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Datastore {
    /// The configuration in service.
    Running,
    /// The shared working copy.
    Candidate,
}

impl Datastore {
    /// Name of the datastore in messages. Written function.
    ///
    /// ```
    /// use nos_north::tls::Datastore;
    ///
    /// assert_eq!(Datastore::Running.name(), "running");
    /// ```
    pub fn name(self) -> &'static str {
        match self {
            Datastore::Running => "running",
            Datastore::Candidate => "candidate",
        }
    }
}

/// Which version of the configuration to read.
///
/// ```
/// use nos_north::tls::ReadVersion;
/// use nos_store::engine::CommitNumber;
///
/// assert_ne!(ReadVersion::Current, ReadVersion::Commit(CommitNumber(3)));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadVersion {
    /// The current version of the datastore.
    Current,
    /// A specific commit from the history.
    Commit(CommitNumber),
    /// The version that was current at that moment.
    Instant(Timestamp),
}

/// Where a node sits in the northbound tree: server tree, or configuration
/// of a device (device-specific schema, `models(id)`). Produced by parsing RESTCONF
/// URIs, JSON-RPC paths and NETCONF filters (contract point no. 1).
///
/// ```
/// use nos_data::path::DataPath;
/// use nos_north::tls::NorthboundTarget;
/// use nos_store::engine::DeviceId;
///
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let c = NorthboundTarget::Device { id: DeviceId::new("r1")?, path: DataPath::root() };
/// assert!(c.device().is_some());
/// assert!(c.path().is_root());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NorthboundTarget {
    /// A node of the server tree (compatible `ncs` modules, services).
    Server(DataPath),
    /// A node of a device's configuration (path relative to `config`).
    Device {
        /// Device.
        id: DeviceId,
        /// Path in the device's schema.
        path: DataPath,
    },
}

impl NorthboundTarget {
    /// The path, whatever the level. Written function.
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_north::tls::NorthboundTarget;
    ///
    /// assert!(NorthboundTarget::Server(DataPath::root()).path().is_root());
    /// ```
    pub fn path(&self) -> &DataPath {
        match self {
            NorthboundTarget::Server(path) | NorthboundTarget::Device { path, .. } => path,
        }
    }

    /// The targeted device, or `None` for the server tree. Written function.
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_north::tls::NorthboundTarget;
    ///
    /// assert!(NorthboundTarget::Server(DataPath::root()).device().is_none());
    /// ```
    pub fn device(&self) -> Option<&DeviceId> {
        match self {
            NorthboundTarget::Server(_) => None,
            NorthboundTarget::Device { id, .. } => Some(id),
        }
    }
}

/// A change requested by a listener: for the server tree (`device` to
/// `None`) or for a device. Becomes a [`ModificationTarget`] of this device's M4 plan.
///
/// ```no_run
/// use nos_north::tls::NorthboundModification;
/// use nos_txn::plan::ModificationTarget;
///
/// # fn example(target: ModificationTarget) {
/// let m = NorthboundModification { device: None, target };
/// assert!(m.device.is_none());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct NorthboundModification {
    /// Targeted device; `None`: server tree.
    pub device: Option<DeviceId>,
    /// Desired edit or configuration.
    pub target: ModificationTarget,
}

/// A computed plan, ready to be applied or shown (`dry-run`).
///
/// ```no_run
/// use nos_north::tls::NorthPlan;
///
/// # fn example(p: &NorthPlan) {
/// println!("{} device(s)", p.devices.len());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct NorthPlan {
    /// The M4 plan.
    pub plan: Plan,
    /// Its fingerprint, returned at application time.
    pub fingerprint: PlanFingerprint,
    /// Affected devices, sorted.
    pub devices: Vec<DeviceId>,
    /// The plan with no change: nothing to apply.
    pub empty: bool,
}

/// Requested confirmed commit (RFC 6241 §8.4).
///
/// ```
/// use std::time::Duration;
/// use nos_north::tls::ConfirmedNorthbound;
///
/// let c = ConfirmedNorthbound { timeout: Duration::from_secs(600), persist: None };
/// assert_eq!(c.timeout.as_secs(), 600);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedNorthbound {
    /// Delay before automatic rollback (600 s by default on the listener side, RFC 6241 §8.4.1).
    pub timeout: Duration,
    /// `persist`: token that attaches the confirmed commit to another session.
    pub persist: Option<String>,
}

/// Commit queue behavior requested by a northbound commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NorthCommitQueueOptions {
    /// `async`, `sync`, or `bypass`.
    pub dispatch: nos_txn::commit_queue::Dispatch,
    /// Maximum time to wait for `sync`; `None` uses the configured default.
    pub timeout: Option<Duration>,
    /// Error policy for the queued item; `None` uses the global default.
    pub error_option: Option<nos_txn::commit_queue::ErrorOption>,
    /// Service instance paths that produced this transaction.
    pub services: Vec<String>,
}

/// Commit settings.
///
/// ```
/// use nos_north::tls::NorthCommitOptions;
///
/// let o = NorthCommitOptions::new_items("restconf PUT /restconf/data/x");
/// assert!(!o.without_effect);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NorthCommitOptions {
    /// Start of the message: `<listener> <operation>`; the core adds the comment, the label and
    /// `[transaction <id>]`.
    pub message: String,
    /// User's comment.
    pub comment: Option<String>,
    /// User's label.
    pub label: Option<String>,
    /// Confirmed commit.
    pub confirmed: Option<ConfirmedNorthbound>,
    /// `dry-run`: computes and validates, sends nothing.
    pub without_effect: bool,
    /// Commit queue request. `None` follows the configured global/device defaults.
    pub commit_queue: Option<NorthCommitQueueOptions>,
}

impl NorthCommitOptions {
    /// Default settings with the given `message`. Written function.
    ///
    /// ```
    /// use nos_north::tls::NorthCommitOptions;
    ///
    /// assert!(NorthCommitOptions::new_items("netconf commit").confirmed.is_none());
    /// ```
    pub fn new_items(message: &str) -> NorthCommitOptions {
        NorthCommitOptions {
            message: message.to_owned(),
            comment: None,
            label: None,
            confirmed: None,
            without_effect: false,
            commit_queue: None,
        }
    }
}

/// Result of a commit.
///
/// ```no_run
/// use nos_north::tls::NorthboundCommitResult;
///
/// # fn example(r: &NorthboundCommitResult) {
/// println!("{}", r.transaction);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct NorthboundCommitResult {
    /// Identifier of the M4 transaction (header `Nos-Transaction-Id`, field `transaction_id`).
    pub transaction: IdTransaction,
    /// Commit queue item identifier, set when the commit was queued.
    pub queue_id: Option<u64>,
    /// Commit recorded; `None` for a `dry-run` or an empty plan.
    pub version: Option<CommitNumber>,
    /// Text of the plan (native format), filled in for a `dry-run`.
    pub plan_text: Option<String>,
}

/// Who holds a lock.
///
/// ```
/// use nos_north::tls::{Datastore, NorthboundLock};
///
/// let v = NorthboundLock { datastore: Datastore::Running, session: 4, user: "alice".to_owned() };
/// assert_eq!(v.session, 4);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NorthboundLock {
    /// Locked datastore.
    pub datastore: Datastore,
    /// NETCONF (or JSON-RPC, CLI) session number of the holder.
    pub session: u32,
    /// Name of the holder user.
    pub user: String,
}

/// A confirmed commit in progress.
///
/// ```no_run
/// use nos_north::tls::NorthConfirmationState;
///
/// # fn example(e: &NorthConfirmationState) {
/// println!("{:?}", e.persist);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NorthConfirmationState {
    /// `persist` of the confirmed commit, if it has one.
    pub persist: Option<String>,
    /// Seconds remaining before automatic rollback.
    pub seconds_remaining: u64,
    /// User who started it.
    pub user: String,
}

/// Kind of access, for the NACM call point (J7).
///
/// ```
/// use nos_north::tls::AccessAction;
///
/// assert_ne!(AccessAction::Read, AccessAction::Write);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessAction {
    /// Read (`get`, `GET`).
    Read,
    /// Write (`edit-config`, `PUT`, `commit`).
    Write,
    /// Execution of an RPC or an action.
    Execution,
}

/// What the CLI can say about a device to declare (`devices device <id> address ...`). Only the fields entered are
/// `Some`: for a **known** device, the core changes only those; for a **new** device, it
/// requires the address, the profile and the credentials (the port is 830 if empty).
///
/// `identifiers`: the **names** of the environment variables (user, password),
/// never their values. No secret passes through this structure.
///
/// ```
/// use nos_north::tls::NorthDeviceRecord;
/// use nos_store::engine::DeviceId;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let f = NorthDeviceRecord {
///     id: DeviceId::new("sros1")?,
///     address: Some("10.77.140.10".to_owned()),
///     port: None,
///     profile: Some("nokia-sros".to_owned()),
///     identifiers: Some(("SROS_USER".to_owned(), "SROS_MDP".to_owned())),
/// };
/// assert!(f.port.is_none());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NorthDeviceRecord {
    /// Device name.
    pub id: DeviceId,
    /// IP address or hostname of the management interface.
    pub address: Option<String>,
    /// NETCONF port; `None`: unchanged (known device) or 830 (new device).
    pub port: Option<u16>,
    /// Name of the `nos-connect` profile.
    pub profile: Option<String>,
    /// Names of the environment variables for the user and the password.
    pub identifiers: Option<(String, String)>,
}

/// One row of `show devices list`.
///
/// A column the core does not know is `None` and is written `-`.
///
/// ```
/// use nos_north::tls::DeviceSummary;
/// use nos_store::engine::DeviceId;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let row = DeviceSummary {
///     id: DeviceId::new("r1")?,
///     address: Some("192.0.2.1".to_owned()),
///     port: Some(830),
///     profile: Some("example".to_owned()),
///     sync: None,
/// };
/// assert_eq!(row.port, Some(830));
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSummary {
    /// Name of the device.
    pub id: DeviceId,
    /// Address or host name of the management interface.
    pub address: Option<String>,
    /// Management port.
    pub port: Option<u16>,
    /// Name of the `nos-connect` profile (it fixes the transport).
    pub profile: Option<String>,
    /// Synchronization state, when the core knows it without connecting.
    pub sync: Option<String>,
}

/// A device management request, coming from the interactive CLI while
/// the server runs. The core handles it like the offline `nos-server device <id> ...` commands
/// (same store, same process), with the caller's identity as author.
///
/// ```
/// use nos_north::tls::{AccessAction, DeviceRequest};
/// use nos_store::engine::DeviceId;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let d = DeviceRequest::CheckSync(DeviceId::new("sros1")?);
/// assert_eq!(d.action(), AccessAction::Read);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceRequest {
    /// Adds the device or modifies the entered fields (CLI commit).
    Declare(NorthDeviceRecord),
    /// Removes the device (`no devices device <id>` then commit).
    Remove(DeviceId),
    /// `devices device <id> ssh fetch-host-keys`: reads the host key, records its SHA256 fingerprint.
    RecoverHostKeys(DeviceId),
    /// `devices device <id> sync-from`.
    SyncFrom(DeviceId),
    /// `devices device <id> load-models`: loads and compiles the device models without synchronizing.
    LoadModels(DeviceId),
    /// `devices device <id> check-sync`.
    CheckSync(DeviceId),
    /// `devices device <id> compare-config`.
    CompareConfig(DeviceId),
    /// `devices device <id> migrate new-ned-id <id> [dry-run] [no-networking] [verbose]`.
    Migrate {
        /// Device to migrate.
        device: DeviceId,
        /// Loaded NETCONF NED identity (canonical `namespace:name` or unique local name).
        new_ned_id: String,
        /// Analyze changes without committing them.
        dry_run: bool,
        /// Convert the local copy without contacting the device.
        no_networking: bool,
        /// Report service instances rather than compact service paths.
        verbose: bool,
    },
}

impl DeviceRequest {
    /// The targeted device. Written function.
    pub fn device(&self) -> &DeviceId {
        match self {
            DeviceRequest::Declare(record) => &record.id,
            DeviceRequest::Remove(id)
            | DeviceRequest::RecoverHostKeys(id)
            | DeviceRequest::SyncFrom(id)
            | DeviceRequest::LoadModels(id)
            | DeviceRequest::CheckSync(id)
            | DeviceRequest::CompareConfig(id) => id,
            DeviceRequest::Migrate { device, .. } => device,
        }
    }

    /// The kind of access to authorize (NACM call point): `Read` for `check-sync` and
    /// `compare-config` (no write), `Write` for the rest. Written function.
    pub fn action(&self) -> AccessAction {
        match self {
            DeviceRequest::CheckSync(_) | DeviceRequest::CompareConfig(_) => AccessAction::Read,
            _ => AccessAction::Write,
        }
    }
}

/// Result of a [`DeviceRequest`]: the text to show (lines ended by a newline,
/// without secret) and the "success" indication (`false` for a `check-sync` or
/// `compare-config` drift, which remains a result and not an error).
///
/// ```
/// use nos_north::tls::DeviceResult;
///
/// let r = DeviceResult { text: "sros1: in sync\n".to_owned(), succeeded: true };
/// assert!(r.succeeded);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceResult {
    /// Text to display.
    pub text: String,
    /// False: the device is not in sync, or the action returned a failure that the text explains.
    pub succeeded: bool,
}

/// `error-option` of the `commit-queued` RPC of the `nos-lsa` module (WP1001 §5).
///
/// ```
/// use nos_north::tls::LsaErrorOption;
///
/// assert_eq!(LsaErrorOption::default(), LsaErrorOption::Continue);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LsaErrorOption {
    /// `continue` (default): the other devices keep their change.
    #[default]
    Continue,
    /// `rollback`: the devices already done are rolled back.
    Rollback,
    /// `stop`: the item is locked and blocks its successors.
    Stop,
}

/// Administrative operations for the local device commit queue.
#[derive(Debug, Clone)]
pub enum CommitQueueOperation {
    /// Lists active and retained completed items.
    List,
    /// Locks an item until an operator unlocks or deletes it.
    Lock(u64),
    /// Unlocks an item.
    Unlock(u64),
    /// Deletes a non-executing item.
    Delete(u64),
    /// Removes selected device changes from a non-atomic item.
    Prune {
        /// Queue item identifier.
        id: u64,
        /// Device changes to remove.
        devices: Vec<DeviceId>,
    },
    /// Purges eligible items touching the selected devices.
    Purge(Vec<DeviceId>),
    /// Clears every item that is not executing.
    Clear,
    /// Waits for an item to finish, with a bounded timeout.
    Wait {
        /// Queue item identifier.
        id: u64,
        /// Maximum time to wait.
        timeout: Duration,
    },
    /// Waits until no queue item remains active, with a bounded timeout.
    WaitEmpty {
        /// Maximum time to wait.
        timeout: Duration,
    },
}

/// Input of the `commit-queued` RPC of the `nos-lsa` module: what the lower node needs to enqueue the
/// candidate of the calling session.
///
/// ```
/// use nos_north::tls::{LsaErrorOption, QueuedCommitRequest};
///
/// let r = QueuedCommitRequest::default();
/// assert!(r.atomic);
/// assert_eq!(r.error_option, LsaErrorOption::Continue);
/// assert!(r.label.is_none() && r.comment.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedCommitRequest {
    /// Error handling policy (`continue` by default).
    pub error_option: LsaErrorOption,
    /// Apply all devices atomically (`true` by default) or independently.
    pub atomic: bool,
    /// Idempotency label scoped to the calling user.
    pub label: Option<String>,
    /// Operator comment attached to the commit.
    pub comment: Option<String>,
}

impl Default for QueuedCommitRequest {
    fn default() -> QueuedCommitRequest {
        QueuedCommitRequest {
            error_option: LsaErrorOption::Continue,
            atomic: true,
            label: None,
            comment: None,
        }
    }
}

/// State of a lower commit queue item (`state` leaf of `queue-item-status`).
///
/// ```
/// use nos_north::tls::QueueItemState;
///
/// assert_ne!(QueueItemState::Waiting, QueueItemState::Completed);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueItemState {
    /// `waiting`: blocked by older items.
    Waiting,
    /// `executing`.
    Executing,
    /// `locked`.
    Locked,
    /// `completed`.
    Completed,
    /// `failed`.
    Failed,
}

/// A device that failed during the execution of a queue item (`failed-device` list).
///
/// ```
/// use nos_north::tls::LsaFailedDevice;
///
/// let f = LsaFailedDevice { name: "r1".to_owned(), reason: "unreachable".to_owned() };
/// assert_eq!(f.name, "r1");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaFailedDevice {
    /// Device name.
    pub name: String,
    /// Sanitized reason (no secret, no configuration content).
    pub reason: String,
}

/// Output of the `queue-item-status` RPC.
///
/// ```
/// use nos_north::tls::{QueueItemState, QueueItemStatus};
///
/// let s = QueueItemStatus {
///     state: QueueItemState::Executing,
///     waiting_for: Vec::new(),
///     failed_devices: Vec::new(),
/// };
/// assert_eq!(s.state, QueueItemState::Executing);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueItemStatus {
    /// Current state.
    pub state: QueueItemState,
    /// Older items blocking this one (state `waiting`).
    pub waiting_for: Vec<u64>,
    /// Devices that failed (state `failed`).
    pub failed_devices: Vec<LsaFailedDevice>,
}

/// `action` of the `lsa-devices-action` RPC.
///
/// ```
/// use nos_north::tls::{AccessAction, LsaAction};
///
/// assert_eq!(LsaAction::CheckSync.access(), AccessAction::Read);
/// assert_eq!(LsaAction::SyncFrom.access(), AccessAction::Write);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LsaAction {
    /// `check-sync`.
    CheckSync,
    /// `compare-config`.
    CompareConfig,
    /// `sync-from`.
    SyncFrom,
}

impl LsaAction {
    /// The kind of access to authorize: `Read` for `check-sync` and `compare-config`, `Write` for
    /// `sync-from`. Written function.
    pub fn access(&self) -> AccessAction {
        match self {
            LsaAction::CheckSync | LsaAction::CompareConfig => AccessAction::Read,
            LsaAction::SyncFrom => AccessAction::Write,
        }
    }
}

/// `status` leaf of one `result` of `lsa-devices-action`.
///
/// ```
/// use nos_north::tls::LsaDeviceStatus;
///
/// assert_ne!(LsaDeviceStatus::InSync, LsaDeviceStatus::OutOfSync);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LsaDeviceStatus {
    /// `in-sync`.
    InSync,
    /// `out-of-sync`.
    OutOfSync,
    /// `unknown`.
    Unknown,
    /// `locked`.
    Locked,
    /// `ok`.
    Ok,
    /// `error`.
    Error,
}

/// One `result` entry of `lsa-devices-action`: one per device.
///
/// ```
/// use nos_north::tls::{LsaDeviceResult, LsaDeviceStatus};
///
/// let r = LsaDeviceResult {
///     device: "r1".to_owned(),
///     status: LsaDeviceStatus::InSync,
///     diff: None,
///     reason: None,
/// };
/// assert_eq!(r.status, LsaDeviceStatus::InSync);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaDeviceResult {
    /// Device name.
    pub device: String,
    /// Status.
    pub status: LsaDeviceStatus,
    /// Formatted diff (`compare-config`, `out-of-sync`).
    pub diff: Option<String>,
    /// Sanitized message on `error`, `unknown` or `locked`.
    pub reason: Option<String>,
}

/// Options for generating a declarative profile from the CLI (`generate-profile`).
///
/// ```
/// use nos_north::tls::OptionsProfilNord;
///
/// let o = OptionsProfilNord {
///     name: "mon-profil".to_owned(),
///     brand: None,
///     model: None,
///     family: None,
///     overwrite: false,
/// };
/// assert!(!o.overwrite);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsProfilNord {
    /// Profile name (`[a-z0-9][a-z0-9-]*`, 63 characters at most).
    pub name: String,
    /// Enforced brand, or `None` to derive it from the capabilities.
    pub brand: Option<String>,
    /// Enforced model, or `None` (`a-complete_now`).
    pub model: Option<String>,
    /// Enforced family, or `None` (`a-complete_now`).
    pub family: Option<String>,
    /// Overwrite an existing profile of the same name.
    pub overwrite: bool,
}

/// Format requested for a structured per-device dry-run preview (`?dry-run=native` or `xml`,
/// or interactive CLI `commit dry-run outformat cli|native|xml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunPreviewFormat {
    /// Masked native payload per touched device (`?dry-run=native` / `outformat native`).
    Native,
    /// Masked NETCONF `<config>` XML payload per touched device (`?dry-run=xml` / `outformat xml`).
    Xml,
    /// Masked CLI diff (`+/-`) per touched scope (`outformat cli`).
    Cli,
}

/// Per-device dry-run payload returned by [`Core::preview_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDryRun {
    /// Device identifier (or `"local-node"` for server-level changes).
    pub name: String,
    /// Masked configuration payload for this device.
    pub data: String,
}

/// One conflicting path detected when rebasing or committing a private candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateCandidateConflict {
    /// Target scope (`"server"`, `"services"`, `"inventory"`, or `"device <id>"`).
    pub scope: String,
    /// Canonical YANG data path where both `running` and the private candidate diverged.
    pub path: String,
    /// Masked value at the session's snapshot base (`None` if absent).
    pub base_value: Option<String>,
    /// Masked value currently in `running` (`None` if absent).
    pub running_value: Option<String>,
    /// Masked value wanted by the private candidate (`None` if deleted/absent).
    pub candidate_value: Option<String>,
}

/// Outcome of an explicit `rebase` operation on a session's private candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebaseReport {
    /// Target commit number after rebase (if any).
    pub new_base: Option<nos_store::engine::CommitNumber>,
    /// Number of targets cleanly rebased onto newer `running` commits.
    pub rebased_targets: usize,
    /// Conflicts preventing automatic rebase (empty when rebase succeeded).
    pub conflicts: Vec<PrivateCandidateConflict>,
}

/// Denial returned by default [`Core`] implementations without private candidate support.
fn private_candidate_not_supported() -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label: ErrorLabel::OperationNotSupported,
        path: None,
        message: "private candidate datastores are not supported by this core".to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

/// Filter of [`Core::list_alarms`]. The limit is checked by the caller (1 to 1 000).
///
/// ```
/// use nos_north::tls::AlarmQuery;
///
/// let q = AlarmQuery { device: None, active_only: true, severity_min: None, limit: 50 };
/// assert!(q.active_only);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmQuery {
    /// Only the alarms of this device.
    pub device: Option<DeviceId>,
    /// Only the alarms that are not cleared.
    pub active_only: bool,
    /// Minimum last perceived severity: `indeterminate`, `warning`, `minor`, `major` or
    /// `critical`.
    pub severity_min: Option<String>,
    /// Maximum number of rows returned (most recent change first).
    pub limit: usize,
}

/// One alarm of the alarm table, as shown to a northbound client (texts already bounded by the
/// alarm table; no secret is stored in an alarm).
///
/// ```
/// use nos_north::tls::AlarmView;
///
/// let a = AlarmView {
///     device: "pe-paris".to_owned(),
///     managed_object: "pe-paris".to_owned(),
///     alarm_type: "connection-failure".to_owned(),
///     specific_problem: String::new(),
///     severity: "major".to_owned(),
///     cleared: false,
///     last_change: "2026-12-18T08:00:00Z".to_owned(),
///     text: "NETCONF session lost".to_owned(),
/// };
/// assert!(!a.cleared);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmView {
    /// Device.
    pub device: String,
    /// Managed object.
    pub managed_object: String,
    /// Alarm type identity (without module prefix).
    pub alarm_type: String,
    /// Specific problem (empty if none).
    pub specific_problem: String,
    /// Last perceived severity (`cleared` once cleared).
    pub severity: String,
    /// Whether the alarm is cleared.
    pub cleared: bool,
    /// Last status change, RFC 3339 UTC.
    pub last_change: String,
    /// Last alarm text.
    pub text: String,
}

/// Day-2 service operation from the interactive CLI (`services check-sync`, `services re-deploy`,
/// `services get-modifications`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRequest {
    /// Checks whether the devices touched by the service instance match its expected state.
    CheckSync {
        /// Service point name.
        point: String,
        /// Instance key (`v` or `k1=v1,k2=v2`).
        key: String,
    },
    /// Recomputes and reapplies (or previews when `dry_run` is `true`) the service instance.
    Redeploy {
        /// Service point name.
        point: String,
        /// Instance key (`v` or `k1=v1,k2=v2`).
        key: String,
        /// Preview the plan without writing to devices or storage.
        dry_run: bool,
    },
    /// Displays the device modifications owned by the service instance.
    GetModifications {
        /// Service point name.
        point: String,
        /// Instance key (`v` or `k1=v1,k2=v2`).
        key: String,
    },
    /// Un-deploys (removes device changes and deletes, or previews when `dry_run` is `true`) the
    /// service instance.
    Undeploy {
        /// Service point name.
        point: String,
        /// Instance key (`v` or `k1=v1,k2=v2`).
        key: String,
        /// Preview the un-deploy plan without writing to devices or storage.
        dry_run: bool,
    },
}

impl ServiceRequest {
    /// Required access action (`Read` for `check-sync` and `get-modifications`, `Write` for `re-deploy` and `un-deploy`).
    pub fn action(&self) -> AccessAction {
        match self {
            ServiceRequest::CheckSync { .. } | ServiceRequest::GetModifications { .. } => {
                AccessAction::Read
            }
            ServiceRequest::Redeploy { .. } | ServiceRequest::Undeploy { .. } => {
                AccessAction::Write
            }
        }
    }
}

/// Denial of the default bodies of the `nos-lsa` methods of [`Core`].
fn lsa_not_supported() -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label: ErrorLabel::OperationNotSupported,
        path: None,
        message: "the LSA queue extension is not connected to this core".to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

/// Result of a call of the [`Core`]: a future `Send` returned on demand
/// (the trait stays object-safe, with no extra dependency).
pub type FutureCore<'a, T> = Pin<Box<dyn Future<Output = Result<T, NorthError>> + Send + 'a>>;

/// The facade of the listeners to the core (M1 schema, M2 data, M3 storage, M4
/// transactions, M7 services). Implemented by `nos-server`, like `Engine` in J1. **One method per
/// operation, without presentation**: the listeners translate, the core decides.
///
/// Common rules:
///
/// - any write is **one M4 transaction** (`prepare_plan` then `apply_plan`) done with
///   the caller's [`Identity`], which becomes the author of the commit; `identity.session`
///   says to which session the locks and confirmed commits belong;
/// - **RESTCONF, `commit` JSON-RPC and `edit-config` NETCONF on `running` do not touch
///   `candidate`**: they go through `prepare_plan` then `apply_plan` directly; `candidate`
///   is shared and protected by locks;
/// - `prepare_candidate_plan` refuses (`operation-failed`, `error-app-tag` `candidate-expired`) if
///   `running` has changed since the last synchronization of `candidate`;
/// - **no method returns a device secret** (password,
///   key, `authgroup`): the core masks or omits them;
/// - errors are [`NorthError`], without a new variant per method;
/// - a NETCONF lock or a confirmed commit on `persist-id` from another
///   session refuses the write (`NorthError::Protocol` of label `lock-denied` or `in-use`);
/// - reading a device goes through the saved
///   copy (`read_config`), never through a connection.
///
/// ```no_run
/// use nos_north::tls::{Core, Datastore, Identity};
///
/// # async fn example(core: &dyn Core, id: &Identity) -> Result<(), nos_north::errors::NorthError> {
/// let lock = core.holding_lock(Datastore::Running).await?;
/// println!("{lock:?} {}", id.name);
/// # Ok(()) }
/// ```
pub trait Core: Send + Sync {
    /// Server tree schema (compatible modules `ncs` and services).
    fn schema_server(&self) -> Arc<YangContext>;

    /// Reads or changes the persistent device commit queue for the interactive CLI.
    fn commit_queue_operation(
        &self,
        _identity: &Identity,
        _operation: CommitQueueOperation,
    ) -> FutureCore<'_, String> {
        Box::pin(async {
            Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationNotSupported,
                path: None,
                message: "device commit queue administration is not connected to this core"
                    .to_owned(),
                app_tag: None,
                info: Vec::new(),
            })
        })
    }

    /// Schema specific to a device (`models(id)`).
    fn schema_device(&self, id: &DeviceId) -> FutureCore<'_, Arc<YangContext>>;

    /// Device identifiers, sorted.
    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>>;

    /// Loaded NETCONF NED identityrefs, in a CLI-usable `module:identity` form.
    fn list_ned_ids(&self) -> FutureCore<'_, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Loaded package state for the interactive `show packages` command.
    fn packages_state(&self) -> FutureCore<'_, Vec<crate::commands::PackageSummary>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Package metadata for the interactive `show packages package <name>` command.
    fn package_detail(&self, _name: &str) -> FutureCore<'_, Option<String>> {
        Box::pin(async { Ok(None) })
    }

    /// Reads a configuration (scope `Config`). `None`: the node does not exist. For a device:
    /// the copy saved at `version`.
    fn read_config(
        &self,
        identity: &Identity,
        datastore: Datastore,
        target: &NorthboundTarget,
        version: ReadVersion,
    ) -> FutureCore<'_, Option<DataTree>>;

    /// Reads an unmasked/unfiltered configuration snapshot strictly to construct the base of an
    /// authorized write (`POST`/`PUT`/`PATCH`/`DELETE`, `copy-config`), preventing `Wanted` diffs
    /// from erasing preexisting sensitive or NACM-hidden leaves. Must never be exposed to read
    /// responses directly.
    fn read_config_for_write(
        &self,
        identity: &Identity,
        datastore: Datastore,
        target: &NorthboundTarget,
        version: ReadVersion,
    ) -> FutureCore<'_, Option<DataTree>> {
        self.read_config(identity, datastore, target, version)
    }

    /// Reads the state data (`config false`) of a server node (`get`, `GET`). `None`: missing.
    fn read_state(
        &self,
        identity: &Identity,
        target: &NorthboundTarget,
    ) -> FutureCore<'_, Option<DataTree>>;

    /// Computes the change plan **without connection or write**.
    fn prepare_plan(
        &self,
        identity: &Identity,
        modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, NorthPlan>;

    /// Computes the plan that would bring `running` to the state of `candidate`.
    fn prepare_candidate_plan(&self, identity: &Identity) -> FutureCore<'_, NorthPlan>;

    /// Applies a plan: one M4 transaction with `identity` as author. The commit message follows
    /// `options.message`. The result carries the transaction identifier.
    fn apply_plan(
        &self,
        identity: &Identity,
        plan: &NorthPlan,
        options: &NorthCommitOptions,
    ) -> FutureCore<'_, NorthboundCommitResult>;

    /// Writes to `candidate` (`edit-config` on `candidate`, `copy-config`).
    fn modify_candidate(
        &self,
        identity: &Identity,
        modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, ()>;

    /// Validates `candidate` or `running` (`validate`, `validate_commit`). Nothing is sent.
    fn validate(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()>;

    /// Makes `candidate` identical to `running` (`discard-changes`).
    fn cancel_candidate(&self, identity: &Identity) -> FutureCore<'_, ()>;

    /// Takes a lock for the session of `identity` (`identity.session` is required). Denial:
    /// `lock-denied` with the holder's number in `info`.
    fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()>;

    /// Releases the lock of the session of `identity`. Denied if this session is not the holder.
    fn release_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()>;

    /// **End of a session** (close, drop, inactivity, `kill-session`): releases its locks
    /// and cancels a confirmed commit started by this session **without `persist`** (rollback,
    /// RFC 6241 §8.4.1). A confirmed commit with `persist` survives the session. Idempotent.
    fn session_terminated(&self, session: u32) -> FutureCore<'_, ()>;

    /// Who holds the datastore lock, if it is held.
    fn holding_lock(&self, datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>>;

    /// State of the ongoing confirmed commit, if any.
    fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>>;

    /// Confirms the ongoing confirmed commit (`commit` without `confirmed`, `confirm_commit`).
    /// `persist_id` is required if the commit has a `persist`.
    fn confirm(&self, identity: &Identity, persist_id: Option<&str>) -> FutureCore<'_, ()>;

    /// Cancels the confirmed commit and rolls back (`cancel-commit`, `abort_commit`).
    fn cancel_confirmation(
        &self,
        identity: &Identity,
        persist_id: Option<&str>,
    ) -> FutureCore<'_, ()>;

    /// Executes an RPC or action; returns the output, `None` if the operation has no output.
    /// `device`: the device whose schema defines the operation, `None` for the server.
    fn execute_operation(
        &self,
        identity: &Identity,
        device: Option<&DeviceId>,
        entry: OperationTree,
    ) -> FutureCore<'_, Option<OperationTree>>;

    /// YANG text of a loaded module (`get-schema`, RESTCONF schema resource).
    fn source_module(&self, name: &str, revision: Option<&str>) -> FutureCore<'_, String>;

    /// The last `limit` commits, from newest to oldest (`ncs:rollback`, history).
    fn history_log(&self, identity: &Identity, limit: usize) -> FutureCore<'_, Vec<CommitSummary>>;

    /// **NACM call point** (J7): allows or denies an access. In J4, any
    /// authenticated user has all rights: the default implementation accepts.
    /// **This default behavior changes in J7** (denial if NACM is not
    /// configured); a core that wants to be strict already overrides it.
    ///
    /// ```no_run
    /// use nos_north::tls::{AccessAction, NorthboundTarget, Core, Identity};
    ///
    /// # fn example(c: &dyn Core, id: &Identity, target: &NorthboundTarget) -> Result<(), nos_north::errors::NorthError> {
    /// c.authorize(id, AccessAction::Read, target)?;
    /// # Ok(()) }
    /// ```
    fn authorize(
        &self,
        _identity: &Identity,
        _action: AccessAction,
        _target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        Ok(())
    }

    /// Fine-grained CRUD authorization (`Create`, `Update`, `Delete`, `Read`, `Exec`) with an
    /// optional YANG schema for `nacm:default-deny-*` evaluation. Defaults to [`Core::authorize`].
    fn authorize_crud(
        &self,
        identity: &Identity,
        access: crate::nacm::AccessType,
        target: &NorthboundTarget,
        _schema: Option<&YangContext>,
    ) -> Result<(), NorthError> {
        let action = match access {
            crate::nacm::AccessType::Read => AccessAction::Read,
            crate::nacm::AccessType::Exec => AccessAction::Execution,
            crate::nacm::AccessType::Create
            | crate::nacm::AccessType::Update
            | crate::nacm::AccessType::Delete => AccessAction::Write,
        };
        self.authorize(identity, action, target)
    }

    /// Coarse pre-check verifying whether `identity` may write at least one node at or beneath
    /// `target` before computing fine-grained edit/diff CRUD checks. Defaults to
    /// `self.authorize(identity, AccessAction::Write, target)`.
    fn authorize_may_write(
        &self,
        identity: &Identity,
        target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        self.authorize(identity, AccessAction::Write, target)
    }

    /// Whether the core distributes the YANG text of the schema module `module`
    /// (`/restconf/yang/<module>`, the `schema` leaf of `modules-state`).
    ///
    /// Default body: every module of the server schema is distributed.
    fn schema_text_served(&self, _module: &str) -> bool {
        true
    }

    /// Whether `identity` may close the session of the user `owner` (`logout session`,
    /// `kill-session`). Closing one's own user's sessions is always allowed by the real core; any
    /// other user's session needs an administrator or an explicit right.
    ///
    /// Default body: every authenticated account may (a core without session policy).
    fn authorize_session_close(
        &self,
        _identity: &Identity,
        _owner: &str,
    ) -> Result<(), NorthError> {
        Ok(())
    }

    /// **Device management from the gates** (interactive CLI): add or modify the record,
    /// remove, read and save the host key fingerprint, `sync-from`, `check-sync`,
    /// `compare-config`. Same process and same store as the RESTCONF and NETCONF gates; the commit
    /// author is `identity.name`. Writes refused on a cluster follower (`step-leader`, with
    /// the leader's address). **No secret** in the result or in an error.
    ///
    /// Default body: denial `operation-not-supported` (a core that does not manage devices).
    ///
    /// ```no_run
    /// use nos_north::tls::{Core, DeviceRequest, Identity};
    /// use nos_store::engine::DeviceId;
    ///
    /// # async fn example(c: &dyn Core, i: &Identity) -> Result<(), Box<dyn std::error::Error>> {
    /// let r = c.manage_device(i, DeviceRequest::CheckSync(DeviceId::new("sros1")?)).await?;
    /// println!("{}", r.text);
    /// # Ok(()) }
    /// ```
    /// The deep form of a `check-sync` or `compare-config` request (`devices device <node> check-sync
    /// deep`): on a lower node of a two-stage deployment, the devices below it are read again whatever
    /// `deep_by_default` says. The default is the plain request.
    fn manage_device_deep(
        &self,
        identity: &Identity,
        request: DeviceRequest,
    ) -> FutureCore<'_, DeviceResult> {
        self.manage_device(identity, request)
    }

    /// Manages a device (see the examples above).
    fn manage_device(
        &self,
        _identity: &Identity,
        _request: DeviceRequest,
    ) -> FutureCore<'_, DeviceResult> {
        Box::pin(async {
            Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationNotSupported,
                path: None,
                message: "device management is not connected to this core".to_owned(),
                app_tag: None,
                info: Vec::new(),
            })
        })
    }

    /// `commit-queued` of the `nos-lsa` module: validates the candidate of the caller's session and
    /// enqueues it on this (lower) node, asynchronously, even when the queue is off by default. Returns
    /// the queue item identifier; the same `(user, label)` returns the same identifier. The commit author is
    /// `identity.name`.
    ///
    /// Default body: denial `operation-not-supported`.
    fn commit_queued(
        &self,
        _identity: &Identity,
        _request: QueuedCommitRequest,
    ) -> FutureCore<'_, u64> {
        Box::pin(async { Err(lsa_not_supported()) })
    }

    /// `queue-item-status` of the `nos-lsa` module. An unknown item gives `data-missing`.
    ///
    /// Default body: denial `operation-not-supported`.
    fn queue_item_status(
        &self,
        _identity: &Identity,
        _item_id: u64,
    ) -> FutureCore<'_, QueueItemStatus> {
        Box::pin(async { Err(lsa_not_supported()) })
    }

    /// `queue-item-rollback` of the `nos-lsa` module: enqueues the rollback of a completed item and
    /// returns the new item identifier. An unknown item gives `data-missing`.
    ///
    /// Default body: denial `operation-not-supported`.
    fn queue_item_rollback(&self, _identity: &Identity, _item_id: u64) -> FutureCore<'_, u64> {
        Box::pin(async { Err(lsa_not_supported()) })
    }

    /// `rollback configuration`: loads into the candidate, for every device that had a
    /// configuration at commit `target`, the configuration of that commit. Nothing is sent to a
    /// device: the user then applies it with `commit`, which computes the usual plan.
    ///
    /// Default body: denial `operation-not-supported`.
    fn rollback_candidate(
        &self,
        _identity: &Identity,
        _target: nos_store::engine::CommitNumber,
    ) -> FutureCore<'_, ()> {
        Box::pin(async {
            Err(NorthError::Protocol {
                error_type: crate::errors::ErrorType::Application,
                label: crate::errors::ErrorLabel::OperationNotSupported,
                path: None,
                message: "rollback not supported".to_owned(),
                app_tag: None,
                info: Vec::new(),
            })
        })
    }

    /// `lsa-devices-action` of the `nos-lsa` module: `check-sync`, `compare-config` or `sync-from` on the
    /// named devices (empty: all devices of this node); one result per device.
    ///
    /// Default body: denial `operation-not-supported`.
    fn lsa_devices_action(
        &self,
        _identity: &Identity,
        _action: LsaAction,
        _devices: Vec<String>,
    ) -> FutureCore<'_, Vec<LsaDeviceResult>> {
        Box::pin(async { Err(lsa_not_supported()) })
    }

    /// Capability URIs (`<namespace>?module=<name>&revision=<rev>`) of the YANG models that the loaded
    /// service packages bring to the served schema; the NETCONF `<hello>` announces them after the
    /// fixed list. Only these models: the other modules of the schema are not announced.
    ///
    /// Default body: none.
    fn package_module_capabilities(&self) -> Vec<String> {
        Vec::new()
    }

    /// The inventory for `show devices list`: one row per declared device, sorted by name.
    ///
    /// Default body: the names of [`Core::list_devices`], without the other columns.
    fn list_inventory(&self, _identity: &Identity) -> FutureCore<'_, Vec<DeviceSummary>> {
        Box::pin(async move {
            Ok(self
                .list_devices()
                .await?
                .into_iter()
                .map(|id| DeviceSummary {
                    id,
                    address: None,
                    port: None,
                    profile: None,
                    sync: None,
                })
                .collect())
        })
    }

    /// Text shown by `show devices device <name>`.
    ///
    /// The default implementation uses the inventory summary. A server may add device-type
    /// metadata and connection warnings that are available in its backing inventory.
    fn device_details(&self, identity: &Identity, id: &DeviceId) -> FutureCore<'_, String> {
        let identity = identity.clone();
        let id = id.clone();
        Box::pin(async move {
            let row = self
                .list_inventory(&identity)
                .await?
                .into_iter()
                .find(|row| row.id == id)
                .ok_or_else(|| NorthError::Protocol {
                    error_type: crate::errors::ErrorType::Application,
                    label: crate::errors::ErrorLabel::DataMissing,
                    path: None,
                    message: format!("unknown device {id}"),
                    app_tag: None,
                    info: Vec::new(),
                })?;
            let mut lines = vec![format!("device {id}")];
            if let Some(address) = row.address {
                lines.push(format!("  address: {address}"));
            }
            if let Some(port) = row.port {
                lines.push(format!("  port: {port}"));
            }
            if let Some(profile) = row.profile {
                lines.push(format!("  profile: {profile}"));
            }
            if let Some(sync) = row.sync {
                lines.push(format!("  sync: {sync}"));
            }
            Ok(format!("{}\n", lines.join("\n")))
        })
    }

    /// Generates a declarative profile proposal from the device's capabilities and schemas,
    /// and writes it to the profiles directory.
    ///
    /// Default body: denial `operation-not-supported`.
    fn generer_profil(
        &self,
        _identity: &Identity,
        _device: &DeviceId,
        _options: &OptionsProfilNord,
    ) -> FutureCore<'_, DeviceResult> {
        Box::pin(async {
            Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationNotSupported,
                path: None,
                message: "profile generation is not connected to this core".to_owned(),
                app_tag: None,
                info: Vec::new(),
            })
        })
    }

    /// Configured interactive CLI prompt host name, or `None` for the default `"nos"`.
    fn cli_host_name(&self) -> Option<&str> {
        None
    }

    /// Computes a structured per-device dry-run preview for RESTCONF `?dry-run=native` and
    /// `?dry-run=xml`. Returns `Ok(None)` when the core uses the generic northbound fallback.
    fn preview_plan(
        &self,
        _identity: &Identity,
        _plan: &NorthPlan,
        _format: DryRunPreviewFormat,
    ) -> FutureCore<'_, Option<Vec<DeviceDryRun>>> {
        Box::pin(async { Ok(None) })
    }

    /// Executes an interactive Day-2 operation on a deployed service instance (`check-sync`,
    /// `re-deploy`, `get-modifications`).
    ///
    /// Default body: denial `operation-not-supported`.
    fn manage_service(
        &self,
        _identity: &Identity,
        _request: ServiceRequest,
    ) -> FutureCore<'_, DeviceResult> {
        Box::pin(async {
            Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationNotSupported,
                path: None,
                message: "service Day-2 management is not connected to this core".to_owned(),
                app_tag: None,
                info: Vec::new(),
            })
        })
    }

    /// Lists the alarm table rows of the devices that `identity` may read (NACM), most recent
    /// change first.
    ///
    /// Default body: denial `operation-not-supported`.
    fn list_alarms(
        &self,
        _identity: &Identity,
        _query: &AlarmQuery,
    ) -> FutureCore<'_, Vec<AlarmView>> {
        Box::pin(async {
            Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationNotSupported,
                path: None,
                message: "the alarm table is not connected to this core".to_owned(),
                app_tag: None,
                info: Vec::new(),
            })
        })
    }

    /// Opens an isolated private candidate datastore bound to `identity.session`.
    ///
    /// Default body: denial `operation-not-supported`.
    fn open_private_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
        Box::pin(async { Err(private_candidate_not_supported()) })
    }

    /// Closes and discards the private candidate bound to `identity.session`. Idempotent.
    fn close_private_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Rebases the session's private candidate onto current `running` when edits are disjoint,
    /// or returns the list of conflicting paths without mutating the private candidate.
    ///
    /// Default body: denial `operation-not-supported`.
    fn rebase_private_candidate(&self, _identity: &Identity) -> FutureCore<'_, RebaseReport> {
        Box::pin(async { Err(private_candidate_not_supported()) })
    }

    /// Marks or unmarks the caller's session as holding a CLI exclusive candidate guard so that
    /// unexpected disconnect (`session_terminated`) discards uncommitted shared candidate edits
    /// before releasing the [`Datastore::Candidate`] lock.
    fn register_exclusive_cli(&self, _identity: &Identity, _active: bool) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Gate limits (point no. 9 of the contract). Exceeding a limit returns `too-big` / `413` or a
/// session refusal, never a crash.
///
/// ```
/// use nos_north::tls::ListenerLimits;
///
/// let l = ListenerLimits::default();
/// assert_eq!(l.message_max_size, 16 * 1024 * 1024);
/// assert_eq!(l.max_requests_per_session, 10_000);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerLimits {
    /// Maximum size of a NETCONF message and of a RESTCONF or JSON-RPC body (bytes).
    pub message_max_size: usize,
    /// Maximum size of a response (bytes); beyond that: `too-big` (`400` for HTTP).
    pub max_response_size: usize,
    /// Maximum number of **authenticated** NETCONF and CLI sessions open in total (counted
    /// after authentication, not at connection).
    pub sessions_max: usize,
    /// Maximum number of SSH connections **not yet authenticated**, in total.
    pub max_unauthenticated_connections: usize,
    /// Maximum number of connections (authenticated or not) per client address.
    pub max_connections_per_address: usize,
    /// Maximum number of authentication attempts per SSH connection.
    pub max_authentication_attempts: u32,
    /// Timeout for the TLS or SSH handshake.
    pub handshake_timeout: Duration,
    /// Timeout to receive the client's `hello` for NETCONF after the subsystem is opened.
    pub hello_timeout: Duration,
    /// HTTP header read timeout (protects against slow reads).
    pub headers_read_timeout: Duration,
    /// HTTP body read timeout.
    pub body_read_timeout: Duration,
    /// Maximum number of open HTTPS connections (RESTCONF and JSON-RPC).
    pub max_https_connections: usize,
    /// Maximum duration of an HTTP request, body reading included.
    pub request_max_duration: Duration,
    /// Maximum URI length (`414` beyond that).
    pub max_uri_length: usize,
    /// Maximum total size of all HTTP headers (`431` beyond that).
    pub max_headers_size: usize,
    /// Maximum number of open JSON-RPC sessions.
    pub sessions_jsonrpc_max: usize,
    /// Maximum number of logical transactions (`new_trans`) open per JSON-RPC session.
    pub transactions_logical_max: usize,
    /// Maximum number of requests per JSON-RPC session (`session.overload`).
    pub max_requests_per_session: u64,
    /// Maximum number of `argon2id` computations at the same time (authenticator semaphore).
    pub computations_argon2_concurrent: usize,
    /// Inactivity before closing a JSON-RPC session.
    pub inactivity_jsonrpc: Duration,
    /// Inactivity before closing a NETCONF session; `None`: never.
    pub inactivity_netconf: Option<Duration>,
    /// Inactivity before closing a CLI session; `None`: never.
    pub inactivity_cli: Option<Duration>,
}

impl Default for ListenerLimits {
    /// Starting values: 16 MiB per message, 64 MiB per response, 1 000 authenticated sessions,
    /// 100 unauthenticated connections, 20 connections per address, 3 authentication attempts,
    /// 30 s for the handshake and `hello`, 10 s for headers, 30 s for body, 1 000 HTTPS
    /// connections, 5 minutes per request, 8 KiB URI, 64 KiB headers, 1 000 JSON-RPC sessions
    /// with 16 logical transactions each and 10 000 requests, 4 `argon2id` computations at the same time,
    /// 30 minutes of inactivity for JSON-RPC, no timeout for NETCONF and CLI. Function written.
    ///
    /// ```
    /// use nos_north::tls::ListenerLimits;
    ///
    /// assert_eq!(ListenerLimits::default().sessions_max, 1_000);
    /// ```
    fn default() -> ListenerLimits {
        ListenerLimits {
            message_max_size: 16 * 1024 * 1024,
            max_response_size: 64 * 1024 * 1024,
            sessions_max: 1_000,
            max_unauthenticated_connections: 100,
            max_connections_per_address: 20,
            max_authentication_attempts: 3,
            handshake_timeout: Duration::from_secs(30),
            hello_timeout: Duration::from_secs(30),
            headers_read_timeout: Duration::from_secs(10),
            body_read_timeout: Duration::from_secs(30),
            max_https_connections: 1_000,
            request_max_duration: Duration::from_secs(300),
            max_uri_length: 8 * 1024,
            max_headers_size: 64 * 1024,
            sessions_jsonrpc_max: 1_000,
            transactions_logical_max: 16,
            max_requests_per_session: 10_000,
            computations_argon2_concurrent: 4,
            inactivity_jsonrpc: Duration::from_secs(30 * 60),
            inactivity_netconf: None,
            inactivity_cli: None,
        }
    }
}

/// What the server knows about an open session (monitoring RFC 6022 `sessions`, `kill-session`):
/// copy at a given instant, rendered by the [`SessionRegistry`].
///
/// ```no_run
/// use nos_north::tls::InfoSession;
///
/// # fn example(i: &InfoSession) {
/// println!("{} {} {}", i.id, i.identity.name, i.rpc_received);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct InfoSession {
    /// Session number (`session-id`), unique across all gates, never zero.
    pub id: u32,
    /// Who is connected (its `session` is `Some(id)`).
    pub identity: Identity,
    /// Connection instant.
    pub opened_at: Timestamp,
    /// Number of `rpc` or of requests received (`in-rpcs` of the monitoring).
    pub rpc_received: u64,
    /// Number of error responses (`in-bad-rpcs` / `out-rpc-errors`).
    pub rpc_in_error: u64,
}

/// An open session and its close signal: the receiver switches to `true` when someone
/// requests closing (`kill-session`, server shutdown); the session loop watches it.
///
/// ```no_run
/// use nos_north::tls::OpenSession;
///
/// # async fn example(mut s: OpenSession) {
/// let _ = s.closing.changed().await;
/// println!("{}", s.info.id);
/// # }
/// ```
#[derive(Debug)]
pub struct OpenSession {
    /// Session description.
    pub info: InfoSession,
    /// Close requested signal.
    pub closing: tokio::sync::watch::Receiver<bool>,
}

/// The **single** registry of sessions for all gates (NETCONF, CLI, JSON-RPC): assigns
/// unique `u32` numbers (never zero, never reused while the session lives), keeps the
/// [`InfoSession`] with their counters, enforces `sessions_max` **after** authentication
/// and carries each session's close signal. `kill-session` and the monitoring
/// `ietf-netconf-monitoring` (session list) depend on it. Body: WP416.
///
/// ```no_run
/// use nos_north::tls::{ListenerLimits, SessionRegistry};
///
/// let registry = SessionRegistry::new(&ListenerLimits::default());
/// assert_eq!(registry.count(), 0);
/// ```
pub struct SessionRegistry {
    limit: usize,
    sessions: Mutex<HashMap<u32, RecordedSession>>,
}

struct RecordedSession {
    info: InfoSession,
    closing: tokio::sync::watch::Sender<bool>,
}

static NEXT_SESSION_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

impl SessionRegistry {
    /// Empty registry, limited to `limits.sessions_max` sessions. Function written.
    ///
    /// ```no_run
    /// use nos_north::tls::{ListenerLimits, SessionRegistry};
    ///
    /// let _ = SessionRegistry::new(&ListenerLimits::default());
    /// ```
    pub fn new(limits: &ListenerLimits) -> SessionRegistry {
        SessionRegistry {
            limit: limits.sessions_max,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Registers a session for an **already authenticated** identity and assigns it its number.
    ///
    /// # Errors
    ///
    /// [`NorthError::Limit`] (`sessions`) if the registry is full.
    ///
    /// ```no_run
    /// # fn example(r: &nos_north::tls::SessionRegistry, id: &nos_north::tls::Identity) -> Result<(), nos_north::errors::NorthError> {
    /// let s = r.open(id, nos_store::engine::Timestamp(0))?;
    /// assert_ne!(s.info.id, 0);
    /// # Ok(()) }
    /// ```
    pub fn open(&self, identity: &Identity, now: Timestamp) -> Result<OpenSession, NorthError> {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sessions.len() >= self.limit {
            return Err(NorthError::Limit {
                limit: "sessions".to_owned(),
                maximum: u64::try_from(self.limit).unwrap_or(u64::MAX),
            });
        }

        let id = loop {
            let candidate = NEXT_SESSION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if candidate != 0 && !sessions.contains_key(&candidate) {
                break candidate;
            }
        };
        let identity = identity.clone().with_session(id);
        let info = InfoSession {
            id,
            identity,
            opened_at: now,
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let (fermeture_emetteur, closing) = tokio::sync::watch::channel(false);
        sessions.insert(
            id,
            RecordedSession {
                info: info.clone(),
                closing: fermeture_emetteur,
            },
        );
        Ok(OpenSession { info, closing })
    }

    /// Removes the session from the registry (idempotent). The caller then calls
    /// `Core::session_terminated`.
    ///
    /// ```no_run
    /// # fn example(r: &nos_north::tls::SessionRegistry) {
    /// r.close(7);
    /// # }
    /// ```
    pub fn close(&self, id: u32) {
        let recording = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
        if let Some(recording) = recording {
            recording.closing.send_replace(true);
        }
    }

    /// `kill-session`: requests closing of session `id`, opened through any gate.
    ///
    /// # Errors
    ///
    /// `Protocol` `invalid-value` if `id` is unknown or is the session of `by` (RFC 6241
    /// §7.9); nothing is killed.
    ///
    /// ```no_run
    /// # fn example(r: &nos_north::tls::SessionRegistry, by: &nos_north::tls::Identity) -> Result<(), nos_north::errors::NorthError> {
    /// r.request_close(7, by)?;
    /// # Ok(()) }
    /// ```
    pub fn request_close(&self, id: u32, by: &Identity) -> Result<(), NorthError> {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(recording) = sessions.get(&id) else {
            return Err(NorthError::Protocol {
                error_type: ErrorType::Protocol,
                label: ErrorLabel::InvalidValue,
                path: None,
                message: format!("unknown session : {id}"),
                app_tag: None,
                info: Vec::new(),
            });
        };
        if by.session == Some(id) {
            return Err(NorthError::Protocol {
                error_type: ErrorType::Protocol,
                label: ErrorLabel::InvalidValue,
                path: None,
                message: "cannot close its own session".to_owned(),
                app_tag: None,
                info: Vec::new(),
            });
        }
        recording.closing.send_replace(true);
        Ok(())
    }

    /// Counts a request received by the session (`in_error`: the response is an error).
    ///
    /// ```no_run
    /// # fn example(r: &nos_north::tls::SessionRegistry) {
    /// r.count_request(7, false);
    /// # }
    /// ```
    pub fn count_request(&self, id: u32, in_error: bool) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(recording) = sessions.get_mut(&id) {
            recording.info.rpc_received = recording.info.rpc_received.saturating_add(1);
            if in_error {
                recording.info.rpc_in_error = recording.info.rpc_in_error.saturating_add(1);
            }
        }
    }

    /// Open sessions, sorted by number (monitoring).
    ///
    /// ```no_run
    /// # fn example(r: &nos_north::tls::SessionRegistry) {
    /// println!("{}", r.list_entries().len());
    /// # }
    /// ```
    pub fn list_entries(&self) -> Vec<InfoSession> {
        let mut sessions: Vec<_> = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(|session| session.info.clone())
            .collect();
        sessions.sort_by_key(|session| session.id);
        sessions
    }

    /// Number of open sessions.
    ///
    /// ```no_run
    /// # fn example(r: &nos_north::tls::SessionRegistry) {
    /// let _ = r.count();
    /// # }
    /// ```
    pub fn count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

impl std::fmt::Debug for SessionRegistry {
    /// Without the session contents.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistreSessions")
            .field("limite", &self.limit)
            .finish_non_exhaustive()
    }
}

/// Everything a gate receives to do its work: the core, the authenticator and the limits. Shared
/// (`Arc`) among the gates.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::tls::{Authenticator, Core, ListenersContext, ListenerLimits};
///
/// # fn example(core: Arc<dyn Core>, auth: Arc<dyn Authenticator>) {
/// let context = Arc::new(ListenersContext::new(core, auth, ListenerLimits::default()));
/// let _ = context.limits.message_max_size;
/// # }
/// ```
#[derive(Clone)]
pub struct ListenersContext {
    /// Access to the core.
    pub core: Arc<dyn Core>,
    /// Single authenticator.
    pub authenticator: Arc<dyn Authenticator>,
    /// Limits.
    pub limits: ListenerLimits,
    /// Single session registry (NETCONF, CLI, JSON-RPC).
    pub sessions: Arc<SessionRegistry>,
    /// MCP endpoint state (policy and mode, changeable at runtime). Disabled by default.
    pub mcp: Arc<crate::mcp::McpRuntime>,
}

impl ListenersContext {
    /// Groups the three elements and creates the [`SessionRegistry`]. Function written.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use nos_north::tls::{Authenticator, Core, ListenersContext, ListenerLimits};
    ///
    /// # fn example(core: Arc<dyn Core>, auth: Arc<dyn Authenticator>) {
    /// let _ = ListenersContext::new(core, auth, ListenerLimits::default());
    /// # }
    /// ```
    pub fn new(
        core: Arc<dyn Core>,
        authenticator: Arc<dyn Authenticator>,
        limits: ListenerLimits,
    ) -> ListenersContext {
        let sessions = Arc::new(SessionRegistry::new(&limits));
        ListenersContext {
            core,
            authenticator,
            limits,
            sessions,
            mcp: Arc::new(crate::mcp::McpRuntime::disabled()),
        }
    }

    /// Same context serving the MCP endpoint with `mcp` (shared with the server, which changes
    /// its policy or mode at runtime).
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use nos_north::mcp::McpRuntime;
    /// use nos_north::tls::{Authenticator, Core, ListenersContext, ListenerLimits};
    ///
    /// # fn example(core: Arc<dyn Core>, auth: Arc<dyn Authenticator>) {
    /// let runtime = Arc::new(McpRuntime::disabled());
    /// let context = ListenersContext::new(core, auth, ListenerLimits::default()).with_mcp(runtime);
    /// assert!(!context.mcp.effective_mode().is_enabled());
    /// # }
    /// ```
    pub fn with_mcp(mut self, mcp: Arc<crate::mcp::McpRuntime>) -> ListenersContext {
        self.mcp = mcp;
        self
    }
}

impl std::fmt::Debug for ListenersContext {
    /// Limits only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextePortes")
            .field("limites", &self.limits)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CertificateNameRule, ConfigTls, Identity, Listener, ListenerLimits, Method, PlaintextKind,
        SessionRegistry, decode_fingerprint, equality_constant_time, name_from_certificate,
    };
    use crate::errors::NorthError;
    use nos_store::engine::Timestamp;
    use std::net::Ipv4Addr;

    fn cert_test(cn_names: &[&str], without: Vec<rcgen::SanType>) -> (Vec<u8>, String) {
        let key = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("test key: {e}"));
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|e| panic!("test parameters: {e}"));
        params.distinguished_name = rcgen::DistinguishedName::new();
        for cn in cn_names {
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, *cn);
        }
        params.subject_alt_names = without;
        let cert = params
            .self_signed(&key)
            .unwrap_or_else(|e| panic!("test certificate: {e}"));
        (cert.der().as_ref().to_vec(), key.serialize_pem())
    }

    fn folder_test() -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let folder = std::env::temp_dir().join(format!("wp411-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("test folder: {e}"));
        folder
    }

    fn test_rules(name_rules: Vec<CertificateNameRule>) -> ConfigTls {
        let mut config = ConfigTls::new_value("cert.pem".into(), "cle.pem".into());
        config.client_authorities = Some("ca.pem".into());
        config.name_rules = name_rules;
        config
    }

    // configured fingerprint exactly 64 hexadecimal digits and non-empty name
    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn config_tls_rejects_invalid_fingerprint_rules() {
        let invalid = test_rules(vec![CertificateNameRule::Fingerprint {
            fingerprint_hex: "z".repeat(64),
            name: "alice".into(),
        }]);
        assert!(invalid.verify().is_err());
        let empty = test_rules(vec![CertificateNameRule::Fingerprint {
            fingerprint_hex: "00".repeat(32),
            name: String::new(),
        }]);
        assert!(empty.verify().is_err());
        let valid = test_rules(vec![CertificateNameRule::Fingerprint {
            fingerprint_hex: "aB".repeat(32),
            name: "alice".into(),
        }]);
        assert!(valid.verify().is_ok());
    }

    // the private key is a regular file, permissions checked on the descriptor
    // exigence: BRIEF-SEC-5
    #[test]
    fn reading_key_refuses_folder_and_symbolic_link_without_exposing_path() {
        let folder = folder_test();
        #[cfg(target_os = "linux")]
        {
            assert_eq!(super::OPENING_NOT_BLOCKING, 0o4000);
            assert_eq!(super::OPENING_WITHOUT_LINK, 0o400000);
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            assert_eq!(super::OPENING_NOT_BLOCKING, 0x4);
            assert_eq!(super::OPENING_WITHOUT_LINK, 0x100);
        }
        let outcome = super::read_private_key(&folder);
        assert!(outcome.is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::fs::symlink;
            let target = folder.join("cible");
            std::fs::write(&target, b"secret").unwrap_or_else(|e| panic!("write: {e}"));
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))
                .unwrap_or_else(|e| panic!("permissions: {e}"));
            assert!(super::read_private_key(&target).is_err());
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
                .unwrap_or_else(|e| panic!("permissions: {e}"));
            assert!(
                matches!(super::read_private_key(&target), Ok(addr_bytes) if addr_bytes == b"secret")
            );
            let link = folder.join("lien");
            symlink(&target, &link).unwrap_or_else(|e| panic!("link: {e}"));
            let error = super::read_private_key(&link).expect_err("symbolic link refused");
            assert!(!error.to_string().contains(&link.display().to_string()));
        }
        std::fs::remove_dir_all(folder).unwrap_or_else(|e| panic!("cleanup: {e}"));
    }

    // A readable-by-all key stays refused, and the message says what to do (J10 bench, D3).
    #[cfg(unix)]
    #[test]
    fn world_readable_key_is_refused_with_the_fix_in_the_message() {
        use std::os::unix::fs::PermissionsExt;
        let folder = folder_test();
        let key = folder.join("serveur.cle");
        std::fs::write(&key, b"secret").unwrap_or_else(|e| panic!("write: {e}"));
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("permissions: {e}"));
        let error = super::read_private_key(&key).expect_err("key readable by everyone refused");
        let text = error.to_string();
        assert!(text.contains("0600"), "{text}");
        assert!(text.contains("chmod 600"), "{text}");
        assert!(!text.contains(&key.display().to_string()), "{text}");
        std::fs::remove_dir_all(folder).unwrap_or_else(|e| panic!("cleanup: {e}"));
    }

    // ambiguous or malformed CN refuses identification without fallback
    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn certificate_name_refused_ambiguous_cn_and_invalid_name() {
        assert!(!super::cn_singular(2));
        assert!(super::cn_singular(1));
        let (empty, _) = cert_test(&[""], vec![]);
        let fingerprint = sha256_hex_local(&empty);
        assert_eq!(
            name_from_certificate(
                &empty,
                &[
                    CertificateNameRule::CommonName,
                    CertificateNameRule::Fingerprint {
                        fingerprint_hex: fingerprint,
                        name: "fallback".into()
                    },
                ],
            ),
            None
        );
        let (control, _) = cert_test(&["alice\nadmin"], vec![]);
        assert_eq!(
            name_from_certificate(&control, &[CertificateNameRule::CommonName]),
            None
        );
        let (long, _) = cert_test(&[&"a".repeat(256)], vec![]);
        assert_eq!(
            name_from_certificate(&long, &[CertificateNameRule::CommonName]),
            None
        );
    }

    // an empty SAN or a malformed IP stops identification
    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn extraction_without_empty_and_initial_kind_not_supported() {
        use x509_parser::extensions::GeneralName;
        let without = [
            GeneralName::DNSName(""),
            GeneralName::DNSName("alice.example"),
        ];
        assert_eq!(super::first_san(Some(&without), None), Err(()));
        assert_eq!(
            super::first_san(Some(&without), Some(PlaintextKind::Dns)),
            Err(())
        );
        let without = [GeneralName::URI("")];
        assert_eq!(super::first_san(Some(&without), None), Err(()));
        let without = [
            GeneralName::URI("urn:alice"),
            GeneralName::DNSName("alice.example"),
        ];
        assert_eq!(super::first_san(Some(&without), None), Err(()));
        assert_eq!(
            super::first_san(Some(&without), Some(PlaintextKind::Dns)),
            Ok(Some("alice.example".into()))
        );
        for kind in [
            None,
            Some(PlaintextKind::Dns),
            Some(PlaintextKind::Rfc822),
            Some(PlaintextKind::Ip),
        ] {
            let without = [GeneralName::IPAddress(&[192, 0, 2])];
            assert_eq!(super::first_san(Some(&without), kind), Err(()));
        }
        let (der, _) = cert_test(
            &["alice"],
            vec![
                rcgen::SanType::URI(
                    "urn:alice"
                        .try_into()
                        .unwrap_or_else(|e| panic!("URI: {e}")),
                ),
                rcgen::SanType::DnsName(
                    "alice.example"
                        .try_into()
                        .unwrap_or_else(|e| panic!("DNS: {e}")),
                ),
            ],
        );
        assert_eq!(
            name_from_certificate(
                &der,
                &[
                    CertificateNameRule::AlternativeName,
                    CertificateNameRule::CommonName
                ]
            ),
            None
        );
    }

    fn sha256_hex_local(data: &[u8]) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    // the fingerprint and the CN/SAN rules apply to the same full DER
    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn certificate_name_refused_remaining_der_bytes_and_malformed_san_without_fallback() {
        let (der, _) = cert_test(&["alice"], vec![]);
        let mut suffix = der.clone();
        suffix.push(0);
        assert_eq!(
            name_from_certificate(&suffix, &[CertificateNameRule::CommonName]),
            None
        );
        assert_eq!(super::decode_fingerprint(&"00".repeat(32)), Some([0; 32]));
        assert_eq!(
            name_from_certificate(&der, &[CertificateNameRule::CommonName]),
            Some("alice".into())
        );
    }

    // server config fixes the aws-lc-rs provider and ALPN h2/http/1.1
    // exigence: RFC8040-2.1-MUST-1
    #[test]
    fn config_server_fixed_provider_and_alpn_and_masked_key_error() {
        let folder = folder_test();
        let (cert, key) = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .and_then(|p| {
                let key = rcgen::KeyPair::generate()?;
                let cert = p.self_signed(&key)?;
                Ok((cert.pem(), key.serialize_pem()))
            })
            .unwrap_or_else(|e| panic!("server certificate: {e}"));
        let cert_path = folder.join("cert.pem");
        let key_path = folder.join("cle-secret.pem");
        std::fs::write(&cert_path, cert).unwrap_or_else(|e| panic!("certificate: {e}"));
        std::fs::write(&key_path, key).unwrap_or_else(|e| panic!("key: {e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .unwrap_or_else(|e| panic!("permissions: {e}"));
        }
        let config = ConfigTls::new_value(cert_path, key_path.clone());
        let server = super::config_server(&config).unwrap_or_else(|e| panic!("config TLS: {e}"));
        assert_eq!(
            server.alpn_protocols,
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        let mut absent = config;
        absent.private_key = folder.join("absente-secret.pem");
        let error = super::config_server(&absent).expect_err("absent key refused");
        assert!(
            !error
                .to_string()
                .contains(&absent.private_key.display().to_string())
        );
        assert!(!error.to_string().contains("secret"));
        std::fs::remove_dir_all(folder).unwrap_or_else(|e| panic!("cleanup: {e}"));
    }

    #[test]
    fn decode_fingerprint_sha256_hexadecimal() {
        let decoded = decode_fingerprint(&"ab".repeat(32));
        assert_eq!(decoded, Some([0xab; 32]));
        assert_eq!(decode_fingerprint(&"AB".repeat(32)), Some([0xab; 32]));
        assert_eq!(decode_fingerprint("abc"), None);
        assert_eq!(decode_fingerprint(&format!("{}zz", "00".repeat(31))), None);
    }

    #[test]
    fn comparison_fingerprint_over_all_length() {
        let expected_value = [0x5a; 32];
        let identical = [0x5a; 32];
        let different_end = [0x5a; 31].into_iter().chain([0x5b]).collect::<Vec<_>>();
        assert!(equality_constant_time(&expected_value, &identical));
        assert!(!equality_constant_time(&expected_value, &different_end));
        assert!(!equality_constant_time(&expected_value, &[0x5a; 31]));
    }

    #[test]
    fn certificate_der_large_remains_bounded() {
        let der = vec![0u8; super::CERTIFICATE_DER_SIZE_MAX];
        assert_eq!(super::name_from_certificate(&der, &[]), None);
        let above = vec![0u8; super::CERTIFICATE_DER_SIZE_MAX + 1];
        assert_eq!(super::name_from_certificate(&above, &[]), None);
    }

    #[test]
    fn sessions_registry_applies_count_limit_and_signals_close() {
        let limits = ListenerLimits {
            sessions_max: 1,
            ..ListenerLimits::default()
        };
        let registry = SessionRegistry::new(&limits);
        let id = Identity::new_value(
            "alice",
            Method::Password,
            Ipv4Addr::LOCALHOST.into(),
            Listener::Netconf,
        );
        let session = registry
            .open(&id, Timestamp(42))
            .expect("session available");
        assert_ne!(session.info.id, 0);
        assert_eq!(session.info.identity.session, Some(session.info.id));
        assert_eq!(registry.count(), 1);
        assert_eq!(registry.list_entries()[0].opened_at, Timestamp(42));

        registry.count_request(session.info.id, true);
        assert_eq!(registry.list_entries()[0].rpc_received, 1);
        assert_eq!(registry.list_entries()[0].rpc_in_error, 1);
        assert!(matches!(
            registry.open(&id, Timestamp(43)),
            Err(NorthError::Limit { .. })
        ));
        assert!(
            registry
                .request_close(session.info.id, &session.info.identity)
                .is_err()
        );

        registry
            .request_close(session.info.id, &id)
            .expect("close requested");
        assert!(*session.closing.borrow());
        registry.close(session.info.id);
        assert_eq!(registry.count(), 0);
        assert!(registry.list_entries().is_empty());
    }

    #[tokio::test]
    async fn core_default_extension_methods_and_service_request_actions() {
        use super::{
            AccessAction, CommitSummary, Core, Datastore, DryRunPreviewFormat, FutureCore,
            NorthCommitOptions, NorthConfirmationState, NorthPlan, NorthboundCommitResult,
            NorthboundLock, NorthboundModification, NorthboundTarget, ReadVersion, ServiceRequest,
        };
        use crate::errors::ErrorLabel;
        use nos_data::codec_json::OperationTree;
        use nos_data::tree::DataTree;
        use nos_store::engine::DeviceId;
        use nos_yang::context::{ContextBuilder, YangContext};
        use std::sync::Arc;

        struct MinimalCore(Arc<YangContext>);

        impl Core for MinimalCore {
            fn schema_server(&self) -> Arc<YangContext> {
                Arc::clone(&self.0)
            }
            fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
                let s = Arc::clone(&self.0);
                Box::pin(async move { Ok(s) })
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
                unimplemented!()
            }
            fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
                unimplemented!()
            }
            fn apply_plan(
                &self,
                _identity: &Identity,
                _plan: &NorthPlan,
                _options: &NorthCommitOptions,
            ) -> FutureCore<'_, NorthboundCommitResult> {
                unimplemented!()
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
                Box::pin(async { Ok(()) })
            }
            fn release_lock(
                &self,
                _identity: &Identity,
                _datastore: Datastore,
            ) -> FutureCore<'_, ()> {
                Box::pin(async { Ok(()) })
            }
            fn session_terminated(&self, _session: u32) -> FutureCore<'_, ()> {
                Box::pin(async { Ok(()) })
            }
            fn holding_lock(
                &self,
                _datastore: Datastore,
            ) -> FutureCore<'_, Option<NorthboundLock>> {
                Box::pin(async { Ok(None) })
            }
            fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
                Box::pin(async { Ok(None) })
            }
            fn confirm(
                &self,
                _identity: &Identity,
                _persist_id: Option<&str>,
            ) -> FutureCore<'_, ()> {
                Box::pin(async { Ok(()) })
            }
            fn cancel_confirmation(
                &self,
                _identity: &Identity,
                _persist_id: Option<&str>,
            ) -> FutureCore<'_, ()> {
                Box::pin(async { Ok(()) })
            }
            fn execute_operation(
                &self,
                _identity: &Identity,
                _device: Option<&DeviceId>,
                _entry: OperationTree,
            ) -> FutureCore<'_, Option<OperationTree>> {
                Box::pin(async { Ok(None) })
            }
            fn source_module(
                &self,
                _name: &str,
                _revision: Option<&str>,
            ) -> FutureCore<'_, String> {
                Box::pin(async { Ok(String::new()) })
            }
            fn history_log(
                &self,
                _identity: &Identity,
                _limit: usize,
            ) -> FutureCore<'_, Vec<CommitSummary>> {
                Box::pin(async { Ok(Vec::new()) })
            }
        }

        assert_eq!(
            ServiceRequest::CheckSync {
                point: "p".into(),
                key: "k".into(),
            }
            .action(),
            AccessAction::Read
        );
        assert_eq!(
            ServiceRequest::GetModifications {
                point: "p".into(),
                key: "k".into(),
            }
            .action(),
            AccessAction::Read
        );
        assert_eq!(
            ServiceRequest::Redeploy {
                point: "p".into(),
                key: "k".into(),
                dry_run: true,
            }
            .action(),
            AccessAction::Write
        );

        let schema = Arc::new(ContextBuilder::new().compile().expect("empty yang context"));
        let core = MinimalCore(Arc::clone(&schema));
        let id = Identity::new_value(
            "alice",
            Method::Password,
            Ipv4Addr::LOCALHOST.into(),
            Listener::Restconf,
        );
        assert_eq!(core.cli_host_name(), None);
        let tree = DataTree::new(Arc::clone(&schema));
        let fingerprint = nos_txn::plan::PlanFingerprint::from_bytes([0u8; 32]);
        let dummy_plan = NorthPlan {
            plan: nos_txn::plan::Plan {
                id: nos_txn::tracked::IdTransaction::new(),
                device: DeviceId::new("r1").expect("device id"),
                version_base: nos_store::engine::CommitNumber(0),
                target: nos_data::tree::IdDatastore::Running,
                difference: nos_data::diff::diff(&tree, &tree).expect("empty diff"),
                desired: tree,
                revision_sent: nos_data::merge::Edition {
                    schema: Arc::clone(&schema),
                    roots: Vec::new(),
                },
                load: Vec::new(),
                steps: Vec::new(),
                fingerprint,
                default_operation: nos_data::merge::DefaultOperation::Merge,
                fingerprint_schema: schema.fingerprint(),
                defaults_mode: nos_data::defaults::DefaultMode::Reduce,
            },
            fingerprint,
            devices: Vec::new(),
            empty: true,
        };
        assert_eq!(
            core.preview_plan(&id, &dummy_plan, DryRunPreviewFormat::Native)
                .await
                .expect("preview_plan default"),
            None
        );
        assert_eq!(
            core.preview_plan(&id, &dummy_plan, DryRunPreviewFormat::Cli)
                .await
                .expect("preview_plan cli default"),
            None
        );
        assert_ne!(DryRunPreviewFormat::Cli, DryRunPreviewFormat::Native);
        assert_ne!(DryRunPreviewFormat::Cli, DryRunPreviewFormat::Xml);

        let open_err = core
            .open_private_candidate(&id)
            .await
            .expect_err("default open_private_candidate refused");
        match open_err {
            NorthError::Protocol {
                error_type,
                label,
                path,
                message,
                app_tag,
                info,
            } => {
                assert_eq!(error_type, crate::errors::ErrorType::Application);
                assert_eq!(label, ErrorLabel::OperationNotSupported);
                assert_eq!(path, None);
                assert!(
                    message.contains("private candidate"),
                    "unexpected message: {message}"
                );
                assert_eq!(app_tag, None);
                assert!(info.is_empty());
            }
            other => panic!("expected protocol error, got {other:?}"),
        }

        core.close_private_candidate(&id)
            .await
            .expect("default close_private_candidate is idempotent Ok");
        core.register_exclusive_cli(&id, true)
            .await
            .expect("default register_exclusive_cli(true) is Ok");
        core.register_exclusive_cli(&id, false)
            .await
            .expect("default register_exclusive_cli(false) is Ok");

        let rebase_err = core
            .rebase_private_candidate(&id)
            .await
            .expect_err("default rebase_private_candidate refused");
        match rebase_err {
            NorthError::Protocol {
                error_type,
                label,
                path,
                message,
                app_tag,
                info,
            } => {
                assert_eq!(error_type, crate::errors::ErrorType::Application);
                assert_eq!(label, ErrorLabel::OperationNotSupported);
                assert_eq!(path, None);
                assert!(
                    message.contains("private candidate"),
                    "unexpected message: {message}"
                );
                assert_eq!(app_tag, None);
                assert!(info.is_empty());
            }
            other => panic!("expected protocol error, got {other:?}"),
        }

        let conflict = super::PrivateCandidateConflict {
            scope: "device r1".into(),
            path: "/m:u/pw".into(),
            base_value: Some("********".into()),
            running_value: Some("********".into()),
            candidate_value: None,
        };
        let report = super::RebaseReport {
            new_base: Some(nos_store::engine::CommitNumber(3)),
            rebased_targets: 1,
            conflicts: vec![conflict.clone()],
        };
        assert_eq!(report.clone(), report);
        assert_eq!(report.conflicts[0], conflict);
        assert!(format!("{report:?}").contains("RebaseReport"));

        let err = core
            .manage_service(
                &id,
                ServiceRequest::CheckSync {
                    point: "l3vpn".into(),
                    key: "VPN-1".into(),
                },
            )
            .await
            .expect_err("default manage_service refused");
        assert!(matches!(
            err,
            NorthError::Protocol {
                label: ErrorLabel::OperationNotSupported,
                ..
            }
        ));
    }
}
