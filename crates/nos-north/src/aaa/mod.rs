//! Enterprise external AAA foundations: OIDC/JWT Bearer, TACACS+ (RFC 8907 / RFC 9887),
//! RADIUS / RadSec (RFC 2865 / RFC 3579 / RFC 6614), SHA-256 RAM cache, and composite failover.

pub mod cache;
pub mod composite;
pub mod oidc;
pub mod radius;
pub mod tacacs;

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use zeroize::Zeroizing;

use crate::tls::Identity;

/// Maximum number of external NACM groups attached to a single [`Identity`].
pub const MAX_EXTERNAL_GROUPS: usize = 64;

/// Maximum byte length of a single normalized external NACM group name.
pub const MAX_EXTERNAL_GROUP_LEN: usize = 128;

/// Maximum byte length of a shared secret loaded from environment or file.
pub const MAX_SECRET_BYTES: usize = 4_096;

/// Maximum byte size of a PEM CA bundle loaded for AAA TLS connections (`1 MiB`).
const MAX_CA_BUNDLE_BYTES: usize = 1_048_576;

/// Errors raised while validating AAA configuration, loading secrets, or preparing TLS roots.
#[derive(Debug, thiserror::Error)]
pub enum AaaError {
    /// Invalid declarative AAA parameter.
    #[error("invalid AAA configuration: {message}")]
    InvalidConfig {
        /// Safe diagnostic description containing no secret material.
        message: String,
    },
    /// Secret variable or secret file could not be loaded safely.
    #[error("AAA secret error: {message}")]
    Secret {
        /// Safe diagnostic description containing no secret value.
        message: String,
    },
    /// Malformed Base64url input.
    #[error("invalid base64url encoding")]
    Base64Url,
    /// CSPRNG failure.
    #[error("cryptographic random generator failure")]
    Random,
}

/// Kind of AAA provider participating in an authentication decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AaaProviderKind {
    /// OpenID Connect / OAuth 2.0 asymmetric JWS Bearer verifier.
    Oidc,
    /// TACACS+ (RFC 8907 / RFC 9887 TLS 1.3).
    Tacacs,
    /// RADIUS (RFC 2865 / RFC 3579 `Message-Authenticator` / RFC 6614 RadSec).
    Radius,
    /// Local user database (`utilisateurs.json`).
    Local,
}

impl AaaProviderKind {
    /// Stable lowercase metric label for Prometheus and structured logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Tacacs => "tacacs",
            Self::Radius => "radius",
            Self::Local => "local",
        }
    }
}

/// Stable outcome category recorded for an AAA verification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AaaOutcomeMetric {
    /// Fresh cryptographic or remote verification succeeded.
    Success,
    /// Explicit authentication refusal (invalid token, wrong password, revoked account).
    Denied,
    /// Remote AAA server was unreachable (timeout, connection error, circuit breaker open).
    Unreachable,
    /// Decision served from the bounded SHA-256 RAM cache without contacting the backend.
    CacheHit,
    /// Emergency local `break-glass` fallback succeeded while remote AAA was unreachable.
    BreakGlass,
}

impl AaaOutcomeMetric {
    /// Stable lowercase metric label for Prometheus.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Unreachable => "unreachable",
            Self::CacheHit => "cache_hit",
            Self::BreakGlass => "break_glass",
        }
    }
}

/// Outcome of a JWKS refresh attempt against the OIDC identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JwksRefreshOutcome {
    /// HTTPS JWKS document fetched and parsed successfully.
    Success,
    /// HTTPS JWKS fetch or JSON/JWK parsing failed.
    Failure,
    /// Refresh skipped due to the anti-stampede unknown-`kid` cooldown window.
    CooldownSkipped,
}

impl JwksRefreshOutcome {
    /// Stable lowercase metric label for Prometheus.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::CooldownSkipped => "cooldown",
        }
    }
}

/// Telemetry hook allowing `nos-server` to export Prometheus metrics without coupling `nos-north`
/// to global registries.
pub trait AaaObserver: Send + Sync {
    /// Records one AAA provider verification outcome and its wall-clock latency.
    fn observe_request(
        &self,
        provider: AaaProviderKind,
        outcome: AaaOutcomeMetric,
        duration: Duration,
    );

    /// Updates the number of currently cached OIDC JWKS public verification keys.
    fn observe_jwks_keys_cached(&self, count: usize);

    /// Records one OIDC JWKS refresh event (`success`, `failure`, or `cooldown`).
    fn observe_jwks_refresh(&self, outcome: JwksRefreshOutcome);
}

/// Default no-op telemetry observer used when no Prometheus sink is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAaaObserver;

impl AaaObserver for NoopAaaObserver {
    fn observe_request(
        &self,
        _provider: AaaProviderKind,
        _outcome: AaaOutcomeMetric,
        _duration: Duration,
    ) {
    }

    fn observe_jwks_keys_cached(&self, _count: usize) {}

    fn observe_jwks_refresh(&self, _outcome: JwksRefreshOutcome) {}
}

/// Typed result of a single external AAA provider check.
///
/// Distinguishing [`Self::Denied`] from [`Self::Unreachable`] is critical: an explicit denial from
/// OIDC, TACACS+, or RADIUS **must** stop evaluation immediately and never fall back to a stale
/// local account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderOutcome {
    /// Credentials were verified by the provider.
    Authenticated {
        /// Resolved northbound identity carrying normalized external NACM groups.
        identity: Identity,
        /// Hard upper bound on credential validity (for example `exp` on an OIDC JWT).
        expires_at: Option<SystemTime>,
    },
    /// Credentials were explicitly rejected by the provider; fallback is forbidden.
    Denied {
        /// Non-sensitive diagnostic reason (never contains tokens or passwords).
        reason: String,
    },
    /// Provider could not be reached (network timeout, connection error, server `ERROR`).
    Unreachable {
        /// Non-sensitive diagnostic reason.
        reason: String,
    },
}

/// Shared secret (TACACS+ or RADIUS) wiped from RAM on drop via [`Zeroizing`].
///
/// Manual [`std::fmt::Debug`] never prints the secret length or contents.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

impl SecretValue {
    /// Wraps raw non-empty secret bytes (`1..=MAX_SECRET_BYTES`) in a zeroizing buffer.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, AaaError> {
        let wrapped = Zeroizing::new(bytes);
        if wrapped.is_empty() {
            return Err(AaaError::Secret {
                message: "AAA shared secret must not be empty".to_owned(),
            });
        }
        if wrapped.len() > MAX_SECRET_BYTES {
            return Err(AaaError::Secret {
                message: format!(
                    "AAA shared secret exceeds maximum size of {MAX_SECRET_BYTES} bytes"
                ),
            });
        }
        Ok(Self { bytes: wrapped })
    }

    /// Wraps a non-empty UTF-8 secret string (`1..=MAX_SECRET_BYTES`) in a zeroizing buffer.
    pub fn from_secret_str(secret: &str) -> Result<Self, AaaError> {
        Self::from_bytes(secret.as_bytes().to_vec())
    }

    /// Borrows the raw secret bytes for cryptographic operations.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Byte length of the secret.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Always `false` for a constructed [`SecretValue`].
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Safe external source from which a TACACS+ or RADIUS shared secret is loaded.
///
/// Plaintext secrets inside `config.yaml` are forbidden by design.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    /// Environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
    Env(String),
    /// Regular file owned by the current user with permissions `0600` (or stricter, `mode & 0o077 == 0`).
    File(PathBuf),
}

impl SecretSource {
    /// Loads and validates the secret, trimming trailing ASCII `\r` / `\n` from secret files.
    pub fn load(&self) -> Result<SecretValue, AaaError> {
        match self {
            Self::Env(var_name) => {
                if var_name.is_empty()
                    || var_name.len() > 128
                    || !var_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Err(AaaError::Secret {
                        message: "invalid secret_env variable name".to_owned(),
                    });
                }
                let raw =
                    Zeroizing::new(std::env::var(var_name).map_err(|_| AaaError::Secret {
                        message: format!(
                            "environment variable `{var_name}` is missing or not UTF-8"
                        ),
                    })?);
                let trimmed = raw.trim_end_matches(['\r', '\n']);
                SecretValue::from_secret_str(trimmed)
            }
            Self::File(path) => load_secret_file_0600(path),
        }
    }
}

fn load_secret_file_0600(path: &Path) -> Result<SecretValue, AaaError> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| AaaError::Secret {
        message: format!("cannot stat secret_file `{}`", path.display()),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AaaError::Secret {
            message: format!(
                "secret_file `{}` must be a regular file (symlinks forbidden)",
                path.display()
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AaaError::Secret {
                message: format!(
                    "secret_file `{}` has insecure permissions {:04o} (must not grant group/other access, expected 0600)",
                    path.display(),
                    mode
                ),
            });
        }
    }
    let file = std::fs::File::open(path).map_err(|_| AaaError::Secret {
        message: format!("cannot open secret_file `{}`", path.display()),
    })?;
    let mut buf = Zeroizing::new(Vec::new());
    let limit = (MAX_SECRET_BYTES + 3) as u64;
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| AaaError::Secret {
            message: format!("cannot read secret_file `{}`", path.display()),
        })?;
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(AaaError::Secret {
            message: format!("secret_file `{}` is empty", path.display()),
        });
    }
    if buf.len() > MAX_SECRET_BYTES {
        return Err(AaaError::Secret {
            message: format!(
                "secret_file `{}` exceeds maximum size of {MAX_SECRET_BYTES} bytes",
                path.display()
            ),
        });
    }
    Ok(SecretValue { bytes: buf })
}

/// Generates 32 cryptographically strong random bytes using `aws-lc-rs`.
pub fn random_bytes_32() -> Result<[u8; 32], AaaError> {
    let mut out = [0u8; 32];
    aws_lc_rs::rand::fill(&mut out).map_err(|_| AaaError::Random)?;
    Ok(out)
}

/// Extracts the UNIX `exp` deadline from an **already-verified** compact JWS Bearer token so
/// stateful sessions (such as JSON-RPC sessions) can cap their lifetime at `jwt.exp`.
///
/// Returns `None` if `token` is not a compact JWS or carries no numeric `exp` claim.
pub fn jwt_expiration_hint(token: &str) -> Option<SystemTime> {
    let mut parts = token.trim().split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || payload_b64.is_empty() {
        return None;
    }
    let payload_bytes = base64url_decode(payload_b64).ok()?;
    let json: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    let exp_secs = json.get("exp").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
    })?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(exp_secs))
}

/// Normalizes, filters, maps, deduplicates, and caps external NACM groups.
///
/// - When `group_mapping` is **non-empty**, only external group names explicitly listed as keys in
///   `group_mapping` are translated to their target NACM group (mitigating privilege escalation
///   from unexpected upstream IdP/AAA groups).
/// - When `group_mapping` is **empty**, valid external group names (`1..=128` bytes, trimmed, free
///   of ASCII control characters) pass through directly.
/// - Output preserves first-seen order and is capped at [`MAX_EXTERNAL_GROUPS`] (`64`).
pub fn normalize_and_map_groups<I, S>(
    raw_groups: I,
    group_mapping: &BTreeMap<String, String>,
) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_groups {
        if out.len() >= MAX_EXTERNAL_GROUPS {
            break;
        }
        let candidate = raw.as_ref().trim();
        if candidate.is_empty() {
            continue;
        }
        let resolved = if group_mapping.is_empty() {
            candidate
        } else {
            match group_mapping.get(candidate) {
                Some(mapped) => mapped.trim(),
                None => continue,
            }
        };
        if resolved.is_empty()
            || resolved.len() > MAX_EXTERNAL_GROUP_LEN
            || resolved.chars().any(char::is_control)
        {
            continue;
        }
        if seen.insert(resolved.to_owned()) {
            out.push(resolved.to_owned());
        }
    }
    out
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `bytes` using Base64url without `=` padding (RFC 4648 §5 / RFC 7515 Appendix C).
pub fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len().saturating_mul(4)).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() >= 2 {
            out.push(B64URL_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() == 3 {
            out.push(B64URL_ALPHABET[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

/// Strictly decodes a Base64url string (with or without optional `=` padding, RFC 4648 §5).
///
/// Rejects whitespace, non-Base64url characters (`+`, `/`), invalid remainder `len % 4 == 1`,
/// and non-canonical trailing bits.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, AaaError> {
    let trimmed = match input.strip_suffix("==") {
        Some(prefix) if prefix.len() % 4 == 2 => prefix,
        Some(_) => return Err(AaaError::Base64Url),
        None => match input.strip_suffix('=') {
            Some(prefix) if prefix.len() % 4 == 3 => prefix,
            Some(_) => return Err(AaaError::Base64Url),
            None => input,
        },
    };
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(AaaError::Base64Url);
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 3);
    for quad in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        for (slot, &ch) in vals.iter_mut().zip(quad.iter()) {
            *slot = u32::from(b64url_val(ch)?);
        }
        match quad.len() {
            4 => {
                let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
                out.push(n as u8);
            }
            3 => {
                if vals[2] & 0x03 != 0 {
                    return Err(AaaError::Base64Url);
                }
                let n = (vals[0] << 12) | (vals[1] << 6) | vals[2];
                out.push((n >> 10) as u8);
                out.push((n >> 2) as u8);
            }
            2 => {
                if vals[1] & 0x0F != 0 {
                    return Err(AaaError::Base64Url);
                }
                let n = (vals[0] << 6) | vals[1];
                out.push((n >> 4) as u8);
            }
            _ => return Err(AaaError::Base64Url),
        }
    }
    Ok(out)
}

fn b64url_val(byte: u8) -> Result<u8, AaaError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(AaaError::Base64Url),
    }
}

/// Builds a `rustls::ClientConfig` trusting either an explicit PEM `ca_file` or standard system CA
/// bundles, with `aws-lc-rs` as crypto provider.
///
/// When `tls13_only` is `true` (RFC 9887 TACACS+ over TLS 1.3 and RadSec TLS 1.3), TLS 1.2 is
/// disabled.
pub fn build_tls_client_config(
    ca_file: Option<&Path>,
    tls13_only: bool,
) -> Result<Arc<rustls::ClientConfig>, AaaError> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = ca_file {
        load_pem_roots_into(path, &mut roots)?;
    } else {
        let candidates = [
            Path::new("/etc/ssl/certs/ca-certificates.crt"),
            Path::new("/etc/pki/tls/certs/ca-bundle.crt"),
            Path::new("/etc/ssl/cert.pem"),
        ];
        let mut loaded_any = false;
        for candidate in candidates {
            if candidate.is_file() && load_pem_roots_into(candidate, &mut roots).is_ok() {
                loaded_any = true;
                break;
            }
        }
        if !loaded_any {
            return Err(AaaError::InvalidConfig {
                message: "no CA bundle found; configure an explicit `ca_file`".to_owned(),
            });
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| AaaError::InvalidConfig {
            message: format!("TLS protocol versions unavailable: {e}"),
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn load_pem_roots_into(path: &Path, roots: &mut rustls::RootCertStore) -> Result<(), AaaError> {
    let meta = std::fs::metadata(path).map_err(|_| AaaError::InvalidConfig {
        message: format!("cannot read CA certificate file `{}`", path.display()),
    })?;
    if !meta.is_file() || meta.len() > MAX_CA_BUNDLE_BYTES as u64 {
        return Err(AaaError::InvalidConfig {
            message: format!(
                "CA certificate file `{}` is not a regular file or exceeds 1 MiB",
                path.display()
            ),
        });
    }
    let pem = std::fs::read(path).map_err(|_| AaaError::InvalidConfig {
        message: format!("cannot read CA certificate file `{}`", path.display()),
    })?;
    let mut added = 0usize;
    for item in CertificateDer::pem_slice_iter(&pem) {
        let cert = item.map_err(|_| AaaError::InvalidConfig {
            message: format!("malformed PEM certificate in `{}`", path.display()),
        })?;
        roots.add(cert).map_err(|_| AaaError::InvalidConfig {
            message: format!("invalid X.509 CA certificate in `{}`", path.display()),
        })?;
        added = added.saturating_add(1);
    }
    if added == 0 {
        return Err(AaaError::InvalidConfig {
            message: format!(
                "CA certificate file `{}` contains no certificate",
                path.display()
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_roundtrip_and_strict_rejection() {
        for len in 0..=32usize {
            let input: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(37) ^ 0xA5) as u8)
                .collect();
            let enc = base64url_encode(&input);
            assert!(!enc.contains('='));
            assert_eq!(base64url_decode(&enc).expect("valid b64url"), input);
        }
        // Standard base64 `+` and `/` must be rejected.
        assert!(base64url_decode("ab+c").is_err());
        assert!(base64url_decode("ab/c").is_err());
        // Remainder 1 mod 4 is impossible.
        assert!(base64url_decode("a").is_err());
        assert!(base64url_decode("abcde").is_err());
        // Non-zero trailing bits must be rejected.
        assert!(base64url_decode("AB").is_err());
        // Valid optional `=` padding is accepted only when canonical.
        assert_eq!(base64url_decode("YQ==").expect("padded"), b"a");
        assert!(base64url_decode("YQ=").is_err());
    }

    #[test]
    fn secret_value_debug_redacts_and_enforces_bounds() {
        let secret = SecretValue::from_secret_str("ultra-confidential-secret").expect("secret");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "SecretValue([REDACTED])");
        assert!(!dbg.contains("ultra-confidential"));
        assert_eq!(secret.len(), "ultra-confidential-secret".len());
        assert!(!secret.is_empty());
        assert!(SecretValue::from_secret_str("").is_err());
        assert!(SecretValue::from_bytes(vec![b'x'; MAX_SECRET_BYTES + 1]).is_err());
    }

    #[test]
    fn group_normalization_enforces_mapping_dedup_and_caps() {
        let mut mapping = BTreeMap::new();
        mapping.insert("netops-ro".to_owned(), "noc-n1".to_owned());
        mapping.insert("netops-rw".to_owned(), "ing-reseau".to_owned());

        // Unmapped `"admins"` from upstream must NOT pass through when `group_mapping` is non-empty!
        let mapped = normalize_and_map_groups(
            [" netops-ro ", "admins", "netops-rw", "netops-ro", ""],
            &mapping,
        );
        assert_eq!(mapped, vec!["noc-n1".to_owned(), "ing-reseau".to_owned()]);

        // Empty mapping passes normalized groups through while capping at 64 and dropping invalid ones.
        let empty = BTreeMap::new();
        let mut many: Vec<String> = (0..80).map(|i| format!("grp-{i}")).collect();
        many.insert(0, "bad\nctrl".to_owned());
        many.insert(1, "x".repeat(MAX_EXTERNAL_GROUP_LEN + 1));
        let passthrough = normalize_and_map_groups(many, &empty);
        assert_eq!(passthrough.len(), MAX_EXTERNAL_GROUPS);
        assert_eq!(passthrough[0], "grp-0");
    }
}
