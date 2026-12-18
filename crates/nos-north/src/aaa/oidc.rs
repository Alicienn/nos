//! OIDC / OAuth 2.0 asymmetric JWS Bearer verifier (RFC 7515, RFC 7519, RFC 8725, RFC 9068) with
//! bounded HTTPS JWKS client (zero redirects) and singleflight anti-stampede cache.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{rsa, signature};
use rustls::pki_types::ServerName;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::aaa::{
    AaaError, AaaObserver, JwksRefreshOutcome, NoopAaaObserver, ProviderOutcome, base64url_decode,
    build_tls_client_config, normalize_and_map_groups,
};
use crate::tls::{Identity, Listener, Method};
use crate::users::validate_name;

/// Maximum raw ASCII byte length of an accepted JWT before Base64url decoding (`16 KiB`).
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Maximum byte size of an HTTPS JWKS JSON response body (`256 KiB`).
pub const MAX_JWKS_BYTES: usize = 256 * 1024;

/// Maximum number of public verification keys retained from a single JWKS document.
pub const MAX_JWKS_KEYS: usize = 64;

/// Maximum allowed clock skew in seconds (`5 minutes`).
pub const MAX_CLOCK_SKEW_S: u64 = 300;

/// Forbidden JWS header parameters that could enable key-injection or SSRF attacks (RFC 8725 §3.11).
const FORBIDDEN_JWS_HEADERS: &[&str] = &["jku", "x5u", "jwk", "x5c", "crit"];

/// Asymmetric JWS signature algorithms permitted by enterprise OIDC policy.
///
/// `none` and symmetric `HS256`/`HS384`/`HS512` are structurally unrepresentable (mitigating
/// algorithm-confusion attacks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedJwsAlg {
    /// RSASSA-PKCS1-v1_5 using SHA-256 (`RS256`, minimum 2048-bit modulus).
    Rs256,
    /// RSASSA-PKCS1-v1_5 using SHA-384 (`RS384`, minimum 2048-bit modulus).
    Rs384,
    /// RSASSA-PKCS1-v1_5 using SHA-512 (`RS512`, minimum 2048-bit modulus).
    Rs512,
    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256 (`PS256`, minimum 2048-bit modulus).
    Ps256,
    /// ECDSA using P-256 and SHA-256 (`ES256`, IEEE P1363 64-byte signature).
    Es256,
    /// ECDSA using P-384 and SHA-384 (`ES384`, IEEE P1363 96-byte signature).
    Es384,
    /// EdDSA using Ed25519 (`EdDSA`, 64-byte signature).
    EdDsa,
}

impl AllowedJwsAlg {
    /// Parses a standard JWS `alg` identifier; returns `None` for `none`, `HS*`, or unknown names.
    pub fn from_jws_name(name: &str) -> Option<Self> {
        match name {
            "RS256" => Some(Self::Rs256),
            "RS384" => Some(Self::Rs384),
            "RS512" => Some(Self::Rs512),
            "PS256" => Some(Self::Ps256),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }

    /// Canonical JWS `alg` header string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }
}

/// Validated OIDC / JWT Bearer verifier configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// Expected `iss` claim (exact match).
    pub issuer: String,
    /// HTTPS URL of the IdP JWKS document (`https://...` mandatory).
    pub jwks_uri: String,
    /// Expected `aud` claim.
    pub audience: String,
    /// Optional PEM CA bundle used to verify the JWKS HTTPS server certificate.
    pub ca_file: Option<PathBuf>,
    /// Allowed asymmetric JWS algorithms (non-empty).
    pub allowed_algorithms: Vec<AllowedJwsAlg>,
    /// Claim path from which the northbound username is extracted (default `"preferred_username"`).
    pub username_claim: String,
    /// Claim paths from which external groups are extracted (supports dotted paths such as
    /// `"realm_access.roles"`).
    pub groups_claims: Vec<String>,
    /// Explicit mapping from IdP group/role names to NACM group names.
    pub group_mapping: BTreeMap<String, String>,
    /// Allowed NTP clock skew in seconds (`0..=300`, default `30`).
    pub clock_skew_s: u64,
    /// Timeout for a single HTTPS JWKS fetch (default `3 s`).
    pub http_timeout: Duration,
    /// Normal TTL of a fetched JWKS snapshot (default `300 s`).
    pub jwks_refresh: Duration,
    /// Cooldown preventing repeated JWKS refreshes on unknown `kid` floods (default `30 s`).
    pub jwks_unknown_kid_cooldown: Duration,
}

impl OidcConfig {
    /// Validates all bounds and invariants of the OIDC configuration.
    pub fn validate(&self) -> Result<(), AaaError> {
        if self.issuer.trim().is_empty() {
            return Err(AaaError::InvalidConfig {
                message: "oidc.issuer must not be empty".to_owned(),
            });
        }
        let _ = ParsedHttpsUri::parse(&self.jwks_uri)?;
        if self.audience.trim().is_empty() {
            return Err(AaaError::InvalidConfig {
                message: "oidc.audience must not be empty".to_owned(),
            });
        }
        if self.allowed_algorithms.is_empty() {
            return Err(AaaError::InvalidConfig {
                message: "oidc.allowed_algorithms must list at least one asymmetric algorithm"
                    .to_owned(),
            });
        }
        if self.username_claim.trim().is_empty() {
            return Err(AaaError::InvalidConfig {
                message: "oidc.username_claim must not be empty".to_owned(),
            });
        }
        if self.clock_skew_s > MAX_CLOCK_SKEW_S {
            return Err(AaaError::InvalidConfig {
                message: format!("oidc.clock_skew_s must not exceed {MAX_CLOCK_SKEW_S} seconds"),
            });
        }
        if self.http_timeout.is_zero() || self.http_timeout > Duration::from_secs(30) {
            return Err(AaaError::InvalidConfig {
                message: "oidc.http_timeout_ms must be between 1 and 30000 ms".to_owned(),
            });
        }
        if self.jwks_refresh.is_zero() {
            return Err(AaaError::InvalidConfig {
                message: "oidc.jwks_refresh_s must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct ParsedHttpsUri {
    host: String,
    host_header: String,
    port: u16,
    path_and_query: String,
    server_name: ServerName<'static>,
}

impl ParsedHttpsUri {
    fn parse(raw: &str) -> Result<Self, AaaError> {
        if raw.chars().any(char::is_control) {
            return Err(AaaError::InvalidConfig {
                message: "oidc.jwks_uri contains control characters".to_owned(),
            });
        }
        let Some(rest) = raw.strip_prefix("https://") else {
            return Err(AaaError::InvalidConfig {
                message: "oidc.jwks_uri must use the `https://` scheme".to_owned(),
            });
        };
        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(AaaError::InvalidConfig {
                message: "oidc.jwks_uri has an empty authority or forbidden userinfo".to_owned(),
            });
        }
        let (host, port, host_header) = if let Some(bracketed) = authority.strip_prefix('[') {
            let Some(close_idx) = bracketed.find(']') else {
                return Err(AaaError::InvalidConfig {
                    message: "oidc.jwks_uri has an unclosed IPv6 literal".to_owned(),
                });
            };
            let ipv6_host = &bracketed[..close_idx];
            let after = &bracketed[close_idx + 1..];
            let port = if after.is_empty() {
                443
            } else if let Some(port_str) = after.strip_prefix(':') {
                parse_port(port_str)?
            } else {
                return Err(AaaError::InvalidConfig {
                    message: "oidc.jwks_uri has trailing characters after IPv6 literal".to_owned(),
                });
            };
            let hdr = if port == 443 {
                format!("[{ipv6_host}]")
            } else {
                format!("[{ipv6_host}]:{port}")
            };
            (ipv6_host.to_owned(), port, hdr)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => {
                    let port = parse_port(p)?;
                    let hdr = if port == 443 {
                        h.to_owned()
                    } else {
                        format!("{h}:{port}")
                    };
                    (h.to_owned(), port, hdr)
                }
                None => (authority.to_owned(), 443, authority.to_owned()),
            }
        };
        if host.is_empty() {
            return Err(AaaError::InvalidConfig {
                message: "oidc.jwks_uri host must not be empty".to_owned(),
            });
        }
        let server_name =
            ServerName::try_from(host.clone()).map_err(|_| AaaError::InvalidConfig {
                message: "oidc.jwks_uri host is neither a valid DNS name nor an IP address"
                    .to_owned(),
            })?;
        Ok(Self {
            host,
            host_header,
            port,
            path_and_query: path_and_query.to_owned(),
            server_name,
        })
    }
}

fn parse_port(port_str: &str) -> Result<u16, AaaError> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| AaaError::InvalidConfig {
            message: "oidc.jwks_uri has an invalid TCP port".to_owned(),
        })?;
    if port == 0 {
        return Err(AaaError::InvalidConfig {
            message: "oidc.jwks_uri TCP port cannot be zero".to_owned(),
        });
    }
    Ok(port)
}

#[derive(Debug, Clone)]
enum JwkPublicKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256 { sec1_uncompressed: Vec<u8> },
    EcP384 { sec1_uncompressed: Vec<u8> },
    Ed25519 { public_key: [u8; 32] },
}

#[derive(Debug, Clone)]
struct ParsedJwk {
    kid: Option<String>,
    alg: Option<AllowedJwsAlg>,
    key: JwkPublicKey,
}

impl ParsedJwk {
    fn supports_alg(&self, header_alg: AllowedJwsAlg) -> bool {
        if let Some(jwk_alg) = self.alg
            && jwk_alg != header_alg
        {
            return false;
        }
        matches!(
            (&self.key, header_alg),
            (
                JwkPublicKey::Rsa { .. },
                AllowedJwsAlg::Rs256
                    | AllowedJwsAlg::Rs384
                    | AllowedJwsAlg::Rs512
                    | AllowedJwsAlg::Ps256,
            ) | (JwkPublicKey::EcP256 { .. }, AllowedJwsAlg::Es256)
                | (JwkPublicKey::EcP384 { .. }, AllowedJwsAlg::Es384)
                | (JwkPublicKey::Ed25519 { .. }, AllowedJwsAlg::EdDsa)
        )
    }

    fn verify(&self, alg: AllowedJwsAlg, signing_input: &[u8], sig: &[u8]) -> bool {
        if !self.supports_alg(alg) {
            return false;
        }
        match (&self.key, alg) {
            (JwkPublicKey::Rsa { n, e }, AllowedJwsAlg::Rs256) => rsa::PublicKeyComponents {
                n: n.as_slice(),
                e: e.as_slice(),
            }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, signing_input, sig)
            .is_ok(),
            (JwkPublicKey::Rsa { n, e }, AllowedJwsAlg::Rs384) => rsa::PublicKeyComponents {
                n: n.as_slice(),
                e: e.as_slice(),
            }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA384, signing_input, sig)
            .is_ok(),
            (JwkPublicKey::Rsa { n, e }, AllowedJwsAlg::Rs512) => rsa::PublicKeyComponents {
                n: n.as_slice(),
                e: e.as_slice(),
            }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA512, signing_input, sig)
            .is_ok(),
            (JwkPublicKey::Rsa { n, e }, AllowedJwsAlg::Ps256) => rsa::PublicKeyComponents {
                n: n.as_slice(),
                e: e.as_slice(),
            }
            .verify(&signature::RSA_PSS_2048_8192_SHA256, signing_input, sig)
            .is_ok(),
            (JwkPublicKey::EcP256 { sec1_uncompressed }, AllowedJwsAlg::Es256) => {
                sig.len() == 64
                    && signature::UnparsedPublicKey::new(
                        &signature::ECDSA_P256_SHA256_FIXED,
                        sec1_uncompressed.as_slice(),
                    )
                    .verify(signing_input, sig)
                    .is_ok()
            }
            (JwkPublicKey::EcP384 { sec1_uncompressed }, AllowedJwsAlg::Es384) => {
                sig.len() == 96
                    && signature::UnparsedPublicKey::new(
                        &signature::ECDSA_P384_SHA384_FIXED,
                        sec1_uncompressed.as_slice(),
                    )
                    .verify(signing_input, sig)
                    .is_ok()
            }
            (JwkPublicKey::Ed25519 { public_key }, AllowedJwsAlg::EdDsa) => {
                sig.len() == 64
                    && signature::UnparsedPublicKey::new(&signature::ED25519, public_key.as_slice())
                        .verify(signing_input, sig)
                        .is_ok()
            }
            _ => false,
        }
    }
}

/// Parses a JWKS JSON payload (`{"keys": [...]}`) into validated asymmetric verification keys.
fn parse_jwks_bytes(bytes: &[u8]) -> Result<Vec<ParsedJwk>, String> {
    if bytes.len() > MAX_JWKS_BYTES {
        return Err("JWKS response exceeds 256 KiB limit".to_owned());
    }
    let doc: Value =
        serde_json::from_slice(bytes).map_err(|_| "invalid JWKS JSON document".to_owned())?;
    let Some(keys_arr) = doc.get("keys").and_then(Value::as_array) else {
        return Err("JWKS JSON document missing `keys` array".to_owned());
    };
    let mut parsed = Vec::new();
    for entry in keys_arr.iter().take(MAX_JWKS_KEYS) {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        if let Some(use_field) = obj.get("use").and_then(Value::as_str)
            && use_field != "sig"
        {
            continue;
        }
        if let Some(ops) = obj.get("key_ops").and_then(Value::as_array)
            && !ops.iter().any(|v| v.as_str() == Some("verify"))
        {
            continue;
        }
        let kid = match obj.get("kid") {
            Some(Value::String(s)) if !s.is_empty() && s.len() <= 256 => Some(s.clone()),
            Some(_) => continue,
            None => None,
        };
        let alg = match obj.get("alg") {
            Some(Value::String(a)) => {
                let Some(parsed_alg) = AllowedJwsAlg::from_jws_name(a) else {
                    continue;
                };
                Some(parsed_alg)
            }
            Some(_) => continue,
            None => None,
        };
        let Some(kty) = obj.get("kty").and_then(Value::as_str) else {
            continue;
        };
        let key = match kty {
            "RSA" => {
                let (Some(n_b64), Some(e_b64)) = (
                    obj.get("n").and_then(Value::as_str),
                    obj.get("e").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let (Ok(n), Ok(e)) = (base64url_decode(n_b64), base64url_decode(e_b64)) else {
                    continue;
                };
                // Enforce >= 2048-bit modulus and canonical unsigned big-endian (no leading 0x00).
                if n.len() < 256 || n.len() > 1024 || n[0] == 0 || e.is_empty() || e[0] == 0 {
                    continue;
                }
                JwkPublicKey::Rsa { n, e }
            }
            "EC" => {
                let (Some(crv), Some(x_b64), Some(y_b64)) = (
                    obj.get("crv").and_then(Value::as_str),
                    obj.get("x").and_then(Value::as_str),
                    obj.get("y").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let (Ok(x), Ok(y)) = (base64url_decode(x_b64), base64url_decode(y_b64)) else {
                    continue;
                };
                match crv {
                    "P-256" if x.len() == 32 && y.len() == 32 => {
                        let mut sec1 = Vec::with_capacity(65);
                        sec1.push(0x04);
                        sec1.extend_from_slice(&x);
                        sec1.extend_from_slice(&y);
                        JwkPublicKey::EcP256 {
                            sec1_uncompressed: sec1,
                        }
                    }
                    "P-384" if x.len() == 48 && y.len() == 48 => {
                        let mut sec1 = Vec::with_capacity(97);
                        sec1.push(0x04);
                        sec1.extend_from_slice(&x);
                        sec1.extend_from_slice(&y);
                        JwkPublicKey::EcP384 {
                            sec1_uncompressed: sec1,
                        }
                    }
                    _ => continue,
                }
            }
            "OKP" => {
                let (Some("Ed25519"), Some(x_b64)) = (
                    obj.get("crv").and_then(Value::as_str),
                    obj.get("x").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let Ok(x) = base64url_decode(x_b64) else {
                    continue;
                };
                let Ok(public_key) = <[u8; 32]>::try_from(x.as_slice()) else {
                    continue;
                };
                JwkPublicKey::Ed25519 { public_key }
            }
            _ => continue,
        };
        let candidate = ParsedJwk { kid, alg, key };
        if let Some(a) = candidate.alg
            && !candidate.supports_alg(a)
        {
            continue;
        }
        parsed.push(candidate);
    }
    Ok(parsed)
}

#[derive(Default)]
struct JwksSnapshot {
    keys: Vec<ParsedJwk>,
    fetched_at: Option<Instant>,
    last_unknown_kid_refresh: Option<Instant>,
}

impl JwksSnapshot {
    fn matching_keys(&self, kid: Option<&str>, alg: AllowedJwsAlg) -> Vec<ParsedJwk> {
        self.keys
            .iter()
            .filter(|k| {
                k.supports_alg(alg)
                    && match kid {
                        Some(expected) => k.kid.as_deref() == Some(expected),
                        None => true,
                    }
            })
            .cloned()
            .collect()
    }
}

/// OIDC / OAuth 2.0 JWT Bearer verifier backed by an HTTPS JWKS cache with singleflight and
/// unknown-`kid` anti-stampede protection.
pub struct OidcVerifier {
    config: OidcConfig,
    uri: ParsedHttpsUri,
    tls_config: Arc<rustls::ClientConfig>,
    observer: Arc<dyn AaaObserver>,
    snapshot: RwLock<JwksSnapshot>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for OidcVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcVerifier")
            .field("issuer", &self.config.issuer)
            .field("jwks_uri", &self.config.jwks_uri)
            .field("audience", &self.config.audience)
            .finish()
    }
}

impl OidcVerifier {
    /// Validates `config`, loads the TLS root store, and builds a ready [`OidcVerifier`].
    pub fn try_new(config: OidcConfig) -> Result<Self, AaaError> {
        Self::try_new_with_observer(config, Arc::new(NoopAaaObserver))
    }

    /// Same as [`Self::try_new`] with an explicit telemetry [`AaaObserver`].
    pub fn try_new_with_observer(
        config: OidcConfig,
        observer: Arc<dyn AaaObserver>,
    ) -> Result<Self, AaaError> {
        config.validate()?;
        let uri = ParsedHttpsUri::parse(&config.jwks_uri)?;
        let tls_config = build_tls_client_config(config.ca_file.as_deref(), false)?;
        Ok(Self {
            config,
            uri,
            tls_config,
            observer,
            snapshot: RwLock::new(JwksSnapshot::default()),
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Pre-loads a static JWKS JSON document into the cache (useful for deterministic unit tests).
    pub fn seed_jwks_json(&self, jwks_json: &[u8]) -> Result<usize, AaaError> {
        let keys =
            parse_jwks_bytes(jwks_json).map_err(|message| AaaError::InvalidConfig { message })?;
        let count = keys.len();
        let mut guard = self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.keys = keys;
        guard.fetched_at = Some(Instant::now());
        guard.last_unknown_kid_refresh = None;
        drop(guard);
        self.observer.observe_jwks_keys_cached(count);
        Ok(count)
    }

    /// Number of currently cached JWKS public keys.
    pub fn cached_key_count(&self) -> usize {
        self.snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys
            .len()
    }

    /// Verifies a compact JWS Bearer token against the IdP JWKS and configured claims at the
    /// current wall-clock time.
    pub async fn verify_token(
        &self,
        token: &str,
        address: IpAddr,
        listener: Listener,
    ) -> ProviderOutcome {
        self.verify_token_at(token, address, listener, SystemTime::now())
            .await
    }

    /// Verifies a compact JWS Bearer token using `now` for `exp`/`nbf` claim evaluation.
    pub async fn verify_token_at(
        &self,
        token: &str,
        address: IpAddr,
        listener: Listener,
        now: SystemTime,
    ) -> ProviderOutcome {
        let audience = self.config.audience.clone();
        self.verify_token_for_audience_at(token, &audience, address, listener, now)
            .await
    }

    /// Verifies a compact JWS Bearer token issued for the protected resource `audience`
    /// (RFC 8707): same checks as [`Self::verify_token`], but the `aud` claim must contain
    /// `audience` instead of the configured `oidc.audience`. The granted scopes (`scope`
    /// space-separated string, or `scp` string or array) are attached to the identity.
    pub async fn verify_token_for_audience(
        &self,
        token: &str,
        audience: &str,
        address: IpAddr,
        listener: Listener,
    ) -> ProviderOutcome {
        self.verify_token_for_audience_at(token, audience, address, listener, SystemTime::now())
            .await
    }

    /// Like [`Self::verify_token_for_audience`], using `now` for `exp`/`nbf` claim evaluation.
    pub async fn verify_token_for_audience_at(
        &self,
        token: &str,
        audience: &str,
        address: IpAddr,
        listener: Listener,
        now: SystemTime,
    ) -> ProviderOutcome {
        if audience.trim().is_empty() {
            return ProviderOutcome::Denied {
                reason: "empty expected audience".to_owned(),
            };
        }
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_JWT_BYTES || !trimmed.is_ascii() {
            return ProviderOutcome::Denied {
                reason: "JWT empty, non-ASCII, or exceeds 16 KiB maximum".to_owned(),
            };
        }
        let Some((header_b64, rest)) = trimmed.split_once('.') else {
            return ProviderOutcome::Denied {
                reason: "malformed JWS compact serialization".to_owned(),
            };
        };
        let Some((payload_b64, sig_b64)) = rest.split_once('.') else {
            return ProviderOutcome::Denied {
                reason: "malformed JWS compact serialization".to_owned(),
            };
        };
        if header_b64.is_empty()
            || payload_b64.is_empty()
            || sig_b64.is_empty()
            || sig_b64.contains('.')
        {
            return ProviderOutcome::Denied {
                reason: "malformed JWS segments".to_owned(),
            };
        }

        let (alg, kid) = match self.parse_and_validate_header(header_b64) {
            Ok(v) => v,
            Err(reason) => return ProviderOutcome::Denied { reason },
        };
        let Ok(sig_bytes) = base64url_decode(sig_b64) else {
            return ProviderOutcome::Denied {
                reason: "invalid JWS signature base64url".to_owned(),
            };
        };
        let Ok(payload_bytes) = base64url_decode(payload_b64) else {
            return ProviderOutcome::Denied {
                reason: "invalid JWS payload base64url".to_owned(),
            };
        };

        let candidates = match self.resolve_candidate_keys(kid.as_deref(), alg).await {
            Ok(keys) => keys,
            Err(outcome) => return outcome,
        };
        if candidates.is_empty() {
            return ProviderOutcome::Denied {
                reason: "no matching verification key in JWKS".to_owned(),
            };
        }

        let signing_input_len = header_b64.len() + 1 + payload_b64.len();
        let signing_input = &trimmed.as_bytes()[..signing_input_len];
        if !candidates
            .iter()
            .any(|k| k.verify(alg, signing_input, &sig_bytes))
        {
            return ProviderOutcome::Denied {
                reason: "JWS cryptographic signature verification failed".to_owned(),
            };
        }

        self.validate_claims_and_build_identity(&payload_bytes, audience, address, listener, now)
    }

    fn parse_and_validate_header(
        &self,
        header_b64: &str,
    ) -> Result<(AllowedJwsAlg, Option<String>), String> {
        let header_bytes =
            base64url_decode(header_b64).map_err(|_| "invalid JWS header base64url".to_owned())?;
        let header_val: Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| "invalid JWS header JSON".to_owned())?;
        let Some(obj) = header_val.as_object() else {
            return Err("JWS header must be a JSON object".to_owned());
        };

        for &forbidden in FORBIDDEN_JWS_HEADERS {
            if obj.contains_key(forbidden) {
                return Err(format!("forbidden JWS header parameter `{forbidden}`"));
            }
        }

        if let Some(typ_val) = obj.get("typ") {
            let Some(typ_str) = typ_val.as_str() else {
                return Err("JWS `typ` header must be a string".to_owned());
            };
            let lower = typ_str.to_ascii_lowercase();
            if !matches!(
                lower.as_str(),
                "jwt" | "application/jwt" | "at+jwt" | "application/at+jwt"
            ) {
                return Err("unsupported JWS `typ` header".to_owned());
            }
        }

        let Some(alg_str) = obj.get("alg").and_then(Value::as_str) else {
            return Err("missing JWS `alg` header".to_owned());
        };
        let Some(alg) = AllowedJwsAlg::from_jws_name(alg_str) else {
            return Err("disallowed or unsupported JWS algorithm".to_owned());
        };
        if !self.config.allowed_algorithms.contains(&alg) {
            return Err("JWS algorithm not permitted by policy".to_owned());
        }

        let kid = match obj.get("kid") {
            Some(Value::String(s)) if !s.is_empty() && s.len() <= 256 => Some(s.clone()),
            Some(_) => return Err("invalid JWS `kid` header".to_owned()),
            None => None,
        };
        Ok((alg, kid))
    }

    async fn resolve_candidate_keys(
        &self,
        kid: Option<&str>,
        alg: AllowedJwsAlg,
    ) -> Result<Vec<ParsedJwk>, ProviderOutcome> {
        let now_inst = Instant::now();
        {
            let guard = self
                .snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let is_fresh = guard
                .fetched_at
                .is_some_and(|t| now_inst.saturating_duration_since(t) < self.config.jwks_refresh);
            if is_fresh {
                let matches = guard.matching_keys(kid, alg);
                if !matches.is_empty() {
                    return Ok(matches);
                }
                // Unknown `kid` while cache is fresh: enforce anti-stampede cooldown.
                if guard.last_unknown_kid_refresh.is_some_and(|last| {
                    now_inst.saturating_duration_since(last) < self.config.jwks_unknown_kid_cooldown
                }) {
                    self.observer
                        .observe_jwks_refresh(JwksRefreshOutcome::CooldownSkipped);
                    return Ok(Vec::new());
                }
            }
        }

        // Singleflight lock: only one task refreshes JWKS at a time.
        let _singleflight = self.refresh_lock.lock().await;
        let now_locked = Instant::now();
        let was_unknown_kid_miss = {
            let guard = self
                .snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let is_fresh = guard.fetched_at.is_some_and(|t| {
                now_locked.saturating_duration_since(t) < self.config.jwks_refresh
            });
            if is_fresh {
                let matches = guard.matching_keys(kid, alg);
                if !matches.is_empty() {
                    return Ok(matches);
                }
                if guard.last_unknown_kid_refresh.is_some_and(|last| {
                    now_locked.saturating_duration_since(last)
                        < self.config.jwks_unknown_kid_cooldown
                }) {
                    self.observer
                        .observe_jwks_refresh(JwksRefreshOutcome::CooldownSkipped);
                    return Ok(Vec::new());
                }
                true
            } else {
                false
            }
        };

        match self.fetch_jwks_https().await {
            Ok(fresh_keys) => {
                let fetched_inst = Instant::now();
                let count = fresh_keys.len();
                let matches = {
                    let mut guard = self
                        .snapshot
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.keys = fresh_keys;
                    guard.fetched_at = Some(fetched_inst);
                    let found = guard.matching_keys(kid, alg);
                    if was_unknown_kid_miss || found.is_empty() {
                        guard.last_unknown_kid_refresh = Some(fetched_inst);
                    }
                    found
                };
                self.observer
                    .observe_jwks_refresh(JwksRefreshOutcome::Success);
                self.observer.observe_jwks_keys_cached(count);
                Ok(matches)
            }
            Err(fetch_err) => {
                self.observer
                    .observe_jwks_refresh(JwksRefreshOutcome::Failure);
                let mut guard = self
                    .snapshot
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if was_unknown_kid_miss {
                    guard.last_unknown_kid_refresh = Some(Instant::now());
                }
                let fallback_matches = guard.matching_keys(kid, alg);
                if !fallback_matches.is_empty() {
                    return Ok(fallback_matches);
                }
                Err(ProviderOutcome::Unreachable { reason: fetch_err })
            }
        }
    }

    async fn fetch_jwks_https(&self) -> Result<Vec<ParsedJwk>, String> {
        let fut = async {
            let tcp = if let Ok(ip) = self.uri.host.parse::<IpAddr>() {
                TcpStream::connect(SocketAddr::new(ip, self.uri.port))
                    .await
                    .map_err(|e| format!("JWKS TCP connect failed: {e}"))?
            } else {
                TcpStream::connect((self.uri.host.as_str(), self.uri.port))
                    .await
                    .map_err(|e| format!("JWKS TCP connect failed: {e}"))?
            };
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = connector
                .connect(self.uri.server_name.clone(), tcp)
                .await
                .map_err(|e| format!("JWKS TLS handshake failed: {e}"))?;

            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| format!("JWKS HTTP handshake failed: {e}"))?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let req = axum::http::Request::builder()
                .method(axum::http::Method::GET)
                .uri(self.uri.path_and_query.as_str())
                .header(axum::http::header::HOST, self.uri.host_header.as_str())
                .header(axum::http::header::ACCEPT, "application/json")
                .header(axum::http::header::CONNECTION, "close")
                .body(axum::body::Body::empty())
                .map_err(|e| format!("JWKS HTTP request build failed: {e}"))?;

            let res = sender
                .send_request(req)
                .await
                .map_err(|e| format!("JWKS HTTP request failed: {e}"))?;

            // Zero redirect policy (anti-SSRF): only HTTP 200 OK is accepted.
            let status = res.status();
            if status != axum::http::StatusCode::OK {
                conn_task.abort();
                return Err(format!(
                    "JWKS endpoint returned non-200 HTTP status {}",
                    status.as_u16()
                ));
            }

            let body_bytes =
                axum::body::to_bytes(axum::body::Body::new(res.into_body()), MAX_JWKS_BYTES)
                    .await
                    .map_err(|_| "JWKS response body read failed or exceeded 256 KiB".to_owned())?;
            conn_task.abort();
            parse_jwks_bytes(&body_bytes)
        };

        tokio::time::timeout(self.config.http_timeout, fut)
            .await
            .map_err(|_| "JWKS HTTPS fetch timed out".to_owned())?
    }

    fn validate_claims_and_build_identity(
        &self,
        payload_bytes: &[u8],
        audience: &str,
        address: IpAddr,
        listener: Listener,
        now: SystemTime,
    ) -> ProviderOutcome {
        let Ok(claims) = serde_json::from_slice::<Value>(payload_bytes) else {
            return ProviderOutcome::Denied {
                reason: "JWT payload is not valid JSON".to_owned(),
            };
        };
        let Some(obj) = claims.as_object() else {
            return ProviderOutcome::Denied {
                reason: "JWT payload must be a JSON object".to_owned(),
            };
        };

        // 1. `iss` exact match
        let Some(iss) = obj.get("iss").and_then(Value::as_str) else {
            return ProviderOutcome::Denied {
                reason: "missing `iss` claim".to_owned(),
            };
        };
        if iss != self.config.issuer {
            return ProviderOutcome::Denied {
                reason: "JWT `iss` claim mismatch".to_owned(),
            };
        }

        // 2. `aud` string or string-array match
        let aud_ok = match obj.get("aud") {
            Some(Value::String(s)) => s == audience,
            Some(Value::Array(arr)) => arr.iter().any(|item| item.as_str() == Some(audience)),
            _ => false,
        };
        if !aud_ok {
            return ProviderOutcome::Denied {
                reason: "JWT `aud` claim mismatch".to_owned(),
            };
        }

        // 3. Temporal claims (`exp` required, `nbf` optional) with bounded `clock_skew_s`
        let now_unix = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let Some(exp_raw) = obj.get("exp").and_then(as_unix_timestamp_u64) else {
            return ProviderOutcome::Denied {
                reason: "missing or invalid `exp` claim".to_owned(),
            };
        };
        if now_unix > exp_raw.saturating_add(self.config.clock_skew_s) {
            return ProviderOutcome::Denied {
                reason: "JWT has expired".to_owned(),
            };
        }
        if let Some(nbf_val) = obj.get("nbf") {
            let Some(nbf_raw) = as_unix_timestamp_u64(nbf_val) else {
                return ProviderOutcome::Denied {
                    reason: "invalid `nbf` claim".to_owned(),
                };
            };
            if now_unix.saturating_add(self.config.clock_skew_s) < nbf_raw {
                return ProviderOutcome::Denied {
                    reason: "JWT is not valid yet (`nbf`)".to_owned(),
                };
            }
        }

        // 4. Username extraction & strict `users::validate_name` check
        let Some(username_val) = lookup_claim_path(&claims, &self.config.username_claim) else {
            return ProviderOutcome::Denied {
                reason: "missing configured username claim".to_owned(),
            };
        };
        let Some(username) = username_val.as_str() else {
            return ProviderOutcome::Denied {
                reason: "configured username claim is not a string".to_owned(),
            };
        };
        if validate_name(username).is_err() {
            return ProviderOutcome::Denied {
                reason: "JWT username failed character/length validation".to_owned(),
            };
        }

        // 5. External groups extraction & explicit mapping
        let mut raw_groups = Vec::new();
        for claim_path in &self.config.groups_claims {
            if let Some(val) = lookup_claim_path(&claims, claim_path) {
                collect_group_strings(val, &mut raw_groups);
            }
        }
        let external_groups = normalize_and_map_groups(raw_groups, &self.config.group_mapping);

        let expires_at = UNIX_EPOCH.checked_add(Duration::from_secs(exp_raw));
        let identity = Identity::new_value(username, Method::Bearer, address, listener)
            .with_external_groups(external_groups)
            .with_scopes(collect_scopes(obj));

        ProviderOutcome::Authenticated {
            identity,
            expires_at,
        }
    }
}

/// Maximum number of scopes kept from one token (a longer list is truncated).
const MAX_SCOPES: usize = 64;
/// Maximum length of one scope value (RFC 6749 §3.3 `scope-token`), longer values are ignored.
const MAX_SCOPE_BYTES: usize = 256;

/// OAuth 2.0 scopes of a token: the RFC 8693 / RFC 9068 `scope` claim (space-separated string)
/// and the widespread `scp` claim (string or array of strings). Values that are not printable
/// ASCII `scope-token`s (RFC 6749 §3.3) are ignored.
fn collect_scopes(claims: &serde_json::Map<String, Value>) -> Vec<String> {
    let mut scopes = Vec::new();
    let mut push = |text: &str| {
        for item in text.split(' ') {
            if scopes.len() >= MAX_SCOPES {
                return;
            }
            if !item.is_empty()
                && item.len() <= MAX_SCOPE_BYTES
                && item
                    .bytes()
                    .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
            {
                scopes.push(item.to_owned());
            }
        }
    };
    for claim in ["scope", "scp"] {
        match claims.get(claim) {
            Some(Value::String(text)) => push(text),
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(text) = item.as_str() {
                        push(text);
                    }
                }
            }
            _ => {}
        }
    }
    scopes
}

fn as_unix_timestamp_u64(value: &Value) -> Option<u64> {
    if let Some(u) = value.as_u64() {
        return Some(u);
    }
    if let Some(i) = value.as_i64()
        && i >= 0
    {
        return u64::try_from(i).ok();
    }
    None
}

fn lookup_claim_path<'a>(root: &'a Value, dotted_path: &str) -> Option<&'a Value> {
    if let Some(direct) = root.get(dotted_path) {
        return Some(direct);
    }
    let mut cursor = root;
    for segment in dotted_path.split('.') {
        if segment.is_empty() {
            return None;
        }
        cursor = cursor.get(segment)?;
    }
    Some(cursor)
}

fn collect_group_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    out.push(s.to_owned());
                }
            }
        }
        Value::String(text) => {
            for part in text.split([',', ' ']) {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
            }
        }
        _ => {}
    }
}
