//! TACACS+ client supporting TACACS+ over TLS 1.3 (RFC 9887) and opt-in legacy MD5 obfuscation
//! (RFC 8907), PAP authentication, attribute authorization (`priv-lvl` and group attributes),
//! multi-server failover, and per-server circuit breakers.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::aaa::{
    AaaError, ProviderOutcome, SecretValue, build_tls_client_config, normalize_and_map_groups,
};
use crate::tls::{Identity, Listener, Method};
use crate::users::validate_name;

/// TACACS+ protocol major version (`0x0c`).
pub const TAC_PLUS_MAJOR_VER: u8 = 0x0c;

/// TACACS+ version byte for PAP `AUTHEN` packets (`0xc1`, RFC 8907 §5.4.2).
pub const TAC_PLUS_VER_AUTHEN_PAP: u8 = (TAC_PLUS_MAJOR_VER << 4) | 0x01;

/// TACACS+ version byte for `AUTHOR` packets (`0xc0`, RFC 8907 §6).
pub const TAC_PLUS_VER_DEFAULT: u8 = TAC_PLUS_MAJOR_VER << 4;

/// Packet type: Authentication (`0x01`).
pub const TAC_PLUS_AUTHEN: u8 = 0x01;

/// Packet type: Authorization (`0x02`).
pub const TAC_PLUS_AUTHOR: u8 = 0x02;

/// Header flag indicating an unencrypted body (mandatory under TLS 1.3 per RFC 9887, forbidden on
/// legacy TCP per RFC 8907 §4.5).
pub const TAC_PLUS_UNENCRYPTED_FLAG: u8 = 0x01;

/// `AUTHEN START` action: login (`0x01`).
const TAC_PLUS_AUTHEN_LOGIN: u8 = 0x01;
/// Standard user privilege level (`0x01`).
const TAC_PLUS_PRIV_LVL_USER: u8 = 0x01;
/// Authentication type: PAP (`0x02`).
const TAC_PLUS_AUTHEN_TYPE_PAP: u8 = 0x02;
/// Authentication service: login (`0x01`).
const TAC_PLUS_AUTHEN_SVC_LOGIN: u8 = 0x01;
/// Authorization `authen_method`: TACACS+ (`0x06`).
const TAC_PLUS_AUTHEN_METH_TACACSPLUS: u8 = 0x06;

/// `AUTHEN REPLY` status: `PASS` (`0x01`).
pub const TAC_PLUS_AUTHEN_STATUS_PASS: u8 = 0x01;
/// `AUTHEN REPLY` status: `FAIL` (`0x02`).
pub const TAC_PLUS_AUTHEN_STATUS_FAIL: u8 = 0x02;
/// `AUTHEN REPLY` status: `ERROR` (`0x07`).
pub const TAC_PLUS_AUTHEN_STATUS_ERROR: u8 = 0x07;

/// `AUTHOR RESPONSE` status: `PASS_ADD` (`0x01`).
pub const TAC_PLUS_AUTHOR_STATUS_PASS_ADD: u8 = 0x01;
/// `AUTHOR RESPONSE` status: `PASS_REPL` (`0x02`).
pub const TAC_PLUS_AUTHOR_STATUS_PASS_REPL: u8 = 0x02;
/// `AUTHOR RESPONSE` status: `FAIL` (`0x10`).
pub const TAC_PLUS_AUTHOR_STATUS_FAIL: u8 = 0x10;
/// `AUTHOR RESPONSE` status: `ERROR` (`0x11`).
pub const TAC_PLUS_AUTHOR_STATUS_ERROR: u8 = 0x11;

/// Maximum TACACS+ packet body length accepted (`64 KiB`).
pub const MAX_TACACS_BODY_LEN: usize = 65_535;

/// Single TACACS+ upstream server endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsServerConfig {
    /// Socket address of the TACACS+ server (`:300` for TLS 1.3 RFC 9887, `:49` for legacy TCP).
    pub address: SocketAddr,
    /// Use TACACS+ over TLS 1.3 (RFC 9887). Recommended for production.
    pub tls: bool,
    /// Expected TLS SNI / certificate subject name when `tls` is `true`.
    pub server_name: Option<String>,
    /// Optional PEM CA file verifying the TACACS+ TLS 1.3 server certificate.
    pub ca_file: Option<PathBuf>,
    /// Explicit opt-in required to allow legacy RFC 8907 MD5 body obfuscation over non-TLS TCP.
    pub allow_legacy_md5: bool,
    /// Shared secret required when `tls == false` and `allow_legacy_md5 == true`.
    pub secret: Option<SecretValue>,
}

impl TacacsServerConfig {
    /// Validates transport security invariants for one TACACS+ server entry.
    pub fn validate(&self) -> Result<(), AaaError> {
        if self.tls {
            let Some(name) = self.server_name.as_deref() else {
                return Err(AaaError::InvalidConfig {
                    message: format!(
                        "tacacs server `{}` with `tls: true` requires `server_name`",
                        self.address
                    ),
                });
            };
            if name.trim().is_empty() || ServerName::try_from(name.to_owned()).is_err() {
                return Err(AaaError::InvalidConfig {
                    message: format!(
                        "tacacs server `{}` has an invalid TLS `server_name`",
                        self.address
                    ),
                });
            }
        } else {
            if !self.allow_legacy_md5 {
                return Err(AaaError::InvalidConfig {
                    message: format!(
                        "tacacs server `{}` has `tls: false` without `allow_legacy_md5: true`",
                        self.address
                    ),
                });
            }
            if self.secret.is_none() {
                return Err(AaaError::InvalidConfig {
                    message: format!(
                        "tacacs server `{}` in legacy MD5 mode requires a shared secret",
                        self.address
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Complete TACACS+ provider configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsConfig {
    /// Ordered list of primary and backup TACACS+ servers.
    pub servers: Vec<TacacsServerConfig>,
    /// Per-server exchange timeout (default `3 s`).
    pub timeout: Duration,
    /// Per-server circuit-breaker quarantine duration after a transport failure (default `5 s`).
    pub circuit_breaker: Duration,
    /// Whether to run a TACACS+ `AUTHOR` exchange after `AUTHEN PASS` to fetch role/group attributes.
    pub authorization: bool,
    /// `service=<name>` argument sent in `AUTHOR` requests (default `"nos"`).
    pub service_name: String,
    /// Attribute names carrying NACM groups in `AUTHOR` responses (e.g. `["nos-groups", "roles"]`).
    pub group_attributes: Vec<String>,
    /// Mapping from TACACS+ `priv-lvl` strings (`"1".."15"`) to NACM group names.
    pub priv_lvl_mapping: BTreeMap<String, String>,
    /// Optional explicit mapping from upstream group names to local NACM group names.
    pub group_mapping: BTreeMap<String, String>,
}

impl TacacsConfig {
    /// Validates all TACACS+ servers and timing bounds.
    pub fn validate(&self) -> Result<(), AaaError> {
        if self.servers.is_empty() {
            return Err(AaaError::InvalidConfig {
                message: "tacacs.servers must list at least one server".to_owned(),
            });
        }
        if self.timeout.is_zero() || self.timeout > Duration::from_secs(30) {
            return Err(AaaError::InvalidConfig {
                message: "tacacs.timeout_ms must be between 1 and 30000 ms".to_owned(),
            });
        }
        if self.service_name.trim().is_empty() || self.service_name.len() > 64 {
            return Err(AaaError::InvalidConfig {
                message: "tacacs.service_name must be 1..=64 bytes".to_owned(),
            });
        }
        for srv in &self.servers {
            srv.validate()?;
        }
        Ok(())
    }
}

/// 12-byte TACACS+ common packet header (RFC 8907 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TacacsHeader {
    /// `(major << 4) | minor`.
    pub version: u8,
    /// Packet type (`TAC_PLUS_AUTHEN` or `TAC_PLUS_AUTHOR`).
    pub packet_type: u8,
    /// Monotonic sequence number within the session (`1` request, `2` reply).
    pub seq_no: u8,
    /// Flags (`TAC_PLUS_UNENCRYPTED_FLAG` under TLS 1.3, `0` under legacy MD5).
    pub flags: u8,
    /// Random 32-bit session identifier.
    pub session_id: u32,
    /// Body byte length.
    pub length: u32,
}

impl TacacsHeader {
    /// Serializes the 12-byte header in network byte order.
    pub fn encode(self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0] = self.version;
        out[1] = self.packet_type;
        out[2] = self.seq_no;
        out[3] = self.flags;
        out[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        out[8..12].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    /// Parses a 12-byte TACACS+ header.
    pub fn decode(bytes: [u8; 12]) -> Self {
        Self {
            version: bytes[0],
            packet_type: bytes[1],
            seq_no: bytes[2],
            flags: bytes[3],
            session_id: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            length: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        }
    }
}

/// Applies or removes RFC 8907 §4.5 MD5 pseudo-pad obfuscation in place over 16-byte chunks.
///
/// `pad_0 = MD5(session_id || secret || version || seq_no)` and
/// `pad_k = MD5(session_id || secret || version || seq_no || pad_{k-1})`.
pub fn obfuscate_body_md5(
    session_id: u32,
    secret: &[u8],
    version: u8,
    seq_no: u8,
    body: &mut [u8],
) {
    let sid = session_id.to_be_bytes();
    let mut previous_pad: Option<[u8; 16]> = None;
    for chunk in body.chunks_mut(16) {
        let mut ctx = md5::Context::new();
        ctx.consume(sid);
        ctx.consume(secret);
        ctx.consume([version, seq_no]);
        if let Some(prev) = previous_pad {
            ctx.consume(prev);
        }
        let pad: [u8; 16] = ctx.finalize().0;
        for (byte, &mask) in chunk.iter_mut().zip(pad.iter()) {
            *byte ^= mask;
        }
        previous_pad = Some(pad);
    }
}

struct PreparedTacacsServer {
    cfg: TacacsServerConfig,
    tls: Option<(Arc<rustls::ClientConfig>, ServerName<'static>)>,
    breaker_until: Mutex<Option<Instant>>,
}

/// Asynchronous TACACS+ client with TLS 1.3 (RFC 9887), opt-in legacy MD5 (RFC 8907), failover,
/// and per-server circuit breaker.
pub struct TacacsClient {
    config: TacacsConfig,
    servers: Vec<PreparedTacacsServer>,
}

impl std::fmt::Debug for TacacsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TacacsClient")
            .field("servers", &self.servers.len())
            .field("authorization", &self.config.authorization)
            .finish()
    }
}

impl TacacsClient {
    /// Validates `config`, prepares TLS 1.3 client configurations, and returns a [`TacacsClient`].
    pub fn try_new(config: TacacsConfig) -> Result<Self, AaaError> {
        config.validate()?;
        let mut servers = Vec::with_capacity(config.servers.len());
        for srv in &config.servers {
            let tls = if srv.tls {
                let tls_cfg = build_tls_client_config(srv.ca_file.as_deref(), true)?;
                let sni_raw = srv.server_name.clone().unwrap_or_default();
                let sni = ServerName::try_from(sni_raw).map_err(|_| AaaError::InvalidConfig {
                    message: format!("invalid TLS server_name for `{}`", srv.address),
                })?;
                Some((tls_cfg, sni))
            } else {
                None
            };
            servers.push(PreparedTacacsServer {
                cfg: srv.clone(),
                tls,
                breaker_until: Mutex::new(None),
            });
        }
        Ok(Self { config, servers })
    }

    /// Authenticates `(username, password)` via TACACS+ PAP and optionally runs TACACS+ `AUTHOR`
    /// to resolve external NACM groups.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> ProviderOutcome {
        if validate_name(username).is_err() || username.len() > 255 {
            return ProviderOutcome::Denied {
                reason: "invalid username for TACACS+ authentication".to_owned(),
            };
        }
        if password.is_empty() || password.len() > 255 {
            return ProviderOutcome::Denied {
                reason: "password empty or exceeds 255-byte TACACS+ PAP limit".to_owned(),
            };
        }

        let mut last_unreachable = "all TACACS+ servers skipped by circuit breaker".to_owned();
        for srv in &self.servers {
            if is_breaker_open(&srv.breaker_until) {
                continue;
            }
            match tokio::time::timeout(
                self.config.timeout,
                self.exchange_with_server(srv, username, password, address, listener),
            )
            .await
            {
                Ok(Ok(outcome)) => {
                    clear_breaker(&srv.breaker_until);
                    return outcome;
                }
                Ok(Err(transport_err)) => {
                    trip_breaker(&srv.breaker_until, self.config.circuit_breaker);
                    last_unreachable = transport_err;
                }
                Err(_) => {
                    trip_breaker(&srv.breaker_until, self.config.circuit_breaker);
                    last_unreachable = format!("TACACS+ server `{}` timed out", srv.cfg.address);
                }
            }
        }
        ProviderOutcome::Unreachable {
            reason: last_unreachable,
        }
    }

    async fn exchange_with_server(
        &self,
        srv: &PreparedTacacsServer,
        username: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<ProviderOutcome, String> {
        let port_name = listener.name();
        let rem_addr = address.to_string();

        // 1. `AUTHEN START` PAP exchange
        let authen_passed = self
            .run_authen_pap(srv, username, password, port_name, &rem_addr)
            .await?;
        if !authen_passed {
            return Ok(ProviderOutcome::Denied {
                reason: "TACACS+ authentication rejected".to_owned(),
            });
        }

        // 2. Optional `AUTHOR` exchange for dynamic NACM groups
        let external_groups = if self.config.authorization {
            match self.run_author(srv, username, port_name, &rem_addr).await? {
                AuthorResult::Permitted(groups) => groups,
                AuthorResult::Denied => {
                    return Ok(ProviderOutcome::Denied {
                        reason: "TACACS+ authorization rejected".to_owned(),
                    });
                }
            }
        } else {
            Vec::new()
        };

        let identity = Identity::new_value(username, Method::Password, address, listener)
            .with_external_groups(external_groups);
        Ok(ProviderOutcome::Authenticated {
            identity,
            expires_at: None,
        })
    }

    async fn run_authen_pap(
        &self,
        srv: &PreparedTacacsServer,
        username: &str,
        password: &str,
        port_name: &str,
        rem_addr: &str,
    ) -> Result<bool, String> {
        let session_id = random_session_id()?;
        let mut body = Zeroizing::new(build_authen_start_pap(
            username, password, port_name, rem_addr,
        )?);
        let flags = if srv.tls.is_some() {
            TAC_PLUS_UNENCRYPTED_FLAG
        } else {
            let Some(secret) = srv.cfg.secret.as_ref() else {
                return Err("missing TACACS+ secret".to_owned());
            };
            obfuscate_body_md5(
                session_id,
                secret.as_bytes(),
                TAC_PLUS_VER_AUTHEN_PAP,
                1,
                &mut body,
            );
            0
        };
        let header = TacacsHeader {
            version: TAC_PLUS_VER_AUTHEN_PAP,
            packet_type: TAC_PLUS_AUTHEN,
            seq_no: 1,
            flags,
            session_id,
            length: u32::try_from(body.len()).unwrap_or(0),
        };

        let (reply_hdr, reply_body) = send_and_recv_packet(srv, header, &body).await?;
        if (reply_hdr.version >> 4) != TAC_PLUS_MAJOR_VER
            || reply_hdr.packet_type != TAC_PLUS_AUTHEN
            || reply_hdr.seq_no != 2
            || reply_hdr.session_id != session_id
        {
            return Err("TACACS+ AUTHEN reply header mismatch".to_owned());
        }
        if reply_body.len() < 6 {
            return Err("truncated TACACS+ AUTHEN reply body".to_owned());
        }
        let msg_len = usize::from(u16::from_be_bytes([reply_body[2], reply_body[3]]));
        let data_len = usize::from(u16::from_be_bytes([reply_body[4], reply_body[5]]));
        if 6usize.saturating_add(msg_len).saturating_add(data_len) != reply_body.len() {
            return Err("malformed TACACS+ AUTHEN reply field lengths".to_owned());
        }

        match reply_body[0] {
            TAC_PLUS_AUTHEN_STATUS_PASS => Ok(true),
            TAC_PLUS_AUTHEN_STATUS_FAIL => Ok(false),
            TAC_PLUS_AUTHEN_STATUS_ERROR => {
                Err("TACACS+ server reported AUTHEN_STATUS_ERROR".to_owned())
            }
            _ => Ok(false),
        }
    }

    async fn run_author(
        &self,
        srv: &PreparedTacacsServer,
        username: &str,
        port_name: &str,
        rem_addr: &str,
    ) -> Result<AuthorResult, String> {
        let session_id = random_session_id()?;
        let args = [
            format!("service={}", self.config.service_name),
            "protocol=exec".to_owned(),
        ];
        let mut body = build_author_request(username, port_name, rem_addr, &args)?;
        let flags = if srv.tls.is_some() {
            TAC_PLUS_UNENCRYPTED_FLAG
        } else {
            let Some(secret) = srv.cfg.secret.as_ref() else {
                return Err("missing TACACS+ secret".to_owned());
            };
            obfuscate_body_md5(
                session_id,
                secret.as_bytes(),
                TAC_PLUS_VER_DEFAULT,
                1,
                &mut body,
            );
            0
        };
        let header = TacacsHeader {
            version: TAC_PLUS_VER_DEFAULT,
            packet_type: TAC_PLUS_AUTHOR,
            seq_no: 1,
            flags,
            session_id,
            length: u32::try_from(body.len()).unwrap_or(0),
        };

        let (reply_hdr, reply_body) = send_and_recv_packet(srv, header, &body).await?;
        if (reply_hdr.version >> 4) != TAC_PLUS_MAJOR_VER
            || reply_hdr.packet_type != TAC_PLUS_AUTHOR
            || reply_hdr.seq_no != 2
            || reply_hdr.session_id != session_id
        {
            return Err("TACACS+ AUTHOR response header mismatch".to_owned());
        }
        let attrs = parse_author_response(&reply_body)?;
        match attrs {
            ParsedAuthorStatus::Fail => Ok(AuthorResult::Denied),
            ParsedAuthorStatus::Error => {
                Err("TACACS+ server reported AUTHOR_STATUS_ERROR".to_owned())
            }
            ParsedAuthorStatus::Pass(av_pairs) => {
                let groups = self.extract_groups_from_av_pairs(&av_pairs);
                Ok(AuthorResult::Permitted(groups))
            }
        }
    }

    fn extract_groups_from_av_pairs(&self, av_pairs: &[String]) -> Vec<String> {
        let mut mapped_priv_groups = Vec::new();
        let mut raw_attr_groups = Vec::new();
        for pair in av_pairs {
            let Some((key, val)) = split_tacacs_av(pair) else {
                continue;
            };
            if key.eq_ignore_ascii_case("priv-lvl") || key.eq_ignore_ascii_case("priv_lvl") {
                if let Some(mapped) = self.config.priv_lvl_mapping.get(val.trim()) {
                    mapped_priv_groups.push(mapped.clone());
                }
            } else if self
                .config
                .group_attributes
                .iter()
                .any(|attr| attr.eq_ignore_ascii_case(key))
            {
                for item in val.split([',', ' ']) {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        raw_attr_groups.push(trimmed.to_owned());
                    }
                }
            }
        }
        let mut final_groups =
            normalize_and_map_groups(raw_attr_groups, &self.config.group_mapping);
        // `priv_lvl_mapping` already yields local NACM group names directly.
        let empty_map = BTreeMap::new();
        for g in normalize_and_map_groups(mapped_priv_groups, &empty_map) {
            if final_groups.len() < crate::aaa::MAX_EXTERNAL_GROUPS && !final_groups.contains(&g) {
                final_groups.push(g);
            }
        }
        final_groups
    }
}

enum AuthorResult {
    Permitted(Vec<String>),
    Denied,
}

enum ParsedAuthorStatus {
    Pass(Vec<String>),
    Fail,
    Error,
}

fn split_tacacs_av(pair: &str) -> Option<(&str, &str)> {
    let eq_pos = pair.find('=');
    let star_pos = pair.find('*');
    let sep = match (eq_pos, star_pos) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    Some((pair[..sep].trim(), &pair[sep + 1..]))
}

fn build_authen_start_pap(
    username: &str,
    password: &str,
    port_name: &str,
    rem_addr: &str,
) -> Result<Vec<u8>, String> {
    let u_bytes = username.as_bytes();
    let p_bytes = port_name.as_bytes();
    let r_bytes = rem_addr.as_bytes();
    let d_bytes = password.as_bytes();
    let (Ok(u_len), Ok(p_len), Ok(r_len), Ok(d_len)) = (
        u8::try_from(u_bytes.len()),
        u8::try_from(p_bytes.len()),
        u8::try_from(r_bytes.len()),
        u8::try_from(d_bytes.len()),
    ) else {
        return Err("TACACS+ AUTHEN field exceeds 255 bytes".to_owned());
    };
    let mut out =
        Vec::with_capacity(8 + u_bytes.len() + p_bytes.len() + r_bytes.len() + d_bytes.len());
    out.extend_from_slice(&[
        TAC_PLUS_AUTHEN_LOGIN,
        TAC_PLUS_PRIV_LVL_USER,
        TAC_PLUS_AUTHEN_TYPE_PAP,
        TAC_PLUS_AUTHEN_SVC_LOGIN,
        u_len,
        p_len,
        r_len,
        d_len,
    ]);
    out.extend_from_slice(u_bytes);
    out.extend_from_slice(p_bytes);
    out.extend_from_slice(r_bytes);
    out.extend_from_slice(d_bytes);
    Ok(out)
}

fn build_author_request(
    username: &str,
    port_name: &str,
    rem_addr: &str,
    args: &[String],
) -> Result<Vec<u8>, String> {
    let u_bytes = username.as_bytes();
    let p_bytes = port_name.as_bytes();
    let r_bytes = rem_addr.as_bytes();
    let (Ok(u_len), Ok(p_len), Ok(r_len), Ok(arg_cnt)) = (
        u8::try_from(u_bytes.len()),
        u8::try_from(p_bytes.len()),
        u8::try_from(r_bytes.len()),
        u8::try_from(args.len()),
    ) else {
        return Err("TACACS+ AUTHOR header field exceeds 255".to_owned());
    };
    let mut arg_lens = Vec::with_capacity(args.len());
    for arg in args {
        let len = u8::try_from(arg.len())
            .map_err(|_| "TACACS+ AUTHOR argument exceeds 255 bytes".to_owned())?;
        arg_lens.push(len);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&[
        TAC_PLUS_AUTHEN_METH_TACACSPLUS,
        TAC_PLUS_PRIV_LVL_USER,
        TAC_PLUS_AUTHEN_TYPE_PAP,
        TAC_PLUS_AUTHEN_SVC_LOGIN,
        u_len,
        p_len,
        r_len,
        arg_cnt,
    ]);
    out.extend_from_slice(&arg_lens);
    out.extend_from_slice(u_bytes);
    out.extend_from_slice(p_bytes);
    out.extend_from_slice(r_bytes);
    for arg in args {
        out.extend_from_slice(arg.as_bytes());
    }
    Ok(out)
}

fn parse_author_response(body: &[u8]) -> Result<ParsedAuthorStatus, String> {
    if body.len() < 6 {
        return Err("truncated TACACS+ AUTHOR response".to_owned());
    }
    let status = body[0];
    let arg_cnt = usize::from(body[1]);
    let msg_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    let data_len = usize::from(u16::from_be_bytes([body[4], body[5]]));
    let lens_end = 6usize.saturating_add(arg_cnt);
    if body.len() < lens_end {
        return Err("truncated TACACS+ AUTHOR arg_len table".to_owned());
    }
    let arg_lens = &body[6..lens_end];
    let args_total: usize = arg_lens.iter().map(|&b| usize::from(b)).sum();
    let expected_total = lens_end
        .saturating_add(msg_len)
        .saturating_add(data_len)
        .saturating_add(args_total);
    if expected_total != body.len() {
        return Err("malformed TACACS+ AUTHOR response payload lengths".to_owned());
    }

    match status {
        TAC_PLUS_AUTHOR_STATUS_PASS_ADD | TAC_PLUS_AUTHOR_STATUS_PASS_REPL => {
            let mut cursor = &body[lens_end + msg_len + data_len..];
            let mut pairs = Vec::with_capacity(arg_cnt);
            for &len_byte in arg_lens {
                let len = usize::from(len_byte);
                let (slice, rest) = cursor.split_at(len);
                cursor = rest;
                if let Ok(text) = std::str::from_utf8(slice) {
                    pairs.push(text.to_owned());
                }
            }
            Ok(ParsedAuthorStatus::Pass(pairs))
        }
        TAC_PLUS_AUTHOR_STATUS_FAIL => Ok(ParsedAuthorStatus::Fail),
        TAC_PLUS_AUTHOR_STATUS_ERROR => Ok(ParsedAuthorStatus::Error),
        _ => Ok(ParsedAuthorStatus::Fail),
    }
}

async fn send_and_recv_packet(
    srv: &PreparedTacacsServer,
    header: TacacsHeader,
    body: &[u8],
) -> Result<(TacacsHeader, Zeroizing<Vec<u8>>), String> {
    let tcp = TcpStream::connect(srv.cfg.address)
        .await
        .map_err(|e| format!("TACACS+ TCP connect to `{}` failed: {e}", srv.cfg.address))?;
    if let Some((tls_cfg, sni)) = &srv.tls {
        let connector = TlsConnector::from(Arc::clone(tls_cfg));
        let mut tls_stream = connector
            .connect(sni.clone(), tcp)
            .await
            .map_err(|e| format!("TACACS+ TLS 1.3 handshake failed: {e}"))?;
        let res = exchange_stream(&mut tls_stream, header, body, None).await;
        let _ = tls_stream.shutdown().await;
        res
    } else {
        let mut tcp = tcp;
        exchange_stream(&mut tcp, header, body, srv.cfg.secret.as_ref()).await
    }
}

async fn exchange_stream<S>(
    stream: &mut S,
    header: TacacsHeader,
    body: &[u8],
    legacy_secret: Option<&SecretValue>,
) -> Result<(TacacsHeader, Zeroizing<Vec<u8>>), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let hdr_bytes = header.encode();
    stream
        .write_all(&hdr_bytes)
        .await
        .map_err(|e| format!("TACACS+ header write failed: {e}"))?;
    stream
        .write_all(body)
        .await
        .map_err(|e| format!("TACACS+ body write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("TACACS+ stream flush failed: {e}"))?;

    let mut reply_hdr_bytes = [0u8; 12];
    stream
        .read_exact(&mut reply_hdr_bytes)
        .await
        .map_err(|e| format!("TACACS+ reply header read failed: {e}"))?;
    let reply_hdr = TacacsHeader::decode(reply_hdr_bytes);
    let body_len = usize::try_from(reply_hdr.length).unwrap_or(usize::MAX);
    if body_len > MAX_TACACS_BODY_LEN {
        return Err("TACACS+ reply body exceeds 64 KiB maximum".to_owned());
    }
    let mut reply_body = Zeroizing::new(vec![0u8; body_len]);
    stream
        .read_exact(&mut reply_body)
        .await
        .map_err(|e| format!("TACACS+ reply body read failed: {e}"))?;

    if let Some(secret) = legacy_secret {
        // RFC 8907 §4.5: over non-TLS TCP with a configured shared secret, unencrypted replies MUST
        // be rejected to prevent downgrade / cleartext injection.
        if reply_hdr.flags & TAC_PLUS_UNENCRYPTED_FLAG != 0 {
            return Err("TACACS+ legacy server sent forbidden unencrypted reply".to_owned());
        }
        obfuscate_body_md5(
            reply_hdr.session_id,
            secret.as_bytes(),
            reply_hdr.version,
            reply_hdr.seq_no,
            &mut reply_body,
        );
    } else if reply_hdr.flags & TAC_PLUS_UNENCRYPTED_FLAG == 0 {
        return Err("TACACS+ TLS 1.3 reply missing RFC 9887 TAC_PLUS_UNENCRYPTED_FLAG".to_owned());
    }

    Ok((reply_hdr, reply_body))
}

fn random_session_id() -> Result<u32, String> {
    let mut buf = [0u8; 4];
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| "CSPRNG failure".to_owned())?;
    Ok(u32::from_be_bytes(buf))
}

fn is_breaker_open(lock: &Mutex<Option<Instant>>) -> bool {
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match *guard {
        Some(until) if Instant::now() < until => true,
        Some(_) => {
            *guard = None;
            false
        }
        None => false,
    }
}

fn trip_breaker(lock: &Mutex<Option<Instant>>, duration: Duration) {
    if duration.is_zero() {
        return;
    }
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Instant::now().checked_add(duration);
}

fn clear_breaker(lock: &Mutex<Option<Instant>>) {
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = None;
}
