//! RADIUS & RadSec client implementing RFC 2865 (UDP PAP), RFC 3579 mandatory constant-time
//! `Message-Authenticator` (HMAC-MD5 mitigation for Blast-RADIUS CVE-2024-3596), RFC 6614
//! (RadSec over TLS 1.3), `Filter-Id` / `Class` / VSA group extraction, and multi-server failover.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::aaa::{
    AaaError, ProviderOutcome, SecretValue, build_tls_client_config, normalize_and_map_groups,
};
use crate::tls::{Identity, Listener, Method};
use crate::users::validate_name;

/// RADIUS packet code: `Access-Request` (`1`).
pub const RADIUS_CODE_ACCESS_REQUEST: u8 = 1;
/// RADIUS packet code: `Access-Accept` (`2`).
pub const RADIUS_CODE_ACCESS_ACCEPT: u8 = 2;
/// RADIUS packet code: `Access-Reject` (`3`).
pub const RADIUS_CODE_ACCESS_REJECT: u8 = 3;
/// RADIUS packet code: `Access-Challenge` (`11`).
pub const RADIUS_CODE_ACCESS_CHALLENGE: u8 = 11;

/// RADIUS attribute type: `User-Name` (`1`).
pub const RADIUS_ATTR_USER_NAME: u8 = 1;
/// RADIUS attribute type: `User-Password` (`2`).
pub const RADIUS_ATTR_USER_PASSWORD: u8 = 2;
/// RADIUS attribute type: `NAS-IP-Address` (`4`).
pub const RADIUS_ATTR_NAS_IP_ADDRESS: u8 = 4;
/// RADIUS attribute type: `Filter-Id` (`11`).
pub const RADIUS_ATTR_FILTER_ID: u8 = 11;
/// RADIUS attribute type: `Class` (`25`).
pub const RADIUS_ATTR_CLASS: u8 = 25;
/// RADIUS attribute type: `Vendor-Specific` (`26`).
pub const RADIUS_ATTR_VENDOR_SPECIFIC: u8 = 26;
/// RADIUS attribute type: `Calling-Station-Id` (`31`).
pub const RADIUS_ATTR_CALLING_STATION_ID: u8 = 31;
/// RADIUS attribute type: `NAS-Identifier` (`32`).
pub const RADIUS_ATTR_NAS_IDENTIFIER: u8 = 32;
/// RADIUS attribute type: `Message-Authenticator` (`80`, RFC 3579).
pub const RADIUS_ATTR_MESSAGE_AUTHENTICATOR: u8 = 80;

/// Minimum legal RADIUS packet length (`20` bytes, RFC 2865 §3).
pub const MIN_RADIUS_PACKET_LEN: usize = 20;
/// Maximum legal RADIUS packet length (`4096` bytes, RFC 2865 §3).
pub const MAX_RADIUS_PACKET_LEN: usize = 4_096;

/// Default RadSec shared secret mandated by RFC 6614 §2.3 when no custom secret is configured.
const RADSEC_DEFAULT_SECRET: &[u8] = b"radsec";

/// Cisco enterprise IANA Private Enterprise Number (`9`) for `cisco-avpair` VSA parsing.
const CISCO_VENDOR_ID: u32 = 9;

/// Computes RFC 2104 `HMAC-MD5(key, data)` for RFC 3579 `Message-Authenticator` generation and
/// verification, wiping intermediate key pads on return.
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed = md5::compute(key).0;
        k_block[..16].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(k_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }

    let mut inner = md5::Context::new();
    inner.consume(ipad.as_slice());
    inner.consume(data);
    let inner_digest = inner.finalize().0;

    let mut outer = md5::Context::new();
    outer.consume(opad.as_slice());
    outer.consume(inner_digest);
    outer.finalize().0
}

/// Encrypts a PAP `User-Password` using RFC 2865 §5.2 MD5 chaining over 16-byte chunks.
///
/// `b_1 = MD5(secret || request_authenticator)`, `c_1 = p_1 ^ b_1`, and
/// `b_k = MD5(secret || c_{k-1})`, `c_k = p_k ^ b_k`.
pub fn encode_pap_password(
    password: &[u8],
    secret: &[u8],
    request_authenticator: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if password.is_empty() || password.len() > 128 {
        return Err("RADIUS PAP password must be 1..=128 bytes".to_owned());
    }
    let padded_len = password.len().div_ceil(16) * 16;
    let mut buf = Zeroizing::new(vec![0u8; padded_len]);
    buf[..password.len()].copy_from_slice(password);

    let mut prev_block: [u8; 16] = *request_authenticator;
    let mut out = Vec::with_capacity(padded_len);
    for chunk in buf.chunks(16) {
        let mut ctx = md5::Context::new();
        ctx.consume(secret);
        ctx.consume(prev_block);
        let pad = ctx.finalize().0;
        let mut cipher_block = [0u8; 16];
        for ((dst, &plain), &mask) in cipher_block.iter_mut().zip(chunk.iter()).zip(pad.iter()) {
            *dst = plain ^ mask;
        }
        out.extend_from_slice(&cipher_block);
        prev_block = cipher_block;
    }
    Ok(out)
}

/// Single RADIUS or RadSec server endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadiusServerConfig {
    /// Socket address (`:1812` for RADIUS/UDP, `:2083` for RadSec TLS 1.3).
    pub address: SocketAddr,
    /// Use RadSec (RADIUS over TLS 1.3, RFC 6614).
    pub radsec_tls: bool,
    /// Expected TLS SNI / server certificate name when `radsec_tls` is `true`.
    pub server_name: Option<String>,
    /// Optional PEM CA file verifying the RadSec TLS 1.3 server certificate.
    pub ca_file: Option<PathBuf>,
    /// Shared secret (mandatory for RADIUS/UDP; defaults to `"radsec"` per RFC 6614 for RadSec).
    pub secret: Option<SecretValue>,
}

impl RadiusServerConfig {
    /// Validates transport security invariants for one RADIUS/RadSec server.
    pub fn validate(&self) -> Result<(), AaaError> {
        if self.radsec_tls {
            let Some(name) = self.server_name.as_deref() else {
                return Err(AaaError::InvalidConfig {
                    message: format!(
                        "radius server `{}` with `radsec_tls: true` requires `server_name`",
                        self.address
                    ),
                });
            };
            if name.trim().is_empty() || ServerName::try_from(name.to_owned()).is_err() {
                return Err(AaaError::InvalidConfig {
                    message: format!(
                        "radius server `{}` has an invalid TLS `server_name`",
                        self.address
                    ),
                });
            }
        } else if self.secret.is_none() {
            return Err(AaaError::InvalidConfig {
                message: format!(
                    "radius UDP server `{}` requires a shared secret (`secret_env` or `secret_file`)",
                    self.address
                ),
            });
        }
        Ok(())
    }

    fn effective_secret(&self) -> &[u8] {
        match &self.secret {
            Some(s) => s.as_bytes(),
            None => RADSEC_DEFAULT_SECRET,
        }
    }
}

/// Optional Vendor-Specific Attribute (`Type 26`) descriptor carrying external NACM groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadiusVsaSpec {
    /// 32-bit IANA Enterprise Number (e.g. `9` for Cisco, `2636` for Juniper).
    pub vendor_id: u32,
    /// 8-bit vendor attribute type inside the VSA payload.
    pub vendor_type: u8,
}

/// Complete RADIUS / RadSec provider configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadiusConfig {
    /// Ordered list of primary and backup RADIUS / RadSec servers.
    pub servers: Vec<RadiusServerConfig>,
    /// Per-server request timeout (default `2 s`).
    pub timeout: Duration,
    /// Per-server circuit-breaker quarantine duration after a transport failure (default `5 s`).
    pub circuit_breaker: Duration,
    /// Require a valid RFC 3579 `Message-Authenticator` on every response (`true` by default to
    /// mitigate Blast-RADIUS CVE-2024-3596).
    pub require_message_authenticator: bool,
    /// Attribute names from which groups are extracted (supports `"filter-id"`, `"class"`, `"vsa"`).
    pub group_attributes: Vec<String>,
    /// Optional custom Vendor-Specific Attributes carrying group strings.
    pub vsa_specs: Vec<RadiusVsaSpec>,
    /// Optional explicit mapping from upstream group names to local NACM group names.
    pub group_mapping: BTreeMap<String, String>,
    /// `NAS-Identifier` sent in `Access-Request` packets (default `"nos"`).
    pub nas_identifier: String,
}

impl RadiusConfig {
    /// Validates all RADIUS servers and bounds.
    pub fn validate(&self) -> Result<(), AaaError> {
        if self.servers.is_empty() {
            return Err(AaaError::InvalidConfig {
                message: "radius.servers must list at least one server".to_owned(),
            });
        }
        if self.timeout.is_zero() || self.timeout > Duration::from_secs(30) {
            return Err(AaaError::InvalidConfig {
                message: "radius.timeout_ms must be between 1 and 30000 ms".to_owned(),
            });
        }
        if self.nas_identifier.trim().is_empty() || self.nas_identifier.len() > 128 {
            return Err(AaaError::InvalidConfig {
                message: "radius.nas_identifier must be 1..=128 bytes".to_owned(),
            });
        }
        for srv in &self.servers {
            srv.validate()?;
        }
        Ok(())
    }
}

struct PreparedRadiusServer {
    cfg: RadiusServerConfig,
    radsec: Option<(Arc<rustls::ClientConfig>, ServerName<'static>)>,
    breaker_until: Mutex<Option<Instant>>,
}

/// Asynchronous RADIUS (UDP) and RadSec (TLS 1.3) client with Blast-RADIUS protection.
pub struct RadiusClient {
    config: RadiusConfig,
    servers: Vec<PreparedRadiusServer>,
}

impl std::fmt::Debug for RadiusClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RadiusClient")
            .field("servers", &self.servers.len())
            .field(
                "require_message_authenticator",
                &self.config.require_message_authenticator,
            )
            .finish()
    }
}

impl RadiusClient {
    /// Validates `config`, prepares RadSec TLS 1.3 root stores, and builds a [`RadiusClient`].
    pub fn try_new(config: RadiusConfig) -> Result<Self, AaaError> {
        config.validate()?;
        let mut servers = Vec::with_capacity(config.servers.len());
        for srv in &config.servers {
            let radsec = if srv.radsec_tls {
                let tls_cfg = build_tls_client_config(srv.ca_file.as_deref(), true)?;
                let sni_raw = srv.server_name.clone().unwrap_or_default();
                let sni = ServerName::try_from(sni_raw).map_err(|_| AaaError::InvalidConfig {
                    message: format!("invalid RadSec server_name for `{}`", srv.address),
                })?;
                Some((tls_cfg, sni))
            } else {
                None
            };
            servers.push(PreparedRadiusServer {
                cfg: srv.clone(),
                radsec,
                breaker_until: Mutex::new(None),
            });
        }
        Ok(Self { config, servers })
    }

    /// Authenticates `(username, password)` via RADIUS / RadSec and extracts external NACM groups.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> ProviderOutcome {
        if validate_name(username).is_err() || username.len() > 253 {
            return ProviderOutcome::Denied {
                reason: "invalid username for RADIUS authentication".to_owned(),
            };
        }
        if password.is_empty() || password.len() > 128 {
            return ProviderOutcome::Denied {
                reason: "password empty or exceeds 128-byte RADIUS PAP limit".to_owned(),
            };
        }

        let mut last_unreachable = "all RADIUS servers skipped by circuit breaker".to_owned();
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
                    last_unreachable = format!("RADIUS server `{}` timed out", srv.cfg.address);
                }
            }
        }
        ProviderOutcome::Unreachable {
            reason: last_unreachable,
        }
    }

    async fn exchange_with_server(
        &self,
        srv: &PreparedRadiusServer,
        username: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<ProviderOutcome, String> {
        let mut rand_buf = [0u8; 17];
        aws_lc_rs::rand::fill(&mut rand_buf).map_err(|_| "CSPRNG failure".to_owned())?;
        let identifier = rand_buf[0];
        let mut req_auth = [0u8; 16];
        req_auth.copy_from_slice(&rand_buf[1..17]);

        let secret = srv.cfg.effective_secret();
        let req_packet = build_access_request(
            identifier,
            &req_auth,
            username,
            password.as_bytes(),
            &self.config.nas_identifier,
            &address.to_string(),
            secret,
        )?;

        let resp_packet = if let Some((tls_cfg, sni)) = &srv.radsec {
            send_recv_radsec(srv.cfg.address, tls_cfg, sni.clone(), &req_packet).await?
        } else {
            send_recv_udp(srv.cfg.address, &req_packet).await?
        };

        let verified = verify_and_parse_response(
            &resp_packet,
            identifier,
            &req_auth,
            secret,
            self.config.require_message_authenticator,
        )?;

        match verified.code {
            RADIUS_CODE_ACCESS_ACCEPT => {
                let external_groups = self.extract_groups(&verified.attributes);
                let identity = Identity::new_value(username, Method::Password, address, listener)
                    .with_external_groups(external_groups);
                Ok(ProviderOutcome::Authenticated {
                    identity,
                    expires_at: None,
                })
            }
            RADIUS_CODE_ACCESS_REJECT | RADIUS_CODE_ACCESS_CHALLENGE => {
                Ok(ProviderOutcome::Denied {
                    reason: "RADIUS Access-Reject".to_owned(),
                })
            }
            other => Err(format!("unexpected RADIUS response code {other}")),
        }
    }

    fn extract_groups(&self, attrs: &[(u8, Vec<u8>)]) -> Vec<String> {
        let use_filter_id = self
            .config
            .group_attributes
            .iter()
            .any(|a| a.eq_ignore_ascii_case("filter-id"));
        let use_class = self
            .config
            .group_attributes
            .iter()
            .any(|a| a.eq_ignore_ascii_case("class"));
        let use_vsa =
            !self.config.vsa_specs.is_empty()
                || self.config.group_attributes.iter().any(|a| {
                    a.eq_ignore_ascii_case("vsa") || a.eq_ignore_ascii_case("cisco-avpair")
                });

        let mut raw_groups = Vec::new();
        for &(attr_type, ref value) in attrs {
            match attr_type {
                RADIUS_ATTR_FILTER_ID if use_filter_id => {
                    if let Ok(text) = std::str::from_utf8(value) {
                        push_parsed_group_tokens(text, &mut raw_groups);
                    }
                }
                RADIUS_ATTR_CLASS if use_class => {
                    if let Ok(text) = std::str::from_utf8(value) {
                        push_parsed_group_tokens(text, &mut raw_groups);
                    }
                }
                RADIUS_ATTR_VENDOR_SPECIFIC if use_vsa && value.len() >= 6 => {
                    let vendor_id = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                    parse_vsa_subattributes(
                        vendor_id,
                        &value[4..],
                        &self.config.vsa_specs,
                        &mut raw_groups,
                    );
                }
                _ => {}
            }
        }
        normalize_and_map_groups(raw_groups, &self.config.group_mapping)
    }
}

/// Builds a signed RFC 2865 + RFC 3579 `Access-Request` packet containing `Message-Authenticator`
/// (Attr 80), `User-Name`, PAP `User-Password`, `NAS-Identifier`, and `Calling-Station-Id`.
pub fn build_access_request(
    identifier: u8,
    request_authenticator: &[u8; 16],
    username: &str,
    password: &[u8],
    nas_identifier: &str,
    calling_station: &str,
    secret: &[u8],
) -> Result<Vec<u8>, String> {
    let enc_pw = encode_pap_password(password, secret, request_authenticator)?;
    let mut pkt = Vec::with_capacity(256);
    pkt.push(RADIUS_CODE_ACCESS_REQUEST);
    pkt.push(identifier);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // length filled below
    pkt.extend_from_slice(request_authenticator);

    // Reserve Attribute 80 (`Message-Authenticator`, length 18) with 16 zero bytes first.
    let msg_auth_offset = pkt.len() + 2;
    pkt.push(RADIUS_ATTR_MESSAGE_AUTHENTICATOR);
    pkt.push(18);
    pkt.extend_from_slice(&[0u8; 16]);

    append_tlv(&mut pkt, RADIUS_ATTR_USER_NAME, username.as_bytes())?;
    append_tlv(&mut pkt, RADIUS_ATTR_USER_PASSWORD, &enc_pw)?;
    append_tlv(
        &mut pkt,
        RADIUS_ATTR_NAS_IDENTIFIER,
        nas_identifier.as_bytes(),
    )?;
    append_tlv(
        &mut pkt,
        RADIUS_ATTR_CALLING_STATION_ID,
        calling_station.as_bytes(),
    )?;

    let total_len = u16::try_from(pkt.len())
        .map_err(|_| "RADIUS Access-Request exceeds u16 length".to_owned())?;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());

    let mac = hmac_md5(secret, &pkt);
    pkt[msg_auth_offset..msg_auth_offset + 16].copy_from_slice(&mac);
    Ok(pkt)
}

/// Builds a signed RFC 2865 + RFC 3579 RADIUS response packet (`Access-Accept` or `Access-Reject`)
/// carrying both a valid `Message-Authenticator` (Attr 80) and a valid MD5 Response Authenticator.
pub fn build_signed_response(
    code: u8,
    identifier: u8,
    request_authenticator: &[u8; 16],
    attributes: &[(u8, Vec<u8>)],
    secret: &[u8],
) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(128);
    pkt.push(code);
    pkt.push(identifier);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(request_authenticator);

    let msg_auth_offset = pkt.len() + 2;
    pkt.push(RADIUS_ATTR_MESSAGE_AUTHENTICATOR);
    pkt.push(18);
    pkt.extend_from_slice(&[0u8; 16]);

    for (attr_type, value) in attributes {
        append_tlv(&mut pkt, *attr_type, value)?;
    }
    let total_len =
        u16::try_from(pkt.len()).map_err(|_| "RADIUS response exceeds u16 length".to_owned())?;
    if usize::from(total_len) > MAX_RADIUS_PACKET_LEN {
        return Err("RADIUS response exceeds 4096-byte RFC 2865 limit".to_owned());
    }
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());

    let mac = hmac_md5(secret, &pkt);
    pkt[msg_auth_offset..msg_auth_offset + 16].copy_from_slice(&mac);

    let mut ctx = md5::Context::new();
    ctx.consume(&pkt[0..4]);
    ctx.consume(request_authenticator);
    ctx.consume(&pkt[20..]);
    ctx.consume(secret);
    let resp_auth = ctx.finalize().0;
    pkt[4..20].copy_from_slice(&resp_auth);
    Ok(pkt)
}

fn append_tlv(buf: &mut Vec<u8>, attr_type: u8, value: &[u8]) -> Result<(), String> {
    let len = u8::try_from(value.len().saturating_add(2))
        .map_err(|_| "RADIUS attribute exceeds 253 bytes".to_owned())?;
    buf.push(attr_type);
    buf.push(len);
    buf.extend_from_slice(value);
    Ok(())
}

/// Parsed and cryptographically verified RADIUS response packet.
#[derive(Debug)]
pub struct VerifiedRadiusResponse {
    /// RADIUS packet code (`Access-Accept`, `Access-Reject`, ...).
    pub code: u8,
    /// Decoded `(type, value)` attributes.
    pub attributes: Vec<(u8, Vec<u8>)>,
}

/// Verifies a RADIUS response packet's framing, Response Authenticator (constant-time), and
/// RFC 3579 `Message-Authenticator` (constant-time HMAC-MD5, Blast-RADIUS CVE-2024-3596 defense).
pub fn verify_and_parse_response(
    packet: &[u8],
    expected_identifier: u8,
    request_authenticator: &[u8; 16],
    secret: &[u8],
    require_message_authenticator: bool,
) -> Result<VerifiedRadiusResponse, String> {
    if packet.len() < MIN_RADIUS_PACKET_LEN || packet.len() > MAX_RADIUS_PACKET_LEN {
        return Err("RADIUS response packet size out of RFC 2865 bounds".to_owned());
    }
    let declared_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if declared_len != packet.len() {
        return Err("RADIUS response declared Length does not match packet bytes".to_owned());
    }
    if packet[1] != expected_identifier {
        return Err("RADIUS response Identifier mismatch".to_owned());
    }

    // 1. Constant-time Response Authenticator verification:
    // `MD5(Code || ID || Length || RequestAuth || Attributes || Secret)`
    let mut md5_ctx = md5::Context::new();
    md5_ctx.consume(&packet[0..4]);
    md5_ctx.consume(request_authenticator);
    md5_ctx.consume(&packet[20..]);
    md5_ctx.consume(secret);
    let expected_resp_auth = md5_ctx.finalize().0;
    if verify_slices_are_equal(&expected_resp_auth, &packet[4..20]).is_err() {
        return Err("RADIUS Response Authenticator MD5 verification failed".to_owned());
    }

    // 2. Parse TLVs and locate `Message-Authenticator` (Attribute 80)
    let mut attributes = Vec::new();
    let mut msg_auth_value_range: Option<(usize, [u8; 16])> = None;
    let mut cursor = &packet[20..];
    while let Some((&attr_type, after_type)) = cursor.split_first() {
        let Some((&attr_len_u8, after_hdr)) = after_type.split_first() else {
            return Err("truncated RADIUS attribute header".to_owned());
        };
        let attr_len = usize::from(attr_len_u8);
        if attr_len < 2 || after_hdr.len() < attr_len - 2 {
            return Err("malformed RADIUS attribute length".to_owned());
        }
        let val_len = attr_len - 2;
        let (val, rest) = after_hdr.split_at(val_len);
        let val_offset = packet.len() - rest.len() - val_len;
        if attr_type == RADIUS_ATTR_MESSAGE_AUTHENTICATOR {
            if val_len != 16 {
                return Err("RADIUS Message-Authenticator must have length 18".to_owned());
            }
            if msg_auth_value_range.is_some() {
                return Err("duplicate RADIUS Message-Authenticator attribute".to_owned());
            }
            let mut received_mac = [0u8; 16];
            received_mac.copy_from_slice(val);
            msg_auth_value_range = Some((val_offset, received_mac));
        } else {
            attributes.push((attr_type, val.to_vec()));
        }
        cursor = rest;
    }

    // 3. Mandatory constant-time RFC 3579 `Message-Authenticator` check (Blast-RADIUS defense)
    match msg_auth_value_range {
        Some((val_offset, received_mac)) => {
            let mut verify_buf = packet.to_vec();
            verify_buf[4..20].copy_from_slice(request_authenticator);
            verify_buf[val_offset..val_offset + 16].fill(0);
            let expected_mac = hmac_md5(secret, &verify_buf);
            if verify_slices_are_equal(&expected_mac, &received_mac).is_err() {
                return Err("RADIUS Message-Authenticator HMAC-MD5 verification failed".to_owned());
            }
        }
        None if require_message_authenticator => {
            return Err(
                "RADIUS response rejected: missing mandatory Message-Authenticator (CVE-2024-3596 Blast-RADIUS protection)".to_owned(),
            );
        }
        None => {}
    }

    Ok(VerifiedRadiusResponse {
        code: packet[0],
        attributes,
    })
}

fn push_parsed_group_tokens(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim().trim_end_matches(';');
    let payload = if let Some((prefix, rest)) = trimmed.split_once('=') {
        let key = prefix.trim();
        if key.eq_ignore_ascii_case("nos-groups")
            || key.eq_ignore_ascii_case("roles")
            || key.eq_ignore_ascii_case("groups")
            || key.eq_ignore_ascii_case("group")
        {
            rest
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    for token in payload.split([',', ' ']) {
        let clean = token.trim();
        if !clean.is_empty() {
            out.push(clean.to_owned());
        }
    }
}

fn parse_vsa_subattributes(
    vendor_id: u32,
    mut cursor: &[u8],
    specs: &[RadiusVsaSpec],
    out: &mut Vec<String>,
) {
    while let Some((&v_type, after_type)) = cursor.split_first() {
        let Some((&v_len_u8, after_hdr)) = after_type.split_first() else {
            break;
        };
        let v_len = usize::from(v_len_u8);
        if v_len < 2 || after_hdr.len() < v_len - 2 {
            break;
        }
        let (val, rest) = after_hdr.split_at(v_len - 2);
        cursor = rest;

        let matches_spec = specs
            .iter()
            .any(|s| s.vendor_id == vendor_id && s.vendor_type == v_type);
        let is_cisco_avpair = vendor_id == CISCO_VENDOR_ID && v_type == 1;
        if (matches_spec || (specs.is_empty() && is_cisco_avpair))
            && let Ok(text) = std::str::from_utf8(val)
        {
            push_parsed_group_tokens(text, out);
        }
    }
}

async fn send_recv_udp(server: SocketAddr, req_packet: &[u8]) -> Result<Vec<u8>, String> {
    let bind_addr = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("RADIUS UDP bind failed: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("RADIUS UDP connect to `{server}` failed: {e}"))?;
    sock.send(req_packet)
        .await
        .map_err(|e| format!("RADIUS UDP send failed: {e}"))?;
    let mut buf = vec![0u8; MAX_RADIUS_PACKET_LEN];
    let n = sock
        .recv(&mut buf)
        .await
        .map_err(|e| format!("RADIUS UDP recv failed: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

async fn send_recv_radsec(
    server: SocketAddr,
    tls_cfg: &Arc<rustls::ClientConfig>,
    sni: ServerName<'static>,
    req_packet: &[u8],
) -> Result<Vec<u8>, String> {
    let tcp = TcpStream::connect(server)
        .await
        .map_err(|e| format!("RadSec TCP connect to `{server}` failed: {e}"))?;
    let connector = TlsConnector::from(Arc::clone(tls_cfg));
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("RadSec TLS 1.3 handshake failed: {e}"))?;
    tls.write_all(req_packet)
        .await
        .map_err(|e| format!("RadSec write failed: {e}"))?;
    tls.flush()
        .await
        .map_err(|e| format!("RadSec flush failed: {e}"))?;

    let mut hdr = [0u8; 4];
    tls.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("RadSec header read failed: {e}"))?;
    let total_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    if !(MIN_RADIUS_PACKET_LEN..=MAX_RADIUS_PACKET_LEN).contains(&total_len) {
        return Err("RadSec response length out of bounds".to_owned());
    }
    let mut pkt = vec![0u8; total_len];
    pkt[..4].copy_from_slice(&hdr);
    tls.read_exact(&mut pkt[4..])
        .await
        .map_err(|e| format!("RadSec payload read failed: {e}"))?;
    let _ = tls.shutdown().await;
    Ok(pkt)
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
