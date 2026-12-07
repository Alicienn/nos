//! Deterministic versioned binary serialization (`NOSR`) for resource pool annexes.
//!
//! Each pool persists its allocation map in its own `nos-store` annex key (`rm_id_pool/<pool>`
//! or `rm_ip_pool/<pool>`), prefixed by a 7-byte header:
//! - bytes `0..4`: magic `b"NOSR"`
//! - bytes `4..6`: big-endian format version `1u16`
//! - byte `6`: pool kind tag (`1` = ID pool, `2` = IP pool)
//! - bytes `7..`: deterministic length-prefixed big-endian records sorted by `BTreeMap` key.

use std::collections::BTreeMap;

use super::id_pool::{IdAllocation, IdPoolPersisted};
use super::ip_pool::{CidrPrefix, IpAllocation, IpPoolPersisted};
use super::{AllocationStatus, PoolKind, ResourceManagerError, validate_allocation_key};

/// Magic bytes at the start of every resource manager annex.
pub const RM_ANNEX_MAGIC: &[u8; 4] = b"NOSR";

/// Current wire version of `NOSR` resource manager annexes.
pub const RM_ANNEX_VERSION: u16 = 1;

/// Prefix of `nos-store` annex keys storing `id-allocator` pool states.
pub const RM_ID_POOL_ANNEX_PREFIX: &str = "rm_id_pool/";

/// Prefix of `nos-store` annex keys storing `ipaddress-allocator` pool states.
pub const RM_IP_POOL_ANNEX_PREFIX: &str = "rm_ip_pool/";

/// Maximum accepted size in bytes for a single resource pool annex (64 MiB).
pub const MAX_RM_ANNEX_BYTES: usize = 64 * 1024 * 1024;

const HEADER_LEN: usize = 7;
const TAG_ID_POOL: u8 = 1;
const TAG_IP_POOL: u8 = 2;

/// Builds the canonical `nos-store` annex key for `id-allocator` pool `pool`.
pub fn id_pool_annex_key(pool: &str) -> String {
    format!("{RM_ID_POOL_ANNEX_PREFIX}{pool}")
}

/// Builds the canonical `nos-store` annex key for `ipaddress-allocator` pool `pool`.
pub fn ip_pool_annex_key(pool: &str) -> String {
    format!("{RM_IP_POOL_ANNEX_PREFIX}{pool}")
}

/// Parses a resource pool annex key back into `(PoolKind, pool_name)` when it matches either
/// [`RM_ID_POOL_ANNEX_PREFIX`] or [`RM_IP_POOL_ANNEX_PREFIX`].
pub fn parse_pool_annex_key(key: &str) -> Option<(PoolKind, &str)> {
    if let Some(name) = key.strip_prefix(RM_ID_POOL_ANNEX_PREFIX)
        && !name.is_empty()
    {
        return Some((PoolKind::Id, name));
    }
    if let Some(name) = key.strip_prefix(RM_IP_POOL_ANNEX_PREFIX)
        && !name.is_empty()
    {
        return Some((PoolKind::Ip, name));
    }
    None
}

fn write_header(out: &mut Vec<u8>, tag: u8) {
    out.extend_from_slice(RM_ANNEX_MAGIC);
    out.extend_from_slice(&RM_ANNEX_VERSION.to_be_bytes());
    out.push(tag);
}

fn write_str(out: &mut Vec<u8>, key_hint: &str, text: &str) -> Result<(), ResourceManagerError> {
    let len = u32::try_from(text.len()).map_err(|_| ResourceManagerError::CorruptedAnnex {
        key: key_hint.to_owned(),
        reason: "string exceeds u32 length".to_owned(),
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn write_opt_str(
    out: &mut Vec<u8>,
    key_hint: &str,
    opt: Option<&str>,
) -> Result<(), ResourceManagerError> {
    match opt {
        None => {
            out.push(0);
            Ok(())
        }
        Some(text) => {
            out.push(1);
            write_str(out, key_hint, text)
        }
    }
}

fn encode_status(status: AllocationStatus) -> u8 {
    match status {
        AllocationStatus::Active => 0,
        AllocationStatus::Draining => 1,
    }
}

struct Reader<'a> {
    key: &'a str,
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(key: &'a str, buf: &'a [u8]) -> Self {
        Self { key, buf, pos: 0 }
    }

    fn err(&self, reason: impl Into<String>) -> ResourceManagerError {
        ResourceManagerError::CorruptedAnnex {
            key: self.key.to_owned(),
            reason: reason.into(),
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ResourceManagerError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| self.err("length overflow"))?;
        if end > self.buf.len() {
            return Err(self.err("unexpected end of NOSR payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, ResourceManagerError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, ResourceManagerError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, ResourceManagerError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_str(&mut self) -> Result<String, ResourceManagerError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| self.err("invalid string len"))?;
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| self.err("invalid UTF-8 string"))
    }

    fn read_opt_str(&mut self) -> Result<Option<String>, ResourceManagerError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => self.read_str().map(Some),
            other => Err(self.err(format!("invalid optional string tag {other}"))),
        }
    }

    fn read_status(&mut self) -> Result<AllocationStatus, ResourceManagerError> {
        match self.read_u8()? {
            0 => Ok(AllocationStatus::Active),
            1 => Ok(AllocationStatus::Draining),
            other => Err(self.err(format!("invalid allocation status tag {other}"))),
        }
    }

    fn finish(&self) -> Result<(), ResourceManagerError> {
        if self.pos != self.buf.len() {
            return Err(self.err("trailing bytes after NOSR payload"));
        }
        Ok(())
    }
}

fn verify_header<'a>(
    expected_tag: u8,
    key: &'a str,
    bytes: &'a [u8],
) -> Result<Reader<'a>, ResourceManagerError> {
    if bytes.len() > MAX_RM_ANNEX_BYTES {
        return Err(ResourceManagerError::CorruptedAnnex {
            key: key.to_owned(),
            reason: format!(
                "annex size {} exceeds limit {MAX_RM_ANNEX_BYTES}",
                bytes.len()
            ),
        });
    }
    if bytes.len() < HEADER_LEN {
        return Err(ResourceManagerError::CorruptedAnnex {
            key: key.to_owned(),
            reason: format!(
                "truncated header ({} bytes, expected >= {HEADER_LEN})",
                bytes.len()
            ),
        });
    }
    if &bytes[..4] != RM_ANNEX_MAGIC {
        return Err(ResourceManagerError::CorruptedAnnex {
            key: key.to_owned(),
            reason: "invalid magic (expected NOSR)".to_owned(),
        });
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != RM_ANNEX_VERSION {
        return Err(ResourceManagerError::CorruptedAnnex {
            key: key.to_owned(),
            reason: format!("unsupported NOSR version {version} (expected {RM_ANNEX_VERSION})"),
        });
    }
    let tag = bytes[6];
    if tag != expected_tag {
        return Err(ResourceManagerError::CorruptedAnnex {
            key: key.to_owned(),
            reason: format!("unexpected pool kind tag {tag} (expected {expected_tag})"),
        });
    }
    Ok(Reader::new(key, &bytes[HEADER_LEN..]))
}

fn check_size_limit(key_hint: &str, bytes: &[u8]) -> Result<(), ResourceManagerError> {
    if bytes.len() > MAX_RM_ANNEX_BYTES {
        return Err(ResourceManagerError::CorruptedAnnex {
            key: key_hint.to_owned(),
            reason: format!(
                "annex size {} exceeds limit {MAX_RM_ANNEX_BYTES}",
                bytes.len()
            ),
        });
    }
    Ok(())
}

/// Encodes an [`IdPoolPersisted`] snapshot into deterministic `NOSR` bytes.
pub fn encode_id_pool_state(
    pool: &str,
    state: &IdPoolPersisted,
) -> Result<Vec<u8>, ResourceManagerError> {
    let key_hint = id_pool_annex_key(pool);
    let count = u32::try_from(state.allocations.len()).map_err(|_| {
        ResourceManagerError::CorruptedAnnex {
            key: key_hint.clone(),
            reason: "allocation count exceeds u32::MAX".to_owned(),
        }
    })?;
    let mut out = Vec::with_capacity(HEADER_LEN + 16 + state.allocations.len() * 32);
    write_header(&mut out, TAG_ID_POOL);
    match state.next_cursor {
        None => out.push(0),
        Some(cursor) => {
            out.push(1);
            out.extend_from_slice(&cursor.to_be_bytes());
        }
    }
    out.extend_from_slice(&count.to_be_bytes());
    for (alloc_key, alloc) in &state.allocations {
        write_str(&mut out, &key_hint, alloc_key)?;
        out.extend_from_slice(&alloc.value.to_be_bytes());
        write_opt_str(&mut out, &key_hint, alloc.owner.as_deref())?;
        out.push(encode_status(alloc.status));
    }
    check_size_limit(&key_hint, &out)?;
    Ok(out)
}

/// Decodes an [`IdPoolPersisted`] snapshot from `NOSR` annex bytes.
pub fn decode_id_pool_state(
    key: &str,
    bytes: &[u8],
) -> Result<IdPoolPersisted, ResourceManagerError> {
    let mut reader = verify_header(TAG_ID_POOL, key, bytes)?;
    let next_cursor = match reader.read_u8()? {
        0 => None,
        1 => Some(reader.read_u64()?),
        other => return Err(reader.err(format!("invalid cursor presence tag {other}"))),
    };
    let count = reader.read_u32()?;
    let mut allocations = BTreeMap::new();
    let mut prev_key: Option<String> = None;
    for _ in 0..count {
        let alloc_key = reader.read_str()?;
        validate_allocation_key(&alloc_key).map_err(|e| reader.err(e.to_string()))?;
        if let Some(prev) = &prev_key
            && alloc_key <= *prev
        {
            return Err(reader.err("non-canonical or duplicate allocation key order"));
        }
        let value = reader.read_u64()?;
        let owner = reader.read_opt_str()?;
        let status = reader.read_status()?;
        prev_key = Some(alloc_key.clone());
        allocations.insert(
            alloc_key,
            IdAllocation {
                value,
                owner,
                status,
            },
        );
    }
    reader.finish()?;
    Ok(IdPoolPersisted {
        next_cursor,
        allocations,
    })
}

/// Encodes an [`IpPoolPersisted`] snapshot into deterministic `NOSR` bytes.
pub fn encode_ip_pool_state(
    pool: &str,
    state: &IpPoolPersisted,
) -> Result<Vec<u8>, ResourceManagerError> {
    let key_hint = ip_pool_annex_key(pool);
    let count = u32::try_from(state.allocations.len()).map_err(|_| {
        ResourceManagerError::CorruptedAnnex {
            key: key_hint.clone(),
            reason: "allocation count exceeds u32::MAX".to_owned(),
        }
    })?;
    let mut out = Vec::with_capacity(HEADER_LEN + 8 + state.allocations.len() * 40);
    write_header(&mut out, TAG_IP_POOL);
    out.extend_from_slice(&count.to_be_bytes());
    for (alloc_key, alloc) in &state.allocations {
        write_str(&mut out, &key_hint, alloc_key)?;
        write_str(&mut out, &key_hint, &alloc.prefix.to_string())?;
        write_opt_str(&mut out, &key_hint, alloc.owner.as_deref())?;
        out.push(encode_status(alloc.status));
    }
    check_size_limit(&key_hint, &out)?;
    Ok(out)
}

/// Decodes an [`IpPoolPersisted`] snapshot from `NOSR` annex bytes.
pub fn decode_ip_pool_state(
    key: &str,
    bytes: &[u8],
) -> Result<IpPoolPersisted, ResourceManagerError> {
    let mut reader = verify_header(TAG_IP_POOL, key, bytes)?;
    let count = reader.read_u32()?;
    let mut allocations = BTreeMap::new();
    let mut prev_key: Option<String> = None;
    for _ in 0..count {
        let alloc_key = reader.read_str()?;
        validate_allocation_key(&alloc_key).map_err(|e| reader.err(e.to_string()))?;
        if let Some(prev) = &prev_key
            && alloc_key <= *prev
        {
            return Err(reader.err("non-canonical or duplicate allocation key order"));
        }
        let cidr_str = reader.read_str()?;
        let prefix = CidrPrefix::parse(&cidr_str)
            .map_err(|reason| reader.err(format!("invalid CIDR '{cidr_str}': {reason}")))?;
        let owner = reader.read_opt_str()?;
        let status = reader.read_status()?;
        prev_key = Some(alloc_key.clone());
        allocations.insert(
            alloc_key,
            IpAllocation {
                prefix,
                owner,
                status,
            },
        );
    }
    reader.finish()?;
    Ok(IpPoolPersisted { allocations })
}
