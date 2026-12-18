//! Bounded in-memory AAA verification cache indexed by `SHA-256(boot_key || ...)` with zero
//! secret or bearer token stored in RAM.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::aaa::{AaaError, random_bytes_32};
use crate::tls::{Identity, Listener, Method};

/// Cached authentication projection (holds user name, authentication method, and external NACM
/// groups — never a password, JWT, or shared secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedAuthEntry {
    /// Validated user name.
    pub username: String,
    /// Authentication method that originally verified the credential.
    pub method: Method,
    /// Normalized external NACM groups attached to the identity.
    pub external_groups: Vec<String>,
    /// OAuth 2.0 scopes granted by the verified Bearer token (empty for other methods).
    pub scopes: Vec<String>,
    /// Effective deadline `min(inserted_at + ttl, token_exp)`.
    pub expires_at: SystemTime,
}

impl CachedAuthEntry {
    /// Materializes a fresh [`Identity`] for the current northbound request `(address, listener)`.
    pub fn to_identity(&self, address: IpAddr, listener: Listener) -> Identity {
        Identity::new_value(&self.username, self.method, address, listener)
            .with_external_groups(self.external_groups.clone())
            .with_scopes(self.scopes.clone())
    }
}

#[derive(Default)]
struct CacheInner {
    entries: HashMap<[u8; 32], CachedAuthEntry>,
    order: VecDeque<[u8; 32]>,
}

/// Bounded FIFO authentication cache keyed by `SHA-256(boot_key || domain || subject || credential)`.
///
/// The random 256-bit `boot_key` is generated once per server boot via `aws-lc-rs` CSPRNG and
/// wiped on drop, preventing offline dictionary attacks even on a full process memory dump.
pub struct AaaCache {
    boot_key: Zeroizing<[u8; 32]>,
    ttl: Duration,
    max_entries: usize,
    inner: Mutex<CacheInner>,
}

impl std::fmt::Debug for AaaCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self.inner.lock().map(|g| g.entries.len()).unwrap_or(0);
        f.debug_struct("AaaCache")
            .field("ttl", &self.ttl)
            .field("max_entries", &self.max_entries)
            .field("entries", &len)
            .finish()
    }
}

impl AaaCache {
    /// Creates a new cache with a fresh CSPRNG `boot_key`.
    pub fn try_new(ttl: Duration, max_entries: usize) -> Result<Self, AaaError> {
        let boot_key = random_bytes_32()?;
        Ok(Self::with_boot_key(boot_key, ttl, max_entries))
    }

    /// Creates a cache with a caller-supplied 32-byte `boot_key` (used for deterministic tests).
    pub fn with_boot_key(boot_key: [u8; 32], ttl: Duration, max_entries: usize) -> Self {
        Self {
            boot_key: Zeroizing::new(boot_key),
            ttl,
            max_entries,
            inner: Mutex::new(CacheInner::default()),
        }
    }

    /// Configured default TTL for cached decisions.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Configured maximum number of entries retained simultaneously.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Current number of entries in the cache table.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Computes the length-prefixed salted digest `SHA-256(boot_key || domain || subject || secret)`.
    pub fn derive_key(&self, domain: &str, subject: &str, credential: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.boot_key.as_slice());
        update_len_prefixed(&mut hasher, domain.as_bytes());
        update_len_prefixed(&mut hasher, subject.as_bytes());
        update_len_prefixed(&mut hasher, credential);
        hasher.finalize().into()
    }

    /// Looks up a previously verified credential at instant `now`.
    ///
    /// Expired entries (`now >= expires_at`) are evicted immediately and return `None`.
    pub fn lookup(
        &self,
        domain: &str,
        subject: &str,
        credential: &[u8],
        now: SystemTime,
    ) -> Option<CachedAuthEntry> {
        if self.ttl.is_zero() || self.max_entries == 0 {
            return None;
        }
        let key = self.derive_key(domain, subject, credential);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.entries.get(&key) {
            Some(entry) if now < entry.expires_at => Some(entry.clone()),
            Some(_) => {
                guard.entries.remove(&key);
                guard.order.retain(|k| k != &key);
                None
            }
            None => None,
        }
    }

    /// Stores a verified identity capped by `min(now + ttl, credential_expires_at)`.
    ///
    /// If the effective expiration is already at or before `now`, nothing is stored.
    pub fn store(
        &self,
        domain: &str,
        subject: &str,
        credential: &[u8],
        identity: &Identity,
        credential_expires_at: Option<SystemTime>,
        now: SystemTime,
    ) {
        if self.ttl.is_zero() || self.max_entries == 0 {
            return;
        }
        let Some(ttl_deadline) = now.checked_add(self.ttl) else {
            return;
        };
        let expires_at = match credential_expires_at {
            Some(hard_cap) => ttl_deadline.min(hard_cap),
            None => ttl_deadline,
        };
        let key = self.derive_key(domain, subject, credential);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now >= expires_at {
            guard.entries.remove(&key);
            guard.order.retain(|k| k != &key);
            return;
        }
        if guard.entries.contains_key(&key) {
            guard.order.retain(|k| k != &key);
        } else if guard.entries.len() >= self.max_entries {
            purge_expired(&mut guard, now);
            while guard.entries.len() >= self.max_entries {
                let Some(oldest) = guard.order.pop_front() else {
                    guard.entries.clear();
                    break;
                };
                guard.entries.remove(&oldest);
            }
        }
        guard.order.push_back(key);
        guard.entries.insert(
            key,
            CachedAuthEntry {
                username: identity.name.clone(),
                method: identity.method,
                external_groups: identity.external_groups().to_vec(),
                scopes: identity.scopes().to_vec(),
                expires_at,
            },
        );
    }

    /// Clears every cached entry immediately.
    pub fn clear(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.clear();
        guard.order.clear();
    }
}

fn update_len_prefixed(hasher: &mut Sha256, slice: &[u8]) {
    let len = (slice.len() as u64).to_be_bytes();
    hasher.update(len);
    hasher.update(slice);
}

fn purge_expired(inner: &mut CacheInner, now: SystemTime) {
    inner.entries.retain(|_, entry| now < entry.expires_at);
    inner.order.retain(|k| inner.entries.contains_key(k));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn ts(sec: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(sec)
    }

    #[test]
    fn cache_caps_expiry_by_min_ttl_and_jwt_exp_and_evicts_fifo() {
        let cache = AaaCache::with_boot_key([0x42; 32], Duration::from_secs(60), 2);
        let ip = IpAddr::from([192, 0, 2, 10]);
        let id1 = Identity::new_value("alice", Method::Bearer, ip, Listener::Restconf)
            .with_external_groups(vec!["noc-n1".to_owned()]);
        let id2 = Identity::new_value("bob", Method::Password, ip, Listener::Cli)
            .with_external_groups(vec!["ing-reseau".to_owned()]);
        let id3 = Identity::new_value("carol", Method::Password, ip, Listener::Cli);

        // `jwt_exp` at t=110 (< t=100 + 60s TTL) must cap effective expiry to t=110.
        cache.store("oidc", "", b"jwt-1", &id1, Some(ts(110)), ts(100));
        assert!(cache.lookup("oidc", "", b"jwt-1", ts(109)).is_some());
        assert!(cache.lookup("oidc", "", b"jwt-1", ts(110)).is_none());

        // Domain separation prevents `"ab" + "c"` from colliding with `"a" + "bc"`.
        assert_ne!(
            cache.derive_key("tacacs", "ab", b"c"),
            cache.derive_key("tacacs", "a", b"bc")
        );

        // FIFO capacity bound (`max_entries = 2`).
        cache.store("tacacs", "alice", b"pw1", &id1, None, ts(200));
        cache.store("tacacs", "bob", b"pw2", &id2, None, ts(201));
        assert_eq!(cache.len(), 2);
        cache.store("tacacs", "carol", b"pw3", &id3, None, ts(202));
        assert_eq!(cache.len(), 2);
        assert!(cache.lookup("tacacs", "alice", b"pw1", ts(203)).is_none());
        let bob = cache
            .lookup("tacacs", "bob", b"pw2", ts(203))
            .expect("bob retained");
        assert_eq!(bob.username, "bob");
        assert_eq!(bob.external_groups, vec!["ing-reseau".to_owned()]);
        assert!(!format!("{cache:?}").contains("pw2"));
    }
}
