//! Local server users (contract of WP402, J4): creation, deletion, password change,
//! verification, SSH public keys, list. Fingerprints `argon2id` (`NSO-OPS-AAA-01` to `-03`,
//! `BRIEF-SEC-5`: no plaintext password, anywhere).
//!
//! # Rules
//!
//! - Name: 1 to 64 characters among `[A-Za-z0-9._-]`, without `-` at the start (representable in XML,
//!   `RFC6242-3-MUST-1`): [`validate_name`].
//! - Password: non-empty, at most 1 024 bytes: [`validate_password`]. A password that is
//!   too long is refused **before any hashing** (otherwise it is a way to
//!   slow the server down). Never written to a log, an error or a `Debug`.
//! - Fingerprint: `argon2id` with a random 16-byte salt per user, 32-byte output, **fixed** parameters:
//!   [`ARGON2_MEMORY_KIO`] (19 456 KiB), [`ARGON2_ITERATIONS`] (2),
//!   [`ARGON2_PARALLELISM`] (1), minimum values recommended by OWASP. They are written into the fingerprint
//!   (PHC format), so older fingerprints remain verifiable.
//! - An **unknown** name costs the same computation as a wrong password: verification is done
//!   against a dummy fingerprint with the same parameters ([`UserBase::verify_fingerprint`] with `None`).
//!   [`verification_count_argon2`] proves it.
//! - **No lock is held during `argon2`**: the authenticator copies the fingerprint under the read lock
//!   ([`UserBase::fingerprint`]), releases the lock, then computes (in
//!   `spawn_blocking`, at most `computations_argon2_concurrent` at a time).
//! - Secret comparisons in constant time: [`equality_constant_time`].
//!
//! # File, reload, lock (choices for WP425)
//!
//! The database lives in a file in the data folder, rights `0600`, written by atomic
//! replacement (temporary file then `rename`). **Reload**: before each verification, at
//! most once per second, the authenticator compares the file's modification date and
//! size; if they changed (for example because the `nos-server user ...` command of another process
//! wrote to it), it reloads ([`UserBase::reload_if_modified`]) and clears the cache. **File lock**: every write
//! takes an exclusive lock (`std::fs::File::lock`) on an adjacent file `<path>.lock`, rereads the file under
//! the lock, applies the change, writes, and releases: two processes therefore do
//! not lose their changes. WP425 follows these two rules.
//!
//! Body: WP425.
//!
//! ```
//! use nos_north::users::{validate_password, validate_name};
//!
//! assert!(validate_name("alice.admin").is_ok());
//! assert!(validate_name("-alice").is_err());
//! assert!(validate_password("").is_err());
//! ```

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::errors::NorthError;
use crate::tls::{Authenticator, CertificateNameRule, Identity, Listener, Method};

/// Maximum number of characters in a user name.
pub const NAME_MAX: usize = 64;

/// Maximum number of SSH public keys per user account.
pub const PUBLIC_KEYS_MAX: usize = 256;

/// Maximum number of bytes in a password.
pub const PASSWORD_MAX: usize = 1_024;

/// `argon2id` memory, in kibibytes (19 MiB).
pub const ARGON2_MEMORY_KIO: u32 = 19_456;

/// Number of `argon2id` passes.
pub const ARGON2_ITERATIONS: u32 = 2;

/// Parallelism of `argon2id`.
pub const ARGON2_PARALLELISM: u32 = 1;

/// Maximum number of entries in the cache of verified passwords.
pub const CACHE_MAX_ENTRIES: usize = 1_024;

/// Verifies a user name. Function written.
///
/// # Errors
///
/// [`NorthError::InvalidUserName`]: empty, more than 64 characters, character outside
/// `[A-Za-z0-9._-]`, or `-` at the start.
///
/// ```
/// use nos_north::users::validate_name;
///
/// assert!(validate_name("a b").is_err());
/// assert!(validate_name("a_b-c").is_ok());
/// ```
pub fn validate_name(name: &str) -> Result<(), NorthError> {
    let denial = |reason: &str| {
        Err(NorthError::InvalidUserName {
            reason: reason.to_owned(),
        })
    };
    if name.is_empty() {
        return denial("empty name");
    }
    if name.chars().count() > NAME_MAX {
        return denial("name longer than 64 characters");
    }
    if name.starts_with('-') {
        return denial("name starting with a dash");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
    {
        return denial(
            "allowed characters: letters, digits, dot, underscore, dash, at-sign, colon",
        );
    }
    Ok(())
}

/// Verifies a password **before** hashing it. Function written. The message does not repeat
/// the password.
///
/// # Errors
///
/// [`NorthError::InvalidUserName`]: empty, or more than 1 024 bytes.
///
/// ```
/// use nos_north::users::validate_password;
///
/// assert!(validate_password("x").is_ok());
/// assert!(validate_password(&"x".repeat(1025)).is_err());
/// ```
pub fn validate_password(password: &str) -> Result<(), NorthError> {
    if password.is_empty() {
        return Err(NorthError::InvalidUserName {
            reason: "empty password".to_owned(),
        });
    }
    if password.len() > PASSWORD_MAX {
        return Err(NorthError::InvalidUserName {
            reason: "password longer than 1,024 bytes".to_owned(),
        });
    }
    Ok(())
}

/// Compares two byte sequences in constant time with respect to their content: the time depends
/// only on the greater length, never on the position of the first difference. Different lengths
/// give `false`. To be used for any secret or fingerprint comparison. Function
/// written.
///
/// ```
/// use nos_north::users::equality_constant_time;
///
/// assert!(equality_constant_time(b"abc", b"abc"));
/// assert!(!equality_constant_time(b"abc", b"abd"));
/// assert!(!equality_constant_time(b"abc", b"abcd"));
/// ```
pub fn equality_constant_time(a: &[u8], b: &[u8]) -> bool {
    let length = a.len().max(b.len());
    let mut difference = u8::from(a.len() != b.len());
    for i in 0..length {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        difference |= x ^ y;
    }
    difference == 0
}

/// Number of `argon2id` computations done since process start.
pub fn verification_count_argon2() -> u64 {
    ARGON2_COUNTER.load(Ordering::Relaxed)
}

static ARGON2_COUNTER: AtomicU64 = AtomicU64::new(0);
static FAKE_FINGERPRINT: OnceLock<Option<String>> = OnceLock::new();
static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, PartialEq, Eq)]
struct User {
    fingerprint: String,
    keys: Vec<String>,
}

/// The server's user database.
///
/// The `Debug` writes the number of users, never a fingerprint.
pub struct UserBase {
    users: BTreeMap<String, User>,
    path: Option<PathBuf>,
    modification: Option<SystemTime>,
    size: Option<u64>,
}

impl UserBase {
    /// Builds an empty database in memory.
    pub fn empty() -> UserBase {
        UserBase {
            users: BTreeMap::new(),
            path: None,
            modification: None,
            size: None,
        }
    }

    /// Opens the JSON database dedicated to users. An absent file represents an empty database.
    pub fn open(path: &Path) -> Result<UserBase, NorthError> {
        let mut base = UserBase {
            users: BTreeMap::new(),
            path: Some(path.to_path_buf()),
            modification: None,
            size: None,
        };
        if path.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(path)
                    .map(|metadata| metadata.permissions().mode())
                    .unwrap_or(0);
                if mode & 0o022 != 0 {
                    return Err(io_reason(
                        path,
                        "user database writable by the group or others",
                    ));
                }
                if mode & 0o044 != 0 {
                    tracing::warn!(path = %path.display(), "user database readable by the group or others");
                }
            }
            base.do_load()?;
        }
        Ok(base)
    }

    fn do_load(&mut self) -> Result<(), NorthError> {
        let path = match &self.path {
            Some(p) => p.clone(),
            None => return Ok(()),
        };
        let meta = fs::metadata(&path).map_err(|e| io_error(&path, e))?;
        if meta.len() > USERS_BYTES_MAX as u64 {
            return Err(io_reason(&path, "user database larger than 4 MiB"));
        }
        let file = File::open(&path).map_err(|e| io_error(&path, e))?;
        let mut bytes = Vec::new();
        file.take(USERS_BYTES_MAX as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io_error(&path, e))?;
        self.users = parse_users_bytes(&bytes, &path)?;
        self.modification = meta.modified().ok();
        self.size = Some(meta.len());
        Ok(())
    }

    /// Encodes the user database (Argon2id PHC hashes and SSH public keys) as replicated JSON bytes.
    pub fn to_replicated_bytes(&self) -> Result<Vec<u8>, NorthError> {
        let path = self
            .path
            .as_deref()
            .unwrap_or_else(|| Path::new("<replicated-users>"));
        encode_users_bytes(&self.users, path)
    }

    /// Replaces the user database from replicated JSON bytes, persisting atomically when file-backed.
    pub fn replace_from_bytes(&mut self, bytes: &[u8]) -> Result<bool, NorthError> {
        let label = self
            .path
            .clone()
            .unwrap_or_else(|| PathBuf::from("<replicated-users>"));
        let parsed = parse_users_bytes(bytes, &label)?;
        if self.users == parsed {
            return Ok(false);
        }
        let previous = std::mem::replace(&mut self.users, parsed);
        if let Some(path) = self.path.clone() {
            let outcome = lock_path_file(&path).and_then(|_lock| self.write());
            if let Err(error) = outcome {
                self.users = previous;
                return Err(error);
            }
        }
        Ok(true)
    }

    /// Reloads the file if its date or size changed since the last read.
    pub fn reload_if_modified(&mut self) -> Result<bool, NorthError> {
        let Some(path) = self.path.as_ref() else {
            return Ok(false);
        };
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let change = !self.users.is_empty();
                self.users.clear();
                self.modification = None;
                self.size = None;
                return Ok(change);
            }
            Err(e) => return Err(io_error(path, e)),
        };
        let modified = meta.modified().ok() != self.modification || Some(meta.len()) != self.size;
        if modified {
            self.do_load()?;
        }
        Ok(modified)
    }

    fn modify<F>(&mut self, action: F) -> Result<(), NorthError>
    where
        F: FnOnce(&mut BTreeMap<String, User>) -> Result<(), NorthError>,
    {
        if let Some(path) = self.path.clone() {
            let _lock_file = lock_path_file(&path)?;
            let mut current = UserBase::open(&path)?;
            action(&mut current.users)?;
            current.write()?;
            self.users = current.users;
            self.modification = current.modification;
            self.size = current.size;
            Ok(())
        } else {
            action(&mut self.users)
        }
    }

    fn write(&mut self) -> Result<(), NorthError> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let bytes = encode_users_bytes(&self.users, path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        clean_expired_temporary(parent);
        let temporary = parent.join(temporary_name()?);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let outcome = (|| {
            let mut f = options
                .open(&temporary)
                .map_err(|e| io_error(&temporary, e))?;
            f.write_all(&bytes).map_err(|e| io_error(&temporary, e))?;
            f.sync_all().map_err(|e| io_error(&temporary, e))?;
            fs::rename(&temporary, path).map_err(|e| io_error(path, e))?;
            File::open(parent)
                .and_then(|folder| folder.sync_all())
                .map_err(|e| io_error(parent, e))?;
            let meta = fs::metadata(path).map_err(|e| io_error(path, e))?;
            self.modification = meta.modified().ok();
            self.size = Some(meta.len());
            Ok(())
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        outcome
    }

    /// Creates a user with a `argon2id` fingerprint.
    pub fn create(&mut self, name: &str, password: &str) -> Result<(), NorthError> {
        validate_name(name)?;
        validate_password(password)?;
        let fingerprint = compute_hash(password)?;
        self.modify(|us| {
            if us.contains_key(name) {
                return Err(NorthError::ExistingUser {
                    name: name.to_owned(),
                });
            }
            us.insert(
                name.to_owned(),
                User {
                    fingerprint,
                    keys: Vec::new(),
                },
            );
            Ok(())
        })
    }

    /// Deletes a user and its public keys.
    pub fn delete(&mut self, name: &str) -> Result<(), NorthError> {
        self.modify(|us| {
            if us.remove(name).is_some() {
                Ok(())
            } else {
                Err(NorthError::UnknownUser {
                    name: name.to_owned(),
                })
            }
        })
    }

    /// Changes a user's password.
    pub fn change_password(&mut self, name: &str, password: &str) -> Result<(), NorthError> {
        validate_password(password)?;
        let fingerprint = compute_hash(password)?;
        self.modify(|us| {
            let u = us.get_mut(name).ok_or_else(|| NorthError::UnknownUser {
                name: name.to_owned(),
            })?;
            u.fingerprint = fingerprint;
            Ok(())
        })
    }

    /// Copies the PHC fingerprint, or `None` if the name is unknown.
    pub fn fingerprint(&self, name: &str) -> Option<String> {
        self.users.get(name).map(|u| u.fingerprint.clone())
    }

    /// Verifies a `argon2id` fingerprint, with dummy cost for an unknown name.
    pub fn verify_fingerprint(fingerprint: Option<&str>, password: &str) -> bool {
        let fictitious =
            FAKE_FINGERPRINT.get_or_init(|| compute_hash("dummy-value-for-constant-cost").ok());
        let Some(fictitious) = fictitious.as_deref() else {
            return false;
        };
        Self::verify_fingerprint_with_dummy(fingerprint, password, fictitious)
    }

    fn verify_fingerprint_with_dummy(
        fingerprint: Option<&str>,
        password: &str,
        fictitious: &str,
    ) -> bool {
        if validate_password(password).is_err() {
            return false;
        }
        ARGON2_COUNTER.fetch_add(1, Ordering::Relaxed);
        let unknown_entry = fingerprint.is_none();
        let text = fingerprint.unwrap_or(fictitious);
        let Ok(phc) = argon2::PasswordHash::new(text) else {
            return false;
        };
        use argon2::PasswordVerifier;
        let outcome = argon2::Argon2::default()
            .verify_password(password.as_bytes(), &phc)
            .is_ok();
        outcome && !unknown_entry
    }

    /// Adds a valid SSH public key to the account.
    pub fn add_public_key(&mut self, name: &str, openssh_key: &str) -> Result<(), NorthError> {
        let canonical_form = canonize_key(openssh_key).map_err(|_| NorthError::Usage {
            message: "invalid SSH public key".to_owned(),
        })?;
        self.modify(|us| {
            let u = us.get_mut(name).ok_or_else(|| NorthError::UnknownUser {
                name: name.to_owned(),
            })?;
            if !u.keys.iter().any(|c| equal_key(c, &canonical_form)) {
                if u.keys.len() >= PUBLIC_KEYS_MAX {
                    return Err(NorthError::Usage {
                        message: "maximum of 256 SSH public keys per user reached".to_owned(),
                    });
                }
                u.keys.push(canonical_form);
            }
            Ok(())
        })
    }

    /// Removes a key matching its OpenSSH SHA-256 fingerprint.
    pub fn delete_public_key(&mut self, name: &str, fingerprint: &str) -> Result<(), NorthError> {
        self.modify(|us| {
            let u = us.get_mut(name).ok_or_else(|| NorthError::UnknownUser {
                name: name.to_owned(),
            })?;
            let prior = u.keys.len();
            u.keys
                .retain(|c| fingerprint_key(c).as_deref() != Some(fingerprint));
            if prior == u.keys.len() {
                return Err(NorthError::Usage {
                    message: "public key fingerprint missing".to_owned(),
                });
            }
            Ok(())
        })
    }

    /// Lists the SHA-256 fingerprints of public keys, sorted.
    pub fn public_keys(&self, name: &str) -> Result<Vec<String>, NorthError> {
        let u = self
            .users
            .get(name)
            .ok_or_else(|| NorthError::UnknownUser {
                name: name.to_owned(),
            })?;
        let mut v: Vec<String> = u.keys.iter().filter_map(|c| fingerprint_key(c)).collect();
        v.sort();
        Ok(v)
    }

    /// Says whether a presented public key is known to the account.
    pub fn known_public_key(&self, name: &str, openssh_key: &str) -> bool {
        let Some(u) = self.users.get(name) else {
            return false;
        };
        u.keys.iter().any(|c| equal_key(c, openssh_key))
    }

    /// Lists user names, sorted.
    pub fn list_entries(&self) -> Vec<String> {
        self.users.keys().cloned().collect()
    }
}

impl std::fmt::Debug for UserBase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseUtilisateurs")
            .field("users", &self.users.len())
            .finish()
    }
}

const USERS_BYTES_MAX: usize = 4 * 1024 * 1024;

fn encode_users_bytes(users: &BTreeMap<String, User>, path: &Path) -> Result<Vec<u8>, NorthError> {
    let lines: Vec<serde_json::Value> = users
        .iter()
        .map(|(name, u)| serde_json::json!({"nom":name,"empreinte":u.fingerprint,"cles":u.keys}))
        .collect();
    serde_json::to_vec(&serde_json::json!({"version":1,"utilisateurs":lines}))
        .map_err(|_| io_reason(path, "cannot encode the user database"))
}

fn parse_users_bytes(bytes: &[u8], path: &Path) -> Result<BTreeMap<String, User>, NorthError> {
    if bytes.len() > USERS_BYTES_MAX {
        return Err(io_reason(path, "user database larger than 4 MiB"));
    }
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| io_reason(path, "users base unreadable or corrupted"))?;
    let object_value = value
        .as_object()
        .ok_or_else(|| io_reason(path, "users base corrupted"))?;
    if object_value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        return Err(io_reason(path, "unknown users base version"));
    }
    let lines = object_value
        .get("utilisateurs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| io_reason(path, "corrupted user list"))?;
    let mut users = BTreeMap::new();
    for line in lines {
        let name = line
            .get("nom")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| io_reason(path, "user name missing"))?;
        validate_name(name).map_err(|_| io_reason(path, "invalid user name in the database"))?;
        let fingerprint = line
            .get("empreinte")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| io_reason(path, "fingerprint missing from the database"))?;
        verify_phc_load(fingerprint)
            .map_err(|_| io_reason(path, "corrupted fingerprint in the database"))?;
        let json_keys = line
            .get("cles")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| io_reason(path, "corrupted keys in the database"))?;
        if json_keys.len() > PUBLIC_KEYS_MAX {
            return Err(io_reason(path, "too many keys in the database"));
        }
        let mut keys = Vec::new();
        for key in json_keys {
            let text = key
                .as_str()
                .ok_or_else(|| io_reason(path, "corrupted key in the database"))?;
            parse_key(text).map_err(|_| io_reason(path, "corrupted public key in the database"))?;
            keys.push(text.to_owned());
        }
        if users
            .insert(
                name.to_owned(),
                User {
                    fingerprint: fingerprint.to_owned(),
                    keys,
                },
            )
            .is_some()
        {
            return Err(io_reason(path, "duplicate user name in the database"));
        }
    }
    Ok(users)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}
fn verify_phc_load(text: &str) -> Result<(), ()> {
    let phc = argon2::PasswordHash::new(text).map_err(|_| ())?;
    if phc.algorithm.as_str() != "argon2id" {
        return Err(());
    }
    let memory = phc.params.get_decimal("m").ok_or(())?;
    let iterations = phc.params.get_decimal("t").ok_or(())?;
    let parallelism = phc.params.get_decimal("p").ok_or(())?;
    if !(8..=65_536).contains(&memory)
        || !(1..=10).contains(&iterations)
        || !(1..=8).contains(&parallelism)
    {
        return Err(());
    }
    Ok(())
}
fn lock_path_file(path: &Path) -> Result<File, NorthError> {
    let mut lock_name = path.as_os_str().to_os_string();
    lock_name.push(".verrou");
    let lock = PathBuf::from(lock_name);
    let lock_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lock)
        .map_err(|e| io_error(&lock, e))?;
    lock_file.lock().map_err(|e| io_error(&lock, e))?;
    Ok(lock_file)
}

fn clean_expired_temporary(parent: &Path) {
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".utilisateurs-")
                && name.to_string_lossy().ends_with(".tmp")
                && entry
                    .file_type()
                    .is_ok_and(|type_fichier| type_fichier.is_file())
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}
fn reread_instant_initial(now: Instant) -> Instant {
    now.checked_sub(Duration::from_secs(2)).unwrap_or(now)
}
fn temporary_name() -> Result<String, NorthError> {
    let mut random = [0u8; 8];
    fill_random(Path::new("/dev/urandom"), &mut random)?;
    let counter = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(format!(
        ".utilisateurs-{}-{counter}-{}.tmp",
        std::process::id(),
        u64::from_ne_bytes(random)
    ))
}
fn fill_random(path: &Path, output: &mut [u8]) -> Result<(), NorthError> {
    File::open(path)
        .and_then(|mut source| source.read_exact(output))
        .map_err(|e| io_error(path, e))
}
fn io_error(path: &Path, e: std::io::Error) -> NorthError {
    io_reason(path, &e.to_string())
}
fn io_reason(path: &Path, message: &str) -> NorthError {
    NorthError::Io {
        path: path.to_path_buf(),
        message: message.to_owned(),
    }
}
fn compute_hash(password: &str) -> Result<String, NorthError> {
    use argon2::password_hash::PasswordHasher;
    let params = argon2::Params::new(
        ARGON2_MEMORY_KIO,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(32),
    )
    .map_err(|_| NorthError::InvalidUserName {
        reason: "invalid argon2 parameters".to_owned(),
    })?;
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| NorthError::InvalidUserName {
            reason: "cannot hash the password".to_owned(),
        })
}
fn parse_key(line: &str) -> Result<russh::keys::PublicKey, ()> {
    let s = line.trim();
    let mut pieces = s.split_whitespace();
    let alg = pieces.next().ok_or(())?;
    let data = pieces.next().ok_or(())?;
    if pieces.next().is_some_and(|v| v.len() > 1024) {
        return Err(());
    }
    let key = russh::keys::PublicKey::from_openssh(&format!("{alg} {data}")).map_err(|_| ())?;
    let a = key.algorithm().to_string();
    if ![
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ]
    .contains(&a.as_str())
    {
        return Err(());
    }
    Ok(key)
}
fn canonize_key(line: &str) -> Result<String, ()> {
    let key = parse_key(line)?;
    key.to_openssh().map_err(|_| ())
}
fn fingerprint_key(line: &str) -> Option<String> {
    parse_key(line)
        .ok()
        .map(|k| k.fingerprint(russh::keys::HashAlg::Sha256).to_string())
}
fn equal_key(a: &str, b: &str) -> bool {
    let (Ok(ka), Ok(kb)) = (parse_key(a), parse_key(b)) else {
        return false;
    };
    let (Ok(ba), Ok(bb)) = (ka.to_bytes(), kb.to_bytes()) else {
        return false;
    };
    equality_constant_time(&ba, &bb)
}

/// The local authenticator uses the database and validates the configured certificate names.
type PasswordCacheEntries = (HashMap<[u8; 32], (Instant, [u8; 32])>, VecDeque<[u8; 32]>);
type PasswordCache = Mutex<PasswordCacheEntries>;

fn remove_cached_key(cache: &mut PasswordCacheEntries, key: &[u8; 32]) {
    cache.0.remove(key);
    cache.1.retain(|former| former != key);
}

fn insert_cached_key(cache: &mut PasswordCacheEntries, key: [u8; 32], value: [u8; 32]) {
    remove_cached_key(cache, &key);
    while cache.0.len() >= CACHE_MAX_ENTRIES {
        if let Some(former) = cache.1.pop_front() {
            cache.0.remove(&former);
        } else {
            cache.0.clear();
        }
    }
    cache.1.push_back(key);
    cache.0.insert(key, (Instant::now(), value));
}

/// External reload callback invoked by [`LocalAuthenticator`] to pull replicated user state.
pub type ExternalReloadHook = Arc<dyn Fn(&mut UserBase) -> Result<bool, NorthError> + Send + Sync>;

/// Local authenticator for passwords, SSH keys and client certificates.
pub struct LocalAuthenticator {
    base: Arc<RwLock<UserBase>>,
    rules: Vec<CertificateNameRule>,
    cache_duration: Duration,
    computations_concurrent: usize,
    cached_key: [u8; 32],
    fingerprint_fake: String,
    initialization_ok: bool,
    cache: PasswordCache,
    active_items: Mutex<usize>,
    waiters: Mutex<usize>,
    signal: Condvar,
    last_reread: Mutex<Instant>,
    external_reload: Option<ExternalReloadHook>,
}
impl LocalAuthenticator {
    /// Attaches a callback that synchronizes [`UserBase`] from a replicated store during reloads.
    pub fn with_external_reload(mut self, hook: ExternalReloadHook) -> Self {
        self.external_reload = Some(hook);
        self
    }

    /// Forces an immediate reload of the user database (disk and external hook) and clears the password cache on change.
    pub fn invalidate_and_reload(&self) -> Result<bool, NorthError> {
        {
            let mut last = self
                .last_reread
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *last = Instant::now();
        }
        let mut base = self
            .base
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut changed = base.reload_if_modified()?;
        if let Some(hook) = &self.external_reload
            && hook(&mut base)?
        {
            changed = true;
        }
        if changed {
            self.clear_cache();
        }
        Ok(changed)
    }

    /// Creates a local authenticator, with a bounded cache and adjustable hashing concurrency.
    pub fn new(
        base: Arc<RwLock<UserBase>>,
        rules: Vec<CertificateNameRule>,
        cache_duration: Duration,
        computations_concurrent: usize,
    ) -> LocalAuthenticator {
        match Self::try_new(
            base.clone(),
            rules.clone(),
            cache_duration,
            computations_concurrent,
        ) {
            Ok(auth) => auth,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "local authenticator not initialized: all passwords will be refused"
                );
                Self::not_initialized(base, rules, cache_duration, computations_concurrent)
            }
        }
    }

    /// Builds the authenticator or returns the random-generation or fingerprint-generation error.
    pub fn try_new(
        base: Arc<RwLock<UserBase>>,
        rules: Vec<CertificateNameRule>,
        cache_duration: Duration,
        computations_concurrent: usize,
    ) -> Result<LocalAuthenticator, NorthError> {
        let mut cached_key = [0u8; 32];
        fill_random(Path::new("/dev/urandom"), &mut cached_key)?;
        let fingerprint_fake = compute_hash("dummy-value-for-constant-cost")?;
        let _ = FAKE_FINGERPRINT.set(Some(fingerprint_fake.clone()));
        Ok(LocalAuthenticator {
            base,
            rules,
            cache_duration,
            computations_concurrent: computations_concurrent.max(1),
            cached_key,
            fingerprint_fake,
            initialization_ok: true,
            cache: Mutex::new((HashMap::new(), VecDeque::new())),
            active_items: Mutex::new(0),
            waiters: Mutex::new(0),
            signal: Condvar::new(),
            last_reread: Mutex::new(reread_instant_initial(Instant::now())),
            external_reload: None,
        })
    }
    fn not_initialized(
        base: Arc<RwLock<UserBase>>,
        rules: Vec<CertificateNameRule>,
        cache_duration: Duration,
        computations_concurrent: usize,
    ) -> LocalAuthenticator {
        LocalAuthenticator {
            base,
            rules,
            cache_duration,
            computations_concurrent: computations_concurrent.max(1),
            cached_key: [0; 32],
            fingerprint_fake: String::new(),
            initialization_ok: false,
            cache: Mutex::new((HashMap::new(), VecDeque::new())),
            active_items: Mutex::new(0),
            waiters: Mutex::new(0),
            signal: Condvar::new(),
            last_reread: Mutex::new(Instant::now()),
            external_reload: None,
        }
    }
    fn clear_cache(&self) {
        let mut c = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        c.0.clear();
        c.1.clear();
    }
    fn fingerprint_cache(&self, name: &str, password: &str) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(self.cached_key);
        h.update((name.len() as u64).to_be_bytes());
        h.update(name.as_bytes());
        h.update(password.as_bytes());
        h.finalize().into()
    }
    fn reload(&self) -> Result<(), NorthError> {
        let should_reload = {
            let last = self
                .last_reread
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            last.elapsed() >= Duration::from_secs(1)
        };
        if should_reload {
            self.invalidate_and_reload()?;
        }
        Ok(())
    }
    fn identity(name: &str, method: Method, address: IpAddr, listener: Listener) -> Identity {
        Identity::new_value(name, method, address, listener)
    }
    fn authorization(&self) -> Option<CalculationGuard<'_>> {
        let mut active_items = self
            .active_items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *active_items >= self.computations_concurrent {
            let mut waiters = self
                .waiters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *waiters >= 64 {
                return None;
            }
            *waiters += 1;
            drop(waiters);
            let limit = Instant::now()
                .checked_add(Duration::from_secs(2))
                .unwrap_or_else(Instant::now);
            while *active_items >= self.computations_concurrent {
                let remaining = limit.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let mut waiters = self
                        .waiters
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *waiters = waiters.saturating_sub(1);
                    return None;
                }
                let outcome = self.signal.wait_timeout(active_items, remaining);
                let (nouveaux_actifs, timeout) =
                    outcome.unwrap_or_else(std::sync::PoisonError::into_inner);
                active_items = nouveaux_actifs;
                if timeout.timed_out() && *active_items >= self.computations_concurrent {
                    let mut waiters = self
                        .waiters
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *waiters = waiters.saturating_sub(1);
                    return None;
                }
            }
            let mut waiters = self
                .waiters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *waiters = waiters.saturating_sub(1);
        }
        *active_items += 1;
        Some(CalculationGuard { auth: self })
    }
}
struct CalculationGuard<'a> {
    auth: &'a LocalAuthenticator,
}
impl Drop for CalculationGuard<'_> {
    fn drop(&mut self) {
        let mut n = self
            .auth
            .active_items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *n = n.saturating_sub(1);
        self.auth.signal.notify_one();
    }
}
impl std::fmt::Debug for LocalAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthentificateurLocal")
            .field("duree_cache", &self.cache_duration)
            .field("calculs_simultanes", &self.computations_concurrent)
            .finish_non_exhaustive()
    }
}
impl Authenticator for LocalAuthenticator {
    fn verify_password(
        &self,
        name: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        if !self.initialization_ok {
            return Err(auth_denial());
        }
        if validate_password(password).is_err() {
            return Err(auth_denial());
        }
        self.reload().map_err(|_| auth_denial())?;
        let key = self.fingerprint_cache(name, password);
        let fingerprint = {
            let b = self
                .base
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.fingerprint(name)
        };
        let id_fingerprint = fingerprint.as_deref().map(|e| sha256(e.as_bytes()));
        if !self.cache_duration.is_zero() {
            let mut c = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if id_fingerprint.is_some_and(|h| {
                c.0.get(&key).is_some_and(|(t, expected)| {
                    t.elapsed() < self.cache_duration && *expected == h
                })
            }) {
                return Ok(Self::identity(name, Method::Password, address, listener));
            }
            remove_cached_key(&mut c, &key);
        }
        let Some(_g) = self.authorization() else {
            return Err(auth_denial());
        };
        if UserBase::verify_fingerprint_with_dummy(
            fingerprint.as_deref(),
            password,
            &self.fingerprint_fake,
        ) {
            if !self.cache_duration.is_zero() {
                let mut c = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                insert_cached_key(&mut c, key, id_fingerprint.unwrap_or([0; 32]));
            }
            Ok(Self::identity(name, Method::Password, address, listener))
        } else {
            Err(auth_denial())
        }
    }
    fn verify_public_key(
        &self,
        name: &str,
        openssh_key: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        self.reload().map_err(|_| auth_denial())?;
        let ok = {
            let b = self
                .base
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.known_public_key(name, openssh_key)
        };
        if ok {
            Ok(Self::identity(name, Method::PublicKey, address, listener))
        } else {
            Err(auth_denial())
        }
    }
    fn identity_from_certificate(
        &self,
        der: &[u8],
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        self.reload().map_err(|_| auth_denial())?;
        let name = crate::tls::name_from_certificate(der, &self.rules)
            .filter(|n| validate_name(n).is_ok())
            .ok_or_else(auth_denial)?;
        let exists = {
            let b = self
                .base
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.users.contains_key(&name)
        };
        if exists {
            Ok(Self::identity(
                &name,
                Method::Certificate,
                address,
                listener,
            ))
        } else {
            Err(auth_denial())
        }
    }
}
fn auth_denial() -> NorthError {
    NorthError::Authentication {
        reason: "credentials refused".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    // A users file modifiable by other accounts is refused at load.
    // requirement: BRIEF-SEC-1
    #[cfg(unix)]
    #[test]
    fn base_editable_by_others_refused() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!(
            "nos-wp425-droits-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&folder);
        assert!(fs::create_dir_all(&folder).is_ok());
        let path = folder.join("utilisateurs.json");
        assert!(fs::write(&path, b"{}").is_ok());
        assert!(fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).is_ok());
        let outcome = UserBase::open(&path);
        let _ = fs::remove_dir_all(&folder);
        assert!(outcome.is_err(), "0666 database accepted");
    }

    use super::*;

    // The name combines an atomic sequence and eight bytes from the system generator.
    // requirement: NSO-OPS-AAA-02
    #[test]
    fn writing_cleans_temporary_and_generates_unique_names() {
        let folder = std::env::temp_dir().join(format!(
            "wp425-{}-{}",
            std::process::id(),
            TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&folder).unwrap();
        let base_path = folder.join("utilisateurs.json");
        let expired = folder.join(".utilisateurs-perime.tmp");
        fs::write(&expired, b"ancien").unwrap();
        let name_a = temporary_name().unwrap();
        let name_b = temporary_name().unwrap();
        assert_ne!(name_a, name_b);
        let mut base = UserBase::empty();
        base.path = Some(base_path.clone());
        assert!(base.write().is_ok());
        assert!(!expired.exists());
        assert!(base_path.is_file());
        fs::remove_dir_all(folder).unwrap();
    }

    // Each expiry also removes its FIFO entry; the cache stays bounded after a long series.
    // requirement: NSO-OPS-AAA-03
    #[test]
    fn ten_thousand_expirations_keep_table_and_queue_coherent() {
        let mut cache = (HashMap::new(), VecDeque::new());
        for i in 0..10_000u64 {
            let key = sha256(&i.to_be_bytes());
            insert_cached_key(&mut cache, key, [i as u8; 32]);
            remove_cached_key(&mut cache, &key);
            assert_eq!(cache.0.len(), cache.1.len());
            assert!(cache.0.len() <= CACHE_MAX_ENTRIES);
        }
        assert!(cache.0.is_empty());
        assert!(cache.1.is_empty());
    }

    // The constructor prepares the dummy fingerprint before any verification.
    // requirement: BRIEF-TECH-13
    #[test]
    fn builder_precomputes_dummy_argon2id_fingerprint() {
        let auth = LocalAuthenticator::try_new(
            Arc::new(RwLock::new(UserBase::empty())),
            Vec::new(),
            Duration::ZERO,
            1,
        );
        assert!(auth.is_ok());
        let auth = auth.unwrap();
        assert!(!auth.fingerprint_fake.is_empty());
        assert!(verify_phc_load(&auth.fingerprint_fake).is_ok());
    }

    // A missing entropy source returns an error instead of a null key.
    // requirement: BRIEF-SEC-5
    #[test]
    fn random_failure_is_propagated() {
        let mut key = [0u8; 32];
        let path =
            std::env::temp_dir().join(format!("wp425-aleatoire-absent-{}", std::process::id()));
        assert!(fill_random(&path, &mut key).is_err());
    }

    // The reread instant remains valid even if the step back cannot be represented.
    // requirement: NSO-OPS-AAA-01
    #[test]
    fn initial_reread_instant_is_bounded() {
        let now = Instant::now();
        assert!(reread_instant_initial(now) <= now);
    }

    // Loading refuses a different algorithm or parameters that are too costly.
    // requirement: BRIEF-TECH-13
    #[test]
    fn loading_rejects_algorithm_and_phc_parameters_out_of_bounds() {
        let valid = compute_hash("test-parametres-phc").unwrap();
        let other_algo = valid.replacen("argon2id", "argon2i", 1);
        let giant_memory = valid.replacen("m=19456", "m=999999999", 1);
        assert!(verify_phc_load(&valid).is_ok());
        assert!(verify_phc_load(&other_algo).is_err());
        assert!(verify_phc_load(&giant_memory).is_err());
    }

    // The explicit length separates the name / password boundaries.
    // requirement: NSO-OPS-AAA-03
    #[test]
    fn fingerprint_cache_prefix_length_of_name() {
        let auth = LocalAuthenticator::try_new(
            Arc::new(RwLock::new(UserBase::empty())),
            Vec::new(),
            Duration::ZERO,
            1,
        )
        .unwrap();
        assert_ne!(
            auth.fingerprint_cache("a", "bc"),
            auth.fingerprint_cache("ab", "c")
        );
    }

    #[test]
    fn valid_name_bounded() {
        assert!(validate_name("admin").is_ok());
        assert!(validate_name("-admin").is_err());
    }

    // NORTH-12: rfc822Name and IPv6 SAN identities are valid user names.
    #[test]
    fn certificate_san_style_names_are_accepted() {
        assert!(validate_name("alice@example.com").is_ok());
        assert!(validate_name("2001:db8::1").is_ok());
        assert!(validate_name("a/b").is_err());
    }
    #[test]
    fn comparison_constant_recognizes_equality() {
        assert!(equality_constant_time(b"abc", b"abc"));
        assert!(!equality_constant_time(b"abc", b"abd"));
    }

    #[test]
    fn measure_password_hash_at_limit() {
        let password = "x".repeat(PASSWORD_MAX);
        let start = Instant::now();
        let fingerprint = compute_hash(&password);
        let duration = start.elapsed();
        assert!(fingerprint.is_ok());
        eprintln!("WP425 Argon2id hashing for {PASSWORD_MAX} bytes in release: {duration:?}");
    }

    #[test]
    fn replicated_bytes_roundtrip_idempotence_and_bounds() {
        let path = std::env::temp_dir().join(format!(
            "nos-users-replicated-{}-{}.json",
            std::process::id(),
            TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_file(&path);

        let mut source = UserBase::empty();
        source.create("alice", "mot-de-passe-alice-123").unwrap();
        let ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti alice@test";
        source.add_public_key("alice", ssh_key).unwrap();
        let encoded = source.to_replicated_bytes().unwrap();

        let mut target = UserBase::open(&path).unwrap();
        assert!(target.replace_from_bytes(&encoded).unwrap());
        assert!(!target.replace_from_bytes(&encoded).unwrap());
        assert_eq!(target.list_entries(), vec!["alice".to_owned()]);
        assert!(target.known_public_key("alice", ssh_key));
        assert!(UserBase::verify_fingerprint(
            target.fingerprint("alice").as_deref(),
            "mot-de-passe-alice-123"
        ));

        let reopened = UserBase::open(&path).unwrap();
        assert_eq!(reopened.list_entries(), vec!["alice".to_owned()]);
        assert!(reopened.known_public_key("alice", ssh_key));

        // Corrupted payload leaves in-memory state untouched.
        assert!(
            target
                .replace_from_bytes(b"{\"version\":2,\"utilisateurs\":[]}")
                .is_err()
        );
        assert_eq!(target.list_entries(), vec!["alice".to_owned()]);

        // Boundary check on USERS_BYTES_MAX (exact limit parses past size gate, +1 rejected).
        let mut exact = b"{\"version\":1,\"utilisateurs\":[]}".to_vec();
        exact.resize(USERS_BYTES_MAX, b' ');
        assert!(parse_users_bytes(&exact, Path::new("exact.json")).is_ok());
        let mut over = exact;
        over.push(b' ');
        assert!(target.replace_from_bytes(&over).is_err());
        assert_eq!(target.list_entries(), vec!["alice".to_owned()]);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_reload_hook_updates_users_and_invalidates_password_cache() {
        let mut initial = UserBase::empty();
        initial.create("oper", "ancien-secret-valide").unwrap();
        let shared_base = Arc::new(RwLock::new(initial));

        let mut updated = UserBase::empty();
        updated.create("oper", "nouveau-secret-valide").unwrap();
        let replicated_payload = Arc::new(Mutex::new(updated.to_replicated_bytes().unwrap()));
        let hook_payload = Arc::clone(&replicated_payload);

        let auth = LocalAuthenticator::try_new(
            Arc::clone(&shared_base),
            Vec::new(),
            Duration::from_secs(60),
            2,
        )
        .unwrap();

        // Populate password cache before installing the external reload hook.
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(
            auth.verify_password("oper", "ancien-secret-valide", addr, Listener::Restconf)
                .is_ok()
        );
        {
            let c = auth.cache.lock().unwrap();
            assert_eq!(c.0.len(), 1);
        }

        let auth = auth.with_external_reload(Arc::new(move |base| {
            let bytes = hook_payload.lock().unwrap().clone();
            base.replace_from_bytes(&bytes)
        }));

        assert!(auth.invalidate_and_reload().unwrap());
        {
            let c = auth.cache.lock().unwrap();
            assert!(c.0.is_empty());
        }
        assert!(!auth.invalidate_and_reload().unwrap());
        assert!(
            auth.verify_password("oper", "ancien-secret-valide", addr, Listener::Restconf)
                .is_err()
        );
        assert!(
            auth.verify_password("oper", "nouveau-secret-valide", addr, Listener::Restconf)
                .is_ok()
        );
    }

    #[test]
    fn replace_from_bytes_rolls_back_on_io_error_and_serializes_concurrent_writers() {
        // Missing parent directory forces lock_path_file / write I/O error and verifies in-memory rollback.
        let missing_dir = std::env::temp_dir().join(format!(
            "nos-users-missing-parent-{}-{}",
            std::process::id(),
            TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let broken_path = missing_dir.join("sub").join("utilisateurs.json");
        let mut base = UserBase::open(&broken_path).unwrap();
        let mut alice = UserBase::empty();
        alice.create("alice", "secret-alice-robuste").unwrap();
        let alice_bytes = alice.to_replicated_bytes().unwrap();
        assert!(base.replace_from_bytes(&alice_bytes).is_err());
        assert!(base.list_entries().is_empty());

        // Concurrent writers sharing one utilisateurs.json must never delete each other's .tmp file.
        let dir = std::env::temp_dir().join(format!(
            "nos-users-concurrent-{}-{}",
            std::process::id(),
            TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let shared_path = dir.join("utilisateurs.json");
        let mut bob = UserBase::empty();
        bob.create("bob", "secret-bob-robuste").unwrap();
        let bob_bytes = bob.to_replicated_bytes().unwrap();

        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for idx in 0..8usize {
            let p = shared_path.clone();
            let b = Arc::clone(&barrier);
            let p1 = alice_bytes.clone();
            let p2 = bob_bytes.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                for round in 0..10usize {
                    let mut db = UserBase::open(&p).unwrap();
                    let payload = if (idx + round) % 2 == 0 { &p1 } else { &p2 };
                    db.replace_from_bytes(payload).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_db = UserBase::open(&shared_path).unwrap();
        let entries = final_db.list_entries();
        assert!(entries == vec!["alice".to_owned()] || entries == vec!["bob".to_owned()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
