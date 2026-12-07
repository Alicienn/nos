//! Credentials stored **encrypted** (WP203 J2 contract, WP215 body).
//!
//! The device user and SSH password may be kept in the inventory record, encrypted
//! with **AES-256-GCM** (`BRIEF-SEC-2`, `NSO-DEVICE-AUTHGROUP-13`). The store keeps the entire history: a cleartext
//! secret would remain there forever; only the encrypted form enters it.
//!
//! # Master key
//!
//! 32 bytes, **never in the store, the repository,
//! traces or errors**. Sources, in this order ([`MasterKey::from_environment`]):
//!
//! 1. the environment variable [`MASTER_KEY_VARIABLE`] (`NOS_CLE_MAITRESSE`): 32 bytes in base
//!    64 (standard alphabet, with or without the trailing `=`);
//! 2. otherwise the file designated by [`MASTER_KEY_FILE_VARIABLE`] (`NOS_CLE_MAITRESSE_FICHIER`): the same text
//!    (trailing spaces and line breaks ignored). On Unix, a file
//!    readable by the group or by others (`mode & 0o077 != 0`) is **refused** (`InvalidMasterKey`).
//!
//! Both variables given together: `InvalidMasterKey` (ambiguity). Neither one: `AbsentMasterKey`,
//! **as soon as** the first use of encrypted credentials (never later).
//!
//! # Encryption
//!
//! `encrypt` produces `nonce (12 random bytes, new on each call) ‖ ciphertext ‖ tag (16 bytes)`. The plaintext is `length(u32 LE) ‖ user ‖ length(u32 LE) ‖ password` (UTF-8).
//! The **authenticated data** is `"nos-identifiers-v1" ‖ 0x00 ‖ device identifier`: a ciphertext
//! copied into another device's record is refused
//! (`DecryptionImpossible`), as is a ciphertext that is modified,
//! truncated, or decrypted with another key. User and
//! password must be **non-empty** (`InvalidModification`).
//!
//! # No visible secret
//!
//! `Debug` and `Display` of [`MasterKey`], [`EncryptedCredentials`] and [`PlainCredentials`] never write a single
//! byte of secret (`***` or a size). Errors copy neither the
//! secret, nor the key, nor a byte of the ciphertext.
//!
//! ```no_run
//! use nos_devices::identifiers::{encrypt, decrypt, MasterKey};
//! use nos_store::engine::DeviceId;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let key = MasterKey::from_bytes([7; 32]);
//! let r1 = DeviceId::new("r1")?;
//! let c = encrypt("admin", "my-password", &key, &r1)?;
//! let plain = decrypt(&c, &key, &r1)?;
//! assert_eq!(plain.user(), "admin");
//! # Ok(()) }
//! ```

use std::fmt;
use std::io::Read;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use nos_store::engine::DeviceId;

use crate::errors::DeviceError;

/// Environment variable that carries the master key (32 bytes in base 64).
pub const MASTER_KEY_VARIABLE: &str = "NOS_CLE_MAITRESSE";

/// Environment variable that designates a file (outside the repository) containing the master key.
pub const MASTER_KEY_FILE_VARIABLE: &str = "NOS_CLE_MAITRESSE_FICHIER";

/// Size of the master key, in bytes.
pub const KEY_SIZE: usize = 32;

/// Size of the AES-GCM nonce, in bytes.
pub const NONCE_SIZE: usize = 12;

/// AES-256 master key. No `Clone` or `PartialEq` (one more
/// copy is one more leak); `Debug` writes `MasterKey(***)`.
///
/// ```
/// use nos_devices::identifiers::MasterKey;
///
/// let c = MasterKey::from_bytes([1; 32]);
/// assert_eq!(format!("{c:?}"), "CleMaitresse(***)");
/// ```
pub struct MasterKey {
    _bytes: [u8; KEY_SIZE],
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CleMaitresse(***)")
    }
}

impl MasterKey {
    /// Builds the key from its 32 bytes (tests, future
    /// keystore): **without** reading the environment.
    ///
    /// ```
    /// use nos_devices::identifiers::MasterKey;
    ///
    /// let _c = MasterKey::from_bytes([0xAB; 32]);
    /// ```
    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> MasterKey {
        MasterKey { _bytes: bytes }
    }

    /// Reads the key from the environment (module rules). Called **once**
    /// by the server at the first use of encrypted credentials.
    ///
    /// # Errors
    ///
    /// [`DeviceError::AbsentMasterKey`] (no source), [`DeviceError::InvalidMasterKey`] (invalid base 64, length ≠ 32
    /// bytes, two sources, file unreadable or readable by
    /// everyone; the message never copies the value).
    ///
    /// ```no_run
    /// use nos_devices::identifiers::MasterKey;
    ///
    /// let _key = MasterKey::from_environment();
    /// ```
    pub fn from_environment() -> Result<MasterKey, DeviceError> {
        let variable = std::env::var(MASTER_KEY_VARIABLE).ok();
        let file = std::env::var(MASTER_KEY_FILE_VARIABLE).ok();
        match (variable, file) {
            (Some(_), Some(_)) => Err(DeviceError::InvalidMasterKey {
                reason: "two sources configured".to_owned(),
            }),
            (Some(value), None) => Self::from_base64(&value),
            (None, Some(path)) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let meta =
                        std::fs::metadata(&path).map_err(|_| DeviceError::InvalidMasterKey {
                            reason: "unreadable file".to_owned(),
                        })?;
                    if meta.permissions().mode() & 0o077 != 0 {
                        return Err(DeviceError::InvalidMasterKey {
                            reason: "file readable by group or others".to_owned(),
                        });
                    }
                }
                let content =
                    std::fs::read_to_string(&path).map_err(|_| DeviceError::InvalidMasterKey {
                        reason: "unreadable file".to_owned(),
                    })?;
                Self::from_base64(content.trim())
            }
            (None, None) => Err(DeviceError::AbsentMasterKey {
                device: None,
                variable: MASTER_KEY_VARIABLE.to_owned(),
            }),
        }
    }

    /// Reads the key from a base 64 text (that of the variable or of the file).
    ///
    /// # Errors
    ///
    /// [`DeviceError::InvalidMasterKey`].
    ///
    /// ```no_run
    /// use nos_devices::identifiers::MasterKey;
    ///
    /// assert!(MasterKey::from_base64("not base 64").is_err());
    /// ```
    pub fn from_base64(text: &str) -> Result<MasterKey, DeviceError> {
        let invalid = || DeviceError::InvalidMasterKey {
            reason: "invalid standard base 64 or length other than 32 bytes".to_owned(),
        };
        let raw = text.strip_suffix('=').unwrap_or(text);
        if raw.len() != 43
            || text.len() > 44
            || text
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'+' || b == b'/') && b != b'=')
        {
            return Err(invalid());
        }
        let mut output = Vec::with_capacity(32);
        let mut accent = 0u32;
        let mut bits = 0u8;
        for b in raw.bytes() {
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(invalid()),
            };
            accent = (accent << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                output.push((accent >> bits) as u8);
                accent &= (1 << bits) - 1;
            }
        }
        if output.len() != 32 || accent != 0 {
            return Err(invalid());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&output);
        Ok(MasterKey::from_bytes(key))
    }
}

/// Encrypted credentials, as stored in
/// the record (`nonce ‖ ciphertext ‖ tag`). `Debug`: the size only.
///
/// ```
/// use nos_devices::identifiers::EncryptedCredentials;
///
/// let c = EncryptedCredentials::from_bytes(vec![0; 40]);
/// assert_eq!(format!("{c:?}"), "IdentifiantsChiffres(40 octets)");
/// assert_eq!(c.bytes().len(), 40);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedCredentials {
    bytes: Vec<u8>,
}

impl fmt::Debug for EncryptedCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentifiantsChiffres({} octets)", self.bytes.len())
    }
}

impl EncryptedCredentials {
    /// Wrapper for bytes read from a record. **No check** (a
    /// ciphertext that is too short is refused at decryption: `DecryptionImpossible`).
    ///
    /// ```
    /// let _c = nos_devices::identifiers::EncryptedCredentials::from_bytes(Vec::new());
    /// ```
    pub fn from_bytes(bytes: Vec<u8>) -> EncryptedCredentials {
        EncryptedCredentials { bytes }
    }

    /// The bytes to write to the record.
    ///
    /// ```
    /// # fn example(c: &nos_devices::identifiers::EncryptedCredentials) {
    /// let _ = c.bytes();
    /// # }
    /// ```
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Decrypted credentials, to be used only to
/// build an SSH target. `Debug`: `PlainCredentials { user: "***", password: "***" }`. No `Display`.
///
/// ```no_run
/// # fn example(c: &nos_devices::identifiers::PlainCredentials) {
/// assert!(!c.user().is_empty() && !c.password().is_empty());
/// # }
/// ```
pub struct PlainCredentials {
    user: String,
    password: String,
}

impl fmt::Debug for PlainCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentifiantsEnClair")
            .field("utilisateur", &"***")
            .field("mot_de_passe", &"***")
            .finish()
    }
}

impl PlainCredentials {
    /// User name.
    ///
    /// ```no_run
    /// # fn example(c: &nos_devices::identifiers::PlainCredentials) {
    /// let _u = c.user();
    /// # }
    /// ```
    pub fn user(&self) -> &str {
        &self.user
    }

    /// Password.
    ///
    /// ```no_run
    /// # fn example(c: &nos_devices::identifiers::PlainCredentials) {
    /// let _m = c.password();
    /// # }
    /// ```
    pub fn password(&self) -> &str {
        &self.password
    }
}

/// Encrypts `plain` with AES-256-GCM, a fresh 96-bit `/dev/urandom` nonce, and `aad`.
/// Returns `nonce (12 bytes) || ciphertext || tag (16 bytes)`.
pub(crate) fn seal_with_aad(
    plain: &[u8],
    aad: &[u8],
    key: &MasterKey,
) -> Result<Vec<u8>, DeviceError> {
    let mut nonce = [0u8; NONCE_SIZE];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce))
        .map_err(|_| DeviceError::InvalidMasterKey {
            reason: "random generator unavailable".to_owned(),
        })?;
    let cipher =
        Aes256Gcm::new_from_slice(&key._bytes).map_err(|_| DeviceError::InvalidMasterKey {
            reason: "invalid AES key".to_owned(),
        })?;
    let digit = cipher
        .encrypt(&Nonce::from(nonce), Payload { msg: plain, aad })
        .map_err(|_| DeviceError::InvalidMasterKey {
            reason: "encryption impossible".to_owned(),
        })?;
    let mut outcome = Vec::with_capacity(NONCE_SIZE + digit.len());
    outcome.extend_from_slice(&nonce);
    outcome.extend_from_slice(&digit);
    Ok(outcome)
}

/// Decrypts `nonce (12 bytes) || ciphertext || tag (16 bytes)` with `aad` and `key`.
/// Returns `None` on any error (length `< 28`, wrong key, modified AAD, invalid tag).
pub(crate) fn open_with_aad(bytes: &[u8], aad: &[u8], key: &MasterKey) -> Option<Vec<u8>> {
    if bytes.len() < NONCE_SIZE + 16 {
        return None;
    }
    let (nonce, remains) = bytes.split_at(NONCE_SIZE);
    let cipher = Aes256Gcm::new_from_slice(&key._bytes).ok()?;
    let nonce_array = Nonce::try_from(nonce).ok()?;
    cipher
        .decrypt(&nonce_array, Payload { msg: remains, aad })
        .ok()
}

/// Encrypts `user` and `password` for device `device` (module rules). Two calls with
/// the same inputs give two **different** ciphertexts (fresh nonce).
///
/// # Errors
///
/// [`DeviceError::InvalidModification`] (empty user or password,
/// or more than 1 024 bytes).
///
/// ```no_run
/// use nos_devices::identifiers::{encrypt, MasterKey};
/// use nos_store::engine::DeviceId;
///
/// # fn example(r1: &DeviceId) -> Result<(), nos_devices::errors::DeviceError> {
/// let c = encrypt("admin", "secret", &MasterKey::from_bytes([3; 32]), r1)?;
/// assert!(c.bytes().len() > 12 + 16);
/// # Ok(()) }
/// ```
pub fn encrypt(
    user: &str,
    password: &str,
    key: &MasterKey,
    device: &DeviceId,
) -> Result<EncryptedCredentials, DeviceError> {
    if user.is_empty() || password.is_empty() || user.len() > 1024 || password.len() > 1024 {
        return Err(DeviceError::InvalidModification {
            device: device.clone(),
            field: "identifiants".to_owned(),
            reason: "empty values or exceeding 1 024 bytes".to_owned(),
        });
    }
    let mut plain = Vec::new();
    plain.extend_from_slice(&(user.len() as u32).to_le_bytes());
    plain.extend_from_slice(user.as_bytes());
    plain.extend_from_slice(&(password.len() as u32).to_le_bytes());
    plain.extend_from_slice(password.as_bytes());
    let aad = [
        b"nos-identifiants-v1\0".as_slice(),
        device.as_str().as_bytes(),
    ]
    .concat();
    let sealed = seal_with_aad(&plain, &aad, key)?;
    Ok(EncryptedCredentials::from_bytes(sealed))
}

/// Decrypts. Fails without ever returning a wrong or empty secret.
///
/// # Errors
///
/// [`DeviceError::DecryptionImpossible`]: wrong key, ciphertext of another device, modified, truncated
/// (fewer than 28 bytes), malformed plaintext. The message contains
/// neither the secret, nor the key, nor a byte of the ciphertext.
///
/// ```no_run
/// use nos_devices::identifiers::{decrypt, MasterKey, EncryptedCredentials};
/// use nos_store::engine::DeviceId;
///
/// # fn example(r1: &DeviceId) {
/// let r = decrypt(&EncryptedCredentials::from_bytes(vec![0; 12]), &MasterKey::from_bytes([3; 32]), r1);
/// assert!(r.is_err());
/// # }
/// ```
pub fn decrypt(
    digits: &EncryptedCredentials,
    key: &MasterKey,
    device: &DeviceId,
) -> Result<PlainCredentials, DeviceError> {
    let err = || DeviceError::DecryptionImpossible {
        device: device.clone(),
    };
    let aad = [
        b"nos-identifiants-v1\0".as_slice(),
        device.as_str().as_bytes(),
    ]
    .concat();
    let plain = open_with_aad(&digits.bytes, &aad, key).ok_or_else(err)?;
    let mut pos = 0usize;
    let read = |p: &mut usize| -> Option<String> {
        let len_end = p.checked_add(4)?;
        let lb = plain.get(*p..len_end)?;
        let n = u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize;
        *p = len_end;
        let end = p.checked_add(n)?;
        let s = std::str::from_utf8(plain.get(*p..end)?).ok()?.to_owned();
        *p = end;
        Some(s)
    };
    let user = read(&mut pos).ok_or_else(err)?;
    let password = read(&mut pos).ok_or_else(err)?;
    if pos != plain.len() || user.is_empty() || password.is_empty() {
        return Err(err());
    }
    Ok(PlainCredentials { user, password })
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-SEC-2
    #[test]
    fn round_trip_and_authentication_per_device() {
        let key = MasterKey::from_bytes([0x5A; KEY_SIZE]);
        let id = DeviceId::new("routeur-1").unwrap_or_else(|e| panic!("valid id: {e}"));
        let other = DeviceId::new("routeur-2").unwrap_or_else(|e| panic!("valid id: {e}"));
        let digit = encrypt("admin", "my-password", &key, &id)
            .unwrap_or_else(|e| panic!("valid encryption: {e}"));
        let plain = decrypt(&digit, &key, &id).unwrap_or_else(|e| panic!("valid decryption: {e}"));
        assert_eq!(plain.user(), "admin");
        assert!(decrypt(&digit, &key, &other).is_err());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn base64_refuses_truncated_key() {
        assert!(MasterKey::from_base64("AA==").is_err());
    }

    // exigence: BRIEF-SEC-2
    #[test]
    fn base64_refuses_non_null_padding_bits() {
        // 32 zero bytes encoded in base 64 without padding; the last
        // symbol only changes the unused bits and must not be accepted.
        let non_canonical_key = format!("{}B", "A".repeat(42));
        assert!(MasterKey::from_base64(&non_canonical_key).is_err());
    }

    // exigence: BRIEF-SEC-2
    #[test]
    fn decryption_refuses_empty_fields_and_authenticated_trailing_bytes() {
        let key = MasterKey::from_bytes([0x37; KEY_SIZE]);
        let id = DeviceId::new("routeur-format").expect("valid id");
        let encrypt_plain = |plain: &[u8]| {
            let cipher = Aes256Gcm::new_from_slice(&key._bytes).expect("valid AES key");
            let nonce = [0x19; NONCE_SIZE];
            let aad = [b"nos-identifiants-v1\0".as_slice(), id.as_str().as_bytes()].concat();
            let digit = cipher
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: plain,
                        aad: &aad,
                    },
                )
                .expect("encryption succeeded");
            let mut bytes = nonce.to_vec();
            bytes.extend_from_slice(&digit);
            EncryptedCredentials::from_bytes(bytes)
        };

        let mut user_empty = Vec::new();
        user_empty.extend_from_slice(&0u32.to_le_bytes());
        user_empty.extend_from_slice(&1u32.to_le_bytes());
        user_empty.extend_from_slice(b"x");
        assert!(decrypt(&encrypt_plain(&user_empty), &key, &id).is_err());

        let mut trailing = Vec::new();
        trailing.extend_from_slice(&1u32.to_le_bytes());
        trailing.extend_from_slice(b"u");
        trailing.extend_from_slice(&1u32.to_le_bytes());
        trailing.extend_from_slice(b"p!");
        assert!(decrypt(&encrypt_plain(&trailing), &key, &id).is_err());
    }

    // exigence: BRIEF-SEC-2
    #[test]
    fn decryption_refuses_exact_nonce_and_label_length() {
        let digits = EncryptedCredentials::from_bytes(vec![0; NONCE_SIZE + 16]);
        let key = MasterKey::from_bytes([0x61; KEY_SIZE]);
        let id = DeviceId::new("routeur-limite").expect("valid id");

        assert!(decrypt(&digits, &key, &id).is_err());
    }

    #[test]
    fn seal_and_open_with_aad_cover_boundaries_nonces_and_tampering() {
        let key = MasterKey::from_bytes([0x42; KEY_SIZE]);
        let other_key = MasterKey::from_bytes([0x43; KEY_SIZE]);

        // Empty plaintext produces exactly NONCE_SIZE + 16 (28 bytes) and round-trips cleanly.
        let empty_sealed =
            seal_with_aad(b"", b"aad-empty", &key).unwrap_or_else(|e| panic!("seal empty: {e}"));
        assert_eq!(empty_sealed.len(), NONCE_SIZE + 16);
        assert_eq!(
            open_with_aad(&empty_sealed, b"aad-empty", &key),
            Some(Vec::new())
        );
        // 27 bytes (NONCE_SIZE + 16 - 1) must be rejected immediately.
        assert_eq!(
            open_with_aad(&empty_sealed[..NONCE_SIZE + 15], b"aad-empty", &key),
            None
        );

        // Two seals of identical inputs must produce distinct ciphertexts (fresh random nonces).
        let s1 = seal_with_aad(b"payload-bytes", b"domain-1", &key)
            .unwrap_or_else(|e| panic!("seal 1: {e}"));
        let s2 = seal_with_aad(b"payload-bytes", b"domain-1", &key)
            .unwrap_or_else(|e| panic!("seal 2: {e}"));
        assert_ne!(s1, s2);
        assert_eq!(
            open_with_aad(&s1, b"domain-1", &key),
            Some(b"payload-bytes".to_vec())
        );
        assert_eq!(
            open_with_aad(&s2, b"domain-1", &key),
            Some(b"payload-bytes".to_vec())
        );

        // Wrong AAD or wrong MasterKey must return None.
        assert_eq!(open_with_aad(&s1, b"domain-2", &key), None);
        assert_eq!(open_with_aad(&s1, b"domain-1", &other_key), None);

        // Bit flips in nonce, ciphertext body, and authentication tag must all return None.
        for flip_idx in [0usize, NONCE_SIZE, s1.len() - 1] {
            let mut corrupted = s1.clone();
            corrupted[flip_idx] ^= 0x01;
            assert_eq!(open_with_aad(&corrupted, b"domain-1", &key), None);
        }
    }
}
