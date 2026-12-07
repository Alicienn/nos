//! Dynamic encrypted southbound authentication groups (`authgroups`, F2 WP-F2-3).
//!
//! Each `authgroup` is persisted atomically in a `nos-store` annex under the key
//! `authgroup/<name>` using the deterministic `"NOSAG"` v1 binary envelope:
//!
//! - `META_BYTES` (cleartext, zero secrets): group name, `remote_name`, presence flags,
//!   SSH key algorithm, and public-key `SHA256:...` fingerprint for `default-map` and `umap`.
//!   Allows listing and northbound `GET` projection **without decrypting** or requiring a
//!   [`MasterKey`].
//! - `SECRETS_BYTES` (encrypted under [`MasterKey`] with AES-256-GCM): passwords, SSH private
//!   keys, and passphrases.
//! - **Cryptographic binding (AAD)**: `b"nos-authgroup-v1\0" || len(name) || name || META_BYTES`
//!   is authenticated by AES-256-GCM. Tampering with `META_BYTES` (e.g. altering `remote_name`
//!   or flags) or copying `authgroup/prod` into `authgroup/lab` fails GCM tag verification
//!   with [`DeviceError::DecryptionImpossible`].

use std::collections::BTreeMap;
use std::fmt;

use nos_connect::netconf_transport::{Authentication, Secret, inspect_ssh_private_key};
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, Store, Timestamp};

use crate::errors::DeviceError;
use crate::identifiers::{MasterKey, open_with_aad, seal_with_aad};
use crate::inventory::CredentialsSource;

/// Prefix of `nos-store` annexes storing encrypted southbound authgroups.
pub const AUTHGROUP_ANNEX_PREFIX: &str = "authgroup/";

const MAGIC_AUTHGROUP: &[u8; 5] = b"NOSAG";
const VERSION_AUTHGROUP: u8 = 1;
const AAD_DOMAIN_AUTHGROUP: &[u8] = b"nos-authgroup-v1\0";

const FLAG_HAS_PASSWORD: u8 = 0b0000_0001;
const FLAG_HAS_SECONDARY_PASSWORD: u8 = 0b0000_0010;
const FLAG_HAS_SSH_KEY: u8 = 0b0000_0100;
const FLAG_HAS_PASSPHRASE: u8 = 0b0000_1000;
const KNOWN_FLAGS_MASK: u8 =
    FLAG_HAS_PASSWORD | FLAG_HAS_SECONDARY_PASSWORD | FLAG_HAS_SSH_KEY | FLAG_HAS_PASSPHRASE;

const MAX_REMOTE_NAME_BYTES: usize = 256;
const MAX_LOCAL_USER_BYTES: usize = 128;
const MAX_PASSWORD_BYTES: usize = 4_096;
const MAX_PRIVATE_KEY_BYTES: usize = 131_072;
const MAX_UMAP_ENTRIES: usize = 1_024;

/// Checks whether `name` is a valid authgroup identifier (`1..=64` ASCII `[A-Za-z0-9._-]`).
pub fn is_valid_authgroup_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validated name of an authgroup (`1..=64` ASCII characters in `[A-Za-z0-9._-]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthgroupName(String);

impl AuthgroupName {
    /// Validates and constructs an [`AuthgroupName`].
    pub fn new(name: &str) -> Result<Self, DeviceError> {
        if !is_valid_authgroup_name(name) {
            return Err(DeviceError::InvalidAuthgroup {
                authgroup: name.to_owned(),
                reason: "name must contain 1 to 64 ASCII characters in [A-Za-z0-9._-]".to_owned(),
            });
        }
        Ok(Self(name.to_owned()))
    }

    /// Underlying string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Key in the `nos-store` annex table (`authgroup/<name>`).
    pub fn annex_key(&self) -> String {
        format!("{AUTHGROUP_ANNEX_PREFIX}{}", self.0)
    }
}

impl fmt::Display for AuthgroupName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for AuthgroupName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Memory-scrubbing secret buffer without `unsafe`.
///
/// `Debug` always prints `"***"`; `Display` is intentionally not implemented.
/// On `Drop`, every byte is overwritten with `0u8` and passed through [`std::hint::black_box`]
/// before releasing capacity.
pub struct SecretBuffer(Vec<u8>);

impl SecretBuffer {
    /// Wraps a UTF-8 secret string.
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into().into_bytes())
    }

    /// Exposes the plaintext UTF-8 secret exclusively for encryption or authentication.
    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    /// Length in bytes of the secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the secret buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Clone for SecretBuffer {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

fn zeroize_vec(buf: &mut Vec<u8>) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    let _ = std::hint::black_box(buf.as_mut_slice());
    buf.clear();
}

/// Cleartext input entry for writing or updating an authgroup mapping (`default-map` or `umap`).
///
/// `Debug` masks all secret fields (`***`); `Display` is not implemented.
#[derive(Clone)]
pub struct AuthgroupEntryInput {
    /// Southbound SSH/NETCONF username sent to the device.
    pub remote_name: String,
    /// Optional primary SSH/NETCONF password.
    pub remote_password: Option<SecretBuffer>,
    /// Optional secondary password (e.g. CLI privilege / enable secret).
    pub remote_secondary_password: Option<SecretBuffer>,
    /// Optional SSH private key PEM (OpenSSH or PKCS#8). Never written to disk.
    pub ssh_private_key_pem: Option<SecretBuffer>,
    /// Optional passphrase unlocking `ssh_private_key_pem`.
    pub ssh_passphrase: Option<SecretBuffer>,
}

impl fmt::Debug for AuthgroupEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthgroupEntryInput")
            .field("remote_name", &self.remote_name)
            .field("remote_password", &masked_opt(&self.remote_password))
            .field(
                "remote_secondary_password",
                &masked_opt(&self.remote_secondary_password),
            )
            .field(
                "ssh_private_key_pem",
                &masked_opt(&self.ssh_private_key_pem),
            )
            .field("ssh_passphrase", &masked_opt(&self.ssh_passphrase))
            .finish()
    }
}

fn masked_opt(opt: &Option<SecretBuffer>) -> &'static str {
    if opt.is_some() { "***" } else { "<none>" }
}

/// Complete definition of an authgroup to encrypt and persist.
#[derive(Debug, Clone)]
pub struct AuthgroupDefinition {
    /// Validated authgroup name.
    pub name: AuthgroupName,
    /// Default credentials used for any northbound operator without a specific `umap` entry.
    pub default_map: Option<AuthgroupEntryInput>,
    /// Per-operator credential overrides (`northbound_user -> southbound credentials`).
    pub umap: BTreeMap<String, AuthgroupEntryInput>,
}

/// Non-secret metadata of a single mapping entry (`default-map` or `umap`), safe for
/// RESTCONF/NETCONF `GET`, CLI `show`, and audit logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthgroupEntrySummary {
    /// Southbound username.
    pub remote_name: String,
    /// Whether a primary password is configured.
    pub has_password: bool,
    /// Whether a secondary password is configured.
    pub has_secondary_password: bool,
    /// Whether an SSH private key is configured.
    pub has_ssh_key: bool,
    /// Whether a passphrase accompanies the SSH private key.
    pub has_ssh_passphrase: bool,
    /// Public algorithm identifier of the SSH key (e.g. `"ssh-ed25519"`, `"ssh-rsa"`).
    pub ssh_key_algorithm: Option<String>,
    /// Public key SHA-256 fingerprint (`"SHA256:..."`).
    pub ssh_public_key_fingerprint: Option<String>,
}

/// Non-secret summary of an authgroup read directly from `META_BYTES` without decrypting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthgroupSummary {
    /// Validated authgroup name.
    pub name: AuthgroupName,
    /// Summary of `default-map`, if configured.
    pub default_map: Option<AuthgroupEntrySummary>,
    /// Summaries of `umap` overrides, keyed by northbound username.
    pub umap: BTreeMap<String, AuthgroupEntrySummary>,
}

/// Ephemeral decrypted southbound credentials resolved for a specific connection attempt.
///
/// `Debug` masks all secrets (`***`), and `Drop` scrubs all secret buffers.
pub struct ResolvedAuthgroupCredentials {
    /// Southbound username.
    pub remote_name: String,
    /// Optional primary password.
    pub remote_password: Option<SecretBuffer>,
    /// Optional secondary password.
    pub remote_secondary_password: Option<SecretBuffer>,
    /// Optional in-memory SSH private key PEM.
    pub ssh_private_key_pem: Option<SecretBuffer>,
    /// Optional passphrase for `ssh_private_key_pem`.
    pub ssh_passphrase: Option<SecretBuffer>,
}

impl fmt::Debug for ResolvedAuthgroupCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAuthgroupCredentials")
            .field("remote_name", &self.remote_name)
            .field("remote_password", &masked_opt(&self.remote_password))
            .field(
                "remote_secondary_password",
                &masked_opt(&self.remote_secondary_password),
            )
            .field(
                "ssh_private_key_pem",
                &masked_opt(&self.ssh_private_key_pem),
            )
            .field("ssh_passphrase", &masked_opt(&self.ssh_passphrase))
            .finish()
    }
}

impl ResolvedAuthgroupCredentials {
    /// Converts the resolved credentials into a [`nos_connect::netconf_transport::Authentication`]
    /// without writing anything to disk.
    pub fn to_ssh_authentication(&self, authgroup: &str) -> Result<Authentication, DeviceError> {
        let phrase = self
            .ssh_passphrase
            .as_ref()
            .map(|p| Secret::new(p.expose().to_owned()));
        match (&self.ssh_private_key_pem, &self.remote_password) {
            (Some(key_pem), Some(pwd)) => Ok(Authentication::KeyOrPassword {
                private_key: Secret::new(key_pem.expose().to_owned()),
                phrase,
                password: Secret::new(pwd.expose().to_owned()),
            }),
            (Some(key_pem), None) => Ok(Authentication::KeyPem {
                private_key: Secret::new(key_pem.expose().to_owned()),
                phrase,
            }),
            (None, Some(pwd)) => Ok(Authentication::Password(Secret::new(
                pwd.expose().to_owned(),
            ))),
            (None, None) => Err(DeviceError::InvalidAuthgroup {
                authgroup: authgroup.to_owned(),
                reason: "resolved entry contains neither SSH key nor password".to_owned(),
            }),
        }
    }
}

/// Transactional view over encrypted `authgroup/<name>` annexes in `nos-store`.
#[derive(Debug, Clone, Copy)]
pub struct AuthgroupStore<'m> {
    store: &'m Store,
}

impl<'m> AuthgroupStore<'m> {
    /// Creates an [`AuthgroupStore`] backed by `store`.
    pub fn on(store: &'m Store) -> Self {
        Self { store }
    }

    /// Validates, encrypts with AES-256-GCM + AAD, and atomically persists `definition`
    /// under `authgroup/<name>`.
    pub fn upsert(
        &self,
        definition: &AuthgroupDefinition,
        key: &MasterKey,
        author: &str,
        timestamp: Timestamp,
    ) -> Result<(CommitNumber, AuthgroupSummary), DeviceError> {
        let (encoded, summary) = encode_authgroup(definition, key)?;
        let mut tx = self
            .store
            .writing()
            .map_err(|source| DeviceError::InventoryStorage { source })?;
        tx.add(DeviceChange::Annex {
            key: definition.name.annex_key(),
            bytes: Some(encoded),
        })
        .map_err(|source| DeviceError::InventoryStorage { source })?;
        let commit = tx
            .validate(
                author.to_owned(),
                format!("authgroup : upsert {}", definition.name),
                timestamp,
            )
            .map_err(|source| DeviceError::InventoryStorage { source })?;
        Ok((commit, summary))
    }

    /// Atomically inserts or updates a single mapping (`default-map` when `umap_user` is `None`,
    /// or `umap[user]` when `Some(user)`) inside an existing or new authgroup.
    pub fn upsert_entry(
        &self,
        name: &AuthgroupName,
        umap_user: Option<&str>,
        entry: AuthgroupEntryInput,
        key: &MasterKey,
        author: &str,
        timestamp: Timestamp,
    ) -> Result<(CommitNumber, AuthgroupSummary), DeviceError> {
        if let Some(u) = umap_user {
            validate_local_user(name.as_str(), u)?;
        }
        // Pre-validate the new entry before acquiring the store write lock.
        let _ = validate_and_summarize_entry(name.as_str(), &entry)?;

        let mut tx = self
            .store
            .writing()
            .map_err(|source| DeviceError::InventoryStorage { source })?;

        let existing_bytes = self
            .store
            .read_annex(&name.annex_key())
            .map_err(|source| DeviceError::InventoryStorage { source })?;

        let mut definition = match existing_bytes {
            Some(ref bytes) => {
                let (_sum, def) = decode_authgroup_full(name, bytes, key, None)?;
                def
            }
            None => AuthgroupDefinition {
                name: name.clone(),
                default_map: None,
                umap: BTreeMap::new(),
            },
        };

        match umap_user {
            Some(user) => {
                definition.umap.insert(user.to_owned(), entry);
            }
            None => {
                definition.default_map = Some(entry);
            }
        }

        let (encoded, summary) = encode_authgroup(&definition, key)?;
        tx.add(DeviceChange::Annex {
            key: name.annex_key(),
            bytes: Some(encoded),
        })
        .map_err(|source| DeviceError::InventoryStorage { source })?;
        let commit = tx
            .validate(
                author.to_owned(),
                format!("authgroup : upsert {}", name),
                timestamp,
            )
            .map_err(|source| DeviceError::InventoryStorage { source })?;
        Ok((commit, summary))
    }

    /// Reads the non-secret summary of `name` **without decrypting** (`MasterKey` not required).
    pub fn get_summary(
        &self,
        name: &AuthgroupName,
    ) -> Result<Option<AuthgroupSummary>, DeviceError> {
        let Some(bytes) = self
            .store
            .read_annex(&name.annex_key())
            .map_err(|source| DeviceError::InventoryStorage { source })?
        else {
            return Ok(None);
        };
        decode_authgroup_summary(name, &bytes).map(Some)
    }

    /// Lists non-secret summaries of all stored authgroups, sorted by name, **without decrypting**
    /// (`MasterKey` not required).
    pub fn list_summaries(&self) -> Result<Vec<AuthgroupSummary>, DeviceError> {
        let snapshot = self
            .store
            .reading()
            .map_err(|source| DeviceError::InventoryStorage { source })?;
        let keys = snapshot
            .annex_keys(AUTHGROUP_ANNEX_PREFIX)
            .map_err(|source| DeviceError::InventoryStorage { source })?;

        let mut summaries = Vec::with_capacity(keys.len());
        for annex_key in keys {
            let Some(raw_name) = annex_key.strip_prefix(AUTHGROUP_ANNEX_PREFIX) else {
                continue;
            };
            let name = AuthgroupName::new(raw_name)?;
            if let Some(bytes) = snapshot
                .read_annex(&annex_key)
                .map_err(|source| DeviceError::InventoryStorage { source })?
            {
                summaries.push(decode_authgroup_summary(&name, &bytes)?);
            }
        }
        summaries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(summaries)
    }

    /// Decrypts and resolves southbound credentials for `northbound_user` (`umap` override if
    /// present, otherwise `default-map`).
    pub fn resolve_for_user(
        &self,
        name: &AuthgroupName,
        northbound_user: Option<&str>,
        key: &MasterKey,
        for_device: Option<&DeviceId>,
    ) -> Result<ResolvedAuthgroupCredentials, DeviceError> {
        let bytes = self
            .store
            .read_annex(&name.annex_key())
            .map_err(|source| match for_device {
                Some(dev) => DeviceError::Storage {
                    device: dev.clone(),
                    source,
                },
                None => DeviceError::InventoryStorage { source },
            })?
            .ok_or_else(|| DeviceError::UnknownAuthgroup {
                authgroup: name.as_str().to_owned(),
                device: for_device.cloned(),
            })?;

        let (_summary, mut def) = decode_authgroup_full(name, &bytes, key, for_device)?;

        let chosen = if let Some(user) = northbound_user
            && let Some(entry) = def.umap.remove(user)
        {
            Some(entry)
        } else {
            def.default_map.take()
        };

        let Some(entry) = chosen else {
            return Err(DeviceError::InvalidAuthgroup {
                authgroup: name.as_str().to_owned(),
                reason: match northbound_user {
                    Some(u) => {
                        format!("no umap entry for user '{u}' and no default-map configured")
                    }
                    None => "no default-map configured".to_owned(),
                },
            });
        };

        Ok(ResolvedAuthgroupCredentials {
            remote_name: entry.remote_name,
            remote_password: entry.remote_password,
            remote_secondary_password: entry.remote_secondary_password,
            ssh_private_key_pem: entry.ssh_private_key_pem,
            ssh_passphrase: entry.ssh_passphrase,
        })
    }

    /// Atomically deletes `authgroup/<name>`.
    ///
    /// When `force == false`, inspects all inventory records in the same write transaction and
    /// refuses deletion with [`DeviceError::AuthgroupInUse`] if any device still references
    /// `name`. Returns `Ok(None)` if the authgroup did not exist.
    pub fn delete(
        &self,
        name: &AuthgroupName,
        force: bool,
        author: &str,
        timestamp: Timestamp,
    ) -> Result<Option<CommitNumber>, DeviceError> {
        let mut tx = self
            .store
            .writing()
            .map_err(|source| DeviceError::InventoryStorage { source })?;

        let exists = self
            .store
            .read_annex(&name.annex_key())
            .map_err(|source| DeviceError::InventoryStorage { source })?
            .is_some();
        if !exists {
            return Ok(None);
        }

        if !force {
            let devices_list = crate::inventory::Inventory::on(self.store).list_entries()?;
            let mut referencing = Vec::new();
            for device in devices_list {
                if let CredentialsSource::Authgroup(ref ag) = device.identifiers
                    && ag == name.as_str()
                {
                    referencing.push(device.id);
                }
            }
            if !referencing.is_empty() {
                referencing.sort();
                return Err(DeviceError::AuthgroupInUse {
                    authgroup: name.as_str().to_owned(),
                    devices: referencing,
                });
            }
        }

        tx.add(DeviceChange::Annex {
            key: name.annex_key(),
            bytes: None,
        })
        .map_err(|source| DeviceError::InventoryStorage { source })?;
        let commit = tx
            .validate(
                author.to_owned(),
                format!("authgroup : suppression de {name}"),
                timestamp,
            )
            .map_err(|source| DeviceError::InventoryStorage { source })?;
        Ok(Some(commit))
    }
}

fn validate_local_user(authgroup: &str, user: &str) -> Result<(), DeviceError> {
    if user.trim().is_empty()
        || user.len() > MAX_LOCAL_USER_BYTES
        || user.chars().any(char::is_control)
    {
        return Err(DeviceError::InvalidAuthgroup {
            authgroup: authgroup.to_owned(),
            reason: "umap local user must be 1..=128 characters without control characters"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_and_summarize_entry(
    authgroup: &str,
    entry: &AuthgroupEntryInput,
) -> Result<(AuthgroupEntrySummary, u8), DeviceError> {
    if entry.remote_name.trim().is_empty()
        || entry.remote_name.len() > MAX_REMOTE_NAME_BYTES
        || entry.remote_name.chars().any(char::is_control)
    {
        return Err(DeviceError::InvalidAuthgroup {
            authgroup: authgroup.to_owned(),
            reason: "remote_name must be 1..=256 characters without control characters".to_owned(),
        });
    }

    let mut flags = 0u8;

    if let Some(ref pwd) = entry.remote_password {
        if pwd.is_empty() || pwd.len() > MAX_PASSWORD_BYTES {
            return Err(DeviceError::InvalidAuthgroup {
                authgroup: authgroup.to_owned(),
                reason: "remote_password cannot be empty or exceed 4096 bytes".to_owned(),
            });
        }
        flags |= FLAG_HAS_PASSWORD;
    }

    if let Some(ref sec) = entry.remote_secondary_password {
        if sec.is_empty() || sec.len() > MAX_PASSWORD_BYTES {
            return Err(DeviceError::InvalidAuthgroup {
                authgroup: authgroup.to_owned(),
                reason: "remote_secondary_password cannot be empty or exceed 4096 bytes".to_owned(),
            });
        }
        flags |= FLAG_HAS_SECONDARY_PASSWORD;
    }

    if entry.ssh_passphrase.is_some() && entry.ssh_private_key_pem.is_none() {
        return Err(DeviceError::InvalidAuthgroup {
            authgroup: authgroup.to_owned(),
            reason: "ssh_passphrase requires ssh_private_key_pem".to_owned(),
        });
    }

    if let Some(ref phrase) = entry.ssh_passphrase {
        if phrase.is_empty() || phrase.len() > MAX_PASSWORD_BYTES {
            return Err(DeviceError::InvalidAuthgroup {
                authgroup: authgroup.to_owned(),
                reason: "ssh_passphrase cannot be empty or exceed 4096 bytes".to_owned(),
            });
        }
        flags |= FLAG_HAS_PASSPHRASE;
    }

    let (ssh_key_algorithm, ssh_public_key_fingerprint) =
        if let Some(ref pem) = entry.ssh_private_key_pem {
            if pem.is_empty() || pem.len() > MAX_PRIVATE_KEY_BYTES {
                return Err(DeviceError::InvalidAuthgroup {
                    authgroup: authgroup.to_owned(),
                    reason: "ssh_private_key_pem cannot be empty or exceed 128 KiB".to_owned(),
                });
            }
            let (algo, fp) = inspect_ssh_private_key(
                pem.expose(),
                entry.ssh_passphrase.as_ref().map(SecretBuffer::expose),
            )
            .map_err(|_| DeviceError::InvalidAuthgroup {
                authgroup: authgroup.to_owned(),
                reason: "invalid SSH private key PEM or wrong passphrase".to_owned(),
            })?;
            flags |= FLAG_HAS_SSH_KEY;
            (Some(algo), Some(fp))
        } else {
            (None, None)
        };

    if (flags & (FLAG_HAS_PASSWORD | FLAG_HAS_SSH_KEY)) == 0 {
        return Err(DeviceError::InvalidAuthgroup {
            authgroup: authgroup.to_owned(),
            reason: "entry must configure at least a password or an SSH private key".to_owned(),
        });
    }

    Ok((
        AuthgroupEntrySummary {
            remote_name: entry.remote_name.clone(),
            has_password: (flags & FLAG_HAS_PASSWORD) != 0,
            has_secondary_password: (flags & FLAG_HAS_SECONDARY_PASSWORD) != 0,
            has_ssh_key: (flags & FLAG_HAS_SSH_KEY) != 0,
            has_ssh_passphrase: (flags & FLAG_HAS_PASSPHRASE) != 0,
            ssh_key_algorithm,
            ssh_public_key_fingerprint,
        },
        flags,
    ))
}

fn build_aad(name: &str, meta_bytes: &[u8]) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(AAD_DOMAIN_AUTHGROUP.len() + 4 + name.len() + meta_bytes.len());
    aad.extend_from_slice(AAD_DOMAIN_AUTHGROUP);
    aad.extend_from_slice(&(name.len() as u32).to_le_bytes());
    aad.extend_from_slice(name.as_bytes());
    aad.extend_from_slice(meta_bytes);
    aad
}

/// Encodes and encrypts an [`AuthgroupDefinition`] into its `"NOSAG"` v1 annex representation.
pub fn encode_authgroup(
    definition: &AuthgroupDefinition,
    key: &MasterKey,
) -> Result<(Vec<u8>, AuthgroupSummary), DeviceError> {
    let ag_name = definition.name.as_str();
    if definition.default_map.is_none() && definition.umap.is_empty() {
        return Err(DeviceError::InvalidAuthgroup {
            authgroup: ag_name.to_owned(),
            reason: "authgroup must define at least default-map or one umap entry".to_owned(),
        });
    }
    if definition.umap.len() > MAX_UMAP_ENTRIES {
        return Err(DeviceError::InvalidAuthgroup {
            authgroup: ag_name.to_owned(),
            reason: format!("umap exceeds maximum of {MAX_UMAP_ENTRIES} entries"),
        });
    }

    let mut meta_bytes = Vec::new();
    let mut secrets_bytes = Vec::new();

    write_str(&mut meta_bytes, ag_name);

    let default_summary = match &definition.default_map {
        Some(entry) => {
            let (sum, flags) = validate_and_summarize_entry(ag_name, entry)?;
            meta_bytes.push(1);
            write_entry_meta(&mut meta_bytes, &sum, flags);
            secrets_bytes.push(1);
            write_entry_secrets(&mut secrets_bytes, entry);
            Some(sum)
        }
        None => {
            meta_bytes.push(0);
            secrets_bytes.push(0);
            None
        }
    };

    let umap_count = u32::try_from(definition.umap.len()).map_err(|_| {
        zeroize_vec(&mut secrets_bytes);
        DeviceError::InvalidAuthgroup {
            authgroup: ag_name.to_owned(),
            reason: "too many umap entries".to_owned(),
        }
    })?;
    meta_bytes.extend_from_slice(&umap_count.to_le_bytes());
    secrets_bytes.extend_from_slice(&umap_count.to_le_bytes());

    let mut umap_summaries = BTreeMap::new();
    for (local_user, entry) in &definition.umap {
        if let Err(e) = validate_local_user(ag_name, local_user) {
            zeroize_vec(&mut secrets_bytes);
            return Err(e);
        }
        let (sum, flags) = match validate_and_summarize_entry(ag_name, entry) {
            Ok(v) => v,
            Err(e) => {
                zeroize_vec(&mut secrets_bytes);
                return Err(e);
            }
        };
        write_str(&mut meta_bytes, local_user);
        write_entry_meta(&mut meta_bytes, &sum, flags);

        write_str(&mut secrets_bytes, local_user);
        write_entry_secrets(&mut secrets_bytes, entry);

        umap_summaries.insert(local_user.clone(), sum);
    }

    let aad = build_aad(ag_name, &meta_bytes);
    let cipher_res = seal_with_aad(&secrets_bytes, &aad, key);
    zeroize_vec(&mut secrets_bytes);
    let cipher_bytes = cipher_res?;

    let meta_len = u32::try_from(meta_bytes.len()).map_err(|_| DeviceError::InvalidAuthgroup {
        authgroup: ag_name.to_owned(),
        reason: "metadata exceeds u32 capacity".to_owned(),
    })?;
    let cipher_len =
        u32::try_from(cipher_bytes.len()).map_err(|_| DeviceError::InvalidAuthgroup {
            authgroup: ag_name.to_owned(),
            reason: "ciphertext exceeds u32 capacity".to_owned(),
        })?;

    let mut out = Vec::with_capacity(
        MAGIC_AUTHGROUP.len() + 1 + 4 + meta_bytes.len() + 4 + cipher_bytes.len(),
    );
    out.extend_from_slice(MAGIC_AUTHGROUP);
    out.push(VERSION_AUTHGROUP);
    out.extend_from_slice(&meta_len.to_le_bytes());
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(&cipher_len.to_le_bytes());
    out.extend_from_slice(&cipher_bytes);

    Ok((
        out,
        AuthgroupSummary {
            name: definition.name.clone(),
            default_map: default_summary,
            umap: umap_summaries,
        },
    ))
}

/// Decodes only the non-secret [`AuthgroupSummary`] from `"NOSAG"` v1 bytes (no [`MasterKey`]).
pub fn decode_authgroup_summary(
    expected_name: &AuthgroupName,
    bytes: &[u8],
) -> Result<AuthgroupSummary, DeviceError> {
    let (meta_bytes, _cipher_bytes) = split_envelope(expected_name, bytes, None)?;
    let (summary, _flags_default, _flags_umap) = parse_meta_bytes(expected_name, meta_bytes, None)?;
    Ok(summary)
}

fn decode_authgroup_full(
    expected_name: &AuthgroupName,
    bytes: &[u8],
    key: &MasterKey,
    for_device: Option<&DeviceId>,
) -> Result<(AuthgroupSummary, AuthgroupDefinition), DeviceError> {
    let (meta_bytes, cipher_bytes) = split_envelope(expected_name, bytes, for_device)?;
    let aad = build_aad(expected_name.as_str(), meta_bytes);
    let mut plain_secrets = open_with_aad(cipher_bytes, &aad, key)
        .ok_or_else(|| decryption_error(expected_name, for_device))?;

    let parse_res = (|| {
        let (summary, default_flags, umap_flags) =
            parse_meta_bytes(expected_name, meta_bytes, for_device)?;
        let def = parse_secrets_bytes(
            expected_name,
            &summary,
            default_flags,
            &umap_flags,
            &plain_secrets,
            for_device,
        )?;
        Ok((summary, def))
    })();

    zeroize_vec(&mut plain_secrets);
    parse_res
}

fn decryption_error(name: &AuthgroupName, for_device: Option<&DeviceId>) -> DeviceError {
    let device = match for_device {
        Some(d) => d.clone(),
        None => DeviceId::new(name.as_str()).unwrap_or_else(|_| {
            // `AuthgroupName` has the exact same charset/length bounds as `DeviceId`.
            unreachable!("AuthgroupName is always a valid DeviceId")
        }),
    };
    DeviceError::DecryptionImpossible { device }
}

fn split_envelope<'a>(
    expected_name: &AuthgroupName,
    bytes: &'a [u8],
    for_device: Option<&DeviceId>,
) -> Result<(&'a [u8], &'a [u8]), DeviceError> {
    let err = || decryption_error(expected_name, for_device);
    let mut r = SliceReader::new(bytes);
    let magic = r.read_bytes(5).ok_or_else(err)?;
    if magic != MAGIC_AUTHGROUP {
        return Err(err());
    }
    let version = r.read_u8().ok_or_else(err)?;
    if version != VERSION_AUTHGROUP {
        return Err(err());
    }
    let meta_len = r.read_u32().ok_or_else(err)? as usize;
    let meta_bytes = r.read_bytes(meta_len).ok_or_else(err)?;
    let cipher_len = r.read_u32().ok_or_else(err)? as usize;
    if cipher_len < 28 {
        return Err(err());
    }
    let cipher_bytes = r.read_bytes(cipher_len).ok_or_else(err)?;
    if !r.is_at_end() {
        return Err(err());
    }
    Ok((meta_bytes, cipher_bytes))
}

type ParsedMeta = (AuthgroupSummary, Option<u8>, BTreeMap<String, u8>);

fn parse_meta_bytes(
    expected_name: &AuthgroupName,
    meta_bytes: &[u8],
    for_device: Option<&DeviceId>,
) -> Result<ParsedMeta, DeviceError> {
    let err = || decryption_error(expected_name, for_device);
    let mut r = SliceReader::new(meta_bytes);
    let stored_name = r.read_str().ok_or_else(err)?;
    if stored_name != expected_name.as_str() {
        return Err(err());
    }
    let has_default = r.read_u8().ok_or_else(err)?;
    let (default_map, default_flags) = match has_default {
        0 => (None, None),
        1 => {
            let (entry, flags) = read_entry_meta(&mut r).ok_or_else(err)?;
            (Some(entry), Some(flags))
        }
        _ => return Err(err()),
    };

    let umap_count = r.read_u32().ok_or_else(err)? as usize;
    if umap_count > MAX_UMAP_ENTRIES || umap_count > r.remaining() / 4 {
        return Err(err());
    }
    let mut umap = BTreeMap::new();
    let mut umap_flags = BTreeMap::new();
    let mut prev_user: Option<String> = None;
    for _ in 0..umap_count {
        let user = r.read_str().ok_or_else(err)?;
        if user.is_empty()
            || user.len() > MAX_LOCAL_USER_BYTES
            || user.chars().any(char::is_control)
        {
            return Err(err());
        }
        if let Some(ref prev) = prev_user
            && &user <= prev
        {
            return Err(err());
        }
        prev_user = Some(user.clone());
        let (entry, flags) = read_entry_meta(&mut r).ok_or_else(err)?;
        umap.insert(user.clone(), entry);
        umap_flags.insert(user, flags);
    }

    if !r.is_at_end() {
        return Err(err());
    }

    Ok((
        AuthgroupSummary {
            name: expected_name.clone(),
            default_map,
            umap,
        },
        default_flags,
        umap_flags,
    ))
}

fn parse_secrets_bytes(
    expected_name: &AuthgroupName,
    summary: &AuthgroupSummary,
    default_flags: Option<u8>,
    umap_flags: &BTreeMap<String, u8>,
    secrets_bytes: &[u8],
    for_device: Option<&DeviceId>,
) -> Result<AuthgroupDefinition, DeviceError> {
    let err = || decryption_error(expected_name, for_device);
    let mut r = SliceReader::new(secrets_bytes);

    let has_default = r.read_u8().ok_or_else(err)?;
    let default_map = match (has_default, &summary.default_map, default_flags) {
        (0, None, None) => None,
        (1, Some(sum), Some(flags)) => {
            Some(read_entry_secrets(&mut r, &sum.remote_name, flags).ok_or_else(err)?)
        }
        _ => return Err(err()),
    };

    let umap_count = r.read_u32().ok_or_else(err)? as usize;
    if umap_count != summary.umap.len() {
        return Err(err());
    }
    let mut umap = BTreeMap::new();
    for (expected_user, sum) in &summary.umap {
        let user = r.read_str().ok_or_else(err)?;
        if &user != expected_user {
            return Err(err());
        }
        let flags = *umap_flags.get(&user).ok_or_else(err)?;
        let entry = read_entry_secrets(&mut r, &sum.remote_name, flags).ok_or_else(err)?;
        umap.insert(user, entry);
    }

    if !r.is_at_end() {
        return Err(err());
    }

    Ok(AuthgroupDefinition {
        name: expected_name.clone(),
        default_map,
        umap,
    })
}

fn write_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(1);
            write_str(buf, s);
        }
        None => buf.push(0),
    }
}

fn write_opt_secret(buf: &mut Vec<u8>, opt: Option<&SecretBuffer>) {
    match opt {
        Some(sec) => {
            buf.push(1);
            write_str(buf, sec.expose());
        }
        None => buf.push(0),
    }
}

fn write_entry_meta(buf: &mut Vec<u8>, sum: &AuthgroupEntrySummary, flags: u8) {
    write_str(buf, &sum.remote_name);
    buf.push(flags);
    write_opt_str(buf, sum.ssh_key_algorithm.as_deref());
    write_opt_str(buf, sum.ssh_public_key_fingerprint.as_deref());
}

fn write_entry_secrets(buf: &mut Vec<u8>, entry: &AuthgroupEntryInput) {
    write_opt_secret(buf, entry.remote_password.as_ref());
    write_opt_secret(buf, entry.remote_secondary_password.as_ref());
    write_opt_secret(buf, entry.ssh_private_key_pem.as_ref());
    write_opt_secret(buf, entry.ssh_passphrase.as_ref());
}

fn read_entry_meta(r: &mut SliceReader<'_>) -> Option<(AuthgroupEntrySummary, u8)> {
    let remote_name = r.read_str()?;
    if remote_name.is_empty()
        || remote_name.len() > MAX_REMOTE_NAME_BYTES
        || remote_name.chars().any(char::is_control)
    {
        return None;
    }
    let flags = r.read_u8()?;
    if (flags & !KNOWN_FLAGS_MASK) != 0 {
        return None;
    }
    let ssh_key_algorithm = r.read_opt_str()?;
    let ssh_public_key_fingerprint = r.read_opt_str()?;
    let has_ssh_key = (flags & FLAG_HAS_SSH_KEY) != 0;
    if has_ssh_key != ssh_key_algorithm.is_some()
        || has_ssh_key != ssh_public_key_fingerprint.is_some()
    {
        return None;
    }
    Some((
        AuthgroupEntrySummary {
            remote_name,
            has_password: (flags & FLAG_HAS_PASSWORD) != 0,
            has_secondary_password: (flags & FLAG_HAS_SECONDARY_PASSWORD) != 0,
            has_ssh_key,
            has_ssh_passphrase: (flags & FLAG_HAS_PASSPHRASE) != 0,
            ssh_key_algorithm,
            ssh_public_key_fingerprint,
        },
        flags,
    ))
}

fn read_entry_secrets(
    r: &mut SliceReader<'_>,
    remote_name: &str,
    flags: u8,
) -> Option<AuthgroupEntryInput> {
    let remote_password = r.read_opt_secret()?;
    let remote_secondary_password = r.read_opt_secret()?;
    let ssh_private_key_pem = r.read_opt_secret()?;
    let ssh_passphrase = r.read_opt_secret()?;

    if ((flags & FLAG_HAS_PASSWORD) != 0) != remote_password.is_some()
        || ((flags & FLAG_HAS_SECONDARY_PASSWORD) != 0) != remote_secondary_password.is_some()
        || ((flags & FLAG_HAS_SSH_KEY) != 0) != ssh_private_key_pem.is_some()
        || ((flags & FLAG_HAS_PASSPHRASE) != 0) != ssh_passphrase.is_some()
    {
        return None;
    }

    Some(AuthgroupEntryInput {
        remote_name: remote_name.to_owned(),
        remote_password,
        remote_secondary_password,
        ssh_private_key_pem,
        ssh_passphrase,
    })
}

struct SliceReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn is_at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn read_u8(&mut self) -> Option<u8> {
        self.read_bytes(1).map(|b| b[0])
    }

    fn read_u32(&mut self) -> Option<u32> {
        let b = self.read_bytes(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_str(&mut self) -> Option<String> {
        let len = self.read_u32()? as usize;
        let b = self.read_bytes(len)?;
        std::str::from_utf8(b).ok().map(str::to_owned)
    }

    fn read_opt_str(&mut self) -> Option<Option<String>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => self.read_str().map(Some),
            _ => None,
        }
    }

    fn read_opt_secret(&mut self) -> Option<Option<SecretBuffer>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => self.read_str().map(SecretBuffer::new).map(Some),
            _ => None,
        }
    }
}
