//! Inventory of devices (WP105 contract, J1).
//!
//! The inventory is the list of managed devices (`NSO-DEVICE-ARBRE-01`). It is **persisted in
//! `nos-store`**: each addition or removal is a log commit carrying a change `DeviceChange::Record`.
//! The record is encoded by [`encode_record`] (deterministic format described below, with
//! no new dependency) and never contains **a secret**: only the **names** of
//! the environment variables carrying the user and the password appear in it
//! (J1; credential encryption is planned for J2, WP215).
//!
//! ## Rules
//!
//! - The name is a `DeviceId` (1 to 64 characters from `[A-Za-z0-9._-]`, never `/`);
//!   it serves as the key in the store. A refused name gives [`DeviceError::InvalidName`].
//! - The name is unique and case-sensitive
//!   (`NSO-DEVICE-ARBRE-02`); a duplicate gives [`DeviceError::Duplicate`].
//! - `host` is mandatory (`NSO-DEVICE-ARBRE-03`); `port` is 830 by default (`NSO-DEVICE-ARBRE-04`,
//!   [`DEFAULT_PORT`]); `profile` designates the device type and the southbound
//!   protocol (`NSO-DEVICE-ARBRE-05`): in J1, the name of a profile of `nos-connect`.
//! - No limit on the number of devices. J1 exercises only one.
//! - `capabilities` is the list of URIs of the last `<hello>` received (empty before
//!   the first successful connection). It serves to compute the `EffectiveSettings`
//!   **without connection** (`nos-connect` contract §6.2): see [`Device::offline_settings`] and [`Inventory::memorize_capabilities`].
//!
//! ## Validation (`Device::validate`, called by `add`)
//!
//! In this order, the first violated rule gives [`DeviceError::InventoryInvalid`]:
//! 1. `host`: 1 to 255 bytes, no control character, no space nor `/`;
//! 2. `port`: different from 0;
//! 3. `profile`: non-empty;
//! 4. variable names (user, password): `[A-Za-z_][A-Za-z0-9_]*` form;
//! 5. `fingerprint_host`: non-empty, without control character (the **format** `SHA256:…` is checked by
//!    `nos-connect` before any connection; M5 does not check it, to avoid duplicating the rule);
//! 6. `capabilities`: no empty entry, no control character. This check applies only to
//!    `add`: the capabilities coming from M6 (synchronization, `memorize_capabilities`) are accepted
//!    as they are, so that a successful synchronization never fails afterwards.
//!
//! ## Record format (version 1)
//!
//! ```text
//! "NOSEQ" (5 octets) | version u8 = 1
//! id : text | hote : text | port : u16 little-endian | profil : text
//! source : tag u8 (1 = Environment) then utilisateur : text, mot_de_passe : text
//! empreinte_hote : text | n : u32 little-endian | n × text (capacites)
//! text = length u32 little-endian, then UTF-8 bytes
//! ```
//!
//! No byte after the last capability. Source tag 2 (J2, WP203):
//! encrypted credentials, `2 | n u32 little-endian | n bytes` instead of `user` and `password`; tags 3 and
//! above are reserved; a record without encrypted credentials keeps
//! the J1 bytes (tag 1). The decoder never reserves memory based on
//! an announced length (`n` is bounded by the remaining bytes). A
//! byte that does not respect the format gives [`DeviceError::CorruptRecord`], never a `panic!`.
//!
//! ## Atomicity
//!
//! `add`, `remove` and `memorize_capabilities` perform their check **and** their write under a single
//! store write transaction. Procedure: open `Store::writing()`, read the record by `Store::read_record` **in
//! the same thread**, then `TransactionWrite::add` and `validate` (the store refuses a second write in
//! the same thread and waits for the one of another thread: two concurrent
//! additions of the same name, only one succeeds). M5 calls the store directly
//! (short blocking calls): the caller provides a multi-threaded tokio runtime.
//!
//! ```no_run
//! use nos_devices::inventory::{CredentialsSource, Device, Inventory};
//! use nos_store::engine::{Store, Timestamp};
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let store = Store::in_memory()?;
//! let inventory = Inventory::on(&store);
//! let r1 = Device::new(
//!     "r1",
//!     "192.0.2.10",
//!     "nokia-sros",
//!     CredentialsSource::Environment {
//!         user: "NOS_R1_UTILISATEUR".to_owned(),
//!         password: "NOS_R1_MOT_DE_PASSE".to_owned(),
//!     },
//!     "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
//! )?;
//! inventory.add(r1, &["nokia-sros".to_owned()], "alice", Timestamp(1_700_000_000_000))?;
//! assert_eq!(inventory.list_entries()?.len(), 1);
//! # Ok(()) }
//! ```

use std::fmt;

use nos_connect::netconf_client::Capabilities;
use nos_connect::netconf_transport::{
    Authentication, HostVerification, NETCONF_DEFAULT_PORT, Secret, SshTarget,
};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::diff::diff;
use nos_data::tree::DataTree;
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, Store, Timestamp};

use crate::errors::DeviceError;
use crate::identifiers::{EncryptedCredentials, MasterKey};

/// Default NETCONF port (830, `NSO-DEVICE-ARBRE-04`).
pub const DEFAULT_PORT: u16 = NETCONF_DEFAULT_PORT;

const MAGIC_RECORD: &[u8; 5] = b"NOSEQ";
const VERSION_RECORD: u8 = 1;
const VERSION_RECORD_NED_ID: u8 = 2;
const TAG_SOURCE_ENVIRONMENT: u8 = 1;
/// Encrypted credentials record tag (J2, WP203): `2 | n u32 LE | n bytes` (nonce, ciphertext, tag).
const TAG_SOURCE_DIGITS: u8 = 2;
/// Named encrypted authgroup reference tag (F2, WP-F2-3): `3 | authgroup_name: text`.
const TAG_SOURCE_AUTHGROUP: u8 = 3;

/// Checks the validity of an environment variable name: `[A-Za-z_][A-Za-z0-9_]*`.
fn is_valid_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Where the device's SSH user and password come from.
///
/// J1: only environment variables (catalog §6.8). This
/// type carries only variable **names**; its `Debug` and
/// `Display` never display a value (they are not read here).
///
/// ```
/// use nos_devices::inventory::CredentialsSource;
///
/// let s = CredentialsSource::Environment {
///     user: "NOS_U".to_owned(),
///     password: "NOS_P".to_owned(),
/// };
/// assert_eq!(s.to_string(), "environment variables NOS_U (user) and NOS_P (password)");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialsSource {
    /// Environment variables read at connection time.
    Environment {
        /// Name of the variable carrying the user.
        user: String,
        /// Name of the variable carrying the password.
        password: String,
    },
    /// **J2**: encrypted user and password (AES-256-GCM, see `identifiers`),
    /// stored in the record (tag 2). `Debug` writes only a size.
    Digits(EncryptedCredentials),
    /// **F2**: reference to a named southbound authentication group stored in
    /// `authgroup/<name>` annex (tag 3). Carries only the group name, never a secret.
    Authgroup(String),
}

impl fmt::Display for CredentialsSource {
    /// `environment variables <U> (user) and <P> (password)`: names, never
    /// values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CredentialsSource::Environment { user, password } => write!(
                f,
                "environment variables {user} (user) and {password} (password)"
            ),
            CredentialsSource::Digits(_) => f.write_str("encrypted credentials"),
            CredentialsSource::Authgroup(name) => write!(f, "authgroup {name}"),
        }
    }
}

/// Modification of a device record (`Inventory::modify`). Each `Some` field replaces
/// the current value; `None` leaves it **as is** (identical bytes).
/// `Default`: no change. Capabilities are not modified here (`memorize_capabilities`).
///
/// `Debug` never writes a secret byte (`CredentialsSource::Digits` writes only a size).
///
/// ```
/// use nos_devices::inventory::DeviceModification;
///
/// let m = DeviceModification { port: Some(2022), ..DeviceModification::default() };
/// assert!(m.host.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceModification {
    /// New address (same rules as `Device::validate`).
    pub host: Option<String>,
    /// New port (≠ 0).
    pub port: Option<u16>,
    /// New profile (must appear in `known_profiles`).
    pub profile: Option<String>,
    /// New host key fingerprint.
    pub fingerprint_host: Option<String>,
    /// New credentials source (typically
    /// `CredentialsSource::Digits`, produced by `encrypt`).
    pub identifiers: Option<CredentialsSource>,
}

/// A device record of the inventory.
///
/// No field carries a secret. `Debug`
/// is derived and `Display` writes `<id> (<host>:<port>, profile <profile>)`.
///
/// ```no_run
/// use nos_devices::inventory::{Device, CredentialsSource};
///
/// # fn example() -> Result<(), nos_devices::errors::DeviceError> {
/// let r1 = Device::new(
///     "r1",
///     "192.0.2.10",
///     "nokia-sros",
///     CredentialsSource::Environment {
///         user: "NOS_R1_UTILISATEUR".to_owned(),
///         password: "NOS_R1_MOT_DE_PASSE".to_owned(),
///     },
///     "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
/// )?
/// .with_port(2022);
/// assert_eq!(r1.port, 2022);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Unique name (store key).
    pub id: DeviceId,
    /// IP address or host name of the management interface (`NSO-DEVICE-ARBRE-03`).
    pub host: String,
    /// TCP port; 830 by default.
    pub port: u16,
    /// Name of the device `nos-connect` profile.
    pub profile: String,
    /// Where the user and password come from (variable names).
    pub identifiers: CredentialsSource,
    /// Expected SSH host key fingerprint, in OpenSSH format (`SHA256:…`). The host
    /// key is always checked before authentication (`nos-connect`, invariant C3).
    pub fingerprint_host: String,
    /// URIs of the capabilities of the last `<hello>` received, in the order
    /// received; empty before the first successful connection.
    pub capabilities: Vec<String>,
}

impl Device {
    /// Builds a record: port [`DEFAULT_PORT`], `capabilities` empty. Validates the
    /// name with [`device_name`]; does **not** validate the other fields
    /// (that is the role of [`Device::validate`], called by `Inventory::add`).
    ///
    /// # Errors
    ///
    /// [`DeviceError::InvalidName`] (empty name, more than 64 characters,
    /// or with a character outside `[A-Za-z0-9._-]`).
    ///
    /// ```no_run
    /// use nos_devices::inventory::{Device, CredentialsSource, DEFAULT_PORT};
    ///
    /// # fn example() -> Result<(), nos_devices::errors::DeviceError> {
    /// let r1 = Device::new(
    ///     "r1",
    ///     "192.0.2.10",
    ///     "nokia-sros",
    ///     CredentialsSource::Environment {
    ///         user: "NOS_U".to_owned(),
    ///         password: "NOS_P".to_owned(),
    ///     },
    ///     "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
    /// )?;
    /// assert_eq!(r1.port, DEFAULT_PORT);
    /// assert!(r1.capabilities.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn new(
        name: &str,
        host: &str,
        profile: &str,
        identifiers: CredentialsSource,
        fingerprint_host: &str,
    ) -> Result<Device, DeviceError> {
        let id = device_name(name)?;
        Ok(Device {
            id,
            host: host.to_owned(),
            port: DEFAULT_PORT,
            profile: profile.to_owned(),
            identifiers,
            fingerprint_host: fingerprint_host.to_owned(),
            capabilities: Vec::new(),
        })
    }

    /// Replaces the port.
    ///
    /// ```no_run
    /// # fn example(r1: nos_devices::inventory::Device) {
    /// let r1 = r1.with_port(2022);
    /// assert_eq!(r1.port, 2022);
    /// # }
    /// ```
    pub fn with_port(mut self, port: u16) -> Device {
        self.port = port;
        self
    }

    /// Replaces the capabilities of the last `<hello>`.
    ///
    /// ```no_run
    /// # fn example(r1: nos_devices::inventory::Device) {
    /// let r1 = r1.with_capabilities(vec!["urn:ietf:params:netconf:base:1.1".to_owned()]);
    /// assert_eq!(r1.capabilities.len(), 1);
    /// # }
    /// ```
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Device {
        self.capabilities = capabilities;
        self
    }

    /// Checks the fields (rules and order: module documentation).
    ///
    /// # Errors
    ///
    /// [`DeviceError::InventoryInvalid`], of which `reason` begins with `device <id> :`.
    ///
    /// ```no_run
    /// # fn example(r1: nos_devices::inventory::Device) -> Result<(), nos_devices::errors::DeviceError> {
    /// r1.with_port(0).validate().unwrap_err();
    /// # Ok(()) }
    /// ```
    pub fn validate(&self) -> Result<(), DeviceError> {
        let host_bytes = self.host.as_bytes();
        if host_bytes.is_empty()
            || host_bytes.len() > 255
            || self
                .host
                .chars()
                .any(|c| c.is_control() || c == ' ' || c == '/')
        {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("device {} : invalid host", self.id),
            });
        }

        if self.port == 0 {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("device {} : port 0 forbidden", self.id),
            });
        }

        if self.profile.is_empty() {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("device {} : empty profile name", self.id),
            });
        }

        match &self.identifiers {
            CredentialsSource::Environment { user, password } => {
                if !is_valid_variable_name(user) {
                    return Err(DeviceError::InventoryInvalid {
                        reason: format!("device {} : invalid user variable « {user} »", self.id),
                    });
                }
                if !is_valid_variable_name(password) {
                    return Err(DeviceError::InventoryInvalid {
                        reason: format!(
                            "device {} : invalid password variable « {password} »",
                            self.id
                        ),
                    });
                }
            }
            // J2: an encrypted value has no format to check here (checked at decryption).
            CredentialsSource::Digits(_) => {}
            CredentialsSource::Authgroup(name) => {
                if !crate::authgroups::is_valid_authgroup_name(name) {
                    return Err(DeviceError::InventoryInvalid {
                        reason: format!("device {} : invalid authgroup name « {name} »", self.id),
                    });
                }
            }
        }

        if self.fingerprint_host.is_empty() || self.fingerprint_host.chars().any(|c| c.is_control())
        {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("device {} : invalid host fingerprint", self.id),
            });
        }

        if self
            .capabilities
            .iter()
            .any(|c| c.is_empty() || c.chars().any(|cur_path| cur_path.is_control()))
        {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("device {} : invalid capability", self.id),
            });
        }

        Ok(())
    }

    /// Computes the effective settings **without connection**, from the
    /// capabilities stored at the last `<hello>`: `Capabilities::from_uris(&self.capabilities)` then `profile.effective_settings(..)`. Pure
    /// function, no I/O. The result is the one the session would have
    /// produced (contract `nos-connect` §6.2: both paths give the same settings)
    /// as long as the device's capabilities have not changed.
    ///
    /// # Errors
    ///
    /// In this order: [`DeviceError::IncompatibleProfile`] if `profile.name != self.profile`;
    /// [`DeviceError::UnknownCapabilities`] if `capabilities` is empty; then, for an error of
    /// `nos-connect` (malformed capability, target `candidate` without `:candidate`…),
    /// [`DeviceError::from_connection`].
    ///
    /// ```no_run
    /// # use nos_connect::profile::DeviceProfile;
    /// # fn example(r1: nos_devices::inventory::Device, profile: DeviceProfile) -> Result<(), nos_devices::errors::DeviceError> {
    /// let settings = r1.offline_settings(&profile)?;
    /// println!("{:?}", settings.defaults_mode);
    /// # Ok(()) }
    /// ```
    pub fn offline_settings(
        &self,
        profile: &DeviceProfile,
    ) -> Result<EffectiveSettings, DeviceError> {
        if profile.name != self.profile {
            return Err(DeviceError::IncompatibleProfile {
                device: self.id.clone(),
                reason: format!(
                    "profile « {} » differs from the record « {} »",
                    profile.name, self.profile
                ),
            });
        }

        // Without NETCONF there is no `<hello>`: the settings come from the profile itself.
        if !matches!(
            profile.transport_principal(),
            nos_connect::profile::ProfileTransport::Netconf(_)
        ) {
            return profile
                .effective_settings_without_netconf()
                .map_err(|e| DeviceError::from_connection(self.id.clone(), e));
        }

        if self.capabilities.is_empty() {
            return Err(DeviceError::UnknownCapabilities {
                device: self.id.clone(),
            });
        }

        let caps = Capabilities::from_uris(&self.capabilities)
            .map_err(|e| DeviceError::from_connection(self.id.clone(), e))?;

        let settings = profile
            .effective_settings(&caps)
            .map_err(|e| DeviceError::from_connection(self.id.clone(), e))?;

        Ok(settings)
    }
}

impl fmt::Display for Device {
    /// `<id> (<host>:<port>, profile <profile>)`. No secret, no variable name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}:{}, profile {})",
            self.id, self.host, self.port, self.profile
        )
    }
}

/// Validates a device name with `DeviceId::new`.
///
/// # Errors
///
/// [`DeviceError::InvalidName`] with the received name and the reason for `nos-store`.
///
/// ```no_run
/// use nos_devices::inventory::device_name;
///
/// assert!(device_name("routeur-1").is_ok());
/// assert!(device_name("a/b").is_err());
/// ```
pub fn device_name(name: &str) -> Result<DeviceId, DeviceError> {
    DeviceId::new(name).map_err(|e| DeviceError::InvalidName {
        name: name.to_owned(),
        reason: e.to_string(),
    })
}

fn write_text(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len() as u32;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn valid_ned_id(value: &str) -> bool {
    if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return false;
    }
    let Some((namespace, name)) = value.rsplit_once(':') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    !namespace.is_empty()
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Encodes a record (format: see the module documentation). Deterministic: same fields, same bytes.
/// Checks nothing (see [`Device::validate`]).
///
/// ```no_run
/// # fn example(r1: &nos_devices::inventory::Device) -> Result<(), nos_devices::errors::DeviceError> {
/// use nos_devices::inventory::{decode_record, encode_record};
/// let bytes = encode_record(r1);
/// assert_eq!(&decode_record(&r1.id, &bytes)?, r1);
/// # Ok(()) }
/// ```
pub fn encode_record(device: &Device) -> Vec<u8> {
    encode_record_with_ned_id(device, None)
}

pub(crate) fn encode_record_with_ned_id(device: &Device, ned_id: Option<&str>) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(MAGIC_RECORD);
    buf.push(if ned_id.is_some() {
        VERSION_RECORD_NED_ID
    } else {
        VERSION_RECORD
    });
    write_text(&mut buf, device.id.as_str());
    write_text(&mut buf, &device.host);
    buf.extend_from_slice(&device.port.to_le_bytes());
    write_text(&mut buf, &device.profile);
    match &device.identifiers {
        CredentialsSource::Environment { user, password } => {
            buf.push(TAG_SOURCE_ENVIRONMENT);
            write_text(&mut buf, user);
            write_text(&mut buf, password);
        }
        CredentialsSource::Digits(digits) => {
            buf.push(TAG_SOURCE_DIGITS);
            buf.extend_from_slice(&(digits.bytes().len() as u32).to_le_bytes());
            buf.extend_from_slice(digits.bytes());
        }
        CredentialsSource::Authgroup(name) => {
            buf.push(TAG_SOURCE_AUTHGROUP);
            write_text(&mut buf, name);
        }
    }
    write_text(&mut buf, &device.fingerprint_host);
    let n = device.capabilities.len() as u32;
    buf.extend_from_slice(&n.to_le_bytes());
    for cap in &device.capabilities {
        write_text(&mut buf, cap);
    }
    if let Some(ned_id) = ned_id {
        write_text(&mut buf, ned_id);
    }
    buf
}

struct RecordReader<'a> {
    id_expected: &'a DeviceId,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RecordReader<'a> {
    fn new(id_expected: &'a DeviceId, bytes: &'a [u8]) -> Self {
        RecordReader {
            id_expected,
            bytes,
            pos: 0,
        }
    }

    fn error(&self, reason: impl Into<String>) -> DeviceError {
        DeviceError::CorruptRecord {
            device: self.id_expected.clone(),
            reason: reason.into(),
        }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], DeviceError> {
        if self
            .pos
            .checked_add(n)
            .is_none_or(|end| end > self.bytes.len())
        {
            return Err(self.error("unexpected truncation"));
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.bytes[start..self.pos])
    }

    fn read_u8(&mut self) -> Result<u8, DeviceError> {
        let b = self.read_bytes(1)?;
        Ok(b[0])
    }

    fn read_u16(&mut self) -> Result<u16, DeviceError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, DeviceError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_text(&mut self) -> Result<String, DeviceError> {
        let len = self.read_u32()? as usize;
        let b = self.read_bytes(len)?;
        std::str::from_utf8(b)
            .map(|s| s.to_owned())
            .map_err(|e| self.error(format!("invalid UTF-8: {e}")))
    }
}

/// Decodes a record read under the key `id`.
///
/// # Errors
///
/// [`DeviceError::CorruptRecord`] (with `id`): unknown magic or version, unknown source tag,
/// length exceeding the remaining bytes, invalid UTF-8, extra
/// bytes, or a name in the record different from `id`. Never `panic!`.
///
/// ```no_run
/// use nos_devices::inventory::decode_record;
/// use nos_store::engine::DeviceId;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let id = DeviceId::new("r1")?;
/// assert!(decode_record(&id, b"not a record").is_err());
/// # Ok(()) }
/// ```
pub fn decode_record(id: &DeviceId, bytes: &[u8]) -> Result<Device, DeviceError> {
    decode_record_with_ned_id(id, bytes).map(|(device, _)| device)
}

pub(crate) fn decode_record_with_ned_id(
    id: &DeviceId,
    bytes: &[u8],
) -> Result<(Device, Option<String>), DeviceError> {
    let mut reader = RecordReader::new(id, bytes);

    let magic = reader.read_bytes(5)?;
    if magic != MAGIC_RECORD {
        return Err(reader.error("invalid magic"));
    }

    let version = reader.read_u8()?;
    if version != VERSION_RECORD && version != VERSION_RECORD_NED_ID {
        return Err(reader.error(format!("unknown format version: {version}")));
    }

    let read_name = reader.read_text()?;
    if read_name != id.as_str() {
        return Err(reader.error(format!(
            "name read « {read_name} » differs from the expected identifier « {id} »"
        )));
    }

    let host = reader.read_text()?;
    let port = reader.read_u16()?;
    let profile = reader.read_text()?;

    let tag_source = reader.read_u8()?;
    let identifiers = match tag_source {
        TAG_SOURCE_ENVIRONMENT => {
            let user = reader.read_text()?;
            let password = reader.read_text()?;
            CredentialsSource::Environment { user, password }
        }
        TAG_SOURCE_DIGITS => {
            let n = reader.read_u32()? as usize;
            let value = reader.read_bytes(n)?.to_vec();
            CredentialsSource::Digits(EncryptedCredentials::from_bytes(value))
        }
        TAG_SOURCE_AUTHGROUP => {
            let name = reader.read_text()?;
            if !crate::authgroups::is_valid_authgroup_name(&name) {
                return Err(reader.error(format!("invalid authgroup name: '{name}'")));
            }
            CredentialsSource::Authgroup(name)
        }
        other => {
            return Err(reader.error(format!("unknown credentials source tag: {other}")));
        }
    };

    let fingerprint_host = reader.read_text()?;
    let n = reader.read_u32()? as usize;
    let remaining_bytes = reader.bytes.len() - reader.pos;
    if n > remaining_bytes / 4 {
        return Err(reader.error("number of capabilities disproportionate to the remaining bytes"));
    }

    let mut capabilities = Vec::with_capacity(n);
    for _ in 0..n {
        capabilities.push(reader.read_text()?);
    }

    let ned_id = if version == VERSION_RECORD_NED_ID {
        Some(reader.read_text()?)
    } else {
        None
    };

    if reader.pos != reader.bytes.len() {
        return Err(reader.error("extra bytes after the end of the record"));
    }

    Ok((
        Device {
            id: id.clone(),
            host,
            port,
            profile,
            identifiers,
            fingerprint_host,
            capabilities,
        },
        ned_id,
    ))
}

/// View on the store that holds the inventory. Freely copyable (a reference).
///
/// ```no_run
/// use nos_devices::inventory::Inventory;
/// use nos_store::engine::Store;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let store = Store::in_memory()?;
/// let inventory = Inventory::on(&store);
/// assert!(inventory.list_entries()?.is_empty());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Inventory<'m> {
    store: &'m Store,
}

impl<'m> Inventory<'m> {
    /// Opens a store's inventory. Reads nothing.
    ///
    /// ```no_run
    /// # fn example(store: &nos_store::engine::Store) {
    /// let _inventaire = nos_devices::inventory::Inventory::on(store);
    /// # }
    /// ```
    pub fn on(store: &'m Store) -> Inventory<'m> {
        Inventory { store }
    }

    /// The underlying store.
    ///
    /// ```no_run
    /// # fn example(inventory: nos_devices::inventory::Inventory<'_>) {
    /// let _dernier = inventory.store().last_commit();
    /// # }
    /// ```
    pub fn store(&self) -> &'m Store {
        self.store
    }

    /// Adds a device: **one commit** to the log, message `inventory : addition de <id>`.
    ///
    /// Order of checks: [`Device::validate`] (`InventoryInvalid`); profile absent from `known_profiles` (`UnknownProfile`,
    /// which returns the received list, `NSO-DEVICE-ARBRE-05`); name already present
    /// (`Duplicate`, the first device stays unchanged). Name checks took
    /// place at construction (`InvalidName`). Secrets are not read. On error,
    /// nothing is written. `known_profiles` comes from `ProfileRegistry::names()` (`nos-connect`).
    ///
    /// # Errors
    ///
    /// Those above, plus [`DeviceError::Storage`] (write, read).
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{Device, Inventory};
    /// # use nos_store::engine::Timestamp;
    /// # fn example(inv: Inventory<'_>, r1: Device) -> Result<(), nos_devices::errors::DeviceError> {
    /// let number_value = inv.add(r1, &["nokia-sros".to_owned()], "alice", Timestamp(1))?;
    /// println!("commit {number_value}");
    /// # Ok(()) }
    /// ```
    pub fn add(
        &self,
        device: Device,
        known_profiles: &[String],
        author: &str,
        timestamp: Timestamp,
    ) -> Result<CommitNumber, DeviceError> {
        self.add_inner(device, known_profiles, author, timestamp, None)
    }

    /// Adds a device and its NETCONF NED identity in one inventory commit.
    pub fn add_with_ned_id(
        &self,
        device: Device,
        ned_id: &str,
        known_profiles: &[String],
        author: &str,
        timestamp: Timestamp,
    ) -> Result<CommitNumber, DeviceError> {
        if !valid_ned_id(ned_id) {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("device {} : invalid ned-id", device.id),
            });
        }
        self.add_inner(device, known_profiles, author, timestamp, Some(ned_id))
    }

    fn add_inner(
        &self,
        device: Device,
        known_profiles: &[String],
        author: &str,
        timestamp: Timestamp,
        ned_id: Option<&str>,
    ) -> Result<CommitNumber, DeviceError> {
        device.validate()?;

        if !known_profiles.contains(&device.profile) {
            return Err(DeviceError::UnknownProfile {
                profile: device.profile.clone(),
                known_items: known_profiles.to_vec(),
            });
        }

        let mut tx = self.store.writing().map_err(|e| DeviceError::Storage {
            device: device.id.clone(),
            source: e,
        })?;

        let already_present = self
            .store
            .read_record(&device.id)
            .map_err(|e| DeviceError::Storage {
                device: device.id.clone(),
                source: e,
            })?
            .is_some();

        if already_present {
            return Err(DeviceError::Duplicate {
                id: device.id.clone(),
            });
        }

        let bytes = encode_record_with_ned_id(&device, ned_id);
        tx.add(DeviceChange::Record {
            device: device.id.clone(),
            record: Some(bytes),
        })
        .map_err(|e| DeviceError::Storage {
            device: device.id.clone(),
            source: e,
        })?;

        let message = format!("inventaire : ajout de {}", device.id);
        let number_value = tx
            .validate(author.to_owned(), message, timestamp)
            .map_err(|e| DeviceError::Storage {
                device: device.id.clone(),
                source: e,
            })?;

        Ok(number_value)
    }

    /// Removes a device: **one commit**, message `inventory : removal de <id>`. The
    /// record is removed, so the config copy is no longer
    /// readable (`Store::read_config` returns `None`); the log keeps everything.
    ///
    /// # Errors
    ///
    /// [`DeviceError::UnknownDevice`] (nothing is written), [`DeviceError::Storage`].
    /// `remove` does not decode the record: a corrupt record can therefore be removed.
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{device_name, Inventory};
    /// # use nos_store::engine::Timestamp;
    /// # fn example(inv: Inventory<'_>) -> Result<(), nos_devices::errors::DeviceError> {
    /// inv.remove(&device_name("r1")?, "alice", Timestamp(2))?;
    /// # Ok(()) }
    /// ```
    pub fn remove(
        &self,
        id: &DeviceId,
        author: &str,
        timestamp: Timestamp,
    ) -> Result<CommitNumber, DeviceError> {
        let mut tx = self.store.writing().map_err(|e| DeviceError::Storage {
            device: id.clone(),
            source: e,
        })?;

        let existing_record = self
            .store
            .read_record(id)
            .map_err(|e| DeviceError::Storage {
                device: id.clone(),
                source: e,
            })?;

        if existing_record.is_none() {
            return Err(DeviceError::UnknownDevice { id: id.clone() });
        }

        tx.add(DeviceChange::Record {
            device: id.clone(),
            record: None,
        })
        .map_err(|e| DeviceError::Storage {
            device: id.clone(),
            source: e,
        })?;

        let message = format!("inventaire : retrait de {id}");
        let number_value = tx
            .validate(author.to_owned(), message, timestamp)
            .map_err(|e| DeviceError::Storage {
                device: id.clone(),
                source: e,
            })?;

        Ok(number_value)
    }

    /// Reads a device, `None` if it does not exist.
    ///
    /// # Errors
    ///
    /// [`DeviceError::CorruptRecord`], [`DeviceError::Storage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{device_name, Inventory};
    /// # use nos_store::engine::Timestamp;
    /// # fn example(inv: Inventory<'_>) -> Result<(), nos_devices::errors::DeviceError> {
    /// let r1 = inv.obtain(&device_name("r1")?)?;
    /// # let _ = r1;
    /// # Ok(()) }
    /// ```
    pub fn obtain(&self, id: &DeviceId) -> Result<Option<Device>, DeviceError> {
        let opt_bytes = self
            .store
            .read_record(id)
            .map_err(|e| DeviceError::Storage {
                device: id.clone(),
                source: e,
            })?;

        match opt_bytes {
            Some(bytes) => Ok(Some(decode_record(id, &bytes)?)),
            None => Ok(None),
        }
    }

    /// Reads the canonical `namespace:name` NED identity associated with a device.
    pub fn ned_id(&self, id: &DeviceId) -> Result<Option<String>, DeviceError> {
        let bytes = self
            .store
            .read_record(id)
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?
            .ok_or_else(|| DeviceError::UnknownDevice { id: id.clone() })?;
        decode_record_with_ned_id(id, &bytes).map(|(_, ned_id)| ned_id)
    }

    /// Sets or clears a NED identity with one inventory commit.
    pub fn set_ned_id(
        &self,
        id: &DeviceId,
        ned_id: Option<&str>,
        author: &str,
        timestamp: Timestamp,
    ) -> Result<Option<CommitNumber>, DeviceError> {
        if ned_id.is_some_and(|value| !valid_ned_id(value)) {
            return Err(DeviceError::InvalidModification {
                device: id.clone(),
                field: "ned-id".to_owned(),
                reason: "invalid identity".to_owned(),
            });
        }
        let mut tx = self
            .store
            .writing()
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?;
        let record = self
            .store
            .read_record(id)
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?
            .ok_or_else(|| DeviceError::UnknownDevice { id: id.clone() })?;
        let (device, previous) = decode_record_with_ned_id(id, &record)?;
        if previous.as_deref() == ned_id {
            return Ok(None);
        }
        let new_record = encode_record_with_ned_id(&device, ned_id);
        tx.add(DeviceChange::Record {
            device: id.clone(),
            record: Some(new_record),
        })
        .map_err(|source| DeviceError::Storage {
            device: id.clone(),
            source,
        })?;
        let commit = tx
            .validate(
                author.to_owned(),
                format!("inventory : NED identity of {id}"),
                timestamp,
            )
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?;
        Ok(Some(commit))
    }

    /// Atomically replaces a device's NED identity and optional converted configuration copy.
    ///
    /// The old record/config pair is removed and the new record/config pair is added within one
    /// store transaction. A storage or validation failure leaves both the old identity and copy
    /// intact.
    pub fn migrate_ned_id(
        &self,
        id: &DeviceId,
        ned_id: &str,
        config: Option<DataTree>,
        capabilities: Option<&[String]>,
        author: &str,
        timestamp: Timestamp,
    ) -> Result<CommitNumber, DeviceError> {
        if !valid_ned_id(ned_id) {
            return Err(DeviceError::InvalidModification {
                device: id.clone(),
                field: "ned-id".to_owned(),
                reason: "invalid identity".to_owned(),
            });
        }
        let mut tx = self
            .store
            .writing()
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?;
        let record = self
            .store
            .read_record(id)
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?
            .ok_or_else(|| DeviceError::UnknownDevice { id: id.clone() })?;
        let (mut device, _) = decode_record_with_ned_id(id, &record)?;
        if let Some(capabilities) = capabilities {
            device.capabilities = capabilities.to_vec();
        }
        let new_record = encode_record_with_ned_id(&device, Some(ned_id));
        tx.add(DeviceChange::Record {
            device: id.clone(),
            record: None,
        })
        .map_err(|source| DeviceError::Storage {
            device: id.clone(),
            source,
        })?;
        tx.add(DeviceChange::Record {
            device: id.clone(),
            record: Some(new_record),
        })
        .map_err(|source| DeviceError::Storage {
            device: id.clone(),
            source,
        })?;
        if let Some(config) = config {
            let empty = DataTree::new(config.schema().clone());
            let difference = diff(&empty, &config).map_err(|source| DeviceError::Data {
                device: id.clone(),
                source,
            })?;
            tx.add(DeviceChange::Config {
                device: id.clone(),
                base: None,
                difference,
            })
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?;
        }
        tx.validate(
            author.to_owned(),
            format!("migrate NED identity of {id}"),
            timestamp,
        )
        .map_err(|source| DeviceError::Storage {
            device: id.clone(),
            source,
        })
    }

    /// Sets or clears NED identities for one or more devices in a single atomic inventory commit.
    ///
    /// All device identifiers and NED identities are validated before any change is committed.
    /// Returns `Ok(None)` when every requested device already has the requested identity.
    pub fn set_ned_ids(
        &self,
        updates: &[(DeviceId, Option<String>)],
        author: &str,
        timestamp: Timestamp,
    ) -> Result<Option<CommitNumber>, DeviceError> {
        if updates.is_empty() {
            return Ok(None);
        }
        let mut deduplicated = std::collections::BTreeMap::<DeviceId, Option<&str>>::new();
        for (id, ned_id) in updates {
            if ned_id.as_deref().is_some_and(|value| !valid_ned_id(value)) {
                return Err(DeviceError::InvalidModification {
                    device: id.clone(),
                    field: "ned-id".to_owned(),
                    reason: "invalid identity".to_owned(),
                });
            }
            deduplicated.insert(id.clone(), ned_id.as_deref());
        }
        let Some(first_id) = deduplicated.keys().next().cloned() else {
            return Ok(None);
        };
        let mut tx = self
            .store
            .writing()
            .map_err(|source| DeviceError::Storage {
                device: first_id.clone(),
                source,
            })?;
        let mut changed_devices = Vec::new();
        for (id, ned_id) in &deduplicated {
            let record = self
                .store
                .read_record(id)
                .map_err(|source| DeviceError::Storage {
                    device: id.clone(),
                    source,
                })?
                .ok_or_else(|| DeviceError::UnknownDevice { id: id.clone() })?;
            let (device, previous) = decode_record_with_ned_id(id, &record)?;
            if previous.as_deref() == *ned_id {
                continue;
            }
            let new_record = encode_record_with_ned_id(&device, *ned_id);
            tx.add(DeviceChange::Record {
                device: id.clone(),
                record: Some(new_record),
            })
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?;
            changed_devices.push(id.as_str().to_owned());
        }
        if changed_devices.is_empty() {
            return Ok(None);
        }
        let message = if changed_devices.len() == 1 {
            format!("inventory : NED identity of {}", changed_devices[0])
        } else {
            format!(
                "inventory : NED identities of {}",
                changed_devices.join(", ")
            )
        };
        let commit = tx
            .validate(author.to_owned(), message, timestamp)
            .map_err(|source| DeviceError::Storage {
                device: first_id,
                source,
            })?;
        Ok(Some(commit))
    }

    /// All devices, **sorted by identifier** (byte order of the
    /// name), read in a single store snapshot. A single corrupt
    /// record makes the whole list fail ([`DeviceError::CorruptRecord`]): never a partial list.
    ///
    /// # Errors
    ///
    /// [`DeviceError::CorruptRecord`], [`DeviceError::InventoryStorage`].
    ///
    /// ```no_run
    /// # fn example(inv: nos_devices::inventory::Inventory<'_>) -> Result<(), nos_devices::errors::DeviceError> {
    /// for e in inv.list_entries()? {
    ///     println!("{e}");
    /// }
    /// # Ok(()) }
    /// ```
    pub fn list_entries(&self) -> Result<Vec<Device>, DeviceError> {
        let records = self
            .store
            .records()
            .map_err(|e| DeviceError::InventoryStorage { source: e })?;

        let mut res = Vec::with_capacity(records.len());
        for (id, bytes) in records {
            let eq = decode_record(&id, &bytes)?;
            res.push(eq);
        }
        res.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(res)
    }

    /// Stores the URIs of the last `<hello>` in the device's record (for
    /// [`Device::offline_settings`]). If `capabilities` is equal (same sequence) to that of the record:
    /// `Ok(None)`, **no commit**. Otherwise one commit (`inventory : capacités de <id>`) and `Ok(Some(number_value))`.
    /// Capabilities are accepted as they are (no check).
    ///
    /// Useful mainly after `load_models` without synchronization (`do_load-models`): `synchroniser_*`
    /// already writes the capabilities of the `<hello>` in its own commit.
    ///
    /// # Errors
    ///
    /// [`DeviceError::UnknownDevice`], [`DeviceError::CorruptRecord`],
    /// [`DeviceError::Storage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{device_name, Inventory};
    /// # use nos_store::engine::Timestamp;
    /// # fn example(inv: Inventory<'_>, uris: Vec<String>) -> Result<(), nos_devices::errors::DeviceError> {
    /// let _commit = inv.memorize_capabilities(&device_name("r1")?, &uris, "alice", Timestamp(3))?;
    /// # Ok(()) }
    /// ```
    pub fn memorize_capabilities(
        &self,
        id: &DeviceId,
        capabilities: &[String],
        author: &str,
        timestamp: Timestamp,
    ) -> Result<Option<CommitNumber>, DeviceError> {
        let mut tx = self.store.writing().map_err(|e| DeviceError::Storage {
            device: id.clone(),
            source: e,
        })?;

        let record_bytes = match self
            .store
            .read_record(id)
            .map_err(|e| DeviceError::Storage {
                device: id.clone(),
                source: e,
            })? {
            Some(f) => f,
            None => return Err(DeviceError::UnknownDevice { id: id.clone() }),
        };

        let (mut eq, ned_id) = decode_record_with_ned_id(id, &record_bytes)?;
        if eq.capabilities.as_slice() == capabilities {
            return Ok(None);
        }

        eq.capabilities = capabilities.to_vec();
        let new_record = encode_record_with_ned_id(&eq, ned_id.as_deref());

        tx.add(DeviceChange::Record {
            device: id.clone(),
            record: Some(new_record),
        })
        .map_err(|e| DeviceError::Storage {
            device: id.clone(),
            source: e,
        })?;

        let message = format!("inventaire : capacités de {id}");
        let number_value = tx
            .validate(author.to_owned(), message, timestamp)
            .map_err(|e| DeviceError::Storage {
                device: id.clone(),
                source: e,
            })?;

        Ok(Some(number_value))
    }

    /// SSH target of a device: reads the user and the password from the environment **at
    /// call time**, never before. Associated function (it does not use the store).
    ///
    /// Result: `CibleSsh::nouvelle(hote, utilisateur, Authentification::MotDePasse(secret),
    /// VerificationHote::Empreinte(empreinte_hote))` with `port` of the record. The user is read
    /// before the password.
    ///
    /// # Errors
    ///
    /// [`DeviceError::AbsentCredentials`]: variable absent, empty or not UTF-8; the error names the
    /// variable, never a value. The `Debug` and `Display` of the returned target
    /// never display the password (`Secret` writes `***`, `nos-connect` C8).
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{Device, Inventory};
    /// # fn example(r1: &Device) -> Result<(), nos_devices::errors::DeviceError> {
    /// let target = Inventory::ssh_target(r1)?;
    /// println!("{}", target.address());
    /// # Ok(()) }
    /// ```
    pub fn ssh_target(device: &Device) -> Result<SshTarget, DeviceError> {
        match &device.identifiers {
            CredentialsSource::Environment { user, password } => {
                let user_val = match std::env::var(user) {
                    Ok(val) if !val.is_empty() => val,
                    _ => {
                        return Err(DeviceError::AbsentCredentials {
                            device: device.id.clone(),
                            variable: user.clone(),
                        });
                    }
                };
                let password_value = match std::env::var(password) {
                    Ok(val) if !val.is_empty() => val,
                    _ => {
                        return Err(DeviceError::AbsentCredentials {
                            device: device.id.clone(),
                            variable: password.clone(),
                        });
                    }
                };

                let mut target = SshTarget::new_value(
                    &device.host,
                    &user_val,
                    Authentication::Password(Secret::new(password_value)),
                    HostVerification::Fingerprint(device.fingerprint_host.clone()),
                );
                target.port = device.port;
                Ok(target)
            }
            CredentialsSource::Digits(_) | CredentialsSource::Authgroup(_) => {
                Err(DeviceError::AbsentMasterKey {
                    device: Some(device.id.clone()),
                    variable: crate::identifiers::MASTER_KEY_VARIABLE.to_owned(),
                })
            }
        }
    }

    /// **Modifies** a device's record: **one commit**, message `inventaire : modification
    /// de <id>`, author and timestamp given. Read and write under the same store write
    /// transaction (two concurrent modifications of different fields are not lost).
    ///
    /// Order of checks: device present (`UnknownDevice`); record readable (`CorruptRecord`); fields rejected
    /// (`InvalidModification`, which names the field: host empty or invalid, port 0, empty
    /// fingerprint, empty credentials); profile absent from `known_profiles` (`UnknownProfile`). If the
    /// modified record is **equal** to the current one: `Ok(None)`, no commit, record
    /// unchanged byte for byte. Capabilities and untargeted credentials are kept as
    /// they are. A record without encrypted credentials keeps the J1 format (tag 1).
    ///
    /// # Errors
    ///
    /// Those above, plus [`DeviceError::Storage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{Inventory, DeviceModification, device_name};
    /// # use nos_store::engine::Timestamp;
    /// # fn example(inv: Inventory<'_>) -> Result<(), nos_devices::errors::DeviceError> {
    /// let m = DeviceModification { host: Some("192.0.2.99".to_owned()), ..DeviceModification::default() };
    /// let commit = inv.modify(&device_name("r1")?, m, &["nokia-sros".to_owned()], "alice", Timestamp(5))?;
    /// println!("{commit:?}");
    /// # Ok(()) }
    /// ```
    pub fn modify(
        &self,
        id: &DeviceId,
        modification: DeviceModification,
        known_profiles: &[String],
        author: &str,
        timestamp: Timestamp,
    ) -> Result<Option<CommitNumber>, DeviceError> {
        self.modify_with_ned_id(id, modification, known_profiles, author, timestamp, None)
    }

    /// Modifies inventory fields and the NED identity in one inventory commit.
    pub fn modify_and_set_ned_id(
        &self,
        id: &DeviceId,
        modification: DeviceModification,
        ned_id: &str,
        known_profiles: &[String],
        author: &str,
        timestamp: Timestamp,
    ) -> Result<Option<CommitNumber>, DeviceError> {
        if !valid_ned_id(ned_id) {
            return Err(DeviceError::InvalidModification {
                device: id.clone(),
                field: "ned-id".to_owned(),
                reason: "invalid identity".to_owned(),
            });
        }
        self.modify_with_ned_id(
            id,
            modification,
            known_profiles,
            author,
            timestamp,
            Some(ned_id),
        )
    }

    fn modify_with_ned_id(
        &self,
        id: &DeviceId,
        modification: DeviceModification,
        known_profiles: &[String],
        author: &str,
        timestamp: Timestamp,
        ned_id_override: Option<&str>,
    ) -> Result<Option<CommitNumber>, DeviceError> {
        let mut tx = self
            .store
            .writing()
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?;
        let record = self
            .store
            .read_record(id)
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?
            .ok_or_else(|| DeviceError::UnknownDevice { id: id.clone() })?;
        let (mut eq, ned_id) = decode_record_with_ned_id(id, &record)?;
        let invalid = |field: &str, reason: &str| DeviceError::InvalidModification {
            device: id.clone(),
            field: field.to_owned(),
            reason: reason.to_owned(),
        };
        if let Some(host) = modification.host {
            if host.is_empty()
                || host.len() > 255
                || host.chars().any(|c| c.is_control() || c == ' ' || c == '/')
            {
                return Err(invalid("hote", "empty or invalid address"));
            }
            eq.host = host;
        }
        if let Some(port) = modification.port {
            if port == 0 {
                return Err(invalid("port", "the port must be different from zero"));
            }
            eq.port = port;
        }
        if let Some(profile) = modification.profile {
            if profile.is_empty() {
                return Err(invalid("profil", "empty name"));
            }
            eq.profile = profile;
        }
        if let Some(fp) = modification.fingerprint_host {
            if fp.is_empty() || fp.chars().any(char::is_control) {
                return Err(invalid("empreinte_hote", "empty or invalid fingerprint"));
            }
            eq.fingerprint_host = fp;
        }
        if let Some(ids) = modification.identifiers {
            if let CredentialsSource::Digits(digits) = &ids
                && digits.bytes().len() < 28
            {
                return Err(invalid(
                    "identifiants",
                    "empty or truncated encrypted value",
                ));
            }
            if let CredentialsSource::Environment { user, password } = &ids
                && (!is_valid_variable_name(user) || !is_valid_variable_name(password))
            {
                return Err(invalid("identifiants", "empty or invalid variable name"));
            }
            if let CredentialsSource::Authgroup(name) = &ids
                && !crate::authgroups::is_valid_authgroup_name(name)
            {
                return Err(invalid("identifiants", "empty or invalid authgroup name"));
            }
            eq.identifiers = ids;
        }
        if !known_profiles.contains(&eq.profile) {
            return Err(DeviceError::UnknownProfile {
                profile: eq.profile.clone(),
                known_items: known_profiles.to_vec(),
            });
        }
        let new_value = encode_record_with_ned_id(&eq, ned_id_override.or(ned_id.as_deref()));
        if new_value == record {
            return Ok(None);
        }
        tx.add(DeviceChange::Record {
            device: id.clone(),
            record: Some(new_value),
        })
        .map_err(|source| DeviceError::Storage {
            device: id.clone(),
            source,
        })?;
        let number_value = tx
            .validate(
                author.to_owned(),
                format!("inventaire : modification de {id}"),
                timestamp,
            )
            .map_err(|source| DeviceError::Storage {
                device: id.clone(),
                source,
            })?;
        Ok(Some(number_value))
    }

    /// Like [`Inventory::ssh_target`], and also reads **encrypted** credentials (decrypted with
    /// `key`). For credentials from environment variables, `key` is not used.
    ///
    /// # Errors
    ///
    /// Those of `ssh_target`, plus [`DeviceError::DecryptionImpossible`]. `ssh_target` (without key) on an
    /// encrypted record returns [`DeviceError::AbsentMasterKey`], which names the device.
    ///
    /// ```no_run
    /// # use nos_devices::identifiers::MasterKey;
    /// # use nos_devices::inventory::{Device, Inventory};
    /// # fn example(r1: &Device, key: &MasterKey) -> Result<(), nos_devices::errors::DeviceError> {
    /// let target = Inventory::ssh_target_with(r1, key)?;
    /// println!("{}", target.address());
    /// # Ok(()) }
    /// ```
    pub fn ssh_target_with(device: &Device, key: &MasterKey) -> Result<SshTarget, DeviceError> {
        Self::ssh_target_opt(device, Some(key))
    }

    /// Like [`Inventory::ssh_target_with`] with an optional key: `Some(key)` reads encrypted
    /// credentials too, `None` behaves as [`Inventory::ssh_target`] (encrypted credentials answer
    /// [`DeviceError::AbsentMasterKey`]). Every code path that opens a connection (sync, check-sync,
    /// crash resume, confirmed-commit follow-up) goes through this entry point with the key it was
    /// given, so that encrypted credentials work outside the nominal apply path.
    ///
    /// # Errors
    ///
    /// Those of `ssh_target_with`.
    ///
    /// ```no_run
    /// # use nos_devices::identifiers::MasterKey;
    /// # use nos_devices::inventory::{Device, Inventory};
    /// # fn example(r1: &Device, key: Option<&MasterKey>) -> Result<(), nos_devices::errors::DeviceError> {
    /// let target = Inventory::ssh_target_opt(r1, key)?;
    /// println!("{}", target.address());
    /// # Ok(()) }
    /// ```
    pub fn ssh_target_opt(
        device: &Device,
        key: Option<&MasterKey>,
    ) -> Result<SshTarget, DeviceError> {
        let Some(key) = key else {
            return Self::ssh_target(device);
        };
        let (user, password) = match &device.identifiers {
            CredentialsSource::Environment { user, password } => {
                let user = std::env::var(user)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| DeviceError::AbsentCredentials {
                        device: device.id.clone(),
                        variable: user.clone(),
                    })?;
                let pass = std::env::var(password)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| DeviceError::AbsentCredentials {
                        device: device.id.clone(),
                        variable: password.clone(),
                    })?;
                (user, pass)
            }
            CredentialsSource::Digits(digits) => {
                let plain = crate::identifiers::decrypt(digits, key, &device.id)?;
                (plain.user().to_owned(), plain.password().to_owned())
            }
            CredentialsSource::Authgroup(name) => {
                return Err(DeviceError::UnknownAuthgroup {
                    authgroup: name.clone(),
                    device: Some(device.id.clone()),
                });
            }
        };
        let mut target = SshTarget::new_value(
            &device.host,
            &user,
            Authentication::Password(Secret::new(password)),
            HostVerification::Fingerprint(device.fingerprint_host.clone()),
        );
        target.port = device.port;
        Ok(target)
    }

    /// Resolves the [`SshTarget`] of `device` using this inventory's store, supporting
    /// environment variables (tag 1), per-device encrypted credentials (tag 2), and dynamic
    /// encrypted `authgroups` (tag 3, resolving `umap[northbound_user]` before `default-map`).
    pub fn resolve_ssh_target(
        &self,
        device: &Device,
        key: Option<&MasterKey>,
        northbound_user: Option<&str>,
    ) -> Result<SshTarget, DeviceError> {
        match &device.identifiers {
            CredentialsSource::Environment { .. } | CredentialsSource::Digits(_) => {
                Self::ssh_target_opt(device, key)
            }
            CredentialsSource::Authgroup(raw_name) => {
                let Some(key) = key else {
                    return Err(DeviceError::AbsentMasterKey {
                        device: Some(device.id.clone()),
                        variable: crate::identifiers::MASTER_KEY_VARIABLE.to_owned(),
                    });
                };
                let ag_name = crate::authgroups::AuthgroupName::new(raw_name)?;
                let resolved = crate::authgroups::AuthgroupStore::on(self.store).resolve_for_user(
                    &ag_name,
                    northbound_user,
                    key,
                    Some(&device.id),
                )?;
                let auth = resolved.to_ssh_authentication(ag_name.as_str())?;
                let mut target = SshTarget::new_value(
                    &device.host,
                    &resolved.remote_name,
                    auth,
                    HostVerification::Fingerprint(device.fingerprint_host.clone()),
                );
                target.port = device.port;
                Ok(target)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: NSO-DEVICE-ARBRE-02
    #[test]
    fn device_name_bounds() {
        // Valid names
        assert!(device_name("a").is_ok());
        assert!(device_name("1").is_ok());
        assert!(device_name("_").is_ok());
        assert!(device_name("-").is_ok());
        assert!(device_name(".").is_ok());
        assert!(device_name(&"a".repeat(64)).is_ok());

        // Invalid names
        assert!(device_name("").is_err());
        assert!(device_name(&"a".repeat(65)).is_err());
        assert!(device_name("a b").is_err());
        assert!(device_name("a/b").is_err());
        assert!(device_name("a@b").is_err());
        assert!(device_name("a:b").is_err());
        assert!(device_name("é").is_err());
    }

    // exigence: NSO-DEVICE-ARBRE-02
    #[test]
    fn validation_fields_device_bounds() {
        let source = CredentialsSource::Environment {
            user: "USER_1".to_owned(),
            password: "PASS_1".to_owned(),
        };

        // Host at the bounds (1 to 255 bytes)
        let dev_host_255 =
            Device::new("r1", &"h".repeat(255), "prof", source.clone(), "fp").unwrap();
        assert!(dev_host_255.validate().is_ok());

        let mut dev_host_256 = dev_host_255.clone();
        dev_host_256.host = "h".repeat(256);
        assert!(dev_host_256.validate().is_err());

        let mut dev_host_empty = dev_host_255.clone();
        dev_host_empty.host = String::new();
        assert!(dev_host_empty.validate().is_err());

        let mut dev_host_space = dev_host_255.clone();
        dev_host_space.host = "a b".to_owned();
        assert!(dev_host_space.validate().is_err());

        let mut dev_host_slash = dev_host_255.clone();
        dev_host_slash.host = "a/b".to_owned();
        assert!(dev_host_slash.validate().is_err());

        // Port at the bounds (non-zero)
        assert!(dev_host_255.clone().with_port(0).validate().is_err());
        assert!(dev_host_255.clone().with_port(1).validate().is_ok());
        assert!(dev_host_255.clone().with_port(65535).validate().is_ok());

        // Non-empty profile
        let mut dev_without_profile = dev_host_255.clone();
        dev_without_profile.profile = String::new();
        assert!(dev_without_profile.validate().is_err());

        // Non-empty host fingerprint and without check
        let mut dev_without_fingerprint = dev_host_255.clone();
        dev_without_fingerprint.fingerprint_host = String::new();
        assert!(dev_without_fingerprint.validate().is_err());

        let mut dev_fingerprint_ctrl = dev_host_255.clone();
        dev_fingerprint_ctrl.fingerprint_host = "fp\n".to_owned();
        assert!(dev_fingerprint_ctrl.validate().is_err());

        // Non-empty capabilities and without check
        let mut dev_cap_empty = dev_host_255.clone();
        dev_cap_empty.capabilities = vec!["".to_owned()];
        assert!(dev_cap_empty.validate().is_err());

        let mut dev_cap_ctrl = dev_host_255.clone();
        dev_cap_ctrl.capabilities = vec!["urn:test\0".to_owned()];
        assert!(dev_cap_ctrl.validate().is_err());

        let mut dev_cap_ok = dev_host_255.clone();
        dev_cap_ok.capabilities = vec!["urn:test:base".to_owned()];
        assert!(dev_cap_ok.validate().is_ok());
    }

    // exigence: NSO-DEVICE-ARBRE-03
    #[test]
    fn encoding_decoding_record_and_corrupted_cases() {
        let source = CredentialsSource::Environment {
            user: "USER".to_owned(),
            password: "PASS".to_owned(),
        };
        let eq = Device::new("r1", "10.0.0.1", "profile", source, "fp")
            .unwrap()
            .with_port(830)
            .with_capabilities(vec!["cap1".to_owned(), "cap2".to_owned()]);

        let bytes = encode_record(&eq);
        let id = eq.id.clone();
        let reread_entry = decode_record(&id, &bytes).unwrap();
        assert_eq!(reread_entry, eq);

        // Id different from the argument
        let other_id = device_name("r2").unwrap();
        assert!(decode_record(&other_id, &bytes).is_err());

        // Invalid magic
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(decode_record(&id, &bad_magic).is_err());

        // Invalid version
        let mut bad_version_number = bytes.clone();
        bad_version_number[5] = 99;
        assert!(decode_record(&id, &bad_version_number).is_err());

        // Extra bytes
        let mut too_many_bytes = bytes.clone();
        too_many_bytes.push(0);
        assert!(decode_record(&id, &too_many_bytes).is_err());

        // Truncation
        assert!(decode_record(&id, &bytes[..10]).is_err());
    }

    #[test]
    fn ned_identity_survives_inventory_updates_and_can_be_cleared() {
        let store = Store::in_memory().expect("store");
        let inventory = Inventory::on(&store);
        let device = Device::new(
            "r1",
            "10.0.0.1",
            "profile",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "PASS".to_owned(),
            },
            "fp",
        )
        .expect("device");
        let id = device.id.clone();
        inventory
            .add_with_ned_id(
                device,
                "http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0",
                &["profile".to_owned()],
                "alice",
                Timestamp(1),
            )
            .expect("add device with NED identity");

        inventory
            .memorize_capabilities(&id, &["urn:example:base".to_owned()], "alice", Timestamp(2))
            .expect("memorize capabilities");
        assert_eq!(
            inventory.ned_id(&id).expect("read NED identity").as_deref(),
            Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
        );

        inventory
            .set_ned_id(&id, None, "alice", Timestamp(3))
            .expect("clear NED identity");
        assert_eq!(inventory.ned_id(&id).expect("read cleared identity"), None);
    }

    #[test]
    fn modifying_device_fields_and_ned_identity_uses_one_commit() {
        let store = Store::in_memory().expect("store");
        let inventory = Inventory::on(&store);
        let device = Device::new(
            "r1",
            "10.0.0.1",
            "profile",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "PASS".to_owned(),
            },
            "fp",
        )
        .expect("device");
        let id = device.id.clone();
        inventory
            .add(device, &["profile".to_owned()], "alice", Timestamp(1))
            .expect("add device");

        let commit = inventory
            .modify_and_set_ned_id(
                &id,
                DeviceModification {
                    host: Some("10.0.0.2".to_owned()),
                    ..DeviceModification::default()
                },
                "http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0",
                &["profile".to_owned()],
                "alice",
                Timestamp(2),
            )
            .expect("atomic NED identity modification")
            .expect("one inventory commit");

        assert_eq!(store.last_commit().expect("last commit"), Some(commit));
        assert_eq!(
            inventory.obtain(&id).expect("read device").unwrap().host,
            "10.0.0.2"
        );
        assert_eq!(
            inventory.ned_id(&id).expect("read NED identity").as_deref(),
            Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0")
        );
    }

    #[test]
    fn set_ned_ids_updates_multiple_devices_atomically_and_rejects_partial_failure() {
        let store = Store::in_memory().expect("store");
        let inventory = Inventory::on(&store);
        for name in ["r1", "r2"] {
            let device = Device::new(
                name,
                "10.0.0.1",
                "profile",
                CredentialsSource::Environment {
                    user: "USER".to_owned(),
                    password: "PASS".to_owned(),
                },
                "fp",
            )
            .expect("device");
            inventory
                .add(device, &["profile".to_owned()], "alice", Timestamp(1))
                .expect("add device");
        }
        let r1 = DeviceId::new("r1").expect("r1");
        let r2 = DeviceId::new("r2").expect("r2");
        let missing = DeviceId::new("missing").expect("missing");
        let v1 = "http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0".to_owned();
        let v2 = "http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0".to_owned();

        // Unknown second device must fail atomically without modifying r1.
        let before = store.last_commit().expect("last commit");
        let err = inventory.set_ned_ids(
            &[(r1.clone(), Some(v1.clone())), (missing, Some(v2.clone()))],
            "alice",
            Timestamp(2),
        );
        assert!(matches!(err, Err(DeviceError::UnknownDevice { .. })));
        assert_eq!(store.last_commit().expect("last commit"), before);
        assert_eq!(inventory.ned_id(&r1).expect("r1 ned-id"), None);

        // Updating both valid devices uses a single inventory commit.
        let commit = inventory
            .set_ned_ids(
                &[
                    (r1.clone(), Some(v1.clone())),
                    (r2.clone(), Some(v2.clone())),
                ],
                "alice",
                Timestamp(3),
            )
            .expect("atomic batch")
            .expect("one commit");
        assert_eq!(store.last_commit().expect("last commit"), Some(commit));
        assert_eq!(
            inventory.ned_id(&r1).expect("r1").as_deref(),
            Some(v1.as_str())
        );
        assert_eq!(
            inventory.ned_id(&r2).expect("r2").as_deref(),
            Some(v2.as_str())
        );

        // Re-applying identical values is a no-op with no new commit.
        let noop = inventory
            .set_ned_ids(&[(r1, Some(v1)), (r2, Some(v2))], "alice", Timestamp(4))
            .expect("idempotent batch");
        assert_eq!(noop, None);
    }

    #[test]
    fn south05_migrate_ned_id_reads_record_under_write_lock_without_toctou() {
        let store_res = Store::in_memory();
        assert!(store_res.is_ok());
        let Ok(store) = store_res else {
            return;
        };
        let store = std::sync::Arc::new(store);
        let device_res = Device::new(
            "r-mig",
            "10.0.0.1",
            "profile",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "PASS".to_owned(),
            },
            "fp-old",
        );
        assert!(device_res.is_ok());
        let Ok(device) = device_res else {
            return;
        };
        assert!(
            Inventory::on(&store)
                .add(device, &["profile".to_owned()], "alice", Timestamp(1))
                .is_ok()
        );
        let id_res = DeviceId::new("r-mig");
        assert!(id_res.is_ok());
        let Ok(id) = id_res else {
            return;
        };

        // Hold an explicit write transaction that updates `host` to `10.0.0.99`, spawn
        // `migrate_ned_id` concurrently (which must block on `store.writing()` BEFORE reading
        // the record), then commit the host update and verify `migrate_ned_id` preserves `10.0.0.99`!
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let store_bg = std::sync::Arc::clone(&store);
        let id_bg = id.clone();
        let barrier_bg = std::sync::Arc::clone(&barrier);

        let tx_res = store.writing();
        assert!(tx_res.is_ok());
        let Ok(mut tx) = tx_res else {
            return;
        };
        let handle = std::thread::spawn(move || {
            barrier_bg.wait();
            // Give the thread a brief moment to reach `store.writing()` while `tx` holds the lock.
            Inventory::on(&store_bg).migrate_ned_id(
                &id_bg,
                "http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0",
                None,
                Some(&["urn:cap:v2".to_owned()]),
                "bob",
                Timestamp(3),
            )
        });

        barrier.wait();
        std::thread::sleep(std::time::Duration::from_millis(25));
        let updated_res = Device::new(
            "r-mig",
            "10.0.0.99",
            "profile",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "PASS".to_owned(),
            },
            "fp-new",
        );
        assert!(updated_res.is_ok());
        if let Ok(updated) = updated_res {
            let rec = encode_record_with_ned_id(
                &updated,
                Some("http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0"),
            );
            assert!(
                tx.add(DeviceChange::Record {
                    device: id.clone(),
                    record: Some(rec),
                })
                .is_ok()
            );
            assert!(
                tx.validate("alice".to_owned(), "update host".to_owned(), Timestamp(2))
                    .is_ok()
            );
        }

        let mig_res = handle.join();
        assert!(matches!(mig_res, Ok(Ok(_))));

        let inv = Inventory::on(&store);
        let final_dev = inv.obtain(&id);
        assert!(matches!(
            final_dev,
            Ok(Some(ref d)) if d.host == "10.0.0.99" && d.capabilities == vec!["urn:cap:v2".to_owned()]
        ));
        assert_eq!(
            inv.ned_id(&id).ok().flatten().as_deref(),
            Some("http://tail-f.com/ns/ned-id/x-nc-2.0:x-nc-2.0")
        );
    }
}
