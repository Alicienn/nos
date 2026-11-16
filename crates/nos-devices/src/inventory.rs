//! Inventaire des équipements (contrat WP105, J1).
//!
//! L'inventaire est la liste des équipements gérés (`NSO-DEVICE-ARBRE-01`). Il est **persisté dans
//! `nos-store`** : chaque ajout ou retrait est un commit du journal portant un changement
//! `DeviceChange::Record`. La fiche est encodée par [`encode_record`] (format déterministe
//! décrit ci-dessous, sans nouvelle dépendance) et ne contient **jamais un secret** : seuls les
//! **noms** des variables d'environnement qui portent l'utilisateur et le mot de passe y figurent
//! (J1 ; le chiffrement des identifiants est prévu en J2, WP215).
//!
//! ## Règles
//!
//! - Le nom est un `DeviceId` (1 à 64 caractères parmi `[A-Za-z0-9._-]`, jamais de `/`) ; il sert
//!   de clé dans le magasin. Un nom refusé donne [`DeviceError::InvalidName`].
//! - Le nom est unique et sensible à la casse (`NSO-DEVICE-ARBRE-02`) ; un doublon donne
//!   [`DeviceError::Duplicate`].
//! - `host` est obligatoire (`NSO-DEVICE-ARBRE-03`) ; `port` vaut 830 par défaut
//!   (`NSO-DEVICE-ARBRE-04`, [`DEFAULT_PORT`]) ; `profile` désigne le type d'équipement et le
//!   protocole sud (`NSO-DEVICE-ARBRE-05`) : en J1, le nom d'un profil de `nos-connect`.
//! - Aucune limite sur le nombre d'équipements. J1 en exerce un seul.
//! - `capabilities` est la liste des URI du dernier `<hello>` reçu (vide avant la première connexion
//!   réussie). Elle sert à calculer les `EffectiveSettings` **sans connexion** (contrat `nos-connect`
//!   §6.2) : voir [`Device::offline_settings`] et [`Inventory::memorize_capabilities`].
//!
//! ## Validation (`Device::validate`, appelée par `add`)
//!
//! Dans cet ordre, la première règle violée donne [`DeviceError::InventoryInvalid`] :
//! 1. `host` : 1 à 255 octets, aucun caractère de contrôle, espace ni `/` ;
//! 2. `port` : différent de 0 ;
//! 3. `profile` : non vide ;
//! 4. noms de variables (utilisateur, mot de passe) : forme `[A-Za-z_][A-Za-z0-9_]*` ;
//! 5. `fingerprint_host` : non vide, sans caractère de contrôle (le **format** `SHA256:…` est contrôlé
//!    par `nos-connect` avant toute connexion ; M5 ne le contrôle pas, pour ne pas dupliquer la règle) ;
//! 6. `capabilities` : aucune entrée vide, aucun caractère de contrôle. Ce contrôle ne vaut que pour
//!    `add` : les capacités venues de M6 (synchronisation, `memorize_capabilities`) sont
//!    acceptées telles quelles, pour qu'une synchronisation réussie n'échoue jamais ensuite.
//!
//! ## Format de la fiche (version 1)
//!
//! ```text
//! "NOSEQ" (5 octets) | version u8 = 1
//! id : texte | hote : texte | port : u16 petit-boutiste | profil : texte
//! source : tag u8 (1 = Environnement) puis utilisateur : texte, mot_de_passe : texte
//! empreinte_hote : texte | n : u32 petit-boutiste | n × texte (capacites)
//! texte = longueur u32 petit-boutiste, puis octets UTF-8
//! ```
//!
//! NoneValue byte après current dernière capacité. Tag de source 2 (J2, WP203) : identifiers chiffrés,
//! `2 | n u32 small-boutiste | n bytes` à current place de `user` and `password` ; les tags 3 and
//! next_items sont réservés ; item record without identifiers chiffrés guard les bytes de J1 (tag 1). Le
//! décodeur ne réserve never de mémoire d'après item length annoncée (`n` est borné by les bytes
//! remaining_entries). One byte who ne respects step le format donne [`DeviceError::CorruptRecord`],
//! never one `panic!`.
//!
//! ## Atomicité
//!
//! `add`, `remove` and `memorize_capabilities` font leur vérification **and** leur écriture sub item
//! même transaction d'écriture du store. Procédé : open `Store::writing()`, read current record by
//! `Store::read_record` **inside le même thread**, puis `TransactionWrite::add` and `validate`
//! (le store refused item second écriture inside le même thread and wait celle d'one other thread : two
//! additions concurrents du même name, one only réussit). M5 appelle le store directement
//! (calls bloquants courts) : l'appelant fournit one runtime tokio multi-thread.
//!
//! ```no_run
//! use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
//! use nos_store::moteur::{Horodatage, Magasin};
//!
//! # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
//! let magasin = Magasin::en_memoire()?;
//! let inventaire = Inventaire::sur(&magasin);
//! let r1 = Equipement::nouveau(
//!     "r1",
//!     "192.0.2.10",
//!     "nokia-sros",
//!     SourceIdentifiants::Environnement {
//!         utilisateur: "NOS_R1_UTILISATEUR".to_owned(),
//!         mot_de_passe: "NOS_R1_MOT_DE_PASSE".to_owned(),
//!     },
//!     "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
//! )?;
//! inventaire.ajouter(r1, &["nokia-sros".to_owned()], "alice", Horodatage(1_700_000_000_000))?;
//! assert_eq!(inventaire.lister()?.len(), 1);
//! # Ok(()) }
//! ```

use std::fmt;

use nos_connect::netconf_client::Capabilities;
use nos_connect::netconf_transport::{
    Authentication, SshTarget, NETCONF_DEFAULT_PORT, Secret, HostVerification,
};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_store::engine::{DeviceChange, Timestamp, DeviceId, Store, CommitNumber};

use crate::errors::DeviceError;
use crate::identifiers::{MasterKey, EncryptedCredentials};

/// Port NETCONF par défaut (830, `NSO-DEVICE-ARBRE-04`).
pub const DEFAULT_PORT: u16 = NETCONF_DEFAULT_PORT;

const MAGIC_RECORD: &[u8; 5] = b"NOSEQ";
const VERSION_RECORD: u8 = 1;
const TAG_SOURCE_ENVIRONMENT: u8 = 1;
/// Tag de fiche des identifiants chiffrés (J2, WP203) : `2 | n u32 LE | n bytes` (nonce, chiffré, étiquette).
const TAG_SOURCE_DIGITS: u8 = 2;

/// Vérifie la validité d'un nom de variable d'environnement : `[A-Za-z_][A-Za-z0-9_]*`.
fn is_valid_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// D'où viennent l'utilisateur et le mot de passe SSH d'un équipement.
///
/// J1 : seulement des variables d'environnement (catalogue §6.8). Ce type ne porte que des
/// **noms** de variables ; ses `Debug` et `Display` n'affichent jamais une valeur (elles ne sont
/// pas lues ici).
///
/// ```
/// use nos_devices::inventory::CredentialsSource;
///
/// let s = CredentialsSource::Environment {
///     user: "NOS_U".to_owned(),
///     password: "NOS_P".to_owned(),
/// };
/// assert_eq!(s.to_string(), "variables d'environnement NOS_U (utilisateur) et NOS_P (mot de passe)");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialsSource {
    /// Variables d'environnement lues au moment de la connexion.
    Environment {
        /// Nom de la variable qui porte l'utilisateur.
        user: String,
        /// Nom de la variable qui porte le mot de passe.
        password: String,
    },
    /// **J2** : utilisateur et mot de passe **chiffrés** (AES-256-GCM, voir `identifiers`), stockés
    /// dans la fiche (tag 2). `Debug` n'écrit qu'une taille.
    Digits(EncryptedCredentials),
}

impl fmt::Display for CredentialsSource {
    /// `variables d'environment <U> (user) and <P> (word de password)` : des noms, jamais des
    /// valeurs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CredentialsSource::Environment {
                user,
                password,
            } => write!(
                f,
                "variables d'environnement {user} (utilisateur) et {password} (mot de passe)"
            ),
            CredentialsSource::Digits(_) => f.write_str("identifiants chiffrés"),
        }
    }
}

/// Modification d'une fiche d'équipement (`Inventory::modify`). Chaque champ `Some` remplace la
/// valeur actuelle ; `None` la laisse **telle quelle** (octets identiques). `Default` : aucune
/// modification. Les capacités ne se modifient pas ici (`memorize_capabilities`).
///
/// `Debug` n'écrit jamais d'octet de secret (`CredentialsSource::Digits` n'écrit qu'une taille).
///
/// ```
/// use nos_devices::inventory::DeviceModification;
///
/// let m = DeviceModification { port: Some(2022), ..DeviceModification::default() };
/// assert!(m.host.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceModification {
    /// Nouvelle adresse (mêmes règles que `Device::validate`).
    pub host: Option<String>,
    /// Nouveau port (≠ 0).
    pub port: Option<u16>,
    /// Nouveau profil (doit figurer dans `known_profiles`).
    pub profile: Option<String>,
    /// Nouvelle empreinte de clé d'hôte.
    pub fingerprint_host: Option<String>,
    /// Nouvelle source d'identifiants (typiquement `CredentialsSource::Digits`, produite par
    /// `encrypt`).
    pub identifiers: Option<CredentialsSource>,
}

/// Une fiche d'équipement de l'inventaire.
///
/// Aucun champ ne porte un secret. `Debug` est dérivé et `Display` écrit
/// `<id> (<host>:<port>, profile <profile>)`.
///
/// ```no_run
/// use nos_devices::inventory::{Device, CredentialsSource};
///
/// # fn exemple() -> Result<(), nos_devices::errors::DeviceError> {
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
    /// Nom unique (clé du magasin).
    pub id: DeviceId,
    /// Adresse IP ou nom d'hôte de l'interface de gestion (`NSO-DEVICE-ARBRE-03`).
    pub host: String,
    /// Port TCP ; 830 par défaut.
    pub port: u16,
    /// Nom du profil `nos-connect` de l'équipement.
    pub profile: String,
    /// D'où viennent l'utilisateur et le mot de passe (des noms de variables).
    pub identifiers: CredentialsSource,
    /// Empreinte attendue de la clé d'hôte SSH, au format d'OpenSSH (`SHA256:…`). La clé d'hôte est
    /// toujours vérifiée avant l'authentification (`nos-connect`, invariant C3).
    pub fingerprint_host: String,
    /// URI des capacités du dernier `<hello>` reçu, dans l'ordre reçu ; vide avant la première
    /// connexion réussie.
    pub capabilities: Vec<String>,
}

impl Device {
    /// Construit une fiche : port [`DEFAULT_PORT`], `capabilities` vide. Valide le nom avec
    /// [`device_name`] ; ne valide **pas** les autres champs (c'est le rôle de
    /// [`Device::validate`], appelée par `Inventory::add`).
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::InvalidName`] (nom vide, de plus de 64 caractères, ou avec un caractère
    /// hors `[A-Za-z0-9._-]`).
    ///
    /// ```no_run
    /// use nos_devices::inventory::{Device, CredentialsSource, DEFAULT_PORT};
    ///
    /// # fn exemple() -> Result<(), nos_devices::errors::DeviceError> {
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

    /// Remplace le port.
    ///
    /// ```no_run
    /// # fn exemple(r1: nos_devices::inventory::Device) {
    /// let r1 = r1.with_port(2022);
    /// assert_eq!(r1.port, 2022);
    /// # }
    /// ```
    pub fn with_port(mut self, port: u16) -> Device {
        self.port = port;
        self
    }

    /// Remplace les capacités du dernier `<hello>`.
    ///
    /// ```no_run
    /// # fn exemple(r1: nos_devices::inventory::Device) {
    /// let r1 = r1.with_capabilities(vec!["urn:ietf:params:netconf:base:1.1".to_owned()]);
    /// assert_eq!(r1.capabilities.len(), 1);
    /// # }
    /// ```
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Device {
        self.capabilities = capabilities;
        self
    }

    /// Contrôle les champs (règles et ordre : documentation du module).
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::InventoryInvalid`], dont `reason` commence par `équipement <id> :`.
    ///
    /// ```no_run
    /// # fn exemple(r1: nos_devices::inventory::Device) -> Result<(), nos_devices::errors::DeviceError> {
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
                reason: format!("équipement {} : hôte invalide", self.id),
            });
        }

        if self.port == 0 {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("équipement {} : port 0 interdit", self.id),
            });
        }

        if self.profile.is_empty() {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("équipement {} : nom de profil vide", self.id),
            });
        }

        match &self.identifiers {
            CredentialsSource::Environment {
                user,
                password,
            } => {
                if !is_valid_variable_name(user) {
                    return Err(DeviceError::InventoryInvalid {
                        reason: format!(
                            "équipement {} : variable d'utilisateur « {user} » invalide",
                            self.id
                        ),
                    });
                }
                if !is_valid_variable_name(password) {
                    return Err(DeviceError::InventoryInvalid {
                        reason: format!(
                            "équipement {} : variable de mot de passe « {password} » invalide",
                            self.id
                        ),
                    });
                }
            }
            // J2 : un chiffré n'a pas de forme à contrôler ici (contrôlé au déchiffrement).
            CredentialsSource::Digits(_) => {}
        }

        if self.fingerprint_host.is_empty() || self.fingerprint_host.chars().any(|c| c.is_control()) {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("équipement {} : empreinte d'hôte invalide", self.id),
            });
        }

        if self
            .capabilities
            .iter()
            .any(|c| c.is_empty() || c.chars().any(|cur_path| cur_path.is_control()))
        {
            return Err(DeviceError::InventoryInvalid {
                reason: format!("équipement {} : capacité invalide", self.id),
            });
        }

        Ok(())
    }

    /// Calcule les réglages effectifs **sans connexion**, d'après les capacités mémorisées du
    /// dernier `<hello>` : `Capabilities::from_uris(&self.capabilities)` puis
    /// `profile.effective_settings(..)`. Fonction pure, aucune entrée-sortie. Le résultat est celui
    /// que la session aurait donné (contrat `nos-connect` §6.2 : les deux voies donnent les mêmes
    /// réglages) tant que l'équipement n'a pas changé de capacités.
    ///
    /// # Erreurs
    ///
    /// Dans cet ordre : [`DeviceError::IncompatibleProfile`] si `profile.name != self.profile` ;
    /// [`DeviceError::UnknownCapabilities`] si `capabilities` est vide ; puis, pour une erreur de
    /// `nos-connect` (capacité mal formée, cible `candidate` sans `:candidate`…),
    /// [`DeviceError::from_connection`].
    ///
    /// ```no_run
    /// # use nos_connect::profile::DeviceProfile;
    /// # fn exemple(r1: nos_devices::inventory::Device, profile: DeviceProfile) -> Result<(), nos_devices::errors::DeviceError> {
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
                    "profil « {} » différent de la fiche « {} »",
                    profile.name, self.profile
                ),
            });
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
    /// `<id> (<host>:<port>, profile <profile>)`. Pas de secret, pas de nom de variable.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}:{}, profil {})",
            self.id, self.host, self.port, self.profile
        )
    }
}

/// Valide un nom d'équipement avec `DeviceId::new`.
///
/// # Erreurs
///
/// [`DeviceError::InvalidName`] avec le nom reçu et la raison de `nos-store`.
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

/// Encode une fiche (format : documentation du module). Déterministe : mêmes champs, mêmes octets.
/// Ne contrôle rien (voir [`Device::validate`]).
///
/// ```no_run
/// # fn exemple(r1: &nos_devices::inventory::Device) -> Result<(), nos_devices::errors::DeviceError> {
/// use nos_devices::inventory::{decode_record, encode_record};
/// let bytes = encode_record(r1);
/// assert_eq!(&decode_record(&r1.id, &bytes)?, r1);
/// # Ok(()) }
/// ```
pub fn encode_record(device: &Device) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(MAGIC_RECORD);
    buf.push(VERSION_RECORD);
    write_text(&mut buf, device.id.as_str());
    write_text(&mut buf, &device.host);
    buf.extend_from_slice(&device.port.to_le_bytes());
    write_text(&mut buf, &device.profile);
    match &device.identifiers {
        CredentialsSource::Environment {
            user,
            password,
        } => {
            buf.push(TAG_SOURCE_ENVIRONMENT);
            write_text(&mut buf, user);
            write_text(&mut buf, password);
        }
        CredentialsSource::Digits(_) => {
            if let CredentialsSource::Digits(digits) = &device.identifiers {
                buf.push(TAG_SOURCE_DIGITS);
                buf.extend_from_slice(&(digits.bytes().len() as u32).to_le_bytes());
                buf.extend_from_slice(digits.bytes());
            }
        }
    }
    write_text(&mut buf, &device.fingerprint_host);
    let n = device.capabilities.len() as u32;
    buf.extend_from_slice(&n.to_le_bytes());
    for cap in &device.capabilities {
        write_text(&mut buf, cap);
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
            return Err(self.error("troncature inattendue"));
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
            .map_err(|e| self.error(format!("UTF-8 invalide : {e}")))
    }
}

/// Décode une fiche lue sous la clé `id`.
///
/// # Erreurs
///
/// [`DeviceError::CorruptRecord`] (avec `id`) : magie ou version inconnue, tag de source
/// inconnu, longueur qui dépasse les octets restants, UTF-8 invalide, octets en trop, ou nom dans
/// la fiche différent de `id`. Jamais de `panic!`.
///
/// ```no_run
/// use nos_devices::inventory::decode_record;
/// use nos_store::engine::DeviceId;
///
/// # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
/// let id = DeviceId::new("r1")?;
/// assert!(decode_record(&id, b"pas une fiche").is_err());
/// # Ok(()) }
/// ```
pub fn decode_record(id: &DeviceId, bytes: &[u8]) -> Result<Device, DeviceError> {
    let mut reader = RecordReader::new(id, bytes);

    let magic = reader.read_bytes(5)?;
    if magic != MAGIC_RECORD {
        return Err(reader.error("magie invalide"));
    }

    let version = reader.read_u8()?;
    if version != VERSION_RECORD {
        return Err(reader.error(format!("version de format inconnue : {version}")));
    }

    let read_name = reader.read_text()?;
    if read_name != id.as_str() {
        return Err(reader.error(format!(
            "nom lu « {read_name} » différent de l'identifiant attendu « {id} »"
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
            CredentialsSource::Environment {
                user,
                password,
            }
        }
        TAG_SOURCE_DIGITS => {
            let n = reader.read_u32()? as usize;
            let value = reader.read_bytes(n)?.to_vec();
            CredentialsSource::Digits(EncryptedCredentials::from_bytes(value))
        }
        other => {
            return Err(reader.error(format!("tag de source d'identifiants inconnu : {other}")));
        }
    };

    let fingerprint_host = reader.read_text()?;
    let n = reader.read_u32()? as usize;
    let remaining_bytes = reader.bytes.len() - reader.pos;
    if n > remaining_bytes / 4 {
        return Err(
            reader.error("nombre de capacités disproportionné par rapport aux octets restants")
        );
    }

    let mut capabilities = Vec::with_capacity(n);
    for _ in 0..n {
        capabilities.push(reader.read_text()?);
    }

    if reader.pos != reader.bytes.len() {
        return Err(reader.error("octets supplémentaires après la fin de la fiche"));
    }

    Ok(Device {
        id: id.clone(),
        host,
        port,
        profile,
        identifiers,
        fingerprint_host,
        capabilities,
    })
}

/// Vue sur le magasin qui tient l'inventaire. Se copie librement (une référence).
///
/// ```no_run
/// use nos_devices::inventory::Inventory;
/// use nos_store::engine::Store;
///
/// # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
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
    /// Ouvre l'inventaire d'un magasin. Ne lit rien.
    ///
    /// ```no_run
    /// # fn exemple(store: &nos_store::engine::Store) {
    /// let _inventaire = nos_devices::inventory::Inventory::on(store);
    /// # }
    /// ```
    pub fn on(store: &'m Store) -> Inventory<'m> {
        Inventory { store }
    }

    /// Le magasin sous-jacent.
    ///
    /// ```no_run
    /// # fn exemple(inventory: nos_devices::inventory::Inventory<'_>) {
    /// let _dernier = inventory.store().last_commit();
    /// # }
    /// ```
    pub fn store(&self) -> &'m Store {
        self.store
    }

    /// Ajoute un équipement : **un commit** du journal, message `inventory : addition de <id>`.
    ///
    /// Ordre des contrôles : [`Device::validate`] (`InventoryInvalid`) ; profil absent de
    /// `known_profiles` (`UnknownProfile`, qui rend la liste reçue, `NSO-DEVICE-ARBRE-05`) ; nom déjà
    /// présent (`Duplicate`, le premier équipement reste inchangé). Les contrôles de nom ont eu lieu à
    /// la construction (`InvalidName`). Les secrets ne sont pas lus. En cas d'erreur, rien n'est
    /// écrit. `known_profiles` vient de `ProfileRegistry::names()` (`nos-connect`).
    ///
    /// # Erreurs
    ///
    /// Celles ci-dessus, plus [`DeviceError::Storage`] (écriture, lecture).
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{Device, Inventory};
    /// # use nos_store::engine::Timestamp;
    /// # fn exemple(inv: Inventory<'_>, r1: Device) -> Result<(), nos_devices::errors::DeviceError> {
    /// let number_value = inv.add(r1, &["nokia-sros".to_owned()], "alice", Timestamp(1))?;
    /// println!("commit {numero}");
    /// # Ok(()) }
    /// ```
    pub fn add(
        &self,
        device: Device,
        known_profiles: &[String],
        author: &str,
        timestamp: Timestamp,
    ) -> Result<CommitNumber, DeviceError> {
        device.validate()?;

        if !known_profiles.contains(&device.profile) {
            return Err(DeviceError::UnknownProfile {
                profile: device.profile.clone(),
                known_items: known_profiles.to_vec(),
            });
        }

        let mut tx = self
            .store
            .writing()
            .map_err(|e| DeviceError::Storage {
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

        let bytes = encode_record(&device);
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

    /// Retire un équipement : **un commit**, message `inventory : removal de <id>`. La fiche est
    /// retirée, donc la copie de config n'est plus lisible (`Store::read_config` rend `None`) ;
    /// le journal garde tout.
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::UnknownDevice`] (rien n'est écrit), [`DeviceError::Storage`].
    /// `remove` ne décode pas la fiche : une fiche corrompue peut donc être retirée.
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{device_name, Inventory};
    /// # use nos_store::engine::Timestamp;
    /// # fn exemple(inv: Inventory<'_>) -> Result<(), nos_devices::errors::DeviceError> {
    /// inv.remove(&device_name("r1")?, "alice", Timestamp(2))?;
    /// # Ok(()) }
    /// ```
    pub fn remove(
        &self,
        id: &DeviceId,
        author: &str,
        timestamp: Timestamp,
    ) -> Result<CommitNumber, DeviceError> {
        let mut tx = self
            .store
            .writing()
            .map_err(|e| DeviceError::Storage {
                device: id.clone(),
                source: e,
            })?;

        let existing_record =
            self.store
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

    /// Lit un équipement, `None` s'il n'existe pas.
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::CorruptRecord`], [`DeviceError::Storage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{device_name, Inventory};
    /// # use nos_store::engine::Timestamp;
    /// # fn exemple(inv: Inventory<'_>) -> Result<(), nos_devices::errors::DeviceError> {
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

    /// Tous les équipements, **triés par identifiant** (ordre des octets du nom), lus dans un même
    /// instantané du magasin. Une seule fiche corrompue fait échouer toute la liste
    /// ([`DeviceError::CorruptRecord`]) : jamais de liste partielle.
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::CorruptRecord`], [`DeviceError::InventoryStorage`].
    ///
    /// ```no_run
    /// # fn exemple(inv: nos_devices::inventory::Inventory<'_>) -> Result<(), nos_devices::errors::DeviceError> {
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

    /// Mémorise les URI du dernier `<hello>` dans la fiche de l'équipement (pour
    /// [`Device::offline_settings`]). Si `capabilities` est égale (même suite) à celle de la
    /// fiche : `Ok(None)`, **aucun commit**. Sinon un commit (`inventory : capacités de <id>`) et
    /// `Ok(Some(number_value))`. Les capacités sont acceptées telles quelles (aucun contrôle).
    ///
    /// Utile surtout après `load_models` sans synchronisation (`do_load-models`) :
    /// `synchroniser_*` écrit déjà les capacités du `<hello>` dans son propre commit.
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::UnknownDevice`], [`DeviceError::CorruptRecord`],
    /// [`DeviceError::Storage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{device_name, Inventory};
    /// # use nos_store::engine::Timestamp;
    /// # fn exemple(inv: Inventory<'_>, uris: Vec<String>) -> Result<(), nos_devices::errors::DeviceError> {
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
        let mut tx = self
            .store
            .writing()
            .map_err(|e| DeviceError::Storage {
                device: id.clone(),
                source: e,
            })?;

        let record_bytes =
            match self
                .store
                .read_record(id)
                .map_err(|e| DeviceError::Storage {
                    device: id.clone(),
                    source: e,
                })? {
                Some(f) => f,
                None => return Err(DeviceError::UnknownDevice { id: id.clone() }),
            };

        let mut eq = decode_record(id, &record_bytes)?;
        if eq.capabilities.as_slice() == capabilities {
            return Ok(None);
        }

        eq.capabilities = capabilities.to_vec();
        let new_record = encode_record(&eq);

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

    /// Cible SSH d'un équipement : lit l'utilisateur et le mot de passe dans l'environnement **au
    /// moment de l'appel**, jamais avant. Fonction associée (elle n'utilise pas le magasin).
    ///
    /// Résultat : `CibleSsh::nouvelle(hote, utilisateur, Authentification::MotDePasse(secret),
    /// VerificationHote::Empreinte(empreinte_hote))` with `port` de la fiche. L'utilisateur est lu
    /// avant le mot de passe.
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::AbsentCredentials`] : variable absente, vide ou non UTF-8 ; l'erreur
    /// nomme la variable, jamais une valeur. Les `Debug` et `Display` de la cible rendue n'affichent
    /// jamais le mot de passe (`Secret` écrit `***`, `nos-connect` C8).
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{Device, Inventory};
    /// # fn exemple(r1: &Device) -> Result<(), nos_devices::errors::DeviceError> {
    /// let target = Inventory::ssh_target(r1)?;
    /// println!("{}", target.address());
    /// # Ok(()) }
    /// ```
    pub fn ssh_target(device: &Device) -> Result<SshTarget, DeviceError> {
        match &device.identifiers {
            CredentialsSource::Environment {
                user,
                password,
            } => {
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
            CredentialsSource::Digits(_) => Err(DeviceError::AbsentMasterKey {
                device: Some(device.id.clone()),
                variable: crate::identifiers::MASTER_KEY_VARIABLE.to_owned(),
            }),
        }
    }

    /// **Modifie** la fiche d'un équipement : **un commit**, message `inventaire : modification de
    /// <id>`, auteur et horodatage donnés. Lecture et écriture sous une même transaction d'écriture du
    /// magasin (deux modifications concurrentes de champs différents ne se perdent pas).
    ///
    /// Ordre des contrôles : équipement présent (`UnknownDevice`) ; fiche lisible
    /// (`CorruptRecord`) ; champs refusés (`InvalidModification` qui nomme le champ : hôte vide ou
    /// invalide, port 0, empreinte vide, identifiants vides) ; profil absent de `known_profiles`
    /// (`UnknownProfile`). Si la fiche modifiée est **égale** à l'actuelle : `Ok(None)`, aucun commit, fiche
    /// inchangée octet pour octet. Les capacités et les identifiants non visés sont conservés tels
    /// quels. Une fiche sans identifiants chiffrés garde le format de J1 (tag 1).
    ///
    /// # Erreurs
    ///
    /// Celles ci-dessus, plus [`DeviceError::Storage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventory::{Inventory, DeviceModification, device_name};
    /// # use nos_store::engine::Timestamp;
    /// # fn exemple(inv: Inventory<'_>) -> Result<(), nos_devices::errors::DeviceError> {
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
        let mut eq = decode_record(id, &record)?;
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
                return Err(invalid("hote", "adresse vide ou invalide"));
            }
            eq.host = host;
        }
        if let Some(port) = modification.port {
            if port == 0 {
                return Err(invalid("port", "le port doit être différent de zéro"));
            }
            eq.port = port;
        }
        if let Some(profile) = modification.profile {
            if profile.is_empty() {
                return Err(invalid("profil", "nom vide"));
            }
            eq.profile = profile;
        }
        if let Some(fp) = modification.fingerprint_host {
            if fp.is_empty() || fp.chars().any(char::is_control) {
                return Err(invalid("empreinte_hote", "empreinte vide ou invalide"));
            }
            eq.fingerprint_host = fp;
        }
        if let Some(ids) = modification.identifiers {
            if let CredentialsSource::Digits(digits) = &ids
                && digits.bytes().len() < 28
            {
                return Err(invalid("identifiants", "chiffré vide ou tronqué"));
            }
            if let CredentialsSource::Environment {
                user,
                password,
            } = &ids
                && (!is_valid_variable_name(user) || !is_valid_variable_name(password))
            {
                return Err(invalid("identifiants", "nom de variable vide ou invalide"));
            }
            eq.identifiers = ids;
        }
        if !known_profiles.contains(&eq.profile) {
            return Err(DeviceError::UnknownProfile {
                profile: eq.profile.clone(),
                known_items: known_profiles.to_vec(),
            });
        }
        let new_value = encode_record(&eq);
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

    /// Comme [`Inventory::ssh_target`], et lit aussi les identifiants **chiffrés** (déchiffrés avec
    /// `key`). Pour des identifiants par variables d'environnement, `key` n'est pas utilisée.
    ///
    /// # Erreurs
    ///
    /// Celles de `ssh_target`, plus [`DeviceError::DecryptionImpossible`]. `ssh_target` (sans clé)
    /// sur une fiche chiffrée rend [`DeviceError::AbsentMasterKey`] qui nomme l'équipement.
    ///
    /// ```no_run
    /// # use nos_devices::identifiers::MasterKey;
    /// # use nos_devices::inventory::{Device, Inventory};
    /// # fn exemple(r1: &Device, key: &MasterKey) -> Result<(), nos_devices::errors::DeviceError> {
    /// let target = Inventory::ssh_target_with(r1, key)?;
    /// println!("{}", target.address());
    /// # Ok(()) }
    /// ```
    pub fn ssh_target_with(
        device: &Device,
        key: &MasterKey,
    ) -> Result<SshTarget, DeviceError> {
        let (user, password) = match &device.identifiers {
            CredentialsSource::Environment {
                user,
                password,
            } => {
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
                (
                    plain.user().to_owned(),
                    plain.password().to_owned(),
                )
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
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: NSO-DEVICE-ARBRE-02
    #[test]
    fn device_name_bounds() {
        // Noms valides
        assert!(device_name("a").is_ok());
        assert!(device_name("1").is_ok());
        assert!(device_name("_").is_ok());
        assert!(device_name("-").is_ok());
        assert!(device_name(".").is_ok());
        assert!(device_name(&"a".repeat(64)).is_ok());

        // Noms invalides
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

        // Hôte aux bornes (1 à 255 octets)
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

        // Port aux bornes (différent de 0)
        assert!(dev_host_255.clone().with_port(0).validate().is_err());
        assert!(dev_host_255.clone().with_port(1).validate().is_ok());
        assert!(dev_host_255.clone().with_port(65535).validate().is_ok());

        // Profil non vide
        let mut dev_without_profile = dev_host_255.clone();
        dev_without_profile.profile = String::new();
        assert!(dev_without_profile.validate().is_err());

        // Empreinte hôte non vide et sans contrôle
        let mut dev_without_fingerprint = dev_host_255.clone();
        dev_without_fingerprint.fingerprint_host = String::new();
        assert!(dev_without_fingerprint.validate().is_err());

        let mut dev_fingerprint_ctrl = dev_host_255.clone();
        dev_fingerprint_ctrl.fingerprint_host = "fp\n".to_owned();
        assert!(dev_fingerprint_ctrl.validate().is_err());

        // Capacités non vides et sans contrôle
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
        let eq = Device::new("r1", "10.0.0.1", "profil", source, "fp")
            .unwrap()
            .with_port(830)
            .with_capabilities(vec!["cap1".to_owned(), "cap2".to_owned()]);

        let bytes = encode_record(&eq);
        let id = eq.id.clone();
        let reread_entry = decode_record(&id, &bytes).unwrap();
        assert_eq!(reread_entry, eq);

        // Id différent de l'argument
        let other_id = device_name("r2").unwrap();
        assert!(decode_record(&other_id, &bytes).is_err());

        // Magie invalide
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(decode_record(&id, &bad_magic).is_err());

        // Version invalide
        let mut bad_version_number = bytes.clone();
        bad_version_number[5] = 99;
        assert!(decode_record(&id, &bad_version_number).is_err());

        // Octets en trop
        let mut too_many_bytes = bytes.clone();
        too_many_bytes.push(0);
        assert!(decode_record(&id, &too_many_bytes).is_err());

        // Troncature
        assert!(decode_record(&id, &bytes[..10]).is_err());
    }
}
