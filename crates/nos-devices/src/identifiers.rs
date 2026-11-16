//! Identifiants stockés **chiffrés** (contrat J2 de WP203, corps de WP215).
//!
//! L'utilisateur et le mot de passe SSH d'un équipement peuvent être gardés dans la fiche de
//! l'inventaire, chiffrés avec **AES-256-GCM** (`BRIEF-SEC-2`, `NSO-DEVICE-AUTHGROUP-13`). Le magasin
//! garde tout l'historique : un secret en clair y resterait pour toujours ; seul le chiffré y entre.
//!
//! # Clé maîtresse
//!
//! 32 octets, **jamais dans le magasin, le dépôt, les traces ni les erreurs**. Sources, dans cet
//! ordre ([`MasterKey::from_environment`]) :
//!
//! 1. la variable d'environnement [`MASTER_KEY_VARIABLE`] (`NOS_CLE_MAITRESSE`) : 32 octets en
//!    base 64 (alphabet standard, avec ou sans `=` final) ;
//! 2. sinon le fichier désigné par [`MASTER_KEY_FILE_VARIABLE`] (`NOS_CLE_MAITRESSE_FICHIER`) :
//!    le même texte (espaces et sauts de ligne de fin ignorés). Sous Unix, un fichier lisible par le
//!    groupe ou les autres (`mode & 0o077 != 0`) est **refusé** (`InvalidMasterKey`).
//!
//! Les deux variables données ensemble : `InvalidMasterKey` (ambiguïté). Aucune des deux :
//! `AbsentMasterKey`, **dès** le premier usage des identifiants chiffrés (jamais plus tard).
//!
//! # Chiffrement
//!
//! `encrypt` produit `nonce (12 bytes aléatoires, neufs à chaque call) ‖ chiffré ‖ étiquette (16 bytes)`.
//! Le texte clair est `length(u32 LE) ‖ user ‖ length(u32 LE) ‖ word de password` (UTF-8). La
//! **donnée authentifiée** est `"nos-identifiers-v1" ‖ 0x00 ‖ identifier de l'équipement` : un chiffré
//! copié dans la fiche d'un autre équipement est refusé (`DecryptionImpossible`), de même qu'un
//! chiffré modifié, tronqué ou déchiffré avec une autre clé. Utilisateur et mot de passe doivent être
//! **non vides** (`InvalidModification`).
//!
//! # Aucun secret visible
//!
//! `Debug` et `Display` de [`MasterKey`], [`EncryptedCredentials`] et [`PlainCredentials`]
//! n'écrivent jamais un octet de secret (`***` ou une taille). Les erreurs ne recopient ni le secret,
//! ni la clé, ni un octet du chiffré.
//!
//! ```no_run
//! use nos_devices::identifiers::{encrypt, decrypt, MasterKey};
//! use nos_store::engine::DeviceId;
//!
//! # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
//! let key = MasterKey::from_bytes([7; 32]);
//! let r1 = DeviceId::new("r1")?;
//! let c = encrypt("admin", "motdepasse", &key, &r1)?;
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

/// Variable d'environnement qui porte la clé maîtresse (32 octets en base 64).
pub const MASTER_KEY_VARIABLE: &str = "NOS_CLE_MAITRESSE";

/// Variable d'environnement qui désigne un fichier (hors dépôt) contenant la clé maîtresse.
pub const MASTER_KEY_FILE_VARIABLE: &str = "NOS_CLE_MAITRESSE_FICHIER";

/// Taille de la clé maîtresse, en octets.
pub const KEY_SIZE: usize = 32;

/// Taille du nonce d'AES-GCM, en octets.
pub const NONCE_SIZE: usize = 12;

/// Clé maîtresse AES-256. Pas de `Clone` ni de `PartialEq` (une copie de plus est une fuite de plus) ;
/// `Debug` écrit `MasterKey(***)`.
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
    /// Construit la clé à partir de ses 32 octets (tests, coffre-fort futur) : **sans** lire
    /// l'environnement.
    ///
    /// ```
    /// use nos_devices::identifiers::MasterKey;
    ///
    /// let _c = MasterKey::from_bytes([0xAB; 32]);
    /// ```
    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> MasterKey {
        MasterKey { _bytes: bytes }
    }

    /// Lit la clé dans l'environnement (règles du module). Appelée **une fois** par le serveur au
    /// premier usage d'identifiants chiffrés.
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::AbsentMasterKey`] (aucune source), [`DeviceError::InvalidMasterKey`]
    /// (base 64 invalide, longueur ≠ 32 octets, deux sources, fichier illisible ou lisible par tous ;
    /// le message ne recopie jamais la valeur).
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
                reason: "deux sources configurées".to_owned(),
            }),
            (Some(value), None) => Self::from_base64(&value),
            (None, Some(path)) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let meta = std::fs::metadata(&path).map_err(|_| {
                        DeviceError::InvalidMasterKey {
                            reason: "fichier illisible".to_owned(),
                        }
                    })?;
                    if meta.permissions().mode() & 0o077 != 0 {
                        return Err(DeviceError::InvalidMasterKey {
                            reason: "fichier lisible par le groupe ou les autres".to_owned(),
                        });
                    }
                }
                let content = std::fs::read_to_string(&path).map_err(|_| {
                    DeviceError::InvalidMasterKey {
                        reason: "fichier illisible".to_owned(),
                    }
                })?;
                Self::from_base64(content.trim())
            }
            (None, None) => Err(DeviceError::AbsentMasterKey {
                device: None,
                variable: MASTER_KEY_VARIABLE.to_owned(),
            }),
        }
    }

    /// Lit la clé dans un texte base 64 (celui de la variable ou du fichier).
    ///
    /// # Erreurs
    ///
    /// [`DeviceError::InvalidMasterKey`].
    ///
    /// ```no_run
    /// use nos_devices::identifiers::MasterKey;
    ///
    /// assert!(MasterKey::from_base64("pas du base 64").is_err());
    /// ```
    pub fn from_base64(text: &str) -> Result<MasterKey, DeviceError> {
        let invalid = || DeviceError::InvalidMasterKey {
            reason: "base 64 standard invalide ou longueur différente de 32 octets".to_owned(),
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

/// Identifiants chiffrés, tels que stockés dans la fiche (`nonce ‖ chiffré ‖ étiquette`). `Debug` :
/// la taille seulement.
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
    /// Enveloppe des octets lus dans une fiche. **Aucun contrôle** (un chiffré trop court est refusé
    /// au déchiffrement : `DecryptionImpossible`).
    ///
    /// ```
    /// let _c = nos_devices::identifiers::EncryptedCredentials::from_bytes(Vec::new());
    /// ```
    pub fn from_bytes(bytes: Vec<u8>) -> EncryptedCredentials {
        EncryptedCredentials { bytes }
    }

    /// Les octets à écrire dans la fiche.
    ///
    /// ```
    /// # fn exemple(c: &nos_devices::identifiers::EncryptedCredentials) {
    /// let _ = c.bytes();
    /// # }
    /// ```
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Identifiants déchiffrés, à n'utiliser que pour construire une cible SSH. `Debug` :
/// `PlainCredentials { user: "***", password: "***" }`. Pas de `Display`.
///
/// ```no_run
/// # fn exemple(c: &nos_devices::identifiers::PlainCredentials) {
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
    /// Nom d'utilisateur.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_devices::identifiers::PlainCredentials) {
    /// let _u = c.user();
    /// # }
    /// ```
    pub fn user(&self) -> &str {
        &self.user
    }

    /// Mot de passe.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_devices::identifiers::PlainCredentials) {
    /// let _m = c.password();
    /// # }
    /// ```
    pub fn password(&self) -> &str {
        &self.password
    }
}

/// Chiffre `user` et `password` pour l'équipement `device` (règles du module). Deux
/// appels avec les mêmes entrées donnent deux chiffrés **différents** (nonce frais).
///
/// # Erreurs
///
/// [`DeviceError::InvalidModification`] (utilisateur ou mot de passe vide, ou de plus de 1 024
/// octets).
///
/// ```no_run
/// use nos_devices::identifiers::{encrypt, MasterKey};
/// use nos_store::engine::DeviceId;
///
/// # fn exemple(r1: &DeviceId) -> Result<(), nos_devices::errors::DeviceError> {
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
    if user.is_empty()
        || password.is_empty()
        || user.len() > 1024
        || password.len() > 1024
    {
        return Err(DeviceError::InvalidModification {
            device: device.clone(),
            field: "identifiants".to_owned(),
            reason: "valeurs vides ou dépassant 1 024 octets".to_owned(),
        });
    }
    let mut plain = Vec::new();
    plain.extend_from_slice(&(user.len() as u32).to_le_bytes());
    plain.extend_from_slice(user.as_bytes());
    plain.extend_from_slice(&(password.len() as u32).to_le_bytes());
    plain.extend_from_slice(password.as_bytes());
    let mut nonce = [0u8; NONCE_SIZE];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce))
        .map_err(|_| DeviceError::InvalidMasterKey {
            reason: "générateur aléatoire indisponible".to_owned(),
        })?;
    let cipher = Aes256Gcm::new_from_slice(&key._bytes).map_err(|_| {
        DeviceError::InvalidMasterKey {
            reason: "clé AES invalide".to_owned(),
        }
    })?;
    let aad = [
        b"nos-identifiants-v1\0".as_slice(),
        device.as_str().as_bytes(),
    ]
    .concat();
    let nonce_array =
        Nonce::try_from(nonce.as_slice()).map_err(|_| DeviceError::InvalidMasterKey {
            reason: "nonce invalide".to_owned(),
        })?;
    let digit = cipher
        .encrypt(
            &nonce_array,
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| DeviceError::InvalidMasterKey {
            reason: "chiffrement impossible".to_owned(),
        })?;
    let mut outcome = nonce.to_vec();
    outcome.extend_from_slice(&digit);
    Ok(EncryptedCredentials::from_bytes(outcome))
}

/// Déchiffre. Échoue sans jamais rendre un secret faux ni vide.
///
/// # Erreurs
///
/// [`DeviceError::DecryptionImpossible`] : mauvaise clé, chiffré d'un autre équipement,
/// modifié, tronqué (moins de 28 octets), texte clair mal formé. Le message ne contient ni le secret,
/// ni la clé, ni un octet du chiffré.
///
/// ```no_run
/// use nos_devices::identifiers::{decrypt, MasterKey, EncryptedCredentials};
/// use nos_store::engine::DeviceId;
///
/// # fn exemple(r1: &DeviceId) {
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
    if digits.bytes.len() < NONCE_SIZE + 16 {
        return Err(err());
    }
    let (nonce, remains) = digits.bytes.split_at(NONCE_SIZE);
    let cipher = Aes256Gcm::new_from_slice(&key._bytes).map_err(|_| err())?;
    let aad = [
        b"nos-identifiants-v1\0".as_slice(),
        device.as_str().as_bytes(),
    ]
    .concat();
    let nonce_array = Nonce::try_from(nonce).map_err(|_| err())?;
    let plain = cipher
        .decrypt(
            &nonce_array,
            Payload {
                msg: remains,
                aad: &aad,
            },
        )
        .map_err(|_| err())?;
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
    Ok(PlainCredentials {
        user,
        password,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-SEC-2
    #[test]
    fn round_trip_and_authentication_per_device() {
        let key = MasterKey::from_bytes([0x5A; KEY_SIZE]);
        let id = DeviceId::new("routeur-1").unwrap_or_else(|e| panic!("id valide: {e}"));
        let other = DeviceId::new("routeur-2").unwrap_or_else(|e| panic!("id valide: {e}"));
        let digit = encrypt("admin", "mot-de-passe", &key, &id)
            .unwrap_or_else(|e| panic!("chiffrement valide: {e}"));
        let plain =
            decrypt(&digit, &key, &id).unwrap_or_else(|e| panic!("déchiffrement valide: {e}"));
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
        // 32 octets nuls encodés en base 64 sans remplissage ; le dernier symbole
        // change seulement les bits inutilisés et ne doit pas être accepté.
        let non_canonical_key = format!("{}B", "A".repeat(42));
        assert!(MasterKey::from_base64(&non_canonical_key).is_err());
    }

    // exigence: BRIEF-SEC-2
    #[test]
    fn decryption_refuses_empty_fields_and_authenticated_trailing_bytes() {
        let key = MasterKey::from_bytes([0x37; KEY_SIZE]);
        let id = DeviceId::new("routeur-format").expect("id valide");
        let encrypt_plain = |plain: &[u8]| {
            let cipher = Aes256Gcm::new_from_slice(&key._bytes).expect("clé AES valide");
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
                .expect("chiffrement réussi");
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
        let id = DeviceId::new("routeur-limite").expect("id valide");

        assert!(decrypt(&digits, &key, &id).is_err());
    }
}
