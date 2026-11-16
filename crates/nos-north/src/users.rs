//! Utilisateurs locaux du serveur (contrat de WP402, J4) : création, suppression, changement de mot de
//! passe, vérification, clés publiques SSH, liste. Empreintes `argon2id` (`NSO-OPS-AAA-01` à `-03`,
//! `BRIEF-SEC-5` : aucun mot de passe en clair, nulle part).
//!
//! # Règles
//!
//! - Nom : 1 à 64 caractères parmi `[A-Za-z0-9._-]`, sans `-` au début (représentable en XML,
//!   `RFC6242-3-MUST-1`) : [`validate_name`].
//! - Mot de passe : non vide, au plus 1 024 octets : [`validate_password`]. Un mot de passe trop
//!   long est refusé **avant tout hachage** (sinon c'est un moyen de ralentir le serveur). Jamais
//!   écrit dans un journal, une erreur ou un `Debug`.
//! - Empreinte : `argon2id` avec sel aléatoire de 16 octets par utilisateur, sortie de 32 octets,
//!   paramètres **fixés** : [`ARGON2_MEMORY_KIO`] (19 456 Kio), [`ARGON2_ITERATIONS`] (2),
//!   [`ARGON2_PARALLELISM`] (1), valeurs minimales recommandées par l'OWASP. Ils sont écrits dans
//!   l'empreinte (format PHC), donc les empreintes plus anciennes restent vérifiables.
//! - Un nom **inconnu** coûte le même calcul qu'un mot de passe faux : la vérification se fait contre
//!   une empreinte factice de mêmes paramètres ([`UserBase::verify_fingerprint`] avec `None`).
//!   [`verification_count_argon2`] le prouve.
//! - **Aucun verrou n'est tenu pendant `argon2`** : l'authentificateur copie l'empreinte sous le
//!   verrou de lecture ([`UserBase::fingerprint`]), relâche le verrou, puis calcule (dans
//!   `spawn_blocking`, au plus `computations_argon2_concurrent` à la fois).
//! - Comparaisons de secrets en temps constant : [`equality_constant_time`].
//!
//! # Fichier, rechargement, verrou (choix pour WP425)
//!
//! La base vit dans un fichier du dossier de données, droits `0600`, écrit par remplacement atomique
//! (fichier temporaire puis `rename`). **Rechargement** : avant chaque vérification, au plus une fois
//! par seconde, l'authentificateur compare la date de modification et la taille du fichier ; s'ils
//! ont changé (par exemple parce que la commande `nos-server user ...` d'un autre processus a
//! écrit), il recharge ([`UserBase::reload_if_modified`]) et vide le cache. **Verrou de
//! fichier** : toute écriture prend un verrou exclusif (`std::fs::File::lock`) sur un fichier voisin
//! `<path>.lock`, relit le fichier sous le verrou, applique le changement, écrit, relâche : deux
//! processus ne perdent donc pas leurs changements. WP425 suit ces deux règles.
//!
//! Corps : WP425.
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
use crate::tls::{Authenticator, Identity, Method, Listener, CertificateNameRule};

/// Nombre maximal de caractères d'un nom d'utilisateur.
pub const NAME_MAX: usize = 64;

/// Nombre maximal d'octets d'un mot de passe.
pub const PASSWORD_MAX: usize = 1_024;

/// Mémoire d'`argon2id`, en kibioctets (19 Mio).
pub const ARGON2_MEMORY_KIO: u32 = 19_456;

/// Nombre de passes d'`argon2id`.
pub const ARGON2_ITERATIONS: u32 = 2;

/// Parallélisme d'`argon2id`.
pub const ARGON2_PARALLELISM: u32 = 1;

/// Nombre maximal d'entrées du cache des mots de passe vérifiés.
pub const CACHE_MAX_ENTRIES: usize = 1_024;

/// Vérifie un nom d'utilisateur. Fonction écrite.
///
/// # Erreurs
///
/// [`NorthError::InvalidUserName`] : vide, plus de 64 caractères, caractère hors
/// `[A-Za-z0-9._-]`, ou `-` au début.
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
        return denial("nom vide");
    }
    if name.chars().count() > NAME_MAX {
        return denial("nom de plus de 64 caractères");
    }
    if name.starts_with('-') {
        return denial("nom commençant par un tiret");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return denial("caractère permis : lettres, chiffres, point, tiret bas, tiret");
    }
    Ok(())
}

/// Vérifie un mot de passe **avant** de le hacher. Fonction écrite. Le message ne recopie pas le mot
/// de passe.
///
/// # Erreurs
///
/// [`NorthError::InvalidUserName`] : vide, ou plus de 1 024 octets.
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
            reason: "mot de passe vide".to_owned(),
        });
    }
    if password.len() > PASSWORD_MAX {
        return Err(NorthError::InvalidUserName {
            reason: "mot de passe de plus de 1 024 octets".to_owned(),
        });
    }
    Ok(())
}

/// Compare deux suites d'octets en temps constant par rapport à leur contenu : le temps ne dépend que
/// de la longueur la plus grande, jamais de la position de la première différence. Des longueurs
/// différentes donnent `false`. À utiliser pour toute comparaison de secret ou d'empreinte. Fonction
/// écrite.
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

/// Nombre de calculs `argon2id` faits depuis le démarrage du processus.
pub fn verification_count_argon2() -> u64 {
    ARGON2_COUNTER.load(Ordering::Relaxed)
}

static ARGON2_COUNTER: AtomicU64 = AtomicU64::new(0);
static FAKE_FINGERPRINT: OnceLock<Option<String>> = OnceLock::new();
static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct User {
    fingerprint: String,
    keys: Vec<String>,
}

/// La base des utilisateurs du serveur.
///
/// Le `Debug` écrit le nombre d'utilisateurs, jamais une empreinte.
pub struct UserBase {
    users: BTreeMap<String, User>,
    path: Option<PathBuf>,
    modification: Option<SystemTime>,
    size: Option<u64>,
}

impl UserBase {
    /// Construit une base vide en mémoire.
    pub fn empty() -> UserBase {
        UserBase {
            users: BTreeMap::new(),
            path: None,
            modification: None,
            size: None,
        }
    }

    /// Ouvre la base JSON dédiée aux utilisateurs. Un fichier absent représente une base vide.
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
                        "base utilisateurs modifiable par le groupe ou les autres",
                    ));
                }
                if mode & 0o044 != 0 {
                    tracing::warn!(path = %path.display(), "base utilisateurs lisible par le groupe ou les autres");
                }
            }
            base.do_load()?;
        }
        Ok(base)
    }

    fn do_load(&mut self) -> Result<(), NorthError> {
        let path = match &self.path {
            Some(p) => p,
            None => return Ok(()),
        };
        let meta = fs::metadata(path).map_err(|e| io_error(path, e))?;
        if meta.len() > 4 * 1024 * 1024 {
            return Err(io_reason(path, "base utilisateurs supérieure à 4 Mio"));
        }
        let file = File::open(path).map_err(|e| io_error(path, e))?;
        let mut bytes = Vec::new();
        file
            .take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io_error(path, e))?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| io_reason(path, "base utilisateurs illisible ou corrompue"))?;
        let object_value = value
            .as_object()
            .ok_or_else(|| io_reason(path, "base utilisateurs corrompue"))?;
        if object_value.get("version").and_then(serde_json::Value::as_u64) != Some(1) {
            return Err(io_reason(path, "version de base utilisateurs inconnue"));
        }
        let lines = object_value
            .get("utilisateurs")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| io_reason(path, "liste d'utilisateurs corrompue"))?;
        let mut users = BTreeMap::new();
        for line in lines {
            let name = line
                .get("nom")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| io_reason(path, "nom utilisateur absent"))?;
            validate_name(name)
                .map_err(|_| io_reason(path, "nom utilisateur invalide dans la base"))?;
            let fingerprint = line
                .get("empreinte")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| io_reason(path, "empreinte absente dans la base"))?;
            verify_phc_load(fingerprint)
                .map_err(|_| io_reason(path, "empreinte corrompue dans la base"))?;
            let json_keys = line
                .get("cles")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| io_reason(path, "clés corrompues dans la base"))?;
            if json_keys.len() > 256 {
                return Err(io_reason(path, "trop de clés dans la base"));
            }
            let mut keys = Vec::new();
            for key in json_keys {
                let text = key
                    .as_str()
                    .ok_or_else(|| io_reason(path, "clé corrompue dans la base"))?;
                parse_key(text)
                    .map_err(|_| io_reason(path, "clé publique corrompue dans la base"))?;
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
                return Err(io_reason(path, "nom utilisateur dupliqué dans la base"));
            }
        }
        self.users = users;
        self.modification = meta.modified().ok();
        self.size = Some(meta.len());
        Ok(())
    }

    /// Recharge le fichier si sa date ou sa taille a changé depuis la dernière lecture.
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
            let mut lock_name = path.as_os_str().to_os_string();
            lock_name.push(".verrou");
            let lock = PathBuf::from(lock_name);
            let lock_file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock)
                .map_err(|e| io_error(&lock, e))?;
            lock_file.lock().map_err(|e| io_error(&lock, e))?;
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
        let lines: Vec<serde_json::Value> = self
            .users
            .iter()
            .map(|(name, u)| serde_json::json!({"nom":name,"empreinte":u.fingerprint,"cles":u.keys}))
            .collect();
        let bytes = serde_json::to_vec(&serde_json::json!({"version":1,"utilisateurs":lines}))
            .map_err(|_| io_reason(path, "encodage de la base utilisateurs impossible"))?;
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
            f.write_all(&bytes)
                .map_err(|e| io_error(&temporary, e))?;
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

    /// Crée un utilisateur avec une empreinte `argon2id`.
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

    /// Supprime un utilisateur et ses clés publiques.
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

    /// Change le mot de passe d'un utilisateur.
    pub fn change_password(
        &mut self,
        name: &str,
        password: &str,
    ) -> Result<(), NorthError> {
        validate_password(password)?;
        let fingerprint = compute_hash(password)?;
        self.modify(|us| {
            let u = us
                .get_mut(name)
                .ok_or_else(|| NorthError::UnknownUser {
                    name: name.to_owned(),
                })?;
            u.fingerprint = fingerprint;
            Ok(())
        })
    }

    /// Copie l'empreinte PHC, ou `None` si le nom est inconnu.
    pub fn fingerprint(&self, name: &str) -> Option<String> {
        self.users.get(name).map(|u| u.fingerprint.clone())
    }

    /// Vérifie une empreinte `argon2id`, avec coût factice pour un nom inconnu.
    pub fn verify_fingerprint(fingerprint: Option<&str>, password: &str) -> bool {
        let fictitious =
            FAKE_FINGERPRINT.get_or_init(|| compute_hash("valeur-factice-pour-cout-constant").ok());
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

    /// Ajoute une clé publique SSH valide au compte.
    pub fn add_public_key(&mut self, name: &str, openssh_key: &str) -> Result<(), NorthError> {
        let canonical_form = canonize_key(openssh_key).map_err(|_| NorthError::Usage {
            message: "clé publique SSH invalide".to_owned(),
        })?;
        self.modify(|us| {
            let u = us
                .get_mut(name)
                .ok_or_else(|| NorthError::UnknownUser {
                    name: name.to_owned(),
                })?;
            if !u.keys.iter().any(|c| equal_key(c, &canonical_form)) {
                u.keys.push(canonical_form);
            }
            Ok(())
        })
    }

    /// Retire une clé correspondant à son empreinte OpenSSH SHA-256.
    pub fn delete_public_key(&mut self, name: &str, fingerprint: &str) -> Result<(), NorthError> {
        self.modify(|us| {
            let u = us
                .get_mut(name)
                .ok_or_else(|| NorthError::UnknownUser {
                    name: name.to_owned(),
                })?;
            let prior = u.keys.len();
            u.keys
                .retain(|c| fingerprint_key(c).as_deref() != Some(fingerprint));
            if prior == u.keys.len() {
                return Err(NorthError::Usage {
                    message: "empreinte de clé publique absente".to_owned(),
                });
            }
            Ok(())
        })
    }

    /// Liste les empreintes SHA-256 des clés publiques triées.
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

    /// Dit si une clé publique présentée est connue du compte.
    pub fn known_public_key(&self, name: &str, openssh_key: &str) -> bool {
        let Some(u) = self.users.get(name) else {
            return false;
        };
        u.keys.iter().any(|c| equal_key(c, openssh_key))
    }

    /// Liste les noms d'utilisateurs triés.
    pub fn list_entries(&self) -> Vec<String> {
        self.users.keys().cloned().collect()
    }
}

impl std::fmt::Debug for UserBase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseUtilisateurs")
            .field("utilisateurs", &self.users.len())
            .finish()
    }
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
        reason: "paramètres argon2 invalides".to_owned(),
    })?;
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| NorthError::InvalidUserName {
            reason: "hachage du mot de passe impossible".to_owned(),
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

/// L'authentificateur local utilise la base et valide les noms de certificats configurés.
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

/// Authentificateur local des mots de passe, clés SSH et certificats clients.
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
}
impl LocalAuthenticator {
    /// Crée un authentificateur local, cache borné et concurrence de hachage réglable.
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
                    "authentificateur local non initialisé : tous les mots de passe seront refusés"
                );
                Self::not_initialized(base, rules, cache_duration, computations_concurrent)
            }
        }
    }

    /// Construit l'authentificateur ou renvoie l'erreur de génération d'aléa / d'empreinte.
    pub fn try_new(
        base: Arc<RwLock<UserBase>>,
        rules: Vec<CertificateNameRule>,
        cache_duration: Duration,
        computations_concurrent: usize,
    ) -> Result<LocalAuthenticator, NorthError> {
        let mut cached_key = [0u8; 32];
        fill_random(Path::new("/dev/urandom"), &mut cached_key)?;
        let fingerprint_fake = compute_hash("valeur-factice-pour-cout-constant")?;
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
        let mut last = self
            .last_reread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.elapsed() >= Duration::from_secs(1) {
            *last = Instant::now();
            let mut base = self
                .base
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if base.reload_if_modified()? {
                self.clear_cache();
            }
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
                c.0.get(&key)
                    .is_some_and(|(t, expected)| t.elapsed() < self.cache_duration && *expected == h)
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
            Ok(Self::identity(&name, Method::Certificate, address, listener))
        } else {
            Err(auth_denial())
        }
    }
}
fn auth_denial() -> NorthError {
    NorthError::Authentication {
        reason: "identifiants refusés".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    // Un fichier d'utilisateurs modifiable par d'autres comptes est refusé au chargement.
    // exigence: BRIEF-SEC-1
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
        assert!(outcome.is_err(), "base en 0666 acceptée");
    }

    use super::*;

    // Le nom combine une séquence atomique et huit octets du générateur système.
    // exigence: NSO-OPS-AAA-02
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

    // Chaque expiration retire aussi son entrée FIFO; le cache reste borné après une longue série.
    // exigence: NSO-OPS-AAA-03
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

    // Le constructeur prépare l'empreinte factice avant toute vérification.
    // exigence: BRIEF-TECH-13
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

    // Une source d'entropie absente remonte une erreur au lieu d'une clé nulle.
    // exigence: BRIEF-SEC-5
    #[test]
    fn random_failure_is_propagated() {
        let mut key = [0u8; 32];
        let path =
            std::env::temp_dir().join(format!("wp425-aleatoire-absent-{}", std::process::id()));
        assert!(fill_random(&path, &mut key).is_err());
    }

    // L'instant de relecture reste valide même si le recul ne peut être représenté.
    // exigence: NSO-OPS-AAA-01
    #[test]
    fn initial_reread_instant_is_bounded() {
        let now = Instant::now();
        assert!(reread_instant_initial(now) <= now);
    }

    // Le chargement refuse un algorithme différent ou des paramètres trop coûteux.
    // exigence: BRIEF-TECH-13
    #[test]
    fn loading_rejects_algorithm_and_phc_parameters_out_of_bounds() {
        let valid = compute_hash("test-parametres-phc").unwrap();
        let other_algo = valid.replacen("argon2id", "argon2i", 1);
        let giant_memory = valid.replacen("m=19456", "m=999999999", 1);
        assert!(verify_phc_load(&valid).is_ok());
        assert!(verify_phc_load(&other_algo).is_err());
        assert!(verify_phc_load(&giant_memory).is_err());
    }

    // La longueur explicite sépare les frontières nom / mot de passe.
    // exigence: NSO-OPS-AAA-03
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
        eprintln!("WP425 hachage Argon2id pour {PASSWORD_MAX} octets en release : {duration:?}");
    }
}
