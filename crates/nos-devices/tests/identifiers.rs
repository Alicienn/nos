//! Acceptance tests (WP215T) for credentials stored **encrypted**: authenticated encryption,
//! master key, no leakage (store bytes, `Debug`, `Display`, traces, errors) and
//! integrity.
//!
//! Written against the public API of contract WP203 (`crates/nos-devices/src/identifiers.rs` and
//! `inventory.rs`), without guessing absent APIs. All secrets and all keys are drawn at random
//! at runtime: no real secret, no key in the repository.
//!
//! The 2024 edition forbids `set_var` (`unsafe_code = "forbid"`): the tests that read the key from
//! the environment re-run the test binary on a single test (`--exact`) with variables
//! set by `Command::env`. The parent checks that the child succeeded; the child carries the real
//! assertions.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_devices::errors::DeviceError;
use nos_devices::identifiers::{
    MasterKey, EncryptedCredentials, KEY_SIZE, NONCE_SIZE, MASTER_KEY_VARIABLE,
    MASTER_KEY_FILE_VARIABLE, encrypt, decrypt,
};
use nos_devices::inventory::{
    Device, Inventory, DeviceModification, CredentialsSource, device_name,
};
use nos_store::engine::{Timestamp, DeviceId, Store, StoreOptions};
use proptest::prelude::*;

const PROFILE: &str = "profil-wp215t";
const FINGERPRINT: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const VAR_CHILD: &str = "NOS_WP215T_ENFANT";
const VAR_KEY_HEX: &str = "NOS_WP215T_CLE_HEX";
const LABEL_SIZE: usize = 16;

// ---------------------------------------------------------------------------------------
// General helpers (no unwrap nor expect)
// ---------------------------------------------------------------------------------------

/// Unwraps a `Result`, citing the context.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Random (hexadecimal) string prefixed with `path_prefix`, drawn at runtime.
fn random(path_prefix: &str) -> String {
    let mut output = String::from(path_prefix);
    output.push_str(&hex(&random_bytes(16)));
    output
}

/// `n` bytes drawn at runtime (no cryptographic generator: these are test values).
fn random_bytes(n: usize) -> Vec<u8> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut output = Vec::with_capacity(n + 8);
    while output.len() < n {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        output.extend_from_slice(&h.finish().to_le_bytes());
    }
    output.truncate(n);
    output
}

fn random_key() -> [u8; KEY_SIZE] {
    let mut bytes = [0u8; KEY_SIZE];
    bytes.copy_from_slice(&random_bytes(KEY_SIZE));
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|o| format!("{o:02x}")).collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| {
            ok(
                u8::from_str_radix(&text[2 * i..2 * i + 2], 16),
                "hexadécimal",
            )
        })
        .collect()
}

/// Standard Base64 (with `=`), hand-written so as not to depend on the implementation under test.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for block in bytes.chunks(3) {
        let b0 = u32::from(block[0]);
        let b1 = u32::from(*block.get(1).unwrap_or(&0));
        let b2 = u32::from(*block.get(2).unwrap_or(&0));
        let v = (b0 << 16) | (b1 << 8) | b2;
        output.push(char::from(ALPHABET[(v >> 18) as usize & 63]));
        output.push(char::from(ALPHABET[(v >> 12) as usize & 63]));
        output.push(if block.len() > 1 {
            char::from(ALPHABET[(v >> 6) as usize & 63])
        } else {
            '='
        });
        output.push(if block.len() > 2 {
            char::from(ALPHABET[v as usize & 63])
        } else {
            '='
        });
    }
    output
}

/// Temporary directory removed at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let path = std::env::temp_dir().join(random("nos-wp215t-id-"));
        ok(std::fs::create_dir_all(&path), "création du dossier");
        Folder(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn id(name: &str) -> DeviceId {
    ok(device_name(name), "nom d'équipement")
}

fn profiles() -> Vec<String> {
    vec![PROFILE.to_owned()]
}

fn timestamp(n: u64) -> Timestamp {
    Timestamp(1_700_000_000_000 + n)
}

fn device_encrypted(name: &str, digits: EncryptedCredentials) -> Device {
    ok(
        Device::new(
            name,
            "192.0.2.10",
            PROFILE,
            CredentialsSource::Digits(digits),
            FINGERPRINT,
        ),
        "construction de l'équipement",
    )
}

/// True if the two keys encrypt and decrypt in the same way (the key has neither `Clone` nor `Eq`).
fn same_key(a: &MasterKey, b: &MasterKey) -> bool {
    let r1 = id("r1");
    let Ok(c) = encrypt("u", "p", a, &r1) else {
        return false;
    };
    match decrypt(&c, b, &r1) {
        Ok(plain) => plain.user() == "u" && plain.password() == "p",
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------------------
// Child process (environment variables)
// ---------------------------------------------------------------------------------------

fn is_child(test: &str) -> bool {
    std::env::var(VAR_CHILD).as_deref() == Ok(test)
}

/// Re-runs the test binary on `test` only. The two inherited key variables are removed;
/// `env` sets the others.
fn launch_child(test: &str, env: &[(&str, String)]) -> Output {
    let exe = ok(std::env::current_exe(), "binaire de test");
    let mut command = Command::new(exe);
    command
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env_remove(MASTER_KEY_VARIABLE)
        .env_remove(MASTER_KEY_FILE_VARIABLE)
        .env(VAR_CHILD, test);
    for (name, value) in env {
        command.env(name, value);
    }
    ok(command.output(), "lancement du test enfant")
}

/// The child succeeded and ran exactly one test (a filter that matches nothing fails).
fn succeeded(output: &Output) -> bool {
    output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed")
}

fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// In the child: the expected key (bytes passed in hexadecimal by the parent).
fn expected_key() -> MasterKey {
    let bytes = from_hex(&ok(std::env::var(VAR_KEY_HEX), "clé attendue"));
    let mut key = [0u8; KEY_SIZE];
    key.copy_from_slice(&bytes);
    MasterKey::from_bytes(key)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    ok(
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)),
        "droits du fichier de clé",
    );
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

/// Writes a key file (permissions 0600) into a new directory; returns the directory and the path.
fn key_file(content: &str) -> (Folder, PathBuf) {
    let folder = Folder::new();
    let file = folder.path().join("cle");
    ok(
        std::fs::write(&file, content),
        "écriture du fichier de clé",
    );
    set_mode(&file, 0o600);
    (folder, file)
}

// ---------------------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SEC-2
#[test]
fn id_encrypt_then_decrypt() {
    let key = MasterKey::from_bytes(random_key());
    let r1 = id("r1");
    let user = random("u");
    let password = random("mdp");
    let digits = ok(encrypt(&user, &password, &key, &r1), "chiffrer");
    // nonce ‖ (u32 length ‖ user ‖ u32 length ‖ password) ‖ tag
    assert_eq!(
        digits.bytes().len(),
        NONCE_SIZE + 4 + user.len() + 4 + password.len() + LABEL_SIZE,
        "forme nonce ‖ chiffré ‖ étiquette"
    );
    let plain = ok(decrypt(&digits, &key, &r1), "déchiffrer");
    assert_eq!(plain.user(), user);
    assert_eq!(plain.password(), password);
    // the ciphertext read back from its bytes decrypts the same way
    let reread = EncryptedCredentials::from_bytes(digits.bytes().to_vec());
    assert_eq!(reread, digits);
    let clair2 = ok(decrypt(&reread, &key, &r1), "déchiffrer la copie");
    assert_eq!(clair2.password(), password);
}

// exigence: NSO-DEVICE-AUTHGROUP-13
// exigence: BRIEF-SEC-2, BRIEF-SEC-5
#[test]
fn id_secret_absent_in_plain_store() {
    let key_bytes = random_key();
    let key = MasterKey::from_bytes(key_bytes);
    let r1 = id("r1");
    let user = random("utilisateur-");
    let password = random("motdepasse-");
    let folder = Folder::new();
    let file = folder.path().join("magasin.redb");
    {
        let store = ok(
            Store::open(&file, StoreOptions::default()),
            "ouvrir",
        );
        let inventory = Inventory::on(&store);
        let digits = ok(encrypt(&user, &password, &key, &r1), "chiffrer");
        ok(
            inventory.add(
                device_encrypted("r1", digits),
                &profiles(),
                "alice",
                timestamp(1),
            ),
            "ajouter",
        );
        // a later change does not leave the secret in the history either
        let m = DeviceModification {
            port: Some(2022),
            ..DeviceModification::default()
        };
        ok(
            inventory.modify(&r1, m, &profiles(), "alice", timestamp(2)),
            "modifier",
        );
    }
    let mut forbidden: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, value) in [
        ("utilisateur", &user),
        ("mot de passe", &password),
    ] {
        forbidden.push((format!("{name} UTF-8"), value.as_bytes().to_vec()));
        let u16le: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
        forbidden.push((format!("{name} UTF-16 LE"), u16le));
        let u16be: Vec<u8> = value.encode_utf16().flat_map(u16::to_be_bytes).collect();
        forbidden.push((format!("{name} UTF-16 BE"), u16be));
    }
    forbidden.push(("clé (octets)".to_owned(), key_bytes.to_vec()));
    forbidden.push(("clé (base 64)".to_owned(), base64(&key_bytes).into_bytes()));
    forbidden.push(("clé (hex)".to_owned(), hex(&key_bytes).into_bytes()));

    let mut total = 0usize;
    for entry in ok(std::fs::read_dir(folder.path()), "lecture du dossier") {
        let path = ok(entry, "entrée").path();
        if !path.is_file() {
            continue;
        }
        let bytes = ok(std::fs::read(&path), "lecture d'un fichier du magasin");
        total += bytes.len();
        for (name, pattern) in &forbidden {
            assert!(
                !bytes.windows(pattern.len()).any(|f| f == pattern.as_slice()),
                "{name} trouvé en clair dans {}",
                path.display()
            );
        }
    }
    assert!(total > 0, "le magasin contient des octets");

    // the secret is indeed kept (encrypted): reopen then decrypt
    let store = ok(
        Store::open(&file, StoreOptions::default()),
        "rouvrir",
    );
    let reread = ok(Inventory::on(&store).obtain(&r1), "obtenir");
    let Some(device) = reread else {
        panic!("r1 absent après réouverture");
    };
    let target = ok(Inventory::ssh_target_with(&device, &key), "cible SSH");
    assert_eq!(target.user, user);
}

// exigence: BRIEF-TECH-13
#[test]
fn id_two_different_encryptions() {
    let key = MasterKey::from_bytes(random_key());
    let r1 = id("r1");
    let mut digits = Vec::new();
    for _ in 0..20 {
        digits.push(ok(encrypt("admin", "motdepasse", &key, &r1), "chiffrer"));
    }
    let distinct_items: HashSet<Vec<u8>> = digits.iter().map(|c| c.bytes().to_vec()).collect();
    assert_eq!(distinct_items.len(), digits.len(), "chiffrés tous différents");
    let nonces: HashSet<Vec<u8>> = digits
        .iter()
        .map(|c| c.bytes()[..NONCE_SIZE].to_vec())
        .collect();
    assert_eq!(nonces.len(), digits.len(), "nonces tous différents");
    // yet all decrypt to the same value
    for c in &digits {
        let plain = ok(decrypt(c, &key, &r1), "déchiffrer");
        assert_eq!(plain.user(), "admin");
        assert_eq!(plain.password(), "motdepasse");
    }
    // the plaintext does not appear as-is in the ciphertext
    for c in &digits {
        assert!(
            !c.bytes().windows(10).any(|f| f == b"motdepasse"),
            "mot de passe en clair dans le chiffré"
        );
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_bad_key() {
    let key = MasterKey::from_bytes(random_key());
    let other_bytes = random_key();
    let other = MasterKey::from_bytes(other_bytes);
    let r1 = id("r1");
    let user = random("u");
    let password = random("mdp");
    let digits = ok(encrypt(&user, &password, &key, &r1), "chiffrer");
    let error = match decrypt(&digits, &other, &r1) {
        Err(e) => e,
        Ok(_) => panic!("une autre clé ne doit pas déchiffrer"),
    };
    match &error {
        DeviceError::DecryptionImpossible { device } => {
            assert_eq!(device, &r1, "l'erreur nomme l'équipement");
        }
        other => panic!("DechiffrementImpossible attendue, reçu {other:?}"),
    }
    let displays = [error.to_string(), format!("{error:?}")];
    let forbidden = [
        user,
        password,
        base64(&other_bytes),
        hex(&other_bytes),
        hex(digits.bytes()),
        base64(digits.bytes()),
        format!("{:?}", digits.bytes()),
    ];
    for text in &displays {
        assert!(text.contains("r1"), "nomme l'équipement : {text}");
        for interdit in &forbidden {
            assert!(!text.contains(interdit.as_str()), "fuite dans : {text}");
        }
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_encrypted_from_other_device_refused() {
    let key = MasterKey::from_bytes(random_key());
    let r1 = id("r1");
    let r2 = id("r2");
    let digits = ok(
        encrypt("admin", "motdepasse", &key, &r1),
        "chiffrer pour r1",
    );
    // for r1: good
    assert!(decrypt(&digits, &key, &r1).is_ok());
    // for r2: refused, even with the right key
    match decrypt(&digits, &key, &r2) {
        Err(DeviceError::DecryptionImpossible { device }) => {
            assert_eq!(device, r2);
        }
        other => panic!("DechiffrementImpossible attendue, reçu {other:?}"),
    }
    // copied into the record of r2: reading the SSH target fails the same way
    let eq2 = device_encrypted("r2", digits);
    match Inventory::ssh_target_with(&eq2, &key) {
        Err(DeviceError::DecryptionImpossible { device }) => {
            assert_eq!(device, r2);
        }
        other => panic!("DechiffrementImpossible attendue, reçu {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Master key
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SEC-5
#[test]
fn id_key_absent() {
    if !is_child("id_key_absent") {
        let output = launch_child("id_key_absent", &[]);
        assert!(succeeded(&output), "{}", text(&output));
        return;
    }
    let error = match MasterKey::from_environment() {
        Err(e) => e,
        Ok(_) => panic!("aucune clé ne devrait être trouvée"),
    };
    match &error {
        DeviceError::AbsentMasterKey {
            device,
            variable,
        } => {
            assert!(device.is_none(), "aucun équipement visé à ce stade");
            assert_eq!(variable, MASTER_KEY_VARIABLE);
        }
        other => panic!("CleMaitresseAbsente attendue, reçu {other:?}"),
    }
    assert!(error.to_string().contains(MASTER_KEY_VARIABLE));
    // and using an encrypted record fails immediately, naming the device
    let eq = device_encrypted(
        "r1",
        EncryptedCredentials::from_bytes(random_bytes(48)),
    );
    match Inventory::ssh_target(&eq) {
        Err(DeviceError::AbsentMasterKey { device, .. }) => {
            assert_eq!(device, Some(id("r1")));
        }
        other => panic!("CleMaitresseAbsente attendue, reçu {other:?}"),
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_key_invalid() {
    let valid = random_key();
    let rejections: Vec<(&str, String)> = vec![
        ("31 octets", base64(&random_bytes(31))),
        ("33 octets", base64(&random_bytes(33))),
        ("64 octets", base64(&random_bytes(64))),
        ("vide", String::new()),
        ("espaces seuls", "    ".to_owned()),
        (
            "caractères hors alphabet",
            format!("{}!!!!", random("x")),
        ),
        ("espace au milieu", {
            let t = base64(&valid);
            format!("{} {}", &t[..20], &t[20..])
        }),
        ("trop de « = »", format!("{}=", base64(&valid))),
        ("hexadécimal (64 caractères)", hex(&valid)),
    ];
    for (name, text) in &rejections {
        match MasterKey::from_base64(text) {
            Err(DeviceError::InvalidMasterKey { reason }) => {
                assert!(!reason.is_empty(), "{name} : raison vide");
                if !text.trim().is_empty() {
                    assert!(
                        !reason.contains(text.as_str()),
                        "{name} : la raison recopie la valeur : {reason}"
                    );
                }
            }
            other => panic!("{name} : CleMaitresseInvalide attendue, reçu {other:?}"),
        }
    }
    // the alphabet is the standard one (+ and /), not the one for addresses (- and _)
    let more_slash = [0xFBu8; KEY_SIZE];
    let standard = base64(&more_slash);
    assert!(standard.contains('+') && standard.contains('/'));
    let address = standard.replace('+', "-").replace('/', "_");
    assert!(
        matches!(
            MasterKey::from_base64(&address),
            Err(DeviceError::InvalidMasterKey { .. })
        ),
        "alphabet des adresses refusé"
    );
    let key_standard = ok(MasterKey::from_base64(&standard), "alphabet standard");
    assert!(same_key(
        &key_standard,
        &MasterKey::from_bytes(more_slash)
    ));
    // with or without a final "=": accepted, same key
    let expected_value = MasterKey::from_bytes(valid);
    let with = base64(&valid);
    assert!(with.ends_with('='));
    let without = with.trim_end_matches('=').to_owned();
    for (name, text) in [("avec =", &with), ("sans =", &without)] {
        let key = ok(MasterKey::from_base64(text), name);
        assert!(same_key(&key, &expected_value), "{name} : même clé");
    }
    // another key is not the same
    let other = ok(
        MasterKey::from_base64(&base64(&random_key())),
        "autre clé",
    );
    assert!(!same_key(&other, &expected_value));
}

// exigence: BRIEF-SEC-2
#[test]
fn id_key_from_variable() {
    let bytes = random_key();
    if !is_child("id_key_from_variable") {
        let output = launch_child(
            "id_key_from_variable",
            &[
                (MASTER_KEY_VARIABLE, base64(&bytes)),
                (VAR_KEY_HEX, hex(&bytes)),
            ],
        );
        assert!(succeeded(&output), "{}", text(&output));
        return;
    }
    let read_data = ok(
        MasterKey::from_environment(),
        "clé de l'environnement",
    );
    assert!(same_key(&read_data, &expected_key()));
}

// exigence: BRIEF-SEC-2
#[test]
fn id_key_variable_invalid_in_environment() {
    let test = "id_key_variable_invalid_in_environment";
    if !is_child(test) {
        let output = launch_child(
            test,
            &[(MASTER_KEY_VARIABLE, base64(&random_bytes(31)))],
        );
        assert!(succeeded(&output), "{}", text(&output));
        return;
    }
    let value = ok(std::env::var(MASTER_KEY_VARIABLE), "variable");
    match MasterKey::from_environment() {
        Err(DeviceError::InvalidMasterKey { reason }) => {
            assert!(!reason.contains(&value), "la raison recopie la valeur");
        }
        other => panic!("CleMaitresseInvalide attendue, reçu {other:?}"),
    }
}

// exigence: BRIEF-SEC-5
#[test]
fn id_key_from_file() {
    let bytes = random_key();
    if !is_child("id_key_from_file") {
        // final newline: ignored
        let (_folder, file) = key_file(&format!("{}\n", base64(&bytes)));
        let output = launch_child(
            "id_key_from_file",
            &[
                (
                    MASTER_KEY_FILE_VARIABLE,
                    file.display().to_string(),
                ),
                (VAR_KEY_HEX, hex(&bytes)),
            ],
        );
        assert!(succeeded(&output), "{}", text(&output));
        return;
    }
    let read_data = ok(MasterKey::from_environment(), "clé du fichier");
    assert!(same_key(&read_data, &expected_key()), "même clé que les octets");
    // 0400 (read-only for the owner) is also accepted
    let path = PathBuf::from(ok(
        std::env::var(MASTER_KEY_FILE_VARIABLE),
        "chemin du fichier",
    ));
    set_mode(&path, 0o400);
    let read_data = ok(MasterKey::from_environment(), "clé du fichier 0400");
    assert!(same_key(&read_data, &expected_key()));
}

// exigence: BRIEF-SEC-5
#[cfg(unix)]
#[test]
fn id_key_file_readable_by_all_refused() {
    let test = "id_key_file_readable_by_all_refused";
    let bytes = random_key();
    if !is_child(test) {
        let (_folder, file) = key_file(&base64(&bytes));
        let output = launch_child(
            test,
            &[
                (
                    MASTER_KEY_FILE_VARIABLE,
                    file.display().to_string(),
                ),
                (VAR_KEY_HEX, hex(&bytes)),
            ],
        );
        assert!(succeeded(&output), "{}", text(&output));
        return;
    }
    // permissions 0600: accepted (starting check)
    assert!(MasterKey::from_environment().is_ok());
    let path = PathBuf::from(ok(
        std::env::var(MASTER_KEY_FILE_VARIABLE),
        "chemin du fichier",
    ));
    let content = ok(std::fs::read_to_string(&path), "contenu");
    for mode in [0o640, 0o604, 0o644, 0o660, 0o666, 0o610, 0o601] {
        set_mode(&path, mode);
        match MasterKey::from_environment() {
            Err(DeviceError::InvalidMasterKey { reason }) => {
                assert!(
                    !reason.contains(content.trim()),
                    "mode {mode:o} : la raison recopie la clé"
                );
            }
            other => panic!("mode {mode:o} : CleMaitresseInvalide attendue, reçu {other:?}"),
        }
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_key_file_absent() {
    let test = "id_key_file_absent";
    if !is_child(test) {
        let folder = Folder::new();
        let output = launch_child(
            test,
            &[(
                MASTER_KEY_FILE_VARIABLE,
                folder.path().join("absent").display().to_string(),
            )],
        );
        assert!(succeeded(&output), "{}", text(&output));
        return;
    }
    // the designated file does not exist: unreadable, not "absent"
    assert!(matches!(
        MasterKey::from_environment(),
        Err(DeviceError::InvalidMasterKey { .. })
    ));
}

// exigence: BRIEF-SEC-2
#[test]
fn id_key_two_sources_refused() {
    let test = "id_key_two_sources_refused";
    let bytes = random_key();
    if !is_child(test) {
        let (_folder, file) = key_file(&base64(&bytes));
        let output = launch_child(
            test,
            &[
                (MASTER_KEY_VARIABLE, base64(&bytes)),
                (
                    MASTER_KEY_FILE_VARIABLE,
                    file.display().to_string(),
                ),
            ],
        );
        assert!(succeeded(&output), "{}", text(&output));
        return;
    }
    // each source is fine, but both together are ambiguous
    assert!(matches!(
        MasterKey::from_environment(),
        Err(DeviceError::InvalidMasterKey { .. })
    ));
}

// ---------------------------------------------------------------------------------------
// No visible secret
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-AUTHGROUP-13
// exigence: BRIEF-SEC-2
#[test]
fn id_debug_and_display_without_secret() {
    let key_bytes = random_key();
    let key = MasterKey::from_bytes(key_bytes);
    let r1 = id("r1");
    let user = random("u");
    let password = random("mdp");
    let digits = ok(encrypt(&user, &password, &key, &r1), "chiffrer");
    let plain = ok(decrypt(&digits, &key, &r1), "déchiffrer");
    let device = device_encrypted("r1", digits.clone());
    let modification = DeviceModification {
        identifiers: Some(CredentialsSource::Digits(digits.clone())),
        ..DeviceModification::default()
    };

    assert_eq!(format!("{key:?}"), "CleMaitresse(***)");
    assert_eq!(
        format!("{digits:?}"),
        format!("IdentifiantsChiffres({} octets)", digits.bytes().len())
    );
    assert_eq!(
        format!("{plain:?}"),
        "IdentifiantsEnClair { user: \"***\", mot_de_passe: \"***\" }"
    );
    assert_eq!(
        CredentialsSource::Digits(digits.clone()).to_string(),
        "identifiants chiffrés"
    );

    let decryption_error = DeviceError::DecryptionImpossible {
        device: r1.clone(),
    };
    let outputs: Vec<(&str, String)> = vec![
        ("Debug clé", format!("{key:?}")),
        ("Debug clé (joli)", format!("{key:#?}")),
        ("Debug chiffré", format!("{digits:?}")),
        ("Debug chiffré (joli)", format!("{digits:#?}")),
        ("Debug clair", format!("{plain:?}")),
        ("Debug clair (joli)", format!("{plain:#?}")),
        ("Debug équipement", format!("{device:?}")),
        ("Debug équipement (joli)", format!("{device:#?}")),
        ("Display équipement", device.to_string()),
        ("Debug source", format!("{:?}", device.identifiers)),
        ("Display source", device.identifiers.to_string()),
        ("Debug modification", format!("{modification:?}")),
        ("Display erreur", decryption_error.to_string()),
        ("Debug erreur", format!("{decryption_error:?}")),
    ];
    let forbidden = [
        user,
        password,
        base64(&key_bytes),
        hex(&key_bytes),
        format!("{key_bytes:?}"),
        hex(digits.bytes()),
        base64(digits.bytes()),
        format!("{:?}", digits.bytes()),
    ];
    for (name, output) in &outputs {
        assert!(!output.is_empty(), "{name} : sortie vide");
        for interdit in &forbidden {
            assert!(
                !output.contains(interdit.as_str()),
                "{name} : valeur sensible dans la sortie : {output}"
            );
        }
    }
    assert!(
        outputs[4].1.contains("***"),
        "le secret en clair s'affiche en ***"
    );
}

/// Shared buffer that receives everything `tracing` writes.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut buffer) = self.0.lock() {
            buffer.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_traces_without_secret() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);

    let key_bytes = random_key();
    let key = MasterKey::from_bytes(key_bytes);
    let r1 = id("r1");
    let user = random("u");
    let password = random("mdp");
    tracing::info!("sonde-wp215t");

    let digits = ok(encrypt(&user, &password, &key, &r1), "chiffrer");
    let plain = ok(decrypt(&digits, &key, &r1), "déchiffrer");
    assert_eq!(plain.password(), password);
    // a decryption failure does not log anything sensitive either
    let other = MasterKey::from_bytes(random_key());
    assert!(decrypt(&digits, &other, &r1).is_err());

    let store = ok(Store::in_memory(), "magasin");
    let inventory = Inventory::on(&store);
    let initial = ok(
        Device::new(
            "r1",
            "192.0.2.10",
            PROFILE,
            CredentialsSource::Environment {
                user: "NOS_WP215T_U".to_owned(),
                password: "NOS_WP215T_P".to_owned(),
            },
            FINGERPRINT,
        ),
        "équipement",
    );
    ok(
        inventory.add(initial, &profiles(), "alice", timestamp(1)),
        "ajouter",
    );
    let m = DeviceModification {
        identifiers: Some(CredentialsSource::Digits(digits.clone())),
        ..DeviceModification::default()
    };
    let commit = ok(
        inventory.modify(&r1, m, &profiles(), "alice", timestamp(2)),
        "modifier",
    );
    assert!(commit.is_some());
    let reread = ok(inventory.obtain(&r1), "obtenir");
    let Some(reread) = reread else {
        panic!("r1 absent");
    };
    let target = ok(Inventory::ssh_target_with(&reread, &key), "cible SSH");
    assert_eq!(target.user, user);
    drop(guard);

    let traces = String::from_utf8_lossy(&capture.0.lock().map(|t| t.clone()).unwrap_or_default())
        .into_owned();
    assert!(traces.contains("sonde-wp215t"), "la capture fonctionne");
    let forbidden = [
        user,
        password,
        base64(&key_bytes),
        hex(&key_bytes),
        format!("{key_bytes:?}"),
        hex(digits.bytes()),
        base64(digits.bytes()),
        format!("{:?}", digits.bytes()),
    ];
    for interdit in &forbidden {
        assert!(
            !traces.contains(interdit.as_str()),
            "valeur sensible dans les traces : {traces}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Integrity
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SEC-2
#[test]
fn id_encrypted_modified_integrity_error() {
    let key = MasterKey::from_bytes(random_key());
    let r1 = id("r1");
    let digits = ok(encrypt("admin", "motdepasse", &key, &r1), "chiffrer");
    let n = digits.bytes().len();
    assert!(n > NONCE_SIZE + LABEL_SIZE);
    // one byte changes, at each position (nonce, ciphertext, tag)
    for position in 0..n {
        for masked in [0x01u8, 0x80, 0xFF] {
            let mut bytes = digits.bytes().to_vec();
            bytes[position] ^= masked;
            let modified = EncryptedCredentials::from_bytes(bytes);
            match decrypt(&modified, &key, &r1) {
                Err(DeviceError::DecryptionImpossible { device }) => {
                    assert_eq!(device, r1);
                }
                Err(other) => panic!("position {position} : mauvaise erreur {other:?}"),
                Ok(_) => panic!("position {position} : un chiffré modifié a été accepté"),
            }
        }
    }
    // one extra byte at the end is also refused
    let mut extend = digits.bytes().to_vec();
    extend.push(0);
    assert!(
        decrypt(&EncryptedCredentials::from_bytes(extend), &key, &r1).is_err(),
        "octet ajouté"
    );
    // the original stays readable
    assert!(decrypt(&digits, &key, &r1).is_ok());
}

// exigence: BRIEF-TEST-7
#[test]
fn id_encrypted_truncated() {
    let key = MasterKey::from_bytes(random_key());
    let r1 = id("r1");
    for length in [0usize, 1, 11, 12, 13, 27, 28] {
        let bytes = random_bytes(length);
        match decrypt(&EncryptedCredentials::from_bytes(bytes), &key, &r1) {
            Err(DeviceError::DecryptionImpossible { device }) => {
                assert_eq!(device, r1, "longueur {length}");
            }
            Err(other) => panic!("longueur {length} : mauvaise erreur {other:?}"),
            Ok(_) => panic!("longueur {length} : un chiffré bidon a été accepté"),
        }
    }
    // a real ciphertext cut, at each length
    let digits = ok(encrypt("admin", "motdepasse", &key, &r1), "chiffrer");
    for cut in 0..digits.bytes().len() {
        let short = EncryptedCredentials::from_bytes(digits.bytes()[..cut].to_vec());
        assert!(
            matches!(
                decrypt(&short, &key, &r1),
                Err(DeviceError::DecryptionImpossible { .. })
            ),
            "coupé à {cut} octets"
        );
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_secret_empty() {
    let key = MasterKey::from_bytes(random_key());
    let r1 = id("r1");
    for (user, password) in [("admin", ""), ("", "motdepasse"), ("", "")] {
        match encrypt(user, password, &key, &r1) {
            Err(DeviceError::InvalidModification {
                device, field, ..
            }) => {
                assert_eq!(device, r1);
                assert_eq!(field, "identifiants");
            }
            other => panic!(
                "({user:?}, {password:?}) : ModificationInvalide attendue, reçu {other:?}"
            ),
        }
    }
    // upper bound: 1 024 bytes accepted, 1 025 refused (for each of the two fields)
    let limit = "a".repeat(1024);
    let too_much = "a".repeat(1025);
    let c = ok(encrypt(&limit, &limit, &key, &r1), "1 024 octets");
    let plain = ok(decrypt(&c, &key, &r1), "déchiffrer 1 024 octets");
    assert_eq!(plain.user(), limit);
    assert_eq!(plain.password(), limit);
    for (user, password) in [(&too_much, &limit), (&limit, &too_much)] {
        match encrypt(user, password, &key, &r1) {
            Err(DeviceError::InvalidModification { field, reason, .. }) => {
                assert_eq!(field, "identifiants");
                assert!(!reason.contains(&too_much), "la raison recopie le secret");
            }
            other => panic!("1 025 octets : ModificationInvalide attendue, reçu {other:?}"),
        }
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_secret_unicode() {
    let key = MasterKey::from_bytes(random_key());
    let r1 = id("r1");
    let case = [
        ("héloïse", "mot-de-passe-é€😀"),
        ("用户", "密码🔑"),
        ("e\u{301}", "\u{1F9D1}\u{200D}\u{1F4BB}"),
        ("a\0b", "tab\tretour\r\nfin"),
    ];
    for (user, password) in case {
        let c = ok(encrypt(user, password, &key, &r1), "chiffrer");
        let plain = ok(decrypt(&c, &key, &r1), "déchiffrer");
        assert_eq!(plain.user(), user);
        assert_eq!(plain.password(), password);
        assert_eq!(
            c.bytes().len(),
            NONCE_SIZE + 4 + user.len() + 4 + password.len() + LABEL_SIZE,
            "longueur en octets UTF-8"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn id_prop_aller_retour(
        user in proptest::collection::vec(any::<char>(), 1..=200)
            .prop_map(|v| v.into_iter().collect::<String>()),
        password in proptest::collection::vec(any::<char>(), 1..=200)
            .prop_map(|v| v.into_iter().collect::<String>()),
        bytes in proptest::array::uniform32(any::<u8>()),
        others in proptest::array::uniform32(any::<u8>()),
    ) {
        prop_assume!(bytes != others);
        let key = MasterKey::from_bytes(bytes);
        let other = MasterKey::from_bytes(others);
        let r1 = id("r1");
        let c = encrypt(&user, &password, &key, &r1)
            .map_err(|e| TestCaseError::fail(format!("chiffrer : {e:?}")))?;
        let plain = decrypt(&c, &key, &r1)
            .map_err(|e| TestCaseError::fail(format!("déchiffrer : {e:?}")))?;
        prop_assert_eq!(plain.user(), user.as_str());
        prop_assert_eq!(plain.password(), password.as_str());
        prop_assert!(
            matches!(
                decrypt(&c, &other, &r1),
                Err(DeviceError::DecryptionImpossible { .. })
            ),
            "une autre clé doit échouer"
        );
        let second = encrypt(&user, &password, &key, &r1)
            .map_err(|e| TestCaseError::fail(format!("chiffrer : {e:?}")))?;
        let distinct_items: BTreeSet<Vec<u8>> =
            [c.bytes().to_vec(), second.bytes().to_vec()].into_iter().collect();
        prop_assert_eq!(distinct_items.len(), 2);
    }
}
