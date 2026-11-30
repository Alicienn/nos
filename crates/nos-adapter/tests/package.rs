//! Locked tests of WP1102T: adapter packages (`adapter.yaml`), the catalog scan and the
//! validation of profile settings (`nos_adapter::package`).
//!
//! Every package is built in a temporary directory with a random name; nothing is
//! launched and nothing touches the network.
//!
//! Choices made where the contract is silent (also listed in the report):
//! - the key of the model directory is `yang_dir` (contract section 4 and the
//!   supervisor tests use it; the `yang:` shown in the work package text is not used);
//! - the `readme` key is optional and defaults to `README.md`; the file must exist;
//! - a refused package is reported as `AdapterError::PackageInvalid` whose package label or reason
//!   names the faulty key, file or directory; an oversized manifest or oversized models may also
//!   be reported as `AdapterError::LimitExceeded`; a missing or unreadable file may also be an
//!   `AdapterError::Io`;
//! - environment names are matched case-insensitively against `PASS`, `SECRET`, `TOKEN`, `KEY`;
//! - an environment value that references another variable (`$HOME`, `${NAME}`) is either kept
//!   literally or refused; it is never expanded;
//! - a `builtin` runtime that also declares `executable` is refused;
//! - `yang_modules` holds the `.yang` files directly inside the model directory, sorted, as
//!   absolute paths under the root or paths relative to it.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::error::Error;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_adapter::errors::AdapterError;
use nos_adapter::package::{
    AdapterCatalog, AdapterPackage, BuiltinKind, MAX_MANIFEST_BYTES, MAX_PACKAGE_YANG_BYTES,
    RuntimeSpec, SettingFieldSchema, SettingType, validate_settings,
};
use serde_json::{Value, json};

type R<T = ()> = Result<T, Box<dyn Error>>;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn random_u64() -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_usize(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.finish()
}

fn random_name(prefix: &str) -> String {
    format!("{prefix}-{:016x}", random_u64())
}

/// A private temporary directory, removed on drop.
struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new() -> R<Self> {
        let base = fs::canonicalize(std::env::temp_dir())?;
        let root = base.join(random_name("nos-pkg-test"));
        fs::create_dir(&root)?;
        Ok(Self { root })
    }

    /// Creates a sub-directory (and its parents) and returns its path.
    fn dir(&self, relative: &str) -> R<PathBuf> {
        let path = self.root.join(relative);
        fs::create_dir_all(&path)?;
        Ok(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_executable(path: &Path, mode: u32) -> R {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Writes a complete, valid `process` package under `dir` and returns its manifest text pieces.
/// `runtime_extra` is appended to the `runtime:` block (already indented by four spaces).
fn write_process_package(dir: &Path, name: &str, runtime_extra: &str, tail: &str) -> R {
    fs::create_dir_all(dir.join("yang"))?;
    fs::write(
        dir.join("yang").join("example.yang"),
        "module example { namespace \"urn:example\"; prefix ex; }\n",
    )?;
    fs::write(dir.join("README.md"), format!("# {name}\n"))?;
    write_executable(&dir.join("bin").join("adapter"), 0o755)?;
    let manifest = format!(
        "name: {name}\nversion: 1.2.0\nprotocol: nos.adapter.v1\nruntime:\n  type: process\n  executable: bin/adapter\n{runtime_extra}yang_dir: yang\n{tail}"
    );
    fs::write(dir.join("adapter.yaml"), manifest)?;
    Ok(())
}

/// Writes a complete, valid `builtin` package under `dir`.
fn write_builtin_package(dir: &Path, name: &str, kind: &str) -> R {
    fs::create_dir_all(dir.join("yang"))?;
    fs::write(
        dir.join("yang").join("example.yang"),
        "module example { namespace \"urn:example\"; prefix ex; }\n",
    )?;
    fs::write(dir.join("README.md"), format!("# {name}\n"))?;
    fs::write(
        dir.join("adapter.yaml"),
        format!(
            "name: {name}\nversion: 0.3.1\nprotocol: nos.adapter.v1\nruntime:\n  type: builtin\n  kind: {kind}\nyang_dir: yang\n"
        ),
    )?;
    Ok(())
}

/// Returns the error of a load or scan, failing the test when it succeeded.
fn refusal<T>(result: Result<T, AdapterError>) -> R<AdapterError> {
    match result {
        Ok(_) => Err("the package was accepted but must be refused".into()),
        Err(error) => Ok(error),
    }
}

/// Text that must name the faulty item: package label, reason, or the whole rendering.
fn mentions(error: &AdapterError, needle: &str) -> bool {
    let needle = needle.to_lowercase();
    let text = match error {
        AdapterError::PackageInvalid { package, reason } => format!("{package} {reason}"),
        other => other.to_string(),
    };
    text.to_lowercase().contains(&needle)
}

/// A refusal of the package itself, naming `needle`.
fn assert_invalid(error: &AdapterError, needle: &str) -> R {
    if !matches!(error, AdapterError::PackageInvalid { .. }) {
        return Err(format!("expected PackageInvalid, got {error:?}").into());
    }
    if !mentions(error, needle) {
        return Err(format!("the error must name `{needle}`: {error}").into());
    }
    Ok(())
}

/// A refusal that may also be a limit or an I/O error.
fn assert_refused_naming(error: &AdapterError, needle: &str, allow_limit: bool) -> R {
    match error {
        AdapterError::PackageInvalid { .. } => assert_invalid(error, needle),
        AdapterError::LimitExceeded { .. } if allow_limit => Ok(()),
        AdapterError::Io { .. } => Ok(()),
        other => Err(format!("unexpected error kind: {other:?}").into()),
    }
}

fn resolve(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

// ---------------------------------------------------------------------------------------------
// Loading a package
// ---------------------------------------------------------------------------------------------

#[test]
fn pkg_loads_a_valid_process_package() -> R {
    // exigence: NSO-DEVICE-NEDID-02
    let scratch = Scratch::new()?;
    let name = random_name("proc");
    let dir = scratch.dir("pkg")?;
    write_process_package(
        &dir,
        &name,
        "  args: [\"--serve\", \"--quiet\"]\n  env:\n    ADAPTER_DATA_DIR: \"$PACKAGE_DIR/data\"\n    ADAPTER_MODE: plain\n",
        "readme: README.md\nsettings_schema:\n  port:\n    type: integer\n    required: false\n  host:\n    type: string\n    required: true\n",
    )?;
    fs::write(
        dir.join("yang").join("other.yang"),
        "module other { namespace \"urn:other\"; prefix ot; }\n",
    )?;

    let package = AdapterPackage::load(&dir)?;
    assert_eq!(package.root, fs::canonicalize(&dir)?);
    assert_eq!(package.manifest.name, name);
    assert_eq!(package.manifest.version, "1.2.0");
    assert_eq!(package.manifest.protocol, "nos.adapter.v1");
    assert_eq!(package.manifest.yang_dir, Path::new("yang"));
    assert_eq!(package.manifest.readme, Path::new("README.md"));
    match &package.manifest.runtime {
        RuntimeSpec::Process {
            executable,
            args,
            env,
        } => {
            assert_eq!(executable, Path::new("bin/adapter"));
            assert_eq!(args, &vec!["--serve".to_owned(), "--quiet".to_owned()]);
            let data = format!("{}/data", package.root.display());
            assert_eq!(env.get("ADAPTER_DATA_DIR"), Some(&data));
            assert_eq!(env.get("ADAPTER_MODE").map(String::as_str), Some("plain"));
            assert_eq!(env.len(), 2);
        }
        other => return Err(format!("expected a process runtime, got {other:?}").into()),
    }
    let mut expected = BTreeMap::new();
    expected.insert(
        "host".to_owned(),
        SettingFieldSchema {
            kind: SettingType::String,
            required: true,
        },
    );
    expected.insert(
        "port".to_owned(),
        SettingFieldSchema {
            kind: SettingType::Integer,
            required: false,
        },
    );
    assert_eq!(package.manifest.settings_schema, expected);
    assert_eq!(package.yang_modules.len(), 2);
    Ok(())
}

#[test]
fn pkg_loads_a_valid_builtin_package() -> R {
    // exigence: NSO-DEVICE-NEDID-02
    let scratch = Scratch::new()?;
    let kinds = [
        ("cli", BuiltinKind::Cli),
        ("tl1", BuiltinKind::Tl1),
        ("restconf", BuiltinKind::Restconf),
    ];
    for (text, expected) in kinds {
        let name = random_name(text);
        let dir = scratch.dir(&format!("pkg-{text}"))?;
        write_builtin_package(&dir, &name, text)?;
        // A builtin package has no executable at all.
        assert!(!dir.join("bin").exists());
        let package = AdapterPackage::load(&dir)?;
        assert_eq!(package.manifest.name, name);
        assert_eq!(package.manifest.version, "0.3.1");
        assert_eq!(
            package.manifest.runtime,
            RuntimeSpec::Builtin { kind: expected }
        );
        assert_eq!(expected.as_str(), text);
        assert!(package.manifest.settings_schema.is_empty());
    }
    Ok(())
}

#[test]
fn pkg_refuses_unknown_manifest_keys() -> R {
    // exigence: BRIEF-SEC-1
    let scratch = Scratch::new()?;
    let name = random_name("keys");
    let cases = [
        // (extra top-level text, extra runtime text, schema entry text, key that must be named)
        ("colour: red\n", "", "", "colour"),
        ("", "  shell: true\n", "", "shell"),
        (
            "settings_schema:\n  port:\n    type: integer\n    default: 3\n",
            "",
            "",
            "default",
        ),
    ];
    for (index, (top, runtime, _schema, key)) in cases.into_iter().enumerate() {
        let dir = scratch.dir(&format!("pkg-{index}"))?;
        write_process_package(&dir, &name, runtime, top)?;
        let error = refusal(AdapterPackage::load(&dir))?;
        assert_invalid(&error, key)?;
    }
    Ok(())
}

#[test]
fn pkg_refuses_wrong_protocol_version() -> R {
    // exigence: NSO-DEVICE-NEDID-01
    let scratch = Scratch::new()?;
    let name = random_name("proto");
    for (index, protocol) in ["nos.adapter.v2", "nos.adapter.v0", "grpc", ""]
        .into_iter()
        .enumerate()
    {
        let dir = scratch.dir(&format!("pkg-{index}"))?;
        write_process_package(&dir, &name, "", "")?;
        let manifest = fs::read_to_string(dir.join("adapter.yaml"))?;
        let changed = manifest.replace(
            "protocol: nos.adapter.v1",
            &format!("protocol: \"{protocol}\""),
        );
        assert_ne!(manifest, changed);
        fs::write(dir.join("adapter.yaml"), changed)?;
        let error = refusal(AdapterPackage::load(&dir))?;
        assert_invalid(&error, "protocol")?;
    }
    // A manifest without the key is refused too.
    let dir = scratch.dir("pkg-missing")?;
    write_process_package(&dir, &name, "", "")?;
    let manifest = fs::read_to_string(dir.join("adapter.yaml"))?;
    fs::write(
        dir.join("adapter.yaml"),
        manifest.replace("protocol: nos.adapter.v1\n", ""),
    )?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_invalid(&error, "protocol")?;
    Ok(())
}

#[test]
fn pkg_refuses_executable_outside_package() -> R {
    // exigence: BRIEF-SEC-1
    let scratch = Scratch::new()?;
    // A real executable outside the package, reachable by the tested paths.
    write_executable(&scratch.root.join("outside"), 0o755)?;
    let name = random_name("escape");
    let absolute = scratch.root.join("outside").to_string_lossy().into_owned();
    for (index, executable) in [
        "../outside".to_owned(),
        "bin/../../outside".to_owned(),
        absolute,
        "/bin/sh".to_owned(),
        "bin".to_owned(),
        ".".to_owned(),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = scratch.dir(&format!("p{index}/pkg"))?;
        write_process_package(&dir, &name, "", "")?;
        let manifest = fs::read_to_string(dir.join("adapter.yaml"))?;
        fs::write(
            dir.join("adapter.yaml"),
            manifest.replace(
                "executable: bin/adapter",
                &format!("executable: \"{executable}\""),
            ),
        )?;
        let error = refusal(AdapterPackage::load(&dir))?;
        assert_refused_naming(&error, "executable", false)?;
    }
    Ok(())
}

#[test]
fn pkg_refuses_symlink_executable_escaping_package() -> R {
    // exigence: BRIEF-SEC-1
    let scratch = Scratch::new()?;
    let name = random_name("link");
    let outside = scratch.dir("outside")?;
    write_executable(&outside.join("evil"), 0o755)?;
    fs::write(
        outside.join("evil.yang"),
        "module evil { namespace \"urn:evil\"; prefix ev; }\n",
    )?;

    // The executable is a symbolic link to a program outside the package.
    let dir = scratch.dir("pkg-exe")?;
    write_process_package(&dir, &name, "", "")?;
    fs::remove_file(dir.join("bin").join("adapter"))?;
    symlink(outside.join("evil"), dir.join("bin").join("adapter"))?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_refused_naming(&error, "executable", false)?;

    // The `bin` directory is a symbolic link leaving the package.
    let dir = scratch.dir("pkg-bin")?;
    write_process_package(&dir, &name, "", "")?;
    fs::remove_dir_all(dir.join("bin"))?;
    symlink(&outside, dir.join("bin"))?;
    fs::rename(outside.join("evil"), outside.join("adapter"))?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_refused_naming(&error, "executable", false)?;

    // The model directory is a symbolic link leaving the package.
    let dir = scratch.dir("pkg-yang")?;
    write_process_package(&dir, &name, "", "")?;
    fs::remove_dir_all(dir.join("yang"))?;
    symlink(&outside, dir.join("yang"))?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_refused_naming(&error, "yang", false)?;
    Ok(())
}

#[test]
fn pkg_refuses_missing_or_non_executable_file() -> R {
    // exigence: NSO-DEVICE-NEDID-04
    let scratch = Scratch::new()?;
    let name = random_name("exec");

    let missing = scratch.dir("missing")?;
    write_process_package(&missing, &name, "", "")?;
    fs::remove_file(missing.join("bin").join("adapter"))?;
    let error = refusal(AdapterPackage::load(&missing))?;
    assert_refused_naming(&error, "executable", false)?;

    let plain = scratch.dir("plain")?;
    write_process_package(&plain, &name, "", "")?;
    fs::set_permissions(
        plain.join("bin").join("adapter"),
        fs::Permissions::from_mode(0o644),
    )?;
    let error = refusal(AdapterPackage::load(&plain))?;
    assert_invalid(&error, "executable")?;

    // A process package must declare an executable.
    let none = scratch.dir("none")?;
    write_process_package(&none, &name, "", "")?;
    let manifest = fs::read_to_string(none.join("adapter.yaml"))?;
    fs::write(
        none.join("adapter.yaml"),
        manifest.replace("  executable: bin/adapter\n", ""),
    )?;
    let error = refusal(AdapterPackage::load(&none))?;
    assert_invalid(&error, "executable")?;

    // The same file with the execute bit loads.
    let good = scratch.dir("good")?;
    write_process_package(&good, &name, "", "")?;
    AdapterPackage::load(&good)?;
    Ok(())
}

#[test]
fn pkg_requires_yang_directory_with_a_module() -> R {
    // exigence: NSO-DEVICE-ARBRE-09
    let scratch = Scratch::new()?;
    let name = random_name("yang");

    let absent = scratch.dir("absent")?;
    write_process_package(&absent, &name, "", "")?;
    fs::remove_dir_all(absent.join("yang"))?;
    let error = refusal(AdapterPackage::load(&absent))?;
    assert_refused_naming(&error, "yang", false)?;

    let empty = scratch.dir("empty")?;
    write_process_package(&empty, &name, "", "")?;
    fs::remove_file(empty.join("yang").join("example.yang"))?;
    let error = refusal(AdapterPackage::load(&empty))?;
    assert_invalid(&error, "yang")?;

    let other_files = scratch.dir("other")?;
    write_process_package(&other_files, &name, "", "")?;
    fs::remove_file(other_files.join("yang").join("example.yang"))?;
    fs::write(other_files.join("yang").join("notes.txt"), "not a model\n")?;
    let error = refusal(AdapterPackage::load(&other_files))?;
    assert_invalid(&error, "yang")?;

    // The model directory cannot leave the package.
    let escaping = scratch.dir("escaping")?;
    write_process_package(&escaping, &name, "", "")?;
    let outside = scratch.dir("outside-models")?;
    fs::write(
        outside.join("far.yang"),
        "module far { namespace \"urn:far\"; prefix fr; }\n",
    )?;
    let manifest = fs::read_to_string(escaping.join("adapter.yaml"))?;
    fs::write(
        escaping.join("adapter.yaml"),
        manifest.replace("yang_dir: yang", "yang_dir: ../outside-models"),
    )?;
    let error = refusal(AdapterPackage::load(&escaping))?;
    assert_refused_naming(&error, "yang", false)?;
    Ok(())
}

#[test]
fn pkg_refuses_invalid_names() -> R {
    // exigence: BRIEF-SEC-1
    let scratch = Scratch::new()?;
    let too_long = "a".repeat(65);
    for (index, name) in [
        String::new(),
        "Upper".to_owned(),
        "has/slash".to_owned(),
        "has space".to_owned(),
        "..".to_owned(),
        "dot.name".to_owned(),
        too_long,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = scratch.dir(&format!("pkg-{index}"))?;
        write_process_package(&dir, "placeholder", "", "")?;
        let manifest = fs::read_to_string(dir.join("adapter.yaml"))?;
        fs::write(
            dir.join("adapter.yaml"),
            manifest.replace("name: placeholder", &format!("name: \"{name}\"")),
        )?;
        let error = refusal(AdapterPackage::load(&dir))?;
        assert_invalid(&error, "name")?;
    }

    // The limits themselves are valid: one character and 64 characters, with `-` and `_`.
    for (index, name) in ["a".to_owned(), format!("{}-_9", "z".repeat(60))]
        .into_iter()
        .enumerate()
    {
        assert!(name.len() <= 64);
        let dir = scratch.dir(&format!("good-{index}"))?;
        write_process_package(&dir, &name, "", "")?;
        let package = AdapterPackage::load(&dir)?;
        assert_eq!(package.manifest.name, name);
    }
    Ok(())
}

#[test]
fn pkg_refuses_oversized_manifest() -> R {
    // exigence: BRIEF-SEC-1
    assert_eq!(MAX_MANIFEST_BYTES, 64 * 1024);
    let scratch = Scratch::new()?;
    let name = random_name("big");

    // One byte too many: padded with comments, so that only the size check can refuse it.
    let big = scratch.dir("big")?;
    write_process_package(&big, &name, "", "")?;
    let mut manifest = fs::read_to_string(big.join("adapter.yaml"))?;
    while manifest.len() < MAX_MANIFEST_BYTES + 1 {
        manifest.push_str("# padding padding padding padding padding padding padding\n");
    }
    manifest.truncate(MAX_MANIFEST_BYTES);
    manifest.push('#');
    assert_eq!(manifest.len(), MAX_MANIFEST_BYTES + 1);
    fs::write(big.join("adapter.yaml"), &manifest)?;
    let error = refusal(AdapterPackage::load(&big))?;
    assert_refused_naming(&error, "manifest", true)?;

    // Not even valid text: the size is checked before the analysis.
    let junk = scratch.dir("junk")?;
    write_process_package(&junk, &name, "", "")?;
    fs::write(
        junk.join("adapter.yaml"),
        vec![0xff_u8; MAX_MANIFEST_BYTES * 4],
    )?;
    let error = refusal(AdapterPackage::load(&junk))?;
    assert!(matches!(
        error,
        AdapterError::PackageInvalid { .. }
            | AdapterError::LimitExceeded { .. }
            | AdapterError::Io { .. }
    ));

    // Exactly at the limit: accepted.
    let exact = scratch.dir("exact")?;
    write_process_package(&exact, &name, "", "")?;
    let mut manifest = fs::read_to_string(exact.join("adapter.yaml"))?;
    manifest.push_str("# ");
    while manifest.len() < MAX_MANIFEST_BYTES - 1 {
        manifest.push('x');
    }
    manifest.push('\n');
    assert_eq!(manifest.len(), MAX_MANIFEST_BYTES);
    fs::write(exact.join("adapter.yaml"), &manifest)?;
    AdapterPackage::load(&exact)?;
    Ok(())
}

#[test]
fn pkg_builtin_kind_must_be_known() -> R {
    // exigence: NSO-DEVICE-NEDID-04
    let scratch = Scratch::new()?;
    let name = random_name("kind");
    for (index, kind) in ["ssh", "CLI", "netconf", "snmp"].into_iter().enumerate() {
        let dir = scratch.dir(&format!("pkg-{index}"))?;
        write_builtin_package(&dir, &name, kind)?;
        let error = refusal(AdapterPackage::load(&dir))?;
        assert_invalid(&error, "kind")?;
    }

    // A builtin package without `kind`.
    let dir = scratch.dir("no-kind")?;
    write_builtin_package(&dir, &name, "cli")?;
    let manifest = fs::read_to_string(dir.join("adapter.yaml"))?;
    fs::write(
        dir.join("adapter.yaml"),
        manifest.replace("  kind: cli\n", ""),
    )?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_invalid(&error, "kind")?;

    // A builtin package does not run a program.
    let dir = scratch.dir("with-exe")?;
    write_builtin_package(&dir, &name, "cli")?;
    write_executable(&dir.join("bin").join("adapter"), 0o755)?;
    let manifest = fs::read_to_string(dir.join("adapter.yaml"))?;
    fs::write(
        dir.join("adapter.yaml"),
        manifest.replace("  kind: cli\n", "  kind: cli\n  executable: bin/adapter\n"),
    )?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_invalid(&error, "executable")?;

    // An unknown runtime type.
    let dir = scratch.dir("bad-type")?;
    write_builtin_package(&dir, &name, "cli")?;
    let manifest = fs::read_to_string(dir.join("adapter.yaml"))?;
    fs::write(
        dir.join("adapter.yaml"),
        manifest.replace("type: builtin", "type: wasm"),
    )?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_invalid(&error, "type")?;
    Ok(())
}

#[test]
fn pkg_runtime_env_refuses_secret_like_names_and_reserved_prefix() -> R {
    // exigence: BRIEF-SEC-5
    let scratch = Scratch::new()?;
    let name = random_name("env");
    let refused_names = [
        "DB_PASSWORD",
        "PASS",
        "MY_SECRET",
        "API_TOKEN",
        "SSH_KEY",
        "api_token",
        "NOS_ADAPTER_SOCKET",
        "NOS_ADAPTER_TOKEN",
        "NOS_ADAPTER_ANYTHING",
    ];
    for (index, variable) in refused_names.into_iter().enumerate() {
        let dir = scratch.dir(&format!("pkg-{index}"))?;
        write_process_package(
            &dir,
            &name,
            &format!("  env:\n    {variable}: literal\n"),
            "",
        )?;
        let error = refusal(AdapterPackage::load(&dir))?;
        assert_invalid(&error, variable)?;
        // The error never repeats the value.
        assert!(!error.to_string().contains("literal"));
    }

    // Harmless names are accepted, with their literal value.
    let dir = scratch.dir("good")?;
    write_process_package(
        &dir,
        &name,
        "  env:\n    ADAPTER_MODE: plain\n    LANG_HINT: fr\n    NOS_ADAPTERX: ok\n",
        "",
    )?;
    let package = AdapterPackage::load(&dir)?;
    match &package.manifest.runtime {
        RuntimeSpec::Process { env, .. } => {
            assert_eq!(env.get("ADAPTER_MODE").map(String::as_str), Some("plain"));
            assert_eq!(env.get("LANG_HINT").map(String::as_str), Some("fr"));
            assert_eq!(env.get("NOS_ADAPTERX").map(String::as_str), Some("ok"));
        }
        other => return Err(format!("expected a process runtime, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn pkg_runtime_env_expands_only_package_dir() -> R {
    // exigence: BRIEF-SEC-1
    let scratch = Scratch::new()?;
    let name = random_name("expand");
    let dir = scratch.dir("pkg")?;
    write_process_package(
        &dir,
        &name,
        "  env:\n    A_LIB: \"$PACKAGE_DIR/lib\"\n    B_PLAIN: \"no variable here\"\n    C_ROOT: \"$PACKAGE_DIR\"\n",
        "",
    )?;
    let package = AdapterPackage::load(&dir)?;
    let root = package.root.display().to_string();
    match &package.manifest.runtime {
        RuntimeSpec::Process { env, .. } => {
            assert_eq!(env.get("A_LIB"), Some(&format!("{root}/lib")));
            assert_eq!(
                env.get("B_PLAIN").map(String::as_str),
                Some("no variable here")
            );
            assert_eq!(env.get("C_ROOT"), Some(&root));
        }
        other => return Err(format!("expected a process runtime, got {other:?}").into()),
    }

    // Any other reference is never expanded: it is kept literally or the package is refused.
    let home = std::env::var("HOME").unwrap_or_else(|_| "/nonexistent-home".to_owned());
    let other_var = random_name("OTHER").to_uppercase().replace('-', "_");
    for (index, value) in [
        "$HOME/x".to_owned(),
        "${HOME}/x".to_owned(),
        format!("${{{other_var}}}"),
        format!("${other_var}/y"),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = scratch.dir(&format!("other-{index}"))?;
        write_process_package(
            &dir,
            &name,
            &format!("  env:\n    D_VALUE: \"{value}\"\n"),
            "",
        )?;
        match AdapterPackage::load(&dir) {
            Ok(package) => match &package.manifest.runtime {
                RuntimeSpec::Process { env, .. } => {
                    assert_eq!(env.get("D_VALUE"), Some(&value));
                    assert!(!home.is_empty());
                }
                other => return Err(format!("expected a process runtime, got {other:?}").into()),
            },
            Err(error) => assert_invalid(&error, "D_VALUE")?,
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------------------------

#[test]
fn pkg_catalog_scan_is_sorted_and_refuses_duplicates() -> R {
    // exigence: NSO-DEVICE-NEDID-02
    let scratch = Scratch::new()?;
    let packages = scratch.dir("packages")?;
    // Directory order and package order differ on purpose.
    let alpha = random_name("alpha");
    let mid = random_name("mid");
    let zulu = random_name("zulu");
    write_process_package(&packages.join("dir-3"), &alpha, "", "")?;
    write_builtin_package(&packages.join("dir-1"), &zulu, "restconf")?;
    write_process_package(&packages.join("dir-2"), &mid, "", "")?;

    let catalog = AdapterCatalog::scan(&packages)?;
    let expected = vec![alpha.as_str(), mid.as_str(), zulu.as_str()];
    assert_eq!(catalog.names(), expected);
    let listed: Vec<&str> = catalog
        .packages()
        .map(|package| package.manifest.name.as_str())
        .collect();
    assert_eq!(listed, expected);
    let first = catalog
        .get(&alpha)
        .ok_or("the first package is in the catalog")?;
    assert_eq!(first.root, fs::canonicalize(packages.join("dir-3"))?);
    assert!(catalog.get(&random_name("absent")).is_none());

    // Scanning twice gives the same catalog.
    let again = AdapterCatalog::scan(&packages)?;
    assert_eq!(again.names(), catalog.names());

    // An empty folder gives an empty catalog; a missing folder is an error.
    let empty = scratch.dir("empty")?;
    assert!(AdapterCatalog::scan(&empty)?.names().is_empty());
    assert!(AdapterCatalog::scan(&scratch.root.join("missing")).is_err());

    // Two packages with the same name: refused, and the name is given.
    write_process_package(&packages.join("dir-4"), &mid, "", "")?;
    let error = refusal(AdapterCatalog::scan(&packages))?;
    assert!(
        mentions(&error, &mid),
        "the duplicate name must be given: {error}"
    );
    Ok(())
}

#[test]
fn pkg_catalog_scan_skips_nothing_silently() -> R {
    // exigence: NSO-DEVICE-NEDID-02
    let scratch = Scratch::new()?;
    let packages = scratch.dir("packages")?;
    let good = random_name("good");
    let bad = random_name("bad");
    write_process_package(&packages.join("a-good"), &good, "", "")?;
    write_process_package(&packages.join("z-broken"), &bad, "", "")?;
    // Break the second package after its creation: wrong protocol.
    let manifest = fs::read_to_string(packages.join("z-broken").join("adapter.yaml"))?;
    fs::write(
        packages.join("z-broken").join("adapter.yaml"),
        manifest.replace("nos.adapter.v1", "nos.adapter.v9"),
    )?;

    let error = refusal(AdapterCatalog::scan(&packages))?;
    assert!(
        matches!(error, AdapterError::PackageInvalid { .. }),
        "unexpected error: {error:?}"
    );
    assert!(
        mentions(&error, "z-broken") || mentions(&error, &bad),
        "the faulty package must be named: {error}"
    );
    assert!(mentions(&error, "protocol"), "the cause is given: {error}");

    // A package missing its README is not skipped either.
    let packages = scratch.dir("packages-2")?;
    write_process_package(&packages.join("a-good"), &good, "", "")?;
    write_builtin_package(&packages.join("b-no-readme"), &bad, "cli")?;
    fs::remove_file(packages.join("b-no-readme").join("README.md"))?;
    let error = refusal(AdapterCatalog::scan(&packages))?;
    assert!(
        mentions(&error, "b-no-readme") || mentions(&error, &bad),
        "the faulty package must be named: {error}"
    );

    // Once repaired, everything loads.
    fs::write(packages.join("b-no-readme").join("README.md"), "# fixed\n")?;
    let catalog = AdapterCatalog::scan(&packages)?;
    assert_eq!(catalog.names().len(), 2);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------

fn schema(entries: &[(&str, SettingType, bool)]) -> BTreeMap<String, SettingFieldSchema> {
    entries
        .iter()
        .map(|(key, kind, required)| {
            (
                (*key).to_owned(),
                SettingFieldSchema {
                    kind: *kind,
                    required: *required,
                },
            )
        })
        .collect()
}

fn assert_bad_field(package: &str, error: &AdapterError, field: &str) -> R {
    match error {
        AdapterError::InvalidSettings {
            package: reported,
            field: reported_field,
            ..
        } => {
            assert_eq!(reported, package);
            assert_eq!(reported_field, field);
            Ok(())
        }
        other => Err(format!("expected InvalidSettings for `{field}`, got {other:?}").into()),
    }
}

#[test]
fn pkg_settings_validation_rejects_missing_required_and_unknown_keys() -> R {
    // exigence: NSO-DEVICE-NEDID-07
    let package = random_name("settings");
    let rules = schema(&[
        ("host", SettingType::String, true),
        ("port", SettingType::Integer, false),
        ("ratio", SettingType::Number, false),
        ("flags", SettingType::Array, false),
        ("options", SettingType::Object, false),
        ("verbose", SettingType::Boolean, false),
    ]);

    // Valid documents.
    validate_settings(&package, &rules, &json!({"host": "r1"}))?;
    validate_settings(
        &package,
        &rules,
        &json!({
            "host": "r1",
            "port": 830,
            "ratio": 0.5,
            "flags": ["a", 1],
            "options": {"k": "v"},
            "verbose": true,
        }),
    )?;
    // An integer is a valid number.
    validate_settings(&package, &rules, &json!({"host": "r1", "ratio": 3}))?;

    // A required key is missing.
    let error = refusal(validate_settings(&package, &rules, &json!({"port": 1})))?;
    assert_bad_field(&package, &error, "host")?;
    let error = refusal(validate_settings(&package, &rules, &json!({})))?;
    assert_bad_field(&package, &error, "host")?;

    // An unknown key.
    let error = refusal(validate_settings(
        &package,
        &rules,
        &json!({"host": "r1", "bogus": 1}),
    ))?;
    assert_bad_field(&package, &error, "bogus")?;

    // Wrong types, one per kind.
    let wrong = [
        ("host", json!(12)),
        ("port", json!("80")),
        ("port", json!(1.5)),
        ("ratio", json!("0.5")),
        ("flags", json!({"a": 1})),
        ("options", json!([1])),
        ("verbose", json!("yes")),
    ];
    for (field, value) in wrong {
        let mut document = json!({"host": "r1"});
        document[field] = value;
        let error = refusal(validate_settings(&package, &rules, &document))?;
        assert_bad_field(&package, &error, field)?;
    }

    // The offending value is never echoed.
    let secret_like = random_name("value");
    let error = refusal(validate_settings(
        &package,
        &rules,
        &json!({"host": "r1", "port": secret_like.clone()}),
    ))?;
    assert!(!error.to_string().contains(&secret_like));
    assert!(!format!("{error:?}").contains(&secret_like));

    // The document itself must be an object.
    for document in [json!([]), json!("text"), json!(3), Value::Null] {
        let error = refusal(validate_settings(&package, &rules, &document))?;
        assert!(matches!(error, AdapterError::InvalidSettings { .. }));
    }

    // With no declared schema, only an empty document is valid.
    let none = BTreeMap::new();
    validate_settings(&package, &none, &json!({}))?;
    let error = refusal(validate_settings(&package, &none, &json!({"x": 1})))?;
    assert_bad_field(&package, &error, "x")?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Models and README
// ---------------------------------------------------------------------------------------------

#[test]
fn pkg_yang_modules_are_listed_with_sorted_paths() -> R {
    // exigence: NSO-DEVICE-ARBRE-09
    assert_eq!(MAX_PACKAGE_YANG_BYTES, 16 * 1024 * 1024);
    let scratch = Scratch::new()?;
    let name = random_name("models");
    let dir = scratch.dir("pkg")?;
    write_process_package(&dir, &name, "", "")?;
    let yang = dir.join("yang");
    fs::remove_file(yang.join("example.yang"))?;
    for module in ["zeta", "alpha", "mid"] {
        fs::write(
            yang.join(format!("{module}.yang")),
            format!("module {module} {{ namespace \"urn:{module}\"; prefix m; }}\n"),
        )?;
    }
    fs::write(yang.join("notes.txt"), "not a model\n")?;

    let package = AdapterPackage::load(&dir)?;
    let expected = ["alpha.yang", "mid.yang", "zeta.yang"];
    assert_eq!(package.yang_modules.len(), expected.len());
    for (path, file) in package.yang_modules.iter().zip(expected) {
        assert!(
            path.ends_with(Path::new("yang").join(file)),
            "unexpected path {}",
            path.display()
        );
        assert!(resolve(&package.root, path).is_file());
    }
    let mut sorted = package.yang_modules.clone();
    sorted.sort();
    assert_eq!(sorted, package.yang_modules);

    // Total size bound: two files that together exceed the limit are refused (sparse files).
    let half = u64::try_from(MAX_PACKAGE_YANG_BYTES / 2)? + 1;
    let big = scratch.dir("big")?;
    write_process_package(&big, &name, "", "")?;
    for file in ["one.yang", "two.yang"] {
        let handle = fs::File::create(big.join("yang").join(file))?;
        handle.set_len(half)?;
    }
    let error = refusal(AdapterPackage::load(&big))?;
    assert_refused_naming(&error, "yang", true)?;

    // A single file over the limit is refused too.
    let single = scratch.dir("single")?;
    write_process_package(&single, &name, "", "")?;
    let handle = fs::File::create(single.join("yang").join("huge.yang"))?;
    handle.set_len(u64::try_from(MAX_PACKAGE_YANG_BYTES)? + 1)?;
    let error = refusal(AdapterPackage::load(&single))?;
    assert_refused_naming(&error, "yang", true)?;
    Ok(())
}

#[test]
fn pkg_readme_is_required() -> R {
    // exigence: NSO-DEVICE-NEDID-07
    let scratch = Scratch::new()?;
    let name = random_name("readme");

    let dir = scratch.dir("missing")?;
    write_process_package(&dir, &name, "", "")?;
    fs::remove_file(dir.join("README.md"))?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_refused_naming(&error, "readme", false)?;

    // A directory named README.md is not a README.
    let dir = scratch.dir("directory")?;
    write_process_package(&dir, &name, "", "")?;
    fs::remove_file(dir.join("README.md"))?;
    fs::create_dir(dir.join("README.md"))?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_refused_naming(&error, "readme", false)?;

    // The README cannot be taken from outside the package.
    let dir = scratch.dir("outside")?;
    write_process_package(&dir, &name, "", "readme: ../README.md\n")?;
    fs::write(scratch.root.join("README.md"), "# not mine\n")?;
    let error = refusal(AdapterPackage::load(&dir))?;
    assert_refused_naming(&error, "readme", false)?;

    // With the file, the package loads and the path is recorded.
    let dir = scratch.dir("present")?;
    write_process_package(&dir, &name, "", "")?;
    let package = AdapterPackage::load(&dir)?;
    assert_eq!(package.manifest.readme, Path::new("README.md"));
    Ok(())
}
