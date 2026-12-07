//! Integration tests for F2 WP-F2-1: `modules.source: local-dir` and `LocalSchemaDirectory`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nos_connect::errors::ConnectionError;
use nos_connect::local_schemas::{CompositeSourceModules, LocalSchemaDirectory, LocalSchemaLimits};
use nos_connect::netconf_client::{ClientNetconf, Connector, NetconfConnector};
use nos_connect::netconf_transport::{
    Authentication, HostVerification, Secret, SshTarget, TransportTimeouts,
};
use nos_connect::profile::{DeviceProfile, LocalModelsDir, ModelSource, SelectionModules};
use nos_connect::schemas::CacheSchemas;
use nos_testkit::sim_netconf::{
    Authentication as SimAuth, ConfigSimulator, Direction, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::NodeXml;
use nos_yang::context::ContextBuilder;
use nos_yang::errors::YangError;
use sha2::{Digest, Sha256};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("nos-f2-local-{prefix}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("failed to create temp dir {}: {e}", dir.display());
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn must_ok<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e}"),
    }
}

fn must_err<T: std::fmt::Debug>(res: Result<T, ConnectionError>, msg: &str) -> ConnectionError {
    match res {
        Ok(v) => panic!("{msg}: unexpected Ok({v:?})"),
        Err(e) => e,
    }
}

fn profile_yaml_with_modules(modules_block: &str) -> String {
    format!(
        "name: synthetic-pe\nbrand: synthetic\nmodel: pe-9000\nfamily: core-xr\nsupport_level: communautaire\nrecognition:\n  - \"urn:synthetic:ifmgr*\"\n{modules_block}\ntarget_datastore: candidate\nread_filters:\n  - '<interfaces xmlns=\"urn:synthetic:ifmgr\"/>'\n"
    )
}

#[test]
fn selection_modules_struct_literal_remains_unchanged_and_profile_parses_local_dir() {
    // Locked contract check: `SelectionModules` literal construction must continue to compile.
    let sel = SelectionModules {
        source: ModelSource::LocalDir,
        departure: vec!["syn-ifmgr".to_owned()],
        include: vec!["syn-*".to_owned()],
        exclude: vec!["*-oper".to_owned()],
    };
    assert_eq!(sel.source, ModelSource::LocalDir);

    let yaml = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  local_dir:
    paths: ["yang/core", "yang/common"]
    recursive: true
    fallback_get_schema: false
    checksums_file: "SHA256SUMS"
    allow_missing_submodules: true
  departure: ["syn-ifmgr"]
  include: ["syn-l2vpn*"]
  exclude: ["*-oper"]"#,
    );
    let profile = must_ok(DeviceProfile::from_yaml(&yaml), "valid local-dir profile");
    assert_eq!(profile.modules.source, ModelSource::LocalDir);
    let Some(local) = &profile.extensions.local_models else {
        panic!("expected local_models extension");
    };
    assert_eq!(local.paths, vec!["yang/core", "yang/common"]);
    assert!(local.recursive);
    assert!(!local.fallback_get_schema);
    assert_eq!(local.checksums_file.as_deref(), Some("SHA256SUMS"));
    assert!(local.allow_missing_submodules);

    // Short form `path:` also works.
    let short_yaml = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  local_dir:
    path: "yang"
  departure: ["syn-ifmgr"]"#,
    );
    let short_prof = must_ok(
        DeviceProfile::from_yaml(&short_yaml),
        "short local-dir profile",
    );
    let Some(short_local) = &short_prof.extensions.local_models else {
        panic!("expected local_models extension");
    };
    assert_eq!(short_local.paths, vec!["yang"]);
    assert!(!short_local.recursive);
}

#[test]
fn profile_rejects_invalid_local_dir_combinations_and_parent_traversal() {
    // 1. `source: local-dir` without `local_dir` block
    let missing_block = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  departure: ["syn-ifmgr"]"#,
    );
    let e1 = must_err(
        DeviceProfile::from_yaml(&missing_block),
        "missing local_dir",
    );
    assert!(matches!(
        e1,
        ConnectionError::InvalidProfile { field: Some(ref f), .. } if f == "modules.local_dir"
    ));

    // 2. `source: get-schema` with `local_dir` block
    let wrong_source = profile_yaml_with_modules(
        r#"modules:
  source: get-schema
  local_dir:
    path: "yang"
  departure: ["syn-ifmgr"]"#,
    );
    let e2 = must_err(
        DeviceProfile::from_yaml(&wrong_source),
        "local_dir on get-schema",
    );
    assert!(matches!(
        e2,
        ConnectionError::InvalidProfile { field: Some(ref f), .. } if f == "modules.local_dir"
    ));

    // 3. Both `path` and `paths`
    let both_paths = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  local_dir:
    path: "yang"
    paths: ["yang2"]
  departure: ["syn-ifmgr"]"#,
    );
    let e3 = must_err(DeviceProfile::from_yaml(&both_paths), "both path and paths");
    assert!(matches!(
        e3,
        ConnectionError::InvalidProfile { field: Some(ref f), .. } if f == "modules.local_dir"
    ));

    // 4. Parent traversal `..` in `paths`
    let traversal = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  local_dir:
    paths: ["yang/../../etc"]
  departure: ["syn-ifmgr"]"#,
    );
    let e4 = must_err(DeviceProfile::from_yaml(&traversal), "parent dir traversal");
    assert!(matches!(
        e4,
        ConnectionError::InvalidProfile { field: Some(ref f), .. } if f == "modules.local_dir.paths"
    ));

    // 5. More than 16 paths
    let seventeen: Vec<String> = (0..17).map(|i| format!("\"p{i}\"")).collect();
    let too_many = profile_yaml_with_modules(&format!(
        "modules:\n  source: local-dir\n  local_dir:\n    paths: [{}]\n  departure: [\"syn-ifmgr\"]",
        seventeen.join(", ")
    ));
    let e5 = must_err(DeviceProfile::from_yaml(&too_many), "17 paths");
    assert!(matches!(
        e5,
        ConnectionError::InvalidProfile { field: Some(ref f), .. } if f == "modules.local_dir.paths"
    ));

    // 6. Invalid `checksums_file` with `..` or absolute path
    let bad_checksum = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  local_dir:
    path: "yang"
    checksums_file: "../SHA256SUMS"
  departure: ["syn-ifmgr"]"#,
    );
    let e6 = must_err(
        DeviceProfile::from_yaml(&bad_checksum),
        "bad checksums_file",
    );
    assert!(matches!(
        e6,
        ConnectionError::InvalidProfile { field: Some(ref f), .. } if f == "modules.local_dir.checksums_file"
    ));
}

#[cfg(unix)]
#[test]
fn local_schema_directory_rejects_escaping_symlinks_and_parent_traversal() {
    let outside = TempDir::new("outside");
    let profile_dir = TempDir::new("profile");
    let yang_dir = profile_dir.path().join("yang");
    must_ok(fs::create_dir_all(&yang_dir), "create yang dir");

    let secret_yang = outside.path().join("escaped-mod.yang");
    must_ok(
        fs::write(
            &secret_yang,
            "module escaped-mod { namespace \"urn:esc\"; prefix e; }\n",
        ),
        "write outside yang",
    );

    // Symlink inside `yang/` pointing outside `profile_dir`
    let link_path = yang_dir.join("escaped-mod.yang");
    must_ok(
        std::os::unix::fs::symlink(&secret_yang, &link_path),
        "create escaping symlink",
    );

    let cfg = LocalModelsDir {
        paths: vec!["yang".to_owned()],
        recursive: true,
        fallback_get_schema: false,
        checksums_file: None,
        allow_missing_submodules: false,
    };

    let err = must_err(
        LocalSchemaDirectory::index(
            &cfg,
            Some(profile_dir.path()),
            &[],
            LocalSchemaLimits::default(),
        ),
        "escaping symlink must be denied",
    );
    assert!(
        matches!(err, ConnectionError::DeniedOperation { .. }),
        "expected DeniedOperation, got {err:?}"
    );

    // Direct `..` in programmatic config is also rejected immediately
    let traversal_cfg = LocalModelsDir {
        paths: vec!["../outside".to_owned()],
        recursive: false,
        fallback_get_schema: false,
        checksums_file: None,
        allow_missing_submodules: false,
    };
    let err2 = must_err(
        LocalSchemaDirectory::index(
            &traversal_cfg,
            Some(profile_dir.path()),
            &[],
            LocalSchemaLimits::default(),
        ),
        "traversal must be denied",
    );
    assert!(matches!(err2, ConnectionError::DeniedOperation { .. }));

    // Unpermitted absolute path is rejected before accessing target
    let abs_cfg = LocalModelsDir {
        paths: vec![outside.path().display().to_string()],
        recursive: false,
        fallback_get_schema: false,
        checksums_file: None,
        allow_missing_submodules: false,
    };
    let err3 = must_err(
        LocalSchemaDirectory::index(
            &abs_cfg,
            Some(profile_dir.path()),
            &[],
            LocalSchemaLimits::default(),
        ),
        "absolute path without local_models_roots must be denied",
    );
    assert!(matches!(err3, ConnectionError::DeniedOperation { .. }));
}

#[test]
fn local_schema_directory_enforces_dos_caps_and_yin_doctype_rejection() {
    let dir = TempDir::new("dos");
    let yang_dir = dir.path().join("yang");
    must_ok(fs::create_dir_all(&yang_dir), "create yang dir");

    let mod_a =
        "module mod-a {\n  namespace \"urn:mod:a\";\n  prefix a;\n  leaf x { type string; }\n}\n";
    let mod_b =
        "module mod-b {\n  namespace \"urn:mod:b\";\n  prefix b;\n  leaf y { type string; }\n}\n";
    must_ok(fs::write(yang_dir.join("mod-a.yang"), mod_a), "write mod-a");
    must_ok(fs::write(yang_dir.join("mod-b.yang"), mod_b), "write mod-b");

    let cfg = LocalModelsDir {
        paths: vec!["yang".to_owned()],
        recursive: true,
        fallback_get_schema: false,
        checksums_file: None,
        allow_missing_submodules: false,
    };

    // 1. Per-file byte cap exceeded
    let err_file = must_err(
        LocalSchemaDirectory::index(
            &cfg,
            Some(dir.path()),
            &[],
            LocalSchemaLimits {
                max_file_bytes: 32,
                ..LocalSchemaLimits::default()
            },
        ),
        "per-file byte cap",
    );
    assert!(matches!(
        err_file,
        ConnectionError::MessageTooBig { limit: 32 }
    ));

    // 2. Cumulative byte cap exceeded (each file fits individually, sum exceeds 100)
    let err_total = must_err(
        LocalSchemaDirectory::index(
            &cfg,
            Some(dir.path()),
            &[],
            LocalSchemaLimits {
                max_file_bytes: 512,
                max_total_bytes: 100,
                ..LocalSchemaLimits::default()
            },
        ),
        "cumulative byte cap",
    );
    assert!(matches!(
        err_total,
        ConnectionError::MessageTooBig { limit: 100 }
    ));

    // 3. Max file count cap exceeded
    let err_count = must_err(
        LocalSchemaDirectory::index(
            &cfg,
            Some(dir.path()),
            &[],
            LocalSchemaLimits {
                max_files: 1,
                ..LocalSchemaLimits::default()
            },
        ),
        "max_files cap",
    );
    assert!(matches!(err_count, ConnectionError::DeniedOperation { .. }));

    // 4. Max recursion depth exceeded
    let deep = yang_dir.join("d1").join("d2");
    must_ok(fs::create_dir_all(&deep), "create deep dirs");
    let err_depth = must_err(
        LocalSchemaDirectory::index(
            &cfg,
            Some(dir.path()),
            &[],
            LocalSchemaLimits {
                max_depth: 1,
                ..LocalSchemaLimits::default()
            },
        ),
        "max_depth cap",
    );
    assert!(matches!(err_depth, ConnectionError::DeniedOperation { .. }));
    let _ = fs::remove_dir_all(yang_dir.join("d1"));

    // 5. YIN with `<!DOCTYPE` rejected
    let evil_yin = "<?xml version=\"1.0\"?>\n<!DOCTYPE module []>\n<module name=\"evil\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"><namespace uri=\"urn:evil\"/><prefix value=\"e\"/></module>";
    must_ok(
        fs::write(yang_dir.join("evil.yin"), evil_yin),
        "write evil.yin",
    );
    let err_yin = must_err(
        LocalSchemaDirectory::index(&cfg, Some(dir.path()), &[], LocalSchemaLimits::default()),
        "YIN DOCTYPE rejection",
    );
    assert!(matches!(
        err_yin,
        ConnectionError::Schema(YangError::Syntax { .. })
    ));
}

#[test]
fn local_schema_directory_verifies_sha256_manifest_and_detects_tampering() {
    let dir = TempDir::new("sha256");
    let yang_dir = dir.path().join("yang");
    must_ok(fs::create_dir_all(&yang_dir), "create yang dir");

    let mod_text = "module syn-core {\n  namespace \"urn:syn:core\";\n  prefix sc;\n  revision 2025-01-15;\n  container router { leaf hostname { type string; } }\n}\n";
    let mod_path = yang_dir.join("syn-core@2025-01-15.yang");
    must_ok(fs::write(&mod_path, mod_text), "write syn-core");

    let digest = hex_sha256(mod_text.as_bytes());
    must_ok(
        fs::write(
            dir.path().join("SHA256SUMS"),
            format!("# Verified YANG manifest\n{digest}  yang/syn-core@2025-01-15.yang\n"),
        ),
        "write SHA256SUMS",
    );

    let cfg = LocalModelsDir {
        paths: vec!["yang".to_owned()],
        recursive: false,
        fallback_get_schema: false,
        checksums_file: Some("SHA256SUMS".to_owned()),
        allow_missing_submodules: false,
    };

    let indexed = must_ok(
        LocalSchemaDirectory::index(&cfg, Some(dir.path()), &[], LocalSchemaLimits::default()),
        "valid SHA256SUMS must succeed",
    );
    assert_eq!(indexed.total_files(), 1);

    // Tamper 1 character in the YANG file
    let tampered = mod_text.replace("hostname", "hostnam2");
    must_ok(fs::write(&mod_path, tampered), "tamper syn-core");
    let err_tampered = must_err(
        LocalSchemaDirectory::index(&cfg, Some(dir.path()), &[], LocalSchemaLimits::default()),
        "tampered file must fail checksum verification",
    );
    assert!(matches!(
        err_tampered,
        ConnectionError::DeniedOperation { .. }
    ));

    // Restore valid content, then add an unlisted `.yang` file
    must_ok(fs::write(&mod_path, mod_text), "restore syn-core");
    must_ok(
        fs::write(
            yang_dir.join("unlisted.yang"),
            "module unlisted { namespace \"urn:unlisted\"; prefix u; }\n",
        ),
        "write unlisted.yang",
    );
    let err_unlisted = must_err(
        LocalSchemaDirectory::index(&cfg, Some(dir.path()), &[], LocalSchemaLimits::default()),
        "unlisted file must fail checksum verification",
    );
    assert!(matches!(
        err_unlisted,
        ConnectionError::DeniedOperation { .. }
    ));
}

#[test]
fn local_schema_directory_compiles_realistic_bundle_with_submodules_and_multiple_revisions() {
    // Models a Nokia SR Linux / Cisco IOS-XR style bundle:
    // - `syn-types` has 2 revisions (2024-01-01 and 2025-02-01); unversioned import picks 2025-02-01.
    // - `syn-ifmgr` (YANG 1.1) includes `syn-ifmgr-sub` (no namespace, no revision-date in `include`)
    //   and optionally `syn-ifmgr-unused-sub` when testing `allow_missing_submodules`.
    // - `syn-oper` is present in the folder, excluded by profile `exclude: ["*-oper"]`.
    let dir = TempDir::new("bundle");
    let p_core = dir.path().join("yang/core");
    let p_common = dir.path().join("yang/common");
    must_ok(fs::create_dir_all(&p_core), "create yang/core");
    must_ok(fs::create_dir_all(&p_common), "create yang/common");

    must_ok(
        fs::write(
            p_common.join("syn-types@2024-01-01.yang"),
            "module syn-types {\n  yang-version 1.1;\n  namespace \"urn:synthetic:types\";\n  prefix st;\n  revision 2024-01-01;\n  typedef mtu-type { type uint16; }\n}\n",
        ),
        "write syn-types 2024",
    );
    must_ok(
        fs::write(
            p_common.join("syn-types@2025-02-01.yang"),
            "module syn-types {\n  yang-version 1.1;\n  namespace \"urn:synthetic:types\";\n  prefix st;\n  revision 2025-02-01;\n  typedef mtu-type { type uint32; }\n}\n",
        ),
        "write syn-types 2025",
    );
    must_ok(
        fs::write(
            p_core.join("syn-ifmgr-sub.yang"),
            "/* Submodule without namespace, included without revision-date */\n\
             submodule syn-ifmgr-sub {\n\
               yang-version 1.1;\n\
               belongs-to syn-ifmgr {\n\
                 prefix sif;\n\
               }\n\
               import syn-types { prefix st; }\n\
               grouping sub-if-fields {\n\
                 leaf mtu { type st:mtu-type; }\n\
                 leaf description { type string; }\n\
               }\n\
             }\n",
        ),
        "write syn-ifmgr-sub",
    );
    must_ok(
        fs::write(
            p_core.join("syn-ifmgr@2025-03-01.yang"),
            "module syn-ifmgr {\n\
               yang-version 1.1;\n\
               namespace \"urn:synthetic:ifmgr\";\n\
               prefix sif;\n\
               include syn-ifmgr-sub;\n\
               revision 2025-03-01;\n\
               container interfaces {\n\
                 list interface {\n\
                   key \"name\";\n\
                   leaf name { type string; }\n\
                   uses sub-if-fields;\n\
                 }\n\
               }\n\
             }\n",
        ),
        "write syn-ifmgr",
    );
    must_ok(
        fs::write(
            p_core.join("syn-ifmgr-oper.yang"),
            "module syn-ifmgr-oper {\n  namespace \"urn:synthetic:ifmgr-oper\";\n  prefix soper;\n  container oper-state { config false; leaf count { type uint64; } }\n}\n",
        ),
        "write syn-ifmgr-oper",
    );

    let yaml = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  local_dir:
    paths: ["yang/core", "yang/common"]
    recursive: true
  departure: ["syn-ifmgr"]
  include: ["syn-*"]
  exclude: ["*-oper"]"#,
    );
    let profile = must_ok(DeviceProfile::from_yaml(&yaml), "parse bundle profile");
    let Some(local_cfg) = &profile.extensions.local_models else {
        panic!("missing local_models");
    };

    let local_dir = must_ok(
        LocalSchemaDirectory::index(
            local_cfg,
            Some(dir.path()),
            &[],
            LocalSchemaLimits::default(),
        ),
        "index bundle",
    );
    assert!(local_dir.is_submodule("syn-ifmgr-sub"));
    assert!(!local_dir.is_submodule("syn-ifmgr"));

    let set = must_ok(
        local_dir.prepare_module_set(&profile, None),
        "prepare_module_set",
    );
    // Ensure submodules and excluded `-oper` modules are not root entries in `set`
    assert!(set.entries().iter().all(|e| e.name != "syn-ifmgr-sub"));
    assert!(set.entries().iter().all(|e| e.name != "syn-ifmgr-oper"));

    let builder = must_ok(ContextBuilder::from_set(&set, &local_dir), "from_set");
    let ctx = must_ok(builder.compile(), "compile YangContext");

    assert!(ctx.module("syn-ifmgr").is_some());
    assert!(ctx.module("syn-ifmgr-oper").is_none());
    let Some(syn_types) = ctx.module("syn-types") else {
        panic!("syn-types should be imported into compiled YangContext");
    };
    assert_eq!(syn_types.revision.as_deref(), Some("2025-02-01"));
    assert!(ctx.node("/syn-ifmgr:interfaces/interface/mtu").is_ok());
}

fn get_schema_calls(sim: &SimulatorHandle) -> Vec<String> {
    let ns = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .filter_map(|m| NodeXml::parse(&m.xml).ok())
        .filter(|n| n.name == "rpc")
        .filter_map(|r| r.children.first().cloned())
        .filter(|o| o.name == "get-schema")
        .map(|o| {
            o.child(Some(ns), "identifier")
                .and_then(|n| n.text.clone())
                .unwrap_or_default()
        })
        .collect()
}

#[tokio::test]
async fn fallback_get_schema_false_sends_zero_rpcs_and_true_fetches_only_missing_module() {
    let dir = TempDir::new("fallback");
    let yang_dir = dir.path().join("yang");
    let cache_dir = TempDir::new("cache");
    must_ok(fs::create_dir_all(&yang_dir), "create yang dir");

    // Local directory holds `syn-ifmgr`, which imports `syn-remote-only`.
    let local_ifmgr = "module syn-ifmgr {\n\
        yang-version 1.1;\n\
        namespace \"urn:synthetic:ifmgr\";\n\
        prefix sif;\n\
        import syn-remote-only { prefix sro; revision-date 2025-01-10; }\n\
        revision 2025-03-01;\n\
        container interfaces { leaf tag { type sro:tag-id; } }\n\
    }\n";
    let remote_only = "module syn-remote-only {\n\
        yang-version 1.1;\n\
        namespace \"urn:synthetic:remote\";\n\
        prefix sro;\n\
        revision 2025-01-10;\n\
        typedef tag-id { type uint32; }\n\
    }\n";
    must_ok(
        fs::write(yang_dir.join("syn-ifmgr@2025-03-01.yang"), local_ifmgr),
        "write local syn-ifmgr",
    );

    // Start simulator serving both modules via `get-schema`
    let mut sim_cfg = ConfigSimulator::new_value(
        "sim-f2-fallback",
        SimAuth::Password {
            user: "oper".to_owned(),
            password: "oper-test-value".to_owned(),
        },
    );
    sim_cfg.modules = vec![
        ModuleYang {
            name: "syn-ifmgr".to_owned(),
            revision: "2025-03-01".to_owned(),
            namespace_names: "urn:synthetic:ifmgr".to_owned(),
            text: local_ifmgr.to_owned(),
        },
        ModuleYang {
            name: "syn-remote-only".to_owned(),
            revision: "2025-01-10".to_owned(),
            namespace_names: "urn:synthetic:remote".to_owned(),
            text: remote_only.to_owned(),
        },
    ];
    let sim = must_ok(Simulator::start(sim_cfg).await, "start simulator");

    let mut target = SshTarget::new_value(
        "127.0.0.1",
        "oper",
        Authentication::Password(Secret::new("oper-test-value".to_owned())),
        HostVerification::Fingerprint(sim.fingerprint_host_key()),
    );
    target.port = sim.address().port();
    let connector = NetconfConnector::new().with_timeouts(TransportTimeouts {
        connection: Duration::from_secs(10),
        response: Duration::from_secs(10),
    });
    let mut session: ClientNetconf = must_ok(connector.open(&target, None).await, "open session");

    // Case 1: `fallback_get_schema: false` -> 0 `get-schema` RPCs sent, compilation fails with `ModuleMissing`
    let yaml_no_fb = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  local_dir:
    path: "yang"
    fallback_get_schema: false
  departure: ["syn-ifmgr"]"#,
    );
    let prof_no_fb = must_ok(DeviceProfile::from_yaml(&yaml_no_fb), "parse no-fb profile");
    let Some(cfg_no_fb) = &prof_no_fb.extensions.local_models else {
        panic!("missing local_models");
    };
    let local_no_fb = must_ok(
        LocalSchemaDirectory::index(
            cfg_no_fb,
            Some(dir.path()),
            &[],
            LocalSchemaLimits::default(),
        ),
        "index local_no_fb",
    );
    let set_no_fb = must_ok(
        local_no_fb.prepare_module_set(&prof_no_fb, None),
        "prepare set_no_fb",
    );
    let res_no_fb = ContextBuilder::from_set(&set_no_fb, &local_no_fb);
    assert!(matches!(
        res_no_fb,
        Err(YangError::ModuleMissing { ref name, .. }) if name == "syn-remote-only"
    ));
    assert!(
        get_schema_calls(&sim).is_empty(),
        "fallback_get_schema=false must send zero get-schema RPCs"
    );

    // Case 2: `fallback_get_schema: true` -> fetches ONLY `syn-remote-only`, NOT `syn-ifmgr`
    let yaml_fb = profile_yaml_with_modules(
        r#"modules:
  source: local-dir
  local_dir:
    path: "yang"
    fallback_get_schema: true
  departure: ["syn-ifmgr"]"#,
    );
    let prof_fb = must_ok(DeviceProfile::from_yaml(&yaml_fb), "parse fb profile");
    let Some(cfg_fb) = &prof_fb.extensions.local_models else {
        panic!("missing local_models");
    };
    let local_fb = must_ok(
        LocalSchemaDirectory::index(cfg_fb, Some(dir.path()), &[], LocalSchemaLimits::default()),
        "index local_fb",
    );
    let set_fb = must_ok(
        local_fb.prepare_module_set(&prof_fb, None),
        "prepare set_fb",
    );
    let mut cache = must_ok(
        CacheSchemas::new(cache_dir.path().to_path_buf()),
        "open CacheSchemas",
    );
    let downloaded = must_ok(
        cache
            .fill_missing_with_local(&mut session, &set_fb, &local_fb)
            .await,
        "fill_missing_with_local",
    );
    assert_eq!(downloaded, 1);
    assert_eq!(
        get_schema_calls(&sim),
        vec!["syn-remote-only".to_owned()],
        "only the missing module should be fetched via get-schema"
    );

    let composite = CompositeSourceModules::new(&local_fb, &cache);
    let ctx = must_ok(
        must_ok(
            ContextBuilder::from_set(&set_fb, &composite),
            "from_set composite",
        )
        .compile(),
        "compile composite context",
    );
    assert!(ctx.node("/syn-ifmgr:interfaces/tag").is_ok());
}
