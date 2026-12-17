//! Locked acceptance tests (WP1004T): `get-schema` of `ServerCore` serves the modules that the
//! schema only **imports** (RFC 6022 `get-schema`, WP1001 §3, J10).
//!
//! A service model almost always imports a types module. The upper node can compile the model of a
//! lower node only if it can fetch that types module too. The fixtures are two tiny invented modules:
//! `example-rfs-vlan` (implemented) imports `example-rfs-types` (import only, found through the
//! search path of the schema builder).
//!
//! # Interpretation choices (detail in `agentwork/reports/wp1004t.md`)
//!
//! - A schema context holds one revision per module name, so "two known revisions" means two source
//!   texts registered for the module while the schema holds the newer one.
//! - The text of the older revision is not asserted (the contract does not say whether a revision
//!   missing from the schema may still be served from the sources); only the unknown revision is.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_north::tls::Core;
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const TYPES_OLD: &str = r#"module example-rfs-types {
  yang-version 1.1;
  namespace "urn:example:rfs-types";
  prefix ert;
  revision 2025-01-01;
  typedef vlan-id {
    type uint16 { range "1..4094"; }
  }
}
"#;

/// Distinct text on purpose: a server that picks the wrong revision is detected.
const TYPES_NEW: &str = r#"module example-rfs-types {
  yang-version 1.1;
  namespace "urn:example:rfs-types";
  prefix ert;
  revision 2025-06-01;
  // exact text marker: trailing spaces and tabs below must survive.   
  typedef vlan-id {
    type uint16 { range "1..4094"; }
  }
	typedef vlan-name {
    type string { length "1..32"; }
  }
}
"#;

const VLAN: &str = r#"module example-rfs-vlan {
  yang-version 1.1;
  namespace "urn:example:rfs-vlan";
  prefix erv;
  import example-rfs-types { prefix ert; revision-date 2025-06-01; }
  revision 2025-06-01;
  container vlans {
    list vlan {
      key "id";
      leaf id { type ert:vlan-id; }
      leaf name { type ert:vlan-name; }
    }
  }
}
"#;

static NEXT_FOLDER: AtomicUsize = AtomicUsize::new(0);

fn work_folder(label: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!(
        "nos-wp1004t-{label}-{}-{}",
        std::process::id(),
        NEXT_FOLDER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("work folder: {e}"));
    folder
}

/// Schema where `example-rfs-vlan` is implemented and `example-rfs-types@2025-06-01` is only imported.
fn schema(folder: &std::path::Path) -> Arc<YangContext> {
    let modules = folder.join("modules");
    std::fs::create_dir_all(&modules).unwrap_or_else(|e| panic!("modules folder: {e}"));
    std::fs::write(modules.join("example-rfs-types@2025-06-01.yang"), TYPES_NEW)
        .unwrap_or_else(|e| panic!("write types: {e}"));
    let context = ContextBuilder::new()
        .search_path(&modules)
        .add_module_text(VLAN, FormatSource::Yang)
        .unwrap_or_else(|e| panic!("add vlan module: {e:?}"))
        .compile()
        .unwrap_or_else(|e| panic!("compile schema: {e:?}"));
    Arc::new(context)
}

fn core(label: &str) -> ServerCore {
    let folder = work_folder(label);
    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));
    let sources: HashMap<(String, Option<String>), String> = HashMap::from([
        (
            ("example-rfs-vlan".to_owned(), Some("2025-06-01".to_owned())),
            VLAN.to_owned(),
        ),
        (
            (
                "example-rfs-types".to_owned(),
                Some("2025-01-01".to_owned()),
            ),
            TYPES_OLD.to_owned(),
        ),
        (
            (
                "example-rfs-types".to_owned(),
                Some("2025-06-01".to_owned()),
            ),
            TYPES_NEW.to_owned(),
        ),
    ]);
    ServerCore::with_sources(server, schema(&folder), sources)
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[tokio::test]
async fn gss_get_schema_serves_an_import_only_module() {
    let core = core("import-only");
    // Guard: the fixture really makes the types module import-only.
    let vlan = core
        .source_module("example-rfs-vlan", None)
        .await
        .unwrap_or_else(|e| panic!("the implemented module must be served: {e:?}"));
    assert_eq!(vlan, VLAN, "implemented module: exact text");
    let served = core
        .source_module("example-rfs-types", None)
        .await
        .unwrap_or_else(|e| panic!("the import-only module must be served: {e:?}"));
    assert_eq!(
        served, TYPES_NEW,
        "the served text is the registered source, byte for byte"
    );
    let with_revision = core
        .source_module("example-rfs-types", Some("2025-06-01"))
        .await
        .unwrap_or_else(|e| panic!("the import-only module must be served by revision: {e:?}"));
    assert_eq!(with_revision, TYPES_NEW);
}

// exigence: NSO-HA-LSA-04
#[tokio::test]
async fn gss_get_schema_serves_the_requested_revision_of_an_import_only_module() {
    let core = core("revision");
    let served = core
        .source_module("example-rfs-types", Some("2025-06-01"))
        .await
        .unwrap_or_else(|e| panic!("requested revision must be served: {e:?}"));
    assert_eq!(
        served, TYPES_NEW,
        "the requested revision, not the other registered one"
    );
    assert_ne!(served, TYPES_OLD);
    // An unknown revision stays refused.
    let unknown = core
        .source_module("example-rfs-types", Some("2099-01-01"))
        .await;
    assert!(
        unknown.is_err(),
        "an unknown revision must be refused, got {unknown:?}"
    );
    // An unknown module stays refused.
    let absent = core.source_module("example-rfs-absent", None).await;
    assert!(absent.is_err(), "an unknown module must be refused");
}
