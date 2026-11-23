//! compatibility target template naming and embedded tailf-common YANG extension conformance tests (`nos-compat`).

use std::path::PathBuf;

use nos_compat::loader::{Package, PackageTemplate, resolve_template_names};
use nos_compat::ncs_models::NcsModelSource;
use nos_yang::context::{ContextBuilder, FormatSource};

#[test]
fn template_names_relative_subfolders_and_package_disambiguation() {
    let pkg_a = Package::new(
        "pkg-a",
        Some("1.0"),
        PathBuf::from("/pkgs/pkg-a"),
        Vec::new(),
        Vec::new(),
        vec![
            PackageTemplate::new(
                "unique-a",
                PathBuf::from("/pkgs/pkg-a/templates/unique-a.xml"),
            ),
            PackageTemplate::new(
                "sub/shared",
                PathBuf::from("/pkgs/pkg-a/templates/sub/shared.xml"),
            ),
        ],
        Vec::new(),
    );
    let pkg_b = Package::new(
        "pkg-b",
        Some("1.0"),
        PathBuf::from("/pkgs/pkg-b"),
        Vec::new(),
        Vec::new(),
        vec![
            PackageTemplate::new(
                "nested/dir/only-b",
                PathBuf::from("/pkgs/pkg-b/templates/nested/dir/only-b.xml"),
            ),
            PackageTemplate::new(
                "sub/shared",
                PathBuf::from("/pkgs/pkg-b/templates/sub/shared.xml"),
            ),
        ],
        Vec::new(),
    );

    let resolved = resolve_template_names(&[pkg_a, pkg_b]);
    assert!(resolved.contains_key("unique-a"));
    assert!(resolved.contains_key("nested/dir/only-b"));
    assert!(!resolved.contains_key("sub/shared"));
    assert!(resolved.contains_key("pkg-a:sub/shared"));
    assert!(resolved.contains_key("pkg-b:sub/shared"));
}

#[test]
fn embedded_tailf_common_supports_opaque_and_secondary_index_extensions() {
    let svc = r#"
    module ex-ext-svc {
      yang-version 1.1;
      namespace "urn:test:ex-ext-svc";
      prefix ees;
      import tailf-common { prefix tailf; }
      import tailf-ncs { prefix ncs; }

      list item {
        key name;
        ncs:servicepoint "item-sp" {
          tailf:opaque "my-opaque";
        }
        tailf:secondary-index "by-prio" {
          tailf:index-leafs "prio name";
        }
        leaf name { type string; }
        leaf prio { type uint16; }
      }
    }
    "#;
    let builder = NcsModelSource::embedded()
        .add_to_builder(ContextBuilder::new())
        .expect("add embedded ncs models")
        .add_module_text(svc, FormatSource::Yang)
        .expect("add service module");
    let ctx = builder
        .compile()
        .expect("compile with opaque and secondary-index");
    let item = ctx.node("/ex-ext-svc:item").expect("item node");
    let sp = item
        .extension("tailf-ncs", "servicepoint")
        .expect("servicepoint extension");
    assert_eq!(sp.argument(), Some("item-sp"));
    assert!(
        sp.sub_instructions()
            .iter()
            .any(|s| s.module() == "tailf-common"
                && s.name() == "opaque"
                && s.argument() == Some("my-opaque"))
    );
    let idx = item
        .extension("tailf-common", "secondary-index")
        .expect("secondary-index extension");
    assert_eq!(idx.argument(), Some("by-prio"));
    assert!(idx.sub_instructions().iter().any(|s| {
        s.module() == "tailf-common"
            && s.name() == "index-leafs"
            && s.argument() == Some("prio name")
    }));
}
