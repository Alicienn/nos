//! Regression tests of the external review: string concatenation without spaces, prefix of a
//! submodule's `belongs-to` in XPath tables, extension check of YIN sources, revision of a file
//! found on a search path.

use nos_yang::context::{ContextBuilder, FormatSource};
use nos_yang::errors::YangError;

#[test]
fn concatenation_without_spaces_is_accepted() {
    for argument in [r#""a"+"b""#, r#""a" +"b""#, r#""a"+ "b""#, r#"'a'+'b'"#] {
        let text = format!(
            "module cc {{ yang-version 1.1; namespace \"urn:cc\"; prefix cc; \
             organization {argument}; leaf x {{ type string; }} }}"
        );
        let result = ContextBuilder::new()
            .add_module_text(&text, FormatSource::Yang)
            .and_then(ContextBuilder::compile);
        assert!(result.is_ok(), "{argument}: {:?}", result.err());
    }
}

#[test]
fn belongs_to_prefix_is_in_the_xpath_prefix_table() {
    let main = r#"module mm { yang-version 1.1; namespace "urn:mm"; prefix mp; include sm; }"#;
    let sub = r#"submodule sm { yang-version 1.1; belongs-to mm { prefix bp; }
        leaf a { type string; }
        container c { leaf b { type string; must "../../bp:a"; } } }"#;
    let dir = std::env::temp_dir().join(format!("nos-yang-revue-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("dir: {e:?}"));
    std::fs::write(dir.join("sm.yang"), sub).unwrap_or_else(|e| panic!("write: {e:?}"));
    let ctx = ContextBuilder::new()
        .search_path(&dir)
        .add_module_text(main, FormatSource::Yang)
        .and_then(ContextBuilder::compile);
    let _ = std::fs::remove_dir_all(&dir);
    let ctx = ctx.unwrap_or_else(|e| panic!("compilation: {e:?}"));
    let node = ctx
        .node("/mm:c/b")
        .unwrap_or_else(|e| panic!("node: {e:?}"));
    let musts = node.must_constraints();
    assert_eq!(musts.len(), 1);
    assert!(
        musts[0]
            .prefixes
            .iter()
            .any(|(p, module)| p == "bp" && module == "mm"),
        "{:?}",
        musts[0].prefixes
    );
}

#[test]
fn extension_instance_of_a_yin_module_is_checked() {
    let yin = r#"<module name="yy" xmlns="urn:ietf:params:xml:ns:yang:yin:1" xmlns:yy="urn:yy">
  <yang-version value="1.1"/>
  <namespace uri="urn:yy"/>
  <prefix value="yy"/>
  <extension name="marker"/>
  <container name="c">
    <yy:marker foo="bar"/>
  </container>
</module>"#;
    let result = ContextBuilder::new()
        .add_module_text(yin, FormatSource::Yin)
        .and_then(ContextBuilder::compile);
    assert!(
        matches!(result, Err(YangError::InvalidExtension { .. })),
        "{:?}",
        result.err()
    );
}

#[test]
fn valid_extension_instance_of_a_yin_module_is_accepted() {
    let yin = r#"<module name="yz" xmlns="urn:ietf:params:xml:ns:yang:yin:1" xmlns:yz="urn:yz">
  <yang-version value="1.1"/>
  <namespace uri="urn:yz"/>
  <prefix value="yz"/>
  <extension name="marker"><argument name="label"/></extension>
  <container name="c">
    <yz:marker label="x"/>
  </container>
</module>"#;
    let result = ContextBuilder::new()
        .add_module_text(yin, FormatSource::Yin)
        .and_then(ContextBuilder::compile);
    assert!(result.is_ok(), "{:?}", result.err());
}
