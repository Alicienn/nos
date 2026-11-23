//! libyang adds internal statements to any module named `ietf-netconf` (among them a top-level
//! `rpc-error` container used to parse NETCONF error replies). RFC 6241's `ietf-netconf` defines no
//! data node: such an internal container must never surface as a data root of the schema, otherwise
//! it ends up in `get-config` filters sent to protocol peers (which may answer `unknown-element`).

use nos_yang::context::{ContextBuilder, FormatSource};

const IETF_NETCONF_MIN: &str = r#"module ietf-netconf {
  namespace "urn:ietf:params:xml:ns:netconf:base:1.0";
  prefix nc;
  revision 2011-06-01;
  rpc close-session;
}"#;

const VENDOR_CONF: &str = r#"module vendor-conf {
  namespace "urn:vendor:conf";
  prefix vc;
  container configure {
    leaf hostname { type string; }
  }
}"#;

#[test]
fn ietf_netconf_internal_rpc_error_is_not_a_data_root() {
    let ctx = ContextBuilder::new()
        .add_module_text(IETF_NETCONF_MIN, FormatSource::Yang)
        .and_then(|b| b.add_module_text(VENDOR_CONF, FormatSource::Yang))
        .and_then(|b| b.compile())
        .unwrap_or_else(|e| panic!("compilation failed: {e}"));
    let roots: Vec<String> = ctx
        .roots()
        .into_iter()
        .map(|r| format!("{}:{}", r.module(), r.name()))
        .collect();
    assert!(
        roots.iter().any(|r| r == "vendor-conf:configure"),
        "the vendor root is kept: {roots:?}"
    );
    assert!(
        !roots.iter().any(|r| r.starts_with("ietf-netconf:")),
        "no data root may come from ietf-netconf: {roots:?}"
    );
    let rpcs: Vec<String> = ctx
        .rpcs()
        .into_iter()
        .map(|r| r.name().to_owned())
        .collect();
    assert!(
        rpcs.iter().any(|r| r == "close-session"),
        "the rpc of ietf-netconf stays visible: {rpcs:?}"
    );
}
