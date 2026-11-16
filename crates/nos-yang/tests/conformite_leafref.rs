//! RFC 7950 § 9.9 (leafref) conformance applied at model compilation (rule delegated to libyang 3, catalogue § 4.4).
//!
//! Test added by the orchestrator (traceability of J2). The modules are invented for the test.

use nos_yang::context::{ContextBuilder, FormatSource};

/// Test module: `ref` is a configuration leaf, of type leafref to `target`.
/// `target_config` says whether the targeted leaf is configuration (`config true`) or state (`config false`).
fn module(target_config: bool) -> String {
    format!(
        r#"module ex-lr {{
  yang-version 1.1;
  namespace "urn:exemple:leafref";
  prefix lr;
  container etat {{
    config {};
    leaf cible {{ type string; }}
  }}
  leaf ref {{
    type leafref {{
      path "/lr:etat/lr:cible";
      require-instance true;
    }}
  }}
}}"#,
        target_config
    )
}

fn compile(text: &str) -> bool {
    ContextBuilder::new()
        .add_module_text(text, FormatSource::Yang)
        .and_then(|c| c.compile())
        .is_ok()
}

// exigence: RFC7950-9.9-MUST-2
#[test]
fn leafref_from_config_to_state_node_refused() {
    // control: the same reference to a configuration leaf is accepted
    assert!(
        compile(&module(true)),
        "un leafref de configuration vers une feuille de configuration doit compiler"
    );
    // the rule: a configuration leafref with require-instance true must target configuration
    assert!(
        !compile(&module(false)),
        "un leafref de configuration (require-instance true) vers un nœud d'état doit être refusé"
    );
}
