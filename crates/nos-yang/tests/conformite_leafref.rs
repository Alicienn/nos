//! Conformité RFC 7950 § 9.9 (leafref) appliquée à la compilation du modèle (règle confiée à libyang 3, catalogue § 4.4).
//!
//! Test ajouté par l'orchestrateur (traçabilité de J2). Les modules sont inventés pour le test.

use nos_yang::context::{ContextBuilder, FormatSource};

/// Module de test : `ref` est une feuille de configuration, de type leafref vers `target`.
/// `target_config` dit si la feuille visée est de configuration (`config true`) ou d'état (`config false`).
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
    // témoin : la même référence vers une feuille de configuration est acceptée
    assert!(
        compile(&module(true)),
        "un leafref de configuration vers une feuille de configuration doit compiler"
    );
    // la règle : un leafref de configuration avec require-instance true doit viser de la configuration
    assert!(
        !compile(&module(false)),
        "un leafref de configuration (require-instance true) vers un nœud d'état doit être refusé"
    );
}
