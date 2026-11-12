//! Conformité RFC 7950 § 9.9 (leafref) appliquée à la compilation du modèle (règle confiée à libyang 3, catalogue § 4.4).
//!
//! Test ajouté par l'orchestrateur (traçabilité de J2). Les modules sont inventés pour le test.

use nos_yang::contexte::{ConstructeurContexte, FormatSource};

/// Module de test : `ref` est une feuille de configuration, de type leafref vers `cible`.
/// `cible_config` dit si la feuille visée est de configuration (`config true`) ou d'état (`config false`).
fn module(cible_config: bool) -> String {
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
        cible_config
    )
}

fn compile(texte: &str) -> bool {
    ConstructeurContexte::nouveau()
        .ajouter_module_texte(texte, FormatSource::Yang)
        .and_then(|c| c.compiler())
        .is_ok()
}

// exigence: RFC7950-9.9-MUST-2
#[test]
fn leafref_de_configuration_vers_un_noeud_d_etat_refuse() {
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
