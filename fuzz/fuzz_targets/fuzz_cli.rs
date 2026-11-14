#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_north::cli_interactive::analyse::{
    ContexteCli, ModeCli, analyser_ligne, completer,
};
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const TAILLE_MAX: usize = 64 * 1024;
const SCHEMA: &str = r#"module t {
  yang-version 1.1;
  namespace "urn:nos:fuzz:cli";
  prefix t;
  container zone { leaf enabled { type boolean; } }
  container top {
    leaf name { type string; }
    leaf comment { type string; }
    leaf-list tags { type string; }
    list port { key "id"; leaf id { type uint32; } leaf mtu { type uint16; } }
  }
}"#;

static CONTEXTE: OnceLock<Option<Arc<nos_yang::contexte::ContexteYang>>> = OnceLock::new();

fn contexte() -> Option<&'static Arc<nos_yang::contexte::ContexteYang>> {
    CONTEXTE
        .get_or_init(|| {
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(SCHEMA, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .map(Arc::new)
                .ok()
        })
        .as_ref()
}

fn verifier(data: &[u8]) {
    let Some(schema) = contexte() else {
        return;
    };
    let texte = String::from_utf8_lossy(&data[..data.len().min(TAILLE_MAX)]);
    let operationnel = ContexteCli::nouveau();
    let configuration = ContexteCli {
        mode: ModeCli::Configuration,
        position: None,
    };
    for contexte_cli in [&operationnel, &configuration] {
        let _ = analyser_ligne(&texte, contexte_cli, schema, None);
        let _ = completer(&texte, contexte_cli, schema, None);
    }
    let motif: String = texte.chars().take(4096).collect();
    let ligne_tube = format!("show configuration | include {motif}");
    let _ = analyser_ligne(&ligne_tube, &operationnel, schema, None);
    let _ = completer(&ligne_tube, &operationnel, schema, None);
}

fuzz_target!(|data: &[u8]| {
    verifier(data);
});

#[cfg(test)]
mod tests {
    use super::verifier;

    #[test]
    fn visite_lignes_et_motifs_de_tube_valides_et_invalides() {
        verifier(b"show configuration | include ^eth[0-9]+$");
        verifier(b"top name value\xff");
        assert!(super::contexte().is_some());
    }
}
