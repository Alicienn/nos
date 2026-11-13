#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_data::codec_json::{
    ContexteDecodageJson, OptionsDecodageJson, OptionsEncodageJson, decoder_json, encoder_json,
};
use nos_data::chemin::CheminDonnees;
use nos_north::jsonrpc::analyser_requetes;
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const TAILLE_MAX: usize = 1024 * 1024;
const SCHEMA: &str = r#"module fuzz-json {
  yang-version 1.1;
  namespace "urn:nos:fuzz:json";
  prefix fj;
  container config {
    leaf nom { type string; }
    leaf actif { type boolean; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf mtu { type uint16; }
    }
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
    let entree = &data[..data.len().min(TAILLE_MAX)];
    let options = OptionsDecodageJson {
        taille_max: TAILLE_MAX,
        ..OptionsDecodageJson::default()
    };
    let contextes = [
        ContexteDecodageJson::Donnees,
        ContexteDecodageJson::Ressource(CheminDonnees::racine()),
        ContexteDecodageJson::EntreeOperation(CheminDonnees::racine()),
    ];
    for contexte_json in &contextes {
        if let Ok(arbre) = decoder_json(schema, entree, contexte_json, &options) {
            let encode = encoder_json(&arbre, &OptionsEncodageJson::default());
            let retour = decoder_json(
                schema,
                encode.as_bytes(),
                contexte_json,
                &OptionsDecodageJson::default(),
            );
            assert_eq!(retour.as_ref().ok(), Some(&arbre));
        }
    }
    let _ = analyser_requetes(entree);
}

fuzz_target!(|data: &[u8]| {
    verifier(data);
});

#[cfg(test)]
mod tests {
    use super::verifier;

    #[test]
    fn accepte_une_graine_json_valide_et_une_invalide() {
        verifier(br#"{"fuzz-json:config":{"nom":"edge","actif":true}}"#);
        verifier(b"{not-json");
        assert!(super::contexte().is_some());
    }
}
