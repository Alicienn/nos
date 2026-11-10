#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_xml, encoder_xml};
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const SCHEMA: &str = r#"module fuzz_xml {
  yang-version 1.1;
  namespace "urn:nos:fuzz:xml";
  prefix fx;

  container config {
    leaf texte { type string; }
    leaf actif { type boolean; }
    leaf compteur { type uint32; }
  }
}"#;

static CONTEXTE: OnceLock<Result<Arc<nos_yang::contexte::ContexteYang>, String>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let contexte = CONTEXTE.get_or_init(|| {
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(SCHEMA, FormatSource::Yang)
            .and_then(ConstructeurContexte::compiler)
            .map(Arc::new)
            .map_err(|erreur| erreur.to_string())
    });
    let Ok(contexte) = contexte else {
        return;
    };
    let options_decodage = OptionsDecodage::default();
    let Ok(arbre) = decoder_xml(contexte, data, &options_decodage) else {
        return;
    };
    let encode = encoder_xml(&arbre, &OptionsEncodage::default());
    let aller_retour = decoder_xml(contexte, encode.as_bytes(), &options_decodage);
    assert_eq!(aller_retour.as_ref().ok(), Some(&arbre));
});
