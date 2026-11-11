#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_data::codec_xml::{
    Inconnus, OptionsDecodage, OptionsEncodage, decoder_edition_xml, decoder_xml,
    encoder_edition_xml, encoder_xml,
};
use nos_data::validation::Portee;
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const SCHEMA: &str = r#"module fuzz_xml {
  yang-version 1.1;
  namespace "urn:nos:fuzz:xml";
  prefix fx;

  identity type-if;
  identity ethernet { base type-if; }
  identity loopback { base type-if; }

  container config {
    list interface {
      key nom;
      leaf nom { type string; }
      leaf actif { type boolean; }
      leaf genre { type enumeration { enum physique; enum logique; enum tunnel; } }
      leaf index { type int8; }
      leaf cout { type decimal64 { fraction-digits 2; } }
      leaf type-if { type identityref { base type-if; } }
    }
    leaf-list etiquettes { type string; }
    leaf-list ordre { type string; ordered-by user; }
    choice liaison {
      case filaire { leaf port { type string; } }
      case radio { leaf canal { type uint16; } }
    }
  }
}"#;

static CONTEXTE: OnceLock<Arc<nos_yang::contexte::ContexteYang>> = OnceLock::new();

fn verifier_edition(
    contexte: &Arc<nos_yang::contexte::ContexteYang>,
    data: &[u8],
    options: &OptionsDecodage,
) {
    let Ok(edition) = decoder_edition_xml(contexte, data, options) else {
        return;
    };
    let Ok(xml) = encoder_edition_xml(&edition, &OptionsEncodage::default()) else {
        // L'encodage peut refuser des valeurs impossibles à citer dans les attributs XPath.
        return;
    };
    let retour = decoder_edition_xml(contexte, xml.as_bytes(), options);
    assert_eq!(retour.as_ref().ok(), Some(&edition));
}

fuzz_target!(|data: &[u8]| {
    let contexte = CONTEXTE.get_or_init(|| {
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(SCHEMA, FormatSource::Yang)
            .and_then(ConstructeurContexte::compiler)
            .map(Arc::new)
            .expect("schéma de fuzz_xml invalide")
    });
    let options_decodage = OptionsDecodage {
        inconnus: if data.first().is_some_and(|octet| octet & 1 != 0) {
            Inconnus::Ignorer
        } else {
            Inconnus::Rejeter
        },
        attribut_defaut: data.first().is_some_and(|octet| octet & 2 != 0),
        portee: Portee::Config,
        ..OptionsDecodage::default()
    };
    let Ok(arbre) = decoder_xml(contexte, data, &options_decodage) else {
        verifier_edition(contexte, data, &options_decodage);
        return;
    };
    let encode = encoder_xml(&arbre, &OptionsEncodage::default());
    let aller_retour = decoder_xml(contexte, encode.as_bytes(), &options_decodage);
    assert_eq!(aller_retour.as_ref().ok(), Some(&arbre));

    verifier_edition(contexte, data, &options_decodage);
});
