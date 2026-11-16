#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_data::codec_xml::{
    Unknowns, DecodingOptions, EncodingOptions, decoder_edition_xml, decoder_xml,
    encoder_edition_xml, encoder_xml,
};
use nos_data::validation::Scope;
use nos_yang::context::{ContextBuilder, FormatSource};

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

static CONTEXT: OnceLock<Arc<nos_yang::context::YangContext>> = OnceLock::new();

fn verify_edition(
    context: &Arc<nos_yang::context::YangContext>,
    data: &[u8],
    options: &DecodingOptions,
) {
    let Ok(edition) = decoder_edition_xml(context, data, options) else {
        return;
    };
    let Ok(xml) = encoder_edition_xml(&edition, &EncodingOptions::default()) else {
        // L'encodage peut refuser des valeurs impossibles à citer dans les attributs XPath.
        return;
    };
    let returned = decoder_edition_xml(context, xml.as_bytes(), options);
    assert_eq!(returned.as_ref().ok(), Some(&edition));
}

fuzz_target!(|data: &[u8]| {
    let context = CONTEXT.get_or_init(|| {
        ContextBuilder::new()
            .add_module_text(SCHEMA, FormatSource::Yang)
            .and_then(ContextBuilder::compile)
            .map(Arc::new)
            .expect("schéma de fuzz_xml invalide")
    });
    let options_decodage = DecodingOptions {
        unknown_fields: if data.first().is_some_and(|byte| byte & 1 != 0) {
            Unknowns::Ignore
        } else {
            Unknowns::Reject
        },
        attribute_default: data.first().is_some_and(|byte| byte & 2 != 0),
        scope: Scope::Config,
        ..DecodingOptions::default()
    };
    let Ok(tree) = decoder_xml(context, data, &options_decodage) else {
        verify_edition(context, data, &options_decodage);
        return;
    };
    let encode = encoder_xml(&tree, &EncodingOptions::default());
    let round_trip = decoder_xml(context, encode.as_bytes(), &options_decodage);
    assert_eq!(round_trip.as_ref().ok(), Some(&tree));

    verify_edition(context, data, &options_decodage);
});
