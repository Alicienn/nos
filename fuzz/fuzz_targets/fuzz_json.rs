#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json, encoder_json,
};
use nos_data::path::DataPath;
use nos_north::jsonrpc::parse_requests;
use nos_yang::context::{ContextBuilder, FormatSource};

const SIZE_MAX: usize = 1024 * 1024;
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

static CONTEXT: OnceLock<Option<Arc<nos_yang::context::YangContext>>> = OnceLock::new();

fn context() -> Option<&'static Arc<nos_yang::context::YangContext>> {
    CONTEXT
        .get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(SCHEMA, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .map(Arc::new)
                .ok()
        })
        .as_ref()
}

fn verify(data: &[u8]) {
    let Some(schema) = context() else {
        return;
    };
    let entry = &data[..data.len().min(SIZE_MAX)];
    let options = JsonDecodingOptions {
        max_size: SIZE_MAX,
        ..JsonDecodingOptions::default()
    };
    let contexts = [
        JsonDecodingContext::Data,
        JsonDecodingContext::Resource(DataPath::root()),
        JsonDecodingContext::OperationEntry(DataPath::root()),
    ];
    for contexte_json in &contexts {
        if let Ok(tree) = decoder_json(schema, entry, contexte_json, &options) {
            let encode = encoder_json(&tree, &JsonEncodingOptions::default());
            let returned = decoder_json(
                schema,
                encode.as_bytes(),
                contexte_json,
                &JsonDecodingOptions::default(),
            );
            assert_eq!(returned.as_ref().ok(), Some(&tree));
        }
    }
    let _ = parse_requests(entry);
}

fuzz_target!(|data: &[u8]| {
    verify(data);
});

#[cfg(test)]
mod tests {
    use super::verify;

    #[test]
    fn accepts_valid_json_seed_and_one_invalid() {
        verify(br#"{"fuzz-json:config":{"nom":"edge","actif":true}}"#);
        verify(b"{not-json");
        assert!(super::context().is_some());
    }
}
