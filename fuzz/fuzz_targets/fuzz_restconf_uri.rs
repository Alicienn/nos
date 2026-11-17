#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_north::restconf::data::parse_uri;
use nos_north::restconf::request::{TargetKind, HttpMethod};
use nos_north::restconf::request;
use nos_yang::context::{ContextBuilder, FormatSource};

const SIZE_MAX: usize = 16 * 1024;
const SCHEMA: &str = r#"module fuzz-restconf {
  yang-version 1.1;
  namespace "urn:nos:fuzz:restconf";
  prefix fr;
  container config {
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
    let bound = &data[..data.len().min(SIZE_MAX)];
    let uri = String::from_utf8_lossy(bound);
    let _ = parse_uri(&uri, schema, None);
    let request = uri.split_once('?').map_or("", |(_, query)| query);
    for method in [
        HttpMethod::Get,
        HttpMethod::Head,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
        HttpMethod::Options,
    ] {
        for kind in [TargetKind::Data, TargetKind::Operation, TargetKind::Discovery] {
            let _ = request::parse(request, method, kind);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    verify(data);
});

#[cfg(test)]
mod tests {
    use super::verify;

    #[test]
    fn visit_uri_and_requests_valid_and_invalid() {
        verify(b"/restconf/data/fuzz-restconf:config?depth=2&content=config");
        verify(b"/restconf/data/fuzz-restconf:config/interface=eth0?fields=nom;mtu");
        verify(b"%%%\xff");
        assert!(super::context().is_some());
    }
}
