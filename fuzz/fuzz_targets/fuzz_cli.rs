#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_north::cli_interactive::analysis::{
    CliContext, ModeCli, parse_line, complete_now,
};
use nos_yang::context::{ContextBuilder, FormatSource};

const SIZE_MAX: usize = 64 * 1024;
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
    let text = String::from_utf8_lossy(&data[..data.len().min(SIZE_MAX)]);
    let operational = CliContext::new();
    let configuration = CliContext {
        mode: ModeCli::Configuration,
        position: None,
    };
    for contexte_cli in [&operational, &configuration] {
        let _ = parse_line(&text, contexte_cli, schema, None);
        let _ = complete_now(&text, contexte_cli, schema, None);
    }
    let pattern: String = text.chars().take(4096).collect();
    let line_pipe = format!("show configuration | include {pattern}");
    let _ = parse_line(&line_pipe, &operational, schema, None);
    let _ = complete_now(&line_pipe, &operational, schema, None);
}

fuzz_target!(|data: &[u8]| {
    verify(data);
});

#[cfg(test)]
mod tests {
    use super::verify;

    #[test]
    fn visit_lines_and_pipe_patterns_valid_and_invalid() {
        verify(b"show configuration | include ^eth[0-9]+$");
        verify(b"top name value\xff");
        assert!(super::context().is_some());
    }
}
