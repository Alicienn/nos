#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_yang::context::{ContextBuilder, FormatSource};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    for format in [FormatSource::Yang, FormatSource::Yin] {
        let Ok(builder) = ContextBuilder::new().add_module_text(&text, format)
        else {
            continue;
        };
        let _ = builder.compile();
    }
});
