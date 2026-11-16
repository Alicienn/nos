#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_services::template::Template;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(template) = Template::parse("fuzz.xml", &text) {
        let _ = template.root();
        let _ = template.dependencies();
    }
});
