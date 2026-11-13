#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_services::template::Template;

fuzz_target!(|data: &[u8]| {
    let texte = String::from_utf8_lossy(data);
    if let Ok(template) = Template::analyser("fuzz.xml", &texte) {
        let _ = template.racine();
        let _ = template.dependances();
    }
});
