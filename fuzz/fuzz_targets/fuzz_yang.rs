#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

fuzz_target!(|data: &[u8]| {
    let texte = String::from_utf8_lossy(data);
    for format in [FormatSource::Yang, FormatSource::Yin] {
        let Ok(constructeur) = ConstructeurContexte::nouveau().ajouter_module_texte(&texte, format)
        else {
            continue;
        };
        let _ = constructeur.compiler();
    }
});
