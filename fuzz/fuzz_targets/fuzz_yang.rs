#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

fuzz_target!(|data: &[u8]| {
    let Ok(texte) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(constructeur) =
        ConstructeurContexte::nouveau().ajouter_module_texte(texte, FormatSource::Yang)
    else {
        return;
    };
    let _ = constructeur.compiler();
});
