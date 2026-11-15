#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use nos_compat::meta_paquet::{analyser_nom_archive, comparer_versions, lire_meta};

fn sonder_texte(texte: &str) {
    let milieu = texte.len() / 2;
    let borne = (0..=milieu)
        .rev()
        .find(|&index| texte.is_char_boundary(index))
        .expect("le début d'une chaîne UTF-8 est une frontière");
    let (premiere_moitie, seconde_moitie) = texte.split_at(borne);

    for fragment in texte.lines().chain([premiere_moitie, seconde_moitie]) {
        if let Ok(archive) = analyser_nom_archive(fragment) {
            assert_eq!(
                comparer_versions(archive.version.texte(), archive.version.texte()),
                Ok(std::cmp::Ordering::Equal)
            );
        }

        if comparer_versions(fragment, fragment).is_ok() {
            assert_eq!(
                comparer_versions(fragment, fragment),
                Ok(std::cmp::Ordering::Equal)
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let origine = Path::new("fuzz/package-meta-data.xml");
    if let Ok(meta) = lire_meta(data, origine) {
        assert_eq!(lire_meta(data, origine), Ok(meta));
    }

    if let Ok(texte) = std::str::from_utf8(data) {
        sonder_texte(texte);
    }
});
