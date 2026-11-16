#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use nos_compat::meta_package::{parse_archive_name, compare_versions, read_meta};

fn probe_text(text: &str) {
    let middle = text.len() / 2;
    let bound = (0..=middle)
        .rev()
        .find(|&index| text.is_char_boundary(index))
        .expect("le début d'une chaîne UTF-8 est une frontière");
    let (premiere_moitie, seconde_moitie) = text.split_at(bound);

    for fragment in text.lines().chain([premiere_moitie, seconde_moitie]) {
        if let Ok(archive) = parse_archive_name(fragment) {
            assert_eq!(
                compare_versions(archive.version.text(), archive.version.text()),
                Ok(std::cmp::Ordering::Equal)
            );
        }

        if compare_versions(fragment, fragment).is_ok() {
            assert_eq!(
                compare_versions(fragment, fragment),
                Ok(std::cmp::Ordering::Equal)
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let origin = Path::new("fuzz/package-meta-data.xml");
    if let Ok(meta) = read_meta(data, origin) {
        assert_eq!(read_meta(data, origin), Ok(meta));
    }

    if let Ok(text) = std::str::from_utf8(data) {
        probe_text(text);
    }
});
