#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use nos_compat::loader::{ArchiveLimits, ConfigLoader, Loader};

/// One scratch folder per fuzzing process; the archive is written there and extracted under
/// `state/`.
fn scratch() -> &'static PathBuf {
    static SCRATCH: OnceLock<PathBuf> = OnceLock::new();
    SCRATCH.get_or_init(|| {
        let folder = std::env::temp_dir().join(format!("nos-fuzz-archive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).expect("scratch folder");
        folder
    })
}

fuzz_target!(|data: &[u8]| {
    let scratch = scratch();
    let state = scratch.join("state");
    let _ = std::fs::remove_dir_all(&state);
    let limits = ArchiveLimits {
        max_total_size: 1024 * 1024,
        max_file_size: 256 * 1024,
        max_files: 256,
        max_report_compression: 100,
        max_depth: 16,
    };
    let loader = Loader::new(ConfigLoader {
        state_directory: state.clone(),
        archive_limits: limits,
        ncs_models: Some(scratch.join("no-models")),
        ..ConfigLoader::default()
    });
    // Both readers: gzip and plain tar.
    for name in ["fuzz-pkg-1.0.tar.gz", "fuzz-pkg-1.0.tar"] {
        let archive = scratch.join(name);
        std::fs::write(&archive, data).expect("write the archive");
        if let Ok(root) = loader.extract_package_archive(&archive) {
            // Whatever the archive says, nothing may be extracted outside the state directory.
            assert!(root.starts_with(&state), "extraction escaped: {root:?}");
        }
        let _ = std::fs::remove_file(&archive);
    }
    // Nothing but the state directory may have been created next to the archive.
    let strangers = std::fs::read_dir(scratch)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name() != "state")
                .count()
        })
        .unwrap_or(0);
    assert_eq!(strangers, 0, "files created outside the state directory");
});
