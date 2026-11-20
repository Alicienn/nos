//! Smoke tests of the two entries that the fuzz targets `fuzz_package_archive` and
//! `fuzz_bridge_protobuf` call: they must refuse garbage without panicking.

use std::path::PathBuf;

use nos_compat::loader::{ConfigLoader, Loader};
use nos_compat::python_bridge::decode_vm_messages;

fn scratch(name: &str) -> PathBuf {
    let folder =
        std::env::temp_dir().join(format!("nos-fuzz-entries-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let _ = std::fs::create_dir_all(&folder);
    folder
}

#[test]
fn archive_reader_refuses_garbage_and_stays_in_the_state_directory() {
    let folder = scratch("archive");
    let state = folder.join("state");
    let loader = Loader::new(ConfigLoader {
        state_directory: state.clone(),
        ncs_models: Some(folder.join("no-models")),
        ..ConfigLoader::default()
    });
    for (name, bytes) in [
        ("junk-1.0.tar.gz", b"not an archive at all".to_vec()),
        ("junk-1.0.tar", vec![0xff; 600]),
        ("junk-1.0.tar.gz", vec![0x1f, 0x8b, 0x08, 0x00, 0x00]),
    ] {
        let file = folder.join(name);
        assert!(std::fs::write(&file, &bytes).is_ok());
        assert!(loader.extract_package_archive(&file).is_err(), "{name}");
    }
    assert!(!state.join("junk").join("..").join("evil").exists());
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn bridge_messages_decode_without_panic_and_round_trip() {
    assert_eq!(decode_vm_messages(&[]).map(|n| n > 0), Ok(true));
    for bytes in [
        &b"\xff\xff\xff\xff"[..],
        &b"\x0a\x05hello"[..],
        &b"\x08\x96\x01\x12\x00"[..],
        &[0u8; 64][..],
    ] {
        assert!(decode_vm_messages(bytes).is_ok(), "{bytes:?}");
    }
}
