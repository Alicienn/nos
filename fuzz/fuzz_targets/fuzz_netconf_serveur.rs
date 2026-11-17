#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_north::netconf_server::session::{FrameReader, VersionBase};

const ENTRY_SIZE_MAX: usize = 1024 * 1024;
const MESSAGE_LIMIT: usize = 64 * 1024;

fn feed_fragmented(data: &[u8], version: VersionBase, width: usize) {
    let mut reader = FrameReader::new(version, MESSAGE_LIMIT);
    for chunk in data.chunks(width.max(1)) {
        if reader.feed(chunk).is_err() {
            break;
        }
    }
}

fn verify(data: &[u8]) {
    let entry = &data[..data.len().min(ENTRY_SIZE_MAX)];
    for version in [VersionBase::V1_0, VersionBase::V1_1] {
        let mut integer = FrameReader::new(version, MESSAGE_LIMIT);
        let _ = integer.feed(entry);
        for width in [1, 2, 3, 7, 31, 128] {
            feed_fragmented(entry, version, width);
        }
        let variable_width = entry.first().copied().map_or(1, usize::from).max(1);
        feed_fragmented(entry, version, variable_width);
    }
}

fuzz_target!(|data: &[u8]| {
    verify(data);
});

#[cfg(test)]
mod tests {
    use super::{MESSAGE_LIMIT, verify};
    use nos_north::netconf_server::session::{FrameReader, VersionBase};

    #[test]
    fn reads_a_valid_frame_in_both_versions() {
        let mut v10 = FrameReader::new(VersionBase::V1_0, MESSAGE_LIMIT);
        assert_eq!(v10.feed(b"<rpc/>]]>]]>"), Ok(vec![b"<rpc/>".to_vec()]));
        let mut v11 = FrameReader::new(VersionBase::V1_1, MESSAGE_LIMIT);
        assert_eq!(v11.feed(b"\n#6\n<rpc/>\n##\n"), Ok(vec![b"<rpc/>".to_vec()]));
        verify(b"octets incomplets");
    }
}
