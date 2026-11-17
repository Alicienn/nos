#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_connect::netconf_transport::{FrameDecoder, FrameMode, encode_frame};

fn verify_mode(data: &[u8], mode: FrameMode, width: usize) {
    let mut decoder_integer = FrameDecoder::new(mode);
    let integer_result = decoder_integer.push(data);

    let mut decoder_fragmented = FrameDecoder::new(mode);
    let mut fragmented_result = Ok(Vec::new());
    for chunk in data.chunks(width) {
        match decoder_fragmented.push(chunk) {
            Ok(mut received_list) => {
                if let Ok(messages) = &mut fragmented_result {
                    messages.append(&mut received_list);
                }
            }
            Err(error) => {
                fragmented_result = Err(error);
                break;
            }
        }
    }
    assert_eq!(integer_result, fragmented_result);
    let Ok(messages) = integer_result else {
        return;
    };

    for message in messages {
        let frame = encode_frame(&message, mode);
        let mut decoder_return = FrameDecoder::new(mode);
        let returned = decoder_return.push(&frame);
        assert!(returned.is_ok(), "une trame réencodée doit être décodable");
        let Ok(mut returned) = returned else {
            return;
        };
        assert_eq!(returned.len(), 1);
        assert_eq!(returned.pop().as_deref(), Some(message.as_slice()));
    }
}

fuzz_target!(|data: &[u8]| {
    let width = if data.len() >= 2 {
        (usize::from(data[0]) << 8 | usize::from(data[1])) % 64 + 1
    } else {
        1
    };
    verify_mode(data, FrameMode::EndOfMessage, width);
    verify_mode(data, FrameMode::Chunks, width);
});
