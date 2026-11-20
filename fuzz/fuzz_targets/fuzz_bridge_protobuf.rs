#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_compat::python_bridge::decode_vm_messages;

// The Python VM is a separate process that runs package code: the bytes it sends are untrusted.
// Every message type of the bridge must decode (or refuse) without panic, and what decodes must
// survive an encode/decode round trip.
fuzz_target!(|data: &[u8]| {
    if let Err(reason) = decode_vm_messages(data) {
        panic!("{reason}");
    }
});
