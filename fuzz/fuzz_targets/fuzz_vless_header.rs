#![no_main]
use libfuzzer_sys::fuzz_target;
use parsa::vless::parse_vless_header;

fuzz_target!(|data: &[u8]| {
    let _ = parse_vless_header(data);
});
