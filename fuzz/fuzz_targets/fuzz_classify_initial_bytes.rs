#![no_main]
use libfuzzer_sys::fuzz_target;
use parsa::classify_initial_bytes_with_cloak;

fuzz_target!(|data: &[u8]| {
    let secret = [0x42u8; 16];
    let _ = classify_initial_bytes_with_cloak(data, Some(&secret), Some("www.speedtest.net"));
    let _ = classify_initial_bytes_with_cloak(data, None, None);
});
