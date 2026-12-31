#![no_main]
use libfuzzer_sys::fuzz_target;
use parsa::http_proxy::parse_http1_headers;

fuzz_target!(|data: &[u8]| {
    let _ = parse_http1_headers(data);
});
