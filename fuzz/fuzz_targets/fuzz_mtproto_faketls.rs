#![no_main]
use libfuzzer_sys::fuzz_target;
use parsa::mtproto::{extract_tls_client_hello_sni, verify_faketls_client_hello};
use parsa::mtproto_obf2::verify_obfuscated2_header;

fuzz_target!(|data: &[u8]| {
    let secret = [0x33u8; 16];
    let _ = verify_faketls_client_hello(data, &secret);
    let _ = verify_obfuscated2_header(data, &secret);
    let _ = extract_tls_client_hello_sni(data);
});
