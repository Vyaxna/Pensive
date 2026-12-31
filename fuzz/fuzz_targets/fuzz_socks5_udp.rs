#![no_main]
use libfuzzer_sys::fuzz_target;
use parsa::socks5::parse_socks5_udp_packet;

fuzz_target!(|data: &[u8]| {
    let _ = parse_socks5_udp_packet(data);
});
