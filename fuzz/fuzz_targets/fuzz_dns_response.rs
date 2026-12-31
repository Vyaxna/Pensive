#![no_main]
use libfuzzer_sys::fuzz_target;
use parsa::dns::{OutboundPolicy, parse_dns_response_ips_checked};

fuzz_target!(|data: &[u8]| {
    let _ = parse_dns_response_ips_checked(data, None, OutboundPolicy::StrictPublicOnly);
});
