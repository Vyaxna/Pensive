use crate::config::Argon2Config;
use crate::craftls;
use crate::craftls::SupportedCipherSuite;
use crate::craftls::crypto::CryptoProvider;
use crate::reality_provider::{build_reality_crypto_provider, new_ring_ticketer};
use crate::tls_io::build_craft_client_config;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    Ia5String, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;
pub fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| "CSPRNG fill failed".to_string())
}
pub fn random_hex(byte_len: usize) -> Result<String, String> {
    let mut buf = Zeroizing::new(vec![0u8; byte_len]);
    fill_random(&mut buf)?;
    Ok(hex::encode(buf.as_slice()))
}
#[derive(Clone)]
pub struct RealityKeypair {
    pub private_key_b64: Zeroizing<String>,
    pub public_key_b64: String,
}
pub fn generate_reality_keypair() -> Result<RealityKeypair, String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    fill_random(raw.as_mut())?;
    Ok(reality_keypair_from_private_bytes(*raw))
}
pub fn reality_keypair_from_private_bytes(raw_private: [u8; 32]) -> RealityKeypair {
    let secret = X25519StaticSecret::from(raw_private);
    let public = X25519PublicKey::from(&secret);
    let clamped = Zeroizing::new(secret.to_bytes());
    let private_key_b64 =
        Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(clamped.as_ref()));
    let public_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.as_bytes());
    RealityKeypair {
        private_key_b64,
        public_key_b64,
    }
}
pub fn decode_reality_private_key(encoded: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|e| format!("Invalid REALITY private key encoding: {e}"))?,
    );
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "REALITY private key must decode to exactly 32 bytes".to_string())?;
    Ok(Zeroizing::new(arr))
}
pub fn derive_reality_public_key(private_b64: &str) -> Result<String, String> {
    let raw = decode_reality_private_key(private_b64)?;
    let secret = X25519StaticSecret::from(*raw);
    let public = X25519PublicKey::from(&secret);
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.as_bytes()))
}
pub fn generate_reality_short_id() -> Result<String, String> {
    random_hex(8)
}
pub fn validate_reality_short_id(raw: &str) -> Result<[u8; 8], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 16 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "REALITY short_id must be exactly 16 hexadecimal characters (8 bytes)".to_string(),
        );
    }
    let decoded = hex::decode(trimmed).map_err(|e| format!("Invalid REALITY short_id hex: {e}"))?;
    decoded
        .try_into()
        .map_err(|_| "REALITY short_id must decode to exactly 8 bytes".to_string())
}
pub fn generate_uuid_v4() -> Result<String, String> {
    let mut b = [0u8; 16];
    fill_random(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}
pub fn sha1_rfc6455_only(data: &[u8]) -> [u8; 20] {
    let d = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut out = [0u8; 20];
    out.copy_from_slice(d.as_ref());
    out
}
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}
struct HkdfOutputLen(usize);
impl KeyType for HkdfOutputLen {
    fn len(&self) -> usize {
        self.0
    }
}
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), String> {
    if out.is_empty() {
        return Ok(());
    }
    let hkdf_salt = Salt::new(HKDF_SHA256, salt);
    let prk = hkdf_salt.extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, HkdfOutputLen(out.len()))
        .map_err(|_| "HKDF-SHA256 output length exceeded RFC 5869 maximum".to_string())?;
    okm.fill(out)
        .map_err(|_| "HKDF-SHA256 expansion fill failed".to_string())
}
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
pub fn verify_x25519_and_hkdf_self_test() -> Result<(), String> {
    let rng = SystemRandom::new();
    let alice_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| "X25519 Alice keygen failed".to_string())?;
    let alice_pub = alice_priv
        .compute_public_key()
        .map_err(|_| "X25519 Alice pubkey failed".to_string())?;

    let bob_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| "X25519 Bob keygen failed".to_string())?;
    let bob_pub = bob_priv
        .compute_public_key()
        .map_err(|_| "X25519 Bob pubkey failed".to_string())?;

    let bob_peer = UnparsedPublicKey::new(&X25519, bob_pub.as_ref());
    let alice_peer = UnparsedPublicKey::new(&X25519, alice_pub.as_ref());

    let alice_derived = agreement::agree_ephemeral(alice_priv, &bob_peer, |shared| {
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf_sha256(
            b"parsa-selftest-salt",
            shared,
            b"parsa-x25519",
            out.as_mut(),
        )
        .map(|()| out)
    })
    .map_err(|_| "X25519 Alice agreement failed".to_string())??;

    let bob_derived = agreement::agree_ephemeral(bob_priv, &alice_peer, |shared| {
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf_sha256(
            b"parsa-selftest-salt",
            shared,
            b"parsa-x25519",
            out.as_mut(),
        )
        .map(|()| out)
    })
    .map_err(|_| "X25519 Bob agreement failed".to_string())??;

    if !constant_time_eq(alice_derived.as_ref(), bob_derived.as_ref()) {
        return Err("X25519/HKDF-SHA256 derived secrets did not match".to_string());
    }
    Ok(())
}
pub fn build_tls_crypto_provider(strict_256bit: bool) -> CryptoProvider {
    let mut provider = craftls::crypto::ring::default_provider();
    provider.cipher_suites = build_tls_cipher_suites(strict_256bit);
    provider
}
pub fn build_tls_cipher_suites(strict_256bit: bool) -> Vec<SupportedCipherSuite> {
    use craftls::crypto::ring::cipher_suite;
    let mut suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    if !strict_256bit {
        suites.push(cipher_suite::TLS13_AES_128_GCM_SHA256);
        suites.push(cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        suites.push(cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
    }
    suites
}
static CACHED_CLIENT_TLS_DEFAULT: OnceLock<Result<Arc<craftls::ClientConfig>, String>> =
    OnceLock::new();
static CACHED_CLIENT_TLS_STRICT: OnceLock<Result<Arc<craftls::ClientConfig>, String>> =
    OnceLock::new();
pub fn build_tls_client_config(strict_256bit: bool) -> Result<Arc<craftls::ClientConfig>, String> {
    let mut root_store = craftls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = build_tls_crypto_provider(strict_256bit);
    let mut cfg = build_craft_client_config(provider, root_store, Vec::new(), strict_256bit)?;
    cfg.resumption = craftls::client::Resumption::in_memory_sessions(512);
    Ok(Arc::new(cfg))
}
pub fn cached_tls_client_config(strict_256bit: bool) -> Result<Arc<craftls::ClientConfig>, String> {
    let cell = if strict_256bit {
        &CACHED_CLIENT_TLS_STRICT
    } else {
        &CACHED_CLIENT_TLS_DEFAULT
    };
    cell.get_or_init(|| build_tls_client_config(strict_256bit))
        .clone()
}
pub fn hash_password_argon2id_with(password: &str, cfg: &Argon2Config) -> Result<String, String> {
    cfg.validate()?;
    let mut salt_bytes = [0u8; 16];
    fill_random(&mut salt_bytes)?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| format!("Salt error: {e}"))?;
    let params = Params::new(cfg.memory_kib, cfg.time_cost, cfg.parallelism, Some(32))
        .map_err(|e| format!("Argon2 params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Argon2 hash error: {e}"))
}
pub fn verify_password_argon2id_bounded(
    password: &str,
    phc_str: &str,
    max_cfg: &Argon2Config,
) -> Result<bool, String> {
    let parsed =
        PasswordHash::new(phc_str).map_err(|e| format!("Malformed Argon2 PHC string: {e}"))?;
    if parsed.algorithm.as_str() != "argon2id" {
        return Err(format!("Unsupported PHC algorithm: {}", parsed.algorithm));
    }
    let m_cost = parsed
        .params
        .get("m")
        .and_then(|v| v.decimal().ok())
        .unwrap_or(0);
    let t_cost = parsed
        .params
        .get("t")
        .and_then(|v| v.decimal().ok())
        .unwrap_or(0);
    let p_cost = parsed
        .params
        .get("p")
        .and_then(|v| v.decimal().ok())
        .unwrap_or(0);

    let max_m = max_cfg.memory_kib.max(65_536);
    if !(4096..=max_m).contains(&m_cost)
        || !(1..=10).contains(&t_cost)
        || !(1..=4).contains(&p_cost)
    {
        return Err(format!(
            "Stored Argon2id PHC parameters out of safe bounds (m={m_cost}, t={t_cost}, p={p_cost})"
        ));
    }

    let params = Params::new(m_cost, t_cost, p_cost, None)
        .map_err(|e| format!("Argon2 params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
}
#[derive(Debug, Clone)]
pub struct PkiBundle {
    pub ca_cert_pem: String,
    pub ca_key_pem: Zeroizing<String>,
    pub server_cert_pem: String,
    pub server_key_pem: Zeroizing<String>,
    pub server_cert_sha256: String,
    pub expires_at_iso: String,
    pub covered_hosts: Vec<String>,
}
fn civil_from_days(days_since_epoch: i64) -> (i32, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u8, d as u8)
}
pub fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}
pub fn is_cert_expiring_within_days(expires_at_iso: &str, within_days: i64) -> bool {
    let date_part = expires_at_iso.trim().split('T').next().unwrap_or("");
    let mut parts = date_part.split('-');
    let (Some(y_s), Some(m_s), Some(d_s)) = (parts.next(), parts.next(), parts.next()) else {
        return true;
    };
    let (Ok(y), Ok(m), Ok(d)) = (y_s.parse::<i32>(), m_s.parse::<u8>(), d_s.parse::<u8>()) else {
        return true;
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return true;
    }
    let exp_days = days_from_civil(y, m, d);
    let now_days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| (dur.as_secs() / 86_400) as i64)
        .unwrap_or(0);
    exp_days <= now_days + within_days
}
pub fn format_cert_sha256_colon(der: &[u8]) -> String {
    let sha = sha256(der);
    sha.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
pub fn cert_sha256_from_pem(cert_pem: &str) -> Option<String> {
    let mut reader = BufReader::new(cert_pem.as_bytes());
    let der = parse_first_pem_section(&mut reader, "CERTIFICATE")?;
    Some(format_cert_sha256_colon(&der))
}
pub fn generate_pki_bundle(hosts: &[String]) -> Result<PkiBundle, String> {
    let now_days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as i64)
        .unwrap_or(20_400);
    let (nb_y, nb_m, nb_d) = civil_from_days(now_days.saturating_sub(1));
    let (ca_y, ca_m, ca_d) = civil_from_days(now_days + 3650);
    let (srv_y, srv_m, srv_d) = civil_from_days(now_days + 365);

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = rcgen::date_time_ymd(nb_y, nb_m, nb_d);
    ca_params.not_after = rcgen::date_time_ymd(ca_y, ca_m, ca_d);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Parsa Root CA");
    ca_dn.push(DnType::OrganizationName, "Parsa Engineering");
    ca_params.distinguished_name = ca_dn;
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = KeyPair::generate().map_err(|e| format!("CA keygen failed: {e}"))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| format!("CA self-sign failed: {e}"))?;

    let mut srv_params = CertificateParams::default();
    srv_params.use_authority_key_identifier_extension = true;
    srv_params.not_before = rcgen::date_time_ymd(nb_y, nb_m, nb_d);
    srv_params.not_after = rcgen::date_time_ymd(srv_y, srv_m, srv_d);
    let mut srv_dn = DistinguishedName::new();
    let primary_cn = hosts
        .first()
        .cloned()
        .unwrap_or_else(|| "parsa.local".to_string());
    srv_dn.push(DnType::CommonName, &primary_cn);
    srv_params.distinguished_name = srv_dn;
    srv_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    for h in hosts {
        let trimmed = h.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            srv_params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(ia5) = Ia5String::try_from(trimmed.to_string()) {
            srv_params.subject_alt_names.push(SanType::DnsName(ia5));
        }
    }
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::from([127, 0, 0, 1])));
    if let Ok(localhost_san) = Ia5String::try_from("localhost".to_string()) {
        srv_params
            .subject_alt_names
            .push(SanType::DnsName(localhost_san));
    }

    let srv_key = KeyPair::generate().map_err(|e| format!("Server keygen failed: {e}"))?;
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .map_err(|e| format!("Server cert sign failed: {e}"))?;

    let server_cert_sha256 = format_cert_sha256_colon(srv_cert.der());
    let expires_at_iso = format!("{srv_y:04}-{srv_m:02}-{srv_d:02}T00:00:00Z");
    let covered_hosts: Vec<String> = hosts
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    Ok(PkiBundle {
        ca_cert_pem: ca_cert.pem(),
        ca_key_pem: Zeroizing::new(ca_key.serialize_pem()),
        server_cert_pem: srv_cert.pem(),
        server_key_pem: Zeroizing::new(srv_key.serialize_pem()),
        server_cert_sha256,
        expires_at_iso,
        covered_hosts,
    })
}
pub fn build_rustls_server_config(
    server_cert_pem: &str,
    ca_cert_pem: &str,
    server_key_pem: &str,
    strict_256bit: bool,
) -> Result<Arc<rustls_reality::ServerConfig>, String> {
    let mut cert_chain: Vec<CertificateDer<'static>> = Vec::new();
    for pem_block in [server_cert_pem, ca_cert_pem] {
        let mut reader = BufReader::new(pem_block.as_bytes());
        if let Some(der) = parse_first_pem_section(&mut reader, "CERTIFICATE") {
            cert_chain.push(CertificateDer::from(der));
        }
    }
    if cert_chain.is_empty() {
        return Err("No valid TLS certificate found in PEM".to_string());
    }
    let mut key_reader = BufReader::new(server_key_pem.as_bytes());
    let key_der = parse_first_pem_section(&mut key_reader, "PRIVATE KEY")
        .ok_or_else(|| "No valid PKCS#8 private key found in PEM".to_string())?;
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let provider = build_reality_crypto_provider(strict_256bit);
    let mut cfg = rustls_reality::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls_reality::version::TLS13])
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, priv_key)
        .map_err(|e| format!("TLS cert/key binding error: {e}"))?;

    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.session_storage = rustls_reality::server::ServerSessionMemoryCache::new(1024);
    cfg.send_tls13_tickets = 2;
    if let Ok(ticketer) = new_ring_ticketer() {
        cfg.ticketer = ticketer;
    }
    Ok(Arc::new(cfg))
}
pub fn parse_first_pem_section(reader: &mut dyn std::io::BufRead, marker: &str) -> Option<Vec<u8>> {
    let mut in_section = false;
    let mut b64 = String::new();
    let mut line = String::new();
    while reader.read_line(&mut line).ok()? > 0 {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") && t.contains(marker) {
            in_section = true;
        } else if t.starts_with("-----END ") && t.contains(marker) {
            break;
        } else if in_section {
            b64.push_str(t);
        }
        line.clear();
    }
    if b64.is_empty() {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}
