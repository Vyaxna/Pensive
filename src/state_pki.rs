use crate::config::{
    Argon2Config, AuthMode, CidrRule, DEFAULT_REALITY_DECOY, normalize_reality_decoy,
};
use crate::crypto::{
    PkiBundle, cert_sha256_from_pem, derive_reality_public_key, generate_pki_bundle,
    generate_reality_keypair, generate_reality_short_id, generate_uuid_v4,
    hash_password_argon2id_with, is_cert_expiring_within_days, random_hex,
    validate_reality_short_id,
};
use crate::crypto_vault::{VaultKey, protect_for_disk, unprotect_from_disk};
use crate::outbound_hops::UpstreamHopConfig;
use crate::state::{AuthorizedIpEntry, MAX_AUTHORIZED_IPS, PersistedSettings, VlessUser};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;
pub const PKI_RENEWAL_LEAD_DAYS: i64 = 30;
pub fn pki_needs_renewal(bundle: &PkiBundle, desired_hosts: &[String]) -> bool {
    if is_cert_expiring_within_days(&bundle.expires_at_iso, PKI_RENEWAL_LEAD_DAYS) {
        return true;
    }
    let wanted: Vec<String> = desired_hosts
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if bundle.covered_hosts.is_empty() {
        return false;
    }
    wanted.iter().any(|h| !bundle.covered_hosts.contains(h))
}
fn valid_generation_name(name: &str) -> bool {
    name.starts_with("gen_")
        && name.len() <= 96
        && name.bytes().all(|c| c == b'_' || c.is_ascii_alphanumeric())
}

fn storage_entry(path: &Path) -> Result<Option<std::fs::Metadata>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot inspect managed storage: {e}")),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("Refusing a linked storage entry".into());
        }
    }
    if meta.is_symlink() {
        return Err("Refusing a linked storage entry".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.is_file() && meta.nlink() != 1 {
            return Err("Refusing a multiply linked storage file".into());
        }
    }
    #[cfg(target_os = "linux")]
    if meta.is_dir() {
        use std::os::unix::fs::MetadataExt;
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|_| "Cannot verify storage ownership")?;
        let uid = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|id| id.parse::<u32>().ok())
            .ok_or("Missing effective user ID")?;
        if meta.uid() != uid || meta.mode() & 0o022 != 0 {
            return Err(
                "Data directory must be owned by the service user and private to writes".into(),
            );
        }
    }
    Ok(Some(meta))
}

fn check_storage_file(path: &Path) -> Result<(), String> {
    if storage_entry(path)?.is_some_and(|meta| !meta.is_file()) {
        return Err("Expected a regular storage file".into());
    }
    Ok(())
}

pub(crate) fn prepare_data_dir(dir: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|_| "Cannot create data directory")?;
    storage_entry(dir)?
        .filter(|m| m.is_dir())
        .ok_or("Invalid data directory")?;
    for name in [
        "parsa_state.json",
        "proxy_client_secret.txt",
        "initial_admin_password.txt",
        "pki_current_gen.txt",
    ] {
        check_storage_file(&dir.join(name))?;
    }
    Ok(())
}

pub(crate) fn prepare_existing_private_keys(
    data_dir: &Path,
    vault: Option<&VaultKey>,
) -> Result<(), String> {
    use crate::crypto_vault::is_encrypted_blob;
    use rustls_pki_types::{PrivateKeyDer, pem::PemObject};

    current_generation(data_dir)?;
    let mut dirs = vec![data_dir.to_owned()];
    let generations = data_dir.join("pki_generations");
    if let Some(meta) = storage_entry(&generations)? {
        if !meta.is_dir() {
            return Err("Invalid PKI generation directory".into());
        }
        let entries = std::fs::read_dir(&generations)
            .map_err(|e| format!("Cannot list saved PKI generations: {e}"))?;
        for entry in entries {
            let item = entry.map_err(|e| format!("Cannot inspect saved PKI generation: {e}"))?;
            if !item.file_name().to_str().is_some_and(valid_generation_name) {
                continue;
            }
            if !storage_entry(&item.path())?.is_some_and(|meta| meta.is_dir()) {
                return Err("Invalid PKI generation entry".into());
            }
            dirs.push(item.path());
        }
    }

    // Validate every managed copy before replacing any file. Only ciphertext is queued.
    let mut updates = Vec::new();
    for dir in dirs {
        for name in [
            "parsa_ca_cert.pem",
            "parsa_server_cert.pem",
            "parsa_cert_hosts.txt",
            "parsa_cert_expires.txt",
        ] {
            check_storage_file(&dir.join(name))?;
        }
        for (name, purpose) in [
            ("parsa_ca_key.pem", "parsa:ca_key"),
            ("parsa_server_key.pem", "parsa:server_key"),
        ] {
            let path = dir.join(name);
            let Some(meta) = storage_entry(&path)? else {
                continue;
            };
            if !meta.is_file() || meta.len() > 64 * 1024 {
                return Err(format!("Invalid managed key file: {name}"));
            }
            let raw = Zeroizing::new(
                std::fs::read(&path).map_err(|e| format!("Cannot read {name}: {e}"))?,
            );
            let protected = is_encrypted_blob(&raw);
            let Some(vault) = vault else {
                if protected {
                    return Err("Existing PKI material requires PARSA_MASTER_KEY".into());
                }
                continue;
            };
            let plain = if protected {
                vault.open(purpose, &raw)?
            } else {
                raw
            };
            let parsed = Zeroizing::new(
                PrivateKeyDer::from_pem_slice(&plain)
                    .map_err(|_| format!("Unrecognized managed key: {name}"))?,
            );
            if !matches!(
                PrivateKeyDer::try_from(parsed.secret_der()),
                Ok(PrivateKeyDer::Pkcs8(_))
            ) {
                return Err(format!("Invalid PKCS#8 key: {name}"));
            }
            if !protected {
                updates.push((path, vault.seal(purpose, &plain)?));
            }
        }
    }
    // Individual replacements are atomic. A restart can finish an interrupted migration.
    for (path, sealed) in updates {
        write_atomic_mode_0600(&path, &sealed)?;
    }
    Ok(())
}

fn current_generation(data_dir: &Path) -> Result<Option<String>, String> {
    let cur_gen_file = data_dir.join("pki_current_gen.txt");
    if let Some(meta) = storage_entry(&cur_gen_file)? {
        if !meta.is_file() || meta.len() > 128 {
            return Err("Invalid PKI generation pointer".into());
        }
        let gen_name = std::fs::read_to_string(&cur_gen_file)
            .map_err(|_| "Cannot read PKI generation pointer")?;
        let name = gen_name.trim();
        if !valid_generation_name(name) {
            return Err("Invalid PKI generation reference".into());
        }
        return Ok(Some(name.to_owned()));
    }
    Ok(None)
}

pub fn load_or_init_pki(
    data_dir: &Path,
    hosts: &[String],
    vault: Option<&VaultKey>,
) -> Result<PkiBundle, String> {
    if let Some(name) = current_generation(data_dir)? {
        let gen_dir = data_dir.join("pki_generations").join(name);
        if gen_dir.is_symlink() || data_dir.join("pki_generations").is_symlink() {
            return Err("Refusing symlinked PKI generation".into());
        }
        if let Some(bundle) = try_read_pki_dir(&gen_dir, vault)?
            && !pki_needs_renewal(&bundle, hosts)
        {
            return Ok(bundle);
        }
    }
    if let Some(bundle) = try_read_pki_dir(data_dir, vault)?
        && !pki_needs_renewal(&bundle, hosts)
    {
        return Ok(bundle);
    }
    stage_and_activate_new_pki(data_dir, hosts, vault)
}
pub fn stage_and_activate_new_pki(
    data_dir: &Path,
    hosts: &[String],
    vault: Option<&VaultKey>,
) -> Result<PkiBundle, String> {
    activate_validated_pki(data_dir, hosts, vault, false).map(|(bundle, _)| bundle)
}

pub(crate) fn activate_validated_pki(
    data_dir: &Path,
    hosts: &[String],
    vault: Option<&VaultKey>,
    strict: bool,
) -> Result<(PkiBundle, std::sync::Arc<rustls_reality::ServerConfig>), String> {
    let bundle = generate_pki_bundle(hosts)?;
    let config = crate::crypto::build_rustls_server_config(
        &bundle.server_cert_pem,
        &bundle.ca_cert_pem,
        &bundle.server_key_pem,
        strict,
    )?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let suffix = random_hex(4)?;
    let gen_name = format!("gen_{ts}_{suffix}");
    let gens_root = data_dir.join("pki_generations");
    let gen_dir = gens_root.join(&gen_name);
    let ca_key_bytes = Zeroizing::new(protect_for_disk(
        vault,
        "parsa:ca_key",
        bundle.ca_key_pem.as_bytes(),
    )?);
    let srv_key_bytes = Zeroizing::new(protect_for_disk(
        vault,
        "parsa:server_key",
        bundle.server_key_pem.as_bytes(),
    )?);
    let hosts_joined = bundle.covered_hosts.join("\n");
    let files: [(&str, &[u8]); 6] = [
        ("parsa_ca_cert.pem", bundle.ca_cert_pem.as_bytes()),
        ("parsa_ca_key.pem", &ca_key_bytes),
        ("parsa_server_cert.pem", bundle.server_cert_pem.as_bytes()),
        ("parsa_server_key.pem", &srv_key_bytes),
        ("parsa_cert_expires.txt", bundle.expires_at_iso.as_bytes()),
        ("parsa_cert_hosts.txt", hosts_joined.as_bytes()),
    ];

    let pointer = data_dir.join("pki_current_gen.txt");
    if storage_entry(&pointer)?.is_some_and(|m| !m.is_file())
        || storage_entry(&gens_root)?.is_some_and(|m| !m.is_dir())
    {
        return Err("Invalid PKI storage location".into());
    }
    let mut previous = Vec::new();
    for (name, _) in files {
        let path = data_dir.join(name);
        let old = match storage_entry(&path)? {
            None => None,
            Some(meta) if meta.is_file() && meta.len() <= 1024 * 1024 => Some(Zeroizing::new(
                std::fs::read(&path).map_err(|_| "Cannot read existing PKI file")?,
            )),
            _ => return Err("Invalid PKI compatibility file".into()),
        };
        previous.push((path, old));
    }
    std::fs::create_dir_all(&gens_root).map_err(|_| "Cannot create PKI storage")?;
    set_dir_mode_0700(&gens_root)?;
    std::fs::create_dir(&gen_dir).map_err(|_| "Cannot reserve PKI generation")?;
    set_dir_mode_0700(&gen_dir)?;
    let mut mirrored = 0;
    let result = (|| {
        for (name, content) in files {
            write_atomic_mode_0600(&gen_dir.join(name), content)?;
        }
        for (name, content) in files {
            write_atomic_mode_0600(&data_dir.join(name), content)?;
            mirrored += 1;
        }
        write_atomic_mode_0600(&pointer, gen_name.as_bytes())
    })();
    if let Err(error) = result {
        let mut restored = true;
        for (path, old) in previous[..mirrored].iter().rev() {
            restored &= match old {
                Some(bytes) => write_atomic_mode_0600(path, bytes).is_ok(),
                None => std::fs::remove_file(path).is_ok(),
            };
        }
        for (name, _) in files {
            let path = gen_dir.join(name);
            if path.exists() {
                restored &= std::fs::remove_file(path).is_ok();
            }
        }
        restored &= std::fs::remove_dir(&gen_dir).is_ok();
        if !restored {
            return Err("PKI rollback incomplete".into());
        }
        return Err(error);
    }
    Ok((bundle, config))
}
fn try_read_pki_dir(dir: &Path, vault: Option<&VaultKey>) -> Result<Option<PkiBundle>, String> {
    let Ok(ca_cert_pem) = std::fs::read_to_string(dir.join("parsa_ca_cert.pem")) else {
        return Ok(None);
    };
    let Ok(ca_key_raw) = std::fs::read(dir.join("parsa_ca_key.pem")).map(Zeroizing::new) else {
        return Ok(None);
    };
    let Ok(server_cert_pem) = std::fs::read_to_string(dir.join("parsa_server_cert.pem")) else {
        return Ok(None);
    };
    let Ok(srv_key_raw) = std::fs::read(dir.join("parsa_server_key.pem")).map(Zeroizing::new)
    else {
        return Ok(None);
    };

    let ca_key_plain = unprotect_from_disk(vault, "parsa:ca_key", &ca_key_raw)?;
    let ca_key_pem = Zeroizing::new(
        String::from_utf8(ca_key_plain.to_vec())
            .map_err(|_| "Decrypted CA key is not valid UTF-8".to_string())?,
    );
    let srv_key_plain = unprotect_from_disk(vault, "parsa:server_key", &srv_key_raw)?;
    let server_key_pem = Zeroizing::new(
        String::from_utf8(srv_key_plain.to_vec())
            .map_err(|_| "Decrypted server key is not valid UTF-8".to_string())?,
    );
    let Some(server_cert_sha256) = cert_sha256_from_pem(&server_cert_pem) else {
        return Ok(None);
    };
    let expires_at_iso = std::fs::read_to_string(dir.join("parsa_cert_expires.txt"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let covered_hosts = std::fs::read_to_string(dir.join("parsa_cert_hosts.txt"))
        .ok()
        .map(|s| {
            s.lines()
                .map(|l| l.trim().to_ascii_lowercase())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default();

    Ok(Some(PkiBundle {
        ca_cert_pem,
        ca_key_pem,
        server_cert_pem,
        server_key_pem,
        server_cert_sha256,
        expires_at_iso,
        covered_hosts,
    }))
}
pub fn save_proxy_secret_file(
    data_dir: &Path,
    secret: &str,
    vault: Option<&VaultKey>,
) -> Result<(), String> {
    let payload = Zeroizing::new(protect_for_disk(
        vault,
        "parsa:proxy_secret",
        secret.as_bytes(),
    )?);
    write_atomic_mode_0600(&data_dir.join("proxy_client_secret.txt"), &payload)
}
pub fn load_proxy_secret_file(
    data_dir: &Path,
    vault: Option<&VaultKey>,
) -> Result<Option<Zeroizing<String>>, String> {
    let path = data_dir.join("proxy_client_secret.txt");
    if !path
        .try_exists()
        .map_err(|e| format!("Cannot inspect proxy credentials: {e}"))?
    {
        return Ok(None);
    }
    let raw = std::fs::read(&path)
        .map(Zeroizing::new)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let plain = unprotect_from_disk(vault, "parsa:proxy_secret", &raw)?;
    let text = std::str::from_utf8(&plain)
        .map_err(|_| "Decrypted proxy secret is not valid UTF-8".to_string())?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Zeroizing::new(trimmed.to_string())))
    }
}
pub fn save_persisted_state(
    data_dir: &Path,
    s: &PersistedSettings,
    ip_bytes_snapshot: &HashMap<String, u64>,
    vault: Option<&VaultKey>,
) -> Result<(), String> {
    let ips_json: Vec<Value> = s
        .authorized_ips
        .iter()
        .map(|e| {
            let key = e.rule.canonical_string();
            let used = ip_bytes_snapshot
                .get(&key)
                .copied()
                .unwrap_or(e.initial_used_bytes);
            json!({
            "ip": key,
            "label": e.label,
            "used_bytes": used
            })
        })
        .collect();

    let users_json: Vec<Value> = s
        .vless_users
        .iter()
        .map(
            |u| json!({ "id": u.id, "label": u.label, "subscription_token": u.subscription_token }),
        )
        .collect();

    let mut proxies_json = serde_json::Map::new();
    for (id, p) in &s.proxies {
        proxies_json.insert(
            id.clone(),
            json!({
                "label": p.label,
                "scheme": p.scheme,
                "host": p.host,
                "port": p.port,
                "timeout": p.timeout_sec,
                "username": p.username,
                "password": p.password,
                "status": p.status,
                "latency_ms": p.latency_ms,
                "last_error": p.last_error,
            }),
        );
    }

    let doc = json!({
        "host": s.host,
        "port": s.port,
        "auth_mode": s.auth_mode.as_str(),
        "admin_username": s.admin_username,
        "admin_password_argon2": s.admin_password_argon2,
        "proxy_username": s.proxy_username,
        "proxy_password_argon2": s.proxy_password_argon2,
        "http_proxy_enabled": s.http_proxy_enabled,
        "socks_enabled": s.socks_enabled,
        "mtproto_enabled": s.mtproto_enabled,
        "mtproto_secret_hex": s.mtproto_secret_hex,
        "mtproto_cloak_domain": s.mtproto_cloak_domain,
        "mtproto_cloak_fallback": s.mtproto_cloak_fallback,
        "mtproto_secret_mode": s.mtproto_secret_mode,
        "trusttunnel_enabled": s.trusttunnel_enabled,
        "trusttunnel_sni": s.trusttunnel_sni,
        "trusttunnel_client_socks_port": s.trusttunnel_client_socks_port,
        "vless_enabled": s.vless_enabled,
        "vless_fingerprint": s.vless_fingerprint,
        "reality_private_key": s.reality_private_key.as_str(),
        "reality_public_key": s.reality_public_key,
        "reality_short_id": s.reality_short_id,
        "reality_decoy": s.reality_decoy,
        "vless_users": users_json,
        "outbound_proxy_id": s.outbound_proxy_id,
        "outbound_fallback_mode": s.outbound_fallback_mode,
        "authorized_ips": ips_json,
        "proxies": proxies_json,
    });

    let serialized = Zeroizing::new(
        serde_json::to_vec_pretty(&doc)
            .map_err(|e| format!("Failed to serialize state JSON: {e}"))?,
    );
    let on_disk = Zeroizing::new(protect_for_disk(vault, "parsa:state", &serialized)?);
    write_atomic_mode_0600(&data_dir.join("parsa_state.json"), &on_disk)
}
pub fn load_persisted_state(
    data_dir: &Path,
    default_port: u16,
    argon2_cfg: &Argon2Config,
    vault: Option<&VaultKey>,
) -> Result<Option<(PersistedSettings, Zeroizing<String>)>, String> {
    load_state_with_overrides(data_dir, default_port, argon2_cfg, vault, false, None)
}

pub(crate) fn load_state_with_overrides(
    data_dir: &Path,
    default_port: u16,
    argon2_cfg: &Argon2Config,
    vault: Option<&VaultKey>,
    admin_override: bool,
    proxy_override: Option<&str>,
) -> Result<Option<(PersistedSettings, Zeroizing<String>)>, String> {
    let path = data_dir.join("parsa_state.json");
    if !path
        .try_exists()
        .map_err(|e| format!("Cannot inspect saved state: {e}"))?
    {
        for name in ["proxy_client_secret.txt", "initial_admin_password.txt"] {
            if data_dir
                .join(name)
                .try_exists()
                .map_err(|e| format!("Cannot inspect {name}: {e}"))?
            {
                return Err("Saved state is missing but credential files remain. Restore the matching state or use a clean data directory.".into());
            }
        }
        return Ok(None);
    }

    let raw_bytes = std::fs::read(&path)
        .map(Zeroizing::new)
        .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    let plain_bytes = unprotect_from_disk(vault, "parsa:state", &raw_bytes)?;
    let v: Value = serde_json::from_slice(&plain_bytes)
        .map_err(|e| format!("Malformed JSON in {}: {e}", path.display()))?;

    // An override may replace a missing secret, but never bypass a vault check.
    let saved_secret = load_proxy_secret_file(data_dir, vault)?;
    let proxy_secret = match proxy_override {
        Some(replacement) => Zeroizing::new(replacement.to_owned()),
        None => saved_secret.ok_or(
            "Missing proxy credentials. Restore the secret file or provide a new proxy password.",
        )?,
    };
    let mut s = default_settings_with_hashes(default_port, String::new(), String::new())?;

    if let Some(h) = v.get("host").and_then(Value::as_str) {
        s.host = h.to_string();
    }
    if let Some(m) = v
        .get("auth_mode")
        .and_then(Value::as_str)
        .and_then(AuthMode::parse)
    {
        s.auth_mode = m;
    }
    if let Some(u) = v.get("admin_username").and_then(Value::as_str) {
        s.admin_username = u.to_string();
    }
    if let Some(phc) = v.get("admin_password_argon2").and_then(Value::as_str) {
        s.admin_password_argon2 = phc.to_string();
    }
    if let Some(u) = v.get("proxy_username").and_then(Value::as_str) {
        s.proxy_username = u.to_string();
    }
    if let Some(phc) = v.get("proxy_password_argon2").and_then(Value::as_str) {
        s.proxy_password_argon2 = phc.to_string();
    }
    if let Some(b) = v.get("http_proxy_enabled").and_then(Value::as_bool) {
        s.http_proxy_enabled = b;
    }
    if let Some(b) = v.get("socks_enabled").and_then(Value::as_bool) {
        s.socks_enabled = b;
    }
    if let Some(b) = v.get("mtproto_enabled").and_then(Value::as_bool) {
        s.mtproto_enabled = b;
    }
    if let Some(sec) = v.get("mtproto_secret_hex").and_then(Value::as_str) {
        s.mtproto_secret_hex = sec.to_string();
    }
    if let Some(dom) = v.get("mtproto_cloak_domain").and_then(Value::as_str) {
        s.mtproto_cloak_domain = dom.to_string();
    }
    if let Some(cf) = v.get("mtproto_cloak_fallback").and_then(Value::as_bool) {
        s.mtproto_cloak_fallback = cf;
    }
    if let Some(m) = v.get("mtproto_secret_mode").and_then(Value::as_str)
        && matches!(m, "ee" | "dd")
    {
        s.mtproto_secret_mode = m.to_string();
    }
    if let Some(b) = v.get("trusttunnel_enabled").and_then(Value::as_bool) {
        s.trusttunnel_enabled = b;
    }
    if let Some(sni) = v.get("trusttunnel_sni").and_then(Value::as_str) {
        s.trusttunnel_sni = sni.to_string();
    }
    if let Some(sp) = v
        .get("trusttunnel_client_socks_port")
        .and_then(Value::as_u64)
        && sp > 0
        && sp <= 65535
    {
        s.trusttunnel_client_socks_port = sp as u16;
    }
    if let Some(b) = v.get("vless_enabled").and_then(Value::as_bool) {
        s.vless_enabled = b;
    }
    if let Some(fp) = v.get("vless_fingerprint").and_then(Value::as_str) {
        s.vless_fingerprint = fp.to_string();
    }
    if let Some(pk) = v.get("reality_private_key").and_then(Value::as_str)
        && let Ok(pub_key) = derive_reality_public_key(pk)
    {
        s.reality_private_key = Zeroizing::new(pk.trim().to_string());
        s.reality_public_key = pub_key;
    }
    if let Some(sid) = v.get("reality_short_id").and_then(Value::as_str)
        && validate_reality_short_id(sid).is_ok()
    {
        s.reality_short_id = sid.trim().to_ascii_lowercase();
    }
    if let Some(decoy) = v.get("reality_decoy").and_then(Value::as_str)
        && let Ok(normalized) = normalize_reality_decoy(decoy)
    {
        s.reality_decoy = normalized;
    }
    if let Some(op) = v.get("outbound_proxy_id") {
        let id = op
            .as_str()
            .filter(|id| id.trim() == *id)
            .ok_or("Invalid saved routing selection")?;
        s.outbound_proxy_id = id.to_owned();
    }
    if let Some(fb) = v.get("outbound_fallback_mode") {
        let mode = fb
            .as_str()
            .filter(|mode| matches!(*mode, "strict" | "fallback_direct"))
            .ok_or("Invalid saved routing policy")?;
        s.outbound_fallback_mode = mode.to_owned();
    }
    if let Some(arr) = v.get("vless_users").and_then(Value::as_array) {
        if arr.len() > crate::state::MAX_VLESS_USERS {
            return Err("Saved configuration exceeds the 128 user limit".into());
        }
        let mut users = Vec::new();
        let legacy = v.get("subscription_token").and_then(Value::as_str);
        let mut token_counts = std::collections::HashMap::new();
        for token in arr
            .iter()
            .filter_map(|u| u.get("subscription_token").and_then(Value::as_str))
        {
            *token_counts.entry(token).or_insert(0usize) += 1;
        }
        for item in arr {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                let label = item
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("Client")
                    .to_string();
                let subscription_token =
                    match item.get("subscription_token").and_then(Value::as_str) {
                        Some(t)
                            if t.len() == 32
                                && t.bytes().all(|b| b.is_ascii_hexdigit())
                                && Some(t) != legacy
                                && token_counts.get(t) == Some(&1) =>
                        {
                            t.to_owned()
                        }
                        _ => random_hex(16)?,
                    };
                users.push(VlessUser {
                    subscription_token,
                    id: id.to_string(),
                    label,
                });
            }
        }
        if !users.is_empty() {
            s.vless_users = users;
        }
    }
    if s.vless_users.is_empty() {
        s.vless_users.push(VlessUser {
            id: generate_uuid_v4()?,
            label: "Primary Client".to_string(),
            subscription_token: random_hex(16)?,
        });
    }
    if let Some(rules) = v.get("authorized_ips") {
        let arr = rules.as_array().ok_or("Invalid stored address list")?;
        if arr.len() > MAX_AUTHORIZED_IPS {
            return Err("Saved address count exceeds the supported limit".into());
        }
        let mut ips = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(ip_str) = item.get("ip").and_then(Value::as_str)
                && let Ok(rule) = CidrRule::parse(ip_str)
            {
                let label = item
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("Authorized")
                    .to_string();
                let used_bytes = item.get("used_bytes").and_then(Value::as_u64).unwrap_or(0);
                ips.push(AuthorizedIpEntry {
                    rule,
                    label,
                    initial_used_bytes: used_bytes,
                });
            } else {
                return Err("Invalid stored address rule".into());
            }
        }
        s.authorized_ips = ips;
    }
    if let Some(map) = v.get("proxies").and_then(Value::as_object) {
        let mut proxies = HashMap::new();
        for (id, p) in map {
            let port = p.get("port").and_then(Value::as_u64).unwrap_or(1080);
            if port == 0 || port > 65535 {
                continue;
            }
            let str_or =
                |k: &str, d: &str| p.get(k).and_then(Value::as_str).unwrap_or(d).to_string();
            proxies.insert(
                id.clone(),
                UpstreamHopConfig {
                    id: id.clone(),
                    label: str_or("label", id).to_string(),
                    scheme: str_or("scheme", "socks5").to_string(),
                    host: str_or("host", "").to_string(),
                    port: port as u16,
                    timeout_sec: p.get("timeout").and_then(Value::as_u64).unwrap_or(6),
                    username: str_or("username", "").to_string(),
                    password: str_or("password", "").to_string(),
                    status: p
                        .get("status")
                        .and_then(Value::as_str)
                        .filter(|s| matches!(*s, "healthy" | "unhealthy"))
                        .unwrap_or("unknown")
                        .to_owned(),
                    latency_ms: p.get("latency_ms").and_then(Value::as_u64),
                    last_error: p
                        .get("last_error")
                        .and_then(Value::as_str)
                        .map(|_| "Upstream probe failed".to_owned()),
                },
            );
        }
        s.proxies = proxies;
    }

    if proxy_override.is_none() {
        if proxy_secret.as_str() == "Parsa" || proxy_secret.chars().count() < 8 {
            return Err(
                "Unsafe legacy proxy password. Set a new proxy password before restarting.".into(),
            );
        }
        if !crate::crypto::verify_password_argon2id_bounded(
            &proxy_secret,
            &s.proxy_password_argon2,
            argon2_cfg,
        )? {
            return Err("Proxy password and saved state disagree. Restore both files or provide a new proxy password.".into());
        }
    }
    if !admin_override
        && (s.admin_password_argon2.is_empty()
            || crate::crypto::verify_password_argon2id_bounded(
                "Parsa",
                &s.admin_password_argon2,
                argon2_cfg,
            )?)
    {
        return Err("Missing or legacy administrator password. Provide a new admin password before restarting.".into());
    }
    Ok(Some((s, proxy_secret)))
}
pub(crate) fn write_initial_credentials(target: &Path, data: &[u8]) -> Result<(), String> {
    let mut file = open_mode_0600(target)?;
    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(target);
        return Err(format!("Could not save initial credentials: {e}"));
    }
    Ok(())
}

pub fn write_atomic_mode_0600(target: &Path, data: &[u8]) -> Result<(), String> {
    check_storage_file(target)?;
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".tmp_{}_{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state"),
        random_hex(4)?
    );
    let tmp_path = parent.join(tmp_name);
    let mut file = open_mode_0600(&tmp_path)?;
    let written = file.write_all(data).and_then(|_| file.sync_all());
    drop(file);
    written
        .and_then(|_| std::fs::rename(&tmp_path, target))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            format!("Could not commit {}: {e}", target.display())
        })
}
fn open_mode_0600(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| format!("Failed to open {}: {e}", path.display()))
}
fn set_dir_mode_0700(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "Cannot secure certificate storage")?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
pub fn default_settings(
    port: u16,
    admin_pw: &str,
    proxy_pw: &str,
    argon2_cfg: &Argon2Config,
) -> Result<PersistedSettings, String> {
    let admin_password_argon2 = hash_password_argon2id_with(admin_pw, argon2_cfg)?;
    let proxy_password_argon2 = hash_password_argon2id_with(proxy_pw, argon2_cfg)?;
    default_settings_with_hashes(port, admin_password_argon2, proxy_password_argon2)
}
fn default_settings_with_hashes(
    port: u16,
    admin_password_argon2: String,
    proxy_password_argon2: String,
) -> Result<PersistedSettings, String> {
    let uuid = generate_uuid_v4()?;
    let reality_kp = generate_reality_keypair()?;
    let reality_short_id = generate_reality_short_id()?;
    Ok(PersistedSettings {
        host: String::new(),
        port,
        auth_mode: AuthMode::CredentialsOnly,
        admin_username: "Parsa".to_string(),
        admin_password_argon2,
        proxy_username: "Parsa".to_string(),
        proxy_password_argon2,
        http_proxy_enabled: true,
        socks_enabled: true,
        mtproto_enabled: true,
        mtproto_secret_hex: random_hex(16)?,
        mtproto_cloak_domain: "www.speedtest.net".to_string(),
        mtproto_cloak_fallback: true,
        mtproto_secret_mode: "ee".to_string(),
        trusttunnel_enabled: true,
        trusttunnel_sni: "www.cloudflare.com".to_string(),
        trusttunnel_client_socks_port: 1080,
        vless_enabled: true,
        vless_fingerprint: "chrome".to_string(),
        reality_private_key: reality_kp.private_key_b64,
        reality_public_key: reality_kp.public_key_b64,
        reality_short_id,
        reality_decoy: DEFAULT_REALITY_DECOY.to_string(),
        sub_xhttp_one: true,
        sub_xhttp_up: true,
        sub_xhttp_packet: true,
        vless_users: vec![VlessUser {
            id: uuid,
            label: "Primary Client".to_string(),
            subscription_token: random_hex(16)?,
        }],
        outbound_proxy_id: String::new(),
        outbound_fallback_mode: "strict".to_string(),
        authorized_ips: Vec::new(),
        proxies: HashMap::new(),
    })
}
