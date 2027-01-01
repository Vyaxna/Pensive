use parsa::config::{AppConfig, Argon2Config, AuthMode, LogFormat};
use parsa::crypto::is_cert_expiring_within_days;
use parsa::dns::DnsResolutionMode;
use parsa::panel_api::dispatch_api_post_or_delete;
use parsa::panel_payloads::{
    build_init_payload, build_vless_xray_client_json, build_xray_tun_profile_json,
    resolve_display_host,
};
use parsa::state::AppState;
use parsa::state_hot::MtprotoSecretMode;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

fn temp_audit_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "parsa_audit_{}_{}_{}",
        tag,
        std::process::id(),
        parsa::crypto::random_hex(4).unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_cfg(dir: &Path) -> AppConfig {
    AppConfig {
        port: 25662,
        data_dir: dir.to_path_buf(),
        auth_mode_override: None,
        allow_open_access: false,
        allow_private_targets: false,
        tls_strict_256bit: true,
        admin_username_override: Some("admin".to_string()),
        admin_password_override: Some(Zeroizing::new("AuditAdmin123!".to_string())),
        proxy_username_override: Some("proxy".to_string()),
        proxy_password_override: Some(Zeroizing::new("AuditProxy123!".to_string())),
        password_file_used: false,
        panel_https_host: None,
        panel_proxy: None,
        public_host_override: None,
        cookie_secure: true,
        master_key: None,
        admin_totp_secret: None,
        dns_mode: DnsResolutionMode::DotOnly,
        log_format: LogFormat::Json,
        low_resource: false,
        download_kib_per_sec: 0,
        worker_threads: 2,
        argon2: Argon2Config {
            memory_kib: 4096,
            time_cost: 1,
            parallelism: 1,
            auth_concurrency: 2,
        },
    }
}

#[test]
fn incomplete_startup_arguments_are_rejected() {
    for flag in ["--port", "--auth-mode", "--password-file", "--data-dir"] {
        for tail in [vec![], vec![""], vec!["--healthcheck"]] {
            let args = ["parsa", flag]
                .into_iter()
                .chain(tail)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert!(AppConfig::from_args_and_env(&args).is_err(), "{flag}");
        }
    }
    for bad in ["--port=80", "--por", "--data-dir="] {
        assert!(AppConfig::from_args_and_env(&["parsa".into(), bad.into()]).is_err());
    }
}

#[test]
fn test_dotenv_loading_precedence_and_strict_validation() {
    let dir = temp_audit_dir("dotenv");
    let env_path = dir.join(".env");
    std::fs::write(
        &env_path,
        "SERVER_PORT=28000\n\
         PARSA_DNS_MODE=dot_only\n\
         PARSA_LOG_FORMAT=json\n\
         PARSA_LOW_RESOURCE=false\n\
         TOKIO_WORKER_THREADS=4\n\
         PARSA_TLS_STRICT_256BIT=true\n\
         PARSA_COOKIE_SECURE=false\n\
         PARSA_AUTH_MODE=dual\n\
         PUBLIC_DOMAIN=node.example.com\n",
    )
    .unwrap();

    let args = vec![
        "parsa".to_string(),
        "--data-dir".to_string(),
        dir.to_string_lossy().into_owned(),
        "--port".to_string(),
        "29000".to_string(),
    ];
    let cfg = AppConfig::from_args_and_env(&args).unwrap();
    assert_eq!(cfg.port, 29000);
    assert_eq!(cfg.dns_mode, DnsResolutionMode::DotOnly);
    assert_eq!(cfg.log_format, LogFormat::Json);
    assert_eq!(cfg.worker_threads, 4);
    assert!(cfg.tls_strict_256bit);
    assert!(!cfg.cookie_secure);
    assert_eq!(cfg.auth_mode_override, Some(AuthMode::Dual));
    assert_eq!(
        cfg.public_host_override.as_deref(),
        Some("node.example.com")
    );

    let bad_cases = [
        "PARSA_DNS_MODE=bogus\n",
        "PARSA_LOG_FORMAT=xml\n",
        "PARSA_AUTH_MODE=invalid_mode\n",
        "PARSA_TLS_STRICT_256BIT=maybe\n",
        "TOKIO_WORKER_THREADS=0\n",
        "PARSA_LOW_RESOURCE=maybe\n",
        "PARSA_DOWNLOAD_KIB_PER_SEC=63\n",
        "PARSA_DOWNLOAD_KIB_PER_SEC=1048577\n",
        "SERVER_PORT=notaport\n",
        "PUBLIC_DOMAIN=bad host/path\n",
        "PARSA_PANEL_HTTPS_HOST=http://example.org\n",
        "PARSA_PANEL_HTTPS_HOST=127.0.0.1\n",
        "PARSA_PANEL_HTTPS_HOST=panel.example.org\nPARSA_COOKIE_SECURE=false\n",
        "PARSA_PANEL_HTTPS_HOST=panel.example.org\nPUBLIC_DOMAIN=panel.example.org\nPARSA_PANEL_PROXY_IP=192.0.2.10\n",
    ];
    for content in bad_cases {
        let bad_dir = temp_audit_dir("badenv");
        std::fs::write(bad_dir.join(".env"), content).unwrap();
        let bad_args = vec![
            "parsa".to_string(),
            "--data-dir".to_string(),
            bad_dir.to_string_lossy().into_owned(),
        ];
        assert!(
            AppConfig::from_args_and_env(&bad_args).is_err(),
            "Expected strict config rejection for: {content}"
        );
        let _ = std::fs::remove_dir_all(bad_dir);
    }

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_runtime_wiring_san_sync_pki_renewal_mtproto_mode_and_maintenance() {
    let dir = temp_audit_dir("runtime");
    let state = Arc::new(AppState::initialize(make_cfg(&dir)).await.unwrap());

    assert_eq!(state.log_format, LogFormat::Json);
    assert_eq!(state.worker_threads, 2);
    assert_eq!(
        state.hot_config().mtproto_secret_mode,
        MtprotoSecretMode::FakeTls
    );

    let init_str = build_init_payload(&state, "127.0.0.1".parse::<IpAddr>().unwrap(), None);
    let init_v: serde_json::Value = serde_json::from_str(&init_str).unwrap();
    assert_eq!(init_v["dns_mode"], "dot_only");
    assert_eq!(init_v["log_format"], "json");
    assert_eq!(init_v["worker_threads"], 2);
    assert_eq!(init_v["auth_mode_pinned"], false);
    assert_eq!(init_v["host_pinned"], false);

    let initial_sha = state.pki.read().server_cert_sha256.clone();
    let peer: IpAddr = "127.0.0.1".parse().unwrap();

    let (st_host, _) = dispatch_api_post_or_delete(
        "POST",
        "/api/settings",
        br#"{"host":"edge.example.com","auth_mode":"credentials_only"}"#,
        peer,
        &state,
    )
    .await;
    assert_eq!(st_host, "200 OK");
    assert_ne!(
        state.pki.read().server_cert_sha256,
        initial_sha,
        "Updating public host must automatically regenerate TLS certificate with new SAN"
    );
    assert!(
        state
            .pki
            .read()
            .covered_hosts
            .iter()
            .any(|h| h == "edge.example.com")
    );

    let (st_bad_mtp, _) = dispatch_api_post_or_delete(
        "POST",
        "/api/mtproto/config",
        br#"{"secret_mode":"invalid"}"#,
        peer,
        &state,
    )
    .await;
    assert_eq!(st_bad_mtp, "400 Bad Request");

    let (st_dd, _) = dispatch_api_post_or_delete(
        "POST",
        "/api/mtproto/config",
        br#"{"secret_mode":"dd"}"#,
        peer,
        &state,
    )
    .await;
    assert_eq!(st_dd, "200 OK");
    assert_eq!(
        state.hot_config().mtproto_secret_mode,
        MtprotoSecretMode::Obfuscated2
    );
    assert!(state.hot_config().mtproto_cloak_domain.is_none());

    let (st_bad_tt, _) = dispatch_api_post_or_delete(
        "POST",
        "/api/trusttunnel/config",
        br#"{"client_socks_port":0}"#,
        peer,
        &state,
    )
    .await;
    assert_eq!(st_bad_tt, "400 Bad Request");

    let (st_bad_vl, _) = dispatch_api_post_or_delete(
        "POST",
        "/api/vless/config",
        br#"{"fingerprint":"unknown_fp"}"#,
        peer,
        &state,
    )
    .await;
    assert_eq!(st_bad_vl, "400 Bad Request");

    assert!(is_cert_expiring_within_days("2020-01-01T00:00:00Z", 30));
    assert!(!is_cert_expiring_within_days("2099-01-01T00:00:00Z", 30));
    let before_renew_sha = state.pki.read().server_cert_sha256.clone();
    state.pki.write().expires_at_iso = "2020-01-01T00:00:00Z".to_string();
    let guard = state.track_connection("127.0.0.1:44444".parse().unwrap(), "SOCKS5", None);
    guard.record_bytes(4096);
    drop(guard);
    state.periodic_maintenance();
    assert_ne!(
        state.pki.read().server_cert_sha256,
        before_renew_sha,
        "periodic_maintenance must automatically renew expired PKI"
    );

    drop(state);
    let mut reload_cfg = make_cfg(&dir);
    reload_cfg.admin_password_override = None;
    reload_cfg.proxy_password_override = None;
    let reloaded = AppState::initialize(reload_cfg).await.unwrap();
    assert_eq!(reloaded.auth_mode(), AuthMode::CredentialsOnly);
    assert_eq!(reloaded.settings.read().host, "edge.example.com");
    assert_eq!(
        reloaded.hot_config().mtproto_secret_mode,
        MtprotoSecretMode::Obfuscated2
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_independent_random_credentials_and_private_server_ip_ignored() {
    let dir = temp_audit_dir("defaults");
    std::fs::write(dir.join(".env"), "SERVER_IP=10.66.66.35\n").unwrap();
    let args = vec![
        "parsa".to_string(),
        "--data-dir".to_string(),
        dir.to_string_lossy().into_owned(),
    ];
    let mut cfg = AppConfig::from_args_and_env(&args).unwrap();
    assert!(cfg.public_host_override.is_none());
    cfg.argon2 = Argon2Config {
        memory_kib: 4096,
        time_cost: 1,
        parallelism: 1,
        auth_concurrency: 2,
    };

    let state = AppState::initialize(cfg).await.unwrap();
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(state.admin_username(), "Parsa");
    assert_eq!(state.settings.read().proxy_username, "Parsa");
    let proxy = state.proxy_client_secret.read().clone();
    let message = std::fs::read_to_string(dir.join("initial_admin_password.txt")).unwrap();
    let admin = message
        .lines()
        .find_map(|s| s.strip_prefix("Admin Password: "))
        .unwrap();
    assert!(proxy.len() >= 32 && admin.len() >= 32 && admin != proxy.as_str());
    assert!(
        state
            .verify_admin_credentials_async(peer, "Parsa", admin)
            .await
            .unwrap()
    );
    assert!(
        state
            .verify_proxy_credentials_async(peer, "Parsa", &proxy)
            .await
            .unwrap()
    );
    assert!(
        !state
            .verify_admin_credentials_async(peer, "Parsa", "Parsa")
            .await
            .unwrap()
    );
    assert!(
        !state
            .verify_proxy_credentials_async(peer, "Parsa", "Parsa")
            .await
            .unwrap()
    );
    assert_eq!(state.auth_mode(), AuthMode::CredentialsOnly);
    assert_eq!(
        resolve_display_host(&state, Some("de1.example.com:12843")),
        "de1.example.com"
    );
    *state.detected_public_ip.write() = Some("203.0.113.77".to_string());
    assert_eq!(
        resolve_display_host(&state, Some("parsa.example.org")),
        "203.0.113.77"
    );
    assert_eq!(
        resolve_display_host(&state, Some("8.8.8.8:12843")),
        "8.8.8.8"
    );
    assert_eq!(resolve_display_host(&state, None), "203.0.113.77");
    let sub = parsa::panel_payloads::build_subscription_json(&state, Some("parsa.example.org"));
    let sub_url = sub["subscription_url"].as_str().unwrap();
    assert!(sub_url.starts_with("https://203.0.113.77:"));
    let pbk = state.settings.read().reality_public_key.clone();
    let sid = state.settings.read().reality_short_id.clone();
    let entries = sub["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    for entry in entries {
        let uri = entry["uri"].as_str().unwrap();
        assert!(uri.starts_with("vless://"));
        assert!(uri.contains("security=reality"));
        assert!(uri.contains(&format!("pbk={pbk}")));
        assert!(uri.contains(&format!("sid={sid}")));
        assert!(uri.contains("sni=www.microsoft.com"));
        assert!(uri.contains("path=%2Fxhttp-pensive"));
        assert!(uri.contains("spx=%2F"));
    }

    let client_json: serde_json::Value =
        serde_json::from_str(&build_vless_xray_client_json(&state, None)).unwrap();
    let client_ss = &client_json["outbounds"][0]["streamSettings"];
    assert_eq!(client_ss["security"], "reality");
    assert_eq!(client_ss["xhttpSettings"]["path"], "/xhttp-pensive");
    assert_eq!(client_ss["realitySettings"]["publicKey"], pbk);
    assert_eq!(client_ss["realitySettings"]["shortId"], sid);
    assert_eq!(
        client_ss["realitySettings"]["serverName"],
        "www.microsoft.com"
    );
    assert_eq!(client_ss["realitySettings"]["spiderX"], "/");

    let tun_json: serde_json::Value =
        serde_json::from_str(&build_xray_tun_profile_json(&state, None)).unwrap();
    let tun_ss = &tun_json["outbounds"][0]["streamSettings"];
    assert_eq!(tun_ss["security"], "reality");
    assert_eq!(tun_ss["xhttpSettings"]["path"], "/xhttp-pensive");
    assert_eq!(tun_ss["realitySettings"]["publicKey"], pbk);
    assert_eq!(tun_ss["realitySettings"]["shortId"], sid);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn credentials_persist_and_missing_state_is_not_silently_reset() {
    let dir = temp_audit_dir("startup_integrity");
    let mut cfg = make_cfg(&dir);
    cfg.admin_password_override = None;
    cfg.proxy_password_override = None;
    let first = AppState::initialize(cfg.clone()).await.unwrap();
    let txt = std::fs::read_to_string(dir.join("initial_admin_password.txt")).unwrap();
    let password = txt
        .lines()
        .find_map(|s| s.strip_prefix("Admin Password: "))
        .unwrap();
    let second = AppState::initialize(cfg.clone()).await.unwrap();
    assert_eq!(
        first.proxy_client_secret.read().as_str(),
        second.proxy_client_secret.read().as_str()
    );
    assert!(
        second
            .verify_admin_credentials_async(
                "127.0.0.1".parse().unwrap(),
                &second.admin_username(),
                password
            )
            .await
            .unwrap()
    );
    std::fs::remove_file(dir.join("proxy_client_secret.txt")).unwrap();
    assert!(AppState::initialize(cfg.clone()).await.is_err());
    assert!(!dir.join("proxy_client_secret.txt").exists());
    cfg.proxy_password_override = Some(Zeroizing::new("NewProxyCredential!".into()));
    let updated = AppState::initialize(cfg).await.unwrap();
    assert!(updated.proxy_client_secret.read().as_str() == "NewProxyCredential!");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn failed_admin_save_is_not_published() {
    let dir = temp_audit_dir("save_error");
    let mut cfg = make_cfg(&dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    cfg.admin_password_override = None;
    let state = Arc::new(AppState::initialize(cfg).await.unwrap());
    let (sid, _) = state.sessions.create_session("admin").unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let target = dir.join("parsa_state.json");
    std::fs::rename(&target, dir.join("previous-state.json")).unwrap();
    std::fs::create_dir(&target).unwrap();
    let user = state.admin_username();
    let (status, _) = parsa::panel_api::dispatch_api_post_or_delete(
        "POST",
        "/api/change-password",
        br#"{"new_password":"ReplacementSecret!","current_password":"AuditAdmin123!"}"#,
        peer,
        &state,
    )
    .await;
    assert!(status.starts_with("500"));
    assert!(
        state
            .verify_admin_credentials_async(peer, &user, "AuditAdmin123!")
            .await
            .unwrap()
    );
    assert!(state.sessions.validate_session(&sid).is_some());
    assert!(!std::fs::read_dir(&dir).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".tmp_")
    }));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn incomplete_startup_does_not_replace_credentials() {
    let dir = temp_audit_dir("missing_state");
    let cfg = make_cfg(&dir);
    for name in ["proxy_client_secret.txt", "initial_admin_password.txt"] {
        let path = dir.join(name);
        std::fs::write(&path, "preserve me").unwrap();
        assert!(AppState::initialize(cfg.clone()).await.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "preserve me");
        assert!(!dir.join("parsa_state.json").exists());
        std::fs::remove_file(path).unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn proxy_save_failure_restores_previous_secret_and_settings() {
    let dir = temp_audit_dir("rollback");
    let mut cfg = make_cfg(&dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    cfg.proxy_password_override = None;
    let state = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
    let secret_path = dir.join("proxy_client_secret.txt");
    let previous = std::fs::read(&secret_path).unwrap();
    let hash = state.settings.read().proxy_password_argon2.clone();
    let path = dir.join("parsa_state.json");
    let backup = dir.join("previous-state.json");
    std::fs::rename(&path, &backup).unwrap();
    std::fs::create_dir(&path).unwrap();
    let (status, _) = parsa::panel_api::dispatch_api_post_or_delete(
        "POST",
        "/api/proxy-credentials",
        br#"{"proxy_password":"ReplacementSecret!"}"#,
        "127.0.0.1".parse().unwrap(),
        &state,
    )
    .await;
    assert!(status.starts_with("500"));
    assert!(std::fs::read(&secret_path).unwrap() == previous);
    assert!(state.proxy_client_secret.read().as_bytes() == previous);
    assert!(state.settings.read().proxy_password_argon2 == hash);
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&backup, &path).unwrap();
    let loaded = parsa::state_pki::load_persisted_state(&dir, cfg.port, &cfg.argon2, None)
        .unwrap()
        .unwrap();
    assert!(loaded.1.as_bytes() == previous);
    std::fs::write(&secret_path, "NonmatchingCredential!").unwrap();
    assert!(AppState::initialize(cfg).await.is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn debug_messages_omit_passwords_hashes_and_session_tokens() {
    let dir = temp_audit_dir("redaction");
    let cfg = make_cfg(&dir);
    let config_output = format!("{cfg:?}");
    assert!(!config_output.contains("AuditAdmin123!"));
    assert!(!config_output.contains("AuditProxy123!"));
    let state = AppState::initialize(cfg).await.unwrap();
    let (sid, csrf) = state.sessions.create_session("admin").unwrap();
    let session = state.sessions.validate_session(&sid).unwrap();
    let output = format!("{session:?} {:?}", state.settings.read());
    assert!(!output.contains(&csrf));
    assert!(!output.contains(&sid));
    assert!(!output.contains("argon2id"));
    assert!(!output.contains(&state.settings.read().vless_users[0].subscription_token));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn password_rotation_preserves_updated_access_across_a_restart() {
    let dir = temp_audit_dir("restart_rotation");
    let mut cfg = make_cfg(&dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    cfg.admin_password_override = None;
    cfg.proxy_password_override = None;
    let state = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
    let peer = "127.0.0.1".parse().unwrap();
    for (endpoint, payload) in [
        (
            "/api/change-password",
            r#"{"current_password":"AuditAdmin123!","new_password":"NewAdminCredential!"}"#,
        ),
        (
            "/api/proxy-credentials",
            r#"{"proxy_password":"NewProxyCredential!"}"#,
        ),
    ] {
        let (status, _) = parsa::panel_api::dispatch_api_post_or_delete(
            "POST",
            endpoint,
            payload.as_bytes(),
            peer,
            &state,
        )
        .await;
        assert!(status.starts_with("200"));
    }
    drop(state);
    let loaded = AppState::initialize(cfg).await.unwrap();
    assert!(
        !loaded
            .verify_admin_credentials_async(peer, "admin", "AuditAdmin123!")
            .await
            .unwrap()
    );
    assert!(
        loaded
            .verify_admin_credentials_async(peer, "admin", "NewAdminCredential!")
            .await
            .unwrap()
    );
    assert!(loaded.proxy_client_secret.read().as_str() == "NewProxyCredential!");
    std::fs::remove_dir_all(dir).unwrap();
}

struct StorageFixture(PathBuf);

impl StorageFixture {
    fn new() -> Self {
        Self(temp_audit_dir("storage"))
    }

    fn key_files(&self) -> Vec<(PathBuf, &'static str)> {
        let mut dirs = vec![self.0.clone()];
        for entry in std::fs::read_dir(self.0.join("pki_generations")).unwrap() {
            dirs.push(entry.unwrap().path());
        }
        let mut keys = Vec::new();
        for dir in dirs {
            keys.push((dir.join("parsa_ca_key.pem"), "parsa:ca_key"));
            keys.push((dir.join("parsa_server_key.pem"), "parsa:server_key"));
        }
        keys
    }
}

impl Drop for StorageFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn vault_upgrade_protects_existing_keys_without_replacing_certificates() {
    use parsa::crypto_vault::{VaultKey, is_encrypted_blob};
    use parsa::state_pki::stage_and_activate_new_pki;
    use std::fs::read;
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let mut cfg = make_cfg(dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    stage_and_activate_new_pki(dir, &["parsa.local".into()], None).unwrap();
    let old: Vec<_> = fixture
        .key_files()
        .into_iter()
        .map(|(path, label)| (read(&path).unwrap(), path, label))
        .collect();
    assert_eq!(old.len(), 6);
    let public = read(dir.join("parsa_server_cert.pem")).unwrap();
    let pointer = read(dir.join("pki_current_gen.txt")).unwrap();
    let password = "local-vault-upgrade-fixture";
    cfg.master_key = Some(Zeroizing::new(password.into()));
    cfg.admin_password_override = None;
    cfg.proxy_password_override = None;
    let state = AppState::initialize(cfg.clone()).await.unwrap();
    assert!(state.vault_encryption_enabled());
    drop(state);
    let vault = VaultKey::derive_from_passphrase(password).unwrap();
    let mut saved = Vec::new();
    for (original, path, purpose) in &old {
        let encrypted = read(path).unwrap();
        assert!(
            is_encrypted_blob(&encrypted),
            "private key still in plaintext"
        );
        assert!(vault.open(purpose, &encrypted).unwrap().as_slice() == original.as_slice());
        saved.push((path, encrypted));
    }
    assert!(is_encrypted_blob(
        &read(dir.join("parsa_state.json")).unwrap()
    ));
    assert!(is_encrypted_blob(
        &read(dir.join("proxy_client_secret.txt")).unwrap()
    ));
    AppState::initialize(cfg).await.unwrap();
    for (path, expected) in saved {
        assert!(
            read(path).unwrap() == expected,
            "already protected key was rewritten"
        );
    }
    assert!(read(dir.join("parsa_server_cert.pem")).unwrap() == public);
    assert!(read(dir.join("pki_current_gen.txt")).unwrap() == pointer);
}

#[tokio::test]
async fn vault_upgrade_rejects_unrecognized_key_material_before_changing_state() {
    use std::fs::{read, write};
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let mut cfg = make_cfg(dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    let keys = fixture.key_files();
    let path = &keys.last().unwrap().0;
    write(path, b"unrecognized fixture data").unwrap();
    let before: Vec<_> = keys.iter().map(|(p, _)| read(p).unwrap()).collect();
    let old_state = read(dir.join("parsa_state.json")).unwrap();
    let old_secret = read(dir.join("proxy_client_secret.txt")).unwrap();
    cfg.master_key = Some(Zeroizing::new("migration-error-fixture".into()));
    assert!(AppState::initialize(cfg).await.is_err());
    assert!(read(dir.join("parsa_state.json")).unwrap() == old_state);
    assert!(read(dir.join("proxy_client_secret.txt")).unwrap() == old_secret);
    for ((path, _), original) in keys.iter().zip(before) {
        assert!(read(path).unwrap() == original);
    }
}

#[tokio::test]
async fn vault_upgrade_checks_existing_encrypted_keys_before_any_write() {
    use parsa::crypto_vault::VaultKey;
    use std::fs::{read, write};
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let mut cfg = make_cfg(dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    let old_state = read(dir.join("parsa_state.json")).unwrap();
    let old_secret = read(dir.join("proxy_client_secret.txt")).unwrap();
    let other = VaultKey::derive_from_passphrase("unrelated-fixture-key").unwrap();
    let path = dir.join("parsa_ca_key.pem");
    let protected = other.seal("parsa:ca_key", &read(&path).unwrap()).unwrap();
    write(&path, &protected).unwrap();
    cfg.master_key = Some(Zeroizing::new("migration-error-fixture".into()));
    assert!(AppState::initialize(cfg).await.is_err());
    assert!(read(&path).unwrap() == protected);
    assert!(read(dir.join("parsa_state.json")).unwrap() == old_state);
    assert!(read(dir.join("proxy_client_secret.txt")).unwrap() == old_secret);
}

#[tokio::test]
async fn vault_upgrade_resumes_mixed_storage_and_ignores_unmanaged_files() {
    use parsa::crypto_vault::VaultKey;
    use std::fs::{create_dir, read, write};
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let mut cfg = make_cfg(dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    let keys = fixture.key_files();
    let password = "interrupted-upgrade-fixture";
    let vault = VaultKey::derive_from_passphrase(password).unwrap();
    let (path, label) = &keys[0];
    let protected = vault.seal(label, &read(path).unwrap()).unwrap();
    write(path, &protected).unwrap();
    let ignored = dir.join("pki_generations").join("unmanaged");
    create_dir(&ignored).unwrap();
    let marker = ignored.join("parsa_ca_key.pem");
    write(&marker, b"unrelated").unwrap();
    cfg.master_key = Some(Zeroizing::new(password.into()));
    AppState::initialize(cfg).await.unwrap();
    assert!(read(path).unwrap() == protected);
    assert_eq!(read(marker).unwrap(), b"unrelated");
    for (path, label) in keys {
        assert!(vault.open(label, &read(path).unwrap()).is_ok());
    }
}

async fn post_settings(state: &Arc<AppState>, body: &[u8]) -> (&'static str, String) {
    dispatch_api_post_or_delete(
        "POST",
        "/api/settings",
        body,
        "127.0.0.1".parse().unwrap(),
        state,
    )
    .await
}

#[tokio::test]
async fn settings_commit_rejects_late_validation_errors_without_partial_edits() {
    let fixture = StorageFixture::new();
    let state = Arc::new(AppState::initialize(make_cfg(&fixture.0)).await.unwrap());
    let path = fixture.0.join("parsa_state.json");
    let original = std::fs::read(&path).unwrap();
    let old_host = state.settings.read().host.clone();
    let (status, _) = post_settings(
        &state,
        br#"{"auth_mode":"dual","host":"test.example","outbound_fallback_mode":"invalid"}"#,
    )
    .await;
    assert_eq!(status, "400 Bad Request");
    assert_eq!(state.settings.read().auth_mode, AuthMode::CredentialsOnly);
    assert_eq!(state.settings.read().host, old_host);
    assert_eq!(state.auth_mode(), AuthMode::CredentialsOnly);
    assert!(std::fs::read(&path).unwrap() == original);
    state.persist().unwrap();
    drop(state);
    let restored = AppState::initialize(make_cfg(&fixture.0)).await.unwrap();
    assert_eq!(restored.auth_mode(), AuthMode::CredentialsOnly);
    assert_eq!(restored.settings.read().host, old_host);
}

#[tokio::test]
async fn settings_commit_rejects_malformed_and_unsupported_edits() {
    let fixture = StorageFixture::new();
    let state = Arc::new(AppState::initialize(make_cfg(&fixture.0)).await.unwrap());
    let path = fixture.0.join("parsa_state.json");
    let original = std::fs::read(&path).unwrap();
    for body in [
        r#"{"auth_mode":"dual","host":10}"#,
        r#"{"auth_mode":null}"#,
        r#"{"unsupported":true}"#,
        r#"{"host":"","tcp_public_host":"test.example"}"#,
        r#"{"confirm_open_access":true}"#,
        r#"{}"#,
        "[]",
        "null",
    ] {
        let (status, _) = post_settings(&state, body.as_bytes()).await;
        assert_eq!(status, "400 Bad Request", "{body}");
    }
    let (status, _) = post_settings(
        &state,
        br#"{"auth_mode":"none","confirm_open_access":true}"#,
    )
    .await;
    assert_eq!(status, "403 Forbidden");
    assert_eq!(state.settings.read().auth_mode, AuthMode::CredentialsOnly);
    assert_eq!(state.auth_mode(), AuthMode::CredentialsOnly);
    assert!(std::fs::read(path).unwrap() == original);
}

#[tokio::test]
async fn settings_commit_does_not_publish_or_expose_paths_on_write_error() {
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let state = Arc::new(AppState::initialize(make_cfg(dir)).await.unwrap());
    let path = dir.join("parsa_state.json");
    let previous = dir.join("previous-state.json");
    let original = std::fs::read(&path).unwrap();
    std::fs::rename(&path, &previous).unwrap();
    std::fs::create_dir(&path).unwrap();
    let (status, body) = post_settings(&state, br#"{"auth_mode":"dual"}"#).await;
    assert_eq!(status, "500 Internal Server Error");
    assert_eq!(state.auth_mode(), AuthMode::CredentialsOnly);
    assert_eq!(state.settings.read().auth_mode, AuthMode::CredentialsOnly);
    assert!(!body.contains("parsa_state.json"));
    assert!(!body.contains(dir.file_name().unwrap().to_str().unwrap()));
    assert!(std::fs::read(previous).unwrap() == original);
    assert!(!std::fs::read_dir(dir).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".tmp_")
    }));
}

#[tokio::test]
async fn settings_commit_keeps_a_successful_change_after_restart() {
    let fixture = StorageFixture::new();
    let cfg = make_cfg(&fixture.0);
    let state = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
    let (status, _) = post_settings(&state, br#"{"auth_mode":"dual"}"#).await;
    assert_eq!(status, "200 OK");
    assert_eq!(state.auth_mode(), AuthMode::Dual);
    assert_eq!(state.settings.read().auth_mode, AuthMode::Dual);
    drop(state);
    let restored = AppState::initialize(cfg).await.unwrap();
    assert_eq!(restored.auth_mode(), AuthMode::Dual);
}

#[tokio::test]
async fn vault_interruption_refuses_unkeyed_restart_before_rewriting_settings() {
    use parsa::crypto_vault::VaultKey;
    use std::fs::{read, write};
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let cfg = make_cfg(dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    let vault = VaultKey::derive_from_passphrase("interrupted-keys-fixture").unwrap();
    let key = dir.join("parsa_ca_key.pem");
    let protected = vault.seal("parsa:ca_key", &read(&key).unwrap()).unwrap();
    write(&key, &protected).unwrap();
    let state = dir.join("parsa_state.json");
    let original = read(&state).unwrap();
    assert!(AppState::initialize(cfg).await.is_err());
    assert!(read(state).unwrap() == original);
    assert!(read(key).unwrap() == protected);
}

#[tokio::test]
async fn vault_interruption_preserves_encrypted_secret_despite_password_override() {
    use parsa::crypto_vault::VaultKey;
    use std::fs::{read, write};
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let mut cfg = make_cfg(dir);
    AppState::initialize(cfg.clone()).await.unwrap();
    let vault = VaultKey::derive_from_passphrase("interrupted-secret-fixture").unwrap();
    let key = dir.join("proxy_client_secret.txt");
    let protected = vault
        .seal("parsa:proxy_secret", &read(&key).unwrap())
        .unwrap();
    write(&key, &protected).unwrap();
    let state = dir.join("parsa_state.json");
    let original = read(&state).unwrap();
    cfg.proxy_password_override = Some(Zeroizing::new("FakeReplacement123!".into()));
    for master in [None, Some(Zeroizing::new("wrong-master-fixture".into()))] {
        cfg.master_key = master;
        assert!(AppState::initialize(cfg.clone()).await.is_err());
        assert!(read(&state).unwrap() == original);
        assert!(read(&key).unwrap() == protected);
    }
    cfg.master_key = Some(Zeroizing::new("interrupted-secret-fixture".into()));
    let updated = AppState::initialize(cfg).await.unwrap();
    assert!(updated.proxy_client_secret.read().as_str() == "FakeReplacement123!");
    let stored = read(&key).unwrap();
    assert!(
        vault
            .open("parsa:proxy_secret", &stored)
            .unwrap()
            .as_slice()
            == b"FakeReplacement123!"
    );
}

#[tokio::test]
async fn subscription_migration_retires_legacy_and_ambiguous_tokens() {
    use parsa::panel_api_proto::handle_vless_users;
    let fixture = StorageFixture::new();
    let cfg = make_cfg(&fixture.0);
    let path = fixture.0.join("parsa_state.json");
    let state = AppState::initialize(cfg.clone()).await.unwrap();
    for _ in 0..4 {
        assert_eq!(
            handle_vless_users(&serde_json::json!({"action":"add"}), &state).0,
            "200 OK"
        );
    }
    let old = state.settings.read().vless_users.clone();
    drop(state);
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    doc["subscription_token"] = old[0].subscription_token.clone().into();
    let users = doc["vless_users"].as_array_mut().unwrap();
    users[1]["subscription_token"] = users[2]["subscription_token"].clone();
    users[3]
        .as_object_mut()
        .unwrap()
        .remove("subscription_token");
    std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    let state = AppState::initialize(cfg.clone()).await.unwrap();
    let updated = state.settings.read().vless_users.clone();
    assert_eq!(updated.len(), 5);
    for (i, u) in updated.iter().enumerate() {
        assert!(u.id == old[i].id);
        assert!(
            u.subscription_token.len() == 32
                && u.subscription_token.bytes().all(|c| c.is_ascii_hexdigit())
        );
        assert!(
            updated
                .iter()
                .enumerate()
                .all(|(j, v)| j == i || v.subscription_token != u.subscription_token)
        );
        if i < 4 {
            assert!(
                old.iter()
                    .all(|v| v.subscription_token != u.subscription_token)
            );
        } else {
            assert!(old[i].subscription_token == u.subscription_token);
        }
    }
    drop(state);
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(saved.get("subscription_token").is_none());
    let restored = AppState::initialize(cfg).await.unwrap();
    let settings = restored.settings.read();
    assert_eq!(settings.vless_users.len(), updated.len());
    assert!(
        settings
            .vless_users
            .iter()
            .zip(&updated)
            .all(|(u, v)| u.id == v.id && u.subscription_token == v.subscription_token)
    );
}

#[tokio::test]
async fn subscription_storage_failure_does_not_change_live_access() {
    use parsa::panel_api_proto::{handle_subscription_rotate, handle_vless_users};
    let fixture = StorageFixture::new();
    let state = AppState::initialize(make_cfg(&fixture.0)).await.unwrap();
    let before = state.settings.read().vless_users[0].clone();
    let path = fixture.0.join("parsa_state.json");
    std::fs::rename(&path, fixture.0.join("previous-state.json")).unwrap();
    std::fs::create_dir(&path).unwrap();
    for result in [
        handle_subscription_rotate(&state),
        handle_vless_users(
            &serde_json::json!({"action":"regenerate_uuid","id":before.id}),
            &state,
        ),
        handle_vless_users(&serde_json::json!({"action":"add"}), &state),
    ] {
        assert_eq!(result.0, "500 Internal Server Error");
        assert!(!result.1.contains("parsa_state.json"));
    }
    let s = state.settings.read();
    assert_eq!(s.vless_users.len(), 1);
    assert!(
        s.vless_users[0].id == before.id
            && s.vless_users[0].subscription_token == before.subscription_token
    );
}

#[tokio::test]
async fn service_toggle_storage_error_keeps_running_and_persisted_state() {
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let state = Arc::new(AppState::initialize(make_cfg(dir)).await.unwrap());
    let path = dir.join("parsa_state.json");
    let previous = dir.join("saved.json");
    let original = std::fs::read(&path).unwrap();
    let initial = state.hot_config().socks_enabled;
    std::fs::rename(&path, &previous).unwrap();
    std::fs::create_dir(&path).unwrap();
    let toggle = || {
        dispatch_api_post_or_delete(
            "POST",
            "/api/socks/service",
            b"{}",
            "127.0.0.1".parse().unwrap(),
            &state,
        )
    };
    let (status, body) = toggle().await;
    assert_eq!(status, "500 Internal Server Error");
    assert!(!body.contains("parsa_state.json"));
    assert_eq!(state.settings.read().socks_enabled, initial);
    assert_eq!(state.hot_config().socks_enabled, initial);
    assert!(std::fs::read(&previous).unwrap() == original);
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&previous, &path).unwrap();
    assert_eq!(toggle().await.0, "200 OK");
    assert_eq!(state.hot_config().socks_enabled, !initial);
    drop(state);
    let restored = AppState::initialize(make_cfg(dir)).await.unwrap();
    assert_eq!(restored.hot_config().socks_enabled, !initial);
}

#[tokio::test(flavor = "current_thread")]
async fn busy_storage_keeps_runtime_responsive_and_drains_after_caller_cancels() {
    use std::time::Duration;
    let fixture = StorageFixture::new();
    let state = Arc::new(AppState::initialize(make_cfg(&fixture.0)).await.unwrap());
    let reader = state.clone();
    let (ready, locked) = std::sync::mpsc::channel();
    let (release, latch) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let _read = reader.settings.read();
        ready.send(()).unwrap();
        latch.recv_timeout(Duration::from_secs(5))
    });
    locked.recv_timeout(Duration::from_secs(2)).unwrap();
    let writer = state.clone();
    let task =
        tokio::spawn(async move { post_settings(&writer, br#"{"auth_mode":"dual"}"#).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while state.wait_for_drain(Duration::ZERO).await == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(state.auth_mode(), AuthMode::CredentialsOnly);
    let response = post_settings(&state, br#"{"auth_mode":"credentials_only"}"#).await;
    assert_eq!(response.0, "503 Service Unavailable");
    release.send(()).unwrap();
    thread.join().unwrap().unwrap();
    assert_eq!(state.wait_for_drain(Duration::from_secs(3)).await, 0);
    assert_eq!(state.auth_mode(), AuthMode::Dual);
    assert_eq!(
        post_settings(&state, br#"{"auth_mode":"credentials_only"}"#)
            .await
            .0,
        "200 OK"
    );
    assert_eq!(state.auth_mode(), AuthMode::CredentialsOnly);
}

#[tokio::test]
async fn hot_account_cache_isolated_revoked_and_restored_without_stale_entries() {
    use parsa::panel_api_proto::handle_vless_users;
    use parsa::vless::uuid_str_to_bytes;
    use serde_json::json;
    let left = StorageFixture::new();
    let right = StorageFixture::new();
    let cfg = make_cfg(&left.0);
    let state = AppState::initialize(cfg.clone()).await.unwrap();
    let isolated = AppState::initialize(make_cfg(&right.0)).await.unwrap();
    let user = |state: &AppState| {
        let id = state.settings.read().vless_users.last().unwrap().id.clone();
        let bytes = uuid_str_to_bytes(&id).unwrap();
        (id, bytes)
    };
    let add = json!({"action":"add","label":"test-scope"});
    assert_eq!(handle_vless_users(&add, &state).0, "200 OK");
    let (id, old) = user(&state);
    let current = state.hot_config();
    assert_eq!(current.lookup_vless_user(&old), Some("test-scope"));
    assert!(isolated.hot_config().lookup_vless_user(&old).is_none());
    state
        .total_bytes
        .fetch_add(50, std::sync::atomic::Ordering::Relaxed);
    state.periodic_maintenance();
    assert!(Arc::ptr_eq(&current, &state.hot_config()));
    let rotate = json!({"action":"regenerate_uuid","id":id});
    assert_eq!(handle_vless_users(&rotate, &state).0, "200 OK");
    let (new_id, new) = user(&state);
    assert!(state.hot_config().lookup_vless_user(&old).is_none());
    assert_eq!(
        state.hot_config().lookup_vless_user(&new),
        Some("test-scope")
    );
    let remove = json!({"action":"remove","id":new_id});
    assert_eq!(handle_vless_users(&remove, &state).0, "200 OK");
    assert!(state.hot_config().lookup_vless_user(&new).is_none());
    drop(state);
    let restored = AppState::initialize(cfg).await.unwrap();
    assert!(restored.hot_config().lookup_vless_user(&old).is_none());
    assert!(restored.hot_config().lookup_vless_user(&new).is_none());
}

#[tokio::test]
async fn oversized_account_file_is_rejected_without_truncating_it() {
    use parsa::state::MAX_VLESS_USERS;
    let fixture = StorageFixture::new();
    let cfg = make_cfg(&fixture.0);
    AppState::initialize(cfg.clone()).await.unwrap();
    let path = fixture.0.join("parsa_state.json");
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let one = doc["vless_users"][0].clone();
    doc["vless_users"] = serde_json::Value::Array(vec![one; MAX_VLESS_USERS + 1]);
    let raw = serde_json::to_vec(&doc).unwrap();
    std::fs::write(&path, &raw).unwrap();
    let err = AppState::initialize(cfg).await.err().unwrap();
    assert!(err.contains("128 user limit"));
    assert!(std::fs::read(path).unwrap() == raw);
}

#[tokio::test]
async fn rejected_panel_writes_preserve_live_state_and_restart() {
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let state = Arc::new(AppState::initialize(make_cfg(dir)).await.unwrap());
    let path = dir.join("parsa_state.json");
    let previous = dir.join("saved.json");
    let call = |method, route, body: &'static [u8]| {
        dispatch_api_post_or_delete(method, route, body, "127.0.0.1".parse().unwrap(), &state)
    };
    let add = br#"{"ip":"192.0.2.17","label":"original"}"#;
    assert_eq!(call("POST", "/api/ips", add).await.0, "200 OK");
    let key = state
        .settings
        .read()
        .authorized_ips
        .last()
        .unwrap()
        .rule
        .canonical_string();
    let counter = state.ip_traffic.get(&key).unwrap().value().clone();
    counter.store(82, std::sync::atomic::Ordering::Relaxed);
    state.persist().unwrap();
    let initial = state.settings.read().trusttunnel_client_socks_port;
    let new_port = if initial == 4578 { 4579 } else { 4578 };
    let update: &[u8] = if new_port == 4578 {
        br#"{"client_socks_port":4578}"#
    } else {
        br#"{"client_socks_port":4579}"#
    };
    let n = state.settings.read().proxies.len();
    let original = std::fs::read(&path).unwrap();
    std::fs::rename(&path, &previous).unwrap();
    std::fs::create_dir(&path).unwrap();
    let cases: [(&str, &str, &[u8]); 6] = [
        (
            "POST",
            "/api/ips",
            br#"{"ip":"192.0.2.17","label":"changed"}"#,
        ),
        ("POST", "/api/ips", br#"{"ip":"192.0.2.18"}"#),
        ("POST", "/api/ips/remove", br#"{"ip":"192.0.2.17"}"#),
        (
            "POST",
            "/api/proxies",
            br#"{"host":"example.org","port":443,"activate":true}"#,
        ),
        ("POST", "/api/traffic/reset", b"{}"),
        ("POST", "/api/trusttunnel/config", update),
    ];
    for (method, route, body) in cases {
        let response = call(method, route, body).await;
        assert_eq!(response.0, "500 Internal Server Error", "{route}");
        assert!(!response.1.contains("parsa_state.json"));
        let s = state.settings.read();
        assert_eq!(s.authorized_ips.last().unwrap().label, "original");
        assert_eq!(s.proxies.len(), n);
        assert_eq!(s.trusttunnel_client_socks_port, initial);
        assert_eq!(state.used_bytes_for_rule(&key), 82);
        assert!(std::fs::read(&previous).unwrap() == original);
    }
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&previous, &path).unwrap();
    assert_eq!(call("POST", "/api/traffic/reset", b"{}").await.0, "200 OK");
    assert_eq!(state.used_bytes_for_rule(&key), 0);
    assert_eq!(
        call("POST", "/api/trusttunnel/config", update).await.0,
        "200 OK"
    );
    drop(state);
    let restored = AppState::initialize(make_cfg(dir)).await.unwrap();
    assert_eq!(
        restored.settings.read().trusttunnel_client_socks_port,
        new_port
    );
    assert_eq!(restored.used_bytes_for_rule(&key), 0);
    assert_eq!(
        restored
            .settings
            .read()
            .authorized_ips
            .last()
            .unwrap()
            .label,
        "original"
    );
}

#[tokio::test]
async fn invalid_startup_does_not_create_directory() {
    let fixture = StorageFixture::new();
    let dir = fixture.0.join("unused");
    let mut cfg = make_cfg(&dir);
    cfg.admin_password_override = Some(zeroize::Zeroizing::new("x".into()));
    assert!(AppState::initialize(cfg).await.is_err());
    assert!(!dir.exists());
}

#[tokio::test]
async fn failed_certificate_change_leaves_previous_generation_active() {
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let state = Arc::new(AppState::initialize(make_cfg(dir)).await.unwrap());
    let original = state.pki.read().server_cert_sha256.clone();
    let pointer = dir.join("pki_current_gen.txt");
    let saved = std::fs::read(&pointer).unwrap();
    let file = dir.join("parsa_cert_hosts.txt");
    let backup = dir.join("previous-hosts");
    std::fs::rename(&file, &backup).unwrap();
    std::fs::create_dir(&file).unwrap();
    let rotate = || {
        dispatch_api_post_or_delete(
            "POST",
            "/api/pki/regenerate",
            b"{}",
            "127.0.0.1".parse().unwrap(),
            &state,
        )
    };
    let (status, body) = rotate().await;
    assert_eq!(status, "500 Internal Server Error");
    assert!(!body.contains("parsa_cert_hosts"));
    assert_eq!(state.pki.read().server_cert_sha256, original);
    assert_eq!(std::fs::read(&pointer).unwrap(), saved);
    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&backup, &file).unwrap();
    assert_eq!(rotate().await.0, "200 OK");
    let current = state.pki.read().server_cert_sha256.clone();
    assert_ne!(original, current);
    drop(state);
    let restored = AppState::initialize(make_cfg(dir)).await.unwrap();
    assert_eq!(restored.pki.read().server_cert_sha256, current);
}

#[tokio::test]
async fn startup_pins_apply_again_after_a_panel_commit() {
    let fixture = StorageFixture::new();
    let cfg = || {
        let mut cfg = make_cfg(&fixture.0);
        cfg.auth_mode_override = Some(AuthMode::CredentialsOnly);
        cfg.public_host_override = Some("pinned.example".into());
        cfg
    };
    let state = Arc::new(AppState::initialize(cfg()).await.unwrap());
    assert!(state.host_pinned && state.auth_mode_pinned);
    assert_eq!(
        post_settings(
            &state,
            br#"{"host":"temporary.example","auth_mode":"dual"}"#
        )
        .await
        .0,
        "200 OK"
    );
    assert_eq!(state.settings.read().host, "temporary.example");
    drop(state);
    let restored = AppState::initialize(cfg()).await.unwrap();
    assert_eq!(restored.settings.read().host, "pinned.example");
    assert_eq!(restored.auth_mode(), AuthMode::CredentialsOnly);
}

#[tokio::test]
async fn non_object_input_cannot_toggle_a_running_service() {
    let fixture = StorageFixture::new();
    let state = Arc::new(AppState::initialize(make_cfg(&fixture.0)).await.unwrap());
    let saved = fixture.0.join("parsa_state.json");
    let original = std::fs::read(&saved).unwrap();
    let initial = state.hot_config().socks_enabled;
    for body in ["null", "[]", "false", "1", "\"text\""] {
        let (status, _) = dispatch_api_post_or_delete(
            "POST",
            "/api/socks/service",
            body.as_bytes(),
            "127.0.0.1".parse().unwrap(),
            &state,
        )
        .await;
        assert_eq!(status, "400 Bad Request");
        assert_eq!(state.hot_config().socks_enabled, initial);
        assert!(std::fs::read(&saved).unwrap() == original);
    }
}
#[tokio::test]
async fn failed_removal_keeps_selected_upstream_until_retry() {
    let fixture = StorageFixture::new();
    let dir = &fixture.0;
    let state = Arc::new(AppState::initialize(make_cfg(dir)).await.unwrap());
    let peer = "127.0.0.1".parse().unwrap();
    let (status, body) = dispatch_api_post_or_delete(
        "POST",
        "/api/proxies",
        br#"{"host":"example.org","port":443,"activate":true}"#,
        peer,
        &state,
    )
    .await;
    assert_eq!(status, "200 OK");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = value["id"].as_str().unwrap();
    let route = format!("/api/proxies/{id}");
    let remove = || dispatch_api_post_or_delete("DELETE", &route, b"", peer, &state);
    assert_eq!(remove().await.0, "400 Bad Request");
    assert!(state.strict_chaining_enabled());
    assert_eq!(state.settings.read().outbound_proxy_id, id);
    let restored = AppState::initialize(make_cfg(dir)).await.unwrap();
    assert!(restored.strict_chaining_enabled());
    assert!(restored.settings.read().proxies.contains_key(id));
    drop(restored);
    assert_eq!(
        post_settings(&state, br#"{"outbound_fallback_mode":"fallback_direct"}"#)
            .await
            .0,
        "200 OK"
    );
    let path = dir.join("parsa_state.json");
    let backup = dir.join("saved.json");
    std::fs::rename(&path, &backup).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(remove().await.0, "500 Internal Server Error");
    assert_eq!(state.settings.read().outbound_proxy_id, id);
    assert!(state.settings.read().proxies.contains_key(id));
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&backup, &path).unwrap();
    assert_eq!(remove().await.0, "200 OK");
    drop(state);
    let restored = AppState::initialize(make_cfg(dir)).await.unwrap();
    assert!(restored.settings.read().outbound_proxy_id.is_empty());
    assert!(!restored.settings.read().proxies.contains_key(id));
}

#[tokio::test]
async fn split_driver_cancels_before_first_poll_and_rejects_late_arrivals() {
    let fixture = StorageFixture::new();
    let state = Arc::new(AppState::initialize(make_cfg(&fixture.0)).await.unwrap());
    let peer = "127.0.0.1:12345".parse().unwrap();
    let registry = &state.xhttp_sessions;
    let (session, created) = registry
        .get_or_create("testsplit123", peer, &state)
        .unwrap();
    assert!(created);
    assert_eq!(state.active_tasks_count(), 1);
    state.trigger_shutdown();
    assert!(
        registry
            .get_or_create("latesplit123", peer, &state)
            .is_err()
    );
    assert!(session.is_closed());
    assert!(registry.is_empty());
    state
        .wait_for_drain(std::time::Duration::from_secs(2))
        .await;
    assert_eq!(state.active_tasks_count(), 0);
}

#[tokio::test]
async fn unsafe_storage_is_refused_before_state_changes() {
    let f = StorageFixture::new();
    let cfg = make_cfg(&f.0);
    AppState::initialize(cfg.clone()).await.unwrap();
    let state = f.0.join("parsa_state.json");
    let previous = std::fs::read(&state).unwrap();
    let pointer = f.0.join("pki_current_gen.txt");
    let generation = std::fs::read(&pointer).unwrap();
    for invalid in [vec![0xff], vec![b'a'; 129], b"../old".to_vec()] {
        std::fs::write(&pointer, &invalid).unwrap();
        assert!(AppState::initialize(cfg.clone()).await.is_err());
        assert!(std::fs::read(&pointer).unwrap() == invalid);
        assert!(std::fs::read(&state).unwrap() == previous);
    }
    std::fs::write(pointer, generation).unwrap();
    let initial = f.0.join("initial_admin_password.txt");
    std::fs::create_dir(&initial).unwrap();
    assert!(AppState::initialize(cfg).await.is_err());
    assert!(std::fs::read(state).unwrap() == previous);
}

#[tokio::test]
async fn open_access_requires_both_controls_and_does_not_survive_withdrawal() {
    let f = StorageFixture::new();
    let mut cfg = make_cfg(&f.0);
    let request = br#"{"auth_mode":"none","confirm_open_access":true}"#;
    let locked = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
    assert!(post_settings(&locked, request).await.0.starts_with("403"));
    drop(locked);
    cfg.allow_open_access = true;
    let enabled = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
    assert!(
        post_settings(&enabled, br#"{"auth_mode":"none"}"#)
            .await
            .0
            .starts_with("403")
    );
    assert!(post_settings(&enabled, request).await.0.starts_with("200"));
    assert_eq!(enabled.auth_mode(), AuthMode::None);
    drop(enabled);
    cfg.allow_open_access = false;
    assert_eq!(
        AppState::initialize(cfg).await.unwrap().auth_mode(),
        AuthMode::IpOnly
    );
}

#[tokio::test]
async fn generated_password_and_sessions_expire_on_rotation() {
    let f = StorageFixture::new();
    let mut cfg = make_cfg(&f.0);
    cfg.admin_password_override = None;
    cfg.proxy_password_override = None;
    let state = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
    let initial =
        Zeroizing::new(std::fs::read_to_string(f.0.join("initial_admin_password.txt")).unwrap());
    let old = initial
        .lines()
        .find_map(|s| s.strip_prefix("Admin Password: "))
        .unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let (sid, _) = state.sessions.create_session("admin").unwrap();
    let request = serde_json::json!({"current_password":old,"new_password":"NewAdminCredential!"});
    let status = dispatch_api_post_or_delete(
        "POST",
        "/api/change-password",
        request.to_string().as_bytes(),
        peer,
        &state,
    )
    .await
    .0;
    assert!(status.starts_with("200"));
    assert!(state.sessions.validate_session(&sid).is_none());
    drop(state);
    let restored = AppState::initialize(cfg).await.unwrap();
    assert!(
        !restored
            .verify_admin_credentials_async(peer, "admin", old)
            .await
            .unwrap()
    );
    assert!(
        restored
            .verify_admin_credentials_async(peer, "admin", "NewAdminCredential!")
            .await
            .unwrap()
    );
    assert!(restored.sessions.validate_session(&sid).is_none());
}

#[tokio::test]
async fn panel_body_budget_is_enforced_before_reading_excess_data() {
    use parsa::panel_http::{MAX_PANEL_BODY_BYTES as N, read_http1_body_bounded as read};
    let mut input = tokio::io::empty();
    assert_eq!(
        read(&mut input, vec![1; N], Some(N), false)
            .await
            .unwrap()
            .len(),
        N
    );
    assert_eq!(
        read(&mut input, vec![], Some(N + 1), false)
            .await
            .unwrap_err(),
        "413 Payload Too Large"
    );
    assert_eq!(
        read(&mut input, vec![], Some(0), true).await.unwrap_err(),
        "400 Bad Request"
    );
    assert_eq!(
        read(
            &mut input,
            format!("{:x}\r\n", N + 1).into_bytes(),
            None,
            true
        )
        .await
        .unwrap_err(),
        "413 Payload Too Large"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_storage_refuses_aliases_and_preserves_private_modes() {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let f = StorageFixture::new();
    let dir = f.0.join("data");
    let cfg = make_cfg(&dir);
    drop(AppState::initialize(cfg.clone()).await.unwrap());
    let owner = fs::metadata(&f.0).unwrap().uid();
    let generation = dir
        .join("pki_generations")
        .join(fs::read_to_string(dir.join("pki_current_gen.txt")).unwrap());
    for path in [&dir, &dir.join("pki_generations"), &generation] {
        let meta = fs::metadata(path).unwrap();
        assert_eq!(meta.uid(), owner);
        assert_eq!(meta.mode() & 0o777, 0o700);
        for file in fs::read_dir(path).unwrap() {
            let meta = file.unwrap().metadata().unwrap();
            if meta.is_file() {
                assert_eq!(meta.uid(), owner);
                assert_eq!(meta.mode() & 0o777, 0o600);
            }
        }
    }
    let alias = f.0.join("alias");
    symlink(&dir, &alias).unwrap();
    assert!(AppState::initialize(make_cfg(&alias)).await.is_err());
    let state = dir.join("parsa_state.json");
    let saved = fs::read(&state).unwrap();
    for path in [
        state.clone(),
        dir.join("proxy_client_secret.txt"),
        dir.join("pki_current_gen.txt"),
        generation.join("parsa_server_key.pem"),
        generation.join("parsa_ca_cert.pem"),
    ] {
        let backup = f.0.join("saved");
        fs::rename(&path, &backup).unwrap();
        symlink(&backup, &path).unwrap();
        assert!(AppState::initialize(cfg.clone()).await.is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&backup, &path).unwrap();
        assert!(AppState::initialize(cfg.clone()).await.is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(&backup, &path).unwrap();
        assert!(fs::read(&state).unwrap() == saved);
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(AppState::initialize(cfg).await.is_err());
}

#[tokio::test]
async fn dashboard_does_not_republish_stored_diagnostics_or_upstream_passwords() {
    let f = StorageFixture::new();
    let cfg = make_cfg(&f.0);
    drop(AppState::initialize(cfg.clone()).await.unwrap());
    let path = f.0.join("parsa_state.json");
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    doc["proxies"] = serde_json::json!({"sample":{"host":"service.test","port":443,"status":"status-canary","password":"hop-canary","last_error":"error-canary"}});
    std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    let state = AppState::initialize(cfg).await.unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let init = build_init_payload(&state, ip, Some("localhost"));
    let activity = parsa::panel_payloads::build_activity_payload(&state, ip);
    for marker in [
        "status-canary",
        "error-canary",
        "hop-canary",
        "AuditAdmin123!",
        doc["reality_private_key"].as_str().unwrap(),
        doc["admin_password_argon2"].as_str().unwrap(),
    ] {
        assert!(!init.contains(marker));
        assert!(!activity.contains(marker));
    }
    assert!(init.contains("AuditProxy123!"));
    assert!(!activity.contains("AuditProxy123!"));
    let saved = std::fs::read_to_string(path).unwrap();
    assert!(saved.contains("hop-canary"));
    assert!(!saved.contains("status-canary") && !saved.contains("error-canary"));
}

#[tokio::test]
async fn malformed_routing_and_oversized_address_lists_are_not_silently_rewritten() {
    use serde_json::json;
    let f = StorageFixture::new();
    let cfg = make_cfg(&f.0);
    drop(AppState::initialize(cfg.clone()).await.unwrap());
    let path = f.0.join("parsa_state.json");
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let too_many = vec![json!({"ip":"192.0.2.1"}); parsa::state::MAX_AUTHORIZED_IPS + 1];
    for (field, invalid) in [
        ("outbound_proxy_id", json!(false)),
        ("outbound_proxy_id", json!("  ")),
        ("outbound_fallback_mode", json!("other")),
        ("authorized_ips", json!({})),
        ("authorized_ips", json!([{"ip":"invalid"}])),
        ("authorized_ips", json!(too_many)),
    ] {
        let mut copy = doc.clone();
        copy[field] = invalid;
        let bytes = serde_json::to_vec(&copy).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(AppState::initialize(cfg.clone()).await.is_err());
        assert!(std::fs::read(&path).unwrap() == bytes);
    }
}

#[tokio::test]
async fn proxy_policy_matrix_and_either_restart() {
    use parsa::config::CidrRule;
    use parsa::state::AuthorizedIpEntry;
    let f = StorageFixture::new();
    let mut cfg = make_cfg(&f.0);
    cfg.allow_open_access = true;
    let state = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
    for cidr in ["192.0.2.0/24", "2001:db8:1::/48"] {
        state
            .settings
            .write()
            .authorized_ips
            .push(AuthorizedIpEntry {
                rule: CidrRule::parse(cidr).unwrap(),
                label: "fixture".into(),
                initial_used_bytes: 0,
            });
    }
    for mode in [
        AuthMode::IpOnly,
        AuthMode::Dual,
        AuthMode::None,
        AuthMode::CredentialsOnly,
        AuthMode::Either,
    ] {
        assert_eq!(AuthMode::parse(mode.as_str()), Some(mode));
        let body = serde_json::json!({"auth_mode":mode.as_str(),"confirm_open_access":mode==AuthMode::None});
        assert_eq!(
            post_settings(&state, body.to_string().as_bytes()).await.0,
            "200 OK"
        );
        assert_eq!(state.auth_mode(), mode);
        for (addr, listed) in [
            ("192.0.2.5", true),
            ("198.51.100.8", false),
            ("2001:db8:1::8", true),
            ("2001:db8:2::8", false),
            ("::ffff:192.0.2.9", true),
        ] {
            for (credentials, valid) in [
                (None, false),
                (Some(("proxy", "AuditProxy123!")), true),
                (Some(("proxy", "incorrect")), false),
            ] {
                let expected = match mode {
                    AuthMode::None => true,
                    AuthMode::IpOnly => listed,
                    AuthMode::Dual => listed && valid,
                    AuthMode::CredentialsOnly => valid,
                    AuthMode::Either => listed || valid,
                };
                assert_eq!(
                    state
                        .authorize_proxy_request(addr.parse().unwrap(), credentials)
                        .await
                        .unwrap(),
                    expected,
                    "{mode:?} {addr} valid={valid}"
                );
            }
        }
    }
    drop(state);
    let restored = AppState::initialize(cfg).await.unwrap();
    assert_eq!(restored.auth_mode(), AuthMode::Either);
    assert!(
        restored
            .authorize_proxy_request("192.0.2.1".parse().unwrap(), None)
            .await
            .unwrap()
    );
    assert!(
        !restored
            .authorize_proxy_request("127.0.0.1".parse().unwrap(), None)
            .await
            .unwrap()
    );
    assert!(
        !restored
            .authorize_proxy_request(
                "198.51.100.9".parse().unwrap(),
                Some(("admin", "AuditAdmin123!"))
            )
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn dashboard_client_port_conflict_and_persistence() {
    let f = StorageFixture::new();
    let cfg = make_cfg(&f.0);
    let state = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
    let send = |body| {
        dispatch_api_post_or_delete(
            "POST",
            "/api/trusttunnel/config",
            body,
            "127.0.0.1".parse().unwrap(),
            &state,
        )
    };
    let file = f.0.join("parsa_state.json");
    let old = std::fs::read(&file).unwrap();
    for invalid in [
        r#"{}"#,
        r#"{"client_socks_port":"80"}"#,
        r#"{"expected_port":1080}"#,
        r#"{"client_socks_port":65536}"#,
        r#"{"client_socks_port":90,"expected_port":1234}"#,
    ] {
        assert_eq!(send(invalid.as_bytes()).await.0, "400 Bad Request");
        assert!(std::fs::read(&file).unwrap() == old);
    }
    let (a, b) = tokio::join!(
        send(br#"{"client_socks_port":8001,"expected_port":1080}"#),
        send(br#"{"client_socks_port":8002,"expected_port":1080}"#)
    );
    let (port, loser) = match (a.0, b.0) {
        ("200 OK", "400 Bad Request" | "503 Service Unavailable") => (8001, 8002),
        ("400 Bad Request" | "503 Service Unavailable", "200 OK") => (8002, 8001),
        pair => panic!("Unexpected concurrent responses {pair:?}"),
    };
    let stale = serde_json::json!({"client_socks_port":loser,"expected_port":1080}).to_string();
    let result = dispatch_api_post_or_delete(
        "POST",
        "/api/trusttunnel/config",
        stale.as_bytes(),
        "127.0.0.1".parse().unwrap(),
        &state,
    )
    .await;
    assert_eq!(result.0, "400 Bad Request");
    assert!(result.1.contains("changed elsewhere"));
    assert_eq!(state.settings.read().trusttunnel_client_socks_port, port);
    assert_eq!(
        AppState::initialize(cfg)
            .await
            .unwrap()
            .settings
            .read()
            .trusttunnel_client_socks_port,
        port
    );
}

#[tokio::test]
async fn each_auth_policy_survives_restart_and_failed_storage() {
    for mode in [
        AuthMode::IpOnly,
        AuthMode::Dual,
        AuthMode::CredentialsOnly,
        AuthMode::Either,
        AuthMode::None,
    ] {
        let f = StorageFixture::new();
        let mut cfg = make_cfg(&f.0);
        cfg.allow_open_access = true;
        let s = Arc::new(AppState::initialize(cfg.clone()).await.unwrap());
        let request=serde_json::json!({"auth_mode":mode.as_str(),"confirm_open_access":mode==AuthMode::None}).to_string();
        let file = f.0.join("parsa_state.json");
        let backup = f.0.join("backup");
        std::fs::rename(&file, &backup).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert_eq!(
            post_settings(&s, request.as_bytes()).await.0,
            "500 Internal Server Error"
        );
        assert_eq!(s.auth_mode(), AuthMode::CredentialsOnly);
        std::fs::remove_dir(&file).unwrap();
        std::fs::rename(backup, file).unwrap();
        assert_eq!(post_settings(&s, request.as_bytes()).await.0, "200 OK");
        drop(s);
        assert_eq!(
            AppState::initialize(cfg.clone()).await.unwrap().auth_mode(),
            mode
        );
        let pinned = if mode == AuthMode::Dual {
            AuthMode::CredentialsOnly
        } else {
            AuthMode::Dual
        };
        cfg.auth_mode_override = Some(pinned);
        assert_eq!(AppState::initialize(cfg).await.unwrap().auth_mode(), pinned);
    }
}

#[test]
fn cli_port_bounds_are_checked_before_fallback() {
    let fixture = StorageFixture::new();
    let parse = |port: &str| {
        AppConfig::from_args_and_env(&[
            "parsa".into(),
            "--data-dir".into(),
            fixture.0.display().to_string(),
            "--port".into(),
            port.into(),
        ])
    };
    for invalid in ["0", "-1", "65536", "80x", " ", "18446744073709551616"] {
        assert!(parse(invalid).is_err());
    }
    for port in [1, 65535] {
        assert_eq!(parse(&port.to_string()).unwrap().port, port);
    }
}

#[test]
fn explicit_password_file_takes_precedence_and_rejects_partial_errors() {
    let fixture = StorageFixture::new();
    let path = fixture.0.join("explicit");
    std::fs::write(fixture.0.join(".env"),"PARSA_PASSWORD_FILE=missing\nPARSA_ADMIN_USERNAME=old\nPARSA_ADMIN_PASSWORD=OldAdmin123!\nPARSA_PROXY_PASSWORD=OldProxy123!\n").unwrap();
    let args = [
        "parsa".into(),
        "--data-dir".into(),
        fixture.0.display().to_string(),
        "--password-file".into(),
        path.display().to_string(),
    ];
    let parse = || AppConfig::from_args_and_env(&args);
    assert!(parse().is_err());
    std::fs::write(
        &path,
        "admin=newadmin:NewAdmin123!\nproxy=newproxy:NewProxy123!\n",
    )
    .unwrap();
    let cfg = parse().unwrap();
    assert!(cfg.password_file_used);
    assert_eq!(cfg.admin_username_override.as_deref(), Some("newadmin"));
    assert_eq!(cfg.proxy_username_override.as_deref(), Some("newproxy"));
    assert!(cfg.admin_password_override.unwrap().as_str() == "NewAdmin123!");
    assert!(cfg.proxy_password_override.unwrap().as_str() == "NewProxy123!");
    for bad in [
        "proxy=newproxy:x",
        "admin=duplicate:OtherSecret123!",
        "bad=OtherSecret123!",
    ] {
        std::fs::write(&path, format!("admin=newadmin:NewAdmin123!\n{bad}\n")).unwrap();
        let Err(message) = parse() else {
            panic!("accepted invalid credential file")
        };
        assert!(!message.contains("NewAdmin123!") && !message.contains("OtherSecret123!"));
    }
}

#[test]
fn cancelled_password_worker_remains_in_drain_until_completion() {
    use std::time::Duration;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let fixture = StorageFixture::new();
            let state = Arc::new(AppState::initialize(make_cfg(&fixture.0)).await.unwrap());
            let (release, rx) = std::sync::mpsc::channel();
            let (tx, started) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                tx.send(()).unwrap();
                let _ = rx.recv_timeout(Duration::from_secs(10));
            });
            started.await.unwrap();
            let st = state.clone();
            let worker = tokio::spawn(async move {
                st.verify_admin_credentials_async(
                    "127.0.0.1".parse().unwrap(),
                    "admin",
                    "AuditAdmin123!",
                )
                .await
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                while state.active_tasks_count() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            worker.abort();
            assert!(worker.await.unwrap_err().is_cancelled());
            assert_eq!(state.wait_for_drain(Duration::from_millis(10)).await, 1);
            release.send(()).unwrap();
            blocker.await.unwrap();
            assert_eq!(state.wait_for_drain(Duration::from_secs(5)).await, 0);
        });
}

#[tokio::test]
async fn small_host_profile_bounds_workers_and_reclaims_stream_slots() {
    let dir = temp_audit_dir("small_host");
    std::fs::write(
        dir.join(".env"),
        "PARSA_LOW_RESOURCE=1\nTOKIO_WORKER_THREADS=4\nPARSA_AUTH_CONCURRENCY=3\n",
    )
    .unwrap();
    let args = vec![
        "parsa".to_owned(),
        "--data-dir".to_owned(),
        dir.to_string_lossy().into_owned(),
    ];
    let cfg = AppConfig::from_args_and_env(&args).unwrap();
    assert!(cfg.low_resource);
    assert_eq!(cfg.download_kib_per_sec, 2048);
    assert_eq!(cfg.worker_threads, 1);
    assert_eq!(cfg.argon2.auth_concurrency, 1);
    assert_eq!(cfg.argon2.memory_kib, Argon2Config::default().memory_kib);
    let state = AppState::initialize(cfg).await.unwrap();
    let permits: Vec<_> = (0..32)
        .map(|_| state.try_acquire_stream_permit().unwrap())
        .collect();
    assert!(state.try_acquire_stream_permit().is_none());
    drop(permits);
    assert!(state.try_acquire_stream_permit().is_some());
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
}
