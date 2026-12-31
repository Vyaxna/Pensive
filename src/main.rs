#![forbid(unsafe_code)]

use parsa::config::{AppConfig, LogFormat};
use parsa::state::{AdminCredentialOrigin, AppState};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--self-test") {
        match parsa::run_self_test() {
            Ok(()) => {
                println!("Parsa self-test PASSED (X25519/HKDF, Argon2id, SSRF, HTTP)");
                std::process::exit(0);
            }
            Err(_) => {
                eprintln!("Parsa self-test FAILED");
                std::process::exit(1);
            }
        }
    }

    let app_cfg = match AppConfig::from_args_and_env(&args) {
        Ok(cfg) => cfg,
        Err(_) => {
            eprintln!(
                "[FATAL] Configuration error. Check startup arguments, port and environment values."
            );
            std::process::exit(1);
        }
    };

    if args.iter().any(|a| a == "--healthcheck") {
        std::process::exit(if check_local_panel(app_cfg.port).is_ok() {
            0
        } else {
            1
        });
    }

    init_tracing(app_cfg.log_format);

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(app_cfg.worker_threads)
        .max_blocking_threads((app_cfg.argon2.auth_concurrency * 2).max(4))
        .enable_all()
        .build()
    {
        Ok(value) => value,
        Err(_) => {
            eprintln!("[FATAL] Worker runtime unavailable");
            std::process::exit(1);
        }
    };

    if let Err(message) = runtime.block_on(serve(app_cfg)) {
        eprintln!("[FATAL] {message}");
        std::process::exit(1);
    }
}

async fn serve(cfg: AppConfig) -> Result<(), &'static str> {
    let socket = parsa::bind_server_socket(cfg.port).map_err(
        |_| "Cannot bind server port. Check the assigned port, permissions and other listeners.",
    )?;
    let initialized = AppState::initialize(cfg).await.map_err(|_| {
        "Failed to initialize Parsa state. Check writable storage, saved data and startup secrets."
    })?;
    let state = Arc::new(initialized);
    print_first_boot_banner(&state);
    parsa::run_bound_server(state, socket)
        .await
        .map_err(|_| "Server stopped. Check listen address and writable storage.")
}

fn check_local_panel(port: u16) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind, Read, Write};
    let budget = Duration::from_secs(3);
    let deadline = std::time::Instant::now() + budget;
    let mut socket = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), budget)?;
    socket.set_write_timeout(Some(
        deadline.saturating_duration_since(std::time::Instant::now()),
    ))?;
    socket.write_all(
        b"GET /assets/logo.png HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )?;
    let expected = include_bytes!("../assets/logo.png");
    let mut buf = vec![0u8; 8192 + expected.len() + 1];
    let mut n = 0;
    while n < buf.len() {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or(ErrorKind::TimedOut)?;
        socket.set_read_timeout(Some(left))?;
        let read = socket.read(&mut buf[n..])?;
        if read == 0 {
            break;
        }
        n += read;
    }
    let response = &buf[..n];
    let head = response
        .strip_suffix(expected)
        .ok_or(ErrorKind::InvalidData)?;
    if head.len() <= 8192 && valid_panel_headers(head, expected.len()) {
        return Ok(());
    }
    Err(Error::from(ErrorKind::InvalidData))
}

fn valid_panel_headers(head: &[u8], length: usize) -> bool {
    let Some(text) = std::str::from_utf8(head)
        .ok()
        .and_then(|h| h.strip_suffix("\r\n\r\n"))
    else {
        return false;
    };
    let mut lines = text.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200 OK") {
        return false;
    }
    let mut found = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        if name.eq_ignore_ascii_case("Transfer-Encoding") || name.trim() != name {
            return false;
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            if found || value.trim().parse::<usize>() != Ok(length) {
                return false;
            }
            found = true;
        }
    }
    found
}

fn init_tracing(format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let result = match format {
        LogFormat::Json => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .json()
            .try_init(),
        LogFormat::Compact => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .compact()
            .try_init(),
    };
    if result.is_err() {
        eprintln!("[WARN] Logging unavailable");
    }
}

fn print_first_boot_banner(state: &AppState) {
    match state.admin_credential_origin() {
        AdminCredentialOrigin::GeneratedRandom => {
            println!("========================================================================");
            println!(" PARSA — FIRST-BOOT ADMINISTRATOR CREDENTIALS GENERATED");
            println!("========================================================================");
            println!(" Web Dashboard Port : {}", state.listen_port());
            println!(
                " Credentials saved in initial_admin_password.txt in the configured data directory"
            );
            println!(
                " SECURITY NOTICE    : Save the password securely. The file is retired after the first successful login."
            );
            println!("========================================================================");
        }
        AdminCredentialOrigin::EnvironmentOverride => {
            tracing::info!("Admin credentials initialized from PARSA_ADMIN_PASSWORD override");
        }
        AdminCredentialOrigin::PasswordFileOverride => {
            tracing::info!("Admin credentials initialized from PARSA_PASSWORD_FILE override");
        }
        AdminCredentialOrigin::LoadedFromState => {}
    }
}
