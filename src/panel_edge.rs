use crate::crypto::random_hex;
use crate::dns::OutboundPolicy;
use crate::outbound::connect_direct_tls_validated;
use crate::panel::forwarded_https;
use parking_lot::Mutex;
use std::net::IpAddr;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, sleep, timeout};

const DEADLINE: Duration = Duration::from_secs(12);
const LEASE: Duration = Duration::from_secs(600);

struct Challenge {
    token: String,
    reply: String,
    peer: Option<IpAddr>,
}

#[derive(Default)]
struct Verification {
    pending: Option<Challenge>,
    verified: Option<(IpAddr, Instant)>,
}

pub(crate) struct Discovery {
    host: String,
    verification: Mutex<Verification>,
}

impl Discovery {
    pub(crate) fn new(host: String) -> Self {
        Self {
            host,
            verification: Mutex::default(),
        }
    }

    pub(crate) fn allows(&self, peer: IpAddr, headers: &[(String, String)]) -> bool {
        forwarded_https(headers, &self.host)
            && self
                .verification
                .lock()
                .verified
                .is_some_and(|(ip, until)| ip == peer && Instant::now() < until)
    }

    pub(crate) fn answer(&self, peer: IpAddr, headers: &[(String, String)]) -> Option<String> {
        let mut tokens = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("x-panel-challenge"));
        let token = &tokens.next()?.1;
        if tokens.next().is_some() || !forwarded_https(headers, &self.host) {
            return None;
        }
        let mut state = self.verification.lock();
        let pending = state.pending.as_mut()?;
        if pending.peer.is_some() || !bool::from(pending.token.as_bytes().ct_eq(token.as_bytes())) {
            return None;
        }
        pending.peer = Some(peer);
        Some(pending.reply.clone())
    }

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(&self, mut tls: S) -> Option<()> {
        let token = random_hex(32).ok()?;
        let reply = random_hex(32).ok()?;
        let request = format!(
            "GET /login HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Forwarded-Proto: http\r\nX-Panel-Challenge: {token}\r\n\r\n",
            self.host
        );
        self.verification.lock().pending = Some(Challenge {
            token,
            reply: reply.clone(),
            peer: None,
        });
        tls.write_all(request.as_bytes()).await.ok()?;
        tls.flush().await.ok()?;
        let mut data = vec![0; 16384];
        let mut used = 0;
        loop {
            let count = tls.read(&mut data[used..]).await.ok()?;
            if count == 0 {
                return None;
            }
            let start = used.saturating_sub(3);
            used += count;
            if let Some(end) = data[start..used].windows(4).position(|w| w == b"\r\n\r\n") {
                let mut lines = std::str::from_utf8(&data[..start + end])
                    .ok()?
                    .split("\r\n");
                if !lines.next()?.starts_with("HTTP/1.1 200 ") {
                    return None;
                }
                let mut replies = lines
                    .filter_map(|line| line.split_once(':'))
                    .filter(|(name, _)| name.eq_ignore_ascii_case("x-panel-reply"));
                if replies.next()?.1.trim() != reply || replies.next().is_some() {
                    return None;
                }
                return Some(());
            }
        }
    }

    fn finish(&self, success: bool) -> bool {
        let mut state = self.verification.lock();
        let peer = state.pending.take().and_then(|p| p.peer);
        if let Some(ip) = peer.filter(|_| success) {
            state.verified = Some((ip, Instant::now() + LEASE));
            return true;
        }
        false
    }

    pub(crate) async fn run(&self, strict: bool) {
        let mut retry = 5;
        loop {
            let check = async {
                let tls = connect_direct_tls_validated(
                    &self.host,
                    443,
                    OutboundPolicy::StrictPublicOnly,
                    strict,
                    DEADLINE,
                )
                .await
                .ok()?;
                self.exchange(tls).await
            };
            let result = timeout(DEADLINE, check).await;
            if self.finish(matches!(result, Ok(Some(())))) {
                if retry != 0 {
                    tracing::info!("Panel HTTPS proxy verified");
                }
                retry = 0;
                sleep(LEASE / 2).await;
            } else {
                if retry <= 5 {
                    tracing::warn!(
                        "Panel HTTPS verification failed. Check the public hostname, certificate, and proxy header rewriting."
                    );
                }
                retry = retry.max(5);
                sleep(Duration::from_secs(retry)).await;
                retry = (retry * 2).min(120);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::http_proxy::parse_http1_headers;
    use crate::panel::handle_panel_request;
    use crate::state::AppState;
    use std::sync::Arc;
    use tokio::io::duplex;

    #[tokio::test]
    async fn only_a_completed_https_exchange_can_authorize_login() {
        let dir = std::env::temp_dir().join(format!("panel-{}", random_hex(12).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(".env"), "PARSA_PANEL_HTTPS_HOST=panel.example.org\nPARSA_ADMIN_USERNAME=admin\nPARSA_ADMIN_PASSWORD=AdminSecret123!\n").unwrap();
        let cfg = AppConfig::from_args_and_env(&[
            "parsa".into(),
            "--data-dir".into(),
            dir.to_string_lossy().into_owned(),
            "--port".into(),
            "28990".into(),
        ])
        .unwrap();
        let state = Arc::new(AppState::initialize(cfg).await.unwrap());
        let edge = state.panel_discovery.as_ref().unwrap();
        let peer: std::net::SocketAddr = "192.0.2.10:1234".parse().unwrap();
        for mode in ["preserved", "wrong-reply", "redirect", "duplicate", "ok"] {
            let (client, mut proxy) = duplex(8192);
            let forward = async {
                let mut buf = [0; 2048];
                let n = proxy.read(&mut buf).await.unwrap();
                let mut req = parse_http1_headers(&buf[..n]).unwrap().unwrap();
                assert_eq!(req.header("x-forwarded-proto"), Some("http"));
                if mode != "preserved" {
                    req.headers
                        .iter_mut()
                        .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-proto"))
                        .unwrap()
                        .1 = "https".into();
                }
                let headers = req.headers.clone();
                let (mut reader, server) = duplex(65536);
                handle_panel_request(server, peer, req, Vec::new(), false, state.clone())
                    .await
                    .unwrap();
                let mut reply = String::new();
                reader.read_to_string(&mut reply).await.unwrap();
                assert!(!edge.allows(peer.ip(), &headers));
                assert!(edge.answer(peer.ip(), &headers).is_none());
                match mode {
                    "wrong-reply" => reply = reply.replace("X-Panel-Reply: ", "X-Panel-Reply: bad"),
                    "redirect" => reply = reply.replace("200 OK", "302 Found"),
                    "duplicate" => {
                        reply = reply.replace("\r\n\r\n", "\r\nX-Panel-Reply: other\r\n\r\n")
                    }
                    _ => {}
                }
                proxy.write_all(reply.as_bytes()).await.unwrap();
            };
            let (result, ()) = tokio::join!(edge.exchange(client), forward);
            assert_eq!(edge.finish(result.is_some()), mode == "ok");
        }
        let body = b"username=admin&password=AdminSecret123!";
        for (addr, host, scheme, success) in [
            (peer, "other.example.org", "https", false),
            (
                "192.0.2.11:1234".parse().unwrap(),
                "panel.example.org",
                "https",
                false,
            ),
            (peer, "panel.example.org", "http", false),
            (peer, "panel.example.org", "https", true),
        ] {
            let raw = format!(
                "POST /login HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Proto: {scheme}\r\nOrigin: https://panel.example.org\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let req = parse_http1_headers(raw.as_bytes()).unwrap().unwrap();
            let (mut client, server) = duplex(65536);
            handle_panel_request(server, addr, req, body.to_vec(), false, state.clone())
                .await
                .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            let lower = response.to_ascii_lowercase();
            assert_eq!(lower.contains("set-cookie: parsa_session="), success);
            assert_eq!(lower.contains("; secure"), success);
            assert_eq!(lower.starts_with("http/1.1 403"), !success);
        }
        edge.verification.lock().verified = Some((peer.ip(), Instant::now()));
        assert!(!edge.allows(
            peer.ip(),
            &[
                ("host".into(), "panel.example.org".into()),
                ("x-forwarded-proto".into(), "https".into())
            ]
        ));
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
