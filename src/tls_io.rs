use crate::craftls;
use rustls_pki_types::ServerName;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
const MAX_PLAINTEXT_READ_CHUNK: usize = 16_384;
static CHROME_112_ALPN_H2_EXT: OnceLock<Vec<craftls::craft::ExtensionSpec>> = OnceLock::new();
pub fn build_chrome_fingerprint(
    alpn: &[Vec<u8>],
    strict_256bit: bool,
) -> craftls::craft::FingerprintBuilder {
    let mut builder = match alpn {
        [] => craftls::craft::CHROME_112
            .test_no_alpn
            .builder()
            .do_not_override_alpn(),
        [proto] if proto.as_slice() == b"http/1.1" => {
            craftls::craft::CHROME_112.test_alpn_http1.builder()
        }
        [proto] if proto.as_slice() == b"h2" => {
            let exts = CHROME_112_ALPN_H2_EXT.get_or_init(|| {
                craftls::craft::CHROME_112
                    .main
                    .extensions
                    .iter()
                    .map(|spec| match spec {
                        craftls::craft::ExtensionSpec::Craft(
                            craftls::craft::CraftExtension::Protocols(_),
                        ) => craftls::craft::ExtensionSpec::Craft(
                            craftls::craft::CraftExtension::Protocols(&[b"h2"]),
                        ),
                        other => other.clone(),
                    })
                    .collect()
            });
            craftls::craft::Fingerprint {
                extensions: exts.as_slice(),
                shuffle_extensions: craftls::craft::CHROME_112.main.shuffle_extensions,
                cipher: craftls::craft::CHROME_112.main.cipher,
            }
            .builder()
        }
        [p1, p2] if p1.as_slice() == b"h2" && p2.as_slice() == b"http/1.1" => {
            craftls::craft::CHROME_112.main.builder()
        }
        _ => craftls::craft::CHROME_112
            .main
            .builder()
            .dangerous_craft_test_mode(),
    };
    if strict_256bit {
        builder = builder.dangerous_disable_override_suite();
    }
    builder
}
pub fn build_craft_client_config(
    provider: craftls::crypto::CryptoProvider,
    root_store: craftls::RootCertStore,
    alpn: Vec<Vec<u8>>,
    strict_256bit: bool,
) -> Result<craftls::ClientConfig, String> {
    let fp_builder = build_chrome_fingerprint(&alpn, strict_256bit);
    let mut cfg = craftls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS client protocol config error: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth()
        .with_fingerprint(fp_builder);
    cfg.alpn_protocols = alpn;
    Ok(cfg)
}
trait TlsConnBridge {
    fn bridge_is_handshaking(&self) -> bool;
    fn bridge_wants_read(&self) -> bool;
    fn bridge_wants_write(&self) -> bool;
    fn bridge_read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize>;
    fn bridge_write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize>;
    fn bridge_process_new_packets(&mut self) -> Result<(), String>;
    fn bridge_read_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize>;
    fn bridge_write_plaintext(&mut self, src: &[u8]) -> io::Result<usize>;
    fn bridge_send_close_notify(&mut self);
}
impl TlsConnBridge for rustls_reality::ServerConnection {
    fn bridge_is_handshaking(&self) -> bool {
        self.is_handshaking()
    }

    fn bridge_wants_read(&self) -> bool {
        self.wants_read()
    }

    fn bridge_wants_write(&self) -> bool {
        self.wants_write()
    }

    fn bridge_read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        self.read_tls(rd)
    }

    fn bridge_write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        self.write_tls(wr)
    }

    fn bridge_process_new_packets(&mut self) -> Result<(), String> {
        self.process_new_packets()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn bridge_read_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.reader().read(dst)
    }

    fn bridge_write_plaintext(&mut self, src: &[u8]) -> io::Result<usize> {
        self.writer().write(src)
    }

    fn bridge_send_close_notify(&mut self) {
        self.send_close_notify();
    }
}
impl TlsConnBridge for craftls::ClientConnection {
    fn bridge_is_handshaking(&self) -> bool {
        self.is_handshaking()
    }

    fn bridge_wants_read(&self) -> bool {
        self.wants_read()
    }

    fn bridge_wants_write(&self) -> bool {
        self.wants_write()
    }

    fn bridge_read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        self.read_tls(rd)
    }

    fn bridge_write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        self.write_tls(wr)
    }

    fn bridge_process_new_packets(&mut self) -> Result<(), String> {
        self.process_new_packets()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn bridge_read_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.reader().read(dst)
    }

    fn bridge_write_plaintext(&mut self, src: &[u8]) -> io::Result<usize> {
        self.writer().write(src)
    }

    fn bridge_send_close_notify(&mut self) {
        self.send_close_notify();
    }
}
struct SyncReadAdapter<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}
impl<'a, 'b, IO: AsyncRead + Unpin> Read for SyncReadAdapter<'a, 'b, IO> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}
struct SyncWriteAdapter<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}
impl<'a, 'b, IO: AsyncWrite + Unpin> Write for SyncWriteAdapter<'a, 'b, IO> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(Ok(n)) => Ok(n),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}
fn poll_drain_write<IO, C>(io: &mut IO, conn: &mut C, cx: &mut Context<'_>) -> io::Result<Poll<()>>
where
    IO: AsyncWrite + Unpin,
    C: TlsConnBridge,
{
    while conn.bridge_wants_write() {
        let mut writer = SyncWriteAdapter { io, cx };
        match conn.bridge_write_tls(&mut writer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TLS transport wrote 0 bytes",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Poll::Pending),
            Err(e) => return Err(e),
        }
    }
    Ok(Poll::Ready(()))
}
async fn drive_handshake<IO, C>(io: &mut IO, conn: &mut C) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: TlsConnBridge,
{
    std::future::poll_fn(|cx| {
        loop {
            while conn.bridge_wants_write() {
                match poll_drain_write(io, conn, cx)? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {}
                }
            }
            if !conn.bridge_is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            if conn.bridge_wants_read() {
                let mut reader = SyncReadAdapter { io, cx };
                match conn.bridge_read_tls(&mut reader) {
                    Ok(0) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed connection during handshake",
                        )));
                    }
                    Ok(_) => {
                        if let Err(err) = conn.bridge_process_new_packets() {
                            let _ = poll_drain_write(io, conn, cx);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err,
                            )));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                    Err(e) => return Poll::Ready(Err(e)),
                }
            } else {
                return Poll::Ready(Ok(()));
            }
        }
    })
    .await?;
    io.flush().await
}
struct TlsBridgeStream<IO, C> {
    io: IO,
    conn: C,
    eof: bool,
    shutdown_sent: bool,
}
impl<IO, C> TlsBridgeStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: TlsConnBridge + Unpin,
{
    fn new(io: IO, conn: C) -> Self {
        Self {
            io,
            conn,
            eof: false,
            shutdown_sent: false,
        }
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let cap = buf.remaining().min(MAX_PLAINTEXT_READ_CHUNK);
            let dst = &mut buf.initialize_unfilled()[..cap];
            match self.conn.bridge_read_plaintext(dst) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }

            if self.eof {
                return Poll::Ready(Ok(()));
            }

            if self.conn.bridge_wants_write() {
                let _ = poll_drain_write(&mut self.io, &mut self.conn, cx)?;
            }

            let mut reader = SyncReadAdapter {
                io: &mut self.io,
                cx,
            };
            match self.conn.bridge_read_tls(&mut reader) {
                Ok(0) => {
                    self.eof = true;
                    if let Err(err) = self.conn.bridge_process_new_packets() {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                    }
                }
                Ok(_) => {
                    if let Err(err) = self.conn.bridge_process_new_packets() {
                        let _ = poll_drain_write(&mut self.io, &mut self.conn, cx);
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_write_inner(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.conn.bridge_wants_write() {
            match poll_drain_write(&mut self.io, &mut self.conn, cx)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
        }
        let written = self.conn.bridge_write_plaintext(buf)?;
        if self.conn.bridge_wants_write() {
            let _ = poll_drain_write(&mut self.io, &mut self.conn, cx)?;
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match poll_drain_write(&mut self.io, &mut self.conn, cx)? {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent {
            self.conn.bridge_send_close_notify();
            self.shutdown_sent = true;
        }
        match poll_drain_write(&mut self.io, &mut self.conn, cx)? {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
#[derive(Clone)]
pub struct RealityTlsAcceptor {
    config: Arc<rustls_reality::ServerConfig>,
}
impl From<Arc<rustls_reality::ServerConfig>> for RealityTlsAcceptor {
    fn from(config: Arc<rustls_reality::ServerConfig>) -> Self {
        Self { config }
    }
}
impl RealityTlsAcceptor {
    pub async fn accept<IO>(&self, mut io: IO) -> io::Result<RealityTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let mut conn = rustls_reality::ServerConnection::new(Arc::clone(&self.config))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        drive_handshake(&mut io, &mut conn).await?;
        Ok(RealityTlsStream(TlsBridgeStream::new(io, conn)))
    }
}
pub struct RealityTlsStream<IO>(TlsBridgeStream<IO, rustls_reality::ServerConnection>);
impl<IO> RealityTlsStream<IO> {
    pub fn get_ref(&self) -> (&IO, &rustls_reality::ServerConnection) {
        (&self.0.io, &self.0.conn)
    }

    pub fn get_mut(&mut self) -> (&mut IO, &mut rustls_reality::ServerConnection) {
        (&mut self.0.io, &mut self.0.conn)
    }
}
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().0.poll_read_inner(cx, buf)
    }
}
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.poll_write_inner(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.poll_shutdown_inner(cx)
    }
}
#[derive(Clone)]
pub struct CraftTlsConnector {
    config: Arc<craftls::ClientConfig>,
}
impl From<Arc<craftls::ClientConfig>> for CraftTlsConnector {
    fn from(config: Arc<craftls::ClientConfig>) -> Self {
        let alpn = config.alpn_protocols.clone();
        let is_browser_alpn =
            alpn.len() == 2 && alpn[0].as_slice() == b"h2" && alpn[1].as_slice() == b"http/1.1";
        if is_browser_alpn {
            return Self { config };
        }
        let strict_256bit = format!("{config:?}").contains("override_suite: false");
        let fp = build_chrome_fingerprint(&alpn, strict_256bit);
        let mut patched = Arc::unwrap_or_clone(config).with_fingerprint(fp);
        patched.alpn_protocols = alpn;
        Self {
            config: Arc::new(patched),
        }
    }
}
impl CraftTlsConnector {
    pub async fn connect<IO>(
        &self,
        domain: ServerName<'static>,
        mut io: IO,
    ) -> io::Result<CraftTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let mut conn = craftls::ClientConnection::new(Arc::clone(&self.config), domain)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        drive_handshake(&mut io, &mut conn).await?;
        Ok(CraftTlsStream(TlsBridgeStream::new(io, conn)))
    }
}
pub struct CraftTlsStream<IO>(TlsBridgeStream<IO, craftls::ClientConnection>);
impl<IO> CraftTlsStream<IO> {
    pub fn get_ref(&self) -> (&IO, &craftls::ClientConnection) {
        (&self.0.io, &self.0.conn)
    }

    pub fn get_mut(&mut self) -> (&mut IO, &mut craftls::ClientConnection) {
        (&mut self.0.io, &mut self.0.conn)
    }
}
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for CraftTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().0.poll_read_inner(cx, buf)
    }
}
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for CraftTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.poll_write_inner(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.poll_shutdown_inner(cx)
    }
}
