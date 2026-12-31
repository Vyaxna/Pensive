use crate::outbound::{OutboundStream, RELAY_BUFFER_BYTES};
use parking_lot::Mutex;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

pub(crate) struct DownloadBudget {
    next: Mutex<Instant>,
    bytes_per_second: u64,
}

impl DownloadBudget {
    pub(crate) fn new(kib_per_second: u32) -> Option<Arc<Self>> {
        (kib_per_second != 0).then(|| {
            Arc::new(Self {
                next: Mutex::new(Instant::now()),
                bytes_per_second: u64::from(kib_per_second) * 1024,
            })
        })
    }

    pub(crate) fn kib_per_second(&self) -> u64 {
        self.bytes_per_second / 1024
    }

    fn reserve(&self, bytes: usize) -> Instant {
        let mut next = self.next.lock();
        let start = (*next).max(Instant::now());
        let nanos = (bytes as u64 * 1_000_000_000).div_ceil(self.bytes_per_second);
        *next = start + Duration::from_nanos(nanos);
        start
    }
}

struct PendingRead {
    budget: Arc<DownloadBudget>,
    wake: Pin<Box<Sleep>>,
    data: [u8; RELAY_BUFFER_BYTES],
    offset: usize,
    end: usize,
}

pub struct DownloadStream<S = OutboundStream> {
    inner: S,
    limited: Option<Box<PendingRead>>,
}

impl<S> DownloadStream<S> {
    pub(crate) fn new(inner: S, budget: &Option<Arc<DownloadBudget>>) -> Self {
        Self {
            inner,
            limited: budget.as_ref().map(|budget| {
                Box::new(PendingRead {
                    budget: Arc::clone(budget),
                    wake: Box::pin(sleep_until(Instant::now())),
                    data: [0; RELAY_BUFFER_BYTES],
                    offset: 0,
                    end: 0,
                })
            }),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DownloadStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(read) = &mut this.limited else {
            return Pin::new(&mut this.inner).poll_read(cx, dst);
        };
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if read.offset == read.end {
            let mut buf = ReadBuf::new(&mut read.data);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf))?;
            let size = buf.filled().len();
            if size == 0 {
                return Poll::Ready(Ok(()));
            }
            read.offset = 0;
            read.end = size;
            let deadline = read.budget.reserve(size);
            if deadline > Instant::now() {
                read.wake.as_mut().reset(deadline);
            }
        }
        if read.offset == 0 && read.wake.deadline() > Instant::now() {
            ready!(read.wake.as_mut().poll(cx));
        }
        let n = dst.remaining().min(read.end - read.offset);
        dst.put_slice(&read.data[read.offset..read.offset + n]);
        read.offset += n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DownloadStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::timeout;

    #[tokio::test]
    async fn cancelled_reads_keep_bytes_and_allow_writes_while_paced() {
        let budget = DownloadBudget::new(64);
        let (socket, mut remote) = duplex(32_768);
        let mut stream = DownloadStream::new(socket, &budget);
        let data: Vec<u8> = (0..16_384).map(|n| n as u8).collect();
        remote.write_all(&data).await.unwrap();
        remote.shutdown().await.unwrap();
        let mut first = vec![0; 8192];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, &data[..8192]);
        assert!(
            timeout(Duration::from_millis(10), stream.read_u8())
                .await
                .is_err()
        );
        stream.write_all(b"ack").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        remote.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"ack");
        let mut tail = Vec::new();
        let mut small = [0; 39];
        loop {
            let n = stream.read(&mut small).await.unwrap();
            if n == 0 {
                break;
            }
            tail.extend_from_slice(&small[..n]);
        }
        assert_eq!(tail, data[8192..]);
    }

    #[tokio::test]
    async fn zero_has_no_buffer_and_no_rate_limit() {
        let (socket, mut remote) = duplex(16);
        let mut stream = DownloadStream::new(socket, &DownloadBudget::new(0));
        assert!(stream.limited.is_none());
        remote.write_all(b"ok").await.unwrap();
        let mut result = [0; 2];
        stream.read_exact(&mut result).await.unwrap();
        assert_eq!(&result, b"ok");
    }
}
