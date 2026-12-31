use parsa::outbound::relay_bidirectional_idle;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, duplex};
use tokio::sync::{Notify, watch};
use tokio::time::timeout;

#[tokio::test]
async fn flushes_final_fragment_before_waiting_for_reply() {
    let (mut client, mut a) = duplex(128);
    let (backend, mut peer) = duplex(128);
    let mut b = BufWriter::with_capacity(64, backend);
    let (_tx, rx) = watch::channel(false);
    let relay = relay_bidirectional_idle(
        &mut a,
        &mut b,
        Duration::from_secs(60),
        rx,
        Arc::new(Notify::new()),
        |_| {},
    );
    let exchange = async {
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        peer.write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        client.shutdown().await.unwrap();
        peer.shutdown().await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        let (bytes, ()) = tokio::join!(relay, exchange);
        assert_eq!(bytes, 8);
    })
    .await
    .expect("relay buffered a request indefinitely");
}

async fn download(size: usize, capacity: usize) {
    let (mut client, mut a) = duplex(capacity);
    let (mut b, mut peer) = duplex(65536);
    let (_tx, rx) = watch::channel(false);
    let count = std::cell::Cell::new(0u64);
    let relay = relay_bidirectional_idle(
        &mut a,
        &mut b,
        Duration::from_secs(30),
        rx,
        Arc::new(Notify::new()),
        |n| count.set(count.get() + n),
    );
    let receive = async {
        client.write_all(b"get").await.unwrap();
        client.shutdown().await.unwrap();
        let mut buf = vec![0u8; 32768];
        let mut total = 0usize;
        loop {
            let n = client.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            for (offset, &byte) in buf[..n].iter().enumerate() {
                assert_eq!(byte, (total + offset) as u8);
            }
            total += n;
        }
        assert_eq!(total, size);
    };
    let send = async {
        let mut request = Vec::new();
        peer.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"get");
        let block: Vec<_> = (0..32768).map(|i| i as u8).collect();
        let mut left = size;
        while left > 0 {
            let n = left.min(block.len());
            peer.write_all(&block[..n]).await.unwrap();
            left -= n;
        }
        peer.shutdown().await.unwrap();
    };
    let (transferred, (), ()) = tokio::join!(relay, receive, send);
    assert_eq!(transferred, size as u64 + 3);
    assert_eq!(count.get(), transferred);
}

#[tokio::test]
async fn concurrent_downloads_preserve_bytes_across_half_close_and_partial_writes() {
    timeout(Duration::from_secs(30), async {
        tokio::join!(
            download(4_194_305, 65536),
            download(2_097_151, 4093),
            download(1_048_577, 257),
            download(65_535, 17),
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn progress_extends_idle_deadline_then_silence_releases_both_ends() {
    let (mut client, mut a) = duplex(64);
    let (mut b, mut peer) = duplex(64);
    let (_tx, rx) = watch::channel(false);
    let idle = Duration::from_millis(500);
    let relay = relay_bidirectional_idle(&mut a, &mut b, idle, rx, Arc::new(Notify::new()), |_| {});
    let traffic = async {
        for i in 0u8..5 {
            tokio::time::sleep(Duration::from_millis(135)).await;
            peer.write_u8(i).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), i);
        }
        tokio::time::Instant::now()
    };
    timeout(Duration::from_secs(5), async {
        let (n, last) = tokio::join!(relay, traffic);
        assert_eq!(n, 5);
        assert!(last.elapsed() >= idle - Duration::from_millis(50));
    })
    .await
    .unwrap();
}
