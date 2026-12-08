//! A frame header announcing more than the message limit is refused on the
//! header, before its payload is buffered, even when the frame limit is looser.

use std::time::{Duration, Instant};

use futures_util::StreamExt;
use midnight_node::{Client, Error, Timeouts, WebSocketLimits};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

/// Serves one connection that answers the first request with the header of
/// an 8 MiB text frame, 4 KiB of its payload, and then nothing.
async fn stalling_node() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let Some(Ok(Message::Text(_))) = ws.next().await else {
            return;
        };

        let tcp = ws.get_mut();
        let mut frame = vec![0x81, 127];
        frame.extend_from_slice(&(8u64 << 20).to_be_bytes());
        frame.extend_from_slice(&[b'x'; 4096]);
        if tcp.write_all(&frame).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    });

    url
}

#[tokio::test]
async fn message_limit_refuses_an_oversized_frame_header_without_waiting_for_its_payload() {
    for max_frame_size in [None, Some(16 << 20)] {
        let url = stalling_node().await;
        let timeouts = Timeouts {
            answer: Duration::from_secs(30),
            ..Timeouts::default()
        };
        let limits = WebSocketLimits {
            max_message_size: Some(1024),
            max_frame_size,
        };
        let mut client = Client::connect_with_config(&url, timeouts, limits)
            .await
            .unwrap();

        let started = Instant::now();
        let refused = tokio::time::timeout(Duration::from_secs(5), client.block_hash(0))
            .await
            .expect("the oversized frame is refused on its header, not waited out");
        assert!(
            matches!(refused, Err(Error::Connection(_))),
            "expected Error::Connection with max_frame_size {max_frame_size:?}, got {refused:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
