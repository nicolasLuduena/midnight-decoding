//! A head the node announced just before hanging up is still handed over, and
//! the lost connection is reported by the next call instead.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use midnight_node::{Client, Error, Header, Timeouts};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;

fn header() -> Value {
    json!({
        "parentHash": format!("0x{}", "00".repeat(32)),
        "number": "0x1",
        "stateRoot": format!("0x{}", "11".repeat(32)),
        "extrinsicsRoot": format!("0x{}", "22".repeat(32)),
        "digest": { "logs": [] }
    })
}

/// How the scripted node ends the connection after announcing one head.
#[derive(Clone, Copy)]
enum Ending {
    /// Drop the TCP connection without a closing handshake.
    HangUp,
    /// Send a WebSocket `Close` frame but keep the TCP connection open.
    CloseKeepingTcpOpen,
}

/// Connects and subscribes a client to a node that announces one head and
/// then ends the connection as `ending` says. Returns once the node has sent
/// everything, so the head and the ending are both on the wire.
async fn client_after(ending: Ending) -> Client {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let (sent_tx, sent_rx) = oneshot::channel();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();

        let Some(Ok(Message::Text(text))) = ws.next().await else {
            return;
        };
        let request: Value = serde_json::from_str(&text).unwrap();
        let answer = json!({ "jsonrpc": "2.0", "id": request["id"], "result": "sub-1" });
        ws.send(Message::text(answer.to_string())).await.unwrap();

        let head = json!({
            "jsonrpc": "2.0",
            "method": "chain_newHead",
            "params": { "subscription": "sub-1", "result": header() }
        });
        ws.send(Message::text(head.to_string())).await.unwrap();

        match ending {
            Ending::HangUp => {
                drop(ws);
                let _ = sent_tx.send(());
            }
            Ending::CloseKeepingTcpOpen => {
                ws.send(Message::Close(None)).await.unwrap();
                let _ = sent_tx.send(());
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(ws);
            }
        }
    });

    let timeouts = Timeouts {
        head: Duration::from_secs(30),
        ..Timeouts::default()
    };
    let mut client = Client::connect_with_timeouts(&url, timeouts).await.unwrap();
    client.subscribe_new_heads().await.unwrap();
    sent_rx.await.unwrap();
    // Let the ending reach the client's socket after the head.
    tokio::time::sleep(Duration::from_millis(50)).await;
    client
}

async fn assert_head_then_lost_connection(mut client: Client) {
    let head = tokio::time::timeout(Duration::from_secs(5), client.next_head())
        .await
        .unwrap()
        .expect("the head sent before the connection ended is handed over");
    assert_eq!(head.hash(), Header::from_json(&header()).unwrap().hash());

    // Well under the 30 s head timeout: the ending is reported, not waited out.
    let lost = tokio::time::timeout(Duration::from_secs(2), client.next_head())
        .await
        .expect("the lost connection is reported at once, not after the head timeout");
    assert!(
        matches!(lost, Err(Error::Connection(_))),
        "expected the lost connection on the next call, got {lost:?}"
    );
}

#[tokio::test]
async fn next_head_hands_over_a_head_sent_right_before_the_node_hangs_up() {
    assert_head_then_lost_connection(client_after(Ending::HangUp).await).await;
}

#[tokio::test]
async fn next_head_hands_over_a_head_sent_right_before_the_node_closes_the_websocket() {
    assert_head_then_lost_connection(client_after(Ending::CloseKeepingTcpOpen).await).await;
}

#[tokio::test]
async fn newest_head_reports_a_close_that_followed_the_head_it_handed_over() {
    let mut client = client_after(Ending::CloseKeepingTcpOpen).await;

    assert!(client.newest_head().unwrap().is_some());
    let lost = client.newest_head();
    assert!(
        matches!(lost, Err(Error::Connection(_))),
        "expected the close to be reported, got {lost:?}"
    );
}
