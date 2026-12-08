//! A head the node announced just before hanging up is still handed over, and
//! the lost connection is reported by the next call instead.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use midnight_node::{Client, Error, Header, Timeouts};
use serde_json::{Value, json};
use tokio::net::TcpListener;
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

#[tokio::test]
async fn next_head_hands_over_a_head_sent_right_before_the_node_hangs_up() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());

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
        // Hang up without a closing handshake.
    });

    let timeouts = Timeouts {
        head: Duration::from_secs(3),
        ..Timeouts::default()
    };
    let mut client = Client::connect_with_timeouts(&url, timeouts).await.unwrap();
    client.subscribe_new_heads().await.unwrap();

    let head = tokio::time::timeout(Duration::from_secs(5), client.next_head())
        .await
        .unwrap()
        .expect("the head sent before hanging up is handed over");
    assert_eq!(head.hash(), Header::from_json(&header()).unwrap().hash());

    let lost = tokio::time::timeout(Duration::from_secs(5), client.next_head())
        .await
        .unwrap();
    assert!(
        matches!(lost, Err(Error::Connection(_))),
        "expected the lost connection on the next call, got {lost:?}"
    );
}
