//! A JSON-RPC reply whose `error` is `null` carries no error: it must then
//! carry a `result`, like any other reply.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use midnight_node::{Client, Error};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const WAIT: Duration = Duration::from_secs(10);

/// Starts a node that answers every request with `reply`, given the request's
/// id.
async fn node(reply: fn(&Value) -> Value) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();

        while let Some(Ok(Message::Text(text))) = socket.next().await {
            let request: Value = serde_json::from_str(&text).unwrap();
            let answer = reply(&request["id"]).to_string();
            if socket.send(Message::text(answer)).await.is_err() {
                return;
            }
        }
    });

    url
}

async fn block_hash(reply: fn(&Value) -> Value) -> Result<Option<[u8; 32]>, Error> {
    let url = node(reply).await;
    let mut client = Client::connect(&url).await.unwrap();

    tokio::time::timeout(WAIT, client.block_hash(1))
        .await
        .unwrap()
}

#[tokio::test]
async fn a_null_error_without_a_result_is_a_shape_error() {
    let answer = block_hash(|id| json!({ "jsonrpc": "2.0", "id": id, "error": null })).await;

    assert!(matches!(answer, Err(Error::Shape(_))), "{answer:?}");
}

#[tokio::test]
async fn a_null_error_beside_a_result_is_no_error() {
    let hash = format!("0x{}", "ab".repeat(32));
    let answer = block_hash(|id| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": format!("0x{}", "ab".repeat(32)),
            "error": null,
        })
    })
    .await
    .unwrap();

    assert_eq!(answer.map(|h| format!("0x{}", hex::encode(h))), Some(hash));
}

#[tokio::test]
async fn a_real_error_is_still_a_rejection() {
    let answer = block_hash(|id| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": "no" },
        })
    })
    .await;

    assert!(
        matches!(&answer, Err(Error::Rejected { message, .. }) if message == "no"),
        "{answer:?}"
    );
}
