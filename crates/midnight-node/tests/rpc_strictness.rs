//! Contract and adversarial scripted WebSocket node tests for issue #13:
//! - Missing both `"result"` and `"error"` on a JSON-RPC reply returns
//!   `Error::Shape` across `Client` methods instead of defaulting to `null`.
//! - Explicit `"result": null` remains valid for nullable RPC calls
//!   (`block_hash`, `header`, `block_if_kept`, `events`).
//! - Repeated `"0x0x..."` hex prefixes are rejected by `Client::metadata`,
//!   `Client::events`, hash responses, and JSON headers/blocks.
//! - Malformed SCALE in JSON digest logs or extrinsics is mapped to
//!   `Error::Shape` by `Client::header`, `Client::block_if_kept`, and
//!   `Client::next_head`.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use midnight_node::{Block, Client, Error, Hash, Header, Timeouts};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const WAIT: Duration = Duration::from_secs(10);
const ZERO_HASH_HEX: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
const MNSV_LOG_HEX: &str = "0x044d4e535610cc881e00";

type ReplyFn = Arc<dyn Fn(&Value) -> Vec<Value> + Send + Sync>;

async fn start_scripted_node(
    handler: impl Fn(&Value) -> Vec<Value> + Send + Sync + 'static,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let handler: ReplyFn = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(frame)) = ws.next().await {
                    let Message::Text(text) = frame else {
                        continue;
                    };
                    let request: Value = serde_json::from_str(&text).unwrap();
                    for reply in handler(&request) {
                        if ws.send(Message::text(reply.to_string())).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });

    url
}

async fn connect_fast(url: &str) -> Client {
    let timeouts = Timeouts {
        connect: Duration::from_secs(5),
        answer: Duration::from_secs(5),
        head: Duration::from_secs(5),
    };
    tokio::time::timeout(WAIT, Client::connect_with_timeouts(url, timeouts))
        .await
        .expect("timed out connecting to scripted node")
        .expect("failed to connect to scripted node")
}

fn assert_shape<T: std::fmt::Debug>(result: Result<T, Error>, context: &str) {
    match result {
        Err(Error::Shape(_)) => {}
        other => panic!("expected Error::Shape for {context}, got {other:?}"),
    }
}

fn header_json(number: &str, logs: &[&str]) -> Value {
    json!({
        "parentHash": ZERO_HASH_HEX,
        "number": number,
        "stateRoot": ZERO_HASH_HEX,
        "extrinsicsRoot": ZERO_HASH_HEX,
        "digest": { "logs": logs },
    })
}

fn block_json(header: Value, extrinsics: &[&str]) -> Value {
    json!({
        "block": {
            "header": header,
            "extrinsics": extrinsics,
        },
        "justifications": null,
    })
}

fn header_with_raw_digest(number: u64, digest: Vec<Vec<u8>>) -> Header {
    Header {
        parent_hash: [0u8; 32],
        number,
        state_root: [0u8; 32],
        extrinsics_root: [0u8; 32],
        digest,
    }
}

#[tokio::test]
async fn missing_result_and_error_returns_shape_error_across_client_methods() {
    // Reply with neither `"result"` nor `"error"`.
    let bare_url = start_scripted_node(|req| {
        vec![json!({
            "jsonrpc": "2.0",
            "id": req["id"],
        })]
    })
    .await;

    let mut client = connect_fast(&bare_url).await;
    let hash: Hash = [0x11; 32];

    assert_shape(
        tokio::time::timeout(WAIT, client.block_hash(0))
            .await
            .unwrap(),
        "block_hash without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.header(&hash))
            .await
            .unwrap(),
        "header without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.block_if_kept(&hash))
            .await
            .unwrap(),
        "block_if_kept without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.block(&hash))
            .await
            .unwrap(),
        "block without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.events(&hash))
            .await
            .unwrap(),
        "events without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.metadata(&hash))
            .await
            .unwrap(),
        "metadata without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.runtime_version(&hash))
            .await
            .unwrap(),
        "runtime_version without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.finalized_head())
            .await
            .unwrap(),
        "finalized_head without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.subscribe_new_heads())
            .await
            .unwrap(),
        "subscribe_new_heads without result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.subscribe_finalized_heads())
            .await
            .unwrap(),
        "subscribe_finalized_heads without result",
    );

    // Reply with an unrelated extra key, still missing both `"result"` and `"error"`.
    let extra_field_url = start_scripted_node(|req| {
        vec![json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "payload": "0x00",
        })]
    })
    .await;

    let mut extra_client = connect_fast(&extra_field_url).await;
    assert_shape(
        tokio::time::timeout(WAIT, extra_client.block_hash(1))
            .await
            .unwrap(),
        "block_hash with unrelated key and no result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, extra_client.block_if_kept(&hash))
            .await
            .unwrap(),
        "block_if_kept with unrelated key and no result",
    );
    assert_shape(
        tokio::time::timeout(WAIT, extra_client.events(&hash))
            .await
            .unwrap(),
        "events with unrelated key and no result",
    );
}

#[tokio::test]
async fn explicit_null_result_remains_valid_and_rpc_error_remains_rejected() {
    let null_url = start_scripted_node(|req| {
        vec![json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": null,
        })]
    })
    .await;

    let mut client = connect_fast(&null_url).await;
    let hash: Hash = [0x22; 32];

    assert_eq!(
        tokio::time::timeout(WAIT, client.block_hash(999))
            .await
            .unwrap()
            .unwrap(),
        None,
        "explicit result: null must still yield None for block_hash"
    );
    assert_eq!(
        tokio::time::timeout(WAIT, client.header(&hash))
            .await
            .unwrap()
            .unwrap(),
        None,
        "explicit result: null must still yield None for header"
    );
    assert_eq!(
        tokio::time::timeout(WAIT, client.block_if_kept(&hash))
            .await
            .unwrap()
            .unwrap(),
        None,
        "explicit result: null must still yield None for block_if_kept"
    );
    assert_eq!(
        tokio::time::timeout(WAIT, client.events(&hash))
            .await
            .unwrap()
            .unwrap(),
        vec![0x00],
        "explicit result: null must still yield [0x00] for events"
    );

    // Control: a JSON-RPC error without `"result"` must still map to Error::Rejected.
    let error_url = start_scripted_node(|req| {
        vec![json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "error": { "code": -32000, "message": "state pruned" },
        })]
    })
    .await;
    let mut err_client = connect_fast(&error_url).await;
    let err = tokio::time::timeout(WAIT, err_client.events(&hash))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(err, Error::Rejected { .. }),
        "expected Error::Rejected for JSON-RPC error reply, got {err:?}"
    );
}

#[tokio::test]
async fn repeated_0x_prefix_is_rejected_for_metadata_events_hashes_and_blocks() {
    let hash_bad_meta: Hash = [0x01; 32];
    let hash_good_meta: Hash = [0x02; 32];
    let hash_bad_events: Hash = [0x03; 32];
    let hash_good_events: Hash = [0x04; 32];
    let hash_bad_events_empty: Hash = [0x05; 32];

    let expected_block_hash: Hash = [0xab; 32];
    let good_hash_hex = format!("0x{}", hex::encode(expected_block_hash));
    let double_hash_hex = format!("0x0x{}", hex::encode(expected_block_hash));

    // Precompute matching hashes for the 0x0x header/block cases so rejection
    // happens on 0x0x parsing rather than hash mismatch.
    let valid_header = header_with_raw_digest(1, vec![vec![0x08]]);
    let valid_header_hash = valid_header.hash();
    let valid_header_hash_hex = format!("0x{}", hex::encode(valid_header_hash));

    let valid_digest_header = header_with_raw_digest(2, vec![vec![0x08]]);
    let valid_digest_header_hash = valid_digest_header.hash();
    let valid_digest_header_hash_hex = format!("0x{}", hex::encode(valid_digest_header_hash));

    let bad_meta_hex = format!("0x{}", hex::encode(hash_bad_meta));
    let good_meta_hex = format!("0x{}", hex::encode(hash_good_meta));
    let bad_events_hex = format!("0x{}", hex::encode(hash_bad_events));
    let good_events_hex = format!("0x{}", hex::encode(hash_good_events));
    let bad_events_empty_hex = format!("0x{}", hex::encode(hash_bad_events_empty));

    let url = start_scripted_node(move |req| {
        let method = req["method"].as_str().unwrap();
        let result = match method {
            "state_getMetadata" => {
                let param = req["params"][0].as_str().unwrap();
                if param == bad_meta_hex {
                    json!("0x0xdeadbeef")
                } else if param == good_meta_hex {
                    json!("0xdeadbeef")
                } else {
                    json!("0x0x")
                }
            }
            "state_getStorage" => {
                let param = req["params"][1].as_str().unwrap();
                if param == bad_events_hex {
                    json!("0x0xdeadbeef")
                } else if param == bad_events_empty_hex {
                    json!("0x0x00")
                } else if param == good_events_hex {
                    json!("0x0401")
                } else {
                    Value::Null
                }
            }
            "chain_getBlockHash" => match req["params"][0].as_u64() {
                Some(1) => json!(double_hash_hex),
                _ => json!(good_hash_hex),
            },
            "chain_getFinalizedHead" => json!(double_hash_hex),
            "chain_getHeader" => {
                let param = req["params"][0].as_str().unwrap();
                if param == valid_header_hash_hex {
                    header_json("0x0x1", &["0x08"])
                } else if param == valid_digest_header_hash_hex {
                    header_json("0x2", &["0x0x08"])
                } else {
                    Value::Null
                }
            }
            "chain_getBlock" => block_json(header_json("0x1", &["0x08"]), &["0x0x0c040102"]),
            _ => Value::Null,
        };

        vec![json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": result,
        })]
    })
    .await;

    let mut client = connect_fast(&url).await;

    // Metadata: 0x0x rejected, single 0x accepted.
    assert_shape(
        tokio::time::timeout(WAIT, client.metadata(&hash_bad_meta))
            .await
            .unwrap(),
        "metadata with 0x0x prefix",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.metadata(&[0x99; 32]))
            .await
            .unwrap(),
        "metadata with bare 0x0x",
    );
    assert_eq!(
        tokio::time::timeout(WAIT, client.metadata(&hash_good_meta))
            .await
            .unwrap()
            .unwrap(),
        vec![0xde, 0xad, 0xbe, 0xef]
    );

    // Events: 0x0x rejected, single 0x accepted.
    assert_shape(
        tokio::time::timeout(WAIT, client.events(&hash_bad_events))
            .await
            .unwrap(),
        "events with 0x0xdeadbeef",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.events(&hash_bad_events_empty))
            .await
            .unwrap(),
        "events with 0x0x00",
    );
    assert_eq!(
        tokio::time::timeout(WAIT, client.events(&hash_good_events))
            .await
            .unwrap()
            .unwrap(),
        vec![0x04, 0x01]
    );

    // Block hash and finalized head: 0x0x rejected, single 0x accepted.
    assert_shape(
        tokio::time::timeout(WAIT, client.block_hash(1))
            .await
            .unwrap(),
        "block_hash with 0x0x",
    );
    assert_eq!(
        tokio::time::timeout(WAIT, client.block_hash(2))
            .await
            .unwrap()
            .unwrap(),
        Some(expected_block_hash)
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.finalized_head())
            .await
            .unwrap(),
        "finalized_head with 0x0x",
    );

    // Header and block: 0x0x in number, digest log, and extrinsic rejected.
    assert_shape(
        tokio::time::timeout(WAIT, client.header(&valid_header_hash))
            .await
            .unwrap(),
        "header with 0x0x number",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.header(&valid_digest_header_hash))
            .await
            .unwrap(),
        "header with 0x0x digest log",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.block_if_kept(&valid_header_hash))
            .await
            .unwrap(),
        "block_if_kept with 0x0x extrinsic",
    );
}

#[tokio::test]
async fn client_maps_malformed_scale_in_json_header_and_block_to_shape_error() {
    // Construct hashes matching the exact malformed SCALE headers/blocks so
    // Client::header and Client::block_if_kept would succeed if from_json
    // skipped SCALE validation.
    let bad_kind_header = header_with_raw_digest(1, vec![vec![0x07, 0x00]]);
    let bad_kind_hash = bad_kind_header.hash();
    let bad_kind_hex = format!("0x{}", hex::encode(bad_kind_hash));

    let trailing_log_header = header_with_raw_digest(2, vec![vec![0x08, 0x00]]);
    let trailing_log_hash = trailing_log_header.hash();
    let trailing_log_hex = format!("0x{}", hex::encode(trailing_log_hash));

    let truncated_ext_block = Block {
        header: header_with_raw_digest(3, vec![hex::decode("044d4e535610cc881e00").unwrap()]),
        extrinsics: vec![vec![0x0c, 0x01, 0x02]],
    };
    let truncated_ext_hash = truncated_ext_block.hash();
    let truncated_ext_hex = format!("0x{}", hex::encode(truncated_ext_hash));

    let trailing_ext_block = Block {
        header: header_with_raw_digest(4, vec![hex::decode("044d4e535610cc881e00").unwrap()]),
        extrinsics: vec![vec![0x04, 0xaa, 0xbb]],
    };
    let trailing_ext_hash = trailing_ext_block.hash();
    let trailing_ext_hex = format!("0x{}", hex::encode(trailing_ext_hash));

    let good_block = Block {
        header: header_with_raw_digest(5, vec![hex::decode("044d4e535610cc881e00").unwrap()]),
        extrinsics: vec![vec![0x0c, 0x04, 0x01, 0x02]],
    };
    let good_hash = good_block.hash();
    let good_hex = format!("0x{}", hex::encode(good_hash));

    let url = start_scripted_node(move |req| {
        let method = req["method"].as_str().unwrap();
        match method {
            "chain_getHeader" => {
                let param = req["params"][0].as_str().unwrap();
                let result = if param == bad_kind_hex {
                    header_json("0x1", &["0x0700"])
                } else if param == trailing_log_hex {
                    header_json("0x2", &["0x0800"])
                } else {
                    Value::Null
                };
                vec![json!({ "jsonrpc": "2.0", "id": req["id"], "result": result })]
            }
            "chain_getBlock" => {
                let param = req["params"][0].as_str().unwrap();
                let result = if param == truncated_ext_hex {
                    block_json(header_json("0x3", &[MNSV_LOG_HEX]), &["0x0c0102"])
                } else if param == trailing_ext_hex {
                    block_json(header_json("0x4", &[MNSV_LOG_HEX]), &["0x04aabb"])
                } else if param == good_hex {
                    block_json(header_json("0x5", &[MNSV_LOG_HEX]), &["0x0c040102"])
                } else {
                    Value::Null
                };
                vec![json!({ "jsonrpc": "2.0", "id": req["id"], "result": result })]
            }
            "chain_subscribeNewHeads" => vec![
                json!({ "jsonrpc": "2.0", "id": req["id"], "result": "sub-1" }),
                json!({
                    "jsonrpc": "2.0",
                    "method": "chain_newHead",
                    "params": {
                        "subscription": "sub-1",
                        "result": header_json("0x1", &["0x0700"]),
                    }
                }),
            ],
            _ => vec![json!({ "jsonrpc": "2.0", "id": req["id"], "result": null })],
        }
    })
    .await;

    let mut client = connect_fast(&url).await;

    assert_shape(
        tokio::time::timeout(WAIT, client.header(&bad_kind_hash))
            .await
            .unwrap(),
        "header with unknown digest log kind 0x07",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.header(&trailing_log_hash))
            .await
            .unwrap(),
        "header with trailing byte on RuntimeEnvironmentUpdated log",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.block_if_kept(&truncated_ext_hash))
            .await
            .unwrap(),
        "block_if_kept with truncated extrinsic",
    );
    assert_shape(
        tokio::time::timeout(WAIT, client.block_if_kept(&trailing_ext_hash))
            .await
            .unwrap(),
        "block_if_kept with trailing byte on extrinsic",
    );

    // Control: valid SCALE header and extrinsic succeed and round-trip cleanly.
    let fetched = tokio::time::timeout(WAIT, client.block_if_kept(&good_hash))
        .await
        .unwrap()
        .unwrap()
        .expect("control block must be present");
    assert_eq!(fetched, good_block);
    assert_eq!(Block::decode(&fetched.encode()).unwrap(), fetched);

    // Subscription head notification with malformed SCALE digest log must also fail with Error::Shape.
    tokio::time::timeout(WAIT, client.subscribe_new_heads())
        .await
        .unwrap()
        .unwrap();
    assert_shape(
        tokio::time::timeout(WAIT, client.next_head())
            .await
            .unwrap(),
        "next_head notification with unknown digest log kind",
    );
}
