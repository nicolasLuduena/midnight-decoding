//! Contract and adversarial integration tests for issue #10:
//! - Explicit `Message::Pong` flush on `Message::Ping` while `Client::next_head` is idle.
//! - Bounded `Follower::metadata_cache` eviction (`max_cached_metadata`, `DEFAULT_MAX_CACHED_METADATA`).
//! - Configurable WebSocket message and frame size limits (`WebSocketLimits`,
//!   `Client::connect_with_config`, `FollowerConfig::websocket_limits`) while preserving
//!   `Client::connect` and `Client::connect_with_timeouts`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use midnight_node::{
    BlockRef, Client, DEFAULT_MAX_CACHED_METADATA, EVENTS_STORAGE_KEY, Error, FollowError,
    FollowEvent, Follower, FollowerConfig, Header, Network, RetryPolicy, Start, Timeouts,
    WebSocketLimits, parse_hash,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;

const WAIT: Duration = Duration::from_secs(10);

fn version_log(version: u32) -> String {
    format!("0x044d4e535610{}", hex::encode(version.to_le_bytes()))
}

fn chain_with_versions(versions: &[u32]) -> Vec<Value> {
    let mut parent = format!("0x{}", "00".repeat(32));
    let mut chain = Vec::with_capacity(versions.len());

    for (i, &version) in versions.iter().enumerate() {
        let height = i as u64;
        let header = json!({
            "parentHash": parent,
            "number": format!("0x{height:x}"),
            "stateRoot": format!("0x{}", "11".repeat(32)),
            "extrinsicsRoot": format!("0x{}", "22".repeat(32)),
            "digest": { "logs": [version_log(version)] }
        });

        let hash = Header::from_json(&header).unwrap().hash();
        let hash = format!("0x{}", hex::encode(hash));

        // Block `i`'s post-block state is what block `i + 1` is built on.
        let state_version = versions.get(i + 1).copied().unwrap_or(version);

        let block = json!({
            "height": height,
            "hash": hash,
            "state_version": state_version,
            "chain_getBlock": {
                "block": { "header": header, "extrinsics": [] },
                "justifications": null
            }
        });

        chain.push(block);
        parent = hash;
    }

    chain
}

fn block_ref_of(entry: &Value) -> BlockRef {
    BlockRef {
        height: entry["height"].as_u64().unwrap(),
        hash: parse_hash(entry["hash"].as_str().unwrap()).unwrap(),
    }
}

fn error_answer(request: &Value, code: i64, message: &str) -> Message {
    Message::text(
        json!({
            "jsonrpc": "2.0",
            "id": request["id"],
            "error": { "code": code, "message": message }
        })
        .to_string(),
    )
}

fn head_notification(method: &str, block: &Value) -> Message {
    let header = block["chain_getBlock"]["block"]["header"].clone();
    Message::text(
        json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": { "subscription": "sub-1", "result": header }
        })
        .to_string(),
    )
}

#[derive(Clone, Default)]
struct Requests(Arc<Mutex<Vec<Value>>>);

impl Requests {
    fn count_method(&self, method: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|req| req["method"] == method)
            .count()
    }
}

type MetadataFn = Arc<dyn Fn(u32) -> Vec<u8> + Send + Sync>;

struct ScriptedNode {
    url: String,
    requests: Requests,
}

impl ScriptedNode {
    async fn start(blocks: Vec<Value>, heads: Vec<Value>) -> Self {
        let metadata_fn: MetadataFn =
            Arc::new(|version| format!("metadata-v{version}").into_bytes());
        Self::start_with_metadata(blocks, heads, metadata_fn).await
    }

    async fn start_with_metadata(
        blocks: Vec<Value>,
        heads: Vec<Value>,
        metadata_fn: MetadataFn,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let requests = Requests::default();

        let genesis_hex = blocks[0]["hash"].as_str().unwrap().to_owned();
        let blocks = Arc::new(blocks);
        let heads = Arc::new(heads);
        let req_log = requests.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let genesis_hex = genesis_hex.clone();
                let blocks = Arc::clone(&blocks);
                let heads = Arc::clone(&heads);
                let metadata_fn = Arc::clone(&metadata_fn);
                let req_log = req_log.clone();

                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };

                    while let Some(Ok(frame)) = ws.next().await {
                        let Message::Text(text) = frame else {
                            continue;
                        };
                        let request: Value = serde_json::from_str(&text).unwrap();
                        req_log.0.lock().unwrap().push(request.clone());

                        let method = request["method"].as_str().unwrap();
                        let reply = build_answer(&genesis_hex, &blocks, &metadata_fn, &request);
                        if ws.send(reply).await.is_err() {
                            break;
                        }

                        if method == "chain_subscribeNewHeads"
                            || method == "chain_subscribeFinalizedHeads"
                        {
                            let notif = if method == "chain_subscribeFinalizedHeads" {
                                "chain_finalizedHead"
                            } else {
                                "chain_newHead"
                            };
                            for head in heads.iter() {
                                if ws.send(head_notification(notif, head)).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });

        Self { url, requests }
    }
}

fn build_answer(
    genesis_hex: &str,
    blocks: &[Value],
    metadata_fn: &MetadataFn,
    request: &Value,
) -> Message {
    let state_version = || {
        blocks
            .iter()
            .find(|b| b["hash"] == request["params"][0])
            .and_then(|b| b["state_version"].as_u64())
            .map_or(1, |v| v as u32)
    };

    let result = match request["method"].as_str().unwrap() {
        "chain_subscribeNewHeads" | "chain_subscribeFinalizedHeads" => json!("sub-1"),
        "chain_getFinalizedHead" => blocks
            .last()
            .map_or_else(|| json!(genesis_hex), |b| b["hash"].clone()),
        "chain_getHeader" => blocks
            .iter()
            .find(|b| b["hash"] == request["params"][0])
            .map_or(Value::Null, |b| {
                b["chain_getBlock"]["block"]["header"].clone()
            }),
        "chain_getBlock" => blocks
            .iter()
            .find(|b| b["hash"] == request["params"][0])
            .map_or(Value::Null, |b| b["chain_getBlock"].clone()),
        "chain_getBlockHash" => {
            let height = request["params"][0].as_u64();
            match blocks.iter().find(|b| b["height"].as_u64() == height) {
                Some(block) => block["hash"].clone(),
                None if height == Some(0) => json!(genesis_hex),
                None => Value::Null,
            }
        }
        "state_getRuntimeVersion" => {
            json!({ "specName": "midnight", "specVersion": state_version() })
        }
        "state_getMetadata" => {
            json!(format!("0x{}", hex::encode(metadata_fn(state_version()))))
        }
        "state_getStorage" => {
            if request["params"][0] != EVENTS_STORAGE_KEY {
                return error_answer(request, -32602, "unknown storage key");
            }
            match blocks.iter().find(|b| b["hash"] == request["params"][1]) {
                Some(block) => block.get("events").cloned().unwrap_or(Value::Null),
                None => return error_answer(request, 4003, "Unknown block"),
            }
        }
        _ => return error_answer(request, -32601, "Method not found"),
    };

    Message::text(
        json!({
            "jsonrpc": "2.0",
            "id": request["id"],
            "result": result
        })
        .to_string(),
    )
}

fn fast_config(url: &str, network: Network, start: Start) -> FollowerConfig {
    let mut cfg = FollowerConfig::new(url, network);
    cfg.start = start;
    cfg.retry = RetryPolicy {
        initial_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(50),
        max_retries: Some(3),
        ..RetryPolicy::default()
    };
    cfg.timeouts = Timeouts {
        connect: Duration::from_secs(5),
        answer: Duration::from_secs(5),
        head: Duration::from_secs(5),
    };
    cfg
}

async fn next_event(follower: &mut Follower) -> FollowEvent {
    tokio::time::timeout(WAIT, follower.next())
        .await
        .expect("timed out waiting for follower event")
        .expect("follower returned unexpected error")
}

#[tokio::test]
async fn client_flushes_pong_on_ping_while_next_head_is_idle() {
    let chain = chain_with_versions(&[1, 1]);
    let expected_block = chain[1].clone();
    let expected_hash = block_ref_of(&expected_block).hash;
    let ping_payload = vec![0x00, 0xde, 0xad, 0xbe, 0xef, 0x42, 0xff];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());

    let (subscribed_tx, subscribed_rx) = oneshot::channel::<()>();
    let (verdict_tx, verdict_rx) = oneshot::channel::<Result<(), String>>();

    let server_payload = ping_payload.clone();
    let server_block = expected_block.clone();
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            let _ = verdict_tx.send(Err("server failed to accept connection".into()));
            return;
        };
        let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
            let _ = verdict_tx.send(Err("websocket handshake failed".into()));
            return;
        };

        // Expect `chain_subscribeNewHeads` and answer with a subscription id.
        let Some(Ok(Message::Text(text))) = ws.next().await else {
            let _ = verdict_tx.send(Err("expected subscribe request".into()));
            return;
        };
        let request: Value = serde_json::from_str(&text).unwrap();
        if request["method"] != "chain_subscribeNewHeads" {
            let _ = verdict_tx.send(Err(format!("unexpected method: {}", request["method"])));
            return;
        }
        let sub_reply = Message::text(
            json!({
                "jsonrpc": "2.0",
                "id": request["id"],
                "result": "sub-1"
            })
            .to_string(),
        );
        if ws.send(sub_reply).await.is_err() {
            let _ = verdict_tx.send(Err("failed to send subscribe reply".into()));
            return;
        }

        // Wait until the client has exited `subscribe_new_heads` and entered `next_head`.
        let _ = subscribed_rx.await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Send Ping before any head and require a matching Pong before sending the head.
        if ws
            .send(Message::Ping(server_payload.clone()))
            .await
            .is_err()
        {
            let _ = verdict_tx.send(Err("failed to send Ping".into()));
            return;
        }

        let pong = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
        match pong {
            Ok(Some(Ok(Message::Pong(got)))) if got == server_payload => {
                if ws
                    .send(head_notification("chain_newHead", &server_block))
                    .await
                    .is_err()
                {
                    let _ = verdict_tx.send(Err("failed to send head after Pong".into()));
                    return;
                }
                let _ = verdict_tx.send(Ok(()));
            }
            Ok(Some(Ok(Message::Pong(got)))) => {
                let _ = verdict_tx.send(Err(format!(
                    "Pong payload mismatch: expected {server_payload:?}, got {got:?}"
                )));
            }
            Ok(other) => {
                let _ =
                    verdict_tx.send(Err(format!("expected Pong before any head, got {other:?}")));
            }
            Err(_) => {
                let _ = verdict_tx.send(Err(
                    "timed out waiting for Pong while Client::next_head was idle".into(),
                ));
            }
        }
    });

    let timeouts = Timeouts {
        connect: Duration::from_secs(5),
        answer: Duration::from_secs(5),
        head: Duration::from_secs(3),
    };
    let mut client = Client::connect_with_timeouts(&url, timeouts).await.unwrap();
    client.subscribe_new_heads().await.unwrap();
    subscribed_tx.send(()).unwrap();

    let head = tokio::time::timeout(Duration::from_secs(5), client.next_head())
        .await
        .expect("outer timeout waiting for next_head")
        .expect("next_head should receive head after flushing Pong");
    assert_eq!(head.hash(), expected_hash);

    let verdict = tokio::time::timeout(Duration::from_secs(2), verdict_rx)
        .await
        .expect("timed out waiting for server Pong verdict")
        .expect("server task dropped verdict channel");
    assert_eq!(verdict, Ok(()));
}

#[tokio::test]
async fn follower_evicts_oldest_metadata_entry_when_cache_cap_exceeded() {
    let versions = [1, 1, 2, 3, 1];
    let chain = chain_with_versions(&versions);
    let genesis_hash = parse_hash(chain[0]["hash"].as_str().unwrap()).unwrap();
    let tip = chain.last().unwrap().clone();

    // Capped at 2: v1 fetched at h0, hit at h1, v2 fetched at h2, v3 fetched at h3
    // (evicting v1 under both LRU and FIFO), v1 re-fetched at h4 => 4 fetches total.
    let capped_node = ScriptedNode::start(chain.clone(), vec![tip.clone()]).await;
    let mut capped_cfg = fast_config(
        &capped_node.url,
        Network::Custom(genesis_hash),
        Start::Origin,
    );
    capped_cfg.max_cached_metadata = 2;
    let mut capped = Follower::new(capped_cfg);

    for &expected_version in &versions {
        let FollowEvent::Block(got) = next_event(&mut capped).await else {
            panic!("expected Block event");
        };
        assert_eq!(got.runtime_version, expected_version);
        assert_eq!(
            got.metadata.as_slice(),
            format!("metadata-v{expected_version}").as_bytes()
        );
    }
    assert_eq!(capped_node.requests.count_method("state_getMetadata"), 4);

    // Control with default cap (DEFAULT_MAX_CACHED_METADATA = 16): v1 stays cached => 3 fetches.
    let default_node = ScriptedNode::start(chain, vec![tip]).await;
    let default_cfg = fast_config(
        &default_node.url,
        Network::Custom(genesis_hash),
        Start::Origin,
    );
    assert_eq!(default_cfg.max_cached_metadata, DEFAULT_MAX_CACHED_METADATA);
    let mut default_follower = Follower::new(default_cfg);

    for &expected_version in &versions {
        let FollowEvent::Block(got) = next_event(&mut default_follower).await else {
            panic!("expected Block event");
        };
        assert_eq!(got.runtime_version, expected_version);
        assert_eq!(
            got.metadata.as_slice(),
            format!("metadata-v{expected_version}").as_bytes()
        );
    }
    assert_eq!(default_node.requests.count_method("state_getMetadata"), 3);
}

#[tokio::test]
async fn follower_with_zero_metadata_cache_disables_caching_cleanly() {
    let versions = [7, 7, 7];
    let chain = chain_with_versions(&versions);
    let genesis_hash = parse_hash(chain[0]["hash"].as_str().unwrap()).unwrap();
    let tip = chain.last().unwrap().clone();

    let node = ScriptedNode::start(chain, vec![tip]).await;
    let mut cfg = fast_config(&node.url, Network::Custom(genesis_hash), Start::Origin);
    cfg.max_cached_metadata = 0;
    let mut follower = Follower::new(cfg);

    for _ in &versions {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected Block event");
        };
        assert_eq!(got.runtime_version, 7);
        assert_eq!(got.metadata.as_slice(), b"metadata-v7");
    }

    assert_eq!(node.requests.count_method("state_getMetadata"), 3);
}

#[tokio::test]
async fn follower_with_small_metadata_cap_handles_single_slot_and_many_versions() {
    // Boundary cap = 1: [10, 10, 20, 20, 10] => miss, hit, miss (evict 10), hit, miss => 3 fetches.
    let small_versions = [10, 10, 20, 20, 10];
    let small_chain = chain_with_versions(&small_versions);
    let small_genesis = parse_hash(small_chain[0]["hash"].as_str().unwrap()).unwrap();
    let small_node = ScriptedNode::start(
        small_chain.clone(),
        vec![small_chain.last().unwrap().clone()],
    )
    .await;

    let mut cfg = fast_config(
        &small_node.url,
        Network::Custom(small_genesis),
        Start::Origin,
    );
    cfg.max_cached_metadata = 1;
    let mut follower = Follower::new(cfg);

    for &expected_version in &small_versions {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected Block event");
        };
        assert_eq!(got.runtime_version, expected_version);
        assert_eq!(
            got.metadata.as_slice(),
            format!("metadata-v{expected_version}").as_bytes()
        );
    }
    assert_eq!(small_node.requests.count_method("state_getMetadata"), 3);

    // Adversarial: 24 distinct versions with cap = 4, then revisit v1 at the end.
    let mut many_versions = vec![1, 1];
    many_versions.extend(2..=24);
    many_versions.push(1);
    let many_chain = chain_with_versions(&many_versions);
    let many_genesis = parse_hash(many_chain[0]["hash"].as_str().unwrap()).unwrap();
    let many_node =
        ScriptedNode::start(many_chain.clone(), vec![many_chain.last().unwrap().clone()]).await;

    let mut many_cfg = fast_config(&many_node.url, Network::Custom(many_genesis), Start::Origin);
    many_cfg.max_cached_metadata = 4;
    let mut many_follower = Follower::new(many_cfg);

    for &expected_version in &many_versions {
        let FollowEvent::Block(got) = next_event(&mut many_follower).await else {
            panic!("expected Block event");
        };
        assert_eq!(got.runtime_version, expected_version);
        assert_eq!(
            got.metadata.as_slice(),
            format!("metadata-v{expected_version}").as_bytes()
        );
    }
    // 24 distinct versions fetched once + 1 re-fetch of evicted v1 at the end.
    assert_eq!(many_node.requests.count_method("state_getMetadata"), 25);
}

#[tokio::test]
async fn client_rejects_oversized_websocket_message_and_frame_with_connection_error() {
    let payload = vec![0xab_u8; 2048];
    let expected_payload = payload.clone();
    let chain = chain_with_versions(&[1, 1]);
    let metadata_fn: MetadataFn = Arc::new(move |_| payload.clone());
    let node = ScriptedNode::start_with_metadata(chain, vec![], metadata_fn).await;

    let timeouts = Timeouts {
        connect: Duration::from_secs(5),
        answer: Duration::from_secs(5),
        head: Duration::from_secs(5),
    };
    let hash = [0u8; 32];

    // 1. Exceeding `max_message_size` (~4.1 KiB JSON response > 1024) fails with Error::Connection.
    let mut msg_limited = Client::connect_with_config(
        &node.url,
        timeouts,
        WebSocketLimits {
            max_message_size: Some(1024),
            max_frame_size: Some(16 * 1024),
        },
    )
    .await
    .unwrap();
    let err = tokio::time::timeout(WAIT, msg_limited.metadata(&hash))
        .await
        .expect("timed out waiting for oversized message rejection")
        .unwrap_err();
    assert!(
        matches!(err, Error::Connection(_)),
        "expected Error::Connection for oversized message, got {err:?}"
    );

    // 2. Exceeding `max_frame_size` (single ~4.1 KiB frame > 1024) fails with Error::Connection.
    let mut frame_limited = Client::connect_with_config(
        &node.url,
        timeouts,
        WebSocketLimits {
            max_message_size: Some(16 * 1024),
            max_frame_size: Some(1024),
        },
    )
    .await
    .unwrap();
    let err = tokio::time::timeout(WAIT, frame_limited.metadata(&hash))
        .await
        .expect("timed out waiting for oversized frame rejection")
        .unwrap_err();
    assert!(
        matches!(err, Error::Connection(_)),
        "expected Error::Connection for oversized frame, got {err:?}"
    );

    // 3. Control: same response succeeds under a larger limit.
    let mut generous = Client::connect_with_config(
        &node.url,
        timeouts,
        WebSocketLimits {
            max_message_size: Some(16 * 1024),
            max_frame_size: Some(16 * 1024),
        },
    )
    .await
    .unwrap();
    let got = tokio::time::timeout(WAIT, generous.metadata(&hash))
        .await
        .expect("timed out waiting for control metadata response")
        .expect("control response under limit must succeed");
    assert_eq!(got, expected_payload);
}

#[tokio::test]
async fn follower_surfaces_connection_error_when_websocket_limit_exceeded() {
    let payload = vec![0xcd_u8; 4096];
    let expected_payload = payload.clone();
    let chain = chain_with_versions(&[1, 1]);
    let genesis_hash = parse_hash(chain[0]["hash"].as_str().unwrap()).unwrap();
    let tip = chain.last().unwrap().clone();

    let metadata_fn: MetadataFn = Arc::new(move |_| payload.clone());
    let node = ScriptedNode::start_with_metadata(chain, vec![tip], metadata_fn).await;

    // Restricted follower hits oversized metadata response (~8.2 KiB > 1024) and surfaces Connection error.
    let mut restricted_cfg = fast_config(&node.url, Network::Custom(genesis_hash), Start::Origin);
    restricted_cfg.retry.max_retries = Some(0);
    restricted_cfg.websocket_limits = WebSocketLimits {
        max_message_size: Some(1024),
        max_frame_size: Some(1024),
    };
    let mut restricted = Follower::new(restricted_cfg);

    let err = tokio::time::timeout(WAIT, restricted.next())
        .await
        .expect("timed out waiting for follower limit error")
        .unwrap_err();
    assert!(
        matches!(err, FollowError::RetriesExhausted(Error::Connection(_))),
        "expected RetriesExhausted(Error::Connection(_)), got {err:?}"
    );

    // Control: default websocket_limits succeeds and yields the full metadata payload.
    let control_cfg = fast_config(&node.url, Network::Custom(genesis_hash), Start::Origin);
    let mut control = Follower::new(control_cfg);
    let FollowEvent::Block(got) = next_event(&mut control).await else {
        panic!("expected Block event");
    };
    assert_eq!(got.metadata.as_slice(), expected_payload.as_slice());
}

#[tokio::test]
async fn existing_client_connect_and_config_defaults_remain_compatible() {
    assert_eq!(DEFAULT_MAX_CACHED_METADATA, 16);

    let defaults = WebSocketLimits::default();
    assert!(
        defaults.max_message_size.is_some_and(|n| n > 0),
        "WebSocketLimits::default().max_message_size must be bounded"
    );
    assert!(
        defaults.max_frame_size.is_some_and(|n| n > 0),
        "WebSocketLimits::default().max_frame_size must be bounded"
    );

    let cfg = FollowerConfig::new("ws://127.0.0.1:9944", Network::Preprod);
    assert_eq!(cfg.max_cached_metadata, DEFAULT_MAX_CACHED_METADATA);
    assert_eq!(cfg.websocket_limits, defaults);

    // Existing Client::connect and Client::connect_with_timeouts remain backwards-compatible.
    let chain = chain_with_versions(&[1, 1]);
    let genesis_hash = parse_hash(chain[0]["hash"].as_str().unwrap()).unwrap();
    let node = ScriptedNode::start(chain, vec![]).await;

    let mut plain = tokio::time::timeout(WAIT, Client::connect(&node.url))
        .await
        .expect("timed out connecting with Client::connect")
        .unwrap();
    assert_eq!(
        tokio::time::timeout(WAIT, plain.block_hash(0))
            .await
            .unwrap()
            .unwrap(),
        Some(genesis_hash)
    );

    let timeouts = Timeouts {
        connect: Duration::from_secs(5),
        answer: Duration::from_secs(5),
        head: Duration::from_secs(5),
    };
    let mut timed = tokio::time::timeout(WAIT, Client::connect_with_timeouts(&node.url, timeouts))
        .await
        .expect("timed out connecting with Client::connect_with_timeouts")
        .unwrap();
    assert_eq!(
        tokio::time::timeout(WAIT, timed.block_hash(0))
            .await
            .unwrap()
            .unwrap(),
        Some(genesis_hash)
    );
}
