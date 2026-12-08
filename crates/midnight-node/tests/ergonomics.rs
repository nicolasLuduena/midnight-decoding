//! Contract and adversarial integration tests for issue #18:
//! - Cached parsed `Arc<Metadata>` in `Follower` exposed via `FollowedBlock::parsed_metadata`,
//!   `FollowedBlock::decode_block`, and `FollowedBlock::decode_events`, while keeping raw
//!   `FollowedBlock::metadata` and surfacing corrupt metadata cleanly as `DecodeError`.
//! - Configurable reconnect backoff jitter on `RetryPolicy` (`jitter`, `delay_for`).
//! - `Follower::into_stream` returning a `futures_util::Stream<Item = Result<FollowEvent, FollowError>>`.
//! - Custom WebSocket handshake HTTP headers via `Client::connect_with_headers` and
//!   `FollowerConfig::headers`.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, Stream, StreamExt};
use midnight_node::{
    BlockRef, Client, DecodeError, EVENTS_STORAGE_KEY, Error, FollowError, FollowEvent, Follower,
    FollowerConfig, Header, Metadata, Network, RetryPolicy, Start, Timeouts, WebSocketLimits,
    parse_hash,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

const PREPROD_VERSION: u32 = 2_001_100;
const PREPROD_GENESIS: &str = "0xdf831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b";
const PREVIEW_GENESIS: &str = "0x3c096de209e06a1a8c52be7bda109ee8c891a42288c0a9db5495f9616dd13796";
const IDLE: Duration = Duration::from_millis(60);
const WAIT: Duration = Duration::from_secs(10);

fn preprod_metadata() -> Vec<u8> {
    let hex_str = include_str!("../../../tests/fixtures/preprod_metadata.hex");
    hex::decode(hex_str.trim().trim_start_matches("0x")).unwrap()
}

fn preprod_blocks() -> Vec<Value> {
    serde_json::from_str(include_str!("../../../tests/fixtures/preprod_blocks.json")).unwrap()
}

fn preprod_block(height: u64) -> Value {
    preprod_blocks()
        .into_iter()
        .find(|b| b["height"] == height)
        .unwrap()
}

fn with_parent(mut block: Value, parent: &str) -> Value {
    block["chain_getBlock"]["block"]["header"]["parentHash"] = json!(parent);
    let header = &block["chain_getBlock"]["block"]["header"];
    let hash = Header::from_json(header).unwrap().hash();
    block["hash"] = json!(format!("0x{}", hex::encode(hash)));
    block
}

fn forked(height: u64, parent: &str) -> Value {
    with_parent(preprod_block(height), parent)
}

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

struct Session {
    heads: Vec<Value>,
    when_idle: Vec<Value>,
    hang_up_after: Option<usize>,
}

impl Session {
    fn open(heads: Vec<Value>) -> Self {
        Self {
            heads,
            when_idle: vec![],
            hang_up_after: None,
        }
    }

    fn hanging_up_after(blocks: usize, heads: Vec<Value>) -> Self {
        Self {
            hang_up_after: Some(blocks),
            ..Self::open(heads)
        }
    }

    fn then_when_idle(mut self, heads: Vec<Value>) -> Self {
        self.when_idle.extend(heads);
        self
    }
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
type CapturedHeaders = Arc<Mutex<Vec<Vec<(String, String)>>>>;

struct ScriptedNode {
    url: String,
    requests: Requests,
    connections: Arc<Mutex<usize>>,
    handshake_headers: CapturedHeaders,
}

impl ScriptedNode {
    async fn start(genesis_hex: String, blocks: Vec<Value>, sessions: Vec<Session>) -> Self {
        let metadata_fn: MetadataFn = Arc::new(|version| match version {
            PREPROD_VERSION => preprod_metadata(),
            other => format!("metadata-v{other}").into_bytes(),
        });
        Self::start_with_metadata(genesis_hex, blocks, sessions, metadata_fn).await
    }

    async fn start_with_metadata(
        genesis_hex: String,
        blocks: Vec<Value>,
        sessions: Vec<Session>,
        metadata_fn: MetadataFn,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let requests = Requests::default();
        let connections = Arc::new(Mutex::new(0usize));
        let handshake_headers: CapturedHeaders = Arc::new(Mutex::new(Vec::new()));

        let req_log = requests.clone();
        let conn_count = Arc::clone(&connections);
        let hdr_log = Arc::clone(&handshake_headers);
        let blocks = Arc::new(blocks);

        tokio::spawn(async move {
            let mut sessions = sessions.into_iter();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                *conn_count.lock().unwrap() += 1;
                let session = sessions.next().unwrap_or_else(|| Session::open(vec![]));
                let genesis_hex = genesis_hex.clone();
                let blocks = Arc::clone(&blocks);
                let metadata_fn = Arc::clone(&metadata_fn);
                let req_log = req_log.clone();
                let hdr_log = Arc::clone(&hdr_log);

                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(
                        stream,
                        move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                            let captured: Vec<(String, String)> = req
                                .headers()
                                .iter()
                                .map(|(name, value)| {
                                    (
                                        name.as_str().to_ascii_lowercase(),
                                        value.to_str().unwrap_or("").to_owned(),
                                    )
                                })
                                .collect();
                            hdr_log.lock().unwrap().push(captured);
                            Ok(resp)
                        },
                    )
                    .await
                    else {
                        return;
                    };

                    let mut answered_blocks = 0usize;
                    let mut subscribed_method: Option<&'static str> = None;
                    let mut pending_idle = session.when_idle.into_iter();

                    loop {
                        let next_frame = if let Some(method) = subscribed_method {
                            match tokio::time::timeout(IDLE, ws.next()).await {
                                Ok(frame) => frame,
                                Err(_) => {
                                    if let Some(next_head) = pending_idle.next() {
                                        let _ =
                                            ws.send(head_notification(method, &next_head)).await;
                                        continue;
                                    }
                                    ws.next().await
                                }
                            }
                        } else {
                            ws.next().await
                        };

                        let Some(Ok(Message::Text(text))) = next_frame else {
                            break;
                        };
                        let request: Value = serde_json::from_str(&text).unwrap();
                        req_log.0.lock().unwrap().push(request.clone());

                        let method = request["method"].as_str().unwrap();
                        if method == "chain_getBlock" {
                            if session
                                .hang_up_after
                                .is_some_and(|limit| answered_blocks >= limit)
                            {
                                let _ = ws.close(None).await;
                                break;
                            }
                            answered_blocks += 1;
                        }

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
                            subscribed_method = Some(notif);
                            for head in &session.heads {
                                if ws.send(head_notification(notif, head)).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });

        Self {
            url,
            requests,
            connections,
            handshake_headers,
        }
    }

    fn connection_count(&self) -> usize {
        *self.connections.lock().unwrap()
    }

    fn captured_headers(&self) -> Vec<Vec<(String, String)>> {
        self.handshake_headers.lock().unwrap().clone()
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
            .map_or(PREPROD_VERSION, |v| v as u32)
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
        max_retries: Some(10),
        jitter: false,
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

fn assert_send_unpin_stream<S: Stream<Item = Result<FollowEvent, FollowError>> + Send + Unpin>(
    _: &S,
) {
}

fn has_header(headers: &[(String, String)], name: &str, value: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    headers.iter().any(|(k, v)| k == &lower && v == value)
}

// ---------------------------------------------------------------------------
// 1. Cached parsed Arc<Metadata> and decode_block() / decode_events() helpers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn followed_block_caches_parsed_metadata_and_decodes_real_preprod_blocks_and_events() {
    let blocks = preprod_blocks();
    assert!(blocks.len() >= 2, "expected multiple real preprod blocks");

    let session = Session::open(vec![blocks[0].clone()]).then_when_idle(blocks[1..].to_vec());
    let node = ScriptedNode::start(PREPROD_GENESIS.to_owned(), blocks.clone(), vec![session]).await;

    let mut follower = Follower::new(fast_config(&node.url, Network::Preprod, Start::Tip));
    let manual_meta = Metadata::decode(&preprod_metadata()).unwrap();

    let mut first_arc: Option<Arc<Metadata>> = None;

    for expected in &blocks {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected FollowEvent::Block");
        };
        assert_eq!(got.block_ref, block_ref_of(expected));
        assert_eq!(got.runtime_version, PREPROD_VERSION);

        let parsed = got
            .parsed_metadata()
            .expect("real preprod metadata must decode cleanly");
        if let Some(ref cached) = first_arc {
            assert!(
                Arc::ptr_eq(cached, &parsed),
                "blocks of the same runtime version must share the exact same Arc<Metadata>"
            );
        } else {
            first_arc = Some(Arc::clone(&parsed));
        }

        // Calling parsed_metadata() repeatedly on the same block returns the same Arc.
        let parsed_again = got.parsed_metadata().unwrap();
        assert!(Arc::ptr_eq(&parsed, &parsed_again));

        // decode_block() matches manual Metadata::decode_block(...) and legacy decode(&meta).
        let decoded = got.decode_block().expect("decode_block must succeed");
        let expected_decoded = manual_meta.decode_block(&got.block.encode()).unwrap();
        assert_eq!(decoded, expected_decoded);
        assert_eq!(got.decode(&parsed).unwrap(), expected_decoded);

        // decode_events() matches manual Metadata::events(...).
        let events = got.decode_events().expect("decode_events must succeed");
        let expected_events = manual_meta.events(&got.events).unwrap();
        assert!(!events.is_empty());
        assert_eq!(events, expected_events);
    }

    assert_eq!(node.requests.count_method("state_getMetadata"), 1);
}

#[tokio::test]
async fn runtime_upgrade_yields_distinct_parsed_metadata_arc_and_caches_new_version() {
    let versions = [
        PREPROD_VERSION,
        PREPROD_VERSION,
        PREPROD_VERSION + 1,
        PREPROD_VERSION + 1,
    ];
    let chain = chain_with_versions(&versions);
    let genesis_hex = chain[0]["hash"].as_str().unwrap().to_owned();
    let genesis_hash = parse_hash(&genesis_hex).unwrap();

    let valid_bytes = Arc::new(preprod_metadata());
    let metadata_fn: MetadataFn = Arc::new(move |_| valid_bytes.as_ref().clone());
    let session = Session::open(vec![chain.last().unwrap().clone()]);
    let node =
        ScriptedNode::start_with_metadata(genesis_hex, chain.clone(), vec![session], metadata_fn)
            .await;

    let mut follower = Follower::new(fast_config(
        &node.url,
        Network::Custom(genesis_hash),
        Start::Origin,
    ));

    let mut metas = Vec::with_capacity(versions.len());
    for &expected_version in &versions {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected FollowEvent::Block");
        };
        assert_eq!(got.runtime_version, expected_version);
        metas.push(got.parsed_metadata().expect("valid metadata must decode"));
    }

    assert!(Arc::ptr_eq(&metas[0], &metas[1]));
    assert!(Arc::ptr_eq(&metas[2], &metas[3]));
    assert!(
        !Arc::ptr_eq(&metas[1], &metas[2]),
        "runtime upgrade must decode a distinct Arc<Metadata>"
    );
    assert_eq!(node.requests.count_method("state_getMetadata"), 2);
}

#[tokio::test]
async fn evicted_and_uncached_metadata_produce_fresh_parsed_arcs() {
    // Part A: cache cap = 1 evicts v1 when v2 arrives, so revisiting v1 produces a fresh Arc.
    let versions = [
        PREPROD_VERSION,
        PREPROD_VERSION,
        PREPROD_VERSION + 1,
        PREPROD_VERSION,
    ];
    let chain = chain_with_versions(&versions);
    let genesis_hex = chain[0]["hash"].as_str().unwrap().to_owned();
    let genesis_hash = parse_hash(&genesis_hex).unwrap();

    let valid_bytes = Arc::new(preprod_metadata());
    let metadata_fn: MetadataFn = Arc::new(move |_| valid_bytes.as_ref().clone());
    let node = ScriptedNode::start_with_metadata(
        genesis_hex,
        chain.clone(),
        vec![Session::open(vec![chain.last().unwrap().clone()])],
        metadata_fn,
    )
    .await;

    let mut cfg = fast_config(&node.url, Network::Custom(genesis_hash), Start::Origin);
    cfg.max_cached_metadata = 1;
    let mut follower = Follower::new(cfg);

    let mut metas = Vec::new();
    for _ in &versions {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected FollowEvent::Block");
        };
        metas.push(got.parsed_metadata().unwrap());
    }
    assert!(Arc::ptr_eq(&metas[0], &metas[1]));
    assert!(!Arc::ptr_eq(&metas[0], &metas[2]));
    assert!(
        !Arc::ptr_eq(&metas[0], &metas[3]),
        "evicted runtime version must not reuse old Arc<Metadata> after re-fetch"
    );
    assert_eq!(node.requests.count_method("state_getMetadata"), 3);

    // Part B: max_cached_metadata = 0 disables caching but helpers still work on real blocks.
    let real_blocks = preprod_blocks();
    let session =
        Session::open(vec![real_blocks[0].clone()]).then_when_idle(vec![real_blocks[1].clone()]);
    let uncached_node = ScriptedNode::start(
        PREPROD_GENESIS.to_owned(),
        real_blocks[..2].to_vec(),
        vec![session],
    )
    .await;
    let mut uncached_cfg = fast_config(&uncached_node.url, Network::Preprod, Start::Tip);
    uncached_cfg.max_cached_metadata = 0;
    let mut uncached = Follower::new(uncached_cfg);

    let FollowEvent::Block(b0) = next_event(&mut uncached).await else {
        panic!("expected block 0");
    };
    let FollowEvent::Block(b1) = next_event(&mut uncached).await else {
        panic!("expected block 1");
    };
    let m0 = b0.parsed_metadata().unwrap();
    let m1 = b1.parsed_metadata().unwrap();
    assert!(!Arc::ptr_eq(&m0, &m1));
    assert!(b0.decode_block().is_ok());
    assert!(b0.decode_events().is_ok());
    assert!(b1.decode_block().is_ok());
    assert!(b1.decode_events().is_ok());
    assert_eq!(uncached_node.requests.count_method("state_getMetadata"), 2);
}

#[tokio::test]
async fn corrupt_metadata_surfaces_decode_error_without_panicking_or_caching_broken_state() {
    let corrupt_version = 999u32;
    let truncated_version = 998u32;
    let versions = [
        PREPROD_VERSION,
        PREPROD_VERSION,
        corrupt_version,
        corrupt_version,
        truncated_version,
        PREPROD_VERSION,
    ];
    let chain = chain_with_versions(&versions);
    let genesis_hex = chain[0]["hash"].as_str().unwrap().to_owned();
    let genesis_hash = parse_hash(&genesis_hex).unwrap();

    let valid_bytes = Arc::new(preprod_metadata());
    let metadata_fn: MetadataFn = Arc::new(move |version| match version {
        PREPROD_VERSION => valid_bytes.as_ref().clone(),
        999 => b"not-valid-scale-metadata".to_vec(),
        998 => b"meta\x0e\xff".to_vec(),
        _ => unreachable!(),
    });

    let node = ScriptedNode::start_with_metadata(
        genesis_hex,
        chain.clone(),
        vec![Session::open(vec![chain.last().unwrap().clone()])],
        metadata_fn,
    )
    .await;

    let mut follower = Follower::new(fast_config(
        &node.url,
        Network::Custom(genesis_hash),
        Start::Origin,
    ));

    // Blocks 0 & 1: valid metadata (genesis and height 1 share genesis post-block state).
    let FollowEvent::Block(b0) = next_event(&mut follower).await else {
        panic!("expected block 0");
    };
    let m0 = b0.parsed_metadata().expect("block 0 metadata is valid");
    let FollowEvent::Block(b1) = next_event(&mut follower).await else {
        panic!("expected block 1");
    };
    let m1 = b1.parsed_metadata().expect("block 1 metadata is valid");
    assert!(Arc::ptr_eq(&m0, &m1));

    // Blocks 2 & 3: corrupt metadata must still yield blocks, preserve raw bytes,
    // surface DecodeError cleanly on every call, and never panic or cache broken state.
    for _ in 0..2 {
        let FollowEvent::Block(bad) = next_event(&mut follower).await else {
            panic!("expected corrupt-metadata block to still be yielded");
        };
        assert_eq!(bad.runtime_version, corrupt_version);
        assert_eq!(bad.metadata.as_slice(), b"not-valid-scale-metadata");
        assert!(matches!(
            bad.parsed_metadata(),
            Err(DecodeError::Malformed(_))
        ));
        assert!(matches!(
            bad.parsed_metadata(),
            Err(DecodeError::Malformed(_))
        ));
        assert!(matches!(bad.decode_block(), Err(DecodeError::Malformed(_))));
        assert!(matches!(
            bad.decode_events(),
            Err(DecodeError::Malformed(_))
        ));
    }

    // Block 4: truncated V14 magic header also errors cleanly.
    let FollowEvent::Block(trunc) = next_event(&mut follower).await else {
        panic!("expected truncated-metadata block");
    };
    assert_eq!(trunc.runtime_version, truncated_version);
    assert_eq!(trunc.metadata.as_slice(), b"meta\x0e\xff");
    assert!(matches!(
        trunc.parsed_metadata(),
        Err(DecodeError::Malformed(_))
    ));
    assert!(matches!(
        trunc.decode_block(),
        Err(DecodeError::Malformed(_))
    ));
    assert!(matches!(
        trunc.decode_events(),
        Err(DecodeError::Malformed(_))
    ));

    // Block 5: follower continues cleanly and still holds the cached valid Arc<Metadata>.
    let FollowEvent::Block(b5) = next_event(&mut follower).await else {
        panic!("expected block 5");
    };
    let m5 = b5.parsed_metadata().expect("block 5 metadata is valid");
    assert!(Arc::ptr_eq(&m0, &m5));
}

// ---------------------------------------------------------------------------
// 2. Reconnect backoff jitter on RetryPolicy
// ---------------------------------------------------------------------------

#[test]
fn retry_policy_defaults_to_jitter_enabled() {
    let default = RetryPolicy::default();
    assert!(
        default.jitter,
        "RetryPolicy::default() should enable jitter to prevent reconnect storms"
    );
    assert!(default.initial_delay > Duration::ZERO);
    assert!(default.max_delay >= default.initial_delay);
    assert!(default.max_retries.is_none());
}

#[test]
fn retry_policy_without_jitter_matches_deterministic_exponential_backoff() {
    let policy = RetryPolicy {
        initial_delay: Duration::from_millis(100),
        max_delay: Duration::from_secs(1),
        max_retries: None,
        jitter: false,
    };

    let expected = [
        (0, Duration::from_millis(100)),
        (1, Duration::from_millis(200)),
        (2, Duration::from_millis(400)),
        (3, Duration::from_millis(800)),
        (4, Duration::from_millis(1_000)),
        (5, Duration::from_millis(1_000)),
        (30, Duration::from_millis(1_000)),
        (31, Duration::from_millis(1_000)),
        (usize::MAX, Duration::from_millis(1_000)),
    ];

    for (attempt, want) in expected {
        assert_eq!(policy.delay_for(attempt), want, "attempt {attempt}");
        // Deterministic across repeated calls.
        assert_eq!(policy.delay_for(attempt), want, "attempt {attempt} repeat");
    }
}

#[test]
fn retry_policy_with_jitter_produces_varied_bounded_delays() {
    let policy = RetryPolicy {
        initial_delay: Duration::from_secs(1),
        max_delay: Duration::from_secs(60),
        max_retries: None,
        jitter: true,
    };

    let mut samples = HashSet::new();
    for _ in 0..64 {
        let delay = policy.delay_for(3);
        assert!(
            delay <= policy.max_delay,
            "jittered delay {delay:?} exceeded max_delay {:?}",
            policy.max_delay
        );
        samples.insert(delay);
    }

    assert!(
        samples.len() > 1,
        "expected varied jittered delays across 64 samples, got only {samples:?}"
    );
}

#[test]
fn retry_policy_delay_for_never_overflows_or_exceeds_max_delay_under_extreme_inputs() {
    let extreme_policies = [
        (Duration::MAX, Duration::MAX),
        (Duration::MAX, Duration::from_millis(500)),
        (Duration::from_secs(10), Duration::from_secs(1)),
        (Duration::ZERO, Duration::from_secs(5)),
        (Duration::from_secs(5), Duration::ZERO),
        (Duration::ZERO, Duration::ZERO),
        (Duration::from_nanos(1), Duration::from_nanos(1)),
        (Duration::from_nanos(1), Duration::MAX),
    ];
    let attempts = [0usize, 1, 2, 15, 30, 31, 63, 64, 1_000, usize::MAX];

    for (initial_delay, max_delay) in extreme_policies {
        for jitter in [false, true] {
            let policy = RetryPolicy {
                initial_delay,
                max_delay,
                max_retries: None,
                jitter,
            };

            for attempt in attempts {
                let delay = policy.delay_for(attempt);
                assert!(
                    delay <= max_delay,
                    "delay {delay:?} exceeded max_delay {max_delay:?} \
                     (initial={initial_delay:?}, jitter={jitter}, attempt={attempt})"
                );
                if max_delay == Duration::ZERO {
                    assert_eq!(delay, Duration::ZERO);
                }
                if !jitter && initial_delay == Duration::ZERO {
                    assert_eq!(delay, Duration::ZERO);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Follower::into_stream
// ---------------------------------------------------------------------------

#[tokio::test]
async fn follower_into_stream_matches_next_across_blocks_and_fork_reset() {
    let b0 = preprod_block(3_379_899);
    let b1 = preprod_block(3_379_900);
    let b2_old = preprod_block(3_379_901);

    let mut b2_fork = forked(3_379_901, b1["hash"].as_str().unwrap());
    b2_fork["chain_getBlock"]["block"]["header"]["stateRoot"] =
        json!(format!("0x{}", "aa".repeat(32)));
    let b2_fork_hash = Header::from_json(&b2_fork["chain_getBlock"]["block"]["header"])
        .unwrap()
        .hash();
    b2_fork["hash"] = json!(format!("0x{}", hex::encode(b2_fork_hash)));
    let b3_fork = forked(3_379_902, b2_fork["hash"].as_str().unwrap());

    let all_blocks = vec![
        b0.clone(),
        b1.clone(),
        b2_old.clone(),
        b2_fork.clone(),
        b3_fork.clone(),
    ];

    let make_session = || {
        Session::open(vec![b0.clone()]).then_when_idle(vec![
            b1.clone(),
            b2_old.clone(),
            b3_fork.clone(),
        ])
    };

    let node_next = ScriptedNode::start(
        PREPROD_GENESIS.to_owned(),
        all_blocks.clone(),
        vec![make_session()],
    )
    .await;
    let node_stream =
        ScriptedNode::start(PREPROD_GENESIS.to_owned(), all_blocks, vec![make_session()]).await;

    let mut follower_next =
        Follower::new(fast_config(&node_next.url, Network::Preprod, Start::Tip));
    let mut stream =
        Follower::new(fast_config(&node_stream.url, Network::Preprod, Start::Tip)).into_stream();
    assert_send_unpin_stream(&stream);

    let mut via_next = Vec::with_capacity(6);
    let mut via_stream = Vec::with_capacity(6);

    for _ in 0..6 {
        via_next.push(next_event(&mut follower_next).await);
        let item = tokio::time::timeout(WAIT, stream.next())
            .await
            .expect("timed out waiting for stream event")
            .expect("stream ended unexpectedly before 6 events")
            .expect("stream yielded unexpected error");
        via_stream.push(item);
    }

    assert_eq!(
        via_stream, via_next,
        "Follower::into_stream must yield the exact same sequence as Follower::next"
    );
    assert_eq!(via_stream[3], FollowEvent::Reset(block_ref_of(&b1)));
    assert!(matches!(&via_stream[0], FollowEvent::Block(b) if b.block_ref == block_ref_of(&b0)));
    assert!(
        matches!(&via_stream[2], FollowEvent::Block(b) if b.block_ref == block_ref_of(&b2_old))
    );
    assert!(
        matches!(&via_stream[4], FollowEvent::Block(b) if b.block_ref == block_ref_of(&b2_fork))
    );
    assert!(
        matches!(&via_stream[5], FollowEvent::Block(b) if b.block_ref == block_ref_of(&b3_fork))
    );
}

#[tokio::test]
async fn follower_into_stream_yields_fatal_error_then_terminates() {
    let blocks = preprod_blocks();
    let node = ScriptedNode::start(PREVIEW_GENESIS.to_owned(), blocks, vec![]).await;

    let mut stream =
        Follower::new(fast_config(&node.url, Network::Preprod, Start::Tip)).into_stream();

    let first = tokio::time::timeout(WAIT, stream.next())
        .await
        .expect("timed out waiting for fatal error from stream");
    assert!(
        matches!(first, Some(Err(FollowError::WrongNetwork(_)))),
        "expected Some(Err(FollowError::WrongNetwork(_))), got {first:?}"
    );

    let second = tokio::time::timeout(WAIT, stream.next())
        .await
        .expect("timed out polling terminated stream");
    assert!(
        second.is_none(),
        "stream must terminate with None after a fatal error, got {second:?}"
    );

    let third = tokio::time::timeout(WAIT, stream.next())
        .await
        .expect("timed out polling terminated stream again");
    assert!(third.is_none());

    assert_eq!(
        node.connection_count(),
        1,
        "stream must not reconnect after yielding a fatal error"
    );
}

// ---------------------------------------------------------------------------
// 4. Custom WebSocket handshake HTTP headers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn client_sends_custom_http_headers_during_websocket_handshake() {
    let blocks = preprod_blocks();
    let node = ScriptedNode::start(PREPROD_GENESIS.to_owned(), blocks, vec![]).await;

    let timeouts = Timeouts {
        connect: Duration::from_secs(5),
        answer: Duration::from_secs(5),
        head: Duration::from_secs(5),
    };
    let headers = vec![
        (
            "Authorization".to_owned(),
            "Bearer direct-secret-token".to_owned(),
        ),
        ("X-Api-Key".to_owned(), "api-key-99".to_owned()),
    ];

    let mut client =
        Client::connect_with_headers(&node.url, timeouts, WebSocketLimits::default(), &headers)
            .await
            .expect("Client::connect_with_headers must succeed with valid headers");

    let genesis = client.block_hash(0).await.unwrap().unwrap();
    assert_eq!(Network::Preprod.check(&genesis), Ok(()));

    let captured = node.captured_headers();
    assert_eq!(captured.len(), 1);
    assert!(
        has_header(&captured[0], "Authorization", "Bearer direct-secret-token"),
        "missing Authorization header in handshake: {:?}",
        captured[0]
    );
    assert!(
        has_header(&captured[0], "X-Api-Key", "api-key-99"),
        "missing X-Api-Key header in handshake: {:?}",
        captured[0]
    );
}

#[tokio::test]
async fn follower_sends_custom_headers_on_initial_connect_and_reconnect() {
    let blocks = preprod_blocks();
    let session1 = Session::hanging_up_after(1, vec![blocks[0].clone()])
        .then_when_idle(vec![blocks[1].clone()]);
    let session2 = Session::open(vec![blocks[2].clone()]);

    let node = ScriptedNode::start(
        PREPROD_GENESIS.to_owned(),
        blocks[..3].to_vec(),
        vec![session1, session2],
    )
    .await;

    let mut cfg = fast_config(&node.url, Network::Preprod, Start::Tip);
    assert!(
        cfg.headers.is_empty(),
        "FollowerConfig::new must default headers to empty"
    );
    cfg.headers = vec![
        (
            "Authorization".to_owned(),
            "Bearer follower-token-abc".to_owned(),
        ),
        ("X-Client-Id".to_owned(), "midnight-indexer-1".to_owned()),
    ];

    let mut follower = Follower::new(cfg);

    let mut got_refs = Vec::with_capacity(3);
    for _ in 0..3 {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected Block");
        };
        got_refs.push(got.block_ref);
    }
    let expected_refs: Vec<_> = blocks[..3].iter().map(block_ref_of).collect();
    assert_eq!(got_refs, expected_refs);

    let captured = node.captured_headers();
    assert!(
        captured.len() >= 2,
        "expected initial connect + reconnect, got {} handshakes",
        captured.len()
    );
    for (idx, conn_headers) in captured.iter().enumerate() {
        assert!(
            has_header(conn_headers, "Authorization", "Bearer follower-token-abc"),
            "connection {idx} missing Authorization header: {conn_headers:?}"
        );
        assert!(
            has_header(conn_headers, "X-Client-Id", "midnight-indexer-1"),
            "connection {idx} missing X-Client-Id header: {conn_headers:?}"
        );
    }
}

#[tokio::test]
async fn invalid_or_crlf_headers_are_rejected_without_injection_or_panic() {
    let blocks = preprod_blocks();
    let node = ScriptedNode::start(PREPROD_GENESIS.to_owned(), blocks, vec![]).await;

    let timeouts = Timeouts {
        connect: Duration::from_secs(5),
        answer: Duration::from_secs(5),
        head: Duration::from_secs(5),
    };

    let hostile_cases = [
        ("Authorization", "Bearer tok\r\nX-Injected: evil"),
        ("Authorization", "Bearer tok\nX-Injected: evil"),
        ("Authorization", "Bearer tok\rX-Injected: evil"),
        ("X-Bad\r\nName", "value"),
        ("X-Bad\nName", "value"),
        ("X-Space Name", "value"),
        ("", "value"),
        ("X-Nul", "abc\0def"),
    ];

    for (name, value) in hostile_cases {
        let headers = vec![(name.to_owned(), value.to_owned())];
        let err =
            Client::connect_with_headers(&node.url, timeouts, WebSocketLimits::default(), &headers)
                .await
                .err()
                .unwrap_or_else(|| panic!("invalid header ({name:?}, {value:?}) must be rejected"));
        assert!(
            matches!(err, Error::Connection(_)),
            "expected Error::Connection for invalid header ({name:?}, {value:?}), got {err:?}"
        );
    }

    // Follower also rejects invalid headers cleanly when max_retries = Some(0).
    let mut cfg = fast_config(&node.url, Network::Preprod, Start::Tip);
    cfg.retry.max_retries = Some(0);
    cfg.headers = vec![(
        "Authorization".to_owned(),
        "Bearer tok\r\nX-Injected: evil".to_owned(),
    )];
    let mut follower = Follower::new(cfg);
    let err = tokio::time::timeout(WAIT, follower.next())
        .await
        .expect("timed out waiting for invalid header rejection")
        .unwrap_err();
    assert!(
        matches!(err, FollowError::RetriesExhausted(Error::Connection(_))),
        "expected RetriesExhausted(Error::Connection(_)), got {err:?}"
    );

    assert!(
        node.captured_headers().is_empty(),
        "no handshake should complete when headers are invalid: {:?}",
        node.captured_headers()
    );
}
