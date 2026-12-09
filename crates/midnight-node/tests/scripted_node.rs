//! Integration tests for `midnight-node` (`Client` and `Follower`) against a
//! local scripted WebSocket JSON-RPC Midnight node serving the real preprod
//! fixtures, forks, finalized-only heads, wrong networks, runtime upgrades,
//! and mid-stream disconnects.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use midnight_decoding::block::{events_for_extrinsic, outcome};
use midnight_node::{
    BlockRef, Client, EVENTS_STORAGE_KEY, FollowError, FollowEvent, FollowMode, Follower,
    FollowerConfig, Header, Metadata, Network, RetryPolicy, Start, Timeouts, parse_hash,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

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

fn metadata_of(version: u32) -> Vec<u8> {
    match version {
        PREPROD_VERSION => preprod_metadata(),
        other => format!("metadata-v{other}").into_bytes(),
    }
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

fn made_up_blocks(parent: &str, heights: &[u64], state: &str, versions: &[u32]) -> Vec<Value> {
    let mut parent = parent.to_owned();
    let mut chain = vec![];

    for (i, &height) in heights.iter().enumerate() {
        let logs: Vec<_> = versions
            .get(i)
            .map(|v| version_log(*v))
            .into_iter()
            .collect();

        let header = json!({
            "parentHash": parent,
            "number": format!("0x{height:x}"),
            "stateRoot": format!("0x{}", state.repeat(32)),
            "extrinsicsRoot": format!("0x{}", "22".repeat(32)),
            "digest": { "logs": logs }
        });

        let hash = Header::from_json(&header).unwrap().hash();
        let hash = format!("0x{}", hex::encode(hash));

        let mut block = json!({
            "height": height,
            "hash": hash,
            "chain_getBlock": {
                "block": { "header": header, "extrinsics": [] },
                "justifications": null
            }
        });

        if let Some(version) = versions.get(i + 1).or(versions.get(i)) {
            block["state_version"] = json!(version);
        }

        chain.push(block);
        parent = hash;
    }

    chain
}

fn chain_with_versions(versions: &[u32]) -> Vec<Value> {
    let heights: Vec<_> = (0..versions.len() as u64).collect();
    made_up_blocks(&format!("0x{}", "00".repeat(32)), &heights, "11", versions)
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

struct ScriptedNode {
    url: String,
    requests: Requests,
    connections: Arc<Mutex<usize>>,
}

impl ScriptedNode {
    async fn start(genesis_hex: &'static str, blocks: Vec<Value>, sessions: Vec<Session>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let requests = Requests::default();
        let connections = Arc::new(Mutex::new(0usize));

        let req_log = requests.clone();
        let conn_count = Arc::clone(&connections);
        let blocks = Arc::new(blocks);

        tokio::spawn(async move {
            let mut sessions = sessions.into_iter();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                *conn_count.lock().unwrap() += 1;
                let session = sessions.next().unwrap_or_else(|| Session::open(vec![]));
                let blocks = Arc::clone(&blocks);
                let req_log = req_log.clone();

                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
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

                        let reply = build_answer(genesis_hex, &blocks, &request);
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
        }
    }

    fn connection_count(&self) -> usize {
        *self.connections.lock().unwrap()
    }
}

fn build_answer(genesis_hex: &str, blocks: &[Value], request: &Value) -> Message {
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
        "state_getMetadata" => json!(format!("0x{}", hex::encode(metadata_of(state_version())))),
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
    FollowerConfig {
        url: url.to_owned(),
        network,
        start,
        mode: FollowMode::Best,
        remembered_blocks: 100,
        retry: RetryPolicy {
            initial_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(50),
            max_retries: Some(10),
            ..RetryPolicy::default()
        },
        timeouts: Timeouts {
            connect: Duration::from_secs(5),
            answer: Duration::from_secs(5),
            head: Duration::from_secs(5),
        },
        ..FollowerConfig::new(url, network)
    }
}

async fn next_event(follower: &mut Follower) -> FollowEvent {
    tokio::time::timeout(WAIT, follower.next())
        .await
        .expect("timed out waiting for follower event")
        .expect("follower returned unexpected error")
}

#[tokio::test]
async fn client_fetches_blocks_metadata_and_events_over_websocket() {
    let blocks = preprod_blocks();
    let node = ScriptedNode::start(PREPROD_GENESIS, blocks.clone(), vec![]).await;

    let mut client = Client::connect(&node.url).await.unwrap();

    // Genesis check passes for Preprod, fails for Mainnet.
    let genesis = client.block_hash(0).await.unwrap().unwrap();
    assert_eq!(Network::Preprod.check(&genesis), Ok(()));
    let wrong = Network::Mainnet.check(&genesis).unwrap_err();
    assert!(wrong.to_string().contains("preprod"));
    assert!(wrong.to_string().contains("mainnet"));

    // Fetch block by height and by hash.
    let by_height = client.block_at(3_379_902).await.unwrap();
    let expected_hash = block_ref_of(&preprod_block(3_379_902)).hash;
    assert_eq!(by_height.hash(), expected_hash);
    assert_eq!(client.block(&expected_hash).await.unwrap(), by_height);
    assert_eq!(
        client.header(&expected_hash).await.unwrap().unwrap(),
        by_height.header
    );

    // Fetch runtime metadata and events, and decode the block + outcome end to end.
    let version = client
        .block_runtime_version(&by_height.header)
        .await
        .unwrap();
    assert_eq!(version, PREPROD_VERSION);
    let meta_bytes = client
        .block_metadata(&by_height.header, version)
        .await
        .unwrap();
    let events_bytes = client.events(&expected_hash).await.unwrap();

    let metadata = Metadata::decode(&meta_bytes).unwrap();
    let decoded = metadata.decode_block(&by_height.encode()).unwrap();
    let events = metadata.events(&events_bytes).unwrap();

    let (ext_idx, _tx_bytes) = decoded.transactions().next().unwrap();
    let ext_events = events_for_extrinsic(&events, ext_idx);
    let settled = outcome::settle(None, Ok(&ext_events));
    assert_eq!(settled.status, outcome::Status::Applied);
    assert_eq!(
        settled.reported_hash,
        parse_hash("48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45")
    );
}

#[tokio::test]
async fn follower_yields_real_preprod_blocks_from_tip_with_metadata_and_events() {
    let blocks = preprod_blocks();
    let session = Session::open(vec![blocks[0].clone()]).then_when_idle(blocks[1..].to_vec());
    let node = ScriptedNode::start(PREPROD_GENESIS, blocks.clone(), vec![session]).await;

    let mut follower = Follower::new(fast_config(&node.url, Network::Preprod, Start::Tip));

    for expected in &blocks {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected Block event");
        };
        assert_eq!(got.block_ref, block_ref_of(expected));
        assert_eq!(got.runtime_version, PREPROD_VERSION);
        let metadata = Metadata::decode(&got.metadata).unwrap();
        let decoded = got.decode(&metadata).unwrap();
        assert_eq!(decoded.header.hash, got.block_ref.hash);
        let events = metadata.events(&got.events).unwrap();
        assert!(!events.is_empty());
    }

    // Metadata for runtime 2001100 was cached after the first fetch.
    assert_eq!(node.requests.count_method("state_getMetadata"), 1);
}

#[tokio::test]
async fn follower_starts_from_height_and_from_saved_cursor() {
    let blocks = preprod_blocks();
    let node = ScriptedNode::start(
        PREPROD_GENESIS,
        blocks.clone(),
        vec![
            Session::open(vec![blocks[4].clone()]),
            Session::open(vec![blocks[4].clone()]),
        ],
    )
    .await;

    // 1. Start::Height(3379900) yields 3379900..=3379903 inclusive.
    let mut from_height = Follower::new(fast_config(
        &node.url,
        Network::Preprod,
        Start::Height(3_379_900),
    ));
    let mut seen_heights = vec![];
    for _ in 0..4 {
        let FollowEvent::Block(got) = next_event(&mut from_height).await else {
            panic!("expected block");
        };
        seen_heights.push(got.block_ref.height);
    }
    assert_eq!(
        seen_heights,
        vec![3_379_900, 3_379_901, 3_379_902, 3_379_903]
    );

    // 2. Start::Cursor resumes immediately after the saved block (3379901 -> yields 3379902, 3379903).
    let cursor = vec![block_ref_of(&blocks[1]), block_ref_of(&blocks[2])];
    let mut from_cursor = Follower::new(fast_config(
        &node.url,
        Network::Preprod,
        Start::Cursor(cursor),
    ));
    let mut resumed_heights = vec![];
    for _ in 0..2 {
        let FollowEvent::Block(got) = next_event(&mut from_cursor).await else {
            panic!("expected block");
        };
        resumed_heights.push(got.block_ref.height);
    }
    assert_eq!(resumed_heights, vec![3_379_902, 3_379_903]);
}

#[tokio::test]
async fn follower_yields_reset_and_new_fork_blocks_when_best_chain_switches() {
    let b0 = preprod_block(3_379_899);
    let b1 = preprod_block(3_379_900);
    let b2_old = preprod_block(3_379_901);

    // Build an alternate fork branching after b1 (height 3379900).
    let mut b2_fork = forked(3_379_901, b1["hash"].as_str().unwrap());
    // Change stateRoot slightly so b2_fork hashes differently from b2_old.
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

    let session = Session::open(vec![b0.clone()]).then_when_idle(vec![
        b1.clone(),
        b2_old.clone(),
        b3_fork.clone(),
    ]);
    let node = ScriptedNode::start(PREPROD_GENESIS, all_blocks, vec![session]).await;

    let mut follower = Follower::new(fast_config(&node.url, Network::Preprod, Start::Tip));

    // Old fork: 3379899, 3379900, 3379901 (old)
    let e0 = next_event(&mut follower).await;
    let e1 = next_event(&mut follower).await;
    let e2 = next_event(&mut follower).await;
    assert!(matches!(e0, FollowEvent::Block(b) if b.block_ref == block_ref_of(&b0)));
    assert!(matches!(e1, FollowEvent::Block(b) if b.block_ref == block_ref_of(&b1)));
    assert!(matches!(e2, FollowEvent::Block(b) if b.block_ref == block_ref_of(&b2_old)));

    // Fork switch -> Reset to shared block b1 (3379900), then b2_fork, then b3_fork!
    let reset = next_event(&mut follower).await;
    assert_eq!(reset, FollowEvent::Reset(block_ref_of(&b1)));

    let f2 = next_event(&mut follower).await;
    let f3 = next_event(&mut follower).await;
    assert!(matches!(f2, FollowEvent::Block(b) if b.block_ref == block_ref_of(&b2_fork)));
    assert!(matches!(f3, FollowEvent::Block(b) if b.block_ref == block_ref_of(&b3_fork)));
}

#[tokio::test]
async fn follower_in_finalized_mode_subscribes_to_finalized_heads_with_no_resets() {
    let blocks = preprod_blocks();
    let session = Session::open(vec![blocks[0].clone()]).then_when_idle(blocks[1..].to_vec());
    let node = ScriptedNode::start(PREPROD_GENESIS, blocks.clone(), vec![session]).await;

    let mut cfg = fast_config(&node.url, Network::Preprod, Start::Tip);
    cfg.mode = FollowMode::Finalized;
    let mut follower = Follower::new(cfg);

    for expected in &blocks {
        match next_event(&mut follower).await {
            FollowEvent::Block(got) => assert_eq!(got.block_ref, block_ref_of(expected)),
            FollowEvent::Reset(r) => panic!("unexpected reset in finalized mode: {r}"),
        }
    }

    assert_eq!(
        node.requests.count_method("chain_subscribeFinalizedHeads"),
        1
    );
    assert_eq!(node.requests.count_method("chain_subscribeNewHeads"), 0);
}

#[tokio::test]
async fn dropped_connection_retries_with_backoff_and_resumes_without_skipping_or_repeating() {
    let blocks = preprod_blocks();
    // Connection 1 delivers b0 and b1, then hangs up when b2 is requested.
    // Connection 2 announces b4 and serves the rest cleanly.
    let session1 = Session::hanging_up_after(2, vec![blocks[0].clone()])
        .then_when_idle(vec![blocks[1].clone(), blocks[2].clone()]);
    let session2 = Session::open(vec![blocks[4].clone()]);

    let node = ScriptedNode::start(PREPROD_GENESIS, blocks.clone(), vec![session1, session2]).await;

    let mut follower = Follower::new(fast_config(&node.url, Network::Preprod, Start::Tip));

    let mut got_refs = vec![];
    for _ in 0..blocks.len() {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected Block");
        };
        got_refs.push(got.block_ref);
    }

    let expected_refs: Vec<_> = blocks.iter().map(block_ref_of).collect();
    assert_eq!(got_refs, expected_refs);
    assert!(
        node.connection_count() >= 2,
        "expected reconnect, got {} connections",
        node.connection_count()
    );
}

#[tokio::test]
async fn follower_refuses_node_on_wrong_network_immediately_naming_both() {
    let blocks = preprod_blocks();
    let node = ScriptedNode::start(PREVIEW_GENESIS, blocks, vec![]).await;

    let mut follower = Follower::new(fast_config(&node.url, Network::Preprod, Start::Tip));
    let err = tokio::time::timeout(WAIT, follower.next())
        .await
        .expect("timed out")
        .unwrap_err();

    let FollowError::WrongNetwork(wrong) = err else {
        panic!("expected WrongNetwork, got {err:?}");
    };
    assert_eq!(
        wrong.to_string(),
        "the node is on Midnight preview, not Midnight preprod"
    );
    assert_eq!(node.connection_count(), 1, "must not retry wrong network");
}

#[tokio::test]
async fn follower_fetches_new_metadata_across_runtime_upgrade() {
    let chain = chain_with_versions(&[100, 100, 101, 101]);
    let genesis_hex = chain[0]["hash"].as_str().unwrap().to_owned();
    let genesis_hash = parse_hash(&genesis_hex).unwrap();
    let genesis_static: &'static str = Box::leak(genesis_hex.into_boxed_str());

    let session = Session::open(vec![chain[3].clone()]);
    let node = ScriptedNode::start(genesis_static, chain.clone(), vec![session]).await;

    let mut follower = Follower::new(fast_config(
        &node.url,
        Network::Custom(genesis_hash),
        Start::Origin,
    ));

    let mut versions = vec![];
    for _ in 0..4 {
        let FollowEvent::Block(got) = next_event(&mut follower).await else {
            panic!("expected block");
        };
        assert_eq!(
            got.metadata.as_slice(),
            format!("metadata-v{}", got.runtime_version).as_bytes()
        );
        versions.push(got.runtime_version);
    }

    assert_eq!(versions, vec![100, 100, 101, 101]);
    assert_eq!(node.requests.count_method("state_getMetadata"), 2);
}

#[tokio::test]
async fn saved_cursor_falls_back_with_reset_when_highest_saved_block_was_orphaned() {
    let blocks = preprod_blocks();
    let shared = block_ref_of(&blocks[1]); // height 3379900
    let orphaned = BlockRef {
        height: 3_379_901,
        hash: [0xee; 32],
    };

    let session = Session::open(vec![blocks[3].clone()]);
    let node = ScriptedNode::start(PREPROD_GENESIS, blocks.clone(), vec![session]).await;

    let mut follower = Follower::new(fast_config(
        &node.url,
        Network::Preprod,
        Start::Cursor(vec![orphaned, shared]),
    ));

    // Must reset to the older shared block, then yield 3379901 and 3379902.
    assert_eq!(next_event(&mut follower).await, FollowEvent::Reset(shared));
    let b2 = next_event(&mut follower).await;
    let b3 = next_event(&mut follower).await;
    assert!(matches!(b2, FollowEvent::Block(b) if b.block_ref == block_ref_of(&blocks[2])));
    assert!(matches!(b3, FollowEvent::Block(b) if b.block_ref == block_ref_of(&blocks[3])));
}

#[tokio::test]
async fn fork_deeper_than_remembered_blocks_returns_too_deep_immediately() {
    let main_chain = chain_with_versions(&[1, 1, 1, 1, 1, 1]);
    let genesis_hex = main_chain[0]["hash"].as_str().unwrap().to_owned();
    let genesis_hash = parse_hash(&genesis_hex).unwrap();
    let genesis_static: &'static str = Box::leak(genesis_hex.into_boxed_str());

    // Alternate fork leaves at height 1 (below the last 2 remembered blocks: 4 and 5).
    let fork = made_up_blocks(
        main_chain[1]["hash"].as_str().unwrap(),
        &[2, 3, 4, 5, 6],
        "f0",
        &[1, 1, 1, 1, 1],
    );

    let mut all = main_chain.clone();
    all.extend(fork.clone());

    let session = Session::open(vec![main_chain[5].clone()]).then_when_idle(vec![fork[4].clone()]);
    let node = ScriptedNode::start(genesis_static, all, vec![session]).await;

    let mut cfg = fast_config(&node.url, Network::Custom(genesis_hash), Start::Origin);
    cfg.remembered_blocks = 2;
    let mut follower = Follower::new(cfg);

    for _ in 0..6 {
        assert!(matches!(
            next_event(&mut follower).await,
            FollowEvent::Block(_)
        ));
    }

    let err = tokio::time::timeout(WAIT, follower.next())
        .await
        .expect("timed out")
        .unwrap_err();
    assert!(
        matches!(err, FollowError::TooDeep(_)),
        "expected TooDeep, got {err:?}"
    );
}

#[tokio::test]
async fn finalized_mode_rejects_conflicting_finalized_head() {
    let blocks = preprod_blocks();
    let mut conflicting = forked(3_379_900, blocks[0]["hash"].as_str().unwrap());
    conflicting["chain_getBlock"]["block"]["header"]["stateRoot"] =
        json!(format!("0x{}", "cc".repeat(32)));
    let hash = Header::from_json(&conflicting["chain_getBlock"]["block"]["header"])
        .unwrap()
        .hash();
    conflicting["hash"] = json!(format!("0x{}", hex::encode(hash)));

    let mut all = blocks[..2].to_vec();
    all.push(conflicting.clone());

    let session = Session::open(vec![blocks[0].clone()])
        .then_when_idle(vec![blocks[1].clone(), conflicting.clone()]);
    let node = ScriptedNode::start(PREPROD_GENESIS, all, vec![session]).await;

    let mut cfg = fast_config(&node.url, Network::Preprod, Start::Tip);
    cfg.mode = FollowMode::Finalized;
    let mut follower = Follower::new(cfg);

    assert!(matches!(
        next_event(&mut follower).await,
        FollowEvent::Block(_)
    ));
    assert!(matches!(
        next_event(&mut follower).await,
        FollowEvent::Block(_)
    ));

    let err = tokio::time::timeout(WAIT, follower.next())
        .await
        .expect("timed out")
        .unwrap_err();
    assert!(
        matches!(err, FollowError::FinalityViolation(_)),
        "expected FinalityViolation, got {err:?}"
    );
}

#[tokio::test]
async fn finalized_mode_rejects_conflicting_finalized_head_at_older_height() {
    let blocks = preprod_blocks();
    // Build a conflicting block at height 3379900 (blocks[1]), which will be
    // strictly below last.height (3379902 = blocks[3]) and at the lower edge
    // of a 3-block remembered window [3379900, 3379901, 3379902].
    let mut conflicting = forked(3_379_900, blocks[0]["hash"].as_str().unwrap());
    conflicting["chain_getBlock"]["block"]["header"]["stateRoot"] =
        json!(format!("0x{}", "dd".repeat(32)));
    let hash = Header::from_json(&conflicting["chain_getBlock"]["block"]["header"])
        .unwrap()
        .hash();
    conflicting["hash"] = json!(format!("0x{}", hex::encode(hash)));
    assert_ne!(
        block_ref_of(&conflicting).hash,
        block_ref_of(&blocks[1]).hash,
        "conflicting header must have a different hash from blocks[1]"
    );

    let mut all = blocks.clone();
    all.push(conflicting.clone());

    let session = Session::open(vec![blocks[0].clone()]).then_when_idle(vec![
        blocks[1].clone(),
        blocks[2].clone(),
        blocks[3].clone(),
        conflicting.clone(),
        blocks[4].clone(),
    ]);
    let node = ScriptedNode::start(PREPROD_GENESIS, all, vec![session]).await;

    let mut cfg = fast_config(&node.url, Network::Preprod, Start::Tip);
    cfg.mode = FollowMode::Finalized;
    cfg.remembered_blocks = 3;
    let mut follower = Follower::new(cfg);

    for expected in &blocks[..4] {
        match next_event(&mut follower).await {
            FollowEvent::Block(got) => assert_eq!(got.block_ref, block_ref_of(expected)),
            FollowEvent::Reset(r) => panic!("unexpected reset in finalized mode: {r}"),
        }
    }

    let err = match tokio::time::timeout(WAIT, follower.next())
        .await
        .expect("timed out waiting for FinalityViolation")
    {
        Err(err) => err,
        Ok(FollowEvent::Block(got)) => panic!(
            "conflicting older finalized head must fail with FinalityViolation, \
             but follower kept going and yielded block {}",
            got.block_ref
        ),
        Ok(FollowEvent::Reset(r)) => panic!(
            "conflicting older finalized head must fail with FinalityViolation, \
             but follower yielded Reset({r})"
        ),
    };
    assert!(
        matches!(err, FollowError::FinalityViolation(_)),
        "expected FinalityViolation, got {err:?}"
    );
    assert_eq!(
        node.connection_count(),
        1,
        "must not retry finality violation"
    );
}

#[tokio::test]
async fn finalized_mode_ignores_same_finalized_head_at_older_height_and_continues() {
    let blocks = preprod_blocks();
    // Advance through blocks[0..=2], then re-announce blocks[1] (middle of trail)
    // and blocks[0] (lowest on trail), then advance to blocks[3].
    let session = Session::open(vec![blocks[0].clone()]).then_when_idle(vec![
        blocks[1].clone(),
        blocks[2].clone(),
        blocks[1].clone(),
        blocks[0].clone(),
        blocks[3].clone(),
    ]);
    let node = ScriptedNode::start(PREPROD_GENESIS, blocks.clone(), vec![session]).await;

    let mut cfg = fast_config(&node.url, Network::Preprod, Start::Tip);
    cfg.mode = FollowMode::Finalized;
    let mut follower = Follower::new(cfg);

    for expected in [&blocks[0], &blocks[1], &blocks[2], &blocks[3]] {
        match next_event(&mut follower).await {
            FollowEvent::Block(got) => assert_eq!(got.block_ref, block_ref_of(expected)),
            FollowEvent::Reset(r) => panic!("unexpected reset in finalized mode: {r}"),
        }
    }

    assert_eq!(
        node.connection_count(),
        1,
        "must not reconnect on duplicate older head"
    );
}

#[tokio::test]
async fn finalized_mode_ignores_finalized_head_older_than_remembered_window_and_continues() {
    let blocks = preprod_blocks();
    // Build a block at height 3379899 (blocks[0]'s height) with a different hash.
    // Once blocks[0..=2] are yielded with remembered_blocks = 2, height 3379899
    // has been evicted from the trail, so any finalized head at that height must
    // be ignored cleanly without error or extra RPC lookups.
    let mut evicted_other = blocks[0].clone();
    evicted_other["chain_getBlock"]["block"]["header"]["stateRoot"] =
        json!(format!("0x{}", "ee".repeat(32)));
    let hash = Header::from_json(&evicted_other["chain_getBlock"]["block"]["header"])
        .unwrap()
        .hash();
    evicted_other["hash"] = json!(format!("0x{}", hex::encode(hash)));
    assert_ne!(
        block_ref_of(&evicted_other).hash,
        block_ref_of(&blocks[0]).hash,
        "evicted_other must have a different hash from blocks[0]"
    );

    let mut all = blocks.clone();
    all.push(evicted_other.clone());

    let session = Session::open(vec![blocks[0].clone()]).then_when_idle(vec![
        blocks[1].clone(),
        blocks[2].clone(),
        blocks[0].clone(),
        evicted_other.clone(),
        blocks[3].clone(),
    ]);
    let node = ScriptedNode::start(PREPROD_GENESIS, all, vec![session]).await;

    let mut cfg = fast_config(&node.url, Network::Preprod, Start::Tip);
    cfg.mode = FollowMode::Finalized;
    cfg.remembered_blocks = 2;
    let mut follower = Follower::new(cfg);

    for expected in [&blocks[0], &blocks[1], &blocks[2], &blocks[3]] {
        match next_event(&mut follower).await {
            FollowEvent::Block(got) => assert_eq!(got.block_ref, block_ref_of(expected)),
            FollowEvent::Reset(r) => panic!("unexpected reset in finalized mode: {r}"),
        }
    }

    assert_eq!(
        node.connection_count(),
        1,
        "must not reconnect on head older than remembered window"
    );
    assert_eq!(
        node.requests.count_method("chain_getBlockHash"),
        1,
        "must not make extra chain_getBlockHash RPCs for evicted heights"
    );
}
