//! A JSON-RPC client for a Midnight node, over a single WebSocket connection.
//!
//! Requests and the head subscription (`chain_subscribeNewHeads` or
//! `chain_subscribeFinalizedHeads`) share the connection. Only the newest head
//! announced is kept: intermediate blocks are reached through parent hashes or
//! by height, so heads that pile up during catch-up cost nothing.

use std::sync::Once;
use std::time::Duration;

use futures_util::{FutureExt, SinkExt, StreamExt};
use midnight_decoding::block::{Block, Hash, Header, hex_hash, json_hash};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::Error;

/// How long the WebSocket handshake may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// How long the answer to a single RPC request may take.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// How long to wait for a new head before treating the connection as dead.
const HEAD_TIMEOUT: Duration = Duration::from_secs(120);

/// Default largest incoming WebSocket message: 64 MiB.
const MAX_MESSAGE_SIZE: usize = 64 << 20;

/// Default largest incoming WebSocket frame payload: 16 MiB.
const MAX_FRAME_SIZE: usize = 16 << 20;

/// Largest payload of a WebSocket control frame (RFC 6455, section 5.5).
const MAX_CONTROL_PAYLOAD: usize = 125;

/// Notification method sent by `chain_subscribeNewHeads`.
const NEW_HEAD: &str = "chain_newHead";

/// Notification method sent by `chain_subscribeFinalizedHeads`.
const FINALIZED_HEAD: &str = "chain_finalizedHead";

/// The storage key of `System.Events`: `twox128("System") ++ twox128("Events")`.
pub const EVENTS_STORAGE_KEY: &str =
    "0x26aa394eea5630e07c48ae0c9558cef780d41e5e16056765bc8461851072c9d7";

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

static INSTALL_TLS_PROVIDER: Once = Once::new();

fn ensure_tls_provider() {
    INSTALL_TLS_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Timeouts applied to a [`Client`] connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Maximum duration of the WebSocket handshake.
    pub connect: Duration,
    /// Maximum duration to wait for an RPC response.
    pub answer: Duration,
    /// Maximum duration to wait for the next subscribed head notification.
    pub head: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: CONNECT_TIMEOUT,
            answer: ANSWER_TIMEOUT,
            head: HEAD_TIMEOUT,
        }
    }
}

/// Size limits on what a node may send over a [`Client`] connection.
///
/// A message or frame over its limit fails the read with
/// [`Error::Connection`], so a misbehaving node cannot make the client buffer
/// unbounded data. `None` removes a limit.
///
/// A frame can never be larger than the message it belongs to, so the frame
/// limit applied is at most the message limit (but never below the 125 bytes a
/// control frame may carry). A frame announcing more is refused on its header,
/// before any of its payload is buffered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketLimits {
    /// Largest incoming message in bytes, after reassembling its frames.
    pub max_message_size: Option<usize>,
    /// Largest incoming frame payload in bytes.
    pub max_frame_size: Option<usize>,
}

impl Default for WebSocketLimits {
    /// 64 MiB per message and 16 MiB per frame.
    fn default() -> Self {
        Self {
            max_message_size: Some(MAX_MESSAGE_SIZE),
            max_frame_size: Some(MAX_FRAME_SIZE),
        }
    }
}

impl WebSocketLimits {
    fn config(self) -> WebSocketConfig {
        let max_frame_size = match (self.max_message_size, self.max_frame_size) {
            (Some(message), frame) => {
                let message = message.max(MAX_CONTROL_PAYLOAD);
                Some(frame.map_or(message, |frame| frame.min(message)))
            }
            (None, frame) => frame,
        };

        WebSocketConfig {
            max_message_size: self.max_message_size,
            max_frame_size,
            ..WebSocketConfig::default()
        }
    }
}

/// A JSON-RPC over WebSocket client for a Midnight Substrate node.
pub struct Client {
    socket: Socket,
    next_id: u64,
    timeouts: Timeouts,
    /// Notification method currently subscribed to (`chain_newHead` or
    /// `chain_finalizedHead`).
    head_method: &'static str,
    /// The newest head announced by the node and not yet taken.
    head: Option<Header>,
    /// A connection failure met while a head was waiting to be taken, held
    /// back so that head is handed over first, and reported by the next read.
    failure: Option<Error>,
    /// Whether a pong to the node's ping may still sit unflushed in the write
    /// buffer, because the read that answered the ping was cancelled.
    pong_unflushed: bool,
}

fn lost(reason: impl std::fmt::Display) -> Error {
    Error::Connection(reason.to_string())
}

/// Handshake headers the WebSocket client sets itself, and headers that would
/// give the bodiless upgrade request a body. A caller may not set these.
const RESERVED_HEADERS: [&str; 7] = [
    "connection",
    "upgrade",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "content-length",
    "transfer-encoding",
];

/// Builds the WebSocket handshake request for `url` with `headers` added.
///
/// A `Host` header replaces the one taken from `url`; other headers are added
/// alongside any of the same name.
fn handshake_request(url: &str, headers: &[(String, String)]) -> Result<Request, Error> {
    let mut request = url.into_client_request().map_err(lost)?;

    for (name, value) in headers {
        let header = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| lost(format!("invalid HTTP header name {name:?}")))?;
        if RESERVED_HEADERS.contains(&header.as_str()) {
            return Err(lost(format!(
                "the HTTP header {name:?} is set by the WebSocket handshake and cannot be \
                 overridden"
            )));
        }

        // The value often holds a credential, so it is left out of the error.
        let value = HeaderValue::from_str(value)
            .map_err(|_| lost(format!("invalid value for HTTP header {name:?}")))?;

        let added = if header == tokio_tungstenite::tungstenite::http::header::HOST {
            request.headers_mut().try_insert(header, value).map(drop)
        } else {
            request.headers_mut().try_append(header, value).map(drop)
        };
        added.map_err(|_| lost("too many HTTP headers"))?;
    }

    Ok(request)
}

impl Client {
    /// Connects to a Midnight node at a `ws://` or `wss://` URL using default
    /// [`Timeouts`].
    pub async fn connect(url: &str) -> Result<Self, Error> {
        Self::connect_with_timeouts(url, Timeouts::default()).await
    }

    /// Connects to a Midnight node at a `ws://` or `wss://` URL with custom
    /// [`Timeouts`] and default [`WebSocketLimits`].
    pub async fn connect_with_timeouts(url: &str, timeouts: Timeouts) -> Result<Self, Error> {
        Self::connect_with_config(url, timeouts, WebSocketLimits::default()).await
    }

    /// Connects to a Midnight node at a `ws://` or `wss://` URL with custom
    /// [`Timeouts`] and [`WebSocketLimits`].
    pub async fn connect_with_config(
        url: &str,
        timeouts: Timeouts,
        limits: WebSocketLimits,
    ) -> Result<Self, Error> {
        Self::connect_with_headers(url, timeouts, limits, &[]).await
    }

    /// Connects to a Midnight node at a `ws://` or `wss://` URL with custom
    /// [`Timeouts`] and [`WebSocketLimits`], sending `headers` as extra HTTP
    /// headers in the WebSocket handshake (for example
    /// `("Authorization", "Bearer ...")` for a hosted RPC endpoint).
    ///
    /// A header name or value that is not valid in HTTP (such as one holding
    /// a line break) fails with [`Error::Connection`] before anything is sent.
    /// The error names the header but never repeats its value.
    pub async fn connect_with_headers(
        url: &str,
        timeouts: Timeouts,
        limits: WebSocketLimits,
        headers: &[(String, String)],
    ) -> Result<Self, Error> {
        ensure_tls_provider();

        let request = handshake_request(url, headers)?;
        let connecting =
            tokio_tungstenite::connect_async_with_config(request, Some(limits.config()), false);
        let (socket, _) = tokio::time::timeout(timeouts.connect, connecting)
            .await
            .map_err(|_| lost(format!("timed out connecting to {url}")))?
            .map_err(lost)?;

        Ok(Self {
            socket,
            next_id: 1,
            timeouts,
            head_method: NEW_HEAD,
            head: None,
            failure: None,
            pong_unflushed: false,
        })
    }

    /// Subscribes to every new best head via `chain_subscribeNewHeads`.
    pub async fn subscribe_new_heads(&mut self) -> Result<(), Error> {
        self.head_method = NEW_HEAD;
        self.head = None;
        self.call("chain_subscribeNewHeads", json!([])).await?;
        Ok(())
    }

    /// Subscribes to finalized heads only via `chain_subscribeFinalizedHeads`.
    pub async fn subscribe_finalized_heads(&mut self) -> Result<(), Error> {
        self.head_method = FINALIZED_HEAD;
        self.head = None;
        self.call("chain_subscribeFinalizedHeads", json!([]))
            .await?;
        Ok(())
    }

    /// Returns the newest announced head not yet taken, waiting for one if
    /// none has arrived yet.
    pub async fn next_head(&mut self) -> Result<Header, Error> {
        loop {
            if let Some(head) = self.newest_head()? {
                return Ok(head);
            }

            let message = tokio::time::timeout(self.timeouts.head, self.receive())
                .await
                .map_err(|_| lost("the node announced no new head for too long"))??;

            self.note(&message)?;
        }
    }

    /// Returns the newest announced head already buffered on the socket
    /// without waiting.
    ///
    /// If the connection fails after a head was received, that head is still
    /// returned and the next call reports the failure.
    pub fn newest_head(&mut self) -> Result<Option<Header>, Error> {
        loop {
            match self.receive().now_or_never() {
                None => break,
                Some(Ok(message)) => self.note(&message)?,
                Some(Err(error @ Error::Connection(_))) if self.head.is_some() => {
                    self.failure = Some(error);
                    break;
                }
                Some(Err(error)) => return Err(error),
            }
        }

        Ok(self.head.take())
    }

    /// Fetches the hash of the finalized head via `chain_getFinalizedHead`.
    pub async fn finalized_head(&mut self) -> Result<Hash, Error> {
        let answer = self.call("chain_getFinalizedHead", json!([])).await?;
        json_hash(&answer).map_err(|err| Error::Shape(err.to_string()))
    }

    /// Fetches the header of the block with `hash` via `chain_getHeader`, or
    /// `None` when the node does not have it.
    pub async fn header(&mut self, hash: &Hash) -> Result<Option<Header>, Error> {
        let answer = self
            .call("chain_getHeader", json!([hex_hash(hash)]))
            .await?;

        if answer.is_null() {
            return Ok(None);
        }

        let header = Header::from_json(&answer).map_err(|err| Error::Shape(err.to_string()))?;
        if header.hash() != *hash {
            return Err(Error::Shape(format!(
                "asked for header {}, got one that hashes to {}",
                hex::encode(hash),
                hex::encode(header.hash())
            )));
        }

        Ok(Some(header))
    }

    /// Fetches the hash of the canonical block at `height`, or `None` when the
    /// node has no block at that height yet.
    pub async fn block_hash(&mut self, height: u64) -> Result<Option<Hash>, Error> {
        let answer = self.call("chain_getBlockHash", json!([height])).await?;

        if answer.is_null() {
            return Ok(None);
        }

        json_hash(&answer)
            .map(Some)
            .map_err(|err| Error::Shape(err.to_string()))
    }

    /// Fetches the block with `hash` and verifies that its SCALE-encoded
    /// header hashes to `hash`.
    pub async fn block(&mut self, hash: &Hash) -> Result<Block, Error> {
        self.block_if_kept(hash)
            .await?
            .ok_or_else(|| Error::Shape(format!("the node has no block {}", hex::encode(hash))))
    }

    /// Fetches the block with `hash`, returning `None` if the node no longer
    /// keeps it (e.g. a pruned fork block).
    pub async fn block_if_kept(&mut self, hash: &Hash) -> Result<Option<Block>, Error> {
        let answer = self.call("chain_getBlock", json!([hex_hash(hash)])).await?;

        if answer.is_null() {
            return Ok(None);
        }

        let block = Block::from_json(&answer).map_err(|err| Error::Shape(err.to_string()))?;

        if block.hash() != *hash {
            return Err(Error::Shape(format!(
                "asked for block {}, got one that hashes to {}",
                hex::encode(hash),
                hex::encode(block.hash())
            )));
        }

        Ok(Some(block))
    }

    /// Fetches the canonical block at `height`, verifying both its header hash
    /// and its height.
    pub async fn block_at(&mut self, height: u64) -> Result<Block, Error> {
        let hash = self
            .block_hash(height)
            .await?
            .ok_or_else(|| Error::Shape(format!("the node has no block at height {height}")))?;

        let block = self.block(&hash).await?;

        if block.header.number != height {
            return Err(Error::Shape(format!(
                "asked for the block at height {height}, got one at height {}",
                block.header.number
            )));
        }

        Ok(block)
    }

    /// Fetches the runtime `specVersion` in the state at `hash`.
    pub async fn runtime_version(&mut self, hash: &Hash) -> Result<u32, Error> {
        let answer = self
            .call("state_getRuntimeVersion", json!([hex_hash(hash)]))
            .await?;

        answer
            .get("specVersion")
            .and_then(Value::as_u64)
            .and_then(|version| u32::try_from(version).ok())
            .ok_or_else(|| {
                Error::Shape(format!(
                    "the runtime version of block {} has no spec version: {answer}",
                    hex::encode(hash)
                ))
            })
    }

    /// Fetches the SCALE-encoded runtime metadata in the state at `hash`.
    pub async fn metadata(&mut self, hash: &Hash) -> Result<Vec<u8>, Error> {
        let answer = self
            .call("state_getMetadata", json!([hex_hash(hash)]))
            .await?;

        let text = answer.as_str().ok_or_else(|| {
            Error::Shape(format!(
                "the node gave no metadata for block {}",
                hex::encode(hash)
            ))
        })?;

        hex::decode(text.strip_prefix("0x").unwrap_or(text))
            .map_err(|error| Error::Shape(format!("the metadata is not hex: {error}")))
    }

    /// Fetches the SCALE-encoded `System.Events` storage value in the state
    /// after block `hash`.
    ///
    /// A block whose state holds `null` at `System.Events` (such as genesis)
    /// returns `[0x00]` (an empty SCALE list).
    pub async fn events(&mut self, hash: &Hash) -> Result<Vec<u8>, Error> {
        let answer = self
            .call(
                "state_getStorage",
                json!([EVENTS_STORAGE_KEY, hex_hash(hash)]),
            )
            .await?;

        match answer {
            Value::Null => Ok(vec![0x00]),
            Value::String(text) => {
                hex::decode(text.strip_prefix("0x").unwrap_or(&text)).map_err(|error| {
                    Error::Shape(format!(
                        "the runtime events of block {} are not hex: {error}",
                        hex::encode(hash)
                    ))
                })
            }
            other => Err(Error::Shape(format!(
                "the node gave no runtime events for block {}: {other}",
                hex::encode(hash)
            ))),
        }
    }

    /// Returns the spec version of the runtime that built `header`, reading
    /// from the header's `MNSV` digest log first and falling back to
    /// `state_getRuntimeVersion` on `header.built_on()`.
    pub async fn block_runtime_version(&mut self, header: &Header) -> Result<u32, Error> {
        match header.runtime_version() {
            Some(version) => Ok(version),
            None => self.runtime_version(&header.built_on()).await,
        }
    }

    /// Fetches the SCALE runtime metadata for `version` from the state
    /// `header` was built on, after verifying that state holds `version`.
    pub async fn block_metadata(
        &mut self,
        header: &Header,
        version: u32,
    ) -> Result<Vec<u8>, Error> {
        let state = header.built_on();
        let held = self.runtime_version(&state).await?;

        if held != version {
            return Err(Error::Shape(format!(
                "{} was built by runtime version {version}, but the state it was built on holds \
                 version {held}",
                header.block_ref()
            )));
        }

        self.metadata(&state).await
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, Error> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);

        let request = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });

        self.socket
            .send(Message::text(request.to_string()))
            .await
            .map_err(lost)?;

        tokio::time::timeout(self.timeouts.answer, self.answer(id, method))
            .await
            .map_err(|_| lost(format!("the node took too long to answer `{method}`")))?
    }

    async fn answer(&mut self, id: u64, method: &str) -> Result<Value, Error> {
        loop {
            let mut message = self.receive().await?;

            if message.get("method").is_some() {
                self.note(&message)?;
                continue;
            }

            if message.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }

            // `"error": null` is no error: the reply must then carry a result.
            if let Some(error) = message.get("error").filter(|error| !error.is_null()) {
                return Err(Error::Rejected {
                    method: method.to_owned(),
                    message: error
                        .get("message")
                        .and_then(Value::as_str)
                        .map_or_else(|| error.to_string(), str::to_owned),
                });
            }

            // A reply must carry `result` (even when it is `null`) or
            // `error`: reading a missing one as `null` would pass a malformed
            // reply off as "no such block" or "no events".
            return message.get_mut("result").map(Value::take).ok_or_else(|| {
                Error::Shape(format!(
                    "the node's answer to `{method}` has neither a result nor an error"
                ))
            });
        }
    }

    fn note(&mut self, message: &Value) -> Result<(), Error> {
        if message.get("method").and_then(Value::as_str) != Some(self.head_method) {
            return Ok(());
        }

        let header = message
            .pointer("/params/result")
            .ok_or_else(|| Error::Shape("a new head without a header".into()))?;

        self.head = Some(Header::from_json(header).map_err(|err| Error::Shape(err.to_string()))?);

        Ok(())
    }

    async fn receive(&mut self) -> Result<Value, Error> {
        if let Some(error) = self.failure.take() {
            return Err(error);
        }

        if self.pong_unflushed {
            self.socket.flush().await.map_err(lost)?;
            self.pong_unflushed = false;
        }

        loop {
            let frame = match self.socket.next().await {
                Some(Ok(frame)) => frame,
                Some(Err(error)) => return Err(lost(error)),
                None => return Err(lost("the node closed the connection")),
            };

            match frame {
                Message::Text(text) => {
                    return serde_json::from_str(&text)
                        .map_err(|error| Error::Shape(format!("unreadable message: {error}")));
                }
                // Answer at once: an idle head subscription sends nothing else,
                // so a queued pong would otherwise wait for the next request.
                Message::Ping(payload) => {
                    self.pong_unflushed = true;
                    self.socket
                        .send(Message::Pong(payload))
                        .await
                        .map_err(lost)?;
                    self.pong_unflushed = false;
                }
                Message::Close(_) => return Err(lost("the node closed the connection")),
                Message::Binary(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "ws://127.0.0.1:9944";

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn a_rejected_header_value_is_never_repeated_in_the_error() {
        let error = handshake_request(
            URL,
            &headers(&[("Authorization", "Bearer secret-token\r\nX-Evil: 1")]),
        )
        .unwrap_err();

        let shown = error.to_string();
        assert!(shown.contains("Authorization"), "{shown}");
        assert!(!shown.contains("secret-token"), "{shown}");
    }

    #[test]
    fn handshake_and_body_framing_headers_are_refused() {
        for name in [
            "Connection",
            "Upgrade",
            "Sec-WebSocket-Key",
            "sec-websocket-version",
            "Sec-WebSocket-Extensions",
            "Content-Length",
            "Transfer-Encoding",
        ] {
            let result = handshake_request(URL, &headers(&[(name, "1")]));
            assert!(
                matches!(result, Err(Error::Connection(_))),
                "{name} was accepted"
            );
        }
    }

    #[test]
    fn a_host_header_replaces_the_host_of_the_url() {
        let request = handshake_request(URL, &headers(&[("Host", "rpc.example.org")])).unwrap();

        let hosts: Vec<_> = request.headers().get_all("host").iter().collect();
        assert_eq!(hosts, ["rpc.example.org"]);
    }

    #[test]
    fn repeated_headers_are_all_sent() {
        let request = handshake_request(
            URL,
            &headers(&[
                ("X-Tag", "one"),
                ("X-Tag", "two"),
                ("Authorization", "Bearer t"),
            ]),
        )
        .unwrap();

        let tags: Vec<_> = request.headers().get_all("x-tag").iter().collect();
        assert_eq!(tags, ["one", "two"]);
        assert_eq!(request.headers()["authorization"], "Bearer t");
    }

    #[test]
    fn a_huge_header_list_fails_instead_of_panicking() {
        let many: Vec<(String, String)> = (0..40_000)
            .map(|i| (format!("x-h{i}"), "v".to_owned()))
            .collect();

        assert!(matches!(
            handshake_request(URL, &many),
            Err(Error::Connection(_))
        ));
    }
}
