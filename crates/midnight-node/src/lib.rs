//! Async JSON-RPC client and chain follower for Midnight Substrate nodes.
//!
//! This crate isolates all async runtime (`tokio`) and WebSocket
//! (`tokio-tungstenite`) dependencies so that `midnight-decoding` remains
//! completely synchronous.
//!
//! - [`Network`] identifies Midnight mainnet, preprod, preview, or a custom
//!   network by its genesis block hash.
//! - [`Client`] speaks JSON-RPC over `ws://` or `wss://` to fetch blocks,
//!   headers, runtime metadata, and runtime events, and to subscribe to new or
//!   finalized heads. It can send extra HTTP headers (such as
//!   `Authorization`) in the WebSocket handshake.
//! - [`Trail`] and [`Rejoin`] track recent blocks and locate fork points.
//! - [`Follower`] combines all of the above to stream blocks in order from the
//!   tip, a height, or a saved cursor, with fork resets (or finalized-only
//!   mode) and automatic reconnect with jittered exponential backoff. Call
//!   [`Follower::next`] in a loop or turn it into a stream with
//!   [`Follower::into_stream`]. Each [`FollowedBlock`] decodes itself and its
//!   runtime events with [`FollowedBlock::decode_block`] and
//!   [`FollowedBlock::decode_events`], parsing its runtime's metadata at most
//!   once per cached runtime version.

#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

mod follower;
mod metadata_cache;
mod network;
mod rpc;
mod trail;

pub use follower::{
    DEFAULT_MAX_CACHED_METADATA, DEFAULT_REMEMBERED_BLOCKS, FollowError, FollowEvent, FollowMode,
    FollowedBlock, Follower, FollowerConfig, RetryPolicy, Start,
};
pub use midnight_decoding::block::{
    Block, BlockRef, DecodeError, DecodedBlock, Event, Hash, Header, Metadata, Phase, parse_hash,
};
pub use network::{Network, WrongNetwork};
pub use rpc::{Client, EVENTS_STORAGE_KEY, Timeouts, WebSocketLimits};
pub use trail::{
    Found, Place, Rejoin, RejoinError, StartOnNode, Step, TooDeep, Trail, find_start, rejoin,
};

/// Low-level error from speaking to a Midnight node over JSON-RPC.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// WebSocket connection, timeout, or transport failure.
    #[error("connection to the node failed: {0}")]
    Connection(String),

    /// JSON-RPC error returned by the node for a request.
    #[error("the node rejected `{method}`: {message}")]
    Rejected {
        /// JSON-RPC method name.
        method: String,
        /// Error message returned by the node.
        message: String,
    },

    /// The node returned a response with an unexpected shape or mismatched
    /// block hash/height.
    #[error("unexpected answer from the node: {0}")]
    Shape(String),
}
