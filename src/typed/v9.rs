//! Typed access to Midnight Ledger 9 upstream types and crates.
//!
//! Available when the `ledger-9` feature is enabled.
//!
//! Decoding through this module runs on a pooled 64 MiB-stack decoder thread.
//! User-transaction decoders enforce `max_transaction_size`, `max_nodes`, and
//! `max_child_refs` (configurable via [`decode_transaction_with_limits`]).
//! System-transaction decoders enforce `max_transaction_size` and, before
//! upstream deserialization, `max_items` on each list-length prefix
//! (configurable via [`decode_system_transaction_with_limits`]). The hashing,
//! transcript, and logged-byte limits in [`crate::Limits`], and the item limit
//! for user transactions, apply only to Read; walking the returned upstream
//! types is the caller's responsibility.
//!
//! # Examples
//!
//! ```no_run
//! use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
//! use midnight_decoding::typed::v9;
//!
//! # fn main() -> Result<(), midnight_decoding::Error> {
//! let bytes: &[u8] = &[];
//! let tx: v9::Transaction = v9::decode_transaction(bytes)?;
//! let hash: HashOutput = tx.transaction_hash().0;
//! println!("Ledger 9 hash: {:02x?}", hash.0);
//! # Ok(())
//! # }
//! ```

/// Upstream `midnight-coin-structure` crate for Ledger 9.
pub use midnight_coin_structure;
/// Upstream `midnight-ledger-v9` crate for Ledger 9.
pub use midnight_ledger_v9 as midnight_ledger;
/// Upstream `midnight-onchain-runtime` crate for Ledger 9.
pub use midnight_onchain_runtime;
/// Upstream `midnight-onchain-state` crate for Ledger 9.
pub use midnight_onchain_state;
/// Upstream `midnight-onchain-vm` crate for Ledger 9.
pub use midnight_onchain_vm;
/// Upstream `midnight-storage` crate for Ledger 9.
pub use midnight_storage;
/// Upstream `midnight-transient-crypto` crate for Ledger 9.
pub use midnight_transient_crypto;
/// Upstream `midnight-zswap` crate for Ledger 9.
pub use midnight_zswap;

use crate::LedgerVersion;
use crate::read_system::v9::decode as decode_sys;
use crate::v9::check_node_graph as check_tx;
use crate::v9::decode as decode_tx;

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V9;

/// Fully instantiated upstream Ledger 9 on-chain transaction type.
pub type Transaction = crate::v9::Full;

/// Upstream Ledger 9 on-chain system transaction type.
pub type SystemTransaction = midnight_ledger_v9::structure::SystemTransaction;

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

pub use shared::{
    decode_system_transaction, decode_system_transaction_with_limits,
    decode_system_transaction_with_max_size, decode_transaction, decode_transaction_with_limits,
    decode_transaction_with_max_size,
};
