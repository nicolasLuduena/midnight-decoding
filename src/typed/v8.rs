//! Typed access to Midnight Ledger 8 upstream types and crates.
//!
//! Available when the `ledger-8` feature is enabled.
//!
//! Decoding through this module runs on a pooled 64 MiB-stack decoder thread.
//! User-transaction decoders enforce `max_transaction_size`, `max_nodes`,
//! `max_child_refs`, and Ledger 8's `max_written_out_nodes` (configurable via
//! [`decode_transaction_with_limits`]). System-transaction decoders enforce
//! `max_transaction_size` and, before upstream deserialization, `max_items`
//! on each list-length prefix (configurable via
//! [`decode_system_transaction_with_limits`]). The hashing, transcript, and
//! logged-byte limits in [`crate::Limits`], and the item limit for user
//! transactions, apply only to Read; walking the returned upstream types is
//! the caller's responsibility.
//!
//! # Examples
//!
//! ```no_run
//! use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
//! use midnight_decoding::typed::v8;
//!
//! # fn main() -> Result<(), midnight_decoding::Error> {
//! let bytes: &[u8] = &[];
//! let tx: v8::Transaction = v8::decode_transaction(bytes)?;
//! let hash: HashOutput = tx.transaction_hash().0;
//! println!("Ledger 8 hash: {:02x?}", hash.0);
//! # Ok(())
//! # }
//! ```

/// Upstream `midnight-coin-structure` crate for Ledger 8.
pub use midnight_coin_structure_v8 as midnight_coin_structure;
/// Upstream `midnight-ledger` crate for Ledger 8.
pub use midnight_ledger_v8 as midnight_ledger;
/// Upstream `midnight-onchain-runtime` crate for Ledger 8.
pub use midnight_onchain_runtime_v8 as midnight_onchain_runtime;
/// Upstream `midnight-onchain-state` crate for Ledger 8.
pub use midnight_onchain_state_v8 as midnight_onchain_state;
/// Upstream `midnight-onchain-vm` crate for Ledger 8.
pub use midnight_onchain_vm_v8 as midnight_onchain_vm;
/// Upstream `midnight-storage` crate for Ledger 8.
pub use midnight_storage_v8 as midnight_storage;
/// Upstream `midnight-transient-crypto` crate for Ledger 8.
pub use midnight_transient_crypto_v8 as midnight_transient_crypto;
/// Upstream `midnight-zswap` crate for Ledger 8.
pub use midnight_zswap_v8 as midnight_zswap;

use crate::LedgerVersion;
use crate::read_system::v8::decode as decode_sys;
use crate::v8::check_node_graph as check_tx;
use crate::v8::decode as decode_tx;

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V8;

/// Fully instantiated upstream Ledger 8 on-chain transaction type.
pub type Transaction = crate::v8::Full;

/// Upstream Ledger 8 on-chain system transaction type.
pub type SystemTransaction = midnight_ledger_v8::structure::SystemTransaction;

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

pub use shared::{
    decode_system_transaction, decode_system_transaction_with_limits,
    decode_system_transaction_with_max_size, decode_transaction, decode_transaction_with_limits,
    decode_transaction_with_max_size,
};
