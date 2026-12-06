//! System transaction readers and decoders for compiled-in ledger versions.

use std::fmt::{self, Write as _};

use midnight_serialize::{Serializable, Tagged, tagged_serialize};

/// Checks that a list inside a system transaction stays within `max_items`.
fn check_list_limit(count: usize, max_items: usize) -> Result<(), String> {
    if count > max_items {
        return Err(format!(
            "it holds {count} items, more than the {max_items} item limit"
        ));
    }
    Ok(())
}

/// Serializes upstream ledger parameters in the ledger's canonical tagged
/// format.
fn serialize_parameters<T: Serializable + Tagged>(params: &T) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    tagged_serialize(params, &mut bytes).map_err(|error| error.to_string())?;
    Ok(bytes)
}

/// Maximum number of bytes captured from a `Debug` representation when
/// extracting an unrecognized upstream variant name.
const MAX_VARIANT_NAME_BYTES: usize = 128;

/// Extracts the leading Rust identifier from `value`'s `Debug` output without
/// formatting the rest of its fields.
fn variant_name(value: &impl fmt::Debug) -> String {
    struct IdentCapture {
        buf: String,
    }

    impl fmt::Write for IdentCapture {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for ch in s.chars() {
                if (ch.is_ascii_alphanumeric() || ch == '_')
                    && self.buf.len() < MAX_VARIANT_NAME_BYTES
                {
                    self.buf.push(ch);
                } else {
                    // Stop formatting as soon as the variant identifier ends.
                    return Err(fmt::Error);
                }
            }
            Ok(())
        }
    }

    let mut capture = IdentCapture { buf: String::new() };
    let _ = write!(&mut capture, "{value:?}");
    if capture.buf.is_empty() {
        "Unknown".into()
    } else {
        capture.buf
    }
}

#[cfg(feature = "ledger-8")]
pub(crate) mod v8 {
    use midnight_ledger_v8::structure::{
        ClaimKind as LedgerClaimKind, OutputInstructionShielded, OutputInstructionUnshielded,
        SystemTransaction as LedgerSystemTransaction,
    };
    use midnight_serialize::tagged_deserialize;

    use super::{check_list_limit, serialize_parameters, variant_name};
    use crate::{
        ClaimKind, LedgerVersion, Limits, ShieldedOutputInstruction, SystemTransaction,
        SystemTransactionKind, UnshieldedOutputInstruction,
    };

    /// Deserializes a Ledger 8 system transaction (including its tag) into the
    /// upstream ledger's own type without applying Read's item limits.
    pub(crate) fn decode(mut bytes: &[u8]) -> Result<LedgerSystemTransaction, String> {
        tagged_deserialize(&mut bytes).map_err(|error| error.to_string())
    }

    /// Reads a Ledger 8 system transaction (including its tag) within `limits`.
    pub(crate) fn read(bytes: &[u8], limits: Limits) -> Result<SystemTransaction, String> {
        let tx = decode(bytes)?;
        within_budget(&tx, limits.max_items)?;

        let hash = tx.transaction_hash().0.0;
        let kind = match &tx {
            LedgerSystemTransaction::OverwriteParameters(params) => {
                SystemTransactionKind::OverwriteParameters {
                    parameters: serialize_parameters(params)?,
                }
            }
            LedgerSystemTransaction::DistributeNight(claim_kind, outputs) => {
                SystemTransactionKind::DistributeNight {
                    claim_kind: map_claim_kind(*claim_kind),
                    outputs: map_unshielded_outputs(outputs),
                }
            }
            LedgerSystemTransaction::PayBlockRewardsToTreasury { amount } => {
                SystemTransactionKind::PayBlockRewardsToTreasury { amount: *amount }
            }
            LedgerSystemTransaction::PayFromTreasuryShielded {
                outputs,
                nonce,
                token_type,
            } => SystemTransactionKind::PayFromTreasuryShielded {
                token_type: token_type.0.0,
                nonce: nonce.0,
                outputs: map_shielded_outputs(outputs),
            },
            LedgerSystemTransaction::PayFromTreasuryUnshielded {
                outputs,
                token_type,
            } => SystemTransactionKind::PayFromTreasuryUnshielded {
                token_type: token_type.0.0,
                outputs: map_unshielded_outputs(outputs),
            },
            LedgerSystemTransaction::DistributeReserve(amount) => {
                SystemTransactionKind::DistributeReserve { amount: *amount }
            }
            LedgerSystemTransaction::CNightGeneratesDustUpdate { .. } => {
                SystemTransactionKind::CNightGeneratesDustUpdate
            }
            other => SystemTransactionKind::Other {
                name: variant_name(other),
            },
        };

        Ok(SystemTransaction {
            hash,
            ledger_version: LedgerVersion::V8,
            kind,
        })
    }

    fn within_budget(tx: &LedgerSystemTransaction, max_items: usize) -> Result<(), String> {
        match tx {
            LedgerSystemTransaction::DistributeNight(_, outputs)
            | LedgerSystemTransaction::PayFromTreasuryUnshielded { outputs, .. } => {
                check_list_limit(outputs.len(), max_items)
            }
            LedgerSystemTransaction::PayFromTreasuryShielded { outputs, .. } => {
                check_list_limit(outputs.len(), max_items)
            }
            LedgerSystemTransaction::CNightGeneratesDustUpdate { events } => {
                check_list_limit(events.len(), max_items)
            }
            _ => Ok(()),
        }
    }

    fn map_claim_kind(kind: LedgerClaimKind) -> ClaimKind {
        match kind {
            LedgerClaimKind::Reward => ClaimKind::Reward,
            LedgerClaimKind::CardanoBridge => ClaimKind::CardanoBridge,
        }
    }

    fn map_unshielded_outputs(
        outputs: &[OutputInstructionUnshielded],
    ) -> Vec<UnshieldedOutputInstruction> {
        outputs
            .iter()
            .map(|output| UnshieldedOutputInstruction {
                recipient: output.target_address.0.0,
                amount: output.amount,
                nonce: output.nonce.0.0,
            })
            .collect()
    }

    fn map_shielded_outputs(
        outputs: &[OutputInstructionShielded],
    ) -> Vec<ShieldedOutputInstruction> {
        outputs
            .iter()
            .map(|output| ShieldedOutputInstruction {
                recipient: output.target_key.0.0,
                amount: output.amount,
            })
            .collect()
    }
}

#[cfg(feature = "ledger-9")]
pub(crate) mod v9 {
    use midnight_ledger_v9::structure::{
        ClaimKind as LedgerClaimKind, OutputInstructionShielded, OutputInstructionUnshielded,
        SystemTransaction as LedgerSystemTransaction,
    };
    use midnight_serialize::tagged_deserialize;

    use super::{check_list_limit, serialize_parameters, variant_name};
    use crate::{
        ClaimKind, LedgerVersion, Limits, ShieldedOutputInstruction, SystemTransaction,
        SystemTransactionKind, UnshieldedOutputInstruction,
    };

    /// Deserializes a Ledger 9 system transaction (including its tag) into the
    /// upstream ledger's own type without applying Read's item limits.
    pub(crate) fn decode(mut bytes: &[u8]) -> Result<LedgerSystemTransaction, String> {
        tagged_deserialize(&mut bytes).map_err(|error| error.to_string())
    }

    /// Reads a Ledger 9 system transaction (including its tag) within `limits`.
    pub(crate) fn read(bytes: &[u8], limits: Limits) -> Result<SystemTransaction, String> {
        let tx = decode(bytes)?;
        within_budget(&tx, limits.max_items)?;

        let hash = tx.transaction_hash().0.0;
        let kind = match &tx {
            LedgerSystemTransaction::OverwriteParameters(params) => {
                SystemTransactionKind::OverwriteParameters {
                    parameters: serialize_parameters(params)?,
                }
            }
            LedgerSystemTransaction::DistributeNight(claim_kind, outputs) => {
                SystemTransactionKind::DistributeNight {
                    claim_kind: map_claim_kind(*claim_kind),
                    outputs: map_unshielded_outputs(outputs),
                }
            }
            LedgerSystemTransaction::PayBlockRewardsToTreasury { amount } => {
                SystemTransactionKind::PayBlockRewardsToTreasury { amount: *amount }
            }
            LedgerSystemTransaction::PayFromTreasuryShielded {
                outputs,
                nonce,
                token_type,
            } => SystemTransactionKind::PayFromTreasuryShielded {
                token_type: token_type.0.0,
                nonce: nonce.0,
                outputs: map_shielded_outputs(outputs),
            },
            LedgerSystemTransaction::PayFromTreasuryUnshielded {
                outputs,
                token_type,
            } => SystemTransactionKind::PayFromTreasuryUnshielded {
                token_type: token_type.0.0,
                outputs: map_unshielded_outputs(outputs),
            },
            LedgerSystemTransaction::DistributeReserve { amount } => {
                SystemTransactionKind::DistributeReserve { amount: *amount }
            }
            LedgerSystemTransaction::CNightGeneratesDustUpdate { .. } => {
                SystemTransactionKind::CNightGeneratesDustUpdate
            }
            LedgerSystemTransaction::UnlockToTreasury { amount } => {
                SystemTransactionKind::UnlockToTreasury { amount: *amount }
            }
            LedgerSystemTransaction::UnlockToReserve { amount } => {
                SystemTransactionKind::UnlockToReserve { amount: *amount }
            }
            other => SystemTransactionKind::Other {
                name: variant_name(other),
            },
        };

        Ok(SystemTransaction {
            hash,
            ledger_version: LedgerVersion::V9,
            kind,
        })
    }

    fn within_budget(tx: &LedgerSystemTransaction, max_items: usize) -> Result<(), String> {
        match tx {
            LedgerSystemTransaction::DistributeNight(_, outputs)
            | LedgerSystemTransaction::PayFromTreasuryUnshielded { outputs, .. } => {
                check_list_limit(outputs.len(), max_items)
            }
            LedgerSystemTransaction::PayFromTreasuryShielded { outputs, .. } => {
                check_list_limit(outputs.len(), max_items)
            }
            LedgerSystemTransaction::CNightGeneratesDustUpdate { events } => {
                check_list_limit(events.len(), max_items)
            }
            _ => Ok(()),
        }
    }

    fn map_claim_kind(kind: LedgerClaimKind) -> ClaimKind {
        match kind {
            LedgerClaimKind::Reward => ClaimKind::Reward,
            LedgerClaimKind::CardanoBridge => ClaimKind::CardanoBridge,
        }
    }

    fn map_unshielded_outputs(
        outputs: &[OutputInstructionUnshielded],
    ) -> Vec<UnshieldedOutputInstruction> {
        outputs
            .iter()
            .map(|output| UnshieldedOutputInstruction {
                recipient: output.target_address.0.0,
                amount: output.amount,
                nonce: output.nonce.0.0,
            })
            .collect()
    }

    fn map_shielded_outputs(
        outputs: &[OutputInstructionShielded],
    ) -> Vec<ShieldedOutputInstruction> {
        outputs
            .iter()
            .map(|output| ShieldedOutputInstruction {
                recipient: output.target_key.0.0,
                amount: output.amount,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_name_extracts_identifier_from_debug_variants() {
        #[derive(Debug)]
        #[allow(dead_code)]
        enum Sample {
            Alpha,
            Beta(u128),
            Gamma { amount: u128, extra: Vec<u8> },
        }

        assert_eq!(variant_name(&Sample::Alpha), "Alpha");
        assert_eq!(variant_name(&Sample::Beta(42)), "Beta");
        assert_eq!(
            variant_name(&Sample::Gamma {
                amount: 100,
                extra: vec![0u8; 4096],
            }),
            "Gamma"
        );
    }
}
