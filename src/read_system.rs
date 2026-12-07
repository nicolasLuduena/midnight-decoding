//! System transaction readers and decoders for compiled-in ledger versions.

use std::fmt::{self, Write as _};

use midnight_serialize::{Deserializable, Serializable, Tagged, tagged_serialize};

use crate::contained::ReadError;

#[cfg(feature = "ledger-8")]
pub(crate) mod v8;

#[cfg(feature = "ledger-9")]
pub(crate) mod v9;

/// Checks that a list inside a system transaction stays within `max_items`.
fn check_list_limit(count: usize, max_items: usize) -> Result<(), ReadError> {
    if count > max_items {
        return Err(ReadError::LimitExceeded(format!(
            "it holds {count} items, more than the {max_items} item limit"
        )));
    }
    Ok(())
}

/// Checks the list length prefix of a serialized `SystemTransaction` from the
/// raw bytes before upstream deserialization runs.
///
/// Upstream `Vec<T>::deserialize` reserves up to 32 MiB from the SCALE-encoded
/// `u32` length prefix and decodes every element before returning. Both
/// Ledger 8 (`system-transaction[v6]`) and Ledger 9 (`system-transaction[v9]`)
/// use the same enum discriminants and field ordering for every variant that
/// carries a list:
///
/// - `1`: `DistributeNight(ClaimKind, Vec<OutputInstructionUnshielded>)` (1-byte
///   `ClaimKind` discriminant followed by the `Vec` length prefix).
/// - `3`: `PayFromTreasuryShielded { outputs: Vec<...>, .. }` (`Vec` length
///   prefix immediately after the variant discriminant).
/// - `4`: `PayFromTreasuryUnshielded { outputs: Vec<...>, .. }` (`Vec` length
///   prefix immediately after the variant discriminant).
/// - `6`: `CNightGeneratesDustUpdate { events: Vec<...> }` (`Vec` length prefix
///   immediately after the variant discriminant).
///
/// All other variants (`OverwriteParameters`, `PayBlockRewardsToTreasury`,
/// `DistributeReserve`, `UnlockToTreasury`, `UnlockToReserve`) carry no dynamic
/// lists. If the body is truncated or has a non-canonical prefix, this check
/// returns `Ok(())` so upstream `decode` produces its normal malformed error.
fn check_list_lengths_before_decode(bytes: &[u8], max_items: usize) -> Result<(), ReadError> {
    let (_, mut body) =
        crate::tags::split_tag_and_body(bytes).ok_or("the bytes do not start with a tag")?;

    let Ok(discriminant) = u8::deserialize(&mut body, 0) else {
        return Ok(());
    };

    let list_len = match discriminant {
        1 => {
            let Ok(_claim_kind) = u8::deserialize(&mut body, 0) else {
                return Ok(());
            };
            u32::deserialize(&mut body, 0).ok()
        }
        3 | 4 | 6 => u32::deserialize(&mut body, 0).ok(),
        _ => None,
    };

    if let Some(len) = list_len {
        check_list_limit(len as usize, max_items)?;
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
