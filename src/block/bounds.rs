//! A first pass over SCALE bytes, before `scale-value` decodes them.
//!
//! `scale-value` reads a value by following its type in the metadata, and it
//! trusts what the bytes say. It sizes a list from the length in front of it
//! before it reads any item, so a length of 2^60 makes the allocation panic
//! and one near 2^32 asks for hundreds of gigabytes. Nothing limits how deep
//! it follows nested types, one stack frame or more per level, so a call
//! nested in itself many times, or a type in the metadata whose only field is
//! itself, overflows the stack.
//!
//! This pass walks the same bytes against the same types, reading them as
//! `scale-decode` does, and only skips: it allocates nothing and goes at most
//! [`MAX_DEPTH`] levels deep. It refuses a list or array that says it holds
//! more items than there are bytes left, a value nested deeper than
//! [`MAX_DEPTH`], and more values than the bytes allow. Once it passes,
//! `scale-value` reads the same structure within the same bounds.
//!
//! Values are counted in two budgets. A value that takes bytes, such as an
//! integer or a struct holding one, draws from [`values_allowed`], which grows
//! with the bytes. A value that takes none, such as an empty tuple or struct,
//! or an array of them, draws from [`MAX_EMPTY_VALUES`], which does not: an
//! array repeats such a value as often as the metadata says, so arrays of
//! arrays of it could make billions of values from a few bytes.

use parity_scale_codec::{Compact, Decode};
use scale_info::{PortableRegistry, TypeDef, TypeDefPrimitive};

use super::DecodeError;

/// The deepest a value may nest: each type a value is read through, such as
/// a call, a struct, an enum or a list, is a level. Substrate refuses an
/// extrinsic nested deeper than 256 levels too, though it counts only boxes
/// and lists.
pub const MAX_DEPTH: usize = 256;

/// The most values that take bytes the pass lets `scale-value` make from
/// `bytes` bytes.
///
/// The extrinsics and runtime events of real Midnight preprod blocks make at
/// most 1.1 values per byte: most values take a byte or more, and the structs
/// and enums around them few. Three per byte leaves room for structs of small
/// compact integers, which make up to about 2.5, and the constant for short
/// inputs.
pub const fn values_allowed(bytes: usize) -> usize {
    bytes.saturating_mul(3).saturating_add(1024)
}

/// The most values that take no bytes the pass lets `scale-value` make from
/// one input, however long. Real extrinsics and events make none, or a
/// handful, such as the transaction extensions of a signed extrinsic that add
/// no data.
pub const MAX_EMPTY_VALUES: usize = 1024;

/// Checks that a value of type `ty`, read from the start of `bytes`, stays
/// within the bounds above. Bytes after the value are not looked at.
pub fn check(types: &PortableRegistry, ty: u32, bytes: &[u8]) -> Result<(), DecodeError> {
    check_with_depth(types, ty, bytes).map(|_| ())
}

/// Like [`check`], returning the maximum nesting depth observed.
pub(super) fn check_with_depth(
    types: &PortableRegistry,
    ty: u32,
    bytes: &[u8],
) -> Result<usize, DecodeError> {
    let allowed = values_allowed(bytes.len());

    let mut walk = Walk {
        types,
        input: bytes,
        allowed,
        values_left: allowed,
        empty_values_left: MAX_EMPTY_VALUES,
        max_depth: 0,
    };

    walk.value(ty, false, 1)?;
    Ok(walk.max_depth)
}

struct Walk<'a> {
    types: &'a PortableRegistry,
    input: &'a [u8],
    /// The values that take bytes the input allows.
    allowed: usize,
    values_left: usize,
    empty_values_left: usize,
    max_depth: usize,
}

fn error(message: impl Into<String>) -> DecodeError {
    DecodeError::Malformed(message.into())
}

fn cut_short() -> DecodeError {
    error("the bytes end in the middle of a value")
}

fn not_compact(ty: u32) -> DecodeError {
    error(format!("type {ty} cannot be read in compact form"))
}

impl Walk<'_> {
    fn take_byte(&mut self) -> Result<u8, DecodeError> {
        let (&first, rest) = self.input.split_first().ok_or_else(cut_short)?;
        self.input = rest;
        Ok(first)
    }

    fn take(&mut self, count: usize) -> Result<&[u8], DecodeError> {
        let Some((taken, rest)) = self.input.split_at_checked(count) else {
            return Err(cut_short());
        };
        self.input = rest;
        Ok(taken)
    }

    fn decode<T: Decode>(&mut self) -> Result<T, DecodeError> {
        T::decode(&mut self.input).map_err(|_| cut_short())
    }

    /// Checks that `count` items, each taking at least one byte, fit in the
    /// bytes left.
    fn fits(&self, count: u64, what: &str) -> Result<(), DecodeError> {
        let left = self.input.len();

        if count > left as u64 {
            return Err(error(format!(
                "{what} says it holds {count} items, but only {left} bytes are left"
            )));
        }

        Ok(())
    }

    /// Counts a value walked, which took bytes when `took_bytes`, against its
    /// budget.
    fn count(&mut self, took_bytes: bool) -> Result<(), DecodeError> {
        if took_bytes {
            self.values_left = self.values_left.checked_sub(1).ok_or_else(|| {
                error(format!(
                    "the bytes would make more than {} values",
                    self.allowed
                ))
            })?;
        } else {
            self.empty_values_left = self.empty_values_left.checked_sub(1).ok_or_else(|| {
                error(format!(
                    "the bytes would make more than {MAX_EMPTY_VALUES} values that take no bytes"
                ))
            })?;
        }

        Ok(())
    }

    /// Skips a value of type `id`, `depth` levels deep, in compact form when
    /// `compact`, as `scale-decode` reads it. The value is counted once
    /// walked, when it is known whether it took bytes. Its parts are counted
    /// before it, so a walk that would make too many values stops at the
    /// first one too many.
    fn value(&mut self, id: u32, compact: bool, depth: usize) -> Result<(), DecodeError> {
        if depth > MAX_DEPTH {
            return Err(error(format!(
                "a value is nested more than {MAX_DEPTH} levels deep"
            )));
        }
        if depth > self.max_depth {
            self.max_depth = depth;
        }

        let before = self.input.len();
        self.walk(id, compact, depth)?;

        self.count(self.input.len() < before)
    }

    fn walk(&mut self, id: u32, compact: bool, depth: usize) -> Result<(), DecodeError> {
        let ty = self
            .types
            .resolve(id)
            .ok_or_else(|| error(format!("the metadata has no type {id}")))?;

        let inner = depth.saturating_add(1);

        match &ty.type_def {
            // Only a struct or tuple of one field can be compact: its field
            // is then compact.
            TypeDef::Composite(composite) => {
                if compact && composite.fields.len() != 1 {
                    return Err(not_compact(id));
                }

                for field in &composite.fields {
                    self.value(field.ty.id, compact, inner)?;
                }
            }
            TypeDef::Tuple(tuple) => {
                if compact && tuple.fields.len() != 1 {
                    return Err(not_compact(id));
                }

                for field in &tuple.fields {
                    self.value(field.id, compact, inner)?;
                }
            }
            TypeDef::Variant(variant) => {
                if compact {
                    return Err(not_compact(id));
                }

                let index = self.take_byte()?;

                let chosen = variant
                    .variants
                    .iter()
                    .find(|variant| variant.index == index)
                    .ok_or_else(|| error(format!("type {id} has no variant {index}")))?;

                for field in &chosen.fields {
                    self.value(field.ty.id, false, inner)?;
                }
            }
            TypeDef::Sequence(sequence) => {
                if compact {
                    return Err(not_compact(id));
                }

                let count = self.decode::<Compact<u64>>()?.0;
                self.fits(count, "a list")?;

                for _ in 0..count {
                    self.value(sequence.type_param.id, false, inner)?;
                }
            }
            TypeDef::Array(array) => {
                if compact {
                    return Err(not_compact(id));
                }

                self.fits(array.len.into(), "an array")?;

                for _ in 0..array.len {
                    self.value(array.type_param.id, false, inner)?;
                }
            }
            TypeDef::Compact(inside) => self.value(inside.type_param.id, true, inner)?,
            TypeDef::Primitive(primitive) => self.primitive(id, primitive, compact)?,
            TypeDef::BitSequence(bits) => {
                if compact {
                    return Err(not_compact(id));
                }

                let store = self.bit_store(bits.bit_store_type.id)?;
                let count = u64::from(self.decode::<Compact<u32>>()?.0);
                let store_bits = (store as u64).saturating_mul(8);

                let bytes = count
                    .div_ceil(store_bits)
                    .checked_mul(store as u64)
                    .ok_or_else(cut_short)?;
                self.take(usize::try_from(bytes).map_err(|_| cut_short())?)?;
            }
        }

        Ok(())
    }

    /// The bytes of each item a bit sequence is stored in.
    fn bit_store(&self, id: u32) -> Result<usize, DecodeError> {
        match self.types.resolve(id).map(|ty| &ty.type_def) {
            Some(TypeDef::Primitive(TypeDefPrimitive::U8)) => Ok(1),
            Some(TypeDef::Primitive(TypeDefPrimitive::U16)) => Ok(2),
            Some(TypeDef::Primitive(TypeDefPrimitive::U32)) => Ok(4),
            Some(TypeDef::Primitive(TypeDefPrimitive::U64)) => Ok(8),
            _ => Err(error(format!(
                "a bit sequence is stored in type {id}, which is not u8, u16, u32 or u64"
            ))),
        }
    }

    fn primitive(
        &mut self,
        id: u32,
        primitive: &TypeDefPrimitive,
        compact: bool,
    ) -> Result<(), DecodeError> {
        use TypeDefPrimitive::*;

        if compact {
            return match primitive {
                U8 => self.decode::<Compact<u8>>().map(drop),
                U16 => self.decode::<Compact<u16>>().map(drop),
                U32 => self.decode::<Compact<u32>>().map(drop),
                U64 => self.decode::<Compact<u64>>().map(drop),
                U128 => self.decode::<Compact<u128>>().map(drop),
                _ => Err(not_compact(id)),
            };
        }

        let size = match primitive {
            Bool | U8 | I8 => 1,
            U16 | I16 => 2,
            Char | U32 | I32 => 4,
            U64 | I64 => 8,
            U128 | I128 => 16,
            U256 | I256 => 32,
            Str => {
                let length = self.decode::<Compact<u32>>()?.0;
                usize::try_from(length).map_err(|_| cut_short())?
            }
        };

        self.take(size).map(drop)
    }
}
