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
//! [`MAX_DEPTH`] levels deep. It refuses a list or array of items that take
//! bytes when it says it holds more items than there are bytes left, a list or
//! array of items that take no bytes when it says it holds more items than
//! [`MAX_EMPTY_VALUES`] still allows, a value nested deeper than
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
    check_all_with_depth(types, std::slice::from_ref(&ty), bytes)
}

/// Like [`check_with_depth`], for a value of each of `tys`, one after another
/// from the start of `bytes`. All of them draw from one set of budgets, so a
/// list of types that repeats one taking no bytes cannot make more values
/// than one value could.
pub(super) fn check_all_with_depth(
    types: &PortableRegistry,
    tys: &[u32],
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

    for &ty in tys {
        walk.value(ty, false, 1)?;
    }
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

fn too_deep() -> DecodeError {
    error(format!(
        "a value is nested more than {MAX_DEPTH} levels deep"
    ))
}

fn too_many_empty() -> DecodeError {
    error(format!(
        "the bytes would make more than {MAX_EMPTY_VALUES} values that take no bytes"
    ))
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

    /// Checks, before any is walked, that `count` items of type `item`, read
    /// `depth` levels deep, can fit, in O(1) in `count`.
    ///
    /// Items that take a byte or more fit in the bytes left. More items than
    /// that fit only if they take no bytes, and then only in the values that
    /// take no bytes left. Whether they take bytes is looked at only then:
    /// with as many bytes left as items, the walk stops at the first item too
    /// many in either budget, and looking at every list and array of every
    /// item would cost as much again for each level of nesting.
    fn fits(&self, count: u64, item: u32, depth: usize, what: &str) -> Result<(), DecodeError> {
        let left = self.input.len();

        if count <= left as u64 {
            return Ok(());
        }

        if !self.takes_no_bytes(item, depth)? {
            return Err(error(format!(
                "{what} says it holds {count} items, but only {left} bytes are left"
            )));
        }

        if count > self.empty_values_left as u64 {
            return Err(error(format!(
                "{what} says it holds {count} items that take no bytes, so the bytes \
                 would make more than {MAX_EMPTY_VALUES} values that take no bytes"
            )));
        }

        Ok(())
    }

    /// Whether a value of type `id`, read `depth` levels deep, takes no
    /// bytes. Such a type holds no variant, list, compact or primitive: it is
    /// made of structs, tuples and arrays only, ending in empty ones, and so
    /// reads the same way whatever the bytes.
    ///
    /// The answer follows the types alone, so a type that holds itself would
    /// never end: it goes no deeper than [`MAX_DEPTH`], as walking the value
    /// would. A type made of many types that take no bytes could take as long
    /// as the values it makes, so it looks at no more such types than there
    /// are values that take no bytes left: walking one value of it would make
    /// at least as many.
    fn takes_no_bytes(&self, id: u32, depth: usize) -> Result<bool, DecodeError> {
        let mut empty_left = self.empty_values_left;
        self.takes_no_bytes_within(id, depth, &mut empty_left)
    }

    fn takes_no_bytes_within(
        &self,
        id: u32,
        depth: usize,
        empty_left: &mut usize,
    ) -> Result<bool, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(too_deep());
        }

        let ty = self
            .types
            .resolve(id)
            .ok_or_else(|| error(format!("the metadata has no type {id}")))?;

        let inner = depth.saturating_add(1);

        let empty = match &ty.type_def {
            TypeDef::Composite(composite) => {
                self.all_take_no_bytes(composite.fields.iter().map(|f| f.ty.id), inner, empty_left)?
            }
            TypeDef::Tuple(tuple) => {
                self.all_take_no_bytes(tuple.fields.iter().map(|f| f.id), inner, empty_left)?
            }
            TypeDef::Array(array) => {
                array.len == 0
                    || self.takes_no_bytes_within(array.type_param.id, inner, empty_left)?
            }
            // A variant's index, a list's length, a compact number and every
            // primitive, a string's length included, take a byte or more.
            TypeDef::Variant(_)
            | TypeDef::Sequence(_)
            | TypeDef::Compact(_)
            | TypeDef::Primitive(_)
            | TypeDef::BitSequence(_) => false,
        };

        if empty {
            *empty_left = empty_left.checked_sub(1).ok_or_else(too_many_empty)?;
        }

        Ok(empty)
    }

    fn all_take_no_bytes(
        &self,
        fields: impl Iterator<Item = u32>,
        depth: usize,
        empty_left: &mut usize,
    ) -> Result<bool, DecodeError> {
        for field in fields {
            if !self.takes_no_bytes_within(field, depth, empty_left)? {
                return Ok(false);
            }
        }

        Ok(true)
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
            self.empty_values_left = self
                .empty_values_left
                .checked_sub(1)
                .ok_or_else(too_many_empty)?;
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
            return Err(too_deep());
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
                self.fits(count, sequence.type_param.id, inner, "a list")?;

                for _ in 0..count {
                    self.value(sequence.type_param.id, false, inner)?;
                }
            }
            TypeDef::Array(array) => {
                if compact {
                    return Err(not_compact(id));
                }

                self.fits(array.len.into(), array.type_param.id, inner, "an array")?;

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

#[cfg(test)]
mod tests {
    use std::any::TypeId;
    use std::time::{Duration, Instant};

    use parity_scale_codec::Encode;
    use scale_info::interner::UntrackedSymbol;
    use scale_info::{
        Path, PortableRegistry, PortableRegistryBuilder, Type, TypeDefPrimitive, TypeDefSequence,
        TypeDefTuple,
    };

    use super::*;
    use crate::block::metadata::tests::on_a_default_stack;

    fn tuple(types: &mut PortableRegistryBuilder, fields: Vec<u32>) -> u32 {
        let fields: Vec<UntrackedSymbol<TypeId>> = fields.into_iter().map(Into::into).collect();
        types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefTuple::new_portable(fields),
            vec![],
        ))
    }

    fn sequence(types: &mut PortableRegistryBuilder, item: u32) -> u32 {
        types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefSequence::new(item.into()),
            vec![],
        ))
    }

    /// Types `levels` deep, each a pair of the one below, ending in `()`: a
    /// value of the top one takes no bytes and is 2^(levels+1) - 1 values.
    /// With `last`, the top type is that pair and then a `last`. Returns the
    /// registry and a list of the top type.
    fn doubling(levels: usize, last: Option<TypeDefPrimitive>) -> (PortableRegistry, u32) {
        let mut types = PortableRegistryBuilder::new();
        let mut below = tuple(&mut types, vec![]);
        for _ in 0..levels {
            below = tuple(&mut types, vec![below, below]);
        }
        if let Some(primitive) = last {
            let after = types.register_type(Type::new(Path::default(), vec![], primitive, vec![]));
            below = tuple(&mut types, vec![below, after]);
        }
        let list = sequence(&mut types, below);
        (types.finish(), list)
    }

    fn assert_quick_error(result: Result<(), DecodeError>, started: Instant, expected: &str) {
        let error = result.unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
        assert!(started.elapsed() < Duration::from_secs(1), "{error}");
    }

    #[test]
    fn a_list_of_a_type_making_too_many_empty_values_is_refused_quickly() {
        let (types, list) = doubling(200, None);
        let started = Instant::now();

        let result = check(&types, list, &Compact(1u32).encode());

        assert_quick_error(result, started, "values that take no bytes");
    }

    #[test]
    fn a_list_of_a_type_taking_bytes_after_many_empty_values_is_refused_quickly() {
        // Each item is 2^200 `()` and then a byte: telling it takes bytes
        // means looking past the `()`s, which no item could be read past.
        let (types, list) = doubling(200, Some(TypeDefPrimitive::U8));
        let started = Instant::now();

        let result = check(&types, list, &Compact(1u32).encode());

        assert_quick_error(result, started, "values that take no bytes");
    }

    #[test]
    fn an_empty_list_of_a_type_making_too_many_empty_values_reads() {
        let (types, list) = doubling(200, None);

        check(&types, list, &Compact(0u32).encode()).unwrap();
    }

    #[test]
    fn a_list_of_a_type_making_few_empty_values_reads_at_the_end_of_the_bytes() {
        // 2^5 - 1 = 31 values each, 31 items: 961 values, within the 1024.
        let (types, list) = doubling(4, None);

        check(&types, list, &Compact(31u32).encode()).unwrap();

        let error = check(&types, list, &Compact(34u32).encode()).unwrap_err();
        assert!(
            error.to_string().contains("values that take no bytes"),
            "{error}"
        );
    }

    #[test]
    fn a_list_of_as_many_empty_items_as_allowed_reads_and_one_more_is_refused_at_once() {
        let mut types = PortableRegistryBuilder::new();
        let empty = tuple(&mut types, vec![]);
        let list = sequence(&mut types, empty);
        let types = types.finish();

        let allowed = MAX_EMPTY_VALUES as u32;
        check(&types, list, &Compact(allowed).encode()).unwrap();

        let error = check(&types, list, &Compact(allowed + 1).encode()).unwrap_err();
        assert!(
            error.to_string().contains(&format!(
                "a list says it holds {} items that take no bytes",
                allowed + 1
            )),
            "{error}"
        );
    }

    /// `wrappers` structs of one field, each holding the next, around an
    /// array of four `()`: each `()` is `wrappers + 2` levels deep.
    fn wrapped_empty_array(wrappers: usize) -> (PortableRegistry, u32) {
        let mut types = PortableRegistryBuilder::new();
        let empty = tuple(&mut types, vec![]);
        let mut outer = types.register_type(Type::new(
            Path::default(),
            vec![],
            scale_info::TypeDefArray::new(4, empty.into()),
            vec![],
        ));
        for _ in 0..wrappers {
            outer = tuple(&mut types, vec![outer]);
        }
        (types.finish(), outer)
    }

    #[test]
    fn an_array_of_empty_items_at_the_deepest_level_reads_at_the_end_of_the_bytes() {
        let read = on_a_default_stack(|| {
            let (types, deepest) = wrapped_empty_array(MAX_DEPTH - 2);
            let (too_deep, deeper) = wrapped_empty_array(MAX_DEPTH - 1);

            (check(&types, deepest, &[]), check(&too_deep, deeper, &[]))
        });

        read.0.unwrap();
        let error = read.1.unwrap_err().to_string();
        assert!(error.contains("256 levels"), "{error}");
    }

    #[test]
    fn deeply_nested_arrays_of_one_item_cost_no_more_than_their_values() {
        // Each item is a `u8` in 250 arrays of one: telling whether each array
        // holds items that take bytes, at every level of every item, would
        // look 250 levels deep about 125 times per item.
        let mut types = PortableRegistryBuilder::new();
        let mut item = types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefPrimitive::U8,
            vec![],
        ));
        for _ in 0..250 {
            item = types.register_type(Type::new(
                Path::default(),
                vec![],
                scale_info::TypeDefArray::new(1, item.into()),
                vec![],
            ));
        }
        let list = sequence(&mut types, item);
        let types = types.finish();

        let items = 10_000u32;
        let mut bytes = Compact(items).encode();
        bytes.resize(1024 * 1024, 0);
        let started = Instant::now();

        check(&types, list, &bytes).unwrap();

        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    }

    #[test]
    fn a_type_holding_itself_in_a_tuple_is_too_deep_not_a_stack_overflow() {
        let read = on_a_default_stack(|| {
            let mut types = PortableRegistryBuilder::new();
            let looping = types.next_type_id();
            tuple(&mut types, vec![looping, looping]);
            let list = sequence(&mut types, looping);
            let types = types.finish();

            check(&types, list, &Compact(1u32).encode())
        });

        let error = read.unwrap_err().to_string();
        assert!(error.contains("256 levels"), "{error}");
    }
}
