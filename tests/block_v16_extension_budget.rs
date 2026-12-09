//! The transaction extensions of a V16 extrinsic share one set of
//! `block::bounds` budgets, however many times the metadata lists them.
//!
//! Metadata version 16 lists, for each extension version, the extensions an
//! extrinsic carries by index, and nothing stops hostile metadata from
//! repeating one index many times. An extension that takes no bytes then
//! costs the extrinsic nothing on the wire, so its values must count against
//! the budget of the whole extrinsic, not one fresh budget per extension.

#![cfg(feature = "block")]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use frame_metadata::{META_RESERVED, RuntimeMetadata, RuntimeMetadataPrefixed, v16};
use midnight_decoding::block::{DecodeError, Metadata};
use parity_scale_codec::{Compact, Encode};
use scale_info::build::{Fields, Variants};
use scale_info::form::PortableForm;
use scale_info::{Path, PortableRegistryBuilder, Type, TypeDefArray, TypeDefPrimitive};

/// Generous for an unoptimized build; the unbounded walk takes far longer.
const QUICKLY: Duration = Duration::from_secs(2);

/// V16 metadata whose only call is `Utility.nop` (call bytes `[0x00, 0x00]`),
/// with a `u8` address and signature, and one transaction extension of the
/// type `extension` makes, listed `repeats` times under extension version 0.
fn metadata_repeating(
    repeats: usize,
    extension: impl FnOnce(&mut PortableRegistryBuilder, u32) -> u32,
) -> Metadata {
    let mut types = PortableRegistryBuilder::new();
    let unit = types.register_type(Type::new(
        Path::default(),
        vec![],
        scale_info::TypeDefTuple::new_portable(vec![]),
        vec![],
    ));
    let byte = types.register_type(Type::new(
        Path::default(),
        vec![],
        TypeDefPrimitive::U8,
        vec![],
    ));
    let utility_call = types.register_type(
        Type::builder_portable()
            .path(Path::from_segments_unchecked(["UtilityCall".to_owned()]))
            .variant(Variants::new().variant_unit("nop".into(), 0)),
    );
    let runtime_call = types.register_type(
        Type::builder_portable()
            .path(Path::from_segments_unchecked(["RuntimeCall".to_owned()]))
            .variant(Variants::new().variant("Utility".into(), |variant| {
                variant
                    .index(0)
                    .fields(Fields::unnamed().field_portable(|field| field.ty(utility_call)))
            })),
    );
    let extension_ty = extension(&mut types, unit);

    let metadata = v16::RuntimeMetadataV16 {
        types: types.finish(),
        pallets: vec![],
        extrinsic: v16::ExtrinsicMetadata {
            versions: vec![4, 5],
            address_ty: byte.into(),
            call_ty: runtime_call.into(),
            signature_ty: byte.into(),
            transaction_extensions_by_version: BTreeMap::from([(0, vec![Compact(0_u32); repeats])]),
            transaction_extensions: vec![v16::TransactionExtensionMetadata::<PortableForm> {
                identifier: "Repeated".into(),
                ty: extension_ty.into(),
                implicit: unit.into(),
            }],
        },
        apis: vec![],
        outer_enums: v16::OuterEnums {
            call_enum_ty: runtime_call.into(),
            event_enum_ty: unit.into(),
            error_enum_ty: unit.into(),
        },
        custom: v16::CustomMetadata {
            map: BTreeMap::new(),
        },
    };

    Metadata::decode(
        &RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V16(metadata)).encode(),
    )
    .unwrap()
}

/// `[(); 1000]`: a thousand and one values, none of which takes a byte.
fn thousand_units(types: &mut PortableRegistryBuilder, unit: u32) -> u32 {
    types.register_type(Type::new(
        Path::default(),
        vec![],
        TypeDefArray::new(1000, unit.into()),
        vec![],
    ))
}

/// A struct whose one field is a struct whose one field is ..., 70 levels
/// down to `()`: nested deeper than values decoded on the caller's stack,
/// and taking no bytes.
fn seventy_deep_units(types: &mut PortableRegistryBuilder, unit: u32) -> u32 {
    (0..70).fold(unit, |inner, _| {
        types.register_type(
            Type::builder_portable()
                .path(Path::from_segments_unchecked(["Wrap".to_owned()]))
                .composite(Fields::unnamed().field_portable(|field| field.ty(inner))),
        )
    })
}

fn with_length(body: &[u8]) -> Vec<u8> {
    let mut extrinsic = Compact(u32::try_from(body.len()).unwrap()).encode();
    extrinsic.extend_from_slice(body);
    extrinsic
}

/// A general extrinsic of extension version 0, with no extension data, then
/// `Utility.nop`.
fn general() -> Vec<u8> {
    with_length(&[0x45, 0x00, 0x00, 0x00])
}

/// A signed extrinsic with no extension data, then `Utility.nop`.
fn signed() -> Vec<u8> {
    with_length(&[0x84, 0xaa, 0xbb, 0x00, 0x00])
}

fn assert_refused_quickly(metadata: &Metadata, extrinsic: &[u8]) {
    let started = Instant::now();
    let error = metadata.extrinsic(extrinsic).unwrap_err();
    let took = started.elapsed();

    assert!(
        matches!(&error, DecodeError::Malformed(why) if why.contains("take no bytes")),
        "{error:?}"
    );
    assert!(took < QUICKLY, "refused only after {took:?}");
}

#[test]
fn one_empty_extension_listed_many_times_draws_from_one_budget() {
    let metadata = metadata_repeating(10_000, thousand_units);

    assert_refused_quickly(&metadata, &general());
    assert_refused_quickly(&metadata, &signed());
}

#[test]
fn one_deep_empty_extension_listed_many_times_draws_from_one_budget() {
    let metadata = metadata_repeating(10_000, seventy_deep_units);

    assert_refused_quickly(&metadata, &general());
    assert_refused_quickly(&metadata, &signed());
}

#[test]
fn an_empty_extension_listed_within_the_budget_still_reads() {
    // One `[(); 1000]` makes 1001 of the 1024 values that take no bytes.
    let metadata = metadata_repeating(1, thousand_units);

    let extrinsic = metadata.extrinsic(&general()).unwrap();

    assert_eq!(extrinsic.call.name, "nop");
    assert!(!extrinsic.signed);
}
