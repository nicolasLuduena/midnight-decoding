#![cfg(feature = "block")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use frame_metadata::{META_RESERVED, RuntimeMetadata, RuntimeMetadataPrefixed, v14, v15, v16};
use midnight_decoding::block::{
    Block, DecodeError, ExtrinsicPayload, MIDNIGHT_PALLET, Metadata, TIMESTAMP_PALLET,
    events_for_extrinsic, outcome, parse_hash, read_block,
};
use parity_scale_codec::{Compact, Decode, Encode};
use scale_info::build::{Fields, Variants};
use scale_info::form::PortableForm;
use scale_info::{
    Path, PortableRegistry, PortableRegistryBuilder, Type, TypeDefArray, TypeDefPrimitive,
    TypeDefSequence, TypeDefTuple,
};
use serde_json::{Value as Json, json};

/// Thin [`GlobalAlloc`] wrapper around [`System`] so adversarial tests can
/// confirm hostile compact lengths inside V16 extensions are rejected before
/// huge heap allocations.
struct CountingAllocator;

static TOTAL_ALLOCATED: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

// SAFETY: Every method delegates directly to `std::alloc::System` with the
// exact arguments received and only updates a lock-free atomic counter.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            TOTAL_ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            TOTAL_ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && new_size >= layout.size() {
            TOTAL_ALLOCATED.fetch_add(new_size, Ordering::Relaxed);
        }
        new_ptr
    }
}

/// Serializes tests in this binary so concurrent test threads do not skew
/// allocation measurements.
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn measure_allocated<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = TOTAL_ALLOCATED.load(Ordering::SeqCst);
    let result = f();
    let after = TOTAL_ALLOCATED.load(Ordering::SeqCst);
    (result, after.saturating_sub(before))
}

const PREPROD_SPEC_VERSION: u32 = 2_001_100;
const BLOCK_3379902_TIMESTAMP: u64 = 0x11d3_72bc_u64 * 6000;
const MAX_WALL_TIME: Duration = Duration::from_secs(1);
const TWO_MIB_STACK: usize = 2 * 1024 * 1024;
const HOSTILE_ALLOC_CEILING: usize = 64 * 1024;

fn decode_hex_fixture(raw: &str) -> Vec<u8> {
    let trimmed = raw.trim();
    let hex_str = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    hex::decode(hex_str).unwrap()
}

fn preprod_metadata_v14_bytes() -> Vec<u8> {
    decode_hex_fixture(include_str!("fixtures/preprod_metadata.hex"))
}

fn decode_preprod_v14() -> v14::RuntimeMetadataV14 {
    let bytes = preprod_metadata_v14_bytes();
    let prefixed = RuntimeMetadataPrefixed::decode(&mut bytes.as_slice()).unwrap();
    let RuntimeMetadata::V14(v14) = prefixed.1 else {
        panic!("expected V14 preprod metadata");
    };
    v14
}

fn preprod_fixtures() -> Vec<Json> {
    serde_json::from_str(include_str!("fixtures/preprod_blocks.json")).unwrap()
}

fn fixture(height: u64) -> Json {
    preprod_fixtures()
        .into_iter()
        .find(|entry| entry["height"] == height)
        .unwrap_or_else(|| panic!("missing fixture for height {height}"))
}

fn raw_block(height: u64) -> Vec<u8> {
    decode_hex_fixture(fixture(height)["raw"].as_str().unwrap())
}

fn raw_events(height: u64) -> Vec<u8> {
    decode_hex_fixture(fixture(height)["events"].as_str().unwrap())
}

fn recorded_hash(height: u64) -> [u8; 32] {
    parse_hash(fixture(height)["hash"].as_str().unwrap()).unwrap()
}

fn type_param_id(types: &PortableRegistry, id: u32, name: &str) -> u32 {
    types
        .resolve(id)
        .and_then(|ty| ty.type_params.iter().find(|param| param.name == name))
        .and_then(|param| param.ty)
        .map(|ty| ty.id)
        .unwrap_or_else(|| panic!("missing type param {name} on type {id}"))
}

fn find_type_by_last_segment(types: &PortableRegistry, segment: &str) -> Option<u32> {
    types
        .types
        .iter()
        .find(|ty| ty.ty.path.segments.last().is_some_and(|s| s == segment))
        .map(|ty| ty.id)
}

fn preprod_v15_bytes() -> Vec<u8> {
    let v14 = decode_preprod_v14();
    let ext_id = v14.extrinsic.ty.id;
    let address_ty = type_param_id(&v14.types, ext_id, "Address");
    let call_ty = type_param_id(&v14.types, ext_id, "Call");
    let signature_ty = type_param_id(&v14.types, ext_id, "Signature");
    let extra_ty = type_param_id(&v14.types, ext_id, "Extra");
    let event_ty = find_type_by_last_segment(&v14.types, "RuntimeEvent").unwrap_or(call_ty);
    let error_ty = find_type_by_last_segment(&v14.types, "RuntimeError").unwrap_or(call_ty);

    let pallets = v14
        .pallets
        .into_iter()
        .map(|pallet| v15::PalletMetadata {
            name: pallet.name,
            storage: pallet.storage,
            calls: pallet.calls,
            event: pallet.event,
            constants: pallet.constants,
            error: pallet.error,
            index: pallet.index,
            docs: vec![],
        })
        .collect();

    let signed_extensions = v14
        .extrinsic
        .signed_extensions
        .into_iter()
        .map(|ext| v15::SignedExtensionMetadata {
            identifier: ext.identifier,
            ty: ext.ty,
            additional_signed: ext.additional_signed,
        })
        .collect();

    let v15 = v15::RuntimeMetadataV15 {
        types: v14.types,
        pallets,
        extrinsic: v15::ExtrinsicMetadata {
            version: v14.extrinsic.version,
            address_ty: address_ty.into(),
            call_ty: call_ty.into(),
            signature_ty: signature_ty.into(),
            extra_ty: extra_ty.into(),
            signed_extensions,
        },
        ty: v14.ty,
        apis: vec![],
        outer_enums: v15::OuterEnums {
            call_enum_ty: call_ty.into(),
            event_enum_ty: event_ty.into(),
            error_enum_ty: error_ty.into(),
        },
        custom: v15::CustomMetadata {
            map: BTreeMap::new(),
        },
    };

    RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V15(v15)).encode()
}

fn extension_type_name(types: &PortableRegistry, ty_id: u32) -> &str {
    types
        .resolve(ty_id)
        .and_then(|ty| ty.path.segments.last())
        .map(String::as_str)
        .unwrap_or_else(|| panic!("extension type {ty_id} has no path segment"))
}

fn preprod_extension_index(v14: &v14::RuntimeMetadataV14, expected_name: &str) -> u32 {
    v14.extrinsic
        .signed_extensions
        .iter()
        .position(|ext| extension_type_name(&v14.types, ext.ty.id) == expected_name)
        .map(|idx| u32::try_from(idx).unwrap())
        .unwrap_or_else(|| panic!("missing {expected_name} extension in preprod metadata"))
}

/// Converts the real preprod V14 metadata into a V16 [`RuntimeMetadataPrefixed`].
///
/// When `extensions_by_version` is `None`, registers three extension versions:
/// - `0`: all preprod signed extensions in original order (used by signed format-4 and general v0),
/// - `1`: `[CheckNonce, CheckMortality]` (subset in reversed order),
/// - `2`: empty extension list `[]`.
fn preprod_v16_bytes(extensions_by_version: Option<BTreeMap<u8, Vec<Compact<u32>>>>) -> Vec<u8> {
    let v14 = decode_preprod_v14();
    let ext_id = v14.extrinsic.ty.id;
    let address_ty = type_param_id(&v14.types, ext_id, "Address");
    let call_ty = type_param_id(&v14.types, ext_id, "Call");
    let signature_ty = type_param_id(&v14.types, ext_id, "Signature");
    let event_ty = find_type_by_last_segment(&v14.types, "RuntimeEvent").unwrap_or(call_ty);
    let error_ty = find_type_by_last_segment(&v14.types, "RuntimeError").unwrap_or(call_ty);

    let transaction_extensions_by_version = extensions_by_version.unwrap_or_else(|| {
        let all: Vec<Compact<u32>> = (0..u32::try_from(v14.extrinsic.signed_extensions.len())
            .unwrap())
            .map(Compact)
            .collect();
        let check_nonce = preprod_extension_index(&v14, "CheckNonce");
        let check_mortality = preprod_extension_index(&v14, "CheckMortality");

        BTreeMap::from([
            (0_u8, all),
            (1_u8, vec![Compact(check_nonce), Compact(check_mortality)]),
            (2_u8, vec![]),
        ])
    });

    let pallets = v14
        .pallets
        .into_iter()
        .map(|pallet| v16::PalletMetadata {
            name: pallet.name,
            storage: pallet.storage.map(|storage| v16::PalletStorageMetadata {
                prefix: storage.prefix,
                entries: storage
                    .entries
                    .into_iter()
                    .map(|entry| v16::StorageEntryMetadata {
                        name: entry.name,
                        modifier: entry.modifier,
                        ty: entry.ty,
                        default: entry.default,
                        docs: entry.docs,
                        deprecation_info: v16::ItemDeprecationInfo::NotDeprecated,
                    })
                    .collect(),
            }),
            calls: pallet.calls.map(|calls| v16::PalletCallMetadata {
                ty: calls.ty,
                deprecation_info: v16::EnumDeprecationInfo::nothing_deprecated(),
            }),
            event: pallet.event.map(|event| v16::PalletEventMetadata {
                ty: event.ty,
                deprecation_info: v16::EnumDeprecationInfo::nothing_deprecated(),
            }),
            constants: pallet
                .constants
                .into_iter()
                .map(|constant| v16::PalletConstantMetadata {
                    name: constant.name,
                    ty: constant.ty,
                    value: constant.value,
                    docs: constant.docs,
                    deprecation_info: v16::ItemDeprecationInfo::NotDeprecated,
                })
                .collect(),
            error: pallet.error.map(|error| v16::PalletErrorMetadata {
                ty: error.ty,
                deprecation_info: v16::EnumDeprecationInfo::nothing_deprecated(),
            }),
            associated_types: vec![],
            view_functions: vec![],
            index: pallet.index,
            docs: vec![],
            deprecation_info: v16::ItemDeprecationInfo::NotDeprecated,
        })
        .collect();

    let transaction_extensions = v14
        .extrinsic
        .signed_extensions
        .into_iter()
        .map(|ext| v16::TransactionExtensionMetadata {
            identifier: ext.identifier,
            ty: ext.ty,
            implicit: ext.additional_signed,
        })
        .collect();

    let v16 = v16::RuntimeMetadataV16 {
        types: v14.types,
        pallets,
        extrinsic: v16::ExtrinsicMetadata {
            versions: vec![4, 5],
            address_ty: address_ty.into(),
            call_ty: call_ty.into(),
            signature_ty: signature_ty.into(),
            transaction_extensions_by_version,
            transaction_extensions,
        },
        apis: vec![],
        outer_enums: v16::OuterEnums {
            call_enum_ty: call_ty.into(),
            event_enum_ty: event_ty.into(),
            error_enum_ty: error_ty.into(),
        },
        custom: v16::CustomMetadata {
            map: BTreeMap::new(),
        },
    };

    let encoded = RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V16(v16)).encode();
    let mut cursor = encoded.as_slice();
    let decoded = RuntimeMetadataPrefixed::decode(&mut cursor).unwrap();
    assert!(cursor.is_empty());
    assert!(matches!(decoded.1, RuntimeMetadata::V16(_)));
    encoded
}

/// Encodes all preprod v0 signed extension values in order, using caller-supplied
/// `mortality` bytes (e.g. `[0x00]` for Immortal or 2-byte mortal era) and `nonce`.
fn preprod_v0_extension_bytes(
    v14: &v14::RuntimeMetadataV14,
    mortality: &[u8],
    nonce: Compact<u32>,
) -> Vec<u8> {
    let mut out = Vec::new();
    for ext in &v14.extrinsic.signed_extensions {
        match extension_type_name(&v14.types, ext.ty.id) {
            "CheckMortality" => out.extend_from_slice(mortality),
            "CheckNonce" => nonce.encode_to(&mut out),
            "AuthorizeCall" | "CheckNonZeroSender" | "CheckSpecVersion" | "CheckTxVersion"
            | "CheckGenesis" | "CheckWeight" | "CheckCallFilter" | "CheckThrottle"
            | "WeightReclaim" => {}
            other => panic!("unexpected preprod extension: {other}"),
        }
    }
    out
}

fn wrap_extrinsic(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    Compact(u32::try_from(body.len()).unwrap()).encode_to(&mut out);
    out.extend_from_slice(body);
    out
}

/// Extracts the raw SCALE call bytes from block 3379902's `Timestamp.set` extrinsic.
fn preprod_timestamp_call_bytes() -> Vec<u8> {
    let ext = Block::decode(&raw_block(3_379_902))
        .unwrap()
        .extrinsics
        .remove(0);
    let mut input = ext.as_slice();
    let len = Compact::<u32>::decode(&mut input).unwrap().0 as usize;
    assert_eq!(len, input.len());
    assert_eq!(input[0], 0x05);
    input[1..].to_vec()
}

/// Extracts the raw SCALE call bytes from block 3379902's `Midnight.send_mn_transaction` extrinsic.
fn preprod_midnight_tx_call_bytes() -> Vec<u8> {
    let ext = Block::decode(&raw_block(3_379_902))
        .unwrap()
        .extrinsics
        .remove(3);
    let mut input = ext.as_slice();
    let len = Compact::<u32>::decode(&mut input).unwrap().0 as usize;
    assert_eq!(len, input.len());
    assert!(matches!(input[0], 0x04 | 0x05));
    input[1..].to_vec()
}

fn preprod_address_bytes() -> Vec<u8> {
    let mut bytes = vec![0x00]; // MultiAddress::Id
    bytes.extend([0x11; 32]);
    bytes
}

fn preprod_signature_bytes() -> Vec<u8> {
    let mut bytes = vec![0x01]; // MultiSignature::Sr25519
    bytes.extend([0x22; 64]);
    bytes
}

fn bare_extrinsic(format_byte: u8, call: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + call.len());
    body.push(format_byte);
    body.extend_from_slice(call);
    wrap_extrinsic(&body)
}

fn signed_v4_extrinsic(
    address: &[u8],
    signature: &[u8],
    extensions: &[u8],
    call: &[u8],
) -> Vec<u8> {
    let mut body =
        Vec::with_capacity(1 + address.len() + signature.len() + extensions.len() + call.len());
    body.push(0x84);
    body.extend_from_slice(address);
    body.extend_from_slice(signature);
    body.extend_from_slice(extensions);
    body.extend_from_slice(call);
    wrap_extrinsic(&body)
}

fn general_v5_extrinsic(ext_version: u8, extensions: &[u8], call: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + extensions.len() + call.len());
    body.push(0x45);
    body.push(ext_version);
    body.extend_from_slice(extensions);
    body.extend_from_slice(call);
    wrap_extrinsic(&body)
}

fn named_type(
    name: &str,
) -> scale_info::build::TypeBuilder<PortableForm, scale_info::build::state::PathAssigned> {
    Type::builder_portable().path(Path::from_segments_unchecked([name.to_owned()]))
}

fn register_unit(types: &mut PortableRegistryBuilder) -> u32 {
    types.register_type(Type::new(
        Path::default(),
        vec![],
        TypeDefTuple::new_portable(vec![]),
        vec![],
    ))
}

fn register_primitive(types: &mut PortableRegistryBuilder, prim: TypeDefPrimitive) -> u32 {
    types.register_type(Type::new(Path::default(), vec![], prim, vec![]))
}

/// Builds a compact synthetic V16 metadata with a single `Utility` pallet
/// (`Utility.ping(u8)` at call bytes `[0x00, 0x00, value]`, `Utility.nop()` at
/// `[0x00, 0x01]`), `u8` address and `u8` signature, and caller-configured
/// transaction extensions.
fn synthetic_v16_metadata(
    configure_extensions: impl FnOnce(
        &mut PortableRegistryBuilder,
        u32,
    ) -> (
        Vec<v16::TransactionExtensionMetadata<PortableForm>>,
        BTreeMap<u8, Vec<Compact<u32>>>,
    ),
) -> Vec<u8> {
    let mut types = PortableRegistryBuilder::new();
    let unit_ty = register_unit(&mut types);
    let u8_ty = register_primitive(&mut types, TypeDefPrimitive::U8);

    let utility_call_ty = types.register_type(
        named_type("UtilityCall").variant(
            Variants::new()
                .variant("ping".into(), |variant| {
                    variant.index(0).fields(
                        Fields::named().field_portable(|field| field.name("tag".into()).ty(u8_ty)),
                    )
                })
                .variant_unit("nop".into(), 1),
        ),
    );

    let runtime_call_ty = types.register_type(named_type("RuntimeCall").variant(
        Variants::new().variant("Utility".into(), |variant| {
            variant
                .index(0)
                .fields(Fields::unnamed().field_portable(|field| field.ty(utility_call_ty)))
        }),
    ));

    let (transaction_extensions, transaction_extensions_by_version) =
        configure_extensions(&mut types, unit_ty);

    let pallet = v16::PalletMetadata {
        name: "Utility".into(),
        storage: None,
        calls: Some(v16::PalletCallMetadata {
            ty: utility_call_ty.into(),
            deprecation_info: v16::EnumDeprecationInfo::nothing_deprecated(),
        }),
        event: None,
        constants: vec![],
        error: None,
        associated_types: vec![],
        view_functions: vec![],
        index: 0,
        docs: vec![],
        deprecation_info: v16::ItemDeprecationInfo::NotDeprecated,
    };

    let v16 = v16::RuntimeMetadataV16 {
        types: types.finish(),
        pallets: vec![pallet],
        extrinsic: v16::ExtrinsicMetadata {
            versions: vec![4, 5],
            address_ty: u8_ty.into(),
            call_ty: runtime_call_ty.into(),
            signature_ty: u8_ty.into(),
            transaction_extensions_by_version,
            transaction_extensions,
        },
        apis: vec![],
        outer_enums: v16::OuterEnums {
            call_enum_ty: runtime_call_ty.into(),
            event_enum_ty: unit_ty.into(),
            error_enum_ty: unit_ty.into(),
        },
        custom: v16::CustomMetadata {
            map: BTreeMap::new(),
        },
    };

    let encoded = RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V16(v16)).encode();
    let mut cursor = encoded.as_slice();
    let decoded = RuntimeMetadataPrefixed::decode(&mut cursor).unwrap();
    assert!(cursor.is_empty());
    assert!(matches!(decoded.1, RuntimeMetadata::V16(_)));
    encoded
}

fn assert_not_version_16_unsupported(err: &DecodeError) {
    let msg = err.to_string();
    assert!(
        !msg.contains("is version 16") && !msg.contains("only versions 14 and 15"),
        "expected V16 to be supported, but got version-rejection error: {msg}"
    );
}

#[test]
fn v16_metadata_decode_exposes_spec_version_and_enforces_size_and_trailing_bytes() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let v16_bytes = preprod_v16_bytes(None);

    let metadata = Metadata::decode(&v16_bytes).unwrap();
    assert_eq!(metadata.spec_version(), Some(PREPROD_SPEC_VERSION));

    let exact = Metadata::decode_with_max_size(&v16_bytes, v16_bytes.len()).unwrap();
    assert_eq!(exact.spec_version(), Some(PREPROD_SPEC_VERSION));

    assert_eq!(
        Metadata::decode_with_max_size(&v16_bytes, v16_bytes.len() - 1).unwrap_err(),
        DecodeError::TooLarge {
            size: v16_bytes.len(),
            limit: v16_bytes.len() - 1,
        }
    );

    for suffix in [&[0x00][..], &[0xff], &[0x01, 0x02, 0x03]] {
        let mut with_trailing = v16_bytes.clone();
        with_trailing.extend_from_slice(suffix);
        let err = Metadata::decode(&with_trailing).unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "expected Malformed for trailing {suffix:?}, got {err:?}"
        );
        assert_not_version_16_unsupported(&err);
    }
}

#[test]
fn v16_metadata_decodes_all_five_preprod_blocks_and_events_identically_to_v14() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let v14_meta = Metadata::decode(&preprod_metadata_v14_bytes()).unwrap();
    let v16_meta = Metadata::decode(&preprod_v16_bytes(None)).unwrap();

    assert_eq!(v16_meta.spec_version(), v14_meta.spec_version());

    for height in 3_379_899..=3_379_903 {
        let block_bytes = raw_block(height);
        let events_bytes = raw_events(height);

        let v14_block = read_block(&block_bytes, &v14_meta).unwrap();
        let v16_block = read_block(&block_bytes, &v16_meta).unwrap();
        assert_eq!(v16_block, v14_block, "decoded block mismatch at {height}");
        assert_eq!(v16_block.header.hash, recorded_hash(height));
        assert_eq!(v16_meta.decode_block(&block_bytes).unwrap(), v16_block);

        let v14_events = v14_meta.events(&events_bytes).unwrap();
        let v16_events = v16_meta.events(&events_bytes).unwrap();
        assert_eq!(
            v16_events, v14_events,
            "decoded events mismatch at {height}"
        );

        for (ext_index, _tx_bytes) in v16_block.transactions() {
            let v14_ext_events = events_for_extrinsic(&v14_events, ext_index);
            let v16_ext_events = events_for_extrinsic(&v16_events, ext_index);
            let v14_settled = outcome::settle(None, Ok(&v14_ext_events));
            let v16_settled = outcome::settle(None, Ok(&v16_ext_events));
            assert_eq!(v16_settled, v14_settled, "outcome mismatch at {height}");
            assert_eq!(v16_settled.status, outcome::Status::Applied);
        }
    }
}

#[test]
fn v16_metadata_decodes_bare_format_4_and_format_5_extrinsics() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let v16_meta = Metadata::decode(&preprod_v16_bytes(None)).unwrap();
    let call = preprod_timestamp_call_bytes();

    for format_byte in [0x04_u8, 0x05_u8] {
        let ext = v16_meta
            .extrinsic(&bare_extrinsic(format_byte, &call))
            .unwrap();
        assert!(
            !ext.signed,
            "bare format {format_byte:#04x} must be unsigned"
        );
        assert_eq!(ext.call.pallet, TIMESTAMP_PALLET);
        assert_eq!(ext.call.name, "set");
        assert_eq!(
            ext.call.args["now"],
            json!(BLOCK_3379902_TIMESTAMP.to_string())
        );
    }

    // Unsupported kind/format combinations must still be rejected under V16.
    for invalid_first in [0x03_u8, 0x44, 0x85, 0xc4, 0xc5] {
        let err = v16_meta
            .extrinsic(&bare_extrinsic(invalid_first, &call))
            .unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "expected Malformed for first byte {invalid_first:#04x}, got {err:?}"
        );
    }
}

#[test]
fn v16_metadata_decodes_signed_format_4_extrinsics_using_version_0_extensions() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let v14 = decode_preprod_v14();
    let v16_meta = Metadata::decode(&preprod_v16_bytes(None)).unwrap();
    let call = preprod_timestamp_call_bytes();

    // Test both immortal era + nonce 0 and 2-byte mortal era + multi-byte compact nonce.
    for (mortality, nonce) in [
        (&[0x00_u8][..], Compact(0_u32)),
        (&[0x25_u8, 0x00_u8][..], Compact(1_000_u32)),
    ] {
        let ext_bytes = preprod_v0_extension_bytes(&v14, mortality, nonce);
        let signed_ext = signed_v4_extrinsic(
            &preprod_address_bytes(),
            &preprod_signature_bytes(),
            &ext_bytes,
            &call,
        );

        let decoded = v16_meta.extrinsic(&signed_ext).unwrap();
        assert!(decoded.signed);
        assert_eq!(decoded.call.pallet, TIMESTAMP_PALLET);
        assert_eq!(decoded.call.name, "set");
        assert_eq!(
            decoded.call.args["now"],
            json!(BLOCK_3379902_TIMESTAMP.to_string())
        );
    }

    // Prove signed format-4 specifically follows `transaction_extensions_by_version[&0]`
    // (including subsetting and reordering), NOT the raw `transaction_extensions` vec.
    let reordered_meta_bytes = synthetic_v16_metadata(|types, unit_ty| {
        let u8_ty = register_primitive(types, TypeDefPrimitive::U8);
        let u32_ty = register_primitive(types, TypeDefPrimitive::U32);
        let u64_ty = register_primitive(types, TypeDefPrimitive::U64);
        let exts = vec![
            v16::TransactionExtensionMetadata {
                identifier: "ExtU8".into(),
                ty: u8_ty.into(),
                implicit: unit_ty.into(),
            },
            v16::TransactionExtensionMetadata {
                identifier: "ExtU32".into(),
                ty: u32_ty.into(),
                implicit: unit_ty.into(),
            },
            v16::TransactionExtensionMetadata {
                identifier: "ExtU64".into(),
                ty: u64_ty.into(),
                implicit: unit_ty.into(),
            },
        ];
        // Version 0 selects [ExtU64, ExtU8] (9 bytes total), skipping ExtU32 (4 bytes).
        let by_version = BTreeMap::from([
            (0_u8, vec![Compact(2_u32), Compact(0_u32)]),
            (1_u8, vec![Compact(1_u32)]),
        ]);
        (exts, by_version)
    });
    let reordered_meta = Metadata::decode(&reordered_meta_bytes).unwrap();
    let mut ext_v0_data = 0x0102_0304_0506_0708_u64.to_le_bytes().to_vec();
    ext_v0_data.push(0x99);
    let signed_reordered = signed_v4_extrinsic(&[0xaa], &[0xbb], &ext_v0_data, &[0x00, 0x00, 0x2a]);
    let decoded = reordered_meta.extrinsic(&signed_reordered).unwrap();
    assert!(decoded.signed);
    assert_eq!(decoded.call.pallet, "Utility");
    assert_eq!(decoded.call.name, "ping");
    assert_eq!(decoded.call.args["tag"], json!(0x2a));

    // If V16 metadata omits version 0 from `transaction_extensions_by_version`,
    // signed format-4 must fail cleanly with Malformed (never panic).
    let no_v0_meta_bytes = synthetic_v16_metadata(|types, unit_ty| {
        let u8_ty = register_primitive(types, TypeDefPrimitive::U8);
        let exts = vec![v16::TransactionExtensionMetadata {
            identifier: "ExtU8".into(),
            ty: u8_ty.into(),
            implicit: unit_ty.into(),
        }];
        let by_version = BTreeMap::from([(1_u8, vec![Compact(0_u32)])]);
        (exts, by_version)
    });
    match Metadata::decode(&no_v0_meta_bytes) {
        Err(err) => {
            assert!(matches!(err, DecodeError::Malformed(_)));
            assert_not_version_16_unsupported(&err);
        }
        Ok(no_v0_meta) => {
            let signed_without_v0 = signed_v4_extrinsic(&[0xaa], &[0xbb], &[0x01], &[0x00, 0x01]);
            assert!(matches!(
                no_v0_meta.extrinsic(&signed_without_v0).unwrap_err(),
                DecodeError::Malformed(_)
            ));
        }
    }
}

#[test]
fn v16_metadata_decodes_general_format_5_extrinsics_across_extension_versions_and_in_blocks() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let v14 = decode_preprod_v14();
    let v16_meta = Metadata::decode(&preprod_v16_bytes(None)).unwrap();
    let ts_call = preprod_timestamp_call_bytes();

    // Extension version 0: full preprod extension list (mortal era + multi-byte compact nonce).
    let v0_ext_bytes = preprod_v0_extension_bytes(&v14, &[0x25, 0x00], Compact(1_000_u32));
    let general_v0 = general_v5_extrinsic(0, &v0_ext_bytes, &ts_call);
    let decoded_v0 = v16_meta.extrinsic(&general_v0).unwrap();
    assert!(!decoded_v0.signed);
    assert_eq!(decoded_v0.call.pallet, TIMESTAMP_PALLET);
    assert_eq!(decoded_v0.call.name, "set");
    assert_eq!(
        decoded_v0.call.args["now"],
        json!(BLOCK_3379902_TIMESTAMP.to_string())
    );

    // Extension version 1: [CheckNonce, CheckMortality] in reversed order with non-empty data.
    let mut v1_ext_bytes = Compact(1_000_u32).encode();
    v1_ext_bytes.extend_from_slice(&[0x25, 0x00]); // mortal era
    let general_v1 = general_v5_extrinsic(1, &v1_ext_bytes, &ts_call);
    let decoded_v1 = v16_meta.extrinsic(&general_v1).unwrap();
    assert!(!decoded_v1.signed);
    assert_eq!(decoded_v1.call.pallet, TIMESTAMP_PALLET);
    assert_eq!(decoded_v1.call.name, "set");
    assert_eq!(
        decoded_v1.call.args["now"],
        json!(BLOCK_3379902_TIMESTAMP.to_string())
    );

    // Extension version 2: empty extension list [].
    let general_v2 = general_v5_extrinsic(2, &[], &ts_call);
    let decoded_v2 = v16_meta.extrinsic(&general_v2).unwrap();
    assert!(!decoded_v2.signed);
    assert_eq!(decoded_v2.call.pallet, TIMESTAMP_PALLET);
    assert_eq!(decoded_v2.call.name, "set");
    assert_eq!(
        decoded_v2.call.args["now"],
        json!(BLOCK_3379902_TIMESTAMP.to_string())
    );

    // Also verify a general format-5 Midnight.send_mn_transaction extrinsic inside a full block.
    let mn_call = preprod_midnight_tx_call_bytes();
    let general_mn_tx = general_v5_extrinsic(1, &v1_ext_bytes, &mn_call);
    let mut block = Block::decode(&raw_block(3_379_901)).unwrap();
    block.extrinsics.push(general_mn_tx);

    let decoded_block = read_block(&block.encode(), &v16_meta).unwrap();
    let txs: Vec<_> = decoded_block.transactions().collect();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].0, 3);
    assert!(!decoded_block.extrinsics[3].signed);
    assert_eq!(decoded_block.extrinsics[3].call.pallet, MIDNIGHT_PALLET);
    assert_eq!(decoded_block.extrinsics[3].call.name, "send_mn_transaction");
    assert!(matches!(
        decoded_block.extrinsics[3].payload,
        ExtrinsicPayload::Transaction(_)
    ));
}

#[test]
fn v16_general_extrinsic_with_unknown_or_missing_extension_version_returns_malformed() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let v16_meta = Metadata::decode(&preprod_v16_bytes(None)).unwrap();
    let ts_call = preprod_timestamp_call_bytes();

    // Preprod V16 fixture defines versions 0, 1, 2; versions 3, 7, 255 are unknown.
    for unknown_version in [3_u8, 7, 255] {
        let ext = general_v5_extrinsic(unknown_version, &[], &ts_call);
        let err = v16_meta.extrinsic(&ext).unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "expected Malformed for unknown extension version {unknown_version}, got {err:?}"
        );
    }

    // Truncated right after `0x45` (missing the `u8` extension version byte).
    let missing_version = wrap_extrinsic(&[0x45]);
    assert!(matches!(
        v16_meta.extrinsic(&missing_version).unwrap_err(),
        DecodeError::Malformed(_)
    ));
}

#[test]
fn v16_truncated_extension_data_and_trailing_bytes_return_malformed_without_panicking() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let v14 = decode_preprod_v14();
    let v16_meta = Metadata::decode(&preprod_v16_bytes(None)).unwrap();
    let ts_call = preprod_timestamp_call_bytes();
    let ext_v0 = preprod_v0_extension_bytes(&v14, &[0x25, 0x00], Compact(1_000_u32));

    let valid_general = general_v5_extrinsic(0, &ext_v0, &ts_call);
    let valid_signed = signed_v4_extrinsic(
        &preprod_address_bytes(),
        &preprod_signature_bytes(),
        &ext_v0,
        &ts_call,
    );

    for (label, valid) in [("general-v5", valid_general), ("signed-v4", valid_signed)] {
        let mut slice = valid.as_slice();
        let len = Compact::<u32>::decode(&mut slice).unwrap().0 as usize;
        assert_eq!(len, slice.len());
        let body = slice;

        // Every truncated prefix of the body (re-prefixed with its truncated length)
        // must fail cleanly with Malformed and never panic.
        for cut in 0..body.len() {
            let truncated = wrap_extrinsic(&body[..cut]);
            let err = v16_meta.extrinsic(&truncated).unwrap_err();
            assert!(
                matches!(err, DecodeError::Malformed(_)),
                "{label} cut at {cut} returned {err:?}"
            );
        }

        // Trailing byte after the call must also return Malformed.
        let mut with_trailing = body.to_vec();
        with_trailing.push(0x00);
        let err = v16_meta
            .extrinsic(&wrap_extrinsic(&with_trailing))
            .unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "{label} with trailing byte returned {err:?}"
        );
    }
}

#[test]
fn general_format_5_extrinsic_under_v14_and_v15_metadata_returns_malformed() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let v14 = decode_preprod_v14();
    let v14_meta = Metadata::decode(&preprod_metadata_v14_bytes()).unwrap();
    let v15_meta = Metadata::decode(&preprod_v15_bytes()).unwrap();

    // Sanity check: V15 still decodes metadata and bare/signed extrinsics normally.
    assert_eq!(v15_meta.spec_version(), Some(PREPROD_SPEC_VERSION));
    let ts_call = preprod_timestamp_call_bytes();
    assert!(
        !v15_meta
            .extrinsic(&bare_extrinsic(0x05, &ts_call))
            .unwrap()
            .signed
    );

    let ext_v0_immortal = preprod_v0_extension_bytes(&v14, &[0x00], Compact(0_u32));
    let ext_v0_mortal = preprod_v0_extension_bytes(&v14, &[0x25, 0x00], Compact(1_000_u32));
    for ext_bytes in [&ext_v0_immortal, &ext_v0_mortal] {
        let signed_v4 = signed_v4_extrinsic(
            &preprod_address_bytes(),
            &preprod_signature_bytes(),
            ext_bytes,
            &ts_call,
        );
        for meta in [&v14_meta, &v15_meta] {
            let decoded = meta.extrinsic(&signed_v4).unwrap();
            assert!(decoded.signed);
            assert_eq!(decoded.call.pallet, TIMESTAMP_PALLET);
            assert_eq!(decoded.call.name, "set");
            assert_eq!(
                decoded.call.args["now"],
                json!(BLOCK_3379902_TIMESTAMP.to_string())
            );
        }
    }

    let general_with_ext = general_v5_extrinsic(0, &ext_v0_immortal, &ts_call);
    let general_bare_ext = general_v5_extrinsic(0, &[], &ts_call);

    for (version_label, meta) in [("V14", &v14_meta), ("V15", &v15_meta)] {
        for ext in [&general_with_ext, &general_bare_ext] {
            let err = meta.extrinsic(ext).unwrap_err();
            assert!(
                matches!(err, DecodeError::Malformed(_)),
                "general extrinsic under {version_label} returned {err:?}"
            );
        }
    }
}

#[test]
fn v16_extension_bounds_reject_hostile_lengths_deep_nesting_and_empty_amplification() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // 1. Hostile compact lengths inside Vec<u8> and String transaction extensions
    //    must be rejected by `block::bounds` before allocating or panicking.
    let bytes_and_str_meta_bytes = synthetic_v16_metadata(|types, unit_ty| {
        let u8_ty = register_primitive(types, TypeDefPrimitive::U8);
        let vec_u8_ty = types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefSequence::new(u8_ty.into()),
            vec![],
        ));
        let str_ty = register_primitive(types, TypeDefPrimitive::Str);

        let exts = vec![
            v16::TransactionExtensionMetadata {
                identifier: "HostileBytes".into(),
                ty: vec_u8_ty.into(),
                implicit: unit_ty.into(),
            },
            v16::TransactionExtensionMetadata {
                identifier: "HostileStr".into(),
                ty: str_ty.into(),
                implicit: unit_ty.into(),
            },
        ];
        let by_version =
            BTreeMap::from([(0_u8, vec![Compact(0_u32)]), (1_u8, vec![Compact(1_u32)])]);
        (exts, by_version)
    });

    let meta = Metadata::decode(&bytes_and_str_meta_bytes).unwrap();
    let nop_call = [0x00_u8, 0x01];

    // Confirm legitimate extension values decode cleanly first.
    let valid_general = general_v5_extrinsic(0, &[0x08, 0xde, 0xad], &nop_call);
    assert_eq!(meta.extrinsic(&valid_general).unwrap().call.name, "nop");

    let hostile_lengths: [(&str, Vec<u8>); 2] = [
        ("2^60 - 1", hex::decode("13ffffffffffffff0f").unwrap()),
        ("u32::MAX", vec![0x03, 0xff, 0xff, 0xff, 0xff]),
    ];

    for (len_label, hostile_len) in &hostile_lengths {
        let cases = [
            (
                "general-v5 Vec<u8>",
                general_v5_extrinsic(0, hostile_len, &nop_call),
            ),
            (
                "general-v5 String",
                general_v5_extrinsic(1, hostile_len, &nop_call),
            ),
            (
                "signed-v4 Vec<u8>",
                signed_v4_extrinsic(&[0x01], &[0x02], hostile_len, &nop_call),
            ),
        ];

        for (case_label, ext) in cases {
            let started = Instant::now();
            let (result, allocated) = measure_allocated(|| meta.extrinsic(&ext));
            let err = result.unwrap_err();
            assert!(
                matches!(err, DecodeError::Malformed(_)),
                "{case_label} ({len_label}) returned {err:?}"
            );
            assert!(
                started.elapsed() < MAX_WALL_TIME,
                "{case_label} ({len_label}) took too long"
            );
            assert!(
                allocated <= HOSTILE_ALLOC_CEILING,
                "{case_label} ({len_label}) allocated {allocated} bytes"
            );
        }
    }

    // 2. Self-referential / deeply nested transaction extension must not overflow a 2 MiB stack.
    let looping_meta_bytes = synthetic_v16_metadata(|types, unit_ty| {
        let loop_ty = types.next_type_id();
        let registered = types.register_type(
            named_type("LoopExt")
                .composite(Fields::unnamed().field_portable(|field| field.ty(loop_ty))),
        );
        assert_eq!(registered, loop_ty);

        let exts = vec![v16::TransactionExtensionMetadata {
            identifier: "LoopExt".into(),
            ty: loop_ty.into(),
            implicit: unit_ty.into(),
        }];
        let by_version = BTreeMap::from([(0_u8, vec![Compact(0_u32)])]);
        (exts, by_version)
    });

    let looping_result = std::thread::Builder::new()
        .stack_size(TWO_MIB_STACK)
        .spawn(move || {
            let meta = Metadata::decode(&looping_meta_bytes).unwrap();
            let general = general_v5_extrinsic(0, &[], &[0x00, 0x01]);
            let signed = signed_v4_extrinsic(&[0x01], &[0x02], &[], &[0x00, 0x01]);
            (meta.extrinsic(&general), meta.extrinsic(&signed))
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(
        looping_result.0.unwrap_err(),
        DecodeError::Malformed(_)
    ));
    assert!(matches!(
        looping_result.1.unwrap_err(),
        DecodeError::Malformed(_)
    ));

    // 3. Zero-sized array-of-empty-tuples amplification inside a transaction extension
    //    must be stopped quickly by `bounds::MAX_EMPTY_VALUES`.
    let zst_meta_bytes = synthetic_v16_metadata(|types, unit_ty| {
        let inner = types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefArray::new(100, unit_ty.into()),
            vec![],
        ));
        let outer = types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefArray::new(100, inner.into()),
            vec![],
        ));
        let exts = vec![v16::TransactionExtensionMetadata {
            identifier: "ZeroSizedBomb".into(),
            ty: outer.into(),
            implicit: unit_ty.into(),
        }];
        let by_version = BTreeMap::from([(0_u8, vec![Compact(0_u32)])]);
        (exts, by_version)
    });
    let zst_meta = Metadata::decode(&zst_meta_bytes).unwrap();
    let started = Instant::now();
    let err = zst_meta
        .extrinsic(&general_v5_extrinsic(0, &[], &[0x00, 0x01]))
        .unwrap_err();
    assert!(matches!(err, DecodeError::Malformed(_)));
    assert!(started.elapsed() < MAX_WALL_TIME);
}

#[test]
fn v16_out_of_range_extension_index_or_type_id_returns_malformed_without_panicking() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Extension version points to index 99 when only 1 extension exists.
    let bad_index_bytes = synthetic_v16_metadata(|types, unit_ty| {
        let u8_ty = register_primitive(types, TypeDefPrimitive::U8);
        let exts = vec![v16::TransactionExtensionMetadata {
            identifier: "OnlyOne".into(),
            ty: u8_ty.into(),
            implicit: unit_ty.into(),
        }];
        let by_version =
            BTreeMap::from([(0_u8, vec![Compact(99_u32)]), (1_u8, vec![Compact(99_u32)])]);
        (exts, by_version)
    });

    match Metadata::decode(&bad_index_bytes) {
        Err(err) => {
            assert!(matches!(err, DecodeError::Malformed(_)));
            assert_not_version_16_unsupported(&err);
        }
        Ok(meta) => {
            let signed = signed_v4_extrinsic(&[0x01], &[0x02], &[], &[0x00, 0x01]);
            let general = general_v5_extrinsic(1, &[], &[0x00, 0x01]);
            assert!(matches!(
                meta.extrinsic(&signed).unwrap_err(),
                DecodeError::Malformed(_)
            ));
            assert!(matches!(
                meta.extrinsic(&general).unwrap_err(),
                DecodeError::Malformed(_)
            ));
        }
    }

    // Extension `ty` points to a non-existent type id in the registry.
    let bad_type_bytes = synthetic_v16_metadata(|_types, unit_ty| {
        let exts = vec![v16::TransactionExtensionMetadata {
            identifier: "MissingType".into(),
            ty: 999_999_u32.into(),
            implicit: unit_ty.into(),
        }];
        let by_version = BTreeMap::from([(0_u8, vec![Compact(0_u32)])]);
        (exts, by_version)
    });

    match Metadata::decode(&bad_type_bytes) {
        Err(err) => {
            assert!(matches!(err, DecodeError::Malformed(_)));
            assert_not_version_16_unsupported(&err);
        }
        Ok(meta) => {
            let general = general_v5_extrinsic(0, &[], &[0x00, 0x01]);
            assert!(matches!(
                meta.extrinsic(&general).unwrap_err(),
                DecodeError::Malformed(_)
            ));
        }
    }
}

#[test]
fn garbage_v16_metadata_and_unsupported_versions_13_and_17_return_malformed() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Garbage / forged V16 metadata payloads must fail decoding as Malformed (not panic,
    // and not be rejected as an unsupported version).
    let mut v16_garbage = META_RESERVED.to_le_bytes().to_vec();
    v16_garbage.push(16);
    v16_garbage.extend([0xff; 32]);

    let mut v16_forged_len = META_RESERVED.to_le_bytes().to_vec();
    v16_forged_len.push(16);
    v16_forged_len.extend_from_slice(&[0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f]);

    let mut v16_empty_body = META_RESERVED.to_le_bytes().to_vec();
    v16_empty_body.push(16);

    for (label, bytes) in [
        ("v16 garbage", v16_garbage.as_slice()),
        ("v16 forged compact len", v16_forged_len.as_slice()),
        ("v16 empty body", v16_empty_body.as_slice()),
    ] {
        let err = Metadata::decode(bytes).unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "{label} returned {err:?}"
        );
        assert_not_version_16_unsupported(&err);
    }

    // Truncated prefixes of valid V16 metadata must also return Malformed.
    let valid_v16 = preprod_v16_bytes(None);
    for cut in [5, 16, valid_v16.len() / 2, valid_v16.len() - 1] {
        let err = Metadata::decode(&valid_v16[..cut]).unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "v16 truncated at {cut} returned {err:?}"
        );
        assert_not_version_16_unsupported(&err);
    }

    // Versions 13, 17, and 255 must still be refused as unsupported before decoding.
    for version in [13_u8, 17, 255] {
        let mut bytes = META_RESERVED.to_le_bytes().to_vec();
        bytes.push(version);
        bytes.extend([0xff; 32]);

        let err = Metadata::decode(&bytes).unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "version {version} returned {err:?}"
        );
        assert!(
            msg.contains(&version.to_string()) && msg.contains("supported"),
            "version {version} should be refused as unsupported, got: {msg}"
        );
    }
}
