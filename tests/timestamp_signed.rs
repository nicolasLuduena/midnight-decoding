#![cfg(feature = "block")]

use frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};
use midnight_decoding::block::{Block, Metadata, TIMESTAMP_CALL, TIMESTAMP_PALLET, read_block};
use parity_scale_codec::{Compact, Decode, Encode};
use scale_info::TypeDef;
use serde_json::Value as Json;

const EXPECTED_TIMESTAMP_3379902: u64 = 0x11d3_72bc_u64 * 6000;

fn preprod_metadata_bytes() -> Vec<u8> {
    let hex_str = include_str!("fixtures/preprod_metadata.hex");
    hex::decode(hex_str.trim().trim_start_matches("0x")).unwrap()
}

fn preprod_metadata() -> Metadata {
    Metadata::decode(&preprod_metadata_bytes()).unwrap()
}

fn raw_block(height: u64) -> Vec<u8> {
    let fixtures: Vec<Json> =
        serde_json::from_str(include_str!("fixtures/preprod_blocks.json")).unwrap();
    let entry = fixtures
        .into_iter()
        .find(|entry| entry["height"] == height)
        .unwrap_or_else(|| panic!("missing fixture for height {height}"));
    hex::decode(entry["raw"].as_str().unwrap()).unwrap()
}

/// Builds the SCALE-encoded signed extension payload accepted by the preprod V14 metadata.
fn signed_extensions(meta_bytes: &[u8]) -> Vec<u8> {
    let mut input = meta_bytes;
    let prefixed = RuntimeMetadataPrefixed::decode(&mut input).unwrap();
    let RuntimeMetadata::V14(v14) = prefixed.1 else {
        panic!("expected V14 preprod metadata");
    };

    let extrinsic_ty = v14.types.resolve(v14.extrinsic.ty.id).unwrap();
    let extra_id = extrinsic_ty
        .type_params
        .iter()
        .find(|param| param.name == "Extra")
        .and_then(|param| param.ty)
        .map(|ty| ty.id)
        .expect("Extra type parameter on extrinsic");
    let extra = v14.types.resolve(extra_id).unwrap();

    let TypeDef::Tuple(extensions) = &extra.type_def else {
        panic!("the extra data is not a tuple: {:?}", extra.type_def);
    };

    extensions
        .fields
        .iter()
        .map(|field| {
            let ty = v14.types.resolve(field.id).unwrap();
            let name = ty.path.segments.last().unwrap().as_str();

            match name {
                "CheckMortality" | "CheckNonce" => vec![0x00],
                "AuthorizeCall" | "CheckNonZeroSender" | "CheckSpecVersion" | "CheckTxVersion"
                | "CheckGenesis" | "CheckWeight" | "CheckCallFilter" | "CheckThrottle"
                | "WeightReclaim" => vec![],
                other => panic!("unexpected signed extension in preprod metadata: {other}"),
            }
        })
        .collect::<Vec<_>>()
        .concat()
}

/// Strips the compact length and bare version byte from an unsigned extrinsic to yield its call bytes.
fn bare_call_bytes(extrinsic: &[u8]) -> Vec<u8> {
    let mut input = extrinsic;
    let _len = Compact::<u32>::decode(&mut input).unwrap();
    assert!(
        matches!(input[0], 0x04 | 0x05),
        "expected bare extrinsic format byte, got {:#04x}",
        input[0]
    );
    input[1..].to_vec()
}

/// Wraps SCALE-encoded call bytes in a format-4 signed extrinsic accepted by the preprod metadata.
fn wrap_as_signed_format4(call: &[u8], meta_bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0x84];
    body.push(0x00); // MultiAddress::Id
    body.extend([0x11; 32]);
    body.push(0x01); // MultiSignature::Sr25519
    body.extend([0x22; 64]);
    body.extend(signed_extensions(meta_bytes));
    body.extend_from_slice(call);

    let mut extrinsic = vec![];
    Compact(body.len() as u32).encode_to(&mut extrinsic);
    extrinsic.extend(body);
    extrinsic
}

/// The `Timestamp.set` extrinsic of preprod block 3379902 re-encoded as a format-4 signed extrinsic.
fn signed_timestamp(meta_bytes: &[u8]) -> Vec<u8> {
    let unsigned = Block::decode(&raw_block(3_379_902))
        .unwrap()
        .extrinsics
        .remove(0);
    let call = bare_call_bytes(&unsigned);
    wrap_as_signed_format4(&call, meta_bytes)
}

/// A signed `Timestamp.set` carrying an arbitrary `now` timestamp value.
fn signed_timestamp_with_now(now: u64, meta_bytes: &[u8]) -> Vec<u8> {
    let unsigned = Block::decode(&raw_block(3_379_902))
        .unwrap()
        .extrinsics
        .remove(0);
    let original_call = bare_call_bytes(&unsigned);
    let mut call = original_call[..2].to_vec();
    Compact(now).encode_to(&mut call);
    wrap_as_signed_format4(&call, meta_bytes)
}

#[test]
fn unsigned_timestamp_set_populates_decoded_header_timestamp() {
    let metadata = preprod_metadata();
    let decoded = read_block(&raw_block(3_379_902), &metadata).unwrap();

    assert!(!decoded.extrinsics[0].signed);
    assert!(
        decoded.extrinsics[0]
            .call
            .is(TIMESTAMP_PALLET, TIMESTAMP_CALL)
    );
    assert_eq!(decoded.header.timestamp, Some(EXPECTED_TIMESTAMP_3379902));
}

#[test]
fn signed_timestamp_set_does_not_populate_decoded_header_timestamp() {
    let meta_bytes = preprod_metadata_bytes();
    let metadata = Metadata::decode(&meta_bytes).unwrap();

    let mut raw = Block::decode(&raw_block(3_379_902)).unwrap();
    raw.extrinsics[0] = signed_timestamp(&meta_bytes);
    let encoded = raw.encode();

    let decoded = read_block(&encoded, &metadata).unwrap();
    assert!(decoded.extrinsics[0].signed);
    assert!(
        decoded.extrinsics[0]
            .call
            .is(TIMESTAMP_PALLET, TIMESTAMP_CALL)
    );
    assert_eq!(decoded.header.timestamp, None);

    let via_metadata = metadata.decode_block(&encoded).unwrap();
    assert_eq!(via_metadata.header.timestamp, None);
}

#[test]
fn signed_timestamp_before_unsigned_timestamp_does_not_spoof_header_timestamp() {
    let meta_bytes = preprod_metadata_bytes();
    let metadata = Metadata::decode(&meta_bytes).unwrap();
    let spoofed_now: u64 = 1_234_567_890_000;

    let mut raw = Block::decode(&raw_block(3_379_902)).unwrap();
    raw.extrinsics
        .insert(0, signed_timestamp_with_now(spoofed_now, &meta_bytes));

    let decoded = read_block(&raw.encode(), &metadata).unwrap();
    assert!(decoded.extrinsics[0].signed);
    assert!(
        decoded.extrinsics[0]
            .call
            .is(TIMESTAMP_PALLET, TIMESTAMP_CALL)
    );
    assert_eq!(
        decoded.extrinsics[0].call.args["now"],
        Json::String(spoofed_now.to_string())
    );
    assert!(!decoded.extrinsics[1].signed);
    assert!(
        decoded.extrinsics[1]
            .call
            .is(TIMESTAMP_PALLET, TIMESTAMP_CALL)
    );
    assert_eq!(decoded.header.timestamp, Some(EXPECTED_TIMESTAMP_3379902));
}

#[test]
fn unsigned_format4_timestamp_set_still_populates_header_timestamp() {
    let metadata = preprod_metadata();
    let mut raw = Block::decode(&raw_block(3_379_902)).unwrap();
    assert_eq!(raw.extrinsics[0][1], 0x05);
    raw.extrinsics[0][1] = 0x04;

    let decoded = read_block(&raw.encode(), &metadata).unwrap();
    assert!(!decoded.extrinsics[0].signed);
    assert!(
        decoded.extrinsics[0]
            .call
            .is(TIMESTAMP_PALLET, TIMESTAMP_CALL)
    );
    assert_eq!(decoded.header.timestamp, Some(EXPECTED_TIMESTAMP_3379902));
}
