#![cfg(feature = "block")]

use midnight_decoding::block::{
    Block, DecodeError, ExtrinsicPayload, Header, MIDNIGHT_PALLET, MIDNIGHT_SYSTEM_PALLET,
    Metadata, SYSTEM_TRANSACTION_CALL, TIMESTAMP_PALLET, events_for_extrinsic, outcome, parse_hash,
    read_block,
};
use midnight_decoding::{PayloadKind, inspect};
use parity_scale_codec::{Compact, Encode};
use serde_json::Value as Json;

fn preprod_metadata_bytes() -> Vec<u8> {
    let hex_str = include_str!("fixtures/preprod_metadata.hex");
    hex::decode(hex_str.trim().trim_start_matches("0x")).unwrap()
}

fn preprod_metadata() -> Metadata {
    Metadata::decode(&preprod_metadata_bytes()).unwrap()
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
    hex::decode(fixture(height)["raw"].as_str().unwrap()).unwrap()
}

fn raw_events(height: u64) -> Vec<u8> {
    hex::decode(
        fixture(height)["events"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap()
}

fn recorded_hash(height: u64) -> [u8; 32] {
    parse_hash(fixture(height)["hash"].as_str().unwrap()).unwrap()
}

#[test]
fn five_real_preprod_blocks_read_to_recorded_heights_hashes_and_parents() {
    let metadata = preprod_metadata();
    let mut prev_hash = None;

    for height in 3_379_899..=3_379_903 {
        let block = read_block(&raw_block(height), &metadata).unwrap();
        let expected_hash = recorded_hash(height);

        assert_eq!(block.header.height, height);
        assert_eq!(block.header.hash, expected_hash);
        assert_eq!(block.header.runtime_version, Some(2_001_100));
        assert!(
            block.header.timestamp.is_some(),
            "height {height} has timestamp"
        );

        if let Some(parent) = prev_hash {
            assert_eq!(block.header.parent_hash, parent, "height {height} parent");
        }
        prev_hash = Some(expected_hash);

        // First extrinsic is always Timestamp.set (non-Midnight extrinsic, not an error).
        assert_eq!(block.extrinsics[0].call.pallet, TIMESTAMP_PALLET);
        assert_eq!(block.extrinsics[0].call.name, "set");
        assert_eq!(block.extrinsics[0].payload, ExtrinsicPayload::Other);
    }
}

#[test]
fn block_3379902_extracts_midnight_transaction_and_non_midnight_extrinsics() {
    let metadata = preprod_metadata();
    let block = read_block(&raw_block(3_379_902), &metadata).unwrap();

    assert_eq!(block.header.height, 3_379_902);
    assert_eq!(block.header.hash, recorded_hash(3_379_902));
    assert_eq!(block.header.parent_hash, recorded_hash(3_379_901));
    assert_eq!(
        hex::encode(block.header.state_root),
        "75af5c4a040769291d800cf943ddeca5c6f30bf32ca8bf6bc712869c12d08b05"
    );
    assert_eq!(block.header.timestamp, Some(0x11d3_72bc_u64 * 6000));
    assert_eq!(block.extrinsics.len(), 4);

    // Non-Midnight extrinsics are listed with pallet and call names.
    for ext in &block.extrinsics[..3] {
        assert_eq!(ext.payload, ExtrinsicPayload::Other);
        assert!(!ext.call.pallet.is_empty());
        assert!(!ext.call.name.is_empty());
    }

    // Extrinsic 3 is the Midnight transaction.
    let txs: Vec<_> = block.transactions().collect();
    assert_eq!(txs.len(), 1);
    let (ext_index, tx_bytes) = txs[0];
    assert_eq!(ext_index, 3);
    assert_eq!(block.extrinsics[3].call.pallet, MIDNIGHT_PALLET);
    assert_eq!(block.extrinsics[3].call.name, "send_mn_transaction");

    let info = inspect(tx_bytes).unwrap();
    let expected_tx_hash = "48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45";
    assert_eq!(hex::encode(info.hash), expected_tx_hash);
    assert_eq!(
        info.kind,
        PayloadKind::Transaction(midnight_decoding::LedgerVersion::V9)
    );

    #[cfg(feature = "ledger-9")]
    {
        let decoded_tx = midnight_decoding::read_transaction(tx_bytes).unwrap();
        assert_eq!(hex::encode(decoded_tx.hash), expected_tx_hash);
        assert_eq!(decoded_tx.contract_actions.len(), 2);
    }
}

#[test]
fn system_transaction_extrinsic_in_block_is_extracted_as_bytes() {
    use frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};
    use parity_scale_codec::Decode;
    use scale_info::TypeDef;

    // Look up the exact pallet index and call index of
    // MidnightSystem.send_mn_system_transaction from the real preprod metadata.
    let meta_bytes = preprod_metadata_bytes();
    let prefixed = RuntimeMetadataPrefixed::decode(&mut meta_bytes.as_slice()).unwrap();
    let RuntimeMetadata::V14(v14) = prefixed.1 else {
        panic!("expected V14 preprod metadata");
    };
    let pallet = v14
        .pallets
        .iter()
        .find(|p| p.name == MIDNIGHT_SYSTEM_PALLET)
        .expect("MidnightSystem pallet");
    let calls_ty = pallet.calls.as_ref().expect("calls").ty.id;
    let TypeDef::Variant(variants) = &v14.types.resolve(calls_ty).unwrap().type_def else {
        panic!("calls is not a variant");
    };
    let call_variant = variants
        .variants
        .iter()
        .find(|v| v.name == SYSTEM_TRANSACTION_CALL)
        .expect("send_mn_system_transaction call");

    // Real system transaction bytes from the fixture directory.
    let sys_tx_bytes =
        hex::decode(include_str!("fixtures/devnet_system_distribute_reserve_ledger_8.hex").trim())
            .unwrap();

    // Build a bare format-5 extrinsic carrying MidnightSystem.send_mn_system_transaction.
    let mut body = vec![0x05, pallet.index, call_variant.index];
    sys_tx_bytes.encode_to(&mut body);
    let mut extrinsic = vec![];
    Compact(body.len() as u32).encode_to(&mut extrinsic);
    extrinsic.extend(body);

    // Insert it into a block based on preprod block 3379901 (which has no user tx).
    let mut raw = Block::decode(&raw_block(3_379_901)).unwrap();
    raw.extrinsics.push(extrinsic);

    let metadata = preprod_metadata();
    let decoded = read_block(&raw.encode(), &metadata).unwrap();

    let sys_txs: Vec<_> = decoded.system_transactions().collect();
    assert_eq!(sys_txs.len(), 1);
    assert_eq!(sys_txs[0].0, 3);
    assert_eq!(sys_txs[0].1, sys_tx_bytes.as_slice());
    assert_eq!(decoded.extrinsics[3].call.pallet, MIDNIGHT_SYSTEM_PALLET);
    assert_eq!(decoded.extrinsics[3].call.name, SYSTEM_TRANSACTION_CALL);

    let info = inspect(sys_txs[0].1).unwrap();
    assert_eq!(
        info.kind,
        PayloadKind::SystemTransaction(midnight_decoding::LedgerVersion::V8)
    );

    #[cfg(feature = "ledger-8")]
    {
        let sys_tx = midnight_decoding::read_system_transaction(sys_txs[0].1).unwrap();
        assert_eq!(sys_tx.ledger_version, midnight_decoding::LedgerVersion::V8);
    }
}

#[test]
fn block_whose_runtime_differs_from_metadata_returns_runtime_mismatch_error() {
    let metadata = preprod_metadata();
    let mut block = Block::decode(&raw_block(3_379_902)).unwrap();

    // Replace the MNSV digest log with runtime spec version 9_999_999.
    let wrong_version: u32 = 9_999_999;
    let mut log = vec![0x04, b'M', b'N', b'S', b'V', 4 << 2];
    log.extend_from_slice(&wrong_version.to_le_bytes());
    block.header.digest = vec![log];

    let err = read_block(&block.encode(), &metadata).unwrap_err();
    assert_eq!(
        err,
        DecodeError::RuntimeVersionMismatch {
            block: 9_999_999,
            metadata: 2_001_100,
        }
    );
    let msg = err.to_string();
    assert!(msg.contains("9999999"), "{msg}");
    assert!(msg.contains("2001100"), "{msg}");
}

#[test]
fn preprod_block_3379902_events_settle_transaction_as_applied_with_reported_hash() {
    let metadata = preprod_metadata();
    let block = read_block(&raw_block(3_379_902), &metadata).unwrap();
    let events = metadata.events(&raw_events(3_379_902)).unwrap();

    let (ext_index, tx_bytes) = block.transactions().next().unwrap();
    assert_eq!(ext_index, 3);
    let ext_events = events_for_extrinsic(&events, ext_index);

    let expected_hash =
        parse_hash("48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45").unwrap();

    // Without decoded transaction bytes (e.g. unreadable / unknown ledger version),
    // status and reported_hash are still recovered from the runtime events.
    let without_tx = outcome::settle(None, Ok(&ext_events));
    assert_eq!(without_tx.status, outcome::Status::Applied);
    assert_eq!(without_tx.reported_hash, Some(expected_hash));

    // With the decoded Ledger 9 transaction, every item is settled as applied.
    #[cfg(feature = "ledger-9")]
    {
        let tx = midnight_decoding::read_transaction(tx_bytes).unwrap();
        let with_tx = outcome::settle(Some(&tx), Ok(&ext_events));
        assert_eq!(with_tx.status, outcome::Status::Applied);
        assert_eq!(with_tx.reported_hash, Some(expected_hash));
        assert!(with_tx.contract_actions.iter().all(|v| *v == Some(true)));
        assert!(with_tx.contract_events.iter().all(|v| *v == Some(true)));
    }
    let _ = tx_bytes;
}

#[test]
fn every_preprod_fixture_block_with_a_transaction_settles_as_applied() {
    let metadata = preprod_metadata();

    for height in 3_379_899..=3_379_903 {
        let block = read_block(&raw_block(height), &metadata).unwrap();
        let events = metadata.events(&raw_events(height)).unwrap();

        for (ext_index, tx_bytes) in block.transactions() {
            let ext_events = events_for_extrinsic(&events, ext_index);
            let info = inspect(tx_bytes).unwrap();
            let settled = outcome::settle(None, Ok(&ext_events));
            assert_eq!(
                settled.status,
                outcome::Status::Applied,
                "height {height} extrinsic {ext_index}"
            );
            assert_eq!(
                settled.reported_hash,
                Some(info.hash),
                "height {height} extrinsic {ext_index}"
            );
        }
    }
}

#[test]
fn hostile_block_and_event_bytes_are_rejected_without_allocating_or_panicking() {
    let metadata = preprod_metadata();

    // Crafted block header claiming 2^60 - 1 extrinsics.
    let header = Header {
        parent_hash: [0; 32],
        number: 1,
        state_root: [0; 32],
        extrinsics_root: [0; 32],
        digest: vec![],
    };
    let mut huge_extrinsics = header.encode();
    huge_extrinsics.extend(hex::decode("13ffffffffffffff0f").unwrap());
    assert!(read_block(&huge_extrinsics, &metadata).is_err());

    // Crafted block with one extrinsic claiming u32::MAX length.
    let mut huge_ext_len = header.encode();
    huge_ext_len.extend([0x04, 0x03, 0xff, 0xff, 0xff, 0xff, 0x05, 0x00]);
    assert!(read_block(&huge_ext_len, &metadata).is_err());

    // Crafted events claiming 2^60 - 1 items.
    let huge_events = hex::decode("13ffffffffffffff0f").unwrap();
    assert!(metadata.events(&huge_events).is_err());
}
