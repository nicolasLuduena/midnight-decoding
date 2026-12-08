#![cfg(feature = "block")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use frame_metadata::v14::{
    ExtrinsicMetadata, PalletConstantMetadata, PalletMetadata, RuntimeMetadataV14,
};
use frame_metadata::{META_RESERVED, RuntimeMetadata, RuntimeMetadataPrefixed};
use midnight_decoding::block::{
    Block, BlockLimits, DEFAULT_MAX_BLOCK_SIZE, DEFAULT_MAX_EVENTS_SIZE, DEFAULT_MAX_METADATA_SIZE,
    DecodeError, Metadata, parse_hash, read_block, read_block_with_limits,
};
use parity_scale_codec::Encode;
use scale_info::{TypeInfo, meta_type};
use serde_json::Value as Json;

/// Thin [`GlobalAlloc`] wrapper around [`System`] so tests can verify that
/// `DecodeError::TooLarge` rejects oversized inputs before decoding or
/// allocating.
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

/// Serializes tests in this binary so concurrent test setup cannot pollute
/// allocation measurements.
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn measure_allocated<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = TOTAL_ALLOCATED.load(Ordering::SeqCst);
    let result = f();
    let after = TOTAL_ALLOCATED.load(Ordering::SeqCst);
    (result, after.saturating_sub(before))
}

/// Maximum heap bytes tolerated on a `TooLarge` fast-path rejection. Returning
/// `Err(DecodeError::TooLarge { size, limit })` requires zero allocations; a
/// small ceiling catches any accidental pre-check decode or buffer copy without
/// flaking on runtime noise.
const TOO_LARGE_ALLOC_CEILING: usize = 4096;

/// Sanity upper bound (256 MiB) verifying default limits are actually bounded
/// rather than effectively infinite (e.g. `usize::MAX`).
const MAX_REASONABLE_DEFAULT_LIMIT: usize = 256 << 20;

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

#[allow(clippy::field_reassign_with_default)]
fn limits_with_max_block_size(max_block_size: usize) -> BlockLimits {
    let mut limits = BlockLimits::default();
    limits.max_block_size = max_block_size;
    limits
}

#[derive(TypeInfo)]
#[allow(dead_code)]
struct SyntheticExtrinsic<Address, Call, Signature, Extra> {
    address: Address,
    call: Call,
    signature: Signature,
    extra: Extra,
}

#[derive(TypeInfo)]
#[allow(dead_code)]
enum DeepNest {
    Deeper(Box<DeepNest>),
    Leaf,
}

#[derive(TypeInfo)]
#[allow(dead_code)]
struct DeepRuntimeVersion {
    spec_version: u32,
    nested: DeepNest,
}

/// Builds a valid V14 `RuntimeMetadataPrefixed` whose `System.Version` constant
/// nests `DeepNest::Deeper` `levels` times before `DeepNest::Leaf`.
fn build_deep_version_metadata(spec_version: u32, levels: usize) -> Vec<u8> {
    let mut value = Vec::with_capacity(4 + levels + 1);
    value.extend_from_slice(&spec_version.to_le_bytes());
    value.resize(4 + levels, 0x00);
    value.push(0x01);

    let system_pallet = PalletMetadata {
        name: "System",
        storage: None,
        calls: None,
        event: None,
        constants: vec![PalletConstantMetadata {
            name: "Version",
            ty: meta_type::<DeepRuntimeVersion>(),
            value,
            docs: vec![],
        }],
        error: None,
        index: 0,
    };

    let extrinsic = ExtrinsicMetadata {
        ty: meta_type::<SyntheticExtrinsic<u8, u8, u8, ()>>(),
        version: 4,
        signed_extensions: vec![],
    };

    let v14 = RuntimeMetadataV14::new(vec![system_pallet], extrinsic, meta_type::<()>());
    RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V14(v14)).encode()
}

#[test]
fn too_large_error_display_mentions_size_and_limit() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let err = DecodeError::TooLarge {
        size: 12_345,
        limit: 1_024,
    };
    let cloned = err.clone();
    assert_eq!(err, cloned);

    let msg = err.to_string();
    assert!(
        msg.contains("12345"),
        "TooLarge display must mention size: {msg}"
    );
    assert!(
        msg.contains("1024"),
        "TooLarge display must mention limit: {msg}"
    );
}

#[test]
fn block_limits_defaults_match_constants_and_allow_all_preprod_fixtures() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let defaults = BlockLimits::default();
    let copy: BlockLimits = defaults;
    assert_eq!(defaults, copy);
    assert_eq!(defaults.max_block_size, DEFAULT_MAX_BLOCK_SIZE);
    assert_eq!(defaults.max_metadata_size, DEFAULT_MAX_METADATA_SIZE);
    assert_eq!(defaults.max_events_size, DEFAULT_MAX_EVENTS_SIZE);

    assert!(DEFAULT_MAX_BLOCK_SIZE > 0);
    assert!(DEFAULT_MAX_METADATA_SIZE > 0);
    assert!(DEFAULT_MAX_EVENTS_SIZE > 0);
    assert!(
        DEFAULT_MAX_BLOCK_SIZE <= MAX_REASONABLE_DEFAULT_LIMIT,
        "DEFAULT_MAX_BLOCK_SIZE is unexpectedly huge: {DEFAULT_MAX_BLOCK_SIZE}"
    );
    assert!(
        DEFAULT_MAX_METADATA_SIZE <= MAX_REASONABLE_DEFAULT_LIMIT,
        "DEFAULT_MAX_METADATA_SIZE is unexpectedly huge: {DEFAULT_MAX_METADATA_SIZE}"
    );
    assert!(
        DEFAULT_MAX_EVENTS_SIZE <= MAX_REASONABLE_DEFAULT_LIMIT,
        "DEFAULT_MAX_EVENTS_SIZE is unexpectedly huge: {DEFAULT_MAX_EVENTS_SIZE}"
    );

    let meta_bytes = preprod_metadata_bytes();
    assert!(meta_bytes.len() <= DEFAULT_MAX_METADATA_SIZE);
    let metadata = Metadata::decode(&meta_bytes).unwrap();
    assert_eq!(metadata.spec_version(), Some(2_001_100));

    let metadata_bounded =
        Metadata::decode_with_max_size(&meta_bytes, DEFAULT_MAX_METADATA_SIZE).unwrap();
    assert_eq!(metadata_bounded.spec_version(), Some(2_001_100));

    for height in 3_379_899..=3_379_903 {
        let block_bytes = raw_block(height);
        let events_bytes = raw_events(height);

        assert!(
            block_bytes.len() <= DEFAULT_MAX_BLOCK_SIZE,
            "height {height} raw block exceeds DEFAULT_MAX_BLOCK_SIZE"
        );
        assert!(
            events_bytes.len() <= DEFAULT_MAX_EVENTS_SIZE,
            "height {height} events exceed DEFAULT_MAX_EVENTS_SIZE"
        );

        let raw = Block::decode(&block_bytes).unwrap();
        assert_eq!(raw.header.number, height);
        assert_eq!(raw.hash(), recorded_hash(height));

        let decoded = read_block(&block_bytes, &metadata).unwrap();
        assert_eq!(decoded.header.height, height);
        assert_eq!(decoded.header.hash, recorded_hash(height));

        let via_method = metadata.decode_block(&block_bytes).unwrap();
        assert_eq!(via_method, decoded);

        let via_limits = read_block_with_limits(&block_bytes, &metadata, defaults).unwrap();
        assert_eq!(via_limits, decoded);

        let events = metadata.events(&events_bytes).unwrap();
        assert!(!events.is_empty(), "height {height} has runtime events");
    }
}

#[test]
fn metadata_decode_with_max_size_enforces_exact_boundary_and_rejects_before_decoding() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let meta_bytes = preprod_metadata_bytes();
    let len = meta_bytes.len();

    let exact = Metadata::decode_with_max_size(&meta_bytes, len).unwrap();
    assert_eq!(exact.spec_version(), Some(2_001_100));

    let (res, allocated) =
        measure_allocated(|| Metadata::decode_with_max_size(&meta_bytes, len - 1));
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: len,
            limit: len - 1,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "Metadata::decode_with_max_size allocated {allocated} bytes before rejecting TooLarge"
    );

    // Garbage bytes larger than the limit must fail with TooLarge, not Malformed.
    let garbage = vec![0xffu8; 64];
    let (res, allocated) = measure_allocated(|| Metadata::decode_with_max_size(&garbage, 32));
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: 64,
            limit: 32,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "garbage Metadata::decode_with_max_size allocated {allocated} bytes"
    );

    assert_eq!(
        Metadata::decode_with_max_size(&[0xff], 0).unwrap_err(),
        DecodeError::TooLarge { size: 1, limit: 0 }
    );
}

#[test]
fn block_decode_with_max_size_enforces_exact_boundary_and_rejects_before_decoding() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let block_bytes = raw_block(3_379_902);
    let len = block_bytes.len();

    let exact = Block::decode_with_max_size(&block_bytes, len).unwrap();
    assert_eq!(exact.header.number, 3_379_902);

    let (res, allocated) = measure_allocated(|| Block::decode_with_max_size(&block_bytes, len - 1));
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: len,
            limit: len - 1,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "Block::decode_with_max_size allocated {allocated} bytes before rejecting TooLarge"
    );

    // Garbage bytes larger than the limit must fail with TooLarge, not Malformed.
    let garbage = vec![0xffu8; 64];
    let (res, allocated) = measure_allocated(|| Block::decode_with_max_size(&garbage, 32));
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: 64,
            limit: 32,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "garbage Block::decode_with_max_size allocated {allocated} bytes"
    );

    assert_eq!(
        Block::decode_with_max_size(&[0xff], 0).unwrap_err(),
        DecodeError::TooLarge { size: 1, limit: 0 }
    );
}

#[test]
fn read_block_with_limits_enforces_max_block_size_before_decoding() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let metadata = preprod_metadata();
    let block_bytes = raw_block(3_379_902);
    let len = block_bytes.len();

    // Only `max_block_size` constrains `read_block_with_limits`.
    let mut exact_limits = limits_with_max_block_size(len);
    exact_limits.max_metadata_size = 0;
    exact_limits.max_events_size = 0;
    let decoded = read_block_with_limits(&block_bytes, &metadata, exact_limits).unwrap();
    assert_eq!(decoded.header.height, 3_379_902);

    let tight = limits_with_max_block_size(len - 1);
    let (res, allocated) =
        measure_allocated(|| read_block_with_limits(&block_bytes, &metadata, tight));
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: len,
            limit: len - 1,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "read_block_with_limits allocated {allocated} bytes before rejecting TooLarge"
    );

    // Garbage bytes larger than max_block_size must fail with TooLarge, not Malformed.
    let garbage = vec![0xffu8; 64];
    let (res, allocated) = measure_allocated(|| {
        read_block_with_limits(&garbage, &metadata, limits_with_max_block_size(32))
    });
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: 64,
            limit: 32,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "garbage read_block_with_limits allocated {allocated} bytes"
    );

    // A block with a mismatched runtime version must still fail with TooLarge
    // before decoding or comparing runtime versions.
    let mut wrong_version_block = Block::decode(&block_bytes).unwrap();
    let mut log = vec![0x04, b'M', b'N', b'S', b'V', 4 << 2];
    log.extend_from_slice(&9_999_999u32.to_le_bytes());
    wrong_version_block.header.digest = vec![log];
    let wrong_bytes = wrong_version_block.encode();
    let wrong_len = wrong_bytes.len();

    let (res, allocated) = measure_allocated(|| {
        read_block_with_limits(
            &wrong_bytes,
            &metadata,
            limits_with_max_block_size(wrong_len - 1),
        )
    });
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: wrong_len,
            limit: wrong_len - 1,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "wrong-version oversized read_block_with_limits allocated {allocated} bytes"
    );
}

#[test]
fn events_with_max_size_enforces_exact_boundary_and_rejects_before_decoding() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let metadata = preprod_metadata();
    let events_bytes = raw_events(3_379_902);
    let len = events_bytes.len();

    let exact = metadata.events_with_max_size(&events_bytes, len).unwrap();
    assert_eq!(exact.len(), 7);

    let (res, allocated) =
        measure_allocated(|| metadata.events_with_max_size(&events_bytes, len - 1));
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: len,
            limit: len - 1,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "Metadata::events_with_max_size allocated {allocated} bytes before rejecting TooLarge"
    );

    // Garbage bytes larger than the limit must fail with TooLarge, not Malformed.
    let garbage = vec![0xffu8; 64];
    let (res, allocated) = measure_allocated(|| metadata.events_with_max_size(&garbage, 32));
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge {
            size: 64,
            limit: 32,
        }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "garbage Metadata::events_with_max_size allocated {allocated} bytes"
    );

    assert_eq!(
        metadata.events_with_max_size(&[0xff], 0).unwrap_err(),
        DecodeError::TooLarge { size: 1, limit: 0 }
    );

    // Even when metadata lacks `System.Events`, an oversized input is rejected
    // immediately as `TooLarge`.
    let no_events_meta = Metadata::decode(&build_deep_version_metadata(1, 0)).unwrap();
    let (res, allocated) = measure_allocated(|| no_events_meta.events_with_max_size(&[0u8; 8], 4));
    assert_eq!(
        res.unwrap_err(),
        DecodeError::TooLarge { size: 8, limit: 4 }
    );
    assert!(
        allocated <= TOO_LARGE_ALLOC_CEILING,
        "no-events Metadata::events_with_max_size allocated {allocated} bytes"
    );
}

#[test]
fn default_entry_points_reject_oversized_inputs_without_allocating() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let metadata = preprod_metadata();

    {
        let oversized_meta = vec![0u8; DEFAULT_MAX_METADATA_SIZE + 1];
        let (res, allocated) = measure_allocated(|| Metadata::decode(&oversized_meta));
        assert_eq!(
            res.unwrap_err(),
            DecodeError::TooLarge {
                size: DEFAULT_MAX_METADATA_SIZE + 1,
                limit: DEFAULT_MAX_METADATA_SIZE,
            }
        );
        assert!(
            allocated <= TOO_LARGE_ALLOC_CEILING,
            "Metadata::decode allocated {allocated} bytes on oversized input"
        );
    }

    {
        let oversized_block = vec![0u8; DEFAULT_MAX_BLOCK_SIZE + 1];

        let (res, allocated) = measure_allocated(|| Block::decode(&oversized_block));
        assert_eq!(
            res.unwrap_err(),
            DecodeError::TooLarge {
                size: DEFAULT_MAX_BLOCK_SIZE + 1,
                limit: DEFAULT_MAX_BLOCK_SIZE,
            }
        );
        assert!(
            allocated <= TOO_LARGE_ALLOC_CEILING,
            "Block::decode allocated {allocated} bytes on oversized input"
        );

        let (res, allocated) = measure_allocated(|| read_block(&oversized_block, &metadata));
        assert_eq!(
            res.unwrap_err(),
            DecodeError::TooLarge {
                size: DEFAULT_MAX_BLOCK_SIZE + 1,
                limit: DEFAULT_MAX_BLOCK_SIZE,
            }
        );
        assert!(
            allocated <= TOO_LARGE_ALLOC_CEILING,
            "read_block allocated {allocated} bytes on oversized input"
        );

        let (res, allocated) = measure_allocated(|| metadata.decode_block(&oversized_block));
        assert_eq!(
            res.unwrap_err(),
            DecodeError::TooLarge {
                size: DEFAULT_MAX_BLOCK_SIZE + 1,
                limit: DEFAULT_MAX_BLOCK_SIZE,
            }
        );
        assert!(
            allocated <= TOO_LARGE_ALLOC_CEILING,
            "Metadata::decode_block allocated {allocated} bytes on oversized input"
        );
    }

    {
        let oversized_events = vec![0u8; DEFAULT_MAX_EVENTS_SIZE + 1];
        let (res, allocated) = measure_allocated(|| metadata.events(&oversized_events));
        assert_eq!(
            res.unwrap_err(),
            DecodeError::TooLarge {
                size: DEFAULT_MAX_EVENTS_SIZE + 1,
                limit: DEFAULT_MAX_EVENTS_SIZE,
            }
        );
        assert!(
            allocated <= TOO_LARGE_ALLOC_CEILING,
            "Metadata::events allocated {allocated} bytes on oversized input"
        );
    }
}

#[test]
fn metadata_decode_rejects_trailing_bytes_after_canonical_metadata() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let base = preprod_metadata_bytes();
    assert_eq!(
        Metadata::decode(&base).unwrap().spec_version(),
        Some(2_001_100)
    );

    for suffix in [&[0x00][..], &[0x01], &[0xff], &[0x00, 0x01, 0x02]] {
        let mut with_trailing = base.clone();
        with_trailing.extend_from_slice(suffix);

        let err = Metadata::decode(&with_trailing).unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "expected Malformed for trailing {suffix:?}, got {err:?}"
        );

        let bounded_err =
            Metadata::decode_with_max_size(&with_trailing, with_trailing.len()).unwrap_err();
        assert!(
            matches!(bounded_err, DecodeError::Malformed(_)),
            "expected Malformed from decode_with_max_size for trailing {suffix:?}, got {bounded_err:?}"
        );
    }

    // Size limit is checked before trailing-byte validation.
    let mut one_extra = base.clone();
    one_extra.push(0x00);
    assert_eq!(
        Metadata::decode_with_max_size(&one_extra, base.len()).unwrap_err(),
        DecodeError::TooLarge {
            size: base.len() + 1,
            limit: base.len(),
        }
    );
}

#[test]
fn deeply_nested_system_version_uses_deep_stack_fallback_without_overflow() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // 240 levels of `DeepNest::Deeper` yields depth 242 (> INLINE_MAX_DEPTH = 64,
    // <= bounds::MAX_DEPTH = 256). Without the deep-stack helper in
    // `extract_spec_version`, decoding this on a 2 MiB thread stack overflows
    // inside `scale_value::scale::decode_as_type`.
    let deep_within_limit = build_deep_version_metadata(4242, 240);
    let decoded = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || Metadata::decode(&deep_within_limit))
        .unwrap()
        .join()
        .unwrap()
        .unwrap();
    assert_eq!(decoded.spec_version(), Some(4242));

    // Trailing byte on synthetic V14 metadata is also rejected as Malformed.
    let mut deep_with_trailing = build_deep_version_metadata(4242, 10);
    deep_with_trailing.push(0x00);
    assert!(matches!(
        Metadata::decode(&deep_with_trailing).unwrap_err(),
        DecodeError::Malformed(_)
    ));

    // Nesting beyond `bounds::MAX_DEPTH` (256) is bounded cleanly and leaves
    // `spec_version` as `None` without overflowing the stack.
    let too_deep = build_deep_version_metadata(4242, 300);
    let decoded_too_deep = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || Metadata::decode(&too_deep))
        .unwrap()
        .join()
        .unwrap()
        .unwrap();
    assert_eq!(decoded_too_deep.spec_version(), None);
}

#[test]
fn malformed_and_truncated_metadata_inputs_return_malformed_without_panicking() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let base = preprod_metadata_bytes();

    // Empty and truncated prefixes.
    for cut in [0, 1, 4, 5, 16, base.len() / 2, base.len() - 1] {
        let err = Metadata::decode(&base[..cut]).unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "expected Malformed for metadata truncated at {cut}, got {err:?}"
        );
    }

    // Valid magic prefix (`meta`) followed by V14 tag and forged huge compact
    // type-registry vector length.
    let mut forged_v14 = META_RESERVED.to_le_bytes().to_vec();
    forged_v14.push(14);
    forged_v14.extend_from_slice(&[0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f]);
    assert!(matches!(
        Metadata::decode(&forged_v14).unwrap_err(),
        DecodeError::Malformed(_)
    ));
}
