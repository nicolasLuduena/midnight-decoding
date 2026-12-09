//! Allocation-counting and wall-time hostile-input integration tests.
//!
//! Installs a process-wide [`GlobalAlloc`] wrapper around [`System`] so heap
//! allocations made both on the caller thread and inside `run_contained`'s
//! worker thread (including upstream ledger crates) are measured. Every test
//! and measurement is serialized so setup work or concurrent tests in this
//! binary never pollute each other's counters.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use midnight_decoding::{
    DEFAULT_MAX_TRANSACTION_SIZE, Error, Limits, read_system_transaction,
    read_system_transaction_with_limits, read_transaction, read_transaction_with_limits,
};

use common::{assert_no_tool_name, preprod_ledger_8_transaction, preprod_ledger_9_transaction};

/// Thin [`GlobalAlloc`] wrapper around [`System`] that tracks cumulative
/// allocated bytes and peak live bytes across all threads in this test binary.
struct CountingAllocator;

static TOTAL_ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);
static PEAK_LIVE: AtomicIsize = AtomicIsize::new(0);

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[inline]
fn record_alloc(size: usize) {
    TOTAL_ALLOCATED.fetch_add(size, Ordering::Relaxed);
    let live = LIVE_BYTES.fetch_add(size as isize, Ordering::Relaxed) + size as isize;
    PEAK_LIVE.fetch_max(live, Ordering::Relaxed);
}

#[inline]
fn record_dealloc(size: usize) {
    LIVE_BYTES.fetch_sub(size as isize, Ordering::Relaxed);
}

// SAFETY: Every method delegates directly to `std::alloc::System` with the
// exact arguments received and only updates lock-free atomic counters.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_dealloc(layout.size());
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            let old_size = layout.size();
            if new_size >= old_size {
                let delta = new_size - old_size;
                TOTAL_ALLOCATED.fetch_add(new_size, Ordering::Relaxed);
                let live = LIVE_BYTES.fetch_add(delta as isize, Ordering::Relaxed) + delta as isize;
                PEAK_LIVE.fetch_max(live, Ordering::Relaxed);
            } else {
                let delta = old_size - new_size;
                LIVE_BYTES.fetch_sub(delta as isize, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

/// Serializes whole tests in this binary so fixture construction in one test
/// cannot run concurrently with [`measure_alloc`] in another test.
static TEST_LOCK: Mutex<()> = Mutex::new(());

/// Serializes [`measure_alloc`] calls directly.
static MEASURE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy)]
struct Measurement {
    total_allocated: usize,
    peak_live: usize,
    elapsed: Duration,
}

/// Runs `f` exclusively under [`MEASURE_LOCK`] and returns its result along
/// with cumulative heap bytes allocated, peak live heap bytes above baseline,
/// and elapsed wall-clock time.
fn measure_alloc<T>(f: impl FnOnce() -> T) -> (T, Measurement) {
    let _guard = MEASURE_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let start_total = TOTAL_ALLOCATED.load(Ordering::SeqCst);
    let baseline_live = LIVE_BYTES.load(Ordering::SeqCst);
    PEAK_LIVE.store(baseline_live, Ordering::SeqCst);

    let start_time = Instant::now();
    let result = f();
    let elapsed = start_time.elapsed();

    let end_total = TOTAL_ALLOCATED.load(Ordering::SeqCst);
    let peak_live = PEAK_LIVE.load(Ordering::SeqCst);

    let measurement = Measurement {
        total_allocated: end_total.saturating_sub(start_total),
        peak_live: peak_live.saturating_sub(baseline_live).max(0) as usize,
        elapsed,
    };

    (result, measurement)
}

#[cfg(feature = "ledger-8")]
const LEDGER_8_TX_TAG: &str = "midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):";
#[cfg(feature = "ledger-9")]
const LEDGER_9_TX_TAG: &str =
    "midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):";
#[cfg(feature = "ledger-8")]
const LEDGER_8_SYS_TAG: &str = "midnight:system-transaction[v6]:";
#[cfg(feature = "ledger-9")]
const LEDGER_9_SYS_TAG: &str = "midnight:system-transaction[v9]:";

#[test]
fn counting_allocator_captures_caller_and_worker_thread_allocations() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let (_, m) = measure_alloc(|| {
        let mut buf = Vec::<u8>::with_capacity(128 << 10);
        buf.resize(128 << 10, 0x5a);
        std::hint::black_box(&buf);

        let worker = std::thread::spawn(|| {
            let mut wbuf = Vec::<u8>::with_capacity(64 << 10);
            wbuf.resize(64 << 10, 0xa5);
            std::hint::black_box(&wbuf);
            wbuf.len()
        });
        assert_eq!(worker.join().unwrap(), 64 << 10);
        drop(buf);
    });

    assert!(
        m.total_allocated >= (192 << 10),
        "expected >= 192 KiB allocated, got {m:?}"
    );
    assert!(
        m.peak_live >= (128 << 10),
        "expected >= 128 KiB peak live, got {m:?}"
    );
}

#[test]
fn oversized_payload_rejected_as_too_large_with_tiny_allocation_and_time() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let mut v8_oversized = preprod_ledger_8_transaction();
    v8_oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);

    let mut v9_oversized = preprod_ledger_9_transaction();
    v9_oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);

    let mut sys_oversized = b"midnight:system-transaction[v9]:".to_vec();
    sys_oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);

    let mut tight_limits = Limits::default();
    tight_limits.max_transaction_size = 128;

    struct TooLargeCase {
        label: &'static str,
        result: Result<(), Error>,
        measurement: Measurement,
        expected_size: usize,
        expected_limit: usize,
    }

    let cases = [
        {
            let (result, measurement) =
                measure_alloc(|| read_transaction(&v8_oversized).map(|_| ()));
            TooLargeCase {
                label: "read_transaction(v8 default cap)",
                result,
                measurement,
                expected_size: v8_oversized.len(),
                expected_limit: DEFAULT_MAX_TRANSACTION_SIZE,
            }
        },
        {
            let (result, measurement) =
                measure_alloc(|| read_transaction(&v9_oversized).map(|_| ()));
            TooLargeCase {
                label: "read_transaction(v9 default cap)",
                result,
                measurement,
                expected_size: v9_oversized.len(),
                expected_limit: DEFAULT_MAX_TRANSACTION_SIZE,
            }
        },
        {
            let (result, measurement) =
                measure_alloc(|| read_system_transaction(&sys_oversized).map(|_| ()));
            TooLargeCase {
                label: "read_system_transaction(default cap)",
                result,
                measurement,
                expected_size: sys_oversized.len(),
                expected_limit: DEFAULT_MAX_TRANSACTION_SIZE,
            }
        },
        {
            let (result, measurement) = measure_alloc(|| {
                read_system_transaction_with_limits(&sys_oversized, tight_limits).map(|_| ())
            });
            TooLargeCase {
                label: "read_system_transaction_with_limits(128B)",
                result,
                measurement,
                expected_size: sys_oversized.len(),
                expected_limit: 128,
            }
        },
    ];

    for TooLargeCase {
        label,
        result: res,
        measurement: m,
        expected_size,
        expected_limit,
    } in cases
    {
        eprintln!(
            "[hostile_bounds] {label}: total={}B peak={}B elapsed={:?}",
            m.total_allocated, m.peak_live, m.elapsed
        );
        let err = res.unwrap_err();
        assert_eq!(
            err,
            Error::TooLarge {
                size: expected_size,
                limit: expected_limit,
            },
            "{label}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
        assert!(
            m.total_allocated < 64 << 10,
            "{label}: expected < 64 KiB allocated, got {m:?}"
        );
        assert!(
            m.peak_live < 64 << 10,
            "{label}: expected < 64 KiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_millis(50),
            "{label}: expected < 50ms, got {m:?}"
        );
    }

    let small_valid = preprod_ledger_9_transaction();
    let (res, m) = measure_alloc(|| read_transaction_with_limits(&small_valid, tight_limits));
    eprintln!(
        "[hostile_bounds] read_transaction_with_limits(128B): total={}B peak={}B elapsed={:?}",
        m.total_allocated, m.peak_live, m.elapsed
    );
    let err = res.unwrap_err();
    assert_eq!(
        err,
        Error::TooLarge {
            size: small_valid.len(),
            limit: 128,
        }
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
    assert!(m.total_allocated < 64 << 10, "{m:?}");
    assert!(m.peak_live < 64 << 10, "{m:?}");
    assert!(m.elapsed < Duration::from_millis(50), "{m:?}");
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
const SYSTEM_LIST_VARIANTS: &[(&str, &[u8])] = &[
    ("DistributeNight", &[1u8, 0u8]),
    ("PayFromTreasuryShielded", &[3u8]),
    ("PayFromTreasuryUnshielded", &[4u8]),
    ("CNightGeneratesDustUpdate", &[6u8]),
];

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn forged_system_list_payload(sys_tag: &str, header: &[u8], forged_len: u32) -> Vec<u8> {
    use midnight_decoding::typed::midnight_serialize::Serializable;

    let mut out = sys_tag.as_bytes().to_vec();
    out.extend_from_slice(header);
    Serializable::serialize(&forged_len, &mut out).unwrap();
    out
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn check_forged_system_list_length_prefix(label_prefix: &str, sys_tag: &str) {
    use midnight_decoding::DEFAULT_MAX_ITEMS;

    // Every list-bearing SystemTransaction variant header followed immediately
    // by a forged `0xFFFF_FFFF` element count and zero element bytes.
    for &(variant, header) in SYSTEM_LIST_VARIANTS {
        let forged = forged_system_list_payload(sys_tag, header, u32::MAX);

        let (res, m) = measure_alloc(|| read_system_transaction(&forged));
        eprintln!(
            "[hostile_bounds] {label_prefix} system {variant} (0xFFFFFFFF len): total={}B peak={}B elapsed={:?}",
            m.total_allocated, m.peak_live, m.elapsed
        );

        let err = res.unwrap_err();
        assert!(
            matches!(
                &err,
                Error::LimitExceeded(reason)
                    if reason.contains(&u32::MAX.to_string())
                        && reason.contains(&DEFAULT_MAX_ITEMS.to_string())
            ),
            "{label_prefix} {variant}: {err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);

        // Must be rejected well before upstream `Vec::deserialize` reserves 32 MiB.
        assert!(
            m.total_allocated <= 64 << 10,
            "{label_prefix} {variant}: expected <= 64 KiB allocated, got {m:?}"
        );
        assert!(
            m.peak_live <= 64 << 10,
            "{label_prefix} {variant}: expected <= 64 KiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_millis(100),
            "{label_prefix} {variant}: expected < 100ms, got {m:?}"
        );
    }
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn check_typed_forged_system_list_length_prefix(
    label_prefix: &str,
    sys_tag: &str,
    typed_decode: fn(&[u8]) -> Result<(), Error>,
    typed_decode_with_max_size: fn(&[u8], usize) -> Result<(), Error>,
    typed_decode_with_limits: fn(&[u8], Limits) -> Result<(), Error>,
) {
    use midnight_decoding::DEFAULT_MAX_ITEMS;

    let mut tight_limits = Limits::default();
    tight_limits.max_items = 10;

    for &(variant, header) in SYSTEM_LIST_VARIANTS {
        let forged_max = forged_system_list_payload(sys_tag, header, u32::MAX);

        let calls: [(&str, Result<(), Error>, Measurement); 3] = [
            {
                let (res, m) = measure_alloc(|| typed_decode(&forged_max));
                ("decode_system_transaction (0xFFFFFFFF len)", res, m)
            },
            {
                let (res, m) = measure_alloc(|| {
                    typed_decode_with_max_size(&forged_max, DEFAULT_MAX_TRANSACTION_SIZE)
                });
                (
                    "decode_system_transaction_with_max_size (0xFFFFFFFF len)",
                    res,
                    m,
                )
            },
            {
                let (res, m) =
                    measure_alloc(|| typed_decode_with_limits(&forged_max, Limits::default()));
                (
                    "decode_system_transaction_with_limits (0xFFFFFFFF len)",
                    res,
                    m,
                )
            },
        ];

        for (op_label, res, m) in calls {
            eprintln!(
                "[hostile_bounds] {label_prefix} typed {variant} {op_label}: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(&err, Error::LimitExceeded(_)),
                "{label_prefix} typed {variant} {op_label}: expected Error::LimitExceeded, got {err:?}"
            );
            assert!(!err.is_retryable());
            assert_no_tool_name(&err);

            // Must be rejected well before upstream `Vec::deserialize` reserves 32 MiB.
            assert!(
                m.total_allocated <= 64 << 10,
                "{label_prefix} typed {variant} {op_label}: expected <= 64 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 64 << 10,
                "{label_prefix} typed {variant} {op_label}: expected <= 64 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(100),
                "{label_prefix} typed {variant} {op_label}: expected < 100ms, got {m:?}"
            );
        }

        // Caller-supplied `max_items` below `DEFAULT_MAX_ITEMS` must also be
        // enforced pre-decode rather than after upstream allocation.
        let forged_at_default =
            forged_system_list_payload(sys_tag, header, DEFAULT_MAX_ITEMS as u32);
        let (res, m) = measure_alloc(|| typed_decode_with_limits(&forged_at_default, tight_limits));
        eprintln!(
            "[hostile_bounds] {label_prefix} typed {variant} decode_system_transaction_with_limits (DEFAULT_MAX_ITEMS vs 10): total={}B peak={}B elapsed={:?}",
            m.total_allocated, m.peak_live, m.elapsed
        );
        let err = res.unwrap_err();
        assert!(
            matches!(&err, Error::LimitExceeded(_)),
            "{label_prefix} typed {variant} tight max_items: expected Error::LimitExceeded, got {err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
        assert!(
            m.total_allocated <= 64 << 10,
            "{label_prefix} typed {variant} tight max_items: expected <= 64 KiB allocated, got {m:?}"
        );
        assert!(
            m.peak_live <= 64 << 10,
            "{label_prefix} typed {variant} tight max_items: expected <= 64 KiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_millis(100),
            "{label_prefix} typed {variant} tight max_items: expected < 100ms, got {m:?}"
        );
    }
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn check_forged_user_tx_node_and_child_ref_bounds(
    label_prefix: &str,
    tx_tag: &str,
    typed_decode: fn(&[u8]) -> Result<(), Error>,
) {
    use midnight_decoding::typed::midnight_serialize::Serializable;
    use midnight_decoding::typed::midnight_storage_core::arena::{TopoSortedNode, TopoSortedNodes};
    use midnight_decoding::{DEFAULT_MAX_CHILD_REFS, DEFAULT_MAX_NODES};

    let mut max_u32 = Vec::new();
    Serializable::serialize(&u32::MAX, &mut max_u32).unwrap();

    // Case 1: Forged huge TopoSortedNodes node count (`u32::MAX`) with no nodes.
    let mut forged_nodes = tx_tag.as_bytes().to_vec();
    forged_nodes.extend_from_slice(&max_u32);

    // Case 2: Forged huge child-reference count (`u32::MAX`) on node 0.
    let mut forged_child_refs = tx_tag.as_bytes().to_vec();
    1u32.serialize(&mut forged_child_refs).unwrap();
    forged_child_refs.extend_from_slice(&max_u32);

    // Case 3: Concrete serialized 2-node fan-out exceeding `DEFAULT_MAX_CHILD_REFS`.
    let over_refs = DEFAULT_MAX_CHILD_REFS + 1;
    let fan_out = {
        let graph = TopoSortedNodes {
            nodes: vec![
                TopoSortedNode {
                    child_indices: vec![],
                    data: vec![0],
                },
                TopoSortedNode {
                    child_indices: vec![0; over_refs],
                    data: vec![],
                },
            ],
        };
        let mut out = tx_tag.as_bytes().to_vec();
        graph.serialize(&mut out).unwrap();
        out
    };
    assert!(fan_out.len() <= DEFAULT_MAX_TRANSACTION_SIZE);

    let cases: [(&str, &[u8], usize); 3] = [
        (
            "forged node_count=u32::MAX",
            &forged_nodes,
            DEFAULT_MAX_NODES,
        ),
        (
            "forged child_refs=u32::MAX",
            &forged_child_refs,
            DEFAULT_MAX_CHILD_REFS,
        ),
        (
            "fan-out child_refs=DEFAULT+1",
            &fan_out,
            DEFAULT_MAX_CHILD_REFS,
        ),
    ];

    for (name, input, expected_limit) in cases {
        let (read_res, read_m) = measure_alloc(|| read_transaction(input));
        eprintln!(
            "[hostile_bounds] {label_prefix} read {name}: total={}B peak={}B elapsed={:?}",
            read_m.total_allocated, read_m.peak_live, read_m.elapsed
        );
        let read_err = read_res.unwrap_err();
        assert!(
            matches!(
                &read_err,
                Error::LimitExceeded(reason) if reason.contains(&expected_limit.to_string())
            ),
            "{label_prefix} read {name}: {read_err:?}"
        );
        assert!(!read_err.is_retryable());
        assert_no_tool_name(&read_err);
        assert!(
            read_m.total_allocated <= 64 << 10,
            "{label_prefix} read {name}: expected <= 64 KiB allocated, got {read_m:?}"
        );
        assert!(
            read_m.peak_live <= 64 << 10,
            "{label_prefix} read {name}: expected <= 64 KiB peak live, got {read_m:?}"
        );
        assert!(
            read_m.elapsed < Duration::from_millis(100),
            "{label_prefix} read {name}: expected < 100ms, got {read_m:?}"
        );

        let (typed_res, typed_m) = measure_alloc(|| typed_decode(input));
        eprintln!(
            "[hostile_bounds] {label_prefix} typed {name}: total={}B peak={}B elapsed={:?}",
            typed_m.total_allocated, typed_m.peak_live, typed_m.elapsed
        );
        let typed_err = typed_res.unwrap_err();
        assert_eq!(typed_err, read_err, "{label_prefix} typed {name}");
        assert!(
            typed_m.total_allocated <= 64 << 10,
            "{label_prefix} typed {name}: expected <= 64 KiB allocated, got {typed_m:?}"
        );
        assert!(
            typed_m.peak_live <= 64 << 10,
            "{label_prefix} typed {name}: expected <= 64 KiB peak live, got {typed_m:?}"
        );
        assert!(
            typed_m.elapsed < Duration::from_millis(100),
            "{label_prefix} typed {name}: expected < 100ms, got {typed_m:?}"
        );
    }
}

#[cfg(feature = "ledger-8")]
mod v8 {
    use super::*;
    use midnight_decoding::typed::midnight_base_crypto::fab::AlignedValue;
    use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    use midnight_decoding::typed::midnight_serialize::{tagged_deserialize, tagged_serialize};
    use midnight_decoding::typed::v8::{
        self,
        midnight_ledger::structure::{
            ContractAction as LedgerAction, ContractDeploy, ProofMarker,
            Transaction as LedgerTransaction,
        },
        midnight_onchain_runtime::{
            ops::Op,
            result_mode::ResultModeVerify,
            state::{AlignedValueChecked, ChargedState, ContractState, StateValue},
            transcript::Transcript,
        },
        midnight_storage::{
            DefaultDB,
            arena::Sp,
            storage::{Array, HashMap},
        },
    };

    const SEGMENT: u16 = 38404;

    #[test]
    fn system_tx_forged_huge_list_length_is_rejected_before_allocating() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        check_forged_system_list_length_prefix("v8", LEDGER_8_SYS_TAG);
    }

    #[test]
    fn typed_system_tx_forged_huge_list_length_is_rejected_before_allocating() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        check_typed_forged_system_list_length_prefix(
            "v8",
            LEDGER_8_SYS_TAG,
            |b| v8::decode_system_transaction(b).map(|_| ()),
            |b, max| v8::decode_system_transaction_with_max_size(b, max).map(|_| ()),
            |b, limits| v8::decode_system_transaction_with_limits(b, limits).map(|_| ()),
        );
    }

    #[test]
    fn user_tx_forged_node_and_child_ref_counts_rejected_before_decoding() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        check_forged_user_tx_node_and_child_ref_bounds("v8", LEDGER_8_TX_TAG, |b| {
            v8::decode_transaction(b).map(|_| ())
        });
    }

    #[test]
    fn dag_sharing_deployments_against_tight_max_hashed_bytes_are_bounded() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // 64 deployments sharing one 240 KiB ContractState (~15 MiB total if
        // hashed naively, < 300 KiB on the wire via DAG sharing).
        let base_bytes = preprod_ledger_8_transaction();
        let mut standard =
            match tagged_deserialize::<v8::Transaction>(&mut &base_bytes[..]).unwrap() {
                LedgerTransaction::Standard(s) => s,
                other => panic!("expected standard transaction, got {other:?}"),
            };

        let map = (1u8..=8).fold(HashMap::new(), |map, cell| {
            let value = StateValue::Cell(Sp::new(AlignedValue::from(vec![cell; 30_000])));
            map.insert(AlignedValue::from(vec![cell]), value)
        });
        let state = ContractState {
            data: ChargedState::new(StateValue::Map(map)),
            ..ContractState::default()
        };
        let deployments: Vec<_> = (0u8..64)
            .map(|nonce| {
                LedgerAction::<ProofMarker, DefaultDB>::Deploy(Sp::new(ContractDeploy {
                    initial_state: state.clone(),
                    nonce: HashOutput([nonce; 32]),
                }))
            })
            .collect();

        let mut intent = (*standard.intents.get(&SEGMENT).unwrap()).clone();
        intent.actions = Array::from(deployments);
        standard.intents = standard.intents.insert(SEGMENT, intent);

        let mut tx_bytes = Vec::new();
        tagged_serialize(&LedgerTransaction::Standard(standard), &mut tx_bytes).unwrap();
        assert!(
            tx_bytes.len() < 512 << 10,
            "expected shared DAG tx < 512 KiB, got {} bytes",
            tx_bytes.len()
        );

        let mut tight = Limits::default();
        tight.max_hashed_bytes = 128 << 10;

        let (res, m) = measure_alloc(|| read_transaction_with_limits(&tx_bytes, tight));
        eprintln!(
            "[hostile_bounds] v8 DAG-sharing deployments (wire={}B, limit=128KiB): total={}B peak={}B elapsed={:?}",
            tx_bytes.len(),
            m.total_allocated,
            m.peak_live,
            m.elapsed
        );

        let err = res.unwrap_err();
        assert!(
            matches!(
                &err,
                Error::LimitExceeded(reason) if reason.contains("131072 bytes to hash")
            ),
            "{err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
        assert!(
            m.total_allocated <= 16 << 20,
            "expected <= 16 MiB total allocated, got {m:?}"
        );
        assert!(
            m.peak_live <= 4 << 20,
            "expected <= 4 MiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_secs(2),
            "expected < 2s wall time, got {m:?}"
        );
    }

    #[test]
    fn dag_sharing_intents_against_tight_max_intent_hash_bytes_are_bounded() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // 32 intents sharing one ~300 KiB transcript (~9.6 MiB total if hashed
        // naively, < 350 KiB on the wire via DAG sharing).
        let base_bytes = preprod_ledger_8_transaction();
        let mut standard =
            match tagged_deserialize::<v8::Transaction>(&mut &base_bytes[..]).unwrap() {
                LedgerTransaction::Standard(s) => s,
                other => panic!("expected standard transaction, got {other:?}"),
            };

        let mut intent = (*standard.intents.get(&SEGMENT).unwrap()).clone();
        let mut call = match intent.actions.iter_deref().next().unwrap().clone() {
            LedgerAction::Call(call) => (*call).clone(),
            other => panic!("expected a call, got {other:?}"),
        };
        let template = (*call.guaranteed_transcript.clone().unwrap()).clone();
        let program: Vec<Op<ResultModeVerify, DefaultDB>> = (1u8..=10)
            .map(|byte| Op::Push {
                storage: false,
                value: StateValue::Cell(Sp::new(
                    AlignedValueChecked::try_from(AlignedValue::from(vec![byte; 30_000])).unwrap(),
                )),
            })
            .collect();
        call.guaranteed_transcript = Some(Sp::new(Transcript {
            program: program.into(),
            ..template
        }));
        call.fallible_transcript = None;
        intent.actions = Array::from(vec![LedgerAction::Call(Sp::new(call))]);

        standard.intents = standard.intents.remove(&SEGMENT);
        for seg in 100u16..132 {
            standard.intents = standard.intents.insert(seg, intent.clone());
        }

        let mut tx_bytes = Vec::new();
        tagged_serialize(&LedgerTransaction::Standard(standard), &mut tx_bytes).unwrap();
        assert!(
            tx_bytes.len() < 512 << 10,
            "expected shared DAG tx < 512 KiB, got {} bytes",
            tx_bytes.len()
        );

        let mut tight = Limits::default();
        tight.max_intent_hash_bytes = 128 << 10;

        let (res, m) = measure_alloc(|| read_transaction_with_limits(&tx_bytes, tight));
        eprintln!(
            "[hostile_bounds] v8 DAG-sharing intents (wire={}B, limit=128KiB): total={}B peak={}B elapsed={:?}",
            tx_bytes.len(),
            m.total_allocated,
            m.peak_live,
            m.elapsed
        );

        let err = res.unwrap_err();
        assert!(
            matches!(
                &err,
                Error::LimitExceeded(reason) if reason.contains("131072 bytes to hash")
            ),
            "{err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
        assert!(
            m.total_allocated <= 16 << 20,
            "expected <= 16 MiB total allocated, got {m:?}"
        );
        assert!(
            m.peak_live <= 4 << 20,
            "expected <= 4 MiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_secs(2),
            "expected < 2s wall time, got {m:?}"
        );
    }

    #[test]
    fn dag_sharing_written_out_nodes_rejected_before_upstream_decode() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // 4,096 shared copies of one action in each of 256 intents (> 1 Mi
        // written-out nodes in < 64 KiB on the wire): rejected by Ledger 8's
        // pre-decode `max_written_out_nodes` guard before upstream decode.
        let base_bytes = preprod_ledger_8_transaction();
        let mut standard =
            match tagged_deserialize::<v8::Transaction>(&mut &base_bytes[..]).unwrap() {
                LedgerTransaction::Standard(s) => s,
                other => panic!("expected standard transaction, got {other:?}"),
            };

        let mut intent = (*standard.intents.get(&SEGMENT).unwrap()).clone();
        let action = intent.actions.iter_deref().next().unwrap().clone();
        let repeated = (0..4096).fold(Array::new(), |arr, _| arr.push(action.clone()));
        intent.actions = repeated;

        standard.intents = standard.intents.remove(&SEGMENT);
        for seg in 100u16..356 {
            standard.intents = standard.intents.insert(seg, intent.clone());
        }

        let mut tx_bytes = Vec::new();
        tagged_serialize(&LedgerTransaction::Standard(standard), &mut tx_bytes).unwrap();
        assert!(
            tx_bytes.len() < 64 << 10,
            "expected shared DAG tx < 64 KiB, got {} bytes",
            tx_bytes.len()
        );

        let (res, m) = measure_alloc(|| read_transaction(&tx_bytes));
        eprintln!(
            "[hostile_bounds] v8 DAG-sharing written-out nodes (wire={}B): total={}B peak={}B elapsed={:?}",
            tx_bytes.len(),
            m.total_allocated,
            m.peak_live,
            m.elapsed
        );

        let err = res.unwrap_err();
        assert!(
            matches!(
                &err,
                Error::LimitExceeded(reason) if reason.contains("written out in full")
            ),
            "{err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
        assert!(
            m.total_allocated <= 256 << 10,
            "expected <= 256 KiB allocated, got {m:?}"
        );
        assert!(
            m.peak_live <= 256 << 10,
            "expected <= 256 KiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_millis(100),
            "expected < 100ms, got {m:?}"
        );
    }
}

#[cfg(feature = "ledger-9")]
mod v9 {
    use super::*;
    use midnight_decoding::typed::midnight_base_crypto::fab::AlignedValue;
    use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    use midnight_decoding::typed::midnight_serialize::{tagged_deserialize, tagged_serialize};
    use midnight_decoding::typed::v9::{
        self,
        midnight_ledger::structure::{
            ContractAction as LedgerAction, ContractDeploy, ProofMarker,
            Transaction as LedgerTransaction,
        },
        midnight_onchain_runtime::{
            ops::Op,
            result_mode::ResultModeVerify,
            state::{AlignedValueChecked, ChargedState, ContractState, StateValue},
            transcript::Transcript,
        },
        midnight_storage::{
            DefaultDB,
            arena::Sp,
            storage::{Array, HashMap},
        },
    };

    const SEGMENT: u16 = 59864;

    #[test]
    fn system_tx_forged_huge_list_length_is_rejected_before_allocating() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        check_forged_system_list_length_prefix("v9", LEDGER_9_SYS_TAG);
    }

    #[test]
    fn typed_system_tx_forged_huge_list_length_is_rejected_before_allocating() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        check_typed_forged_system_list_length_prefix(
            "v9",
            LEDGER_9_SYS_TAG,
            |b| v9::decode_system_transaction(b).map(|_| ()),
            |b, max| v9::decode_system_transaction_with_max_size(b, max).map(|_| ()),
            |b, limits| v9::decode_system_transaction_with_limits(b, limits).map(|_| ()),
        );
    }

    #[test]
    fn user_tx_forged_node_and_child_ref_counts_rejected_before_decoding() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        check_forged_user_tx_node_and_child_ref_bounds("v9", LEDGER_9_TX_TAG, |b| {
            v9::decode_transaction(b).map(|_| ())
        });
    }

    #[test]
    fn dag_sharing_deployments_against_tight_max_hashed_bytes_are_bounded() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // 64 deployments sharing one 240 KiB ContractState (~15 MiB total if
        // hashed naively, < 300 KiB on the wire via DAG sharing).
        let base_bytes = preprod_ledger_9_transaction();
        let mut standard =
            match tagged_deserialize::<v9::Transaction>(&mut &base_bytes[..]).unwrap() {
                LedgerTransaction::Standard(s) => s,
                other => panic!("expected standard transaction, got {other:?}"),
            };

        let map = (1u8..=8).fold(HashMap::new(), |map, cell| {
            let value = StateValue::Cell(Sp::new(AlignedValue::from(vec![cell; 30_000])));
            map.insert(AlignedValue::from(vec![cell]), value)
        });
        let state = ContractState {
            data: ChargedState::new(StateValue::Map(map)),
            ..ContractState::default()
        };
        let deployments: Vec<_> = (0u8..64)
            .map(|nonce| {
                LedgerAction::<ProofMarker, DefaultDB>::Deploy(Sp::new(ContractDeploy {
                    initial_state: state.clone(),
                    nonce: HashOutput([nonce; 32]),
                }))
            })
            .collect();

        let mut intent = (*standard.intents.get(&SEGMENT).unwrap()).clone();
        intent.actions = Array::from(deployments);
        standard.intents = standard.intents.insert(SEGMENT, intent);

        let mut tx_bytes = Vec::new();
        tagged_serialize(&LedgerTransaction::Standard(standard), &mut tx_bytes).unwrap();
        assert!(
            tx_bytes.len() < 512 << 10,
            "expected shared DAG tx < 512 KiB, got {} bytes",
            tx_bytes.len()
        );

        let mut tight = Limits::default();
        tight.max_hashed_bytes = 128 << 10;

        let (res, m) = measure_alloc(|| read_transaction_with_limits(&tx_bytes, tight));
        eprintln!(
            "[hostile_bounds] v9 DAG-sharing deployments (wire={}B, limit=128KiB): total={}B peak={}B elapsed={:?}",
            tx_bytes.len(),
            m.total_allocated,
            m.peak_live,
            m.elapsed
        );

        let err = res.unwrap_err();
        assert!(
            matches!(
                &err,
                Error::LimitExceeded(reason) if reason.contains("131072 bytes to hash")
            ),
            "{err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
        assert!(
            m.total_allocated <= 16 << 20,
            "expected <= 16 MiB total allocated, got {m:?}"
        );
        assert!(
            m.peak_live <= 4 << 20,
            "expected <= 4 MiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_secs(2),
            "expected < 2s wall time, got {m:?}"
        );
    }

    #[test]
    fn dag_sharing_intents_against_tight_max_intent_hash_bytes_are_bounded() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // 32 intents sharing one ~300 KiB transcript (~9.6 MiB total if hashed
        // naively, < 350 KiB on the wire via DAG sharing).
        let base_bytes = preprod_ledger_9_transaction();
        let mut standard =
            match tagged_deserialize::<v9::Transaction>(&mut &base_bytes[..]).unwrap() {
                LedgerTransaction::Standard(s) => s,
                other => panic!("expected standard transaction, got {other:?}"),
            };

        let mut intent = (*standard.intents.get(&SEGMENT).unwrap()).clone();
        let mut call = match intent.actions.iter_deref().next().unwrap().clone() {
            LedgerAction::Call(call) => (*call).clone(),
            other => panic!("expected a call, got {other:?}"),
        };
        let template = (*call.guaranteed_transcript.clone().unwrap()).clone();
        let program: Vec<Op<ResultModeVerify, DefaultDB>> = (1u8..=10)
            .map(|byte| Op::Push {
                storage: false,
                value: StateValue::Cell(Sp::new(
                    AlignedValueChecked::try_from(AlignedValue::from(vec![byte; 30_000])).unwrap(),
                )),
            })
            .collect();
        call.guaranteed_transcript = Some(Sp::new(Transcript {
            program: program.into(),
            ..template
        }));
        call.fallible_transcript = None;
        intent.actions = Array::from(vec![LedgerAction::Call(Sp::new(call))]);

        standard.intents = standard.intents.remove(&SEGMENT);
        for seg in 100u16..132 {
            standard.intents = standard.intents.insert(seg, intent.clone());
        }

        let mut tx_bytes = Vec::new();
        tagged_serialize(&LedgerTransaction::Standard(standard), &mut tx_bytes).unwrap();
        assert!(
            tx_bytes.len() < 512 << 10,
            "expected shared DAG tx < 512 KiB, got {} bytes",
            tx_bytes.len()
        );

        let mut tight = Limits::default();
        tight.max_intent_hash_bytes = 128 << 10;

        let (res, m) = measure_alloc(|| read_transaction_with_limits(&tx_bytes, tight));
        eprintln!(
            "[hostile_bounds] v9 DAG-sharing intents (wire={}B, limit=128KiB): total={}B peak={}B elapsed={:?}",
            tx_bytes.len(),
            m.total_allocated,
            m.peak_live,
            m.elapsed
        );

        let err = res.unwrap_err();
        assert!(
            matches!(
                &err,
                Error::LimitExceeded(reason) if reason.contains("131072 bytes to hash")
            ),
            "{err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
        assert!(
            m.total_allocated <= 16 << 20,
            "expected <= 16 MiB total allocated, got {m:?}"
        );
        assert!(
            m.peak_live <= 4 << 20,
            "expected <= 4 MiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_secs(2),
            "expected < 2s wall time, got {m:?}"
        );
    }
}

#[cfg(feature = "block")]
mod block {
    use super::*;
    use frame_metadata::v14::{
        ExtrinsicMetadata, PalletConstantMetadata, PalletMetadata, PalletStorageMetadata,
        RuntimeMetadataV14, StorageEntryMetadata, StorageEntryModifier, StorageEntryType,
    };
    use frame_metadata::{META_RESERVED, RuntimeMetadata, RuntimeMetadataPrefixed};
    use midnight_decoding::block::{
        Block, BlockLimits, DEFAULT_MAX_BLOCK_SIZE, DEFAULT_MAX_EVENTS_SIZE,
        DEFAULT_MAX_METADATA_SIZE, DecodeError, Metadata, read_block, read_block_with_limits,
    };
    use parity_scale_codec::{Compact, Decode, Encode};
    use scale_info::build::Fields;
    use scale_info::form::PortableForm;
    use scale_info::interner::UntrackedSymbol;
    use scale_info::{
        Path, PortableRegistry, PortableRegistryBuilder, Type, TypeDefPrimitive, TypeDefSequence,
        TypeDefTuple, TypeInfo, TypeParameter, meta_type,
    };
    use serde_json::Value as Json;
    use std::any::TypeId;

    const TWO_MIB_STACK: usize = 2 * 1024 * 1024;

    fn assert_block_error_no_tool_name(err: &DecodeError) {
        let msg = err.to_string().to_lowercase();
        assert!(!msg.contains("oura"), "error message named Oura: {err}");
    }

    fn preprod_metadata_bytes() -> Vec<u8> {
        common::unhex(include_str!("fixtures/preprod_metadata.hex"))
    }

    fn preprod_metadata() -> Metadata {
        Metadata::decode(&preprod_metadata_bytes()).unwrap()
    }

    fn preprod_block_fixture(height: u64) -> Json {
        let fixtures: Vec<Json> =
            serde_json::from_str(include_str!("fixtures/preprod_blocks.json")).unwrap();
        fixtures
            .into_iter()
            .find(|entry| entry["height"] == height)
            .unwrap_or_else(|| panic!("missing fixture for height {height}"))
    }

    fn preprod_raw_block(height: u64) -> Vec<u8> {
        common::unhex(preprod_block_fixture(height)["raw"].as_str().unwrap())
    }

    fn preprod_raw_events(height: u64) -> Vec<u8> {
        common::unhex(preprod_block_fixture(height)["events"].as_str().unwrap())
    }

    fn run_on_2mib_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .name("hostile-2mib".into())
            .stack_size(TWO_MIB_STACK)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap()
    }

    #[allow(clippy::field_reassign_with_default)]
    fn block_limits_with_max_block_size(max_block_size: usize) -> BlockLimits {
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

    #[derive(TypeInfo, Encode)]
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

    #[derive(TypeInfo, Encode)]
    #[allow(dead_code)]
    enum SyntheticPhase {
        ApplyExtrinsic(u32),
        Finalization,
        Initialization,
    }

    #[derive(TypeInfo, Encode)]
    #[allow(dead_code)]
    enum DeepPalletEvent {
        Nested(DeepNest),
        Bytes(Vec<u8>),
        Units(Vec<()>),
    }

    #[derive(TypeInfo)]
    #[allow(dead_code)]
    enum DeepRuntimeEvent {
        Nesting(DeepPalletEvent),
    }

    #[derive(TypeInfo)]
    #[allow(dead_code)]
    struct DeepEventRecord {
        phase: SyntheticPhase,
        event: DeepRuntimeEvent,
        topics: Vec<[u8; 32]>,
    }

    #[derive(TypeInfo, Encode)]
    #[allow(dead_code)]
    enum DeepPalletCall {
        Nested(DeepNest),
        Bytes(Vec<u8>),
        Units(Vec<()>),
    }

    #[derive(TypeInfo)]
    #[allow(dead_code)]
    enum DeepRuntimeCall {
        Nesting(DeepPalletCall),
    }

    /// Builds a valid V14 `RuntimeMetadataPrefixed` whose `System.Version`
    /// constant nests `DeepNest::Deeper` `levels` times before `DeepNest::Leaf`.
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

    /// Builds a synthetic V14 `Metadata` supporting deeply nested events,
    /// forged `Vec<u8>`/`Vec<()>` event payloads, and deeply nested / forged
    /// call arguments.
    fn build_synthetic_deep_metadata() -> Metadata {
        let system_pallet = PalletMetadata {
            name: "System",
            storage: Some(PalletStorageMetadata {
                prefix: "System",
                entries: vec![StorageEntryMetadata {
                    name: "Events",
                    modifier: StorageEntryModifier::Default,
                    ty: StorageEntryType::Plain(meta_type::<Vec<DeepEventRecord>>()),
                    default: vec![0x00],
                    docs: vec![],
                }],
            }),
            calls: None,
            event: None,
            constants: vec![],
            error: None,
            index: 0,
        };

        let extrinsic = ExtrinsicMetadata {
            ty: meta_type::<SyntheticExtrinsic<u8, DeepRuntimeCall, u8, ()>>(),
            version: 4,
            signed_extensions: vec![],
        };

        let v14 = RuntimeMetadataV14::new(vec![system_pallet], extrinsic, meta_type::<()>());
        let encoded = RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V14(v14)).encode();
        Metadata::decode(&encoded).unwrap()
    }

    fn register_portable_unit(types: &mut PortableRegistryBuilder) -> u32 {
        types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefTuple::new_portable(vec![]),
            vec![],
        ))
    }

    fn register_portable_tuple(types: &mut PortableRegistryBuilder, fields: Vec<u32>) -> u32 {
        let syms: Vec<UntrackedSymbol<TypeId>> = fields.into_iter().map(Into::into).collect();
        types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefTuple::new_portable(syms),
            vec![],
        ))
    }

    fn register_portable_sequence(types: &mut PortableRegistryBuilder, item: u32) -> u32 {
        types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefSequence::new(item.into()),
            vec![],
        ))
    }

    fn register_portable_extrinsic(types: &mut PortableRegistryBuilder, unit: u32) -> u32 {
        let u8_ty = types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefPrimitive::U8,
            vec![],
        ));
        let params = vec![
            TypeParameter::<PortableForm>::new_portable("Address".into(), Some(u8_ty.into())),
            TypeParameter::<PortableForm>::new_portable("Call".into(), Some(u8_ty.into())),
            TypeParameter::<PortableForm>::new_portable("Signature".into(), Some(u8_ty.into())),
            TypeParameter::<PortableForm>::new_portable("Extra".into(), Some(unit.into())),
        ];
        let ty = Type::new(
            Path::from_segments_unchecked(["SyntheticExtrinsic".to_owned()]),
            params,
            TypeDefTuple::new_portable(vec![]),
            vec![],
        );
        types.register_type(ty)
    }

    /// Builds raw V14 metadata bytes whose `System.Version` constant references
    /// a self-referential (cyclic) tuple type.
    fn build_cyclic_version_metadata() -> Vec<u8> {
        let mut types = PortableRegistryBuilder::new();
        let unit = register_portable_unit(&mut types);
        let extrinsic_ty = register_portable_extrinsic(&mut types, unit);
        let u32_ty = types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefPrimitive::U32,
            vec![],
        ));
        let cyclic = types.next_type_id();
        register_portable_tuple(&mut types, vec![cyclic]);

        let version_ty = types.register_type(
            Type::builder_portable()
                .path(Path::from_segments_unchecked(["CyclicVersion".to_owned()]))
                .composite(
                    Fields::named()
                        .field_portable(|f| f.name("spec_version".into()).ty(u32_ty))
                        .field_portable(|f| f.name("cycle".into()).ty(cyclic)),
                ),
        );

        let registry: PortableRegistry = types.finish();
        let v14 = RuntimeMetadataV14 {
            types: registry,
            pallets: vec![PalletMetadata {
                name: "System".into(),
                storage: None,
                calls: None,
                event: None,
                constants: vec![PalletConstantMetadata {
                    name: "Version".into(),
                    ty: version_ty.into(),
                    value: 1u32.to_le_bytes().to_vec(),
                    docs: vec![],
                }],
                error: None,
                index: 0,
            }],
            extrinsic: ExtrinsicMetadata {
                ty: extrinsic_ty.into(),
                version: 4,
                signed_extensions: vec![],
            },
            ty: unit.into(),
        };
        RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V14(v14)).encode()
    }

    /// Builds raw V14 metadata bytes whose `System.Version` constant references
    /// an acyclic chain of `depth` distinct single-field tuple types wrapping a
    /// `u8` (e.g. `depth = 500` exceeds `bounds::MAX_DEPTH = 256`).
    fn build_deep_type_chain_version_metadata(depth: usize) -> Vec<u8> {
        let mut types = PortableRegistryBuilder::new();
        let unit = register_portable_unit(&mut types);
        let extrinsic_ty = register_portable_extrinsic(&mut types, unit);
        let u32_ty = types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefPrimitive::U32,
            vec![],
        ));
        let mut nested = types.register_type(Type::new(
            Path::default(),
            vec![],
            TypeDefPrimitive::U8,
            vec![],
        ));
        for _ in 0..depth {
            nested = register_portable_tuple(&mut types, vec![nested]);
        }

        let version_ty = types.register_type(
            Type::builder_portable()
                .path(Path::from_segments_unchecked([
                    "DeepChainVersion".to_owned()
                ]))
                .composite(
                    Fields::named()
                        .field_portable(|f| f.name("spec_version".into()).ty(u32_ty))
                        .field_portable(|f| f.name("nested".into()).ty(nested)),
                ),
        );

        let mut value = 777u32.to_le_bytes().to_vec();
        value.push(0x42);

        let registry: PortableRegistry = types.finish();
        let v14 = RuntimeMetadataV14 {
            types: registry,
            pallets: vec![PalletMetadata {
                name: "System".into(),
                storage: None,
                calls: None,
                event: None,
                constants: vec![PalletConstantMetadata {
                    name: "Version".into(),
                    ty: version_ty.into(),
                    value,
                    docs: vec![],
                }],
                error: None,
                index: 0,
            }],
            extrinsic: ExtrinsicMetadata {
                ty: extrinsic_ty.into(),
                version: 4,
                signed_extensions: vec![],
            },
            ty: unit.into(),
        };
        RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V14(v14)).encode()
    }

    /// Builds a V14 `Metadata` whose `System.Events` storage entry is a
    /// `Vec<T>` for an arbitrary portable type `T` registered by `build_item`.
    fn build_portable_events_metadata(
        build_item: impl FnOnce(&mut PortableRegistryBuilder) -> u32,
    ) -> Metadata {
        let mut types = PortableRegistryBuilder::new();
        let unit = register_portable_unit(&mut types);
        let extrinsic_ty = register_portable_extrinsic(&mut types, unit);
        let item_ty = build_item(&mut types);
        let events_ty = register_portable_sequence(&mut types, item_ty);

        let registry: PortableRegistry = types.finish();
        let v14 = RuntimeMetadataV14 {
            types: registry,
            pallets: vec![PalletMetadata {
                name: "System".into(),
                storage: Some(PalletStorageMetadata {
                    prefix: "System".into(),
                    entries: vec![StorageEntryMetadata {
                        name: "Events".into(),
                        modifier: StorageEntryModifier::Default,
                        ty: StorageEntryType::Plain(events_ty.into()),
                        default: vec![0x00],
                        docs: vec![],
                    }],
                }),
                calls: None,
                event: None,
                constants: vec![],
                error: None,
                index: 0,
            }],
            extrinsic: ExtrinsicMetadata {
                ty: extrinsic_ty.into(),
                version: 4,
                signed_extensions: vec![],
            },
            ty: unit.into(),
        };
        let encoded = RuntimeMetadataPrefixed(META_RESERVED, RuntimeMetadata::V14(v14)).encode();
        Metadata::decode(&encoded).unwrap()
    }

    fn build_nested_event_bytes(levels: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(1 + 5 + 2 + levels + 2);
        bytes.push(0x04); // 1 event record
        bytes.extend(SyntheticPhase::ApplyExtrinsic(0).encode());
        bytes.extend([0x00, 0x00]); // DeepRuntimeEvent::Nesting(DeepPalletEvent::Nested(_))
        bytes.resize(bytes.len() + levels, 0x00); // DeepNest::Deeper
        bytes.push(0x01); // DeepNest::Leaf
        bytes.push(0x00); // empty topics
        bytes
    }

    fn wrap_bare_v4_extrinsic(call_bytes: &[u8]) -> Vec<u8> {
        let body_len = 1u64 + call_bytes.len() as u64;
        let mut ext = Compact(body_len).encode();
        ext.push(0x04); // bare extrinsic, format version 4
        ext.extend_from_slice(call_bytes);
        ext
    }

    fn minimal_block_with_extrinsic(extrinsic: Vec<u8>) -> Vec<u8> {
        let block = Block {
            header: midnight_decoding::block::Header {
                parent_hash: [0x11; 32],
                number: 1,
                state_root: [0x22; 32],
                extrinsics_root: [0x33; 32],
                digest: vec![],
            },
            extrinsics: vec![extrinsic],
        };
        block.encode()
    }

    fn build_nested_call_block(levels: usize) -> Vec<u8> {
        let mut call = Vec::with_capacity(2 + levels + 1);
        call.extend([0x00, 0x00]); // DeepRuntimeCall::Nesting(DeepPalletCall::Nested(_))
        call.resize(call.len() + levels, 0x00); // DeepNest::Deeper
        call.push(0x01); // DeepNest::Leaf
        minimal_block_with_extrinsic(wrap_bare_v4_extrinsic(&call))
    }

    #[test]
    fn oversized_block_metadata_and_events_rejected_with_near_zero_allocation_and_time() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let metadata = preprod_metadata();

        let real_block = preprod_raw_block(3_379_902);
        let mut oversized_block = real_block.clone();
        oversized_block.resize(DEFAULT_MAX_BLOCK_SIZE + 1, 0);

        let real_meta = preprod_metadata_bytes();
        let mut oversized_meta = real_meta.clone();
        oversized_meta.resize(DEFAULT_MAX_METADATA_SIZE + 1, 0);

        let real_events = preprod_raw_events(3_379_902);
        let mut oversized_events = real_events.clone();
        oversized_events.resize(DEFAULT_MAX_EVENTS_SIZE + 1, 0);

        let tight_block_limits = block_limits_with_max_block_size(128);

        struct TooLargeCase {
            label: &'static str,
            result: Result<(), DecodeError>,
            measurement: Measurement,
            expected_size: usize,
            expected_limit: usize,
        }

        let cases = [
            {
                let (result, measurement) =
                    measure_alloc(|| Block::decode(&oversized_block).map(|_| ()));
                TooLargeCase {
                    label: "Block::decode(default cap)",
                    result,
                    measurement,
                    expected_size: oversized_block.len(),
                    expected_limit: DEFAULT_MAX_BLOCK_SIZE,
                }
            },
            {
                let (result, measurement) =
                    measure_alloc(|| Block::decode_with_max_size(&real_block, 128).map(|_| ()));
                TooLargeCase {
                    label: "Block::decode_with_max_size(128B)",
                    result,
                    measurement,
                    expected_size: real_block.len(),
                    expected_limit: 128,
                }
            },
            {
                let (result, measurement) =
                    measure_alloc(|| Metadata::decode(&oversized_meta).map(|_| ()));
                TooLargeCase {
                    label: "Metadata::decode(default cap)",
                    result,
                    measurement,
                    expected_size: oversized_meta.len(),
                    expected_limit: DEFAULT_MAX_METADATA_SIZE,
                }
            },
            {
                let (result, measurement) =
                    measure_alloc(|| Metadata::decode_with_max_size(&real_meta, 128).map(|_| ()));
                TooLargeCase {
                    label: "Metadata::decode_with_max_size(128B)",
                    result,
                    measurement,
                    expected_size: real_meta.len(),
                    expected_limit: 128,
                }
            },
            {
                let (result, measurement) =
                    measure_alloc(|| metadata.events(&oversized_events).map(|_| ()));
                TooLargeCase {
                    label: "Metadata::events(default cap)",
                    result,
                    measurement,
                    expected_size: oversized_events.len(),
                    expected_limit: DEFAULT_MAX_EVENTS_SIZE,
                }
            },
            {
                let (result, measurement) =
                    measure_alloc(|| metadata.events_with_max_size(&real_events, 128).map(|_| ()));
                TooLargeCase {
                    label: "Metadata::events_with_max_size(128B)",
                    result,
                    measurement,
                    expected_size: real_events.len(),
                    expected_limit: 128,
                }
            },
            {
                let (result, measurement) =
                    measure_alloc(|| read_block(&oversized_block, &metadata).map(|_| ()));
                TooLargeCase {
                    label: "read_block(default cap)",
                    result,
                    measurement,
                    expected_size: oversized_block.len(),
                    expected_limit: DEFAULT_MAX_BLOCK_SIZE,
                }
            },
            {
                let (result, measurement) = measure_alloc(|| {
                    read_block_with_limits(&real_block, &metadata, tight_block_limits).map(|_| ())
                });
                TooLargeCase {
                    label: "read_block_with_limits(128B)",
                    result,
                    measurement,
                    expected_size: real_block.len(),
                    expected_limit: 128,
                }
            },
            {
                let (result, measurement) =
                    measure_alloc(|| metadata.decode_block(&oversized_block).map(|_| ()));
                TooLargeCase {
                    label: "Metadata::decode_block(default cap)",
                    result,
                    measurement,
                    expected_size: oversized_block.len(),
                    expected_limit: DEFAULT_MAX_BLOCK_SIZE,
                }
            },
        ];

        for TooLargeCase {
            label,
            result,
            measurement: m,
            expected_size,
            expected_limit,
        } in cases
        {
            eprintln!(
                "[hostile_bounds] {label}: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = result.unwrap_err();
            assert_eq!(
                err,
                DecodeError::TooLarge {
                    size: expected_size,
                    limit: expected_limit,
                },
                "{label}"
            );
            assert_block_error_no_tool_name(&err);
            assert!(
                m.total_allocated <= 4 << 10,
                "{label}: expected <= 4 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 4 << 10,
                "{label}: expected <= 4 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(50),
                "{label}: expected < 50ms, got {m:?}"
            );
        }
    }

    #[test]
    fn block_decode_and_read_block_reject_forged_length_prefixes_within_bounds() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let metadata = preprod_metadata();
        let valid_header = Block::decode(&preprod_raw_block(3_379_902)).unwrap().header;
        let encoded_header = valid_header.encode();

        let mut header_before_digest = Vec::new();
        header_before_digest.extend_from_slice(&valid_header.parent_hash);
        header_before_digest.extend(Compact(valid_header.number).encode());
        header_before_digest.extend_from_slice(&valid_header.state_root);
        header_before_digest.extend_from_slice(&valid_header.extrinsics_root);

        let forged_u32 = Compact(u32::MAX as u64).encode();
        let forged_u64 = Compact(u64::MAX).encode();

        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();

        for (tag, forged_len) in [("u32::MAX", &forged_u32), ("u64::MAX", &forged_u64)] {
            // Forged digest log count with zero log bytes.
            let mut digest_count = header_before_digest.clone();
            digest_count.extend_from_slice(forged_len);
            cases.push((
                if tag == "u32::MAX" {
                    "forged digest count (u32::MAX)"
                } else {
                    "forged digest count (u64::MAX)"
                },
                digest_count,
            ));

            // Forged `OTHER` (0x00) digest log payload byte length.
            let mut other_log = header_before_digest.clone();
            other_log.push(0x04); // 1 digest log
            other_log.push(0x00); // OTHER
            other_log.extend_from_slice(forged_len);
            other_log.extend_from_slice(&[0xaa, 0xbb]);
            cases.push((
                if tag == "u32::MAX" {
                    "forged OTHER digest bytes (u32::MAX)"
                } else {
                    "forged OTHER digest bytes (u64::MAX)"
                },
                other_log,
            ));

            // Forged `CONSENSUS` (0x04) digest log payload byte length.
            let mut consensus_log = header_before_digest.clone();
            consensus_log.push(0x04); // 1 digest log
            consensus_log.push(0x04); // CONSENSUS
            consensus_log.extend_from_slice(b"MNSV");
            consensus_log.extend_from_slice(forged_len);
            consensus_log.extend_from_slice(&[0x01, 0x02]);
            cases.push((
                if tag == "u32::MAX" {
                    "forged CONSENSUS digest bytes (u32::MAX)"
                } else {
                    "forged CONSENSUS digest bytes (u64::MAX)"
                },
                consensus_log,
            ));

            // Forged extrinsic count after a valid preprod header.
            let mut ext_count = encoded_header.clone();
            ext_count.extend_from_slice(forged_len);
            cases.push((
                if tag == "u32::MAX" {
                    "forged extrinsic count (u32::MAX)"
                } else {
                    "forged extrinsic count (u64::MAX)"
                },
                ext_count,
            ));

            // Forged single extrinsic byte length after a valid preprod header.
            let mut ext_len = encoded_header.clone();
            ext_len.push(0x04); // 1 extrinsic
            ext_len.extend_from_slice(forged_len);
            ext_len.extend_from_slice(&[0x04, 0x00]);
            cases.push((
                if tag == "u32::MAX" {
                    "forged extrinsic length (u32::MAX)"
                } else {
                    "forged extrinsic length (u64::MAX)"
                },
                ext_len,
            ));
        }

        for (label, input) in cases {
            assert!(
                input.len() < 512,
                "{label}: hostile input should be small, got {}B",
                input.len()
            );

            let (decode_res, dm) = measure_alloc(|| Block::decode(&input));
            eprintln!(
                "[hostile_bounds] Block::decode {label}: total={}B peak={}B elapsed={:?}",
                dm.total_allocated, dm.peak_live, dm.elapsed
            );
            let decode_err = decode_res.unwrap_err();
            assert!(
                matches!(decode_err, DecodeError::Malformed(_)),
                "Block::decode {label}: expected Malformed, got {decode_err:?}"
            );
            assert_block_error_no_tool_name(&decode_err);
            assert!(
                dm.total_allocated <= 32 << 10,
                "Block::decode {label}: expected <= 32 KiB allocated, got {dm:?}"
            );
            assert!(
                dm.peak_live <= 16 << 10,
                "Block::decode {label}: expected <= 16 KiB peak live, got {dm:?}"
            );
            assert!(
                dm.elapsed < Duration::from_millis(50),
                "Block::decode {label}: expected < 50ms, got {dm:?}"
            );

            let (read_res, rm) = measure_alloc(|| read_block(&input, &metadata));
            eprintln!(
                "[hostile_bounds] read_block {label}: total={}B peak={}B elapsed={:?}",
                rm.total_allocated, rm.peak_live, rm.elapsed
            );
            let read_err = read_res.unwrap_err();
            assert_eq!(read_err, decode_err, "read_block {label}");
            assert!(
                rm.total_allocated <= 32 << 10,
                "read_block {label}: expected <= 32 KiB allocated, got {rm:?}"
            );
            assert!(
                rm.peak_live <= 16 << 10,
                "read_block {label}: expected <= 16 KiB peak live, got {rm:?}"
            );
            assert!(
                rm.elapsed < Duration::from_millis(50),
                "read_block {label}: expected < 50ms, got {rm:?}"
            );
        }
    }

    #[test]
    fn read_block_rejects_forged_extrinsic_call_argument_lengths_within_bounds() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Real preprod metadata + real block 3379902 header + bare v4
        // `Midnight.send_mn_transaction` extrinsic whose inner `Vec<u8>`
        // length prefix claims billions/quintillions of bytes while the outer
        // extrinsic length matches the actual bytes (so `Block::decode`
        // succeeds and `read_block` enters `scale-value` bounds checking).
        let preprod_meta = preprod_metadata();
        let real_block = Block::decode(&preprod_raw_block(3_379_902)).unwrap();
        let real_tx_ext = &real_block.extrinsics[3];
        let mut cursor = real_tx_ext.as_slice();
        let _outer_len = Compact::<u32>::decode(&mut cursor).unwrap();
        assert_eq!(cursor[0], 0x04, "expected bare v4 extrinsic in fixture");
        let pallet_and_call = &cursor[1..3];

        for (label, forged_len) in [
            (
                "preprod send_mn_transaction Vec<u8> u32::MAX",
                u32::MAX as u64,
            ),
            (
                "preprod send_mn_transaction Vec<u8> 2^60-1",
                (1u64 << 60) - 1,
            ),
        ] {
            let mut call = pallet_and_call.to_vec();
            call.extend(Compact(forged_len).encode());
            call.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

            let block = Block {
                header: real_block.header.clone(),
                extrinsics: vec![wrap_bare_v4_extrinsic(&call)],
            };
            let input = block.encode();
            // Outer block structure must be valid so we actually exercise
            // `read_block`'s metadata/scale-value path, not `Block::decode`.
            Block::decode(&input).unwrap();

            let (res, m) = measure_alloc(|| read_block(&input, &preprod_meta));
            eprintln!(
                "[hostile_bounds] read_block {label}: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(err, DecodeError::Malformed(_)),
                "{label}: expected Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            assert!(
                m.total_allocated <= 32 << 10,
                "{label}: expected <= 32 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 16 << 10,
                "{label}: expected <= 16 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(50),
                "{label}: expected < 50ms, got {m:?}"
            );
        }

        // Synthetic metadata: forged `Vec<()>` zero-sized call argument claiming
        // `u32::MAX` items inside a bare v4 extrinsic.
        let synthetic_meta = build_synthetic_deep_metadata();
        let mut units_call = vec![0x00, 0x02]; // DeepRuntimeCall::Nesting(DeepPalletCall::Units(_))
        units_call.extend(Compact(u32::MAX as u64).encode());
        let units_block = minimal_block_with_extrinsic(wrap_bare_v4_extrinsic(&units_call));
        Block::decode(&units_block).unwrap();

        let (res, m) = measure_alloc(|| read_block(&units_block, &synthetic_meta));
        eprintln!(
            "[hostile_bounds] read_block synthetic Vec<()> u32::MAX: total={}B peak={}B elapsed={:?}",
            m.total_allocated, m.peak_live, m.elapsed
        );
        let err = res.unwrap_err();
        assert!(
            matches!(err, DecodeError::Malformed(_)),
            "expected Malformed for forged Vec<()> call arg, got {err:?}"
        );
        assert_block_error_no_tool_name(&err);
        assert!(
            m.total_allocated <= 32 << 10,
            "expected <= 32 KiB allocated, got {m:?}"
        );
        assert!(
            m.peak_live <= 16 << 10,
            "expected <= 16 KiB peak live, got {m:?}"
        );
        assert!(
            m.elapsed < Duration::from_millis(50),
            "expected < 50ms, got {m:?}"
        );
    }

    #[test]
    fn metadata_decode_rejects_forged_length_prefixes_within_bounds() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let magic = META_RESERVED.to_le_bytes();
        let forged_u32 = Compact(u32::MAX as u64).encode();
        let forged_2p60 = Compact((1u64 << 60) - 1).encode();
        let forged_u64 = Compact(u64::MAX).encode();

        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();

        // V14 and V15 forged PortableRegistry type-vector lengths.
        for (label, version, forged) in [
            ("V14 types len u32::MAX", 14u8, &forged_u32),
            ("V14 types len 2^60-1", 14u8, &forged_2p60),
            ("V14 types len u64::MAX", 14u8, &forged_u64),
            ("V15 types len u32::MAX", 15u8, &forged_u32),
            ("V15 types len 2^60-1", 15u8, &forged_2p60),
        ] {
            let mut buf = magic.to_vec();
            buf.push(version);
            buf.extend_from_slice(forged);
            cases.push((label, buf));
        }

        // V14 empty type registry followed by forged pallets Vec length.
        {
            let mut buf = magic.to_vec();
            buf.push(14);
            buf.push(0x00); // 0 types
            buf.extend_from_slice(&forged_u32); // u32::MAX pallets
            cases.push(("V14 pallets len u32::MAX", buf));
        }

        // V14 empty type registry, 1 pallet, forged pallet name String length.
        {
            let mut buf = magic.to_vec();
            buf.push(14);
            buf.push(0x00); // 0 types
            buf.push(0x04); // 1 pallet
            buf.extend_from_slice(&forged_u32); // u32::MAX byte string
            buf.extend_from_slice(b"System");
            cases.push(("V14 pallet name string len u32::MAX", buf));
        }

        // V14 1 type with forged path segments Vec<String> length.
        {
            let mut buf = magic.to_vec();
            buf.push(14);
            buf.push(0x04); // 1 portable type
            buf.push(0x00); // type id = 0
            buf.extend_from_slice(&forged_u32); // u32::MAX path segments
            cases.push(("V14 type path segments len u32::MAX", buf));
        }

        // V14 1 type with empty path & params, TypeDef::Composite, forged fields Vec length.
        {
            let mut buf = magic.to_vec();
            buf.push(14);
            buf.push(0x04); // 1 portable type
            buf.push(0x00); // type id = 0
            buf.push(0x00); // empty path
            buf.push(0x00); // empty type_params
            buf.push(0x00); // TypeDef::Composite
            buf.extend_from_slice(&forged_u32); // u32::MAX fields
            cases.push(("V14 composite fields len u32::MAX", buf));
        }

        for (label, input) in cases {
            assert!(input.len() < 64, "{label}: input should be tiny");
            let (res, m) = measure_alloc(|| Metadata::decode(&input));
            eprintln!(
                "[hostile_bounds] Metadata::decode {label}: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(err, DecodeError::Malformed(_)),
                "{label}: expected Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            assert!(
                m.total_allocated <= 64 << 10,
                "{label}: expected <= 64 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 64 << 10,
                "{label}: expected <= 64 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(50),
                "{label}: expected < 50ms, got {m:?}"
            );
        }
    }

    #[test]
    fn metadata_events_rejects_forged_length_prefixes_within_bounds() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let preprod_meta = preprod_metadata();
        let synthetic_meta = build_synthetic_deep_metadata();

        // Extract the first real event record body (phase + event, without its
        // trailing `0x00` empty topics length) from preprod block 3379901.
        let real_events_3379901 = preprod_raw_events(3_379_901);
        // Header byte 0x0c = 3 events; event 0 spans bytes 1..16 before the
        // `0x00` topics count at index 16 (followed by `00 01 00 00 00` for
        // `ApplyExtrinsic(1)`).
        assert_eq!(real_events_3379901[0], 0x0c);
        assert_eq!(real_events_3379901[16], 0x00);
        assert_eq!(
            &real_events_3379901[17..22],
            &[0x00, 0x01, 0x00, 0x00, 0x00]
        );
        let preprod_event0_no_topics = &real_events_3379901[1..16];

        let mut preprod_cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "preprod event count u32::MAX",
                Compact(u32::MAX as u64).encode(),
            ),
            (
                "preprod event count 2^60-1",
                Compact((1u64 << 60) - 1).encode(),
            ),
            ("preprod event count u64::MAX", Compact(u64::MAX).encode()),
        ];

        for (label, forged_topics) in [
            ("preprod event topics len u32::MAX", u32::MAX as u64),
            ("preprod event topics len 2^60-1", (1u64 << 60) - 1),
        ] {
            let mut buf = vec![0x04]; // 1 event record
            buf.extend_from_slice(preprod_event0_no_topics);
            buf.extend(Compact(forged_topics).encode());
            preprod_cases.push((label, buf));
        }

        for (label, input) in preprod_cases {
            let (res, m) = measure_alloc(|| preprod_meta.events(&input));
            eprintln!(
                "[hostile_bounds] Metadata::events {label}: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(err, DecodeError::Malformed(_)),
                "{label}: expected Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            assert!(
                m.total_allocated <= 32 << 10,
                "{label}: expected <= 32 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 16 << 10,
                "{label}: expected <= 16 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(50),
                "{label}: expected < 50ms, got {m:?}"
            );
        }

        // Synthetic metadata: forged `Vec<u8>` and `Vec<()>` fields inside a
        // runtime event record.
        let mut forged_bytes_event = vec![0x04]; // 1 event
        forged_bytes_event.extend(SyntheticPhase::ApplyExtrinsic(0).encode());
        forged_bytes_event.extend([0x00, 0x01]); // Nesting(Bytes(_))
        forged_bytes_event.extend(Compact(u32::MAX as u64).encode());
        forged_bytes_event.extend_from_slice(&[0xaa, 0xbb]);

        let mut forged_units_event = vec![0x04]; // 1 event
        forged_units_event.extend(SyntheticPhase::ApplyExtrinsic(0).encode());
        forged_units_event.extend([0x00, 0x02]); // Nesting(Units(_))
        forged_units_event.extend(Compact(u32::MAX as u64).encode());
        forged_units_event.push(0x00); // empty topics

        for (label, input) in [
            ("synthetic event Vec<u8> u32::MAX", forged_bytes_event),
            ("synthetic event Vec<()> u32::MAX", forged_units_event),
        ] {
            let (res, m) = measure_alloc(|| synthetic_meta.events(&input));
            eprintln!(
                "[hostile_bounds] Metadata::events {label}: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(err, DecodeError::Malformed(_)),
                "{label}: expected Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            assert!(
                m.total_allocated <= 32 << 10,
                "{label}: expected <= 32 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 16 << 10,
                "{label}: expected <= 16 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(50),
                "{label}: expected < 50ms, got {m:?}"
            );
        }
    }

    #[test]
    fn deeply_nested_scale_value_metadata_events_and_extrinsics_stay_bounded() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // 1. Metadata::decode on deeply nested `System.Version` constants
        // (both within MAX_DEPTH via the deep-stack fallback and far beyond
        // MAX_DEPTH) plus a cyclic self-referential type, all on a 2 MiB stack.
        {
            let deep_within = build_deep_version_metadata(4242, 240);
            let wire_len = deep_within.len();
            let (res, m) =
                run_on_2mib_stack(move || measure_alloc(|| Metadata::decode(&deep_within)));
            eprintln!(
                "[hostile_bounds] Metadata::decode deep System.Version (240 levels, wire={wire_len}B): total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let meta = res.unwrap();
            assert_eq!(meta.spec_version(), Some(4242));
            assert!(
                m.total_allocated <= 512 << 10,
                "expected <= 512 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 256 << 10,
                "expected <= 256 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(500),
                "expected < 500ms, got {m:?}"
            );
        }

        {
            let deep_chain_meta = build_deep_type_chain_version_metadata(500);
            let wire_len = deep_chain_meta.len();
            let (res, m) =
                run_on_2mib_stack(move || measure_alloc(|| Metadata::decode(&deep_chain_meta)));
            eprintln!(
                "[hostile_bounds] Metadata::decode acyclic 500-type chain System.Version (wire={wire_len}B): total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let meta = res.unwrap();
            assert_eq!(meta.spec_version(), None);
            let alloc_ceiling = wire_len.saturating_mul(16).saturating_add(512 << 10);
            assert!(
                m.total_allocated <= alloc_ceiling,
                "acyclic 500-type chain metadata: expected <= {alloc_ceiling}B allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= alloc_ceiling,
                "acyclic 500-type chain metadata: expected <= {alloc_ceiling}B peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(500),
                "acyclic 500-type chain metadata: expected < 500ms, got {m:?}"
            );
        }

        for levels in [300usize, 10_000] {
            let too_deep = build_deep_version_metadata(4242, levels);
            let wire_len = too_deep.len();
            let (res, m) = run_on_2mib_stack(move || measure_alloc(|| Metadata::decode(&too_deep)));
            eprintln!(
                "[hostile_bounds] Metadata::decode deep System.Version ({levels} levels, wire={wire_len}B): total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let meta = res.unwrap();
            assert_eq!(
                meta.spec_version(),
                None,
                "levels={levels} exceeds MAX_DEPTH and must be bounded cleanly"
            );
            let alloc_ceiling = wire_len.saturating_mul(8).saturating_add(256 << 10);
            assert!(
                m.total_allocated <= alloc_ceiling,
                "levels={levels}: expected <= {alloc_ceiling}B allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= alloc_ceiling,
                "levels={levels}: expected <= {alloc_ceiling}B peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(500),
                "levels={levels}: expected < 500ms, got {m:?}"
            );
        }

        {
            let cyclic_meta = build_cyclic_version_metadata();
            let (res, m) =
                run_on_2mib_stack(move || measure_alloc(|| Metadata::decode(&cyclic_meta)));
            eprintln!(
                "[hostile_bounds] Metadata::decode cyclic System.Version: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let meta = res.unwrap();
            assert_eq!(meta.spec_version(), None);
            assert!(
                m.total_allocated <= 256 << 10,
                "cyclic metadata: expected <= 256 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 128 << 10,
                "cyclic metadata: expected <= 128 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(100),
                "cyclic metadata: expected < 100ms, got {m:?}"
            );
        }

        // 2. Metadata::events on deeply nested event bytes (within and way past
        // MAX_DEPTH), cyclic event type, and exponential zero-sized tuple tree.
        {
            let meta = build_synthetic_deep_metadata();
            let deep_ok = build_nested_event_bytes(200);
            let (res, m) = run_on_2mib_stack(move || measure_alloc(|| meta.events(&deep_ok)));
            eprintln!(
                "[hostile_bounds] Metadata::events deep (200 levels): total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let events = res.unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].pallet, "Nesting");
            assert_eq!(events[0].name, "Nested");
            assert!(
                m.total_allocated <= 1 << 20,
                "events 200 levels: expected <= 1 MiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 512 << 10,
                "events 200 levels: expected <= 512 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(500),
                "events 200 levels: expected < 500ms, got {m:?}"
            );
        }

        for levels in [300usize, 50_000] {
            let meta = build_synthetic_deep_metadata();
            let too_deep = build_nested_event_bytes(levels);
            let (res, m) = run_on_2mib_stack(move || measure_alloc(|| meta.events(&too_deep)));
            eprintln!(
                "[hostile_bounds] Metadata::events deep ({levels} levels): total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(&err, DecodeError::Malformed(msg) if msg.contains("256 levels")),
                "events {levels} levels: expected depth Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            // Rejected in bounds::check before scale-value allocates anything.
            assert!(
                m.total_allocated <= 32 << 10,
                "events {levels} levels: expected <= 32 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 16 << 10,
                "events {levels} levels: expected <= 16 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(100),
                "events {levels} levels: expected < 100ms, got {m:?}"
            );
        }

        {
            // Acyclic 500-type wrapper chain in `System.Events` with a tiny
            // 2-byte event payload: exceeds `bounds::MAX_DEPTH` without
            // overflowing the stack or allocating a deep `scale-value` tree.
            let deep_chain_events_meta = build_portable_events_metadata(|types| {
                let mut nested = types.register_type(Type::new(
                    Path::default(),
                    vec![],
                    TypeDefPrimitive::U8,
                    vec![],
                ));
                for _ in 0..500 {
                    nested = register_portable_tuple(types, vec![nested]);
                }
                nested
            });
            let one_byte_item = [0x04u8, 0x42u8]; // Compact(1), 1 byte
            let (res, m) = run_on_2mib_stack(move || {
                measure_alloc(|| deep_chain_events_meta.events(&one_byte_item))
            });
            eprintln!(
                "[hostile_bounds] Metadata::events acyclic 500-type chain: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(&err, DecodeError::Malformed(msg) if msg.contains("256 levels")),
                "acyclic 500-type events: expected depth Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            assert!(
                m.total_allocated <= 32 << 10,
                "acyclic 500-type events: expected <= 32 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 16 << 10,
                "acyclic 500-type events: expected <= 16 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(100),
                "acyclic 500-type events: expected < 100ms, got {m:?}"
            );
        }

        {
            let cyclic_events_meta = build_portable_events_metadata(|types| {
                let cyclic = types.next_type_id();
                register_portable_tuple(types, vec![cyclic, cyclic])
            });
            let one_item = Compact(1u32).encode();
            let (res, m) =
                run_on_2mib_stack(move || measure_alloc(|| cyclic_events_meta.events(&one_item)));
            eprintln!(
                "[hostile_bounds] Metadata::events cyclic type: total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(&err, DecodeError::Malformed(msg) if msg.contains("256 levels")),
                "cyclic events type: expected depth Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            assert!(
                m.total_allocated <= 32 << 10,
                "cyclic events type: expected <= 32 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 16 << 10,
                "cyclic events type: expected <= 16 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(100),
                "cyclic events type: expected < 100ms, got {m:?}"
            );
        }

        {
            // Exponential zero-sized tuple tree (200 levels of `(T, T)` ending
            // in `()` -> 2^201 - 1 empty values from a 1-byte list length).
            let doubling_events_meta = build_portable_events_metadata(|types| {
                let mut below = register_portable_unit(types);
                for _ in 0..200 {
                    below = register_portable_tuple(types, vec![below, below]);
                }
                below
            });
            let one_item = Compact(1u32).encode();
            let (res, m) =
                run_on_2mib_stack(move || measure_alloc(|| doubling_events_meta.events(&one_item)));
            eprintln!(
                "[hostile_bounds] Metadata::events exponential zero-sized type (200 levels): total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(&err, DecodeError::Malformed(msg) if msg.contains("values that take no bytes")),
                "exponential zero-sized events: expected empty-values Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            assert!(
                m.total_allocated <= 32 << 10,
                "exponential zero-sized events: expected <= 32 KiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 16 << 10,
                "exponential zero-sized events: expected <= 16 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(100),
                "exponential zero-sized events: expected < 100ms, got {m:?}"
            );
        }

        // 3. read_block on deeply nested extrinsic call arguments (within and
        // way past MAX_DEPTH) on a 2 MiB stack.
        {
            let meta = build_synthetic_deep_metadata();
            let deep_ok_block = build_nested_call_block(200);
            let (res, m) =
                run_on_2mib_stack(move || measure_alloc(|| read_block(&deep_ok_block, &meta)));
            eprintln!(
                "[hostile_bounds] read_block deep call (200 levels): total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let decoded = res.unwrap();
            assert_eq!(decoded.extrinsics.len(), 1);
            assert_eq!(decoded.extrinsics[0].call.pallet, "Nesting");
            assert_eq!(decoded.extrinsics[0].call.name, "Nested");
            assert!(
                m.total_allocated <= 1 << 20,
                "read_block 200 levels: expected <= 1 MiB allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= 512 << 10,
                "read_block 200 levels: expected <= 512 KiB peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(500),
                "read_block 200 levels: expected < 500ms, got {m:?}"
            );
        }

        for levels in [300usize, 50_000] {
            let meta = build_synthetic_deep_metadata();
            let too_deep_block = build_nested_call_block(levels);
            let wire_len = too_deep_block.len();
            let (res, m) =
                run_on_2mib_stack(move || measure_alloc(|| read_block(&too_deep_block, &meta)));
            eprintln!(
                "[hostile_bounds] read_block deep call ({levels} levels, wire={wire_len}B): total={}B peak={}B elapsed={:?}",
                m.total_allocated, m.peak_live, m.elapsed
            );
            let err = res.unwrap_err();
            assert!(
                matches!(&err, DecodeError::Malformed(msg) if msg.contains("256 levels")),
                "read_block {levels} levels: expected depth Malformed, got {err:?}"
            );
            assert_block_error_no_tool_name(&err);
            // Block::decode copies the raw extrinsic slice once, then
            // bounds::check rejects before scale-value builds a tree.
            let alloc_ceiling = wire_len.saturating_mul(4).saturating_add(64 << 10);
            let peak_ceiling = wire_len.saturating_mul(2).saturating_add(64 << 10);
            assert!(
                m.total_allocated <= alloc_ceiling,
                "read_block {levels} levels: expected <= {alloc_ceiling}B allocated, got {m:?}"
            );
            assert!(
                m.peak_live <= peak_ceiling,
                "read_block {levels} levels: expected <= {peak_ceiling}B peak live, got {m:?}"
            );
            assert!(
                m.elapsed < Duration::from_millis(100),
                "read_block {levels} levels: expected < 100ms, got {m:?}"
            );
        }
    }
}
