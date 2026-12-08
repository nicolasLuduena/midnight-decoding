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
