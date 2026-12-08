//! Acceptance and stress tests for the bounded decoder worker pool (issue #11).
//!
//! Covers 64-thread concurrent decoding across Ledger 8 and Ledger 9 user
//! transactions and system transactions, exact equality against single-threaded
//! baselines, and (on Linux) bounded worker thread counts in `/proc/self/task`.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

mod common;

use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::Duration;

#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

use common::{assert_no_tool_name, unhex};
use midnight_decoding::{
    DEFAULT_MAX_TRANSACTION_SIZE, Error, SystemTransaction, Transaction, read_system_transaction,
    read_transaction,
};

const CALLER_THREADS: usize = 64;
const TEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs `f` on a helper thread and fails instead of hanging if it exceeds
/// [`TEST_TIMEOUT`].
fn run_with_timeout<F>(name: &'static str, f: F)
where
    F: FnOnce() + Send + 'static,
{
    let (done_tx, done_rx) = mpsc::channel();
    let handle = thread::Builder::new()
        .name(format!("timeout-{name}"))
        .spawn(move || {
            f();
            let _ = done_tx.send(());
        })
        .unwrap();

    match done_rx.recv_timeout(TEST_TIMEOUT) {
        Ok(()) => handle.join().unwrap(),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            if let Err(payload) = handle.join() {
                std::panic::resume_unwind(payload);
            }
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!(
                "test `{name}` timed out after {TEST_TIMEOUT:?} (possible worker pool deadlock)"
            );
        }
    }
}

/// Pool size bound guaranteed by the worker pool contract.
#[cfg(target_os = "linux")]
fn max_pool_workers() -> usize {
    thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, 8)
}

/// Linux truncates thread names in `/proc/self/task/<tid>/comm` to 15 bytes:
/// `"midnight-decoding"` -> `"midnight-decodi"`.
#[cfg(target_os = "linux")]
const WORKER_COMM: &str = "midnight-decodi";

/// Counts live threads in this process whose `/proc/self/task/<tid>/comm`
/// equals [`WORKER_COMM`].
#[cfg(target_os = "linux")]
fn count_worker_threads() -> usize {
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        panic!("failed to read /proc/self/task");
    };

    let mut count = 0;
    for entry in entries.flatten() {
        let comm_path = entry.path().join("comm");
        if let Ok(comm) = std::fs::read_to_string(comm_path)
            && comm.trim_end_matches('\n') == WORKER_COMM
        {
            count += 1;
        }
    }
    count
}

/// Samples `/proc/self/task` on a background thread while `stop` is `false`,
/// returning the peak number of live `midnight-decodi` worker threads observed.
#[cfg(target_os = "linux")]
fn spawn_worker_sampler(barrier: Arc<Barrier>, stop: Arc<AtomicBool>) -> thread::JoinHandle<usize> {
    thread::Builder::new()
        .name("worker-sampler".into())
        .spawn(move || {
            barrier.wait();
            let mut peak = 0;
            while !stop.load(Ordering::Acquire) {
                peak = peak.max(count_worker_threads());
                thread::yield_now();
            }
            peak.max(count_worker_threads())
        })
        .unwrap()
}

/// Decoded real user-transaction fixtures enabled by the active Cargo features.
fn enabled_user_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let mut fixtures = Vec::new();

    #[cfg(feature = "ledger-8")]
    for f in common::V8_USER_FIXTURES {
        fixtures.push((f.file_name, unhex(f.hex)));
    }

    #[cfg(feature = "ledger-9")]
    for f in common::V9_USER_FIXTURES {
        fixtures.push((f.file_name, unhex(f.hex)));
    }

    assert!(
        !fixtures.is_empty(),
        "expected at least one user-transaction fixture when a ledger feature is enabled"
    );
    fixtures
}

/// Serialized system-transaction fixtures enabled by the active Cargo features.
fn enabled_system_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let mut fixtures = Vec::new();

    #[cfg(feature = "ledger-8")]
    for f in common::V8_SYSTEM_FIXTURES {
        fixtures.push((f.file_name, unhex(f.hex)));
    }

    #[cfg(feature = "ledger-9")]
    {
        use midnight_decoding::typed::midnight_serialize::tagged_serialize;
        use midnight_decoding::typed::v9::midnight_ledger::structure::{
            INITIAL_PARAMETERS, SystemTransaction as V9SysTx,
        };

        let v9_cases = [
            (
                "constructed_v9_distribute_reserve",
                V9SysTx::DistributeReserve { amount: 42_000 },
            ),
            (
                "constructed_v9_pay_block_rewards_to_treasury",
                V9SysTx::PayBlockRewardsToTreasury { amount: 12_345 },
            ),
            (
                "constructed_v9_overwrite_parameters",
                V9SysTx::OverwriteParameters(INITIAL_PARAMETERS),
            ),
        ];
        for (name, stx) in v9_cases {
            let mut bytes = Vec::new();
            tagged_serialize(&stx, &mut bytes).unwrap();
            fixtures.push((name, bytes));
        }
    }

    assert!(
        !fixtures.is_empty(),
        "expected at least one system-transaction fixture when a ledger feature is enabled"
    );
    fixtures
}

#[test]
fn concurrent_64_threads_read_transactions_and_system_transactions_match_baseline() {
    run_with_timeout("concurrent_64_read_all", || {
        let user_cases: Arc<Vec<(&'static str, Vec<u8>, Transaction)>> = Arc::new(
            enabled_user_fixtures()
                .into_iter()
                .map(|(name, bytes)| {
                    let baseline = read_transaction(&bytes).unwrap();
                    (name, bytes, baseline)
                })
                .collect(),
        );
        let system_cases: Arc<Vec<(&'static str, Vec<u8>, SystemTransaction)>> = Arc::new(
            enabled_system_fixtures()
                .into_iter()
                .map(|(name, bytes)| {
                    let baseline = read_system_transaction(&bytes).unwrap();
                    (name, bytes, baseline)
                })
                .collect(),
        );

        let barrier = Arc::new(Barrier::new(CALLER_THREADS));
        let mut handles = Vec::with_capacity(CALLER_THREADS);

        for caller in 0..CALLER_THREADS {
            let user_cases = Arc::clone(&user_cases);
            let system_cases = Arc::clone(&system_cases);
            let barrier = Arc::clone(&barrier);

            handles.push(
                thread::Builder::new()
                    .name(format!("caller-read-{caller}"))
                    .spawn(move || {
                        barrier.wait();

                        for round in 0..2 {
                            let (name, bytes, expected) =
                                &user_cases[(caller + round) % user_cases.len()];
                            let decoded = read_transaction(bytes).unwrap_or_else(|err| {
                                panic!("caller {caller} round {round} failed on {name}: {err}")
                            });
                            assert_eq!(
                                &decoded, expected,
                                "caller {caller} round {round} mismatch on {name}"
                            );
                        }

                        let (name, bytes, expected) = &system_cases[caller % system_cases.len()];
                        let decoded = read_system_transaction(bytes).unwrap_or_else(|err| {
                            panic!("caller {caller} failed on system tx {name}: {err}")
                        });
                        assert_eq!(
                            &decoded, expected,
                            "caller {caller} mismatch on system tx {name}"
                        );
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }
    });
}

#[cfg(target_os = "linux")]
#[test]
fn linux_worker_thread_count_stays_within_pool_bound_under_64_thread_load() {
    run_with_timeout("linux_bounded_workers", || {
        let bound = max_pool_workers();

        let user_cases: Arc<Vec<(&'static str, Vec<u8>, Transaction)>> = Arc::new(
            enabled_user_fixtures()
                .into_iter()
                .map(|(name, bytes)| {
                    let baseline = read_transaction(&bytes).unwrap();
                    (name, bytes, baseline)
                })
                .collect(),
        );
        let system_cases: Arc<Vec<(&'static str, Vec<u8>, SystemTransaction)>> = Arc::new(
            enabled_system_fixtures()
                .into_iter()
                .map(|(name, bytes)| {
                    let baseline = read_system_transaction(&bytes).unwrap();
                    (name, bytes, baseline)
                })
                .collect(),
        );

        let barrier = Arc::new(Barrier::new(CALLER_THREADS + 1));
        let stop = Arc::new(AtomicBool::new(false));
        let sampler = spawn_worker_sampler(Arc::clone(&barrier), Arc::clone(&stop));

        let mut handles = Vec::with_capacity(CALLER_THREADS);
        for caller in 0..CALLER_THREADS {
            let user_cases = Arc::clone(&user_cases);
            let system_cases = Arc::clone(&system_cases);
            let barrier = Arc::clone(&barrier);

            handles.push(
                thread::Builder::new()
                    .name(format!("caller-bound-{caller}"))
                    .spawn(move || {
                        barrier.wait();

                        for round in 0..3 {
                            let (name, bytes, expected) =
                                &user_cases[(caller + round) % user_cases.len()];
                            let decoded = read_transaction(bytes).unwrap_or_else(|err| {
                                panic!("caller {caller} round {round} failed on {name}: {err}")
                            });
                            assert_eq!(
                                &decoded, expected,
                                "caller {caller} round {round} mismatch on {name}"
                            );
                        }

                        let (name, bytes, expected) = &system_cases[caller % system_cases.len()];
                        let decoded = read_system_transaction(bytes).unwrap_or_else(|err| {
                            panic!("caller {caller} failed on system tx {name}: {err}")
                        });
                        assert_eq!(
                            &decoded, expected,
                            "caller {caller} mismatch on system tx {name}"
                        );
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }
        stop.store(true, Ordering::Release);
        let peak_workers = sampler.join().unwrap();

        assert!(
            peak_workers >= 1,
            "expected at least 1 `{WORKER_COMM}` worker thread during concurrent decoding"
        );
        assert!(
            peak_workers <= bound,
            "observed {peak_workers} concurrent `{WORKER_COMM}` worker threads, exceeding pool bound {bound}"
        );
    });
}

#[test]
fn concurrent_64_threads_typed_decoders_match_baseline() {
    run_with_timeout("concurrent_64_typed", || {
        #[derive(Clone, Copy)]
        enum TypedKind {
            #[cfg(feature = "ledger-8")]
            V8Tx,
            #[cfg(feature = "ledger-8")]
            V8Sys,
            #[cfg(feature = "ledger-9")]
            V9Tx,
            #[cfg(feature = "ledger-9")]
            V9Sys,
        }

        fn typed_hash(kind: TypedKind, bytes: &[u8]) -> [u8; 32] {
            match kind {
                #[cfg(feature = "ledger-8")]
                TypedKind::V8Tx => {
                    midnight_decoding::typed::v8::decode_transaction(bytes)
                        .unwrap()
                        .transaction_hash()
                        .0
                        .0
                }
                #[cfg(feature = "ledger-8")]
                TypedKind::V8Sys => {
                    midnight_decoding::typed::v8::decode_system_transaction(bytes)
                        .unwrap()
                        .transaction_hash()
                        .0
                        .0
                }
                #[cfg(feature = "ledger-9")]
                TypedKind::V9Tx => {
                    midnight_decoding::typed::v9::decode_transaction(bytes)
                        .unwrap()
                        .transaction_hash()
                        .0
                        .0
                }
                #[cfg(feature = "ledger-9")]
                TypedKind::V9Sys => {
                    midnight_decoding::typed::v9::decode_system_transaction(bytes)
                        .unwrap()
                        .transaction_hash()
                        .0
                        .0
                }
            }
        }

        let mut cases: Vec<(&'static str, TypedKind, Vec<u8>, [u8; 32])> = Vec::new();

        #[cfg(feature = "ledger-8")]
        {
            let tx_bytes = common::preprod_ledger_8_transaction();
            let tx_hash = typed_hash(TypedKind::V8Tx, &tx_bytes);
            cases.push((
                "preprod_transaction_ledger_8.hex",
                TypedKind::V8Tx,
                tx_bytes,
                tx_hash,
            ));

            for f in common::V8_SYSTEM_FIXTURES {
                let bytes = unhex(f.hex);
                let hash = typed_hash(TypedKind::V8Sys, &bytes);
                cases.push((f.file_name, TypedKind::V8Sys, bytes, hash));
            }
        }

        #[cfg(feature = "ledger-9")]
        {
            for f in common::V9_USER_FIXTURES {
                let bytes = unhex(f.hex);
                let hash = typed_hash(TypedKind::V9Tx, &bytes);
                cases.push((f.file_name, TypedKind::V9Tx, bytes, hash));
            }

            use midnight_decoding::typed::midnight_serialize::tagged_serialize;
            use midnight_decoding::typed::v9::midnight_ledger::structure::SystemTransaction as V9SysTx;

            let mut sys_bytes = Vec::new();
            tagged_serialize(
                &V9SysTx::DistributeReserve { amount: 42_000 },
                &mut sys_bytes,
            )
            .unwrap();
            let sys_hash = typed_hash(TypedKind::V9Sys, &sys_bytes);
            cases.push((
                "constructed_v9_distribute_reserve",
                TypedKind::V9Sys,
                sys_bytes,
                sys_hash,
            ));
        }

        let cases = Arc::new(cases);

        #[cfg(target_os = "linux")]
        let (barrier, stop, sampler) = {
            let barrier = Arc::new(Barrier::new(CALLER_THREADS + 1));
            let stop = Arc::new(AtomicBool::new(false));
            let sampler = spawn_worker_sampler(Arc::clone(&barrier), Arc::clone(&stop));
            (barrier, stop, sampler)
        };
        #[cfg(not(target_os = "linux"))]
        let barrier = Arc::new(Barrier::new(CALLER_THREADS));

        let mut handles = Vec::with_capacity(CALLER_THREADS);
        for caller in 0..CALLER_THREADS {
            let cases = Arc::clone(&cases);
            let barrier = Arc::clone(&barrier);

            handles.push(
                thread::Builder::new()
                    .name(format!("caller-typed-{caller}"))
                    .spawn(move || {
                        barrier.wait();

                        for round in 0..2 {
                            let (name, kind, bytes, expected_hash) =
                                &cases[(caller + round) % cases.len()];
                            let hash = typed_hash(*kind, bytes);
                            assert_eq!(
                                hash, *expected_hash,
                                "caller {caller} round {round} typed hash mismatch on {name}"
                            );
                        }
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }

        #[cfg(target_os = "linux")]
        {
            stop.store(true, Ordering::Release);
            let peak_workers = sampler.join().unwrap();
            let bound = max_pool_workers();
            assert!(
                peak_workers <= bound,
                "typed decode observed {peak_workers} concurrent `{WORKER_COMM}` threads, exceeding pool bound {bound}"
            );
        }
    });
}

#[test]
fn concurrent_64_threads_system_transactions_do_not_spawn_unbounded_workers() {
    run_with_timeout("concurrent_64_system_tx", || {
        let system_cases: Arc<Vec<(&'static str, Vec<u8>, SystemTransaction)>> = Arc::new(
            enabled_system_fixtures()
                .into_iter()
                .map(|(name, bytes)| {
                    let baseline = read_system_transaction(&bytes).unwrap();
                    (name, bytes, baseline)
                })
                .collect(),
        );

        #[cfg(feature = "ledger-8")]
        let malformed_sys: Arc<Vec<u8>> = Arc::new([common::V8_SYS_PREFIX, &[0xff, 0x01]].concat());
        #[cfg(all(not(feature = "ledger-8"), feature = "ledger-9"))]
        let malformed_sys: Arc<Vec<u8>> = Arc::new([common::V9_SYS_PREFIX, &[0xff, 0x01]].concat());

        #[cfg(target_os = "linux")]
        let (barrier, stop, sampler) = {
            let barrier = Arc::new(Barrier::new(CALLER_THREADS + 1));
            let stop = Arc::new(AtomicBool::new(false));
            let sampler = spawn_worker_sampler(Arc::clone(&barrier), Arc::clone(&stop));
            (barrier, stop, sampler)
        };
        #[cfg(not(target_os = "linux"))]
        let barrier = Arc::new(Barrier::new(CALLER_THREADS));

        let mut handles = Vec::with_capacity(CALLER_THREADS);
        for caller in 0..CALLER_THREADS {
            let system_cases = Arc::clone(&system_cases);
            let malformed_sys = Arc::clone(&malformed_sys);
            let barrier = Arc::clone(&barrier);

            handles.push(
                thread::Builder::new()
                    .name(format!("caller-sys-{caller}"))
                    .spawn(move || {
                        barrier.wait();

                        for round in 0..4 {
                            let (name, bytes, expected) =
                                &system_cases[(caller + round) % system_cases.len()];
                            let decoded = read_system_transaction(bytes).unwrap_or_else(|err| {
                                panic!("caller {caller} round {round} failed on {name}: {err}")
                            });
                            assert_eq!(
                                &decoded, expected,
                                "caller {caller} round {round} mismatch on {name}"
                            );
                        }

                        let err = read_system_transaction(&malformed_sys).unwrap_err();
                        assert!(
                            matches!(err, Error::Malformed(_)),
                            "expected Malformed for bogus system tx, got {err:?}"
                        );
                        assert!(!err.is_retryable());
                        assert_no_tool_name(&err);
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }

        #[cfg(target_os = "linux")]
        {
            stop.store(true, Ordering::Release);
            let peak_workers = sampler.join().unwrap();
            let bound = max_pool_workers();
            // System transactions may either use inline `catch_panic` (0 pool
            // workers) or route through the bounded pool (`<= bound`), but must
            // never spawn unbounded worker threads.
            assert!(
                peak_workers <= bound,
                "system-transaction decode observed {peak_workers} concurrent `{WORKER_COMM}` threads, exceeding pool bound {bound}"
            );
        }
    });
}

#[test]
fn concurrent_mix_of_valid_and_invalid_inputs_preserves_exact_results() {
    run_with_timeout("concurrent_64_mixed_valid_invalid", || {
        let user_cases: Arc<Vec<(&'static str, Vec<u8>, Transaction)>> = Arc::new(
            enabled_user_fixtures()
                .into_iter()
                .map(|(name, bytes)| {
                    let baseline = read_transaction(&bytes).unwrap();
                    (name, bytes, baseline)
                })
                .collect(),
        );

        // A truncated real fixture fails deserialization with `Error::Malformed`,
        // while a valid prefix followed by a huge node-count varint fails with
        // `Error::LimitExceeded`.
        let malformed_tx: Arc<Vec<u8>> = Arc::new({
            let (_, full, _) = &user_cases[0];
            full[..full.len() / 2].to_vec()
        });
        let expected_malformed = read_transaction(&malformed_tx).unwrap_err();
        assert!(
            matches!(expected_malformed, Error::Malformed(_)),
            "expected truncated fixture to be Malformed, got {expected_malformed:?}"
        );

        #[cfg(feature = "ledger-8")]
        let limit_exceeded_tx: Arc<Vec<u8>> =
            Arc::new([common::V8_TX_PREFIX, &[0xde, 0xad, 0xbe, 0xef]].concat());
        #[cfg(all(not(feature = "ledger-8"), feature = "ledger-9"))]
        let limit_exceeded_tx: Arc<Vec<u8>> =
            Arc::new([common::V9_TX_PREFIX, &[0xde, 0xad, 0xbe, 0xef]].concat());
        let expected_limit = read_transaction(&limit_exceeded_tx).unwrap_err();
        assert!(
            matches!(expected_limit, Error::LimitExceeded(_)),
            "expected bogus node-count prefix to be LimitExceeded, got {expected_limit:?}"
        );

        let oversized_tx: Arc<Vec<u8>> = Arc::new({
            let mut buf = common::V9_TX_PREFIX.to_vec();
            buf.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);
            buf
        });

        let barrier = Arc::new(Barrier::new(CALLER_THREADS));
        let mut handles = Vec::with_capacity(CALLER_THREADS);

        for caller in 0..CALLER_THREADS {
            let user_cases = Arc::clone(&user_cases);
            let malformed_tx = Arc::clone(&malformed_tx);
            let expected_malformed = expected_malformed.clone();
            let limit_exceeded_tx = Arc::clone(&limit_exceeded_tx);
            let expected_limit = expected_limit.clone();
            let oversized_tx = Arc::clone(&oversized_tx);
            let barrier = Arc::clone(&barrier);

            handles.push(
                thread::Builder::new()
                    .name(format!("caller-mixed-{caller}"))
                    .spawn(move || {
                        barrier.wait();

                        match caller % 4 {
                            0 => {
                                let (name, bytes, expected) =
                                    &user_cases[caller % user_cases.len()];
                                let decoded = read_transaction(bytes).unwrap();
                                assert_eq!(&decoded, expected, "mismatch on {name}");
                            }
                            1 => {
                                let err = read_transaction(&limit_exceeded_tx).unwrap_err();
                                assert_eq!(err, expected_limit);
                                assert!(!err.is_retryable());
                                assert_no_tool_name(&err);
                            }
                            2 => {
                                let err = read_transaction(&malformed_tx).unwrap_err();
                                assert_eq!(err, expected_malformed);
                                assert!(!err.is_retryable());
                                assert_no_tool_name(&err);
                            }
                            _ => {
                                let not_tagged =
                                    read_transaction(b"not a midnight tx").unwrap_err();
                                assert_eq!(not_tagged, Error::NotTagged);
                                assert!(!not_tagged.is_retryable());

                                let too_large = read_transaction(&oversized_tx).unwrap_err();
                                assert_eq!(
                                    too_large,
                                    Error::TooLarge {
                                        size: DEFAULT_MAX_TRANSACTION_SIZE + 1,
                                        limit: DEFAULT_MAX_TRANSACTION_SIZE,
                                    }
                                );
                                assert!(!too_large.is_retryable());
                            }
                        }

                        // Follow up every caller with a valid decode to confirm
                        // errors in adjacent calls never disrupt the pool.
                        let (name, bytes, expected) = &user_cases[(caller + 1) % user_cases.len()];
                        let decoded = read_transaction(bytes).unwrap();
                        assert_eq!(&decoded, expected, "follow-up mismatch on {name}");
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }
    });
}
