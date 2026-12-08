//! Crate-internal contract and adversarial tests for the bounded worker pool
//! in [`super`] (issue #11).
//!
//! Intended to be wired into `src/contained.rs` as `#[cfg(test)] mod pool_tests;`.

use super::*;

use std::cell::Cell;
use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::{Arc, Barrier, Mutex, PoisonError, RwLock, mpsc};
use std::thread;
use std::time::Duration;

const TEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Serializes pool-wide structural assertions (worker reuse count and
/// simultaneous-wipeout barrier saturation) against other panic-heavy tests in
/// this module so their worker retirements do not distort each other.
static POOL_TEST_LOCK: RwLock<()> = RwLock::new(());

fn max_pool_workers() -> usize {
    thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .clamp(1, 8)
}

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

#[test]
fn repeated_panics_do_not_poison_or_deadlock_subsequent_valid_jobs() {
    run_with_timeout("repeated_panics_recovery", || {
        let _guard = POOL_TEST_LOCK
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let rounds = max_pool_workers() * 4;

        for i in 0..rounds {
            let err: Error = match i % 3 {
                0 => run_contained::<()>(READER_STACK, move || panic!("sequential boom"))
                    .unwrap_err(),
                1 => run_contained::<()>(READER_STACK, move || {
                    panic!("sequential formatted {i}");
                })
                .unwrap_err(),
                _ => run_contained::<()>(READER_STACK, move || std::panic::panic_any(i as u32))
                    .unwrap_err(),
            };

            let expected = match i % 3 {
                0 => Error::LedgerFailed("it panicked: sequential boom".into()),
                1 => Error::LedgerFailed(format!("it panicked: sequential formatted {i}")),
                _ => Error::LedgerFailed("it panicked".into()),
            };
            assert_eq!(err, expected, "round {i}");
            assert!(!err.is_retryable(), "round {i}");
            assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");
        }

        // Sequential valid jobs immediately after repeated panics.
        for i in 0..rounds {
            let value = run_contained(READER_STACK, move || Ok(i * 17 + 3)).unwrap();
            assert_eq!(value, i * 17 + 3, "sequential follow-up {i}");
        }

        // Concurrent valid wave immediately after repeated panics.
        let callers = 32;
        let barrier = Arc::new(Barrier::new(callers));
        let mut handles = Vec::with_capacity(callers);

        for i in 0..callers {
            let barrier = Arc::clone(&barrier);
            handles.push(
                thread::Builder::new()
                    .name(format!("post-panic-valid-{i}"))
                    .spawn(move || {
                        barrier.wait();
                        let value = run_contained(READER_STACK, move || Ok(i * 31 + 5)).unwrap();
                        assert_eq!(value, i * 31 + 5);
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }
    });
}

#[test]
fn panicking_worker_is_retired_and_does_not_leak_thread_local_state() {
    run_with_timeout("retire_panicked_worker_tls", || {
        thread_local! {
            static DIRTY_TLS: Cell<bool> = const { Cell::new(false) };
        }

        let _guard = POOL_TEST_LOCK
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let bound = max_pool_workers();
        let panicked_tids = Arc::new(Mutex::new(HashSet::new()));

        // Phase 1: sequential panics that dirty worker TLS.
        for i in 0..(bound * 2) {
            let tids = Arc::clone(&panicked_tids);
            let err: Error = run_contained::<()>(READER_STACK, move || {
                tids.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(thread::current().id());
                DIRTY_TLS.with(|flag| flag.set(true));
                panic!("dirty worker tls seq {i}");
            })
            .unwrap_err();
            assert_eq!(
                err,
                Error::LedgerFailed(format!("it panicked: dirty worker tls seq {i}"))
            );
            assert!(!err.is_retryable());
        }

        // Phase 2: concurrent panics that dirty worker TLS across the pool.
        let panic_callers = bound * 2;
        let panic_barrier = Arc::new(Barrier::new(panic_callers));
        let mut panic_handles = Vec::with_capacity(panic_callers);
        for i in 0..panic_callers {
            let tids = Arc::clone(&panicked_tids);
            let barrier = Arc::clone(&panic_barrier);
            panic_handles.push(
                thread::Builder::new()
                    .name(format!("tls-panic-{i}"))
                    .spawn(move || {
                        barrier.wait();
                        let err: Error = run_contained::<()>(READER_STACK, move || {
                            tids.lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(thread::current().id());
                            DIRTY_TLS.with(|flag| flag.set(true));
                            panic!("dirty worker tls conc {i}");
                        })
                        .unwrap_err();
                        assert_eq!(
                            err,
                            Error::LedgerFailed(format!("it panicked: dirty worker tls conc {i}"))
                        );
                    })
                    .unwrap(),
            );
        }
        for handle in panic_handles {
            handle.join().unwrap();
        }

        let retired_tids: HashSet<thread::ThreadId> = panicked_tids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert!(!retired_tids.is_empty());

        // Phase 3: subsequent concurrent and sequential valid jobs must never
        // observe dirty TLS or execute on a retired worker ThreadId.
        let valid_callers = bound * 4;
        let valid_barrier = Arc::new(Barrier::new(valid_callers));
        let retired = Arc::new(retired_tids);
        let mut valid_handles = Vec::with_capacity(valid_callers);

        for i in 0..valid_callers {
            let barrier = Arc::clone(&valid_barrier);
            let retired = Arc::clone(&retired);
            valid_handles.push(
                thread::Builder::new()
                    .name(format!("tls-check-{i}"))
                    .spawn(move || {
                        barrier.wait();
                        let (tid, was_dirty) = run_contained(READER_STACK, move || {
                            Ok((thread::current().id(), DIRTY_TLS.with(Cell::get)))
                        })
                        .unwrap();
                        assert!(
                            !was_dirty,
                            "valid job {i} observed leaked thread-local state from a panicked worker"
                        );
                        assert!(
                            !retired.contains(&tid),
                            "valid job {i} ran on retired panicked worker thread {tid:?}"
                        );
                    })
                    .unwrap(),
            );
        }

        for handle in valid_handles {
            handle.join().unwrap();
        }

        for i in 0..(bound * 2) {
            let (tid, was_dirty) = run_contained(READER_STACK, move || {
                Ok((thread::current().id(), DIRTY_TLS.with(Cell::get)))
            })
            .unwrap();
            assert!(!was_dirty, "sequential valid job {i} saw dirty TLS");
            assert!(
                !retired.contains(&tid),
                "sequential valid job {i} ran on retired worker thread {tid:?}"
            );
        }
    });
}

#[test]
fn concurrent_panics_mixed_with_valid_jobs_and_read_errors_preserve_exact_results() {
    run_with_timeout("concurrent_mixed_panics_valid", || {
        let _guard = POOL_TEST_LOCK
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let callers = 64;
        let barrier = Arc::new(Barrier::new(callers));
        let mut handles = Vec::with_capacity(callers);

        for caller in 0..callers {
            let barrier = Arc::clone(&barrier);
            handles.push(
                thread::Builder::new()
                    .name(format!("mixed-caller-{caller}"))
                    .spawn(move || {
                        barrier.wait();

                        for step in 0..4usize {
                            match (caller + step) % 4 {
                                0 => {
                                    let expected = caller * 1000 + step;
                                    let got =
                                        run_contained(READER_STACK, move || Ok(expected)).unwrap();
                                    assert_eq!(got, expected);
                                }
                                1 => {
                                    let err: Error = if caller.is_multiple_of(2) {
                                        run_contained::<()>(READER_STACK, move || {
                                            panic!("concurrent panic {caller}:{step}");
                                        })
                                        .unwrap_err()
                                    } else {
                                        run_contained::<()>(READER_STACK, move || {
                                            std::panic::panic_any((caller, step));
                                        })
                                        .unwrap_err()
                                    };
                                    let expected = if caller.is_multiple_of(2) {
                                        Error::LedgerFailed(format!(
                                            "it panicked: concurrent panic {caller}:{step}"
                                        ))
                                    } else {
                                        Error::LedgerFailed("it panicked".into())
                                    };
                                    assert_eq!(err, expected);
                                    assert!(!err.is_retryable());
                                }
                                2 => {
                                    let err: Error = run_contained::<()>(READER_STACK, move || {
                                        Err(ReadError::Malformed(format!(
                                            "bad bytes {caller}:{step}"
                                        )))
                                    })
                                    .unwrap_err();
                                    assert_eq!(
                                        err,
                                        Error::Malformed(format!("bad bytes {caller}:{step}"))
                                    );
                                    assert!(!err.is_retryable());
                                }
                                _ => {
                                    let err: Error = run_contained::<()>(READER_STACK, move || {
                                        Err(ReadError::LimitExceeded(format!(
                                            "limit hit {caller}:{step}"
                                        )))
                                    })
                                    .unwrap_err();
                                    assert_eq!(
                                        err,
                                        Error::LimitExceeded(format!("limit hit {caller}:{step}"))
                                    );
                                    assert!(!err.is_retryable());
                                }
                            }
                        }
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }

        // Confirm full pool health after the concurrent storm.
        let follow_up_callers = 32;
        let follow_up_barrier = Arc::new(Barrier::new(follow_up_callers));
        let mut follow_up = Vec::with_capacity(follow_up_callers);
        for i in 0..follow_up_callers {
            let barrier = Arc::clone(&follow_up_barrier);
            follow_up.push(
                thread::Builder::new()
                    .name(format!("mixed-followup-{i}"))
                    .spawn(move || {
                        barrier.wait();
                        let val = run_contained(READER_STACK, move || Ok(i + 99)).unwrap();
                        assert_eq!(val, i + 99);
                    })
                    .unwrap(),
            );
        }
        for handle in follow_up {
            handle.join().unwrap();
        }
    });
}

#[test]
fn all_workers_panicking_simultaneously_still_drains_queued_callers() {
    run_with_timeout("simultaneous_wipeout_drains_queue", || {
        let _guard = POOL_TEST_LOCK
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let bound = max_pool_workers();

        let all_occupied = Arc::new(Barrier::new(bound + 1));
        let release_panics = Arc::new(Barrier::new(bound + 1));

        let mut panic_handles = Vec::with_capacity(bound);
        for i in 0..bound {
            let occupied = Arc::clone(&all_occupied);
            let release = Arc::clone(&release_panics);
            panic_handles.push(
                thread::Builder::new()
                    .name(format!("wipeout-panic-{i}"))
                    .spawn(move || {
                        let err: Error = run_contained::<()>(READER_STACK, move || {
                            occupied.wait();
                            release.wait();
                            panic!("pool wipeout {i}");
                        })
                        .unwrap_err();
                        assert_eq!(
                            err,
                            Error::LedgerFailed(format!("it panicked: pool wipeout {i}"))
                        );
                        assert!(!err.is_retryable());
                    })
                    .unwrap(),
            );
        }

        // Wait until every worker slot in the pool is actively occupied.
        all_occupied.wait();

        // Queue valid callers behind the completely saturated pool.
        let queued_count = bound * 4;
        let mut queued_handles = Vec::with_capacity(queued_count);
        for i in 0..queued_count {
            queued_handles.push(
                thread::Builder::new()
                    .name(format!("wipeout-queued-{i}"))
                    .spawn(move || {
                        let value = run_contained(READER_STACK, move || Ok(i * 13 + 7)).unwrap();
                        assert_eq!(value, i * 13 + 7);
                    })
                    .unwrap(),
            );
        }

        // Give queued callers a moment to enqueue while all workers are busy.
        thread::sleep(Duration::from_millis(20));

        // Release all active workers to panic simultaneously.
        release_panics.wait();

        for handle in panic_handles {
            handle.join().unwrap();
        }
        for handle in queued_handles {
            handle.join().unwrap();
        }
    });
}

#[test]
fn many_concurrent_callers_reuse_bounded_workers_without_deadlock() {
    run_with_timeout("reuse_bounded_workers", || {
        let _guard = POOL_TEST_LOCK
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let bound = max_pool_workers();
        let callers = 64;
        let steps_per_caller = 4usize;
        let total_jobs = callers * steps_per_caller;

        let barrier = Arc::new(Barrier::new(callers));
        let seen_tids = Arc::new(Mutex::new(HashSet::new()));
        let mut handles = Vec::with_capacity(callers);

        for caller in 0..callers {
            let barrier = Arc::clone(&barrier);
            let seen_tids = Arc::clone(&seen_tids);
            handles.push(
                thread::Builder::new()
                    .name(format!("reuse-caller-{caller}"))
                    .spawn(move || {
                        barrier.wait();
                        for step in 0..steps_per_caller {
                            let (got_caller, got_step, tid, name) =
                                run_contained(READER_STACK, move || {
                                    let current = thread::current();
                                    Ok((
                                        caller,
                                        step,
                                        current.id(),
                                        current.name().map(str::to_owned),
                                    ))
                                })
                                .unwrap();
                            assert_eq!((got_caller, got_step), (caller, step));
                            assert_eq!(
                                name.as_deref(),
                                Some("midnight-decoding"),
                                "worker thread must be named `midnight-decoding`"
                            );
                            seen_tids
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(tid);
                        }
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }

        let distinct_workers = seen_tids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        // Allow small slack (+8) only in case unrelated unit tests in the same
        // test binary panicked and retired a worker during this run.
        let allowed_distinct = bound + 8;
        assert!(
            (1..=allowed_distinct).contains(&distinct_workers),
            "expected {total_jobs} jobs to reuse at most {allowed_distinct} worker threads \
             (pool bound {bound}), but saw {distinct_workers} distinct ThreadIds"
        );
    });
}

#[test]
fn deep_recursion_on_reused_and_replacement_workers_uses_64_mib_stack() {
    run_with_timeout("deep_recursion_after_panics", || {
        fn recurse(depth: usize) -> usize {
            let buf = [depth as u8; 4096];
            let acc = std::hint::black_box(buf[0]) as usize;
            if depth == 0 {
                acc
            } else {
                acc + recurse(depth - 1)
            }
        }

        let _guard = POOL_TEST_LOCK
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let bound = max_pool_workers();

        // Force worker retirement so replacement workers must be spawned.
        for i in 0..(bound + 2) {
            let err: Error = run_contained::<()>(READER_STACK, move || {
                panic!("retire before deep recursion {i}");
            })
            .unwrap_err();
            assert_eq!(
                err,
                Error::LedgerFailed(format!("it panicked: retire before deep recursion {i}"))
            );
        }

        // Caller threads have only a 256 KiB stack; 256 frames of 4 KiB each
        // (> 1 MiB) would overflow if executed inline or on an undersized stack.
        let callers = 16;
        let barrier = Arc::new(Barrier::new(callers));
        let mut handles = Vec::with_capacity(callers);

        for i in 0..callers {
            let barrier = Arc::clone(&barrier);
            handles.push(
                thread::Builder::new()
                    .name(format!("tiny-caller-{i}"))
                    .stack_size(256 << 10)
                    .spawn(move || {
                        barrier.wait();
                        let sum = run_contained(READER_STACK, move || Ok(recurse(256))).unwrap();
                        assert!(sum > 0);
                    })
                    .unwrap(),
            );
        }

        for handle in handles {
            handle.join().unwrap();
        }
    });
}

#[test]
#[cfg(target_pointer_width = "64")]
fn worker_thread_spawn_failure_returns_retryable_unavailable_without_breaking_pool() {
    run_with_timeout("spawn_failure_recovery", || {
        let _guard = POOL_TEST_LOCK
            .read()
            .unwrap_or_else(PoisonError::into_inner);

        // No 64-bit host can map a 1 PiB stack, so starting a thread with this
        // stack size must fail with retryable `Error::Unavailable`.
        for i in 0..4 {
            let result: Result<(), Error> = run_contained(1 << 50, move || {
                unreachable!("thread with 1 PiB stack must not start (attempt {i})")
            });
            let err = result.unwrap_err();
            assert!(
                matches!(err, Error::Unavailable(_)),
                "attempt {i}: expected Unavailable, got {err:?}"
            );
            assert!(err.is_retryable(), "attempt {i}: {err:?}");
            assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");
        }

        // Concurrent spawn failures must also fail cleanly without poisoning
        // or exhausting the regular 64 MiB worker pool.
        let callers = 8;
        let barrier = Arc::new(Barrier::new(callers));
        let mut handles = Vec::with_capacity(callers);
        for i in 0..callers {
            let barrier = Arc::clone(&barrier);
            handles.push(
                thread::Builder::new()
                    .name(format!("spawn-fail-{i}"))
                    .spawn(move || {
                        barrier.wait();
                        let err: Error = run_contained::<()>(1 << 50, move || {
                            unreachable!("1 PiB stack thread must not start ({i})")
                        })
                        .unwrap_err();
                        assert!(matches!(err, Error::Unavailable(_)), "{err:?}");
                        assert!(err.is_retryable(), "{err:?}");
                    })
                    .unwrap(),
            );
        }
        for handle in handles {
            handle.join().unwrap();
        }

        // Regular pooled jobs must still succeed immediately afterward.
        let value = run_contained(READER_STACK, move || Ok(42u32)).unwrap();
        assert_eq!(value, 42);
    });
}
