//! Thread containment for running upstream ledger decoders safely.
//!
//! Upstream Midnight deserializers recurse with nesting depth and can panic on
//! hostile or unexpected input. Each decode runs on a 64 MiB-stack decoder
//! thread, so deep nesting cannot overflow the caller's stack, and panics
//! become [`Error::LedgerFailed`]. Catching panics requires stack unwinding, so
//! a binary built with `panic = "abort"` exits on an upstream panic instead.
//!
//! Decoder threads come from a lazily grown pool with at most
//! [`available_parallelism`](thread::available_parallelism) workers (clamped
//! to `1..=8`) per stack size, so many concurrent callers cannot exhaust OS
//! thread or memory-map limits, and a decode does not pay for creating a
//! thread. Callers beyond the bound wait in a queue. A worker that catches a
//! panic retires instead of taking another job, so thread-local state an
//! upstream crate left behind mid-panic never reaches a later decode. A
//! replacement starts when queued work needs one. A worker idle for
//! [`IDLE_TTL`] exits too, returning the stack pages a deep decode touched.
//!
//! System transactions go through the same pool. One upstream
//! `tagged_deserialize` call reads the whole system transaction, so the
//! containment has to be chosen before the variant is known. Some variants,
//! such as `OverwriteParameters`, carry nested upstream structures, so no
//! lighter containment is safe for every input.

use std::any::Any;
use std::collections::VecDeque;
use std::io;
use std::num::NonZeroUsize;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use crate::Error;

/// Stack size of each pooled decoder thread (64 MiB).
///
/// The upstream deserializer recurses once per nesting level, up to roughly
/// 250 levels in release builds. A 64 MiB stack handles the deepest nesting
/// the upstream deserializer accepts without touching the caller's stack.
pub(crate) const READER_STACK: usize = 64 << 20;

/// Upper bound on decoder threads per stack size, whatever the host's
/// parallelism.
const MAX_WORKERS: usize = 8;

/// Name of every decoder thread.
const WORKER_NAME: &str = "midnight-decoding";

/// How long a worker waits for a job before exiting.
///
/// A deep decode leaves stack pages resident for as long as its thread lives,
/// so idle workers exit rather than hold up to [`READER_STACK`] each.
const IDLE_TTL: Duration = Duration::from_secs(30);

/// Internal error returned by a reader running inside [`run_contained`].
#[derive(Debug)]
pub(crate) enum ReadError {
    /// Deserialization or structural validation failed because the input bytes
    /// are corrupt or invalid.
    Malformed(String),
    /// Reading stopped because the transaction crossed a configured limit.
    LimitExceeded(String),
}

impl ReadError {
    fn into_error(self) -> Error {
        match self {
            Self::Malformed(reason) => Error::Malformed(reason),
            Self::LimitExceeded(reason) => Error::LimitExceeded(reason),
        }
    }
}

impl From<String> for ReadError {
    fn from(reason: String) -> Self {
        Self::Malformed(reason)
    }
}

impl From<&str> for ReadError {
    fn from(reason: &str) -> Self {
        Self::Malformed(reason.to_string())
    }
}

/// Runs `read` on a pooled decoder thread with a `stack`-byte stack and waits
/// for its result, turning panics into [`Error::LedgerFailed`] and failures to
/// start a decoder thread into [`Error::Unavailable`].
///
/// `read` must own everything it uses, because a pooled thread outlives the
/// call. Callers copy the input bytes into the closure.
pub(crate) fn run_contained<T: Send + 'static>(
    stack: usize,
    read: impl FnOnce() -> Result<T, ReadError> + Send + 'static,
) -> Result<T, Error> {
    pool_for(stack).run(read)
}

/// What a worker does after finishing a job.
enum Done {
    /// Take the next job.
    Continue,
    /// Exit the thread; the job panicked and the worker already left the pool.
    Retire,
}

/// A queued decode. It runs on a worker and reports whether that worker must
/// retire.
type Job = Box<dyn FnOnce(&Arc<Pool>) -> Done + Send>;

/// A bounded set of reusable decoder threads that share one stack size.
struct Pool {
    /// Stack size, in bytes, of every worker.
    stack: usize,
    /// Most workers alive at once.
    max_workers: usize,
    /// How long an idle worker waits for a job before exiting.
    idle_ttl: Duration,
    /// Starts one worker thread; tests substitute one that fails.
    start: fn(&Arc<Pool>) -> io::Result<()>,
    /// Queue and worker counts.
    state: Mutex<State>,
    /// Wakes idle workers when a job is queued.
    work_ready: Condvar,
}

/// Mutable pool state, guarded by [`Pool::state`].
#[derive(Default)]
struct State {
    /// Jobs waiting for a worker.
    queue: VecDeque<Job>,
    /// Workers alive and still in the pool (busy or idle).
    workers: usize,
    /// Workers waiting on [`Pool::work_ready`].
    idle: usize,
}

/// Returns the pool for `stack`-byte workers, creating it on first use.
fn pool_for(stack: usize) -> Arc<Pool> {
    static POOLS: Mutex<Vec<Arc<Pool>>> = Mutex::new(Vec::new());

    let mut pools = POOLS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(pool) = pools.iter().find(|pool| pool.stack == stack) {
        return Arc::clone(pool);
    }
    let max_workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .clamp(1, MAX_WORKERS);
    let pool = Arc::new(Pool::new(stack, max_workers, IDLE_TTL, Pool::spawn_thread));
    pools.push(Arc::clone(&pool));
    pool
}

impl Pool {
    fn new(
        stack: usize,
        max_workers: usize,
        idle_ttl: Duration,
        start: fn(&Arc<Pool>) -> io::Result<()>,
    ) -> Self {
        Self {
            stack,
            max_workers,
            idle_ttl,
            start,
            state: Mutex::new(State::default()),
            work_ready: Condvar::new(),
        }
    }

    /// Runs `read` on one of this pool's workers and waits for its result.
    /// See [`run_contained`].
    fn run<T: Send + 'static>(
        self: &Arc<Self>,
        read: impl FnOnce() -> Result<T, ReadError> + Send + 'static,
    ) -> Result<T, Error> {
        let (sender, receiver) = mpsc::sync_channel(1);
        let job: Job = Box::new(move |pool: &Arc<Pool>| {
            let result = panic::catch_unwind(AssertUnwindSafe(read)).map_err(ledger_failed);
            let panicked = result.is_err();
            if panicked {
                // Leave the pool before answering, so the caller's next decode
                // never counts on this thread.
                pool.retire_worker();
            }
            // The caller blocks on the receiver until this send, so it cannot
            // fail.
            let _ = sender.send(result);
            if panicked {
                Done::Retire
            } else {
                Done::Continue
            }
        });

        self.submit(job)?;

        match receiver.recv() {
            Ok(Ok(result)) => result.map_err(ReadError::into_error),
            Ok(Err(error)) => Err(error),
            // The job was dropped without answering: the pool lost its last
            // worker and no replacement could start.
            Err(mpsc::RecvError) => Err(Error::Unavailable(
                "the decoder thread stopped before reading it".into(),
            )),
        }
    }

    /// Locks the pool state. No code panics while holding the lock, so a
    /// poisoned lock still holds consistent state.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `job`, starting a worker for it when no idle worker will take
    /// it and the pool is below its bound.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] if a worker was needed, none could start, and no
    /// other worker is alive to take the job later.
    fn submit(self: &Arc<Self>, job: Job) -> Result<(), Error> {
        let mut state = self.lock();
        state.queue.push_back(job);
        if state.queue.len() <= state.idle {
            self.work_ready.notify_one();
            return Ok(());
        }
        if state.workers >= self.max_workers {
            // A busy worker takes it when done.
            return Ok(());
        }
        match (self.start)(self) {
            Ok(()) => {
                state.workers += 1;
                Ok(())
            }
            // Busy workers will still drain the queue.
            Err(_) if state.workers > 0 => Ok(()),
            Err(error) => {
                let unrun = state.queue.pop_back();
                drop(state);
                drop(unrun);
                Err(Error::Unavailable(format!(
                    "cannot start a thread to read it: {error}"
                )))
            }
        }
    }

    /// Removes the calling worker from the pool before it exits, starting a
    /// replacement if queued jobs would otherwise wait for nobody.
    fn retire_worker(self: &Arc<Self>) {
        let mut state = self.lock();
        state.workers = state.workers.saturating_sub(1);
        if state.queue.len() <= state.idle {
            return;
        }
        if (self.start)(self).is_ok() {
            state.workers += 1;
        } else if state.workers == 0 {
            // No thread will ever run these jobs. Dropping them wakes their
            // callers with `Error::Unavailable`.
            let unrun = std::mem::take(&mut state.queue);
            drop(state);
            drop(unrun);
        }
    }

    /// Spawns one detached worker thread for `pool`. The caller counts it in
    /// [`State::workers`] on success.
    fn spawn_thread(pool: &Arc<Pool>) -> io::Result<()> {
        let worker = Arc::clone(pool);
        thread::Builder::new()
            .name(WORKER_NAME.into())
            .stack_size(pool.stack)
            .spawn(move || worker.work())
            .map(drop)
    }

    /// Worker loop: runs queued jobs until one panics or none arrives within
    /// [`Pool::idle_ttl`].
    fn work(self: Arc<Self>) {
        while let Some(job) = self.next_job() {
            if let Done::Retire = job(&self) {
                return;
            }
        }
    }

    /// Blocks until a job is queued and takes it, or returns `None` after
    /// leaving the pool when none arrives within [`Pool::idle_ttl`].
    fn next_job(&self) -> Option<Job> {
        let mut state = self.lock();
        let mut timed_out = false;
        loop {
            if let Some(job) = state.queue.pop_front() {
                return Some(job);
            }
            // The queue was just found empty under the lock, so a job queued
            // for this worker cannot be stranded by its exit.
            if timed_out {
                state.workers = state.workers.saturating_sub(1);
                return None;
            }
            state.idle += 1;
            let (next, wait) = self
                .work_ready
                .wait_timeout(state, self.idle_ttl)
                .unwrap_or_else(PoisonError::into_inner);
            state = next;
            state.idle = state.idle.saturating_sub(1);
            timed_out = wait.timed_out();
        }
    }
}

/// Runs a raw-byte limit `check` inline on the caller's thread, catching any
/// panic as [`catch_panic`] does.
///
/// Callers run the bounded, non-recursive pre-decode checks here before
/// copying the input for a decoder thread, so hostile inputs those checks
/// refuse are neither copied nor queued behind other decodes. The checks
/// iterate rather than recurse, so the caller's stack is enough.
#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
pub(crate) fn check_inline(check: impl FnOnce() -> Result<(), ReadError>) -> Result<(), Error> {
    catch_panic(check)?.map_err(ReadError::into_error)
}

/// Runs `f` inline on the current thread while catching any unwinding panic and
/// converting it into [`Error::LedgerFailed`].
///
/// Used for bounded, non-recursive upstream operations (such as deserializing
/// and decrypting a flat `CoinCiphertext`) where a 64 MiB-stack decoder
/// thread is unnecessary.
#[cfg(any(feature = "ledger-8", feature = "ledger-9", test))]
pub(crate) fn catch_panic<T>(f: impl FnOnce() -> T) -> Result<T, Error> {
    panic::catch_unwind(AssertUnwindSafe(f)).map_err(ledger_failed)
}

/// Converts a caught panic payload into [`Error::LedgerFailed`].
///
/// Drops the payload under its own panic catch: a payload whose destructor
/// panics would otherwise unwind the worker outside the job's catch and lose
/// the caller's answer. A second payload from that destructor is leaked, not
/// dropped, so the chain ends there.
fn ledger_failed(panic: Box<dyn Any + Send>) -> Error {
    let message = panic_message(panic.as_ref());
    if let Err(again) = panic::catch_unwind(AssertUnwindSafe(move || drop(panic))) {
        std::mem::forget(again);
    }
    Error::LedgerFailed(message)
}

/// Extracts a human-readable message from a caught thread panic payload.
fn panic_message(panic: &(dyn Any + Send)) -> String {
    match panic
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| panic.downcast_ref::<String>().cloned())
    {
        Some(message) => format!("it panicked: {message}"),
        None => "it panicked".into(),
    }
}

#[cfg(test)]
mod payload_drop_tests;
#[cfg(test)]
mod pool_lifecycle_tests;
#[cfg(test)]
mod pool_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_reader_thread_that_cannot_start_returns_retryable_unavailable() {
        // No host can map a 1 PiB stack, so spawning the thread fails.
        let result: Result<(), Error> =
            run_contained(1 << 50, || unreachable!("the thread does not start"));

        assert!(
            matches!(&result, Err(Error::Unavailable(why)) if why.contains("thread")),
            "{result:?}"
        );
        let err = result.unwrap_err();
        assert!(err.is_retryable());
        assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");
    }

    #[test]
    fn a_panic_inside_a_reader_returns_ledger_failed() {
        let str_panic: Result<(), Error> = run_contained(READER_STACK, || panic!("no such node"));
        let err = str_panic.unwrap_err();
        assert_eq!(err, Error::LedgerFailed("it panicked: no such node".into()));
        assert!(!err.is_retryable());

        let string_panic: Result<(), Error> = run_contained(READER_STACK, || panic!("boom {}", 42));
        assert_eq!(
            string_panic,
            Err(Error::LedgerFailed("it panicked: boom 42".into()))
        );

        let non_string_panic: Result<(), Error> =
            run_contained(READER_STACK, || std::panic::panic_any(123u32));
        assert_eq!(
            non_string_panic,
            Err(Error::LedgerFailed("it panicked".into()))
        );
    }

    #[test]
    fn deep_recursion_runs_on_reader_stack_without_overflowing_caller() {
        fn recurse(depth: usize) -> usize {
            let buf = [depth as u8; 4096];
            let acc = std::hint::black_box(buf[0]) as usize;
            if depth == 0 {
                acc
            } else {
                acc + recurse(depth - 1)
            }
        }

        // Caller thread has only a 256 KiB stack; 256 frames of 4 KiB each
        // (> 1 MiB) would overflow it if executed inline.
        let caller = thread::Builder::new()
            .name("tiny-caller".into())
            .stack_size(256 << 10)
            .spawn(|| run_contained(READER_STACK, || Ok(recurse(256))))
            .unwrap();

        let sum = caller.join().unwrap().unwrap();
        assert!(sum > 0);
    }

    #[test]
    fn catch_panic_turns_an_inline_panic_into_ledger_failed() {
        let ok = catch_panic(|| 42u32).unwrap();
        assert_eq!(ok, 42);

        let err = catch_panic::<()>(|| panic!("inline upstream boom")).unwrap_err();
        assert_eq!(
            err,
            Error::LedgerFailed("it panicked: inline upstream boom".into())
        );
        assert!(!err.is_retryable());
        assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");
    }

    #[test]
    fn run_contained_maps_read_error_variants_to_malformed_and_limit_exceeded() {
        let malformed: Error = run_contained::<()>(READER_STACK, || {
            Err(ReadError::from("unexpected trailing byte"))
        })
        .unwrap_err();
        assert_eq!(
            malformed,
            Error::Malformed("unexpected trailing byte".into())
        );
        assert!(!malformed.is_retryable());

        let malformed_owned: Error = run_contained::<()>(READER_STACK, || {
            Err(ReadError::from(String::from("bad bytes")))
        })
        .unwrap_err();
        assert_eq!(malformed_owned, Error::Malformed("bad bytes".into()));

        let limit: Error = run_contained::<()>(READER_STACK, || {
            Err(ReadError::LimitExceeded("too many items".into()))
        })
        .unwrap_err();
        assert_eq!(limit, Error::LimitExceeded("too many items".into()));
        assert!(!limit.is_retryable());
        assert!(limit.to_string().contains("too many items"), "{limit}");
        assert!(
            !limit.to_string().to_lowercase().contains("oura"),
            "{limit}"
        );
    }
}
