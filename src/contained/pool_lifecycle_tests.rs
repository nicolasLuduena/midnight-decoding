//! Pool lifecycle paths the public entry points cannot reach on demand: idle
//! workers exiting, and worker threads that fail to start while other workers
//! are alive or retiring.

use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const SMALL_STACK: usize = 1 << 20;
const WAIT: Duration = Duration::from_secs(30);

fn workers(pool: &Pool) -> usize {
    pool.lock().workers
}

fn queued(pool: &Pool) -> usize {
    pool.lock().queue.len()
}

/// Polls `condition` until it holds, failing the test after [`WAIT`].
fn eventually(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < WAIT, "timed out waiting until {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Runs `read` on `pool` from a helper thread, returning the receiver of its
/// result.
fn run_in_background<T: Send + 'static>(
    pool: &Arc<Pool>,
    read: impl FnOnce() -> Result<T, ReadError> + Send + 'static,
) -> mpsc::Receiver<Result<T, Error>> {
    let pool = Arc::clone(pool);
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(pool.run(read));
    });
    receiver
}

/// A job that tells the test it has started, then waits for the test to
/// release it.
fn held_job(
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
) -> impl FnOnce() -> Result<(), ReadError> + Send + 'static {
    move || {
        let _ = started.send(());
        let _ = release.recv_timeout(WAIT);
        Ok(())
    }
}

#[test]
fn an_idle_worker_exits_and_a_later_job_starts_a_fresh_one() {
    let pool = Arc::new(Pool::new(
        SMALL_STACK,
        2,
        Duration::from_millis(50),
        Pool::spawn_thread,
    ));

    let first = pool.run(|| Ok(thread::current().id())).unwrap();
    eventually("the idle worker leaves the pool", || workers(&pool) == 0);

    let second = pool.run(|| Ok(thread::current().id())).unwrap();
    assert_ne!(first, second, "the second job ran on the exited worker");
}

/// Starts the first worker thread of a test's pool and refuses every later one.
macro_rules! first_start_only {
    () => {{
        fn start(pool: &Arc<Pool>) -> io::Result<()> {
            static STARTS: AtomicUsize = AtomicUsize::new(0);
            if STARTS.fetch_add(1, Ordering::SeqCst) == 0 {
                Pool::spawn_thread(pool)
            } else {
                Err(io::Error::other("no more threads"))
            }
        }
        start
    }};
}

#[test]
fn a_job_whose_worker_cannot_start_waits_for_a_busy_worker() {
    let pool = Arc::new(Pool::new(SMALL_STACK, 2, WAIT, first_start_only!()));

    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let busy = run_in_background(&pool, held_job(started, released));
    has_started.recv_timeout(WAIT).unwrap();

    let waiting = run_in_background(&pool, || Ok(7u8));
    eventually("the second job is queued", || queued(&pool) == 1);
    assert_eq!(workers(&pool), 1);

    release.send(()).unwrap();
    assert_eq!(busy.recv_timeout(WAIT).unwrap(), Ok(()));
    assert_eq!(waiting.recv_timeout(WAIT).unwrap(), Ok(7));
}

#[test]
fn a_worker_retiring_with_a_queued_job_starts_a_counted_replacement() {
    let pool = Arc::new(Pool::new(SMALL_STACK, 1, WAIT, Pool::spawn_thread));

    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let panicking = run_in_background(&pool, move || -> Result<(), ReadError> {
        let _ = started.send(());
        let _ = released.recv_timeout(WAIT);
        panic!("retire with work queued");
    });
    has_started.recv_timeout(WAIT).unwrap();

    let queued_job = run_in_background(&pool, || Ok(thread::current().id()));
    eventually("the second job is queued", || queued(&pool) == 1);

    release.send(()).unwrap();
    assert_eq!(
        panicking.recv_timeout(WAIT).unwrap(),
        Err(Error::LedgerFailed(
            "it panicked: retire with work queued".into()
        ))
    );
    let replacement = queued_job.recv_timeout(WAIT).unwrap().unwrap();

    // The replacement is the pool's one worker: it stays counted and takes
    // the next job too.
    assert_eq!(workers(&pool), 1);
    assert_eq!(pool.run(|| Ok(thread::current().id())), Ok(replacement));
}

#[test]
fn a_queued_job_gets_unavailable_when_the_last_worker_retires_unreplaced() {
    let pool = Arc::new(Pool::new(SMALL_STACK, 2, WAIT, first_start_only!()));

    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let panicking = run_in_background(&pool, move || -> Result<(), ReadError> {
        let _ = started.send(());
        let _ = released.recv_timeout(WAIT);
        panic!("last worker boom");
    });
    has_started.recv_timeout(WAIT).unwrap();

    let stranded = run_in_background(&pool, || Ok(7u8));
    eventually("the second job is queued", || queued(&pool) == 1);

    release.send(()).unwrap();
    assert_eq!(
        panicking.recv_timeout(WAIT).unwrap(),
        Err(Error::LedgerFailed("it panicked: last worker boom".into()))
    );
    let error = stranded.recv_timeout(WAIT).unwrap().unwrap_err();
    assert!(matches!(error, Error::Unavailable(_)), "{error:?}");
    assert!(error.is_retryable());
    assert_eq!(workers(&pool), 0);
    assert_eq!(queued(&pool), 0);
}
