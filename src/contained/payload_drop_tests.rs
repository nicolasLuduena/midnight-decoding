//! A panic whose payload also panics when dropped is still an upstream panic:
//! the caller gets a deterministic `Error::LedgerFailed`, and the worker pool
//! keeps serving later decodes.

use super::*;

use std::sync::mpsc;
use std::time::Duration;

/// A panic payload whose destructor panics again.
struct PanicsOnDrop;

impl Drop for PanicsOnDrop {
    fn drop(&mut self) {
        panic!("payload destructor boom");
    }
}

#[test]
fn a_panic_payload_that_panics_on_drop_returns_ledger_failed_and_keeps_the_pool_alive() {
    // A pool of its own, so other tests' workers cannot mask a lost slot.
    let stack = READER_STACK + 4096;
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        // More rounds than any pool has workers: a slot lost per round would
        // leave the last valid decode queued forever.
        for _ in 0..=MAX_WORKERS {
            let result: Result<(), Error> =
                run_contained(stack, || std::panic::panic_any(PanicsOnDrop));
            assert_eq!(result, Err(Error::LedgerFailed("it panicked".into())));
        }
        let after = run_contained(stack, || Ok(7u8));
        let _ = done.send(after);
    });

    let after = finished
        .recv_timeout(Duration::from_secs(60))
        .expect("the pool stopped serving decodes");
    assert_eq!(after, Ok(7));
}
