//! Thread containment for running upstream ledger decoders safely.
//!
//! Upstream Midnight deserializers recurse with nesting depth and can panic on
//! hostile or unexpected input. Running each decode on a dedicated thread with
//! a large stack prevents overflowing the caller's stack and converts panics
//! into [`Error::LedgerFailed`]. Catching panics requires stack unwinding, so
//! a binary built with `panic = "abort"` exits on an upstream panic instead.

use std::any::Any;
use std::thread;

use crate::Error;

/// Stack size of the dedicated reader thread (64 MiB).
///
/// The upstream deserializer recurses once per nesting level, up to roughly
/// 250 levels in release builds. A 64 MiB stack handles the deepest nesting
/// the upstream deserializer accepts without touching the caller's stack.
pub(crate) const READER_STACK: usize = 64 << 20;

/// Runs `read` on a dedicated scoped thread with a `stack`-byte stack, turning
/// panics into [`Error::LedgerFailed`] and thread spawn failures into
/// [`Error::Unavailable`].
pub(crate) fn run_contained<T: Send>(
    stack: usize,
    read: impl FnOnce() -> Result<T, String> + Send,
) -> Result<T, Error> {
    thread::scope(|scope| {
        let reader = thread::Builder::new()
            .name("midnight-decoding".into())
            .stack_size(stack)
            .spawn_scoped(scope, read)
            .map_err(|error| {
                Error::Unavailable(format!("cannot start a thread to read it: {error}"))
            })?;

        match reader.join() {
            Ok(result) => result.map_err(Error::Malformed),
            Err(panic) => Err(Error::LedgerFailed(panic_message(panic.as_ref()))),
        }
    })
}

/// Runs `f` inline on the current thread while catching any unwinding panic and
/// converting it into [`Error::LedgerFailed`].
///
/// Used for bounded, non-recursive upstream operations (such as deserializing
/// and decrypting a flat `CoinCiphertext`) where spawning a dedicated 64 MiB
/// stack thread per call is unnecessary.
#[cfg(any(feature = "ledger-8", feature = "ledger-9", test))]
pub(crate) fn catch_panic<T>(f: impl FnOnce() -> T) -> Result<T, Error> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .map_err(|panic| Error::LedgerFailed(panic_message(panic.as_ref())))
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
}
