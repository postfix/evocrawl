//! Phase-1 risk spike (functional): prove rquickjs bounds a hostile script.
//!
//! Only compiled with `--features jstier4_qjs`. Each eval runs on a watchdog thread so a
//! regression (the bound failing to fire) surfaces as a *timeout failure*, never a hang.

#![cfg(feature = "jstier4_qjs")]

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use evocrawl::qjs::{BoundedOutcome, run_with_stack_limit, run_with_time_limit};

/// Run `f` on a separate thread; fail the test if it does not finish within `watchdog`.
fn with_watchdog<T, F>(watchdog: Duration, f: F) -> T
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(watchdog)
        .expect("bounded QuickJS eval did not terminate within the watchdog — it HUNG")
}

#[test]
fn interrupt_handler_kills_infinite_loop() {
    let outcome = with_watchdog(Duration::from_secs(5), || {
        // 50 ms interrupt budget against an infinite loop.
        run_with_time_limit("while (true) {}", Duration::from_millis(50))
    });
    match outcome {
        BoundedOutcome::Bounded(msg) => {
            assert!(!msg.is_empty(), "expected engine error text");
        }
        BoundedOutcome::Completed => {
            panic!("infinite loop 'completed' — set_interrupt_handler did not bound it")
        }
    }
}

#[test]
fn stack_limit_bounds_deep_recursion() {
    let outcome = with_watchdog(Duration::from_secs(10), || {
        // Unbounded recursion under a 256 KiB JS stack cap.
        run_with_stack_limit("function r(){ return 1 + r(); } r();", 256 * 1024)
    });
    match outcome {
        BoundedOutcome::Bounded(msg) => {
            assert!(!msg.is_empty(), "expected engine error text");
        }
        BoundedOutcome::Completed => {
            panic!("infinite recursion 'completed' — set_max_stack_size did not bound it")
        }
    }
}
