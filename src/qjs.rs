//! Phase-1 risk spike (feature `jstier4_qjs`): a *functional* proof that rquickjs can bound
//! a hostile script. This is the seed of the Tier-4 bounded-QuickJS logic sandbox (Phase 7):
//!
//! - [`run_with_time_limit`] installs `set_interrupt_handler`; a `while(true){}` is killed by
//!   an uncatchable exception and control returns to Rust — it does not hang.
//! - [`run_with_stack_limit`] installs `set_max_stack_size`; unbounded recursion overflows the
//!   *JS* stack and returns an error instead of crashing the host or hanging.
//!
//! IMPORTANT: the crate never enables rquickjs `rust-alloc`/`allocator` — doing so silently
//! turns `set_memory_limit` into a no-op (documented upstream).

use std::time::{Duration, Instant};

use rquickjs::{Context, Runtime};

/// Outcome of a bounded QuickJS evaluation.
#[derive(Debug)]
pub enum BoundedOutcome {
    /// The script ran to completion (no bound fired).
    Completed,
    /// A bound fired: the engine raised an error and returned control to Rust. Carries the
    /// engine's error text for evidence.
    Bounded(String),
}

/// Evaluate `script` under a wall-clock interrupt deadline.
///
/// The interrupt handler returns `true` once `budget` elapses, which raises an uncatchable
/// exception in the engine and unwinds back to Rust — so an infinite loop terminates as
/// [`BoundedOutcome::Bounded`] rather than hanging.
pub fn run_with_time_limit(script: &str, budget: Duration) -> BoundedOutcome {
    let rt = Runtime::new().expect("create quickjs runtime");
    let deadline = Instant::now() + budget;
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    let ctx = Context::full(&rt).expect("create quickjs context");
    ctx.with(|ctx| match ctx.eval::<(), _>(script) {
        Ok(()) => BoundedOutcome::Completed,
        Err(e) => BoundedOutcome::Bounded(format!("{e}")),
    })
}

/// Evaluate `script` under a hard maximum JS stack size (bytes).
///
/// Unbounded recursion overflows the JS stack; QuickJS's stack-overflow check throws before
/// the native stack is exhausted, so it returns [`BoundedOutcome::Bounded`] instead of
/// segfaulting. A generous interrupt is also installed as defence-in-depth so a
/// non-overflowing pathological script can still never hang the caller.
pub fn run_with_stack_limit(script: &str, stack_bytes: usize) -> BoundedOutcome {
    let rt = Runtime::new().expect("create quickjs runtime");
    rt.set_max_stack_size(stack_bytes);
    let deadline = Instant::now() + Duration::from_secs(5);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    let ctx = Context::full(&rt).expect("create quickjs context");
    ctx.with(|ctx| match ctx.eval::<(), _>(script) {
        Ok(()) => BoundedOutcome::Completed,
        Err(e) => BoundedOutcome::Bounded(format!("{e}")),
    })
}
