//! L2: autonomous AP scheduling state machine (pure kernel model).
//!
//! Covers STARTUP -> autonomous run loop, HLT absorption without policy exit,
//! interrupt/NMI wake-ups, policy-exit parking and INIT reset.

#[path = "../../kernel/src/s9vm/ap_sched.rs"]
mod ap_sched;

use ap_sched::{AutoApState, AutoSched};

#[test]
fn startup_enables_autonomous_loop_until_init() {
    let mut sched = AutoSched::disabled();
    assert_eq!(sched.state(), AutoApState::Disabled);
    assert!(!sched.is_autonomous());
    assert!(!sched.should_auto_run());
    sched.start();
    assert_eq!(sched.state(), AutoApState::Runnable);
    assert!(sched.is_autonomous());
    assert!(sched.should_auto_run());
    // Consecutive autonomous runs are allowed while Runnable.
    sched.begin_run();
    sched.begin_run();
    sched.begin_run();
    assert_eq!(sched.auto_runs(), 3);
    // INIT returns to Disabled and stops autonomous scheduling.
    sched.init();
    assert_eq!(sched.state(), AutoApState::Disabled);
    assert!(!sched.should_auto_run());
    // A new STARTUP restarts the loop.
    sched.start();
    assert!(sched.should_auto_run());
}

#[test]
fn halt_is_absorbed_and_interrupt_wakes_the_ap() {
    let mut sched = AutoSched::disabled();
    sched.start();
    assert!(sched.on_halt(), "HLT on a running AP is suppressed");
    assert_eq!(sched.state(), AutoApState::Halted);
    assert!(sched.pending_halt());
    assert!(!sched.should_auto_run());
    assert_eq!(sched.suppressed_halts(), 1);
    // A second halt while already halted is not a policy event.
    assert!(!sched.on_halt());
    // Interrupt or NMI wakes the AP exactly once.
    assert!(sched.on_interrupt());
    assert_eq!(sched.state(), AutoApState::Runnable);
    assert!(sched.should_auto_run());
    assert_eq!(sched.wakeups(), 1);
    assert!(!sched.on_interrupt(), "already running: no extra wake-up");
    // begin_run after wake counts the resumed slice.
    sched.begin_run();
    assert_eq!(sched.auto_runs(), 1);
}

#[test]
fn non_hlt_policy_exit_parks_until_policy_completes() {
    let mut sched = AutoSched::disabled();
    sched.start();
    assert!(sched.should_auto_run());
    sched.on_policy_exit();
    assert_eq!(sched.state(), AutoApState::WaitingPolicy);
    assert!(!sched.should_auto_run());
    assert!(!sched.pending_halt());
    assert_eq!(sched.policy_waits(), 1);
    // While waiting for policy, interrupts do not start a new run.
    assert!(!sched.on_interrupt());
    // complete_exit releases the AP and wakes its task.
    assert!(sched.complete_policy());
    assert_eq!(sched.state(), AutoApState::Runnable);
    assert!(sched.should_auto_run());
    assert_eq!(sched.wakeups(), 1);
    assert!(!sched.complete_policy(), "no pending policy exit");
    // A second policy exit parks again.
    sched.on_policy_exit();
    assert_eq!(sched.policy_waits(), 2);
}

#[test]
fn halt_while_disabled_or_waiting_policy_is_not_suppressed() {
    let mut sched = AutoSched::disabled();
    assert!(!sched.on_halt(), "BSP/disabled HLT stays a policy event");
    sched.start();
    sched.on_policy_exit();
    assert!(!sched.on_halt(), "waiting-policy HLT stays a policy event");
    assert_eq!(sched.state(), AutoApState::WaitingPolicy);
}

#[test]
fn init_during_halt_clears_autonomous_mode() {
    let mut sched = AutoSched::disabled();
    sched.start();
    assert!(sched.on_halt());
    sched.init();
    assert_eq!(sched.state(), AutoApState::Disabled);
    assert!(!sched.on_interrupt());
    assert!(!sched.should_auto_run());
    // Counters are diagnostics and remain cumulative.
    assert_eq!(sched.suppressed_halts(), 1);
}

#[test]
fn paused_or_busy_run_error_keeps_the_autonomous_ap_armed() {
    let mut sched = AutoSched::disabled();
    sched.start();
    sched.begin_run();
    sched.on_run_error(false);
    assert_eq!(sched.state(), AutoApState::Runnable);
    assert!(sched.should_auto_run());
    assert!(sched.is_autonomous());
    sched.on_run_error(true);
    assert_eq!(sched.state(), AutoApState::Disabled);
}

#[test]
fn run_error_disables_autonomous_scheduling() {
    let mut sched = AutoSched::disabled();
    sched.start();
    sched.begin_run();
    sched.on_error();
    assert_eq!(sched.state(), AutoApState::Disabled);
    assert!(!sched.is_autonomous());
    assert!(!sched.should_auto_run());
    // A fresh STARTUP re-arms the AP.
    sched.start();
    assert!(sched.should_auto_run());
}
