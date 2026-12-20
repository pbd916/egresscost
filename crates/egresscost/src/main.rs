//! egresscost: ncdu for your cloud bill.
//!
//! Attributes network egress cost to individual processes, in real time, using
//! eBPF. See the README for what the numbers mean and what they do not.

// This is a binary with no public API, so items being unreachable from outside
// the crate says nothing useful here.
#![allow(unreachable_pub)]

mod app;
mod cli;
mod collector;
mod format;
mod report;
mod setup;
mod terminal;
mod tui;

use std::process::ExitCode;

use anyhow::Result;
use clap::Parser as _;

use crate::cli::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    setup::init_logging(&cli.common.log);

    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The whole chain, because the useful sentence is usually not the
            // outermost one.
            eprintln!("egresscost: {error}");
            for cause in error.chain().skip(1) {
                eprintln!("  caused by: {cause}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<()> {
    let common = &cli.common;

    // Preflight needs no pricing and must work on a host where nothing else
    // does, so it runs before any of the setup that could fail.
    if matches!(cli.command, Some(Command::Preflight)) {
        return app::run_preflight(&common.cgroup);
    }

    // Replay is handled apart because the capture itself carries the host
    // identity and the NAT decision, and those have to be known before the
    // cost model is built.
    if let Some(Command::Replay {
        capture,
        report,
        format,
    }) = &cli.command
    {
        let (collector, recorded) = collector::open_replay(capture)?;
        let setup = setup::build_with(common, Some(&recorded))?;
        return if *report {
            app::run_replay_report(collector, &setup, *format)
        } else {
            terminal::watch(Box::new(collector), &setup, common)
        };
    }

    let setup = setup::build(common)?;

    match &cli.command {
        Some(Command::Prices) => {
            app::run_prices(&setup);
            Ok(())
        }

        Some(Command::Report { duration, format }) => {
            let collector = collector::open_live(common)?;
            app::run_report(collector, &setup, common, *duration, *format)
        }

        Some(Command::Record { output, duration }) => {
            let collector = collector::open_live(common)?;
            install_interrupt_handler();
            app::run_record(collector, &setup, common, output, *duration, &interrupted)
        }

        Some(Command::Watch) | None => {
            let collector = collector::open_live(common)?;
            terminal::watch(collector, &setup, common)
        }

        // Both are dispatched before the setup above, because neither needs it.
        Some(Command::Preflight | Command::Replay { .. }) => {
            unreachable!("handled before the setup")
        }
    }
}

/// Set by the interrupt handler. Polled by the recording loop.
static INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// True once the user has asked to stop.
fn interrupted() -> bool {
    INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed)
}

/// A signal handler may only call async-signal-safe functions, so this one does
/// exactly two things: set a flag, and on a second interrupt leave immediately
/// via `_exit`. No allocation, no printing, no `exit` handlers.
#[cfg(unix)]
extern "C" fn on_interrupt(_signal: libc::c_int) {
    use std::sync::atomic::Ordering;

    if INTERRUPTED.swap(true, Ordering::Relaxed) {
        // Asked twice: a stuck loop must still be killable from this terminal.
        // SAFETY: `_exit` is async-signal-safe, unlike `exit`.
        unsafe { libc::_exit(130) };
    }
}

/// Makes ctrl-c and SIGTERM stop a recording cleanly, so the capture it wrote
/// is readable.
#[cfg(unix)]
fn install_interrupt_handler() {
    for sig in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: registers a plain function pointer as the signal handler. The
        // handler touches only an atomic and `_exit`.
        let previous = unsafe {
            libc::signal(
                sig,
                on_interrupt as extern "C" fn(libc::c_int) as libc::sighandler_t,
            )
        };
        if previous == libc::SIG_ERR {
            tracing::warn!(
                signal = sig,
                "could not install an interrupt handler; interruption may not flush the capture"
            );
        }
    }
}

#[cfg(not(unix))]
fn install_interrupt_handler() {
    tracing::warn!("interrupt handling is only implemented for unix");
}
