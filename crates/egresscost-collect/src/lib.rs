//! Flow collection backends.
//!
//! The [`Collector`] trait is the seam between the kernel and everything else.
//! Three implementations sit behind it: the real eBPF one on Linux, a replay
//! one that reads a recorded capture, and a mock one for tests. Only the first
//! needs a kernel, which is what makes the pricing and the interface
//! developable and testable anywhere.

pub mod capture;
pub mod collector;
pub mod identity;
pub mod mock;
pub mod preflight;
pub mod procfs;
pub mod replay;
pub mod route;

#[cfg(target_os = "linux")]
pub mod ebpf;

pub use capture::{CaptureFrame, CaptureWriter};
pub use collector::{Collector, CollectorInfo, Poll};
pub use mock::MockCollector;
pub use preflight::{Check, Outcome, Preflight};
pub use replay::ReplayCollector;
