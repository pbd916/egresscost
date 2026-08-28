//! Domain model and aggregation for egresscost.
//!
//! This crate holds no operating-system state. It takes flow deltas in, and
//! produces an immutable snapshot the UI renders, so the whole path from bytes
//! to dollars can be exercised without a kernel.

pub mod aggregate;
pub mod flow;
pub mod snapshot;

pub use aggregate::Aggregator;
pub use flow::{ContainerRef, FlowDelta, FlowId, KernelStats, PodRef, ProcessMeta};
pub use snapshot::{Dimension, Node, Pivot, Snapshot, SnapshotContext, Totals, Warning};
