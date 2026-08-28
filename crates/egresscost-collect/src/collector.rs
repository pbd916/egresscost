//! The seam between the kernel and everything else.

use egresscost_abi::ProcKey;
use egresscost_core::{FlowDelta, KernelStats, ProcessMeta};

/// One round of collection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Poll {
    /// Bytes seen since the previous poll.
    pub deltas: Vec<FlowDelta>,
    /// Process metadata discovered this round.
    pub processes: Vec<(ProcKey, ProcessMeta)>,
    /// Absolute kernel counters.
    pub stats: KernelStats,
}

/// What a backend can tell the user about itself. Shown in the header so it is
/// never ambiguous whether figures came from a live kernel or a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorInfo {
    /// Short name, such as `ebpf` or `replay`.
    pub kind: &'static str,
    /// One line of detail, such as a kernel version or a file name.
    pub detail: String,
    /// False when byte counts are approximate for any reason.
    pub exact_bytes: bool,
}

/// A source of flow deltas.
pub trait Collector {
    /// Drains everything observed since the previous call.
    fn poll(&mut self) -> Result<Poll, CollectError>;

    fn info(&self) -> CollectorInfo;

    /// How much *observed* time the polls so far cover, when that differs from
    /// how long the caller has been watching.
    ///
    /// A live backend returns `None`: wall-clock is the right clock, because
    /// the bytes are arriving now. A replay returns the capture's own time, so
    /// replaying a ten-minute recording in a second still reports the rates
    /// that were recorded rather than rates six hundred times too large.
    fn observed_duration(&self) -> Option<std::time::Duration> {
        None
    }
}

/// Reason a poll failed.
#[derive(Debug, thiserror::Error)]
pub enum CollectError {
    #[error("reading kernel maps failed: {0}")]
    Kernel(String),
    #[error("reading a capture failed: {0}")]
    Capture(#[from] std::io::Error),
    #[error("capture is malformed: {0}")]
    Malformed(String),
}
