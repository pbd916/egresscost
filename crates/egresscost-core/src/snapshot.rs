//! The immutable view the UI renders.

use std::time::Duration;

use egresscost_netmap::NetMap;
use egresscost_pricing::{Confidence, CostModel, Money, PathClass};

/// A level of the drill-down tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dimension {
    Process,
    Container,
    PathClass,
    Region,
    Service,
    Destination,
}

/// The order of levels in the tree, outermost first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pivot {
    dimensions: Vec<Dimension>,
}

/// Whole-capture figures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    pub bytes: u64,
    pub packets: u64,
    pub cost: Money,
    pub nat_cost: Money,
    /// Bytes counted but not attached to any process. Never dropped from the
    /// totals, only shown apart.
    pub unattributed_bytes: u64,
}

/// One row of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub label: String,
    /// Secondary text, such as a command line or a resolved service.
    pub detail: Option<String>,
    pub bytes: u64,
    pub packets: u64,
    pub cost: Money,
    pub nat_cost: Money,
    pub confidence: Confidence,
    /// Set when every flow beneath this node shares one path class.
    pub class: Option<PathClass>,
    pub children: Vec<Node>,
}

/// Something the operator should know about the numbers on screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// The kernel counted bytes it could not attach to a process.
    UnattributedBytes { bytes: u64, share_percent: u8 },
    /// The kernel flow map was full, so these packets are missing from the
    /// totals.
    FlowMapFull { packets: u64, bytes: u64 },
    /// The tool held as many flows as it keeps, so these packets to new
    /// destinations are in no row, and missing from the totals.
    FlowLimit {
        flows: usize,
        packets: u64,
        bytes: u64,
    },
    /// We do not know which cloud or region we are in, so nothing can be priced.
    NoHostIdentity,
    /// Private traffic we cannot place without an AZ map.
    UnpricedBytes { bytes: u64 },
    /// A billable path had no rate in the table.
    MissingRate { bytes: u64 },
}

/// Everything the UI needs for one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub elapsed: Duration,
    pub totals: Totals,
    pub roots: Vec<Node>,
    pub warnings: Vec<Warning>,
}

/// What a snapshot needs to turn accumulated bytes into a priced tree.
#[derive(Debug, Clone, Copy)]
pub struct SnapshotContext<'a> {
    pub netmap: &'a NetMap,
    pub model: &'a CostModel,
    pub pivot: &'a Pivot,
    pub elapsed: Duration,
}

impl Pivot {
    #[must_use]
    pub fn new(dimensions: Vec<Dimension>) -> Self {
        Self { dimensions }
    }

    /// Process first, then where the bytes went. The question people open the
    /// tool with is "which process", so that is the first level.
    #[must_use]
    pub fn by_process() -> Self {
        Self::new(vec![
            Dimension::Process,
            Dimension::PathClass,
            Dimension::Destination,
        ])
    }

    #[must_use]
    pub fn by_destination() -> Self {
        Self::new(vec![
            Dimension::Region,
            Dimension::Service,
            Dimension::Process,
        ])
    }

    #[must_use]
    pub fn by_container() -> Self {
        Self::new(vec![
            Dimension::Container,
            Dimension::Process,
            Dimension::Destination,
        ])
    }

    #[must_use]
    pub fn dimensions(&self) -> &[Dimension] {
        &self.dimensions
    }
}

impl Dimension {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Container => "container",
            Self::PathClass => "path",
            Self::Region => "region",
            Self::Service => "service",
            Self::Destination => "destination",
        }
    }
}

impl Node {
    /// Bytes per second over the capture.
    #[must_use]
    pub fn bytes_per_sec(&self, elapsed: Duration) -> f64 {
        let secs = elapsed.as_secs_f64();
        if secs <= 0.0 {
            0.0
        } else {
            self.bytes as f64 / secs
        }
    }

    /// Egress plus NAT processing.
    #[must_use]
    pub fn total_cost(&self) -> Money {
        self.cost + self.nat_cost
    }

    /// Cost if this rate continued for thirty days.
    #[must_use]
    pub fn projected_monthly_cost(&self, elapsed: Duration) -> Money {
        project_monthly(self.total_cost(), elapsed)
    }
}

impl Snapshot {
    /// Bytes per second over the capture.
    #[must_use]
    pub fn bytes_per_sec(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs <= 0.0 {
            0.0
        } else {
            self.totals.bytes as f64 / secs
        }
    }

    #[must_use]
    pub fn total_cost(&self) -> Money {
        self.totals.cost + self.totals.nat_cost
    }

    /// Cost if this rate continued for thirty days.
    #[must_use]
    pub fn projected_monthly_cost(&self) -> Money {
        project_monthly(self.total_cost(), self.elapsed)
    }
}

/// Scales an exact cost over `elapsed` to thirty days using integer arithmetic.
fn project_monthly(cost: Money, elapsed: Duration) -> Money {
    const NANOS_PER_MONTH: i128 = 30 * 24 * 3_600 * 1_000_000_000;

    let elapsed_ns = i128::try_from(elapsed.as_nanos()).unwrap_or(i128::MAX);
    if elapsed_ns <= 0 {
        return Money::ZERO;
    }
    Money::from_nano_usd(cost.as_nano_usd().saturating_mul(NANOS_PER_MONTH) / elapsed_ns)
}
