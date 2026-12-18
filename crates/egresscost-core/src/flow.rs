//! What the collector hands us.

use std::net::IpAddr;

use egresscost_abi::ProcKey;

/// Identity of a flow as userspace sees it. No port and no protocol: neither
/// changes the price of a byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowId {
    pub proc: ProcKey,
    pub cgroup_id: u64,
    pub dest: IpAddr,
}

/// Bytes observed for one flow since the previous poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowDelta {
    pub id: FlowId,
    pub bytes: u64,
    pub packets: u64,
}

/// What we know about a process beyond its numbers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessMeta {
    pub comm: Option<String>,
    pub cmdline: Option<String>,
    pub container: Option<ContainerRef>,
}

/// The container a process belongs to, when we can tell.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContainerRef {
    pub id: String,
    pub name: Option<String>,
    pub pod: Option<PodRef>,
}

/// The Kubernetes pod a container belongs to, when the node agent can see it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PodRef {
    pub namespace: String,
    pub name: String,
    pub workload: Option<String>,
}

/// Counters read from the kernel alongside the flow map. These are how the
/// tool stays honest about what it missed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelStats {
    /// Packets left out of the flow map because it was full.
    pub flow_map_full: u64,
    /// Bytes in those packets: what the totals are short by.
    pub flow_map_full_bytes: u64,
}
