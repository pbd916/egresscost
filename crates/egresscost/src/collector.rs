//! Choosing a collection backend.

use std::path::Path;

use anyhow::{Context as _, Result};
use egresscost_collect::{Collector, ReplayCollector};
use egresscost_netmap::Provider;

use crate::cli::Common;
use crate::setup::RecordedDefaults;

/// Opens a recorded capture, along with what it says about where it was taken.
pub fn open_replay(capture: &Path) -> Result<(ReplayCollector, RecordedDefaults)> {
    let collector = ReplayCollector::open(capture)
        .with_context(|| format!("opening the capture {}", capture.display()))?;

    let header = collector.header();
    let recorded = RecordedDefaults {
        // An unknown provider string is ignored rather than fatal: a capture
        // from a build that knows a provider this one does not should still
        // replay, just without pricing.
        provider: header.provider.as_deref().and_then(Provider::from_key),
        region: header.region.clone(),
        availability_zone: header.availability_zone.clone(),
        egress_via_nat: header.egress_via_nat,
        source: format!("the capture {}", capture.display()),
    };
    Ok((collector, recorded))
}

/// Opens the live eBPF backend.
#[cfg(target_os = "linux")]
pub fn open_live(common: &Common) -> Result<Box<dyn Collector>> {
    use egresscost_collect::ebpf::{self, EbpfCollector, EbpfConfig};

    let object = ebpf::load_object(common.bpf_object.as_deref())
        .map_err(|message| anyhow::anyhow!(message))?;

    let collector = EbpfCollector::load(
        &object,
        EbpfConfig {
            cgroup_path: common.cgroup.clone(),
            ..EbpfConfig::default()
        },
    )
    .context("starting the eBPF collector")?;

    Ok(Box::new(collector))
}

/// On anything other than Linux there is nothing to collect from.
///
/// The tool still builds and runs here so a capture recorded on a Linux host
/// can be replayed, priced and inspected anywhere -- which is how the interface
/// and the cost model are developed.
#[cfg(not(target_os = "linux"))]
pub fn open_live(_common: &Common) -> Result<Box<dyn Collector>> {
    anyhow::bail!(
        "live collection needs Linux and eBPF; this build runs on {}. \
         Record a capture on a Linux host with `egresscost record -o capture.jsonl`, \
         then inspect it here with `egresscost replay capture.jsonl`.",
        std::env::consts::OS
    )
}
