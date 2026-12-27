//! Running the tool.

use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use egresscost_collect::capture::{CaptureFrame, CaptureHeader, CaptureWriter, CAPTURE_VERSION};
use egresscost_collect::{Collector, CollectorInfo, ReplayCollector};
use egresscost_core::{Aggregator, Pivot, Snapshot, SnapshotContext};

use crate::cli::{Common, ReportFormat};
use crate::report::{self, Context};
use crate::setup::{self, Setup};

/// Builds the report context from a collector and the setup.
pub fn report_context(info: &CollectorInfo, setup: &Setup) -> Context {
    Context {
        collector: format!("{} ({})", info.kind, info.detail),
        exact_bytes: info.exact_bytes,
        nat_reason: setup.nat.reason.clone(),
        range_prefixes: setup.netmap.len(),
    }
}

/// Feeds one poll into the aggregator.
pub fn absorb_poll(aggregator: &mut Aggregator, poll: egresscost_collect::collector::Poll) {
    for (key, meta) in poll.processes {
        aggregator.record_process(key, meta);
    }
    for delta in poll.deltas {
        aggregator.ingest(delta);
    }
    aggregator.record_stats(poll.stats);
}

pub fn take_snapshot(
    aggregator: &Aggregator,
    setup: &Setup,
    pivot: &Pivot,
    elapsed: Duration,
) -> Snapshot {
    aggregator.snapshot(SnapshotContext {
        netmap: &setup.netmap,
        model: &setup.model,
        pivot,
        elapsed,
    })
}

/// Samples for a fixed time, then prints a report.
pub fn run_report(
    mut collector: Box<dyn Collector>,
    setup: &Setup,
    common: &Common,
    duration: Duration,
    format: ReportFormat,
) -> Result<()> {
    let interval = setup::poll_interval(common.interval);
    let mut aggregator = Aggregator::new();
    let started = Instant::now();

    while started.elapsed() < duration {
        std::thread::sleep(interval.min(duration.saturating_sub(started.elapsed())));
        let poll = collector.poll().context("reading from the collector")?;
        absorb_poll(&mut aggregator, poll);
    }

    let elapsed = started.elapsed();
    let snap = take_snapshot(&aggregator, setup, &Pivot::by_process(), elapsed);
    let info = collector.info();

    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    report::write(
        &mut out,
        &snap,
        &setup.model,
        &report_context(&info, setup),
        format,
    )?;
    out.flush()?;
    Ok(())
}

/// Replays a capture as fast as it can be read, then reports.
pub fn run_replay_report(
    mut collector: ReplayCollector,
    setup: &Setup,
    format: ReportFormat,
) -> Result<()> {
    let mut aggregator = Aggregator::new();

    while !collector.is_finished() {
        let poll = collector.poll()?;
        absorb_poll(&mut aggregator, poll);
    }

    // Capture time, not wall-clock: replaying a ten-minute capture in a second
    // must still report the rates that were recorded.
    let elapsed = collector.elapsed();
    let snap = take_snapshot(&aggregator, setup, &Pivot::by_process(), elapsed);
    let info = collector.info();

    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    report::write(
        &mut out,
        &snap,
        &setup.model,
        &report_context(&info, setup),
        format,
    )?;
    out.flush()?;
    Ok(())
}

/// Records a capture for later replay.
pub fn run_record(
    mut collector: Box<dyn Collector>,
    setup: &Setup,
    common: &Common,
    output: &std::path::Path,
    duration: Option<Duration>,
    // Polled once per frame. Returning true finishes the capture cleanly.
    should_stop: &dyn Fn() -> bool,
) -> Result<()> {
    let interval = setup::poll_interval(common.interval);
    let info = collector.info();
    let host = setup.model.classifier().host();

    let file = create_private(output).with_context(|| format!("creating {}", output.display()))?;
    let header = CaptureHeader {
        version: CAPTURE_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        collector: info.kind.to_owned(),
        provider: host.provider.map(|p| p.as_str().to_owned()),
        region: host.region.clone(),
        availability_zone: host.availability_zone.clone(),
        egress_via_nat: setup.nat.via_nat,
    };
    let mut writer = CaptureWriter::new(std::io::BufWriter::new(file), &header)?;

    let started = Instant::now();
    let mut frames = 0u64;
    eprintln!(
        "recording to {} every {:?}; press ctrl-c to stop",
        output.display(),
        interval
    );

    while !should_stop() {
        let sleep_for = match duration {
            Some(limit) => {
                let remaining = limit.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    break;
                }
                interval.min(remaining)
            }
            None => interval,
        };
        std::thread::sleep(sleep_for);
        let poll = collector.poll().context("reading from the collector")?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        writer.frame(&CaptureFrame::from_poll(elapsed_ms, &poll))?;
        writer.flush()?;
        frames += 1;
    }

    writer.flush()?;
    eprintln!(
        "wrote {frames} frames covering {} to {}",
        crate::format::duration(started.elapsed()),
        output.display()
    );
    Ok(())
}

/// Prints what the startup checks found.
pub fn run_preflight(cgroup: &std::path::Path) -> Result<()> {
    use egresscost_collect::preflight::{self, Outcome};

    let checks = preflight::run(cgroup);
    for check in &checks.checks {
        match &check.outcome {
            Outcome::Ok(detail) => println!("ok      {:<14} {detail}", check.name),
            Outcome::Unknown(detail) => println!("unknown {:<14} {detail}", check.name),
            Outcome::Failed { problem, remedy } => {
                println!("FAILED  {:<14} {problem}", check.name);
                println!("        {:<14} -> {remedy}", "");
            }
        }
    }
    println!();
    if checks.passed() {
        println!("egresscost can run on this host.");
        Ok(())
    } else {
        anyhow::bail!("{} check(s) failed", checks.failures().count())
    }
}

/// Prints the loaded rate table and where every figure came from.
pub fn run_prices(setup: &Setup) {
    use egresscost_netmap::Provider;
    use egresscost_pricing::PathClass;

    let table = setup.model.table();
    let gib: u64 = 1 << 30;

    match report::stale_rate_days(&table.meta().retrieved) {
        Some(days) => println!(
            "rates retrieved {} (stale: {days} days old)",
            table.meta().retrieved
        ),
        None => println!("rates retrieved {}", table.meta().retrieved),
    }
    println!("currency        {}", table.meta().currency);
    println!(
        "host            {}",
        report::describe_location(&setup.model)
    );
    println!("  detected via  {}", setup.detection.source);
    println!(
        "NAT processing  {} ({})",
        if setup.nat.via_nat {
            "applied"
        } else {
            "not applied"
        },
        setup.nat.reason
    );
    println!("IP ranges       {} prefixes", setup.netmap.len());
    if setup.netmap.is_empty() {
        println!("                no ranges loaded: run `cargo xtask fetch-data`");
    }
    println!();
    println!("Per GiB, at the first paid tier. A per-host agent cannot see the");
    println!("fleet-wide monthly total that decides which tier applies.");
    println!();

    let region = setup
        .model
        .classifier()
        .host()
        .region
        .clone()
        .unwrap_or_else(|| "(unknown)".into());

    for provider in Provider::ALL {
        let Some(source) = table.source_for(provider) else {
            println!("{:<6} not in this table", provider.as_str());
            continue;
        };
        println!("{}  ({source})", provider.as_str());
        for class in [
            PathClass::Internet,
            PathClass::InterCloud,
            PathClass::CrossRegion,
            PathClass::CrossAz,
            PathClass::IntraRegion,
            PathClass::PublicIp,
        ] {
            match table.rate(provider, &region, class) {
                Some(rate) => println!(
                    "  {:<14} {}",
                    class.label(),
                    crate::format::usd_rate(rate.cost_for_bytes(gib))
                ),
                // Only AWS tags the addresses of its instances.
                None if class == PathClass::PublicIp => {}
                None => println!("  {:<14} no rate", class.label()),
            }
        }
        match table.nat_rate(provider, &region) {
            Some(rate) => println!(
                "  {:<14} {}",
                "nat",
                crate::format::usd_rate(rate.cost_for_bytes(gib))
            ),
            None => println!("  {:<14} no rate", "nat"),
        }
        println!("  {:<14} free", "intra-az");
        println!();
    }
}

/// Creates a file that only its owner can read, in place of the one there:
/// captures and exports hold every process's destinations and command line.
///
/// Another user who can write to the directory could have put a file or a
/// link there first, to read what is written or to have a run with sudo
/// overwrite another file. So a link is refused, and so is a file that
/// belongs to someone else or has other names. An existing file is removed
/// rather than emptied: whoever had it open would read the new one too.
#[cfg(unix)]
pub(crate) fn create_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    // SAFETY: geteuid has no preconditions and cannot fail.
    let owner = unsafe { libc::geteuid() };
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() || meta.uid() != owner || meta.nlink() != 1 => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to write: the file is not a plain file of this user's",
            ));
        }
        Ok(_) => std::fs::remove_file(path)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // create_new fails on whatever took the name in between, a link included.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
pub(crate) fn create_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::File::create(path)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::cli::NatArg;

    fn common() -> Common {
        Common {
            prices: None,
            ranges: None,
            bpf_object: None,
            az_map: None,
            provider: Some(crate::cli::ProviderArg::Aws),
            region: Some("us-east-1".into()),
            availability_zone: Some("us-east-1a".into()),
            nat: NatArg::Off,
            cgroup: "/sys/fs/cgroup".into(),
            interval: Duration::from_millis(50),
            log: "warn".into(),
        }
    }

    #[test]
    fn recording_stops_when_asked_and_leaves_a_readable_capture() {
        use egresscost_abi::ProcKey;
        use egresscost_collect::collector::Poll;
        use egresscost_collect::MockCollector;
        use egresscost_core::{FlowDelta, FlowId};

        let poll = Poll {
            deltas: vec![FlowDelta {
                id: FlowId {
                    proc: ProcKey {
                        tgid: 100,
                        start_time_ns: 1,
                    },
                    cgroup_id: 0,
                    dest: "203.0.113.9".parse().unwrap(),
                },
                bytes: 1_000,
                packets: 1,
            }],
            ..Default::default()
        };
        let collector = Box::new(MockCollector::new(vec![poll.clone(), poll]));

        let setup = crate::setup::build(&common()).expect("setup");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("capture.jsonl");

        // Stop after two frames, the way an interrupt would.
        let frames = AtomicUsize::new(0);
        let stop = || frames.fetch_add(1, Ordering::Relaxed) >= 2;

        run_record(collector, &setup, &common(), &path, None, &stop).expect("record");

        let file = std::fs::File::open(&path).unwrap();
        let (header, recorded) =
            egresscost_collect::capture::read_capture(std::io::BufReader::new(file))
                .expect("the capture written is readable");
        assert_eq!(header.region.as_deref(), Some("us-east-1"));
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].deltas.len(), 1);
    }

    #[test]
    fn a_duration_limit_ends_a_recording_on_its_own() {
        use egresscost_collect::MockCollector;

        let collector = Box::new(MockCollector::new(Vec::new()));
        let setup = crate::setup::build(&common()).expect("setup");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("capture.jsonl");

        run_record(
            collector,
            &setup,
            &common(),
            &path,
            Some(Duration::from_millis(120)),
            &|| false,
        )
        .expect("record");

        let file = std::fs::File::open(&path).unwrap();
        let (_, recorded) =
            egresscost_collect::capture::read_capture(std::io::BufReader::new(file)).unwrap();
        assert!(!recorded.is_empty(), "some frames should have been written");
    }

    #[cfg(unix)]
    #[test]
    fn a_capture_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("capture.jsonl");
        create_private(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_capture_is_replaced_by_a_private_one() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("capture.jsonl");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut opened_before = std::fs::File::open(&path).unwrap();
        create_private(&path).unwrap().write_all(b"new").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        let mut seen = String::new();
        opened_before.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, "old", "a reader of the old file must not see the new");
    }

    #[cfg(unix)]
    #[test]
    fn a_capture_is_not_written_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        let link = dir.path().join("capture.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(create_private(&link).is_err());

        let hard = dir.path().join("hard.jsonl");
        std::fs::hard_link(&target, &hard).unwrap();
        assert!(create_private(&hard).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }
}
