//! How much work each byte costs in userspace.
//!
//! The kernel side is measured separately, on a kernel, by
//! `scripts/bench-overhead.sh`. What is measured here is everything that
//! happens per poll and per frame: resolving destinations, pricing them, and
//! rebuilding the tree the interface draws.
//!
//! The number that matters is the last one. A snapshot is taken every 500ms by
//! default, so if building it costs more than a few milliseconds on a busy host
//! the interface is the bottleneck rather than the kernel.

use std::hint::black_box;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use egresscost_abi::{ProcKey, Proto};
use egresscost_core::{
    Aggregator, Dimension, FlowDelta, FlowId, Pivot, ProcessMeta, SnapshotContext,
};
use egresscost_netmap::{NetMap, NetMapBuilder, Prefix, Provider};
use egresscost_pricing::{AzMap, Classifier, CostModel, HostIdentity, PriceTable};

const PRICES: &str = include_str!("../../../data/pricing/prices.toml");

/// Roughly the shape of a real table: tens of thousands of prefixes across
/// three providers, most of them /16 to /24.
fn synthetic_netmap(prefixes: usize) -> NetMap {
    let mut builder = NetMapBuilder::new();
    let regions = [
        "us-east-1",
        "us-west-2",
        "eu-west-1",
        "ap-south-1",
        "ap-northeast-1",
    ];
    let services = ["S3", "EC2", "CLOUDFRONT", "DYNAMODB", "AMAZON"];

    for i in 0..prefixes {
        let a = 16 + (i / 65_536) as u8;
        let b = ((i / 256) % 256) as u8;
        let c = (i % 256) as u8;
        let prefix = Prefix::new(IpAddr::from([a, b, c, 0]), 24).expect("valid prefix");
        builder.insert(
            prefix,
            Provider::ALL[i % 3],
            regions[i % regions.len()],
            Some(services[i % services.len()]),
        );
    }
    builder.build()
}

fn model() -> CostModel {
    CostModel::new(
        PriceTable::from_toml(PRICES).expect("the shipped table parses"),
        Classifier::new(
            HostIdentity {
                provider: Some(Provider::Aws),
                region: Some("us-east-1".into()),
                availability_zone: Some("us-east-1a".into()),
            },
            AzMap::new(),
        ),
        true,
    )
}

/// Fills an aggregator with `flows` distinct flows spread over `processes`
/// processes, which is the state a snapshot has to walk.
fn populated(flows: usize, processes: usize) -> Aggregator {
    let mut aggregator = Aggregator::new();
    for i in 0..processes {
        let tgid = (i + 1) as u32;
        aggregator.record_process(
            ProcKey {
                tgid,
                start_time_ns: u64::from(tgid),
            },
            ProcessMeta {
                comm: Some(format!("worker-{i}")),
                cmdline: Some(format!("/usr/bin/worker-{i} --serve")),
                container: None,
            },
        );
    }
    for i in 0..flows {
        let tgid = ((i % processes) + 1) as u32;
        let a = 16 + (i / 65_536) as u8;
        let b = ((i / 256) % 256) as u8;
        let c = (i % 256) as u8;
        aggregator.ingest(FlowDelta {
            id: FlowId {
                proc: ProcKey {
                    tgid,
                    start_time_ns: u64::from(tgid),
                },
                cgroup_id: 0,
                dest: IpAddr::from([a, b, c, 7]),
                dport: 443,
                proto: Proto::Tcp,
            },
            bytes: (i as u64 + 1) * 4_096,
            packets: 3,
        });
    }
    aggregator
}

/// Reports the fastest of several batches.
///
/// A mean on a laptop measures whatever else the machine was doing; the
/// minimum is the closest thing to the work itself. Reporting the mean made
/// the smallest prefix table look slower than the largest, which is not a
/// result anybody should publish.
fn time<F: FnMut()>(label: &str, iterations: u32, mut body: F) {
    const BATCHES: u32 = 7;

    let warmup = (iterations / 4).max(3);
    for _ in 0..warmup {
        body();
    }

    let mut best = Duration::MAX;
    for _ in 0..BATCHES {
        let start = Instant::now();
        for _ in 0..iterations {
            body();
        }
        best = best.min(start.elapsed() / iterations);
    }
    println!("{label:<52} {best:>12.2?} each  (best of {BATCHES} x {iterations})");
}

/// Probe addresses that land inside the synthetic table.
fn probes(count: usize) -> Vec<IpAddr> {
    (0..count)
        .map(|i| {
            IpAddr::from([
                16 + (i / 65_536) as u8,
                ((i / 256) % 256) as u8,
                (i % 256) as u8,
                9,
            ])
        })
        .collect()
}

/// Destination resolution: once per flow per snapshot.
fn bench_lookup() {
    for size in [1_000usize, 10_000, 70_000] {
        let map = synthetic_netmap(size);
        let probes = probes(1_000);
        time(
            &format!("netmap lookup x1000, {size} prefixes"),
            200,
            || {
                for probe in &probes {
                    black_box(map.lookup(*probe));
                }
            },
        );
    }
}

/// Pricing: once per flow per snapshot.
fn bench_pricing() {
    let map = synthetic_netmap(70_000);
    let model = model();
    let probes = probes(1_000);
    time("cost model x1000 (resolve + classify + price)", 200, || {
        for probe in &probes {
            black_box(model.cost(*probe, map.lookup(*probe), 1 << 20));
        }
    });
}

/// Ingest: once per flow per poll, twice a second.
fn bench_ingest() {
    let mut aggregator = Aggregator::new();
    let delta = FlowDelta {
        id: FlowId {
            proc: ProcKey {
                tgid: 100,
                start_time_ns: 1,
            },
            cgroup_id: 0,
            dest: "203.0.113.9".parse().expect("valid address"),
            dport: 443,
            proto: Proto::Tcp,
        },
        bytes: 4_096,
        packets: 3,
    };
    time("aggregator ingest x10000 (one flow, repeated)", 100, || {
        for _ in 0..10_000 {
            aggregator.ingest(black_box(delta));
        }
    });
}

/// The whole tree, twice a second. This is the one that decides whether the
/// interface keeps up on a busy host.
fn bench_snapshot() {
    let map = synthetic_netmap(70_000);
    let model = model();
    let pivot = Pivot::new(vec![
        Dimension::Process,
        Dimension::PathClass,
        Dimension::Destination,
    ]);

    for (flows, processes) in [
        (100usize, 10usize),
        (1_000, 50),
        (10_000, 200),
        (32_000, 500),
    ] {
        let aggregator = populated(flows, processes);
        let iterations = if flows > 5_000 { 20 } else { 200 };
        time(
            &format!("snapshot: {flows} flows over {processes} processes"),
            iterations,
            || {
                black_box(aggregator.snapshot(SnapshotContext {
                    netmap: &map,
                    model: &model,
                    pivot: &pivot,
                    elapsed: Duration::from_secs(60),
                }));
            },
        );
    }
}

fn main() {
    println!("egresscost userspace benchmarks\n");

    bench_lookup();
    println!();
    bench_pricing();
    println!();
    bench_ingest();
    println!();
    bench_snapshot();

    println!(
        "\nA snapshot is taken every 500ms by default. Anything above a few\n\
         milliseconds in the last row means the interface, not the kernel, is\n\
         the limit on a busy host."
    );
}
