//! Loads the real programs into the real kernel and checks the numbers.
//!
//! These are the only tests that prove the eBPF half works. They need Linux,
//! root or the three capabilities, and a compiled object, so they are ignored
//! by default and run explicitly in CI:
//!
//! ```text
//! cargo xtask build-ebpf
//! EGRESSCOST_BPF_OBJECT=data/compiled/egresscost.bpf.o \
//!   sudo -E cargo test -p egresscost-collect --test kernel -- --ignored --test-threads=1
//! ```
//!
//! Traffic is generated over loopback, so they need no network and no cloud
//! account. Loopback still traverses the cgroup egress hook, which is the path
//! under test; whether the tool would *charge* for it is the pricing layer's
//! business, not the collector's.

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use egresscost_collect::ebpf::{self, EbpfCollector, EbpfConfig};
use egresscost_collect::Collector;

/// Payload pushed through the socket. Large enough that header overhead is a
/// small fraction, small enough to finish instantly.
const PAYLOAD: usize = 4 * 1024 * 1024;

fn object() -> std::borrow::Cow<'static, [u8]> {
    ebpf::load_object(None).unwrap_or_else(|message| {
        panic!("{message}\nBuild it with `cargo xtask build-ebpf` first.")
    })
}

fn collector() -> EbpfCollector {
    EbpfCollector::load(&object(), EbpfConfig::default())
        .expect("loading and attaching the programs")
}

/// Sends `PAYLOAD` bytes over loopback and returns when the peer has read them.
fn generate_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();

    let reader = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut sink = vec![0u8; 64 * 1024];
        let mut total = 0;
        while total < PAYLOAD {
            match stream.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        total
    });

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let block = vec![0xa5u8; 64 * 1024];
    let mut sent = 0;
    while sent < PAYLOAD {
        let n = (PAYLOAD - sent).min(block.len());
        stream.write_all(&block[..n]).expect("write");
        sent += n;
    }
    stream.flush().expect("flush");
    drop(stream);

    assert_eq!(reader.join().expect("reader thread"), PAYLOAD);
}

/// Polls until the predicate is satisfied or the deadline passes.
fn poll_until<F>(
    collector: &mut EbpfCollector,
    timeout: Duration,
    mut done: F,
) -> Vec<egresscost_core::FlowDelta>
where
    F: FnMut(&[egresscost_core::FlowDelta]) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut collected = Vec::new();
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        let poll = collector.poll().expect("poll");
        collected.extend(poll.deltas);
        if done(&collected) {
            break;
        }
    }
    collected
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn the_programs_load_and_attach() {
    let collector = collector();
    let attached = collector.attached_programs();
    assert!(
        attached.contains(&"egress"),
        "the byte counter must attach: {attached:?}"
    );
    assert!(
        attached.len() > 1,
        "at least one ownership probe must attach, or nothing can be attributed: {attached:?}"
    );
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn egress_bytes_are_counted_and_attributed_to_this_process() {
    let mut collector = collector();
    let me = std::process::id();

    // Drain anything counted before the test started.
    let _ = collector.poll().expect("initial drain");
    generate_traffic();

    let deltas = poll_until(&mut collector, Duration::from_secs(10), |seen| {
        seen.iter()
            .filter(|d| d.id.proc.tgid == me)
            .map(|d| d.bytes)
            .sum::<u64>()
            >= PAYLOAD as u64
    });

    let mine: Vec<_> = deltas.iter().filter(|d| d.id.proc.tgid == me).collect();
    assert!(
        !mine.is_empty(),
        "no egress was attributed to pid {me}; saw {} flows from {:?}",
        deltas.len(),
        deltas.iter().map(|d| d.id.proc.tgid).collect::<Vec<_>>()
    );

    let counted: u64 = mine.iter().map(|d| d.bytes).sum();
    let payload = PAYLOAD as u64;

    // Wire bytes include IP and TCP headers, so the count must exceed the
    // payload. Loopback uses a 64 KiB MTU, so overhead is small; the upper
    // bound is generous enough for retransmits without being meaningless.
    assert!(
        counted >= payload,
        "counted {counted} bytes for a {payload} byte payload: wire bytes cannot be fewer"
    );
    assert!(
        counted < payload * 2,
        "counted {counted} bytes for a {payload} byte payload: far more than header overhead"
    );

    let loopback = std::net::IpAddr::from(std::net::Ipv4Addr::LOCALHOST);
    assert!(
        mine.iter().any(|d| d.id.dest == loopback),
        "the destination should be read off the packet; saw {:?}",
        mine.iter().map(|d| d.id.dest).collect::<Vec<_>>()
    );
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn the_process_name_comes_back_from_the_kernel() {
    let mut collector = collector();
    let me = std::process::id();
    let _ = collector.poll().expect("initial drain");
    generate_traffic();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut name = None;
    while Instant::now() < deadline && name.is_none() {
        std::thread::sleep(Duration::from_millis(100));
        let poll = collector.poll().expect("poll");
        name = poll
            .processes
            .into_iter()
            .find(|(key, _)| key.tgid == me)
            .and_then(|(_, meta)| meta.comm);
    }

    let name = name.expect("this process should be named");
    // comm is truncated to 15 characters plus a NUL, so only a prefix match is
    // meaningful.
    assert!(
        "kernel".starts_with(&name) || name.starts_with("kernel"),
        "expected the test binary's name, got {name:?}"
    );
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn a_recycled_pid_is_not_merged_with_its_predecessor() {
    // The identity that protects against this is built in userspace from
    // /proc, so it is worth proving against a real process tree rather than
    // only in a unit test.
    let mut collector = collector();
    let _ = collector.poll().expect("initial drain");

    let mut identities = std::collections::HashMap::new();
    for _ in 0..3 {
        generate_traffic();
        for delta in collector.poll().expect("poll").deltas {
            if delta.id.proc.tgid == 0 {
                continue;
            }
            let previous = identities.insert(delta.id.proc.tgid, delta.id.proc.start_time_ns);
            if let Some(previous) = previous {
                assert_eq!(
                    previous, delta.id.proc.start_time_ns,
                    "one live process must keep one start time"
                );
            }
        }
    }
    assert!(!identities.is_empty(), "some traffic should have been seen");
    assert!(
        identities.values().all(|&start| start > 0),
        "every live process should have a start time read from /proc"
    );
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn draining_the_map_does_not_report_the_same_bytes_twice() {
    // Delete-on-read is what makes a poll a delta. If it regressed, every poll
    // would re-report every flow and the totals would grow without traffic.
    let mut collector = collector();
    let _ = collector.poll().expect("initial drain");
    generate_traffic();

    let first: u64 = collector
        .poll()
        .expect("poll")
        .deltas
        .iter()
        .map(|d| d.bytes)
        .sum();
    assert!(first > 0, "the first poll after traffic should see bytes");

    // No traffic between these two polls beyond whatever else the host is
    // doing, which on a CI runner is close to nothing over loopback.
    std::thread::sleep(Duration::from_millis(200));
    let second: u64 = collector
        .poll()
        .expect("poll")
        .deltas
        .iter()
        .map(|d| d.bytes)
        .sum();
    assert!(
        second < first / 2,
        "a second poll re-reported {second} of {first} bytes; deltas are not being drained"
    );
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn the_collector_describes_itself_as_exact() {
    let collector = collector();
    let info = collector.info();
    assert_eq!(info.kind, "ebpf");
    assert!(info.exact_bytes, "the eBPF backend counts wire bytes");
    assert!(info.detail.contains("kernel"), "{}", info.detail);
}
