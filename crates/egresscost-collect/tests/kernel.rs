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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use egresscost_collect::ebpf::{self, EbpfCollector, EbpfConfig};
use egresscost_collect::Collector;

/// Payload pushed through the socket. Large enough that header overhead is a
/// small fraction, small enough to finish instantly.
const PAYLOAD: usize = 4 * 1024 * 1024;

/// Where the payload goes. Not 127.0.0.1, which the ACKs coming back go to,
/// so the payload's own bytes can be told apart.
const SINK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

fn object() -> std::borrow::Cow<'static, [u8]> {
    ebpf::load_object(None).unwrap_or_else(|message| {
        panic!("{message}\nBuild it with `cargo xtask build-ebpf` first.")
    })
}

fn collector() -> EbpfCollector {
    EbpfCollector::load(&object(), EbpfConfig::default())
        .expect("loading and attaching the programs")
}

/// Sends `PAYLOAD` bytes to `SINK` and returns when the peer has read them.
/// With `mss`, the sender cuts its segments to that size.
fn generate_traffic(mss: Option<libc::c_int>) {
    let listener = TcpListener::bind((SINK, 0)).expect("bind");
    let port = listener.local_addr().unwrap().port();
    if let Some(mss) = mss {
        // The listener advertises this MSS in its SYN-ACK, and the sender
        // keeps to it.
        // SAFETY: a valid socket, and a pointer to an int of the size given.
        let rc = unsafe {
            libc::setsockopt(
                listener.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_MAXSEG,
                std::ptr::from_ref(&mss).cast(),
                std::mem::size_of_val(&mss) as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "TCP_MAXSEG: {}", std::io::Error::last_os_error());
    }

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

    let mut stream = TcpStream::connect((SINK, port)).expect("connect");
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
    generate_traffic(None);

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

    assert!(
        mine.iter().any(|d| d.id.dest == IpAddr::V4(SINK)),
        "the destination should be read off the packet; saw {:?}",
        mine.iter().map(|d| d.id.dest).collect::<Vec<_>>()
    );
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn every_segment_of_a_gso_packet_is_counted_with_its_headers() {
    // With a 1000 byte MSS the stack still sends GSO packets of up to 64 KiB,
    // about 65 segments each. Counting one set of headers per GSO packet
    // stays far below this floor of 40 header bytes per segment.
    const MSS: u64 = 1000;
    let mut collector = collector();
    let me = std::process::id();
    let _ = collector.poll().expect("initial drain");
    generate_traffic(Some(MSS as libc::c_int));

    let payload = PAYLOAD as u64;
    let floor = payload + payload / MSS * 40;
    let sent = |seen: &[egresscost_core::FlowDelta]| -> (u64, u64) {
        seen.iter()
            .filter(|d| d.id.proc.tgid == me && d.id.dest == IpAddr::V4(SINK))
            .fold((0, 0), |(b, p), d| (b + d.bytes, p + d.packets))
    };
    let deltas = poll_until(&mut collector, Duration::from_secs(10), |seen| {
        sent(seen).0 >= floor
    });

    let (bytes, packets) = sent(&deltas);
    assert!(
        bytes >= floor,
        "counted {bytes} bytes for {payload} sent in segments of {MSS}: \
         the headers of some segments are missing"
    );
    assert!(
        packets >= payload / MSS,
        "counted {packets} packets for {payload} bytes in segments of {MSS}"
    );
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn a_full_flow_map_counts_what_it_leaves_out() {
    // One datagram to each of 65 536 loopback addresses, twice what the map
    // holds, with no poll in between to empty it.
    let mut collector = collector();
    let _ = collector.poll().expect("initial drain");
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    for n in 0..65_536 {
        let to = Ipv4Addr::from(u32::from(Ipv4Addr::new(127, 1, 0, 0)) + n);
        // Nothing listens, so the kernel answers with ICMP. Only the send
        // matters here.
        let _ = socket.send_to(b"egresscost", (to, 9));
    }

    let stats = collector.poll().expect("poll").stats;
    assert!(
        stats.flow_map_full > 0,
        "65 536 destinations should overflow the flow map: {stats:?}"
    );
    assert!(
        stats.flow_map_full_bytes >= stats.flow_map_full * 28,
        "each packet left out carries at least an IPv4 and a UDP header: {stats:?}"
    );
}

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn the_process_name_comes_back_from_the_kernel() {
    let mut collector = collector();
    let me = std::process::id();
    let _ = collector.poll().expect("initial drain");
    generate_traffic(None);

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
fn one_live_process_keeps_one_identity() {
    // The identity is built in userspace from /proc. A test cannot make the
    // kernel recycle a PID, so the procfs unit tests cover that; this checks
    // that a real, live process keeps one identity across polls.
    let mut collector = collector();
    let _ = collector.poll().expect("initial drain");

    let mut identities = std::collections::HashMap::new();
    for _ in 0..3 {
        generate_traffic(None);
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
        // Whole clock ticks: a smaller number is the rank of a process that was
        // not read.
        identities.values().all(|&start| start >= 1_000_000),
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
    generate_traffic(None);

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

#[test]
#[ignore = "needs Linux, a compiled eBPF object, and CAP_BPF"]
fn ipv6_udp_egress_is_attributed_to_this_process() {
    let Ok(receiver) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) else {
        // Minimal test kernels built without IPv6 loopback skip this check.
        return;
    };
    let port = receiver.local_addr().expect("local addr").port();
    let sender = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind sender");

    let mut collector = collector();
    let me = std::process::id();
    let _ = collector.poll().expect("initial drain");

    let payload = [0x5au8; 1024];
    for _ in 0..32 {
        sender
            .send_to(&payload, (Ipv6Addr::LOCALHOST, port))
            .expect("send_to");
    }

    let expected = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let counted = |seen: &[egresscost_core::FlowDelta]| -> u64 {
        seen.iter()
            .filter(|d| d.id.proc.tgid == me && d.id.dest == expected)
            .map(|d| d.bytes)
            .sum()
    };
    let deltas = poll_until(&mut collector, Duration::from_secs(5), |seen| {
        counted(seen) >= 32 * 1024
    });
    assert!(
        counted(&deltas) >= 32 * 1024,
        "IPv6 UDP egress was not attributed to pid {me}: {deltas:?}"
    );
}
