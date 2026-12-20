//! Kernel-side programs for egresscost.
//!
//! # Why two kinds of program
//!
//! Counting egress accurately and attributing it to a process pull in opposite
//! directions. The byte count is exact on the packet on its way out, which
//! runs partly in softirq, where there is no meaningful current process. The
//! process is known at a `sendmsg` call, which sees only the payload handed to
//! the socket, missing headers, retransmits and `sendfile`.
//!
//! So both run, and they are joined by socket cookie:
//!
//! * `cgroup_skb/egress` counts real wire bytes and looks the owner up.
//! * The `fentry` probes run in process context and record who owns a socket
//!   cookie.
//!
//! The join happens **here, in the kernel**, so the byte counter is keyed by
//! process and destination rather than by socket. Ten thousand sockets to one
//! destination collapse into one map entry instead of ten thousand.
//!
//! # No struct field reads
//!
//! Every value these programs use comes from a BPF helper, from the packet
//! itself, or from `__sk_buff`, a stable context that the verifier rewrites for
//! the running kernel. Nothing reads a field out of `struct sock` or
//! `task_struct`. That is deliberate: Aya resolves struct offsets at compile
//! time rather than relocating them at load time, so a single struct read would
//! tie a built artefact to one kernel layout. Avoiding them entirely is what
//! lets one binary load across kernel versions.
//!
//! The price is a kernel floor of 5.12, where `bpf_get_socket_cookie` became
//! available to tracing programs.

#![no_std]
#![no_main]
#![allow(clippy::pedantic)]

use aya_ebpf::bindings::{__sk_buff, BPF_ANY};
use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
};
use aya_ebpf::macros::{cgroup_skb, fentry, map};
use aya_ebpf::maps::{LruHashMap, PerCpuArray, PerCpuHashMap};
use aya_ebpf::programs::{FEntryContext, SkBuffContext};
use egresscost_abi::{stat, FlowKey, FlowStat, ProcInfo, SockOwner, AF_INET, AF_INET6, COMM_LEN};

/// Verdict meaning "let the packet through". This program only counts; it must
/// never drop traffic, so this is the only value it ever returns.
const ALLOW: i32 = 1;

/// Sized for a busy host. Both maps are LRU: an eviction costs an owner or a
/// name, never a byte, and the next send claims the socket again.
const MAX_SOCKETS: u32 = 65_536;
const MAX_PROCESSES: u32 = 16_384;
/// Process and destination pairs seen between two polls. Each entry holds one
/// counter per CPU, so memory grows with the CPU count, not the entry count.
const MAX_FLOWS: u32 = 32_768;

/// Socket cookie to the process that owns it, written from process context.
#[map]
static SOCK_OWNER: LruHashMap<u64, SockOwner> = LruHashMap::with_max_entries(MAX_SOCKETS, 0);

/// Thread group id to process name. Captured in the kernel so a process that
/// exits before the next poll can still be named.
#[map]
static PROC_INFO: LruHashMap<u32, ProcInfo> = LruHashMap::with_max_entries(MAX_PROCESSES, 0);

/// The byte counter, already joined to a process.
///
/// Per-CPU, so the read-modify-write below needs no atomics. Not LRU: an
/// eviction would drop a counter and its bytes without a trace, while a
/// refused insert is counted in `STATS`. Each poll empties the map.
#[map]
static FLOW_BYTES: PerCpuHashMap<FlowKey, FlowStat> = PerCpuHashMap::with_max_entries(MAX_FLOWS, 0);

/// Counters that let userspace say what it missed.
#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(stat::COUNT, 0);

// -- Byte counting ----------------------------------------------------------

/// Counts every packet leaving the cgroup and charges it to a process.
#[cgroup_skb]
pub fn egress(ctx: SkBuffContext) -> i32 {
    let _ = try_egress(&ctx);
    ALLOW
}

fn try_egress(ctx: &SkBuffContext) -> Result<(), ()> {
    // The IP version nibble rather than `__sk_buff.protocol`: the packet's own
    // first byte says the same thing without depending on the byte order the
    // context rewrite happens to leave that field in.
    let first: u8 = ctx.load(0).map_err(|_| ())?;
    let peer = match first >> 4 {
        4 => read_ipv4(ctx),
        6 => read_ipv6(ctx),
        _ => return Ok(()),
    }?;

    // Without an owner the bytes are still counted, under tgid 0: the totals
    // stay right when the attribution does not, and userspace shows the gap.
    let owner = lookup_owner(ctx).unwrap_or_default();
    let (bytes, packets) = on_the_wire(ctx, first);
    count(&peer, owner, bytes, packets);
    Ok(())
}

/// Bytes and packets as they leave the host.
///
/// A GSO packet reaches this hook whole, before it is cut into `gso_segs`
/// segments that each carry their own IP and transport headers, while `len`
/// holds one set of headers only. The other `gso_segs - 1` sets are added
/// here: they are a few percent of a bulk TCP transfer.
fn on_the_wire(ctx: &SkBuffContext, first: u8) -> (u64, u64) {
    let len = u64::from(ctx.len());
    // SAFETY: `__sk_buff` is this program's context. `gso_segs` is part of its
    // UAPI, not a kernel struct, and the verifier rewrites the read at load
    // time for the running kernel.
    let segs = unsafe { (*aya_ebpf::EbpfContext::as_ptr(ctx).cast::<__sk_buff>()).gso_segs };
    if segs <= 1 {
        return (len, 1);
    }
    let segs = u64::from(segs);
    match headers_len(ctx, first) {
        Some(headers) => (len + (segs - 1) * headers, segs),
        // IPv6 extension headers, or neither TCP nor UDP: the headers are
        // counted once, a small undercount.
        None => (len, segs),
    }
}

/// Length of the IP and TCP or UDP headers that every segment repeats.
fn headers_len(ctx: &SkBuffContext, first: u8) -> Option<u64> {
    let (ip_len, proto) = if first >> 4 == 4 {
        // The low nibble is the IPv4 header length in 32-bit words.
        let ip_len = usize::from(first & 0x0f) * 4;
        (ip_len, ctx.load::<u8>(IPV4_PROTO_OFFSET).ok()?)
    } else {
        (IPV6_HEADER_LEN, ctx.load::<u8>(IPV6_NEXTHDR_OFFSET).ok()?)
    };
    let transport = match proto {
        // The TCP data offset, in 32-bit words, is the high nibble of byte 12.
        IPPROTO_TCP => usize::from(ctx.load::<u8>(ip_len + 12).ok()? >> 4) * 4,
        IPPROTO_UDP => UDP_HEADER_LEN,
        _ => return None,
    };
    Some((ip_len + transport) as u64)
}

/// Where the packet goes, read from the packet rather than from any kernel
/// struct. Every IP protocol counts: ICMP, ESP or GRE bytes are billed like
/// TCP ones.
struct Peer {
    daddr: [u8; 16],
    family: u8,
}

const IPV4_PROTO_OFFSET: usize = 9;
const IPV4_DADDR_OFFSET: usize = 16;
const IPV6_NEXTHDR_OFFSET: usize = 6;
const IPV6_DADDR_OFFSET: usize = 24;
const IPV6_HEADER_LEN: usize = 40;
const UDP_HEADER_LEN: usize = 8;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

fn read_ipv4(ctx: &SkBuffContext) -> Result<Peer, ()> {
    let mut daddr = [0u8; 16];
    let raw: [u8; 4] = ctx.load(IPV4_DADDR_OFFSET).map_err(|_| ())?;
    daddr[..4].copy_from_slice(&raw);
    Ok(Peer {
        daddr,
        family: AF_INET,
    })
}

fn read_ipv6(ctx: &SkBuffContext) -> Result<Peer, ()> {
    let daddr: [u8; 16] = ctx.load(IPV6_DADDR_OFFSET).map_err(|_| ())?;
    Ok(Peer {
        daddr,
        family: AF_INET6,
    })
}

fn count(peer: &Peer, owner: SockOwner, bytes: u64, packets: u64) {
    let key = FlowKey {
        tgid: owner.tgid,
        pad: 0,
        cgroup_id: owner.cgroup_id,
        daddr: peer.daddr,
        family: peer.family,
        pad2: [0; 7],
    };

    if let Some(stat) = FLOW_BYTES.get_ptr_mut(&key) {
        // SAFETY: the pointer comes from a successful lookup in a per-CPU map,
        // so it is valid and points at this CPU's own slot. Nothing else can
        // hold it concurrently, which is why this read-modify-write needs no
        // atomics.
        unsafe {
            (*stat).bytes = (*stat).bytes.wrapping_add(bytes);
            (*stat).packets = (*stat).packets.wrapping_add(packets);
        }
        return;
    }

    let fresh = FlowStat { bytes, packets };
    if FLOW_BYTES.insert(&key, &fresh, BPF_ANY.into()).is_err() {
        // Full until the next poll drains it. These bytes cannot be counted
        // per flow, so their sum is, and userspace reports the gap.
        bump(stat::FLOW_MAP_FULL, packets);
        bump(stat::FLOW_MAP_FULL_BYTES, bytes);
    }
}

fn lookup_owner(ctx: &SkBuffContext) -> Option<SockOwner> {
    let cookie = socket_cookie_of_skb(ctx);
    if cookie == 0 {
        return None;
    }
    // SAFETY: `get` hands back a reference into map memory that stays valid for
    // the length of this program run; it is copied out immediately rather than
    // held.
    unsafe { SOCK_OWNER.get(&cookie).copied() }
}

// -- Ownership --------------------------------------------------------------

/// Fires on every send, so ownership is re-established after an LRU eviction
/// rather than being lost for the life of the socket.
#[fentry(function = "tcp_sendmsg")]
pub fn tcp_sendmsg(ctx: FEntryContext) -> u32 {
    claim_socket(&ctx)
}

#[fentry(function = "udp_sendmsg")]
pub fn udp_sendmsg(ctx: FEntryContext) -> u32 {
    claim_socket(&ctx)
}

#[fentry(function = "udpv6_sendmsg")]
pub fn udpv6_sendmsg(ctx: FEntryContext) -> u32 {
    claim_socket(&ctx)
}

/// `sendfile` does not reach `tcp_sendmsg`, and file serving is exactly the
/// egress-heavy workload this tool exists for. Both of the functions it does
/// reach are probed, because which one applies depends on the kernel: 6.5
/// removed `tcp_sendpage` and routed splice through `tcp_sendmsg_locked`
/// instead. Attaching is best-effort for both, and claiming a socket twice is
/// harmless.
#[fentry(function = "tcp_sendpage")]
pub fn tcp_sendpage(ctx: FEntryContext) -> u32 {
    claim_socket(&ctx)
}

#[fentry(function = "tcp_sendmsg_locked")]
pub fn tcp_sendmsg_locked(ctx: FEntryContext) -> u32 {
    claim_socket(&ctx)
}

fn claim_socket(ctx: &FEntryContext) -> u32 {
    // Every function probed here takes `struct sock *` as its first argument.
    // The verifier checks that against the function's BTF, so a mismatch
    // fails to load rather than reading the wrong memory.
    let sk: *const core::ffi::c_void = ctx.arg(0);
    claim(sk);
    0
}

fn claim(sk: *const core::ffi::c_void) {
    if sk.is_null() {
        return;
    }
    let cookie = socket_cookie_of_sock(sk);
    if cookie == 0 {
        return;
    }

    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if tgid == 0 {
        return;
    }

    let owner = SockOwner {
        tgid,
        pad: 0,
        // SAFETY: reads the cgroup id of the current task; valid in any
        // process context, which every caller of this function is.
        cgroup_id: unsafe { bpf_get_current_cgroup_id() },
    };
    let _ = SOCK_OWNER.insert(&cookie, &owner, 0);

    remember_name(tgid);
}

/// Records the name of the process that sends, and writes the map only when
/// the name changed. Never keeping the first name seen matters: an entry
/// outlives its process, and a PID that is reused would otherwise show the
/// name its previous holder chose.
fn remember_name(tgid: u32) {
    let Ok(comm) = bpf_get_current_comm() else {
        return;
    };
    let mut info = ProcInfo {
        comm: [0; COMM_LEN],
        ppid: 0,
        pad: 0,
    };
    info.comm.copy_from_slice(&comm);
    // SAFETY: as in `lookup_owner`: a reference into map memory, valid for
    // this program run and not held beyond the comparison.
    if let Some(known) = unsafe { PROC_INFO.get(&tgid) } {
        if same_name(&known.comm, &info.comm) {
            return;
        }
    }
    let _ = PROC_INFO.insert(&tgid, &info, BPF_ANY.into());
}

/// Compares two names as two words each: an array `==` may become a call to
/// `memcmp`, which a BPF program cannot make.
fn same_name(a: &[u8; COMM_LEN], b: &[u8; COMM_LEN]) -> bool {
    let word = |s: &[u8; COMM_LEN], i: usize| {
        u64::from_ne_bytes([
            s[i],
            s[i + 1],
            s[i + 2],
            s[i + 3],
            s[i + 4],
            s[i + 5],
            s[i + 6],
            s[i + 7],
        ])
    };
    word(a, 0) == word(b, 0) && word(a, 8) == word(b, 8)
}

// -- Helper shims -----------------------------------------------------------

fn socket_cookie_of_skb(ctx: &SkBuffContext) -> u64 {
    // SAFETY: the helper accepts a `struct __sk_buff *` for socket-aware
    // program types, which cgroup_skb is.
    unsafe {
        aya_ebpf::helpers::generated::bpf_get_socket_cookie(
            aya_ebpf::EbpfContext::as_ptr(ctx).cast(),
        )
    }
}

fn socket_cookie_of_sock(sk: *const core::ffi::c_void) -> u64 {
    // SAFETY: the pointer comes from a traced kernel function that takes or
    // returns a `struct sock *`. The helper handles a null or unusable pointer
    // by returning zero, which the caller treats as "no cookie".
    unsafe { aya_ebpf::helpers::generated::bpf_get_socket_cookie(sk.cast_mut()) }
}

fn bump(index: u32, by: u64) {
    if let Some(slot) = STATS.get_ptr_mut(index) {
        // SAFETY: per-CPU array, so this slot belongs to this CPU alone.
        unsafe { *slot = (*slot).wrapping_add(by) };
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // The verifier rejects programs that can reach an infinite loop, and none
    // of this code can panic, so this is unreachable in practice.
    loop {}
}

/// Dual licence, checked by the verifier before GPL-only helpers are allowed.
#[link_section = "license"]
#[no_mangle]
pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
