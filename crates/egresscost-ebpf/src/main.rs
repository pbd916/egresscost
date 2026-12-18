//! Kernel-side programs for egresscost.
//!
//! # Why two kinds of program
//!
//! Counting egress accurately and attributing it to a process pull in opposite
//! directions. The place where the byte count is exact -- the packet on its way
//! out -- runs partly in softirq, where there is no meaningful current process.
//! The place where the process is known -- a `sendmsg` call -- sees only the
//! payload handed to the socket, missing headers, retransmits and `sendfile`.
//!
//! So both run, and they are joined by socket cookie:
//!
//! * `cgroup_skb/egress` counts real wire bytes and looks the owner up.
//! * The `fentry`/`fexit` probes run in process context and record who owns a
//!   socket cookie.
//!
//! The join happens **here, in the kernel**, so the byte counter is keyed by
//! process rather than by socket. Ten thousand sockets to one destination
//! collapse into one map entry instead of ten thousand.
//!
//! # No struct field reads
//!
//! Every value these programs use comes from a BPF helper or from the packet
//! itself. Nothing reads a field out of `struct sock` or `task_struct`. That is
//! deliberate: aya resolves struct offsets at compile time rather than
//! relocating them at load time, so a single struct read would tie a built
//! artefact to one kernel layout. Avoiding them entirely is what lets one
//! binary load across kernel versions.
//!
//! The price is a kernel floor of 5.12, where `bpf_get_socket_cookie` became
//! available to tracing programs.

#![no_std]
#![no_main]
#![allow(clippy::pedantic)]

use aya_ebpf::bindings::{BPF_ANY, BPF_NOEXIST};
use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
};
use aya_ebpf::macros::{cgroup_skb, fentry, map};
use aya_ebpf::maps::{LruHashMap, LruPerCpuHashMap, PerCpuArray};
use aya_ebpf::programs::{FEntryContext, SkBuffContext};
use egresscost_abi::{stat, FlowKey, FlowStat, ProcInfo, SockOwner, AF_INET, AF_INET6, COMM_LEN};

/// Verdict meaning "let the packet through". This program only counts; it must
/// never drop traffic, so this is the only value it ever returns.
const ALLOW: i32 = 1;

/// Sized for a busy host. Both are LRU, so a burst of short-lived sockets
/// evicts rather than failing, and the eviction shows up in `STATS`.
const MAX_SOCKETS: u32 = 65_536;
const MAX_PROCESSES: u32 = 16_384;
/// Per-CPU, so the real entry count is this times the CPU count.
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
/// Per-CPU, so the read-modify-write below needs no atomics. LRU, so a
/// userspace stall or a pathological fan-out evicts old entries instead of
/// wedging the map full for the rest of the capture.
#[map]
static FLOW_BYTES: LruPerCpuHashMap<FlowKey, FlowStat> =
    LruPerCpuHashMap::with_max_entries(MAX_FLOWS, 0);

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
    let proto = match first >> 4 {
        4 => read_ipv4(ctx, first),
        6 => read_ipv6(ctx),
        _ => return Ok(()),
    }?;

    let Some(owner) = lookup_owner(ctx) else {
        // The bytes are still counted, under tgid 0. Totals stay right even
        // when attribution does not, and userspace shows the gap.
        bump(stat::UNATTRIBUTED_PACKETS, 1);
        bump(stat::UNATTRIBUTED_BYTES, u64::from(ctx.len()));
        return count(ctx, &proto, SockOwner::default());
    };

    count(ctx, &proto, owner)
}

/// What we need off the packet, read from the packet rather than from any
/// kernel struct.
struct Peer {
    daddr: [u8; 16],
    dport: u16,
    proto: u8,
    family: u8,
}

const IPV4_DADDR_OFFSET: usize = 16;
const IPV4_PROTO_OFFSET: usize = 9;
const IPV6_DADDR_OFFSET: usize = 24;
const IPV6_NEXTHDR_OFFSET: usize = 6;

fn read_ipv4(ctx: &SkBuffContext, first_byte: u8) -> Result<Peer, ()> {
    let mut daddr = [0u8; 16];
    let raw: [u8; 4] = ctx.load(IPV4_DADDR_OFFSET).map_err(|_| ())?;
    daddr[..4].copy_from_slice(&raw);

    let proto: u8 = ctx.load(IPV4_PROTO_OFFSET).map_err(|_| ())?;
    // Low nibble of the first byte is the header length in 32-bit words, so
    // options shift the transport header and must be accounted for.
    let header_len = usize::from(first_byte & 0x0f) * 4;

    Ok(Peer {
        daddr,
        dport: read_dport(ctx, proto, header_len)?,
        proto,
        family: AF_INET,
    })
}

fn read_ipv6(ctx: &SkBuffContext) -> Result<Peer, ()> {
    let daddr: [u8; 16] = ctx.load(IPV6_DADDR_OFFSET).map_err(|_| ())?;
    let proto: u8 = ctx.load(IPV6_NEXTHDR_OFFSET).map_err(|_| ())?;

    // Extension headers are not walked. The destination address, which is what
    // pricing needs, is already in hand; only the port would be wrong, and a
    // packet carrying extension headers reports port 0 rather than a guess.
    Ok(Peer {
        daddr,
        dport: read_dport(ctx, proto, 40).unwrap_or(0),
        proto,
        family: AF_INET6,
    })
}

/// Destination port sits at the same offset for TCP and UDP.
fn read_dport(ctx: &SkBuffContext, proto: u8, header_len: usize) -> Result<u16, ()> {
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Ok(0);
    }
    let raw: [u8; 2] = ctx.load(header_len + 2).map_err(|_| ())?;
    Ok(u16::from_be_bytes(raw))
}

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

fn count(ctx: &SkBuffContext, peer: &Peer, owner: SockOwner) -> Result<(), ()> {
    if peer.proto != IPPROTO_TCP && peer.proto != IPPROTO_UDP {
        bump(stat::UNSUPPORTED_PROTO, 1);
        return Ok(());
    }

    let key = FlowKey {
        tgid: owner.tgid,
        pad: 0,
        cgroup_id: owner.cgroup_id,
        daddr: peer.daddr,
        dport: peer.dport,
        proto: peer.proto,
        family: peer.family,
        pad2: 0,
    };

    let bytes = u64::from(ctx.len());

    if let Some(stat) = FLOW_BYTES.get_ptr_mut(&key) {
        // SAFETY: the pointer comes from a successful lookup in a per-CPU map,
        // so it is valid and points at this CPU's own slot. Nothing else can
        // hold it concurrently, which is why this read-modify-write needs no
        // atomics.
        unsafe {
            (*stat).bytes = (*stat).bytes.wrapping_add(bytes);
            (*stat).packets = (*stat).packets.wrapping_add(1);
        }
        return Ok(());
    }

    let fresh = FlowStat { bytes, packets: 1 };
    if FLOW_BYTES.insert(&key, &fresh, BPF_ANY.into()).is_err() {
        // The map is full. Say so rather than silently under-counting.
        bump(stat::FLOW_MAP_FULL, 1);
    }
    Ok(())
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

/// Records a process name once. Written with `BPF_NOEXIST` so the common case
/// -- a socket that already has a name recorded -- costs a failed insert rather
/// than a `bpf_get_current_comm` on every single send.
fn remember_name(tgid: u32) {
    // SAFETY: as in `lookup_owner` -- a reference into map memory, valid for
    // this program run and not held beyond the test below.
    if unsafe { PROC_INFO.get(&tgid) }.is_some() {
        return;
    }
    let Ok(comm) = bpf_get_current_comm() else {
        return;
    };
    let mut info = ProcInfo {
        comm: [0; COMM_LEN],
        ppid: 0,
        pad: 0,
    };
    info.comm.copy_from_slice(&comm);
    let _ = PROC_INFO.insert(&tgid, &info, BPF_NOEXIST.into());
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
