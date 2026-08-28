//! Types shared between the egresscost eBPF programs and userspace.
//!
//! Everything here is `repr(C)` and plain old data: these structs are read out
//! of BPF maps byte for byte, so their layout is the wire format between the
//! kernel half of the tool and the rest of it. Changing a field is a breaking
//! change to a recorded capture as much as to the loader.

#![cfg_attr(not(feature = "user"), no_std)]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `AF_INET`, as the kernel numbers it.
pub const AF_INET: u8 = 2;
/// `AF_INET6`, as the kernel numbers it.
pub const AF_INET6: u8 = 10;

/// Length of `task_struct.comm`, fixed by the kernel.
pub const COMM_LEN: usize = 16;

/// IP protocol numbers we count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Proto {
    Tcp = 6,
    Udp = 17,
}

impl Proto {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            6 => Some(Self::Tcp),
            17 => Some(Self::Udp),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Identifies a process across PID reuse. **Userspace only.**
///
/// A PID alone is not an identity: the kernel recycles them, and a long-running
/// capture will see the same number belong to two different programs. Pairing
/// it with the task's start time makes it unique for as long as anyone cares.
///
/// The start time is read from `/proc/<pid>/stat` by userspace, not by the
/// kernel programs. Getting it in BPF would mean reading a field out of
/// `task_struct`, and a field offset baked in at compile time is exactly the
/// portability trap this design avoids: every kernel-side value here comes from
/// a BPF helper or from the packet itself, so the programs load unchanged
/// across kernel versions. The cost is bounded and stated: a PID recycled
/// within a single poll interval can have at most that interval's bytes
/// attributed to its predecessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ProcKey {
    pub tgid: u32,
    pub start_time_ns: u64,
}

/// Key of the in-kernel byte counter.
///
/// The join to a process happens in the kernel, so this is keyed by process and
/// destination rather than by socket. Ten thousand sockets to the same bucket
/// collapse into one entry instead of ten thousand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct FlowKey {
    /// Thread group id, or zero when the bytes could not be attributed.
    pub tgid: u32,
    /// Explicit padding. Present so the struct has no implicit hole: these
    /// bytes are hashed as part of a BPF map key and must be initialised.
    pub pad: u32,
    pub cgroup_id: u64,
    /// Destination address. IPv4 occupies the first four bytes.
    pub daddr: [u8; 16],
    pub dport: u16,
    pub proto: u8,
    pub family: u8,
    /// Trailing padding, as above.
    pub pad2: u32,
}

/// Value of the in-kernel byte counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct FlowStat {
    pub bytes: u64,
    pub packets: u64,
}

/// What a socket cookie maps to, written by the process-context probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct SockOwner {
    pub tgid: u32,
    /// Explicit padding, as in [`FlowKey`].
    pub pad: u32,
    pub cgroup_id: u64,
}

/// Process name, captured in the kernel so a process that exits before the next
/// poll can still be named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ProcInfo {
    pub comm: [u8; COMM_LEN],
    pub ppid: u32,
    /// Explicit padding. Present so the struct has no implicit hole: these
    /// bytes are hashed as part of a BPF map key and must be initialised.
    pub pad: u32,
}

/// Indices into the `STATS` array.
pub mod stat {
    /// Packets counted but not attributable to a process.
    pub const UNATTRIBUTED_PACKETS: u32 = 0;
    /// Bytes counted but not attributable to a process.
    pub const UNATTRIBUTED_BYTES: u32 = 1;
    /// Flow-map insertions that failed because the map was full.
    pub const FLOW_MAP_FULL: u32 = 2;
    /// Packets seen with a protocol we do not count.
    pub const UNSUPPORTED_PROTO: u32 = 3;
    /// Number of counters.
    pub const COUNT: u32 = 4;
}

impl FlowKey {
    /// The destination address, or `None` if the family byte is not one we set.
    #[must_use]
    pub const fn dest_ip(&self) -> Option<IpAddr> {
        match self.family {
            AF_INET => {
                let [a, b, c, d, ..] = self.daddr;
                Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
            }
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::new(
                u16::from_be_bytes([self.daddr[0], self.daddr[1]]),
                u16::from_be_bytes([self.daddr[2], self.daddr[3]]),
                u16::from_be_bytes([self.daddr[4], self.daddr[5]]),
                u16::from_be_bytes([self.daddr[6], self.daddr[7]]),
                u16::from_be_bytes([self.daddr[8], self.daddr[9]]),
                u16::from_be_bytes([self.daddr[10], self.daddr[11]]),
                u16::from_be_bytes([self.daddr[12], self.daddr[13]]),
                u16::from_be_bytes([self.daddr[14], self.daddr[15]]),
            ))),
            _ => None,
        }
    }

    /// True when no process could be attached to these bytes. They are still
    /// counted; the totals stay right even when the attribution does not.
    #[must_use]
    pub const fn is_unattributed(&self) -> bool {
        self.tgid == 0
    }
}

impl Default for ProcInfo {
    fn default() -> Self {
        Self {
            comm: [0; COMM_LEN],
            ppid: 0,
            pad: 0,
        }
    }
}

impl ProcInfo {
    /// The process name, stopping at the first NUL. Invalid UTF-8 yields
    /// `None` rather than a replacement-character soup that looks like a name.
    #[must_use]
    pub fn comm_str(&self) -> Option<&str> {
        let end = match self.comm.iter().position(|&b| b == 0) {
            Some(i) => i,
            None => COMM_LEN,
        };
        core::str::from_utf8(&self.comm[..end]).ok()
    }
}

#[cfg(all(feature = "user", target_os = "linux"))]
mod pod {
    use super::{FlowKey, FlowStat, ProcInfo, SockOwner};

    // SAFETY: every one of these is repr(C) plain old data with no padding
    // holes left uninitialised (explicit `_pad` fields cover them) and no
    // invalid bit patterns, which is exactly what aya::Pod requires.
    unsafe impl aya::Pod for FlowKey {}
    unsafe impl aya::Pod for FlowStat {}
    unsafe impl aya::Pod for SockOwner {}
    unsafe impl aya::Pod for ProcInfo {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_ipv4_destination_from_the_first_four_bytes() {
        let mut key = FlowKey {
            family: AF_INET,
            ..Default::default()
        };
        key.daddr[..4].copy_from_slice(&[52, 217, 1, 1]);
        assert_eq!(key.dest_ip(), Some("52.217.1.1".parse().unwrap()));
    }

    #[test]
    fn reads_an_ipv6_destination() {
        let addr: core::net::Ipv6Addr = "2600:1f18::1".parse().unwrap();
        let key = FlowKey {
            family: AF_INET6,
            daddr: addr.octets(),
            ..Default::default()
        };
        assert_eq!(key.dest_ip(), Some(core::net::IpAddr::V6(addr)));
    }

    #[test]
    fn an_unset_family_yields_no_address_rather_than_a_wrong_one() {
        assert_eq!(FlowKey::default().dest_ip(), None);
    }

    #[test]
    fn a_zero_tgid_marks_bytes_we_could_not_attribute() {
        assert!(FlowKey::default().is_unattributed());
        let attributed = FlowKey {
            tgid: 42,
            ..Default::default()
        };
        assert!(!attributed.is_unattributed());
    }

    #[test]
    fn the_same_pid_at_a_different_start_time_is_a_different_process() {
        // PID reuse must not let a new process inherit a dead one's cost.
        let a = ProcKey {
            tgid: 1234,
            start_time_ns: 1_000,
        };
        let b = ProcKey {
            tgid: 1234,
            start_time_ns: 2_000,
        };
        assert_ne!(a, b);
    }

    #[test]
    fn reads_a_process_name_up_to_the_nul() {
        let mut info = ProcInfo::default();
        info.comm[..5].copy_from_slice(b"nginx");
        assert_eq!(info.comm_str(), Some("nginx"));
    }

    #[test]
    fn reads_a_process_name_that_fills_the_whole_field() {
        let info = ProcInfo {
            comm: *b"0123456789abcdef",
            ..Default::default()
        };
        assert_eq!(info.comm_str(), Some("0123456789abcdef"));
    }

    #[test]
    fn a_process_name_that_is_not_utf8_is_reported_as_absent() {
        let mut info = ProcInfo::default();
        info.comm[0] = 0xff;
        assert_eq!(info.comm_str(), None);
    }

    #[test]
    fn protocol_numbers_match_the_ip_registry() {
        assert_eq!(Proto::from_u8(6), Some(Proto::Tcp));
        assert_eq!(Proto::from_u8(17), Some(Proto::Udp));
        assert_eq!(Proto::from_u8(1), None, "icmp is not counted");
    }

    #[test]
    fn abi_structs_have_no_padding_holes() {
        // aya::Pod reads these as raw bytes. An implicit padding hole would be
        // uninitialised memory in a hash key, making equal keys compare
        // unequal at random.
        assert_eq!(core::mem::size_of::<FlowStat>(), 16);
        assert_eq!(core::mem::size_of::<SockOwner>(), 16);
        assert_eq!(core::mem::size_of::<ProcInfo>(), 24);
        // tgid + pad + cgroup_id + daddr + dport + proto + family + pad
        assert_eq!(
            core::mem::size_of::<FlowKey>(),
            4 + 4 + 8 + 16 + 2 + 1 + 1 + 4
        );
        // Every kernel-side type must be a whole number of its own alignment,
        // or the kernel and userspace disagree about the key length.
        assert_eq!(
            core::mem::size_of::<FlowKey>() % core::mem::align_of::<FlowKey>(),
            0
        );
    }
}
