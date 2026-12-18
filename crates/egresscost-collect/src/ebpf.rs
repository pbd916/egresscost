//! The live eBPF backend.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use aya::maps::{MapData, PerCpuArray, PerCpuHashMap};
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, FEntry};
use aya::{Btf, Ebpf, EbpfLoader};
use egresscost_abi::{stat, FlowKey, FlowStat, ProcInfo, ProcKey, Proto};
use egresscost_core::{FlowDelta, FlowId, KernelStats, ProcessMeta};
use tracing::debug;

use crate::collector::{CollectError, Collector, CollectorInfo, Poll};
use crate::preflight::{self, Preflight};
use crate::procfs;

/// Programs that must attach. Without byte counting there is nothing to show.
const REQUIRED_PROGRAM: &str = "egress";

/// Ownership probes. Each is attached best-effort: which of them exists depends
/// on the kernel version, and claiming a socket twice is harmless.
const OWNERSHIP_PROBES: &[(&str, &str)] = &[
    ("tcp_sendmsg", "tcp_sendmsg"),
    ("tcp_sendmsg_locked", "tcp_sendmsg_locked"),
    ("udp_sendmsg", "udp_sendmsg"),
    ("tcp_sendpage", "tcp_sendpage"),
];

/// How the collector should behave.
#[derive(Debug, Clone)]
pub struct EbpfConfig {
    /// cgroup v2 mount point to attach at.
    pub cgroup_path: PathBuf,
    /// `/proc`, overridable so tests can point at a fixture tree.
    pub proc_path: PathBuf,
    /// Longest command line kept for a process.
    pub max_cmdline: usize,
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            cgroup_path: PathBuf::from("/sys/fs/cgroup"),
            proc_path: PathBuf::from("/proc"),
            max_cmdline: 120,
        }
    }
}

/// Reads flow counters out of the kernel.
pub struct EbpfCollector {
    bpf: Ebpf,
    config: EbpfConfig,
    /// Attached links, held so the kernel keeps the programs attached. Dropping
    /// these detaches everything.
    _links: Vec<LinkHandle>,
    attached: Vec<&'static str>,
    /// Cached `tgid` to identity mapping, so `/proc` is read once per process
    /// rather than once per poll.
    known: HashMap<u32, ProcKey>,
    clock_ticks_per_sec: u64,
    boot_time_ns: u64,
    kernel: String,
}

/// Keeps a link alive without naming its concrete type at every site.
///
/// The ids are never read. They are held because dropping a link detaches the
/// program, so these must outlive the collector.
#[allow(dead_code)]
enum LinkHandle {
    CgroupSkb(aya::programs::cgroup_skb::CgroupSkbLinkId),
    FEntry(aya::programs::fentry::FEntryLinkId),
}

impl std::fmt::Debug for EbpfCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EbpfCollector")
            .field("attached", &self.attached)
            .field("kernel", &self.kernel)
            .finish_non_exhaustive()
    }
}

impl EbpfCollector {
    /// Loads and attaches the programs.
    ///
    /// `object` is the compiled BPF ELF. It is passed in rather than read here
    /// so the caller decides whether it came from the binary itself or from a
    /// file, and so this function stays testable.
    pub fn load(object: &[u8], config: EbpfConfig) -> Result<Self, LoadError> {
        let checks = preflight::run(&config.cgroup_path);
        checks.into_result()?;

        let mut bpf = EbpfLoader::new()
            .load(object)
            .map_err(|e| LoadError::Load(e.to_string()))?;

        let mut links = Vec::new();
        let mut attached = Vec::new();

        // Byte counting first: if this cannot attach there is no point going on.
        {
            let program: &mut CgroupSkb = bpf
                .program_mut(REQUIRED_PROGRAM)
                .ok_or(LoadError::MissingProgram(REQUIRED_PROGRAM))?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| LoadError::Load(e.to_string()))?;
            program
                .load()
                .map_err(|e| LoadError::Verifier(REQUIRED_PROGRAM, with_causes(&e)))?;

            let cgroup = std::fs::File::open(&config.cgroup_path).map_err(|e| {
                LoadError::Cgroup(config.cgroup_path.display().to_string(), e.to_string())
            })?;
            // aya attaches with a bpf link, which shares the cgroup with other
            // programs anyway; `bpf_link_create` refuses BPF_F_ALLOW_MULTI with EINVAL.
            let link = program
                .attach(
                    cgroup,
                    CgroupSkbAttachType::Egress,
                    CgroupAttachMode::Single,
                )
                .map_err(|e| LoadError::Attach(REQUIRED_PROGRAM, with_causes(&e)))?;
            links.push(LinkHandle::CgroupSkb(link));
            attached.push(REQUIRED_PROGRAM);
        }

        let type_info = Btf::from_sys_fs().map_err(|e| LoadError::NoBtf(e.to_string()))?;

        for (program_name, kernel_fn) in OWNERSHIP_PROBES {
            match attach_fentry(&mut bpf, program_name, kernel_fn, &type_info) {
                Ok(link) => {
                    links.push(LinkHandle::FEntry(link));
                    attached.push(program_name);
                }
                Err(reason) => {
                    // Expected: 6.5 removed tcp_sendpage, older kernels lack
                    // tcp_sendmsg_locked as a traceable symbol.
                    debug!(
                        program = program_name,
                        reason, "ownership probe not attached"
                    );
                }
            }
        }

        if !attached.iter().any(|p| *p != REQUIRED_PROGRAM) {
            return Err(LoadError::NoOwnershipProbes);
        }

        Ok(Self {
            bpf,
            config,
            _links: links,
            attached,
            known: HashMap::new(),
            clock_ticks_per_sec: clock_ticks_per_sec(),
            boot_time_ns: 0,
            kernel: preflight::kernel_release().unwrap_or_else(|| "unknown".into()),
        })
    }

    /// Programs actually attached, for the header and for diagnostics.
    #[must_use]
    pub fn attached_programs(&self) -> &[&'static str] {
        &self.attached
    }

    /// Drains the flow map, deleting as it reads.
    ///
    /// Delete-on-read gives exact deltas without keeping a shadow copy of every
    /// counter, and stops a flow that has finished from being re-reported for
    /// the rest of the capture.
    fn drain_flows(&mut self) -> Result<Vec<(FlowKey, u64, u64)>, CollectError> {
        let map = self
            .bpf
            .map_mut("FLOW_BYTES")
            .ok_or_else(|| CollectError::Kernel("FLOW_BYTES map is missing".into()))?;
        let mut flows: PerCpuHashMap<&mut MapData, FlowKey, FlowStat> = map
            .try_into()
            .map_err(|e: aya::maps::MapError| CollectError::Kernel(e.to_string()))?;

        // Keys are collected first: mutating the map while iterating it is not
        // sound, and a key that vanishes underneath us is simply skipped.
        let keys: Vec<FlowKey> = flows.keys().filter_map(Result::ok).collect();

        let mut deltas = Vec::with_capacity(keys.len());
        for key in keys {
            let Ok(values) = flows.get(&key, 0) else {
                continue;
            };
            // Summed across CPUs: the kernel counted on whichever CPU handled
            // the packet.
            let mut bytes = 0u64;
            let mut packets = 0u64;
            for v in values.iter() {
                bytes = bytes.saturating_add(v.bytes);
                packets = packets.saturating_add(v.packets);
            }
            let _ = flows.remove(&key);

            if bytes == 0 {
                continue;
            }
            deltas.push((key, bytes, packets));
        }
        Ok(deltas)
    }

    /// Turns a kernel flow key into a userspace identity, pairing the `tgid`
    /// with the start time read from `/proc`.
    fn flow_id(&mut self, key: &FlowKey) -> Option<FlowId> {
        let dest = key.dest_ip()?;
        let proto = Proto::from_u8(key.proto)?;
        let proc = if key.tgid == 0 {
            // Unattributed. Kept, because the totals must stay right.
            ProcKey::default()
        } else {
            self.identify(key.tgid)
        };
        Some(FlowId {
            proc,
            cgroup_id: key.cgroup_id,
            dest,
            dport: key.dport,
            proto,
        })
    }

    /// Resolves a `tgid` to an identity, caching the answer.
    ///
    /// A process that has already exited cannot be read from `/proc`, so its
    /// start time is unavailable and the identity falls back to the `tgid`
    /// alone. That is the only case where PID reuse could merge two processes,
    /// and it requires the reuse to happen inside one poll interval.
    fn identify(&mut self, tgid: u32) -> ProcKey {
        if let Some(key) = self.known.get(&tgid) {
            return *key;
        }
        let start_time_ns = procfs::read_process(&self.config.proc_path, tgid, 0)
            .map_or(0, |d| {
                d.start_time_ticks * 1_000_000_000 / self.clock_ticks_per_sec.max(1)
            })
            .saturating_add(self.boot_time_ns);
        let key = ProcKey {
            tgid,
            start_time_ns,
        };
        self.known.insert(tgid, key);
        key
    }

    /// Reads names for processes we have not described yet.
    fn collect_processes(&mut self, deltas: &[FlowDelta]) -> Vec<(ProcKey, ProcessMeta)> {
        let kernel_names = self.kernel_process_names();
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for delta in deltas {
            let key = delta.id.proc;
            if key.tgid == 0 || !seen.insert(key) {
                continue;
            }
            let mut meta =
                procfs::read_process(&self.config.proc_path, key.tgid, self.config.max_cmdline)
                    .map_or_default(|d| d.meta);

            // The kernel captured the name while the process was alive, so it
            // survives a process that exited before this poll.
            if meta.comm.is_none() {
                meta.comm = kernel_names.get(&key.tgid).cloned();
            }
            out.push((key, meta));
        }
        out
    }

    fn kernel_process_names(&self) -> HashMap<u32, String> {
        let Some(map) = self.bpf.map("PROC_INFO") else {
            return HashMap::new();
        };
        let Ok(info): Result<aya::maps::HashMap<_, u32, ProcInfo>, _> = map.try_into() else {
            return HashMap::new();
        };
        info.iter()
            .filter_map(Result::ok)
            .filter_map(|(tgid, i)| i.comm_str().map(|c| (tgid, c.to_owned())))
            .collect()
    }

    fn read_stats(&self) -> KernelStats {
        let Some(map) = self.bpf.map("STATS") else {
            return KernelStats::default();
        };
        let Ok(stats): Result<PerCpuArray<_, u64>, _> = map.try_into() else {
            return KernelStats::default();
        };
        let read = |index: u32| -> u64 {
            stats.get(&index, 0).map_or(0, |values| {
                values.iter().copied().fold(0u64, u64::saturating_add)
            })
        };
        KernelStats {
            unattributed_packets: read(stat::UNATTRIBUTED_PACKETS),
            unattributed_bytes: read(stat::UNATTRIBUTED_BYTES),
            flow_map_full: read(stat::FLOW_MAP_FULL),
            unsupported_proto: read(stat::UNSUPPORTED_PROTO),
        }
    }

    /// Drops cached identities for processes that no longer exist, so a host
    /// churning through short-lived processes does not grow the cache forever.
    pub fn forget_dead_processes(&mut self) {
        let proc_path = self.config.proc_path.clone();
        self.known
            .retain(|tgid, _| proc_path.join(tgid.to_string()).exists());
    }
}

fn attach_fentry(
    ebpf: &mut Ebpf,
    program_name: &str,
    kernel_fn: &str,
    type_info: &Btf,
) -> Result<aya::programs::fentry::FEntryLinkId, String> {
    let program: &mut FEntry = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("program {program_name} is not in the object"))?
        .try_into()
        .map_err(|e: aya::programs::ProgramError| e.to_string())?;
    program
        .load(kernel_fn, type_info)
        .map_err(|e| with_causes(&e))?;
    program.attach().map_err(|e| with_causes(&e))
}

/// aya puts the errno in the source of its error, not in its message, and the
/// errno is what says why the kernel refused.
fn with_causes(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

fn clock_ticks_per_sec() -> u64 {
    // SAFETY: sysconf with a valid name has no preconditions and no side
    // effects.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 {
        ticks as u64
    } else {
        // The value on every Linux port that matters. Falling back is better
        // than dividing by zero.
        100
    }
}

impl Collector for EbpfCollector {
    fn poll(&mut self) -> Result<Poll, CollectError> {
        // Draining and identifying are separate passes: the first holds a
        // mutable borrow of the map, the second needs one of the identity
        // cache, and doing them together would need both at once.
        let raw = self.drain_flows()?;
        let deltas: Vec<FlowDelta> = raw
            .into_iter()
            .filter_map(|(key, bytes, packets)| {
                Some(FlowDelta {
                    id: self.flow_id(&key)?,
                    bytes,
                    packets,
                })
            })
            .collect();
        let processes = self.collect_processes(&deltas);
        Ok(Poll {
            deltas,
            processes,
            stats: self.read_stats(),
        })
    }

    fn info(&self) -> CollectorInfo {
        CollectorInfo {
            kind: "ebpf",
            detail: format!(
                "kernel {}, programs: {}",
                self.kernel,
                self.attached.join(", ")
            ),
            exact_bytes: true,
        }
    }
}

/// Why the collector could not start. Every variant says what to do about it.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("{0}")]
    Preflight(#[from] Preflight),
    #[error("the compiled eBPF object could not be loaded: {0}")]
    Load(String),
    #[error("program {0:?} is missing from the compiled object; the build is inconsistent")]
    MissingProgram(&'static str),
    #[error("the kernel verifier rejected program {0:?}: {1}")]
    Verifier(&'static str, String),
    #[error("could not open cgroup {0}: {1}")]
    Cgroup(String, String),
    #[error("could not attach program {0:?}: {1}")]
    Attach(&'static str, String),
    #[error(
        "the kernel has no BTF at /sys/kernel/btf/vmlinux ({0}); \
         egresscost needs a kernel built with CONFIG_DEBUG_INFO_BTF"
    )]
    NoBtf(String),
    #[error(
        "no ownership probe could attach, so egress could be counted but not \
         attributed to any process; this usually means the kernel is older than 5.12"
    )]
    NoOwnershipProbes,
}

/// The compiled eBPF object, when it was built into this binary.
///
/// Release builds enable the `embed-bpf` feature so the shipped artefact is
/// self-contained. Development builds leave it off, which keeps `cargo check`
/// free of a `bpf-linker` dependency, and the object is loaded from disk.
///
/// The build script always writes something at the include site -- the real
/// object, or nothing at all -- so this compiles either way and reports an
/// empty placeholder as "not embedded" rather than as a zero-length program.
#[must_use]
pub fn embedded_object() -> Option<&'static [u8]> {
    static OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/egresscost.bpf.o"));
    if OBJECT.is_empty() {
        None
    } else {
        Some(OBJECT)
    }
}

/// Where the object is looked for when it is not embedded.
#[must_use]
pub fn default_object_path() -> PathBuf {
    std::env::var_os("EGRESSCOST_BPF_OBJECT").map_or_else(
        || PathBuf::from("/usr/lib/egresscost/egresscost.bpf.o"),
        PathBuf::from,
    )
}

/// Reads the object from wherever it is, explaining what to do if it is absent.
///
/// # Errors
/// Returns a message naming the path tried and how to produce the object.
pub fn load_object(explicit: Option<&Path>) -> Result<std::borrow::Cow<'static, [u8]>, String> {
    if let Some(path) = explicit {
        return std::fs::read(path)
            .map(std::borrow::Cow::Owned)
            .map_err(|e| format!("could not read {}: {e}", path.display()));
    }
    if let Some(bytes) = embedded_object() {
        return Ok(std::borrow::Cow::Borrowed(bytes));
    }
    let path = default_object_path();
    std::fs::read(&path)
        .map(std::borrow::Cow::Owned)
        .map_err(|e| {
            format!(
                "could not read the eBPF object at {} ({e}). Build it with \
             `cargo xtask build-ebpf`, then pass --bpf-object or set \
             EGRESSCOST_BPF_OBJECT. Release builds embed it.",
                path.display()
            )
        })
}
