//! The live eBPF backend.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use aya::maps::{MapData, PerCpuArray, PerCpuHashMap};
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, FEntry};
use aya::{Btf, Ebpf, EbpfLoader};
use egresscost_abi::{stat, FlowKey, FlowStat, ProcInfo, ProcKey};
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
    ("udpv6_sendmsg", "udpv6_sendmsg"),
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
    identities: procfs::Identities,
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
            if !attach_point_allowed(&cgroup, runs_privileged()) {
                return Err(LoadError::Cgroup(
                    config.cgroup_path.display().to_string(),
                    "this binary runs with capabilities, so it attaches only at the root of \
                     the cgroup v2 hierarchy, outside any container"
                        .to_owned(),
                ));
            }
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
            identities: procfs::Identities::new(config.proc_path.clone(), clock_ticks_per_sec()),
            config,
            _links: links,
            attached,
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

    /// Turns kernel flow keys into userspace identities, pairing each `tgid`
    /// with the start time `/proc` gives it now.
    ///
    /// A PID recycled between two polls can still lend that interval's bytes
    /// to whichever process holds it when the poll reads `/proc`.
    fn identify_flows(&mut self, raw: Vec<(FlowKey, u64, u64)>) -> Vec<FlowDelta> {
        // One read per process per poll, however many flows it has.
        let mut identified: HashMap<u32, ProcKey> = HashMap::new();
        let deltas = raw
            .into_iter()
            .filter_map(|(key, bytes, packets)| {
                let proc = if key.is_unattributed() {
                    // Kept, because the totals must stay right.
                    ProcKey::default()
                } else {
                    *identified
                        .entry(key.tgid)
                        .or_insert_with(|| self.identities.identify(key.tgid))
                };
                Some(FlowDelta {
                    id: FlowId {
                        proc,
                        cgroup_id: key.cgroup_id,
                        dest: key.dest_ip()?,
                    },
                    bytes,
                    packets,
                })
            })
            .collect();
        self.identities.forget_exited();
        deltas
    }

    /// Describes each process this poll's flows belong to.
    fn collect_processes(&self, deltas: &[FlowDelta]) -> Vec<(ProcKey, ProcessMeta)> {
        // Asked one tgid at a time, and only for a process `/proc` no longer
        // shows: reading the whole map costs two syscalls per entry.
        let kernel_names: Option<aya::maps::HashMap<_, u32, ProcInfo>> = self
            .bpf
            .map("PROC_INFO")
            .and_then(|map| map.try_into().ok());
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for delta in deltas {
            let key = delta.id.proc;
            if key.tgid == 0 || !seen.insert(key) {
                continue;
            }
            let mut meta =
                procfs::read_process(&self.config.proc_path, key.tgid, self.config.max_cmdline)
                    .unwrap_or_default();

            // The kernel captured the name while the process was alive, so it
            // survives a process that exited before this poll.
            if meta.comm.is_none() {
                meta.comm = kernel_names
                    .as_ref()
                    .and_then(|names| names.get(&key.tgid, 0).ok())
                    .map(|info| String::from_utf8_lossy(info.comm_bytes()).into_owned())
                    .filter(|name| !name.is_empty());
            }
            out.push((key, meta));
        }
        out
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
            flow_map_full: read(stat::FLOW_MAP_FULL),
            flow_map_full_bytes: read(stat::FLOW_MAP_FULL_BYTES),
        }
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
        let deltas = self.identify_flows(raw);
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
/// The build script always writes something at the include site, the real
/// object or an empty file, so this compiles either way and reports an empty
/// placeholder as "not embedded" rather than as a zero-length program.
#[must_use]
pub fn embedded_object() -> Option<&'static [u8]> {
    static OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/egresscost.bpf.o"));
    if OBJECT.is_empty() {
        None
    } else {
        Some(OBJECT)
    }
}

/// Where the object is looked for when it is not embedded and the caller names
/// none.
const DEFAULT_OBJECT: &str = "/usr/lib/egresscost/egresscost.bpf.o";

/// Picks the object file to load: `None` for the embedded one.
///
/// A binary that embeds its object, or that runs with capabilities its caller
/// lacks (installed with setcap), never loads a file the caller names. That
/// would lend the capabilities to any program the caller wrote: reading every
/// packet's payload, or dropping it.
fn object_path(
    explicit: Option<&Path>,
    from_env: Option<PathBuf>,
    embedded: bool,
    privileged: bool,
) -> Result<Option<PathBuf>, String> {
    if !embedded && !privileged {
        return Ok(Some(explicit.map_or_else(
            || from_env.unwrap_or_else(|| PathBuf::from(DEFAULT_OBJECT)),
            Path::to_path_buf,
        )));
    }
    if let Some(path) = explicit {
        let why = if embedded {
            "this binary embeds its eBPF object".to_owned()
        } else {
            format!("this binary runs with capabilities, so it loads only {DEFAULT_OBJECT}")
        };
        return Err(format!("--bpf-object {} is refused: {why}", path.display()));
    }
    Ok((!embedded).then(|| PathBuf::from(DEFAULT_OBJECT)))
}

/// Whether the program may attach at `cgroup`. A binary that runs with
/// capabilities its caller lacks attaches only at the root of the hierarchy:
/// below it, the always-allow program would replace an egress filter that an
/// ancestor attached with override allowed, for that subtree.
///
/// It takes the open directory that is then attached, not its path: a link
/// could point elsewhere by the time the path is opened.
fn attach_point_allowed(cgroup: &std::fs::File, privileged: bool) -> bool {
    use std::os::fd::AsRawFd as _;

    if !privileged {
        return true;
    }
    // The kernel gives a `cgroup.type` to every cgroup but the root. The root
    // of a mount proves nothing: in a cgroup namespace, it is any cgroup.
    // SAFETY: the descriptor is open for as long as `cgroup` is borrowed, and
    // the name is a NUL-terminated string.
    let found =
        unsafe { libc::faccessat(cgroup.as_raw_fd(), c"cgroup.type".as_ptr(), libc::F_OK, 0) };
    found != 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound
}

/// Whether the kernel ran this binary with more privilege than its caller has,
/// as it does for file capabilities.
fn runs_privileged() -> bool {
    // SAFETY: getauxval only reads the auxiliary vector the kernel gave the
    // process; it has no preconditions.
    unsafe { libc::getauxval(libc::AT_SECURE) != 0 }
}

/// Reads the object from wherever it is, explaining what to do if it is absent.
///
/// # Errors
/// Returns a message naming the path tried and how to produce the object, or
/// why the path the caller named is refused.
pub fn load_object(explicit: Option<&Path>) -> Result<std::borrow::Cow<'static, [u8]>, String> {
    let embedded = embedded_object();
    let path = object_path(
        explicit,
        std::env::var_os("EGRESSCOST_BPF_OBJECT").map(PathBuf::from),
        embedded.is_some(),
        runs_privileged(),
    )?;
    let Some(path) = path else {
        return Ok(std::borrow::Cow::Borrowed(embedded.unwrap_or_default()));
    };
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

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{attach_point_allowed, object_path, DEFAULT_OBJECT};

    #[test]
    fn a_binary_with_capabilities_refuses_the_object_its_caller_names() {
        let evil = Some(Path::new("/tmp/evil.o"));
        let err = object_path(evil, None, false, true).unwrap_err();
        assert!(err.contains("runs with capabilities"), "{err}");
        let err = object_path(evil, None, true, false).unwrap_err();
        assert!(err.contains("embeds"), "{err}");
    }

    #[test]
    fn a_binary_with_capabilities_attaches_only_at_the_root_cgroup() {
        let dir = tempfile::tempdir().unwrap();
        let cgroup = std::fs::File::open(dir.path()).unwrap();
        assert!(attach_point_allowed(&cgroup, true));
        // What the kernel puts in every cgroup but the root.
        std::fs::write(dir.path().join("cgroup.type"), "domain\n").unwrap();
        assert!(!attach_point_allowed(&cgroup, true));
        assert!(attach_point_allowed(&cgroup, false));
        // Not a directory: the answer is unknown, so it is no.
        let file = std::fs::File::open(dir.path().join("cgroup.type")).unwrap();
        assert!(!attach_point_allowed(&file, true));
    }

    #[test]
    fn a_binary_with_capabilities_ignores_the_environment() {
        let evil = Some(PathBuf::from("/tmp/evil.o"));
        assert_eq!(
            object_path(None, evil.clone(), false, true),
            Ok(Some(PathBuf::from(DEFAULT_OBJECT)))
        );
        assert_eq!(object_path(None, evil, true, false), Ok(None));
    }

    #[test]
    fn a_development_build_loads_the_object_it_is_given() {
        let named = Some(Path::new("named.o"));
        let from_env = Some(PathBuf::from("env.o"));
        assert_eq!(
            object_path(named, from_env.clone(), false, false),
            Ok(Some(PathBuf::from("named.o")))
        );
        assert_eq!(
            object_path(None, from_env, false, false),
            Ok(Some(PathBuf::from("env.o")))
        );
        assert_eq!(
            object_path(None, None, false, false),
            Ok(Some(PathBuf::from(DEFAULT_OBJECT)))
        );
    }
}
