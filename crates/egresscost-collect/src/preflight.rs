//! Startup checks.
//!
//! Every check that fails produces a sentence saying what is wrong and what to
//! do about it. Otherwise a verifier error, or a permission denied from deep
//! inside a library, makes a first run into an investigation.

use std::fmt;
use std::path::Path;

/// Oldest kernel that can run these programs.
///
/// 5.12 is where `bpf_get_socket_cookie` became available to tracing programs.
/// The whole design depends on it: without it, byte counts cannot be joined to
/// the process that produced them without reading kernel struct fields, and a
/// struct read at a compile-time offset ties the binary to one kernel layout.
pub const MIN_KERNEL: (u32, u32) = (5, 12);

/// Linux capability numbers.
const CAP_NET_ADMIN: u32 = 12;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;
const CAP_SYS_ADMIN: u32 = 21;

/// One thing that was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok(String),
    /// Something that will not work, with the remedy.
    Failed {
        problem: String,
        remedy: String,
    },
    /// Something we could not determine. Not fatal: the real attempt will say.
    Unknown(String),
}

/// The outcome of every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preflight {
    pub checks: Vec<Check>,
}

impl Preflight {
    pub fn failures(&self) -> impl Iterator<Item = &Check> {
        self.checks
            .iter()
            .filter(|c| matches!(c.outcome, Outcome::Failed { .. }))
    }

    #[must_use]
    pub fn passed(&self) -> bool {
        self.failures().count() == 0
    }

    /// Consumes the checks, returning them as an error if any failed.
    pub fn into_result(self) -> Result<Self, Self> {
        if self.passed() {
            Ok(self)
        } else {
            Err(self)
        }
    }
}

impl fmt::Display for Preflight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "egresscost cannot start:")?;
        for check in self.failures() {
            if let Outcome::Failed { problem, remedy } = &check.outcome {
                writeln!(f, "  {}: {problem}", check.name)?;
                writeln!(f, "    -> {remedy}")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for Preflight {}

/// Reads the major and minor version out of a kernel release string.
///
/// Distributions append everything from `-generic` to `-1234.5.6.el9_4` to
/// these, so only the leading numbers are read.
#[must_use]
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.find(|p| !p.is_empty())?.parse().ok()?;
    Some((major, minor))
}

/// True when this kernel is new enough.
#[must_use]
pub fn kernel_is_supported(version: (u32, u32)) -> bool {
    version >= MIN_KERNEL
}

#[must_use]
pub fn kernel_release() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_owned())
}

/// Reads the effective capability set out of `/proc/self/status`.
#[must_use]
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    let line = status.lines().find(|l| l.starts_with("CapEff:"))?;
    let hex = line.split_whitespace().nth(1)?;
    u64::from_str_radix(hex, 16).ok()
}

#[must_use]
pub fn has_capability(cap_eff: u64, capability: u32) -> bool {
    capability < 64 && cap_eff & (1u64 << capability) != 0
}

/// True when the effective set is enough to load and attach these programs.
///
/// `CAP_SYS_ADMIN` alone also works, and is what running as root gives, so it
/// short-circuits the finer-grained check.
#[must_use]
pub fn capabilities_sufficient(cap_eff: u64) -> bool {
    if has_capability(cap_eff, CAP_SYS_ADMIN) {
        return true;
    }
    [CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN]
        .into_iter()
        .all(|cap| has_capability(cap_eff, cap))
}

/// Names the capabilities that are missing, for the error message.
#[must_use]
pub fn missing_capabilities(cap_eff: u64) -> Vec<&'static str> {
    [
        (CAP_BPF, "CAP_BPF"),
        (CAP_PERFMON, "CAP_PERFMON"),
        (CAP_NET_ADMIN, "CAP_NET_ADMIN"),
    ]
    .into_iter()
    .filter(|(cap, _)| !has_capability(cap_eff, *cap))
    .map(|(_, name)| name)
    .collect()
}

/// True when the path looks like a cgroup v2 hierarchy.
///
/// The `cgroup.controllers` file exists only on v2. Checking for it rather than
/// parsing mounts distinguishes v2 from the v1 hierarchy mounted at the same
/// place, which is exactly the case that would otherwise fail later with an
/// opaque attach error.
#[must_use]
pub fn is_cgroup_v2(path: &Path) -> bool {
    path.join("cgroup.controllers").exists()
}

/// Runs every check.
#[must_use]
pub fn run(cgroup_path: &Path) -> Preflight {
    let mut checks = Vec::new();

    checks.push(match kernel_release() {
        None => Check {
            name: "kernel",
            outcome: Outcome::Unknown("could not read /proc/sys/kernel/osrelease".into()),
        },
        Some(release) => match parse_kernel_version(&release) {
            None => Check {
                name: "kernel",
                outcome: Outcome::Unknown(format!("could not read a version from {release:?}")),
            },
            Some(version) if kernel_is_supported(version) => Check {
                name: "kernel",
                outcome: Outcome::Ok(release),
            },
            Some((major, minor)) => Check {
                name: "kernel",
                outcome: Outcome::Failed {
                    problem: format!(
                        "kernel {major}.{minor} is older than the {}.{} egresscost needs",
                        MIN_KERNEL.0, MIN_KERNEL.1
                    ),
                    remedy: format!(
                        "upgrade to {}.{} or newer. Attributing egress to a process needs \
                         bpf_get_socket_cookie in tracing programs, which landed in {}.{}.",
                        MIN_KERNEL.0, MIN_KERNEL.1, MIN_KERNEL.0, MIN_KERNEL.1
                    ),
                },
            },
        },
    });

    checks.push(if Path::new("/sys/kernel/btf/vmlinux").exists() {
        Check {
            name: "btf",
            outcome: Outcome::Ok("/sys/kernel/btf/vmlinux".into()),
        }
    } else {
        Check {
            name: "btf",
            outcome: Outcome::Failed {
                problem: "the kernel exposes no BTF at /sys/kernel/btf/vmlinux".into(),
                remedy: "use a kernel built with CONFIG_DEBUG_INFO_BTF=y. Every current \
                         distribution kernel has it; a hand-built or minimal kernel may not."
                    .into(),
            },
        }
    });

    checks.push(if is_cgroup_v2(cgroup_path) {
        Check {
            name: "cgroup",
            outcome: Outcome::Ok(format!("cgroup v2 at {}", cgroup_path.display())),
        }
    } else {
        Check {
            name: "cgroup",
            outcome: Outcome::Failed {
                problem: format!("{} is not a cgroup v2 hierarchy", cgroup_path.display()),
                remedy: "boot with systemd.unified_cgroup_hierarchy=1, or pass --cgroup with \
                         the v2 mount point. egresscost counts bytes at the cgroup v2 egress \
                         hook and has no cgroup v1 equivalent."
                    .into(),
            },
        }
    });

    checks.push(
        match std::fs::read_to_string("/proc/self/status")
            .ok()
            .as_deref()
            .and_then(parse_cap_eff)
        {
            None => Check {
                name: "capabilities",
                outcome: Outcome::Unknown("could not read /proc/self/status".into()),
            },
            Some(cap_eff) if capabilities_sufficient(cap_eff) => Check {
                name: "capabilities",
                outcome: Outcome::Ok("sufficient".into()),
            },
            Some(cap_eff) => Check {
                name: "capabilities",
                outcome: Outcome::Failed {
                    problem: format!("missing {}", missing_capabilities(cap_eff).join(", ")),
                    remedy: "install it for one group rather than running it as root: \
                         sudo groupadd --system egresscost; \
                         sudo install -o root -g egresscost -m 0750 egresscost /usr/local/bin/; \
                         sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep /usr/local/bin/egresscost \
                         (the README's Install section says why)"
                        .into(),
                },
            },
        },
    );

    Preflight { checks }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_plain_kernel_version() {
        assert_eq!(parse_kernel_version("6.1.0"), Some((6, 1)));
    }

    #[test]
    fn reads_a_version_from_a_distribution_release_string() {
        assert_eq!(parse_kernel_version("5.15.0-91-generic"), Some((5, 15)));
        assert_eq!(
            parse_kernel_version("5.14.0-427.13.1.el9_4.x86_64"),
            Some((5, 14))
        );
        assert_eq!(parse_kernel_version("6.1.75-amzn2023"), Some((6, 1)));
    }

    #[test]
    fn a_release_string_with_no_version_yields_nothing() {
        assert_eq!(parse_kernel_version(""), None);
        assert_eq!(parse_kernel_version("linux"), None);
        assert_eq!(
            parse_kernel_version("6"),
            None,
            "a major alone is not enough"
        );
    }

    #[test]
    fn the_supported_kernel_boundary_is_where_the_design_needs_it() {
        assert!(!kernel_is_supported((5, 4)), "ubuntu 20.04 GA");
        assert!(!kernel_is_supported((5, 10)), "amazon linux 2");
        assert!(!kernel_is_supported((5, 11)));
        assert!(kernel_is_supported((5, 12)));
        assert!(kernel_is_supported((5, 14)), "rhel 9");
        assert!(kernel_is_supported((5, 15)), "ubuntu 22.04");
        assert!(kernel_is_supported((6, 1)), "amazon linux 2023, debian 12");
        assert!(kernel_is_supported((6, 12)));
    }

    #[test]
    fn a_newer_major_beats_an_older_minor() {
        // A naive comparison could read 6.1 as older than 5.12.
        assert!(kernel_is_supported((6, 1)));
    }

    #[test]
    fn reads_the_effective_capability_set() {
        let status = "Name:\tegresscost\nCapEff:\t000001ffffffffff\nSeccomp:\t0\n";
        assert_eq!(parse_cap_eff(status), Some(0x0000_01ff_ffff_ffff));
    }

    #[test]
    fn a_status_file_without_capabilities_yields_nothing() {
        assert_eq!(parse_cap_eff("Name:\tegresscost\n"), None);
        assert_eq!(parse_cap_eff(""), None);
        assert_eq!(parse_cap_eff("CapEff:\tnot-hex\n"), None);
    }

    #[test]
    fn the_three_capabilities_together_are_sufficient() {
        let caps = (1u64 << CAP_BPF) | (1 << CAP_PERFMON) | (1 << CAP_NET_ADMIN);
        assert!(capabilities_sufficient(caps));
        assert!(missing_capabilities(caps).is_empty());
    }

    #[test]
    fn cap_sys_admin_alone_is_sufficient_because_root_has_it() {
        assert!(capabilities_sufficient(1u64 << CAP_SYS_ADMIN));
    }

    #[test]
    fn a_partial_capability_set_is_refused_and_names_what_is_missing() {
        let caps = 1u64 << CAP_BPF;
        assert!(!capabilities_sufficient(caps));
        assert_eq!(
            missing_capabilities(caps),
            vec!["CAP_PERFMON", "CAP_NET_ADMIN"]
        );
    }

    #[test]
    fn an_empty_capability_set_is_refused() {
        assert!(!capabilities_sufficient(0));
        assert_eq!(
            missing_capabilities(0),
            vec!["CAP_BPF", "CAP_PERFMON", "CAP_NET_ADMIN"]
        );
    }

    #[test]
    fn a_capability_number_beyond_the_set_is_never_held() {
        assert!(!has_capability(u64::MAX, 64));
        assert!(!has_capability(u64::MAX, 200));
    }

    #[test]
    fn a_cgroup_v2_hierarchy_is_recognised_by_its_controllers_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_cgroup_v2(dir.path()), "v1 or not a cgroup mount");
        std::fs::write(dir.path().join("cgroup.controllers"), "cpu memory\n").unwrap();
        assert!(is_cgroup_v2(dir.path()));
    }

    #[test]
    fn a_failed_check_explains_the_remedy() {
        let dir = tempfile::tempdir().unwrap();
        let preflight = run(dir.path());
        // The cgroup check must fail against an empty directory whatever host
        // this test runs on.
        let rendered = preflight.to_string();
        assert!(rendered.contains("cgroup"), "{rendered}");
        assert!(
            rendered.contains("->"),
            "every failure needs a remedy: {rendered}"
        );
        assert!(!preflight.passed());
        assert!(preflight.into_result().is_err());
    }

    #[test]
    fn unknown_is_not_a_failure_because_the_real_attempt_will_say() {
        let checks = Preflight {
            checks: vec![Check {
                name: "kernel",
                outcome: Outcome::Unknown("cannot tell".into()),
            }],
        };
        assert!(checks.passed());
    }
}
