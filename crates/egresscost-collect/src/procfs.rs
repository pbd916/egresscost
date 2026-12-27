//! Reading process detail from `/proc`.
//!
//! The parsers are separated from the file reads so the awkward formats can be
//! tested against real samples on any host.

use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use egresscost_abi::ProcKey;
use egresscost_core::ProcessMeta;

/// Process identities, read from `/proc` again on every poll.
///
/// The kernel recycles PIDs, so an answer cached for good would hand a new
/// process the identity, and the cost, of the one that held its PID before.
/// The cache only serves a process that has exited by the time its last bytes
/// are read.
#[derive(Debug)]
pub struct Identities {
    proc_root: PathBuf,
    ticks_per_sec: u64,
    last_seen: HashMap<u32, ProcKey>,
    /// Processes that had exited before any poll read them, and whether this
    /// poll has seen bytes of theirs.
    unseen: HashMap<u32, (ProcKey, bool)>,
    unseen_count: u64,
}

impl Identities {
    #[must_use]
    pub fn new(proc_root: PathBuf, ticks_per_sec: u64) -> Self {
        Self {
            proc_root,
            ticks_per_sec: ticks_per_sec.max(1),
            last_seen: HashMap::new(),
            unseen: HashMap::new(),
            unseen_count: 0,
        }
    }

    /// The identity of the process that holds `tgid` now. One that has exited
    /// keeps the identity it was last seen with.
    ///
    /// One that exited before any poll read it has no known start time. A rank
    /// takes its place, so that two such processes never share a row because
    /// they had the same PID in turn. Real start times are whole clock ticks,
    /// millions of nanoseconds, which a rank does not reach.
    pub fn identify(&mut self, tgid: u32) -> ProcKey {
        let stat = read_stat(&self.proc_root.join(tgid.to_string()));
        let Some(ticks) = stat.as_deref().and_then(parse_start_time) else {
            if let Some(key) = self.last_seen.get(&tgid) {
                return *key;
            }
            let (key, in_use) = self.unseen.entry(tgid).or_insert_with(|| {
                self.unseen_count += 1;
                let key = ProcKey {
                    tgid,
                    start_time_ns: self.unseen_count,
                };
                (key, true)
            });
            *in_use = true;
            return *key;
        };
        let key = ProcKey {
            tgid,
            // In u128, so that a host up for years cannot overflow it.
            start_time_ns: (u128::from(ticks) * 1_000_000_000 / u128::from(self.ticks_per_sec))
                as u64,
        };
        self.last_seen.insert(tgid, key);
        key
    }

    /// Forgets the processes that have exited, so that the next holder of a
    /// PID cannot be given a dead process's identity, and the cache stays small.
    ///
    /// One that no poll read keeps its rank while each poll finds bytes of its
    /// own: a socket can still send after its owner has exited.
    pub fn forget_exited(&mut self) {
        let root = &self.proc_root;
        self.last_seen
            .retain(|tgid, _| root.join(tgid.to_string()).exists());
        self.unseen.retain(|_, (_, in_use)| std::mem::take(in_use));
    }
}

/// Extracts the process start time, in clock ticks since boot, from the
/// contents of `/proc/<pid>/stat`.
///
/// The trap: field two is the executable name in parentheses, and it may
/// contain both spaces and closing parentheses. Splitting on whitespace, or on
/// the first `)`, misreads any process whose name contains either, and a
/// misread start time silently breaks the identity that keeps a recycled PID
/// from inheriting a dead process's cost.
#[must_use]
pub fn parse_start_time(stat: &str) -> Option<u64> {
    const STARTTIME_FIELD: usize = 22;
    const FIRST_FIELD_AFTER_COMM: usize = 3;

    let after_comm = &stat[stat.rfind(')')? + 1..];
    after_comm
        .split_whitespace()
        .nth(STARTTIME_FIELD - FIRST_FIELD_AFTER_COMM)?
        .parse()
        .ok()
}

/// Extracts the executable name from `/proc/<pid>/stat`, without its
/// parentheses.
#[must_use]
pub fn parse_comm(stat: &str) -> Option<&str> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    (close > open).then(|| &stat[open + 1..close])
}

/// Renders `/proc/<pid>/cmdline`, which is NUL-separated, as one line.
#[must_use]
pub fn parse_cmdline(raw: &[u8], max_len: usize) -> Option<String> {
    let text = raw
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(" ");

    if text.is_empty() {
        // Kernel threads have an empty cmdline. That is information, not a
        // failure, and the caller falls back to the name from `stat`.
        return None;
    }
    Some(truncate_on_char_boundary(&text, max_len))
}

fn truncate_on_char_boundary(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        return s.to_owned();
    }
    let mut end = max_len.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Extracts a container id from `/proc/<pid>/cgroup`.
///
/// Every runtime writes a different path, so this looks for the shape they all
/// share: a 64-character hex id somewhere in the last path segment.
#[must_use]
pub fn parse_container_id(cgroup: &str) -> Option<String> {
    const ID_LEN: usize = 64;

    for line in cgroup.lines() {
        let Some(path) = line.splitn(3, ':').nth(2) else {
            continue;
        };
        for segment in path.rsplit('/') {
            // Strip the decorations runtimes add: `docker-<id>.scope`,
            // `cri-containerd-<id>.scope`, `crio-<id>.scope`.
            let candidate = segment
                .trim_end_matches(".scope")
                .rsplit('-')
                .next()
                .unwrap_or(segment);
            if candidate.len() == ID_LEN && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

/// Reads `/proc/<pid>/stat`. Decoded with replacement characters: a process
/// can put bytes that are not UTF-8 in its name, and a strict decode would
/// drop its command line and container along with the name.
fn read_stat(dir: &Path) -> Option<String> {
    std::fs::read(dir.join("stat"))
        .ok()
        .map(|raw| String::from_utf8_lossy(&raw).into_owned())
}

/// Reads at most `limit` bytes from a `/proc` file so a process with a
/// megabyte-long argv cannot cause megabyte allocations on every poll.
fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Reads everything we can learn about one process.
///
/// Returns `None` when the process has gone, which is routine rather than
/// exceptional: a short-lived process can exit between being seen on a packet
/// and being looked up.
#[must_use]
pub fn read_process(proc_root: &Path, tgid: u32, max_cmdline: usize) -> Option<ProcessMeta> {
    let dir = proc_root.join(tgid.to_string());
    let stat = read_stat(&dir)?;

    let comm = parse_comm(&stat).map(str::to_owned);
    let cmdline_limit = max_cmdline.saturating_mul(4).max(4_096) as u64;
    let cmdline = read_bounded(&dir.join("cmdline"), cmdline_limit)
        .and_then(|raw| parse_cmdline(&raw, max_cmdline));
    let container_id = std::fs::read_to_string(dir.join("cgroup"))
        .ok()
        .and_then(|c| parse_container_id(&c));

    Some(ProcessMeta {
        comm,
        cmdline,
        container_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real line, shortened after the fields this parser reads.
    const NGINX: &str = "1234 (nginx) S 1 1234 1234 0 -1 4194560 1234 0 0 0 10 5 0 0 20 0 1 0 \
                         987654 12345678 500 18446744073709551615 1 2 3";

    #[test]
    fn a_name_that_is_not_utf8_keeps_the_command_line_and_container() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("42");
        std::fs::create_dir(&dir).unwrap();
        let mut stat = b"42 (bad\xff) S".to_vec();
        stat.extend_from_slice(&NGINX.as_bytes()[NGINX.find(')').unwrap() + 3..]);
        std::fs::write(dir.join("stat"), stat).unwrap();
        std::fs::write(dir.join("cmdline"), b"worker\0--fast\0").unwrap();
        let id = "a".repeat(64);
        std::fs::write(dir.join("cgroup"), format!("0::/docker-{id}.scope\n")).unwrap();

        let meta = read_process(root.path(), 42, 100).expect("still read");
        assert_eq!(meta.comm.as_deref(), Some("bad\u{fffd}"));
        assert_eq!(meta.cmdline.as_deref(), Some("worker --fast"));
        assert_eq!(meta.container_id, Some(id));
    }

    #[test]
    fn reads_the_start_time() {
        assert_eq!(parse_start_time(NGINX), Some(987_654));
    }

    #[test]
    fn reads_a_start_time_when_the_process_name_contains_spaces() {
        let stat = NGINX.replace("(nginx)", "(my worker thread)");
        assert_eq!(parse_start_time(&stat), Some(987_654));
    }

    #[test]
    fn reads_a_start_time_when_the_process_name_contains_a_parenthesis() {
        // Splitting on the first ')' would take "S" for the start time.
        let stat = NGINX.replace("(nginx)", "(weird):) name)");
        assert_eq!(parse_start_time(&stat), Some(987_654));
    }

    #[test]
    fn reads_the_process_name() {
        assert_eq!(parse_comm(NGINX), Some("nginx"));
        assert_eq!(
            parse_comm(&NGINX.replace("(nginx)", "(my worker)")),
            Some("my worker")
        );
    }

    #[test]
    fn a_truncated_stat_line_yields_nothing_rather_than_a_wrong_number() {
        assert_eq!(parse_start_time("1234 (nginx) S 1 2 3"), None);
        assert_eq!(parse_start_time("garbage"), None);
        assert_eq!(parse_start_time(""), None);
    }

    #[test]
    fn joins_a_nul_separated_command_line() {
        assert_eq!(
            parse_cmdline(b"nginx\0-g\0daemon off;\0", 100).as_deref(),
            Some("nginx -g daemon off;")
        );
    }

    #[test]
    fn an_empty_command_line_means_a_kernel_thread_not_a_failure() {
        assert_eq!(parse_cmdline(b"", 100), None);
        assert_eq!(parse_cmdline(b"\0\0\0", 100), None);
    }

    #[test]
    fn a_long_command_line_is_truncated_without_splitting_a_character() {
        let long = format!("java\0{}\0", "é".repeat(100));
        let got = parse_cmdline(long.as_bytes(), 21).unwrap();
        assert!(got.ends_with("..."), "{got}");
        assert!(got.len() <= 24, "{} bytes", got.len());
    }

    #[test]
    fn finds_a_docker_container_id() {
        let cgroup = "0::/system.slice/docker-3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708.scope\n";
        assert_eq!(
            parse_container_id(cgroup).as_deref(),
            Some("3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708")
        );
    }

    #[test]
    fn finds_a_containerd_id_under_a_kubernetes_pod_slice() {
        const ID: &str = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
        let cgroup = format!(
            "0::/kubepods.slice/kubepods-burstable.slice/\
             kubepods-burstable-pod1234_5678.slice/cri-containerd-{ID}.scope\n"
        );
        assert_eq!(ID.len(), 64);
        assert_eq!(parse_container_id(&cgroup).as_deref(), Some(ID));
    }

    #[test]
    fn finds_an_id_in_the_cgroup_v1_layout() {
        let cgroup =
            "11:memory:/docker/3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708\n";
        assert_eq!(
            parse_container_id(cgroup).as_deref(),
            Some("3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708")
        );
    }

    #[test]
    fn a_process_outside_any_container_has_no_container_id() {
        assert_eq!(parse_container_id("0::/user.slice/user-1000.slice\n"), None);
        assert_eq!(parse_container_id("0::/\n"), None);
        assert_eq!(parse_container_id(""), None);
    }

    #[test]
    fn a_hex_looking_segment_of_the_wrong_length_is_not_a_container_id() {
        assert_eq!(
            parse_container_id("0::/system.slice/docker-abc123.scope\n"),
            None
        );
    }

    #[test]
    fn a_colon_in_a_cgroup_path_does_not_hide_the_container_id() {
        const ID: &str = "3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708";
        let cgroup = format!("0::/system.slice/app:prod/docker-{ID}.scope\n");
        assert_eq!(parse_container_id(&cgroup).as_deref(), Some(ID));
    }

    #[test]
    fn a_huge_cmdline_is_read_bounded_and_truncated() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("77");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("stat"), NGINX).unwrap();
        let mut huge = b"worker\0".to_vec();
        huge.resize(64 * 1024, b'x');
        std::fs::write(dir.join("cmdline"), huge).unwrap();

        let meta = read_process(root.path(), 77, 40).expect("still read");
        let cmdline = meta.cmdline.expect("cmdline present");
        assert!(cmdline.starts_with("worker x"), "{cmdline}");
        assert!(cmdline.ends_with("..."), "{cmdline}");
        assert!(cmdline.len() <= 43, "{cmdline}");
    }

    /// Writes `<root>/<tgid>/stat` for a process started `ticks` after boot.
    fn start(root: &Path, tgid: u32, ticks: u64) {
        let dir = root.join(tgid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            NGINX.replace("987654", &ticks.to_string()),
        )
        .unwrap();
    }

    fn exit(root: &Path, tgid: u32) {
        std::fs::remove_dir_all(root.join(tgid.to_string())).unwrap();
    }

    #[test]
    fn a_recycled_pid_gets_a_new_identity() {
        // The regression: the first answer was cached for good, so the new
        // process took the old one's identity, and its cost joined the old
        // process's row.
        let root = tempfile::tempdir().unwrap();
        let mut ids = Identities::new(root.path().to_path_buf(), 100);
        start(root.path(), 1234, 500);
        let first = ids.identify(1234);
        exit(root.path(), 1234);
        start(root.path(), 1234, 900);
        let second = ids.identify(1234);
        assert_ne!(first, second);
        assert_eq!(second.start_time_ns, 9_000_000_000);
    }

    #[test]
    fn a_process_that_exited_keeps_its_identity_for_its_last_bytes() {
        let root = tempfile::tempdir().unwrap();
        let mut ids = Identities::new(root.path().to_path_buf(), 100);
        start(root.path(), 1234, 500);
        let alive = ids.identify(1234);
        exit(root.path(), 1234);
        assert_eq!(ids.identify(1234), alive);
    }

    #[test]
    fn an_exited_process_is_forgotten_once_the_poll_is_done() {
        let root = tempfile::tempdir().unwrap();
        let mut ids = Identities::new(root.path().to_path_buf(), 100);
        start(root.path(), 1234, 500);
        let dead = ids.identify(1234);
        exit(root.path(), 1234);
        ids.forget_exited();
        assert_ne!(
            ids.identify(1234),
            dead,
            "a dead process's identity must not be handed out again"
        );
    }

    #[test]
    fn two_processes_no_poll_read_do_not_share_an_identity() {
        // The regression: both got a start time of zero, so the second one
        // renamed the row of the first and added its bytes to it.
        let root = tempfile::tempdir().unwrap();
        let mut ids = Identities::new(root.path().to_path_buf(), 100);
        let first = ids.identify(1234);
        ids.forget_exited();
        assert_eq!(ids.identify(1234), first, "its socket still sends");
        ids.forget_exited();
        // A poll without bytes of its own: the PID is free for another.
        ids.forget_exited();
        assert_ne!(ids.identify(1234), first);
    }

    #[test]
    fn a_start_time_years_after_boot_does_not_overflow() {
        let root = tempfile::tempdir().unwrap();
        let mut ids = Identities::new(root.path().to_path_buf(), 100);
        // Ten years of uptime at 100 ticks a second.
        start(root.path(), 1234, 31_536_000_000);
        assert_eq!(ids.identify(1234).start_time_ns, 315_360_000_000_000_000);
    }
}
