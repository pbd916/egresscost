# Changelog

Notable changes to egresscost. Kept by hand, because a generated list of commit
subjects is not a changelog.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.5] - 2026-12-27

### Changed

- The pinned Rust toolchain moves from 1.100.1 to 1.101.0.

### Fixed

- A process that sends and then exits keeps its container and its command line.
  The last poll erased them, which moved all of its traffic to `(host)`.
- Two processes too short-lived for a poll to read them no longer share a row
  when they had the same PID in turn.

### Security

- A capture or an export replaces an existing file instead of writing into it:
  another user who had opened the old file could read the new one. The
  directory must be writable.
- A binary that runs with capabilities checks the cgroup directory it has
  opened, not its path, and accepts only the root of the hierarchy. A link
  swapped in time, or the root a container sees, got past the check.

## [0.0.4] - 2026-12-20

### Added

- Attribute IPv6 UDP traffic through a best-effort `udpv6_sendmsg` probe.
- Flag a rate table older than 90 days as stale in the interactive view, reports
  and `egresscost prices`.

### Changed

- Group snapshot rows by typed keys instead of per-flow strings, store IPv4
  prefixes as 32-bit keys in `NetMap` without re-interning decoded tables, bound
  `/proc/<pid>/cmdline` reads, and stop cloud metadata probing on the first
  unreachable connection error.
- Compute monthly cost projections in exact integer nano-USD rather than float.
- Capitalise CI workflow, job and step names, and drop the unused `insta`
  dev-dependency.

### Fixed

- The interactive view now marks `no rate` and `unpriced` rows instead of
  rendering them as `$0.00`, keeps the detail column readable on wide terminals,
  colours cost by cost share rather than byte share, rebuilds on a pivot change
  while frozen, and tracks expanded rows by label path across reorderings.
- Pivoting by destination keeps local and private traffic out of `internet`, and
  IPv4 limited broadcast (`255.255.255.255`) is classified as `local`.
- `egresscost record` bounds its sleep to the remaining `--duration`, flushes
  every frame, and stops cleanly on `SIGTERM`.
- `netmap::decode` bounds allocations before reading a compiled table,
  `parse_duration` refuses out-of-range durations instead of panicking, `Money`
  parsing and rate scaling cannot overflow, date parsing rejects impossible
  calendar dates, and process metadata reclaims inactive entries once full.
- Container ID parsing handles colons in cgroup paths, and AWS metadata
  detection prefers `/latest/meta-data/placement/region` for Local Zones.
- Fixed the inverted `grep -qv` check in the `Data` workflow, updated
  `scripts/set-version.sh` to match the current release process, and updated the
  `xtask` `bpf-linker` hint.

### Security

- Control characters in process names, command lines and container ids
  become `?` before any view or report uses them: a newline in a name forged
  rows in the table report.
- A CSV field that starts like a formula (`=`, `+`, `-`, `@`) gets a leading
  quote, so a spreadsheet does not run a process name.
- A region or zone from the metadata service is used only if it is made of
  lowercase letters, digits and hyphens. Off a cloud, whoever answered that
  address could send escape sequences through `egresscost prices`.
- Captures and exports refuse a link, or a file of another user's, and an
  existing file is made private before it is written.
- A binary that runs with capabilities attaches only at the root of the
  cgroup v2 mount, so `--cgroup` cannot lift an ancestor's egress filter.
- The kernel renews a process's name on each send, so a reused PID no longer
  shows the name its previous holder chose.
- A process name that is not UTF-8 no longer hides the command line and the
  container of its process.
- The tool keeps at most 250,000 flows and 65,536 processes; a warning counts
  the bytes of new flows past that, which no longer grow its memory.
- `egresscost preflight` gives the install for one group, as the README does.
- CI jobs get a read-only token, which no checkout keeps on disk, and run
  pinned versions of vmtest and the test kernels. The release build no longer
  restores a cache that other workflows can write.

## [0.0.3] - 2026-12-19

### Security

- A binary that runs with capabilities, or that embeds its eBPF object,
  refuses `--bpf-object` and ignores `EGRESSCOST_BPF_OBJECT`. Installed with
  setcap, 0.0.2 let any local user load their own kernel programs with its
  capabilities, and read or drop every packet. Upgrade.
- The install instructions let only root and an `egresscost` group run the
  binary, which sees every process's traffic.
- The table and CSV reports print control characters as `?`, so a process
  name or a capture cannot send escape sequences to the terminal.
- Captures and JSON exports are created readable by their owner only.
- A metadata request must finish within its timeout: a server sending one
  byte at a time could hold startup for hours.

## [0.0.2] - 2026-12-18

### Added

- A `public-ip` path, for AWS traffic to the public or Elastic IP of an
  instance or load balancer in the same region, at $0.01 per GiB. It was
  priced as free intra-region traffic.

### Changed

- The minimum supported Rust is 1.98, which Aya 0.16 requires; it was 1.88.
  The pinned toolchain moves from 1.90.0 to 1.100.1.
- The rate table is refreshed: retrieved 2026-12-18.
- The README has an example for each cloud: AWS in `eu-west-3`, GCP in
  `europe-west9`, Azure in `francecentral`.
- Every IP protocol is counted, not only TCP and UDP, and a flow is keyed by
  process and destination alone: port and protocol do not change the price.
  The capture format moves to version 2, and older captures are refused.
- The interactive view prices the flows after a poll or a change of grouping,
  not on every frame.
- A release is published when a version bump is merged, not when a tag is
  pushed. Its notes are its section of this changelog.

### Removed

- The pod grouping, and container names: nothing filled them. Containers are
  labelled by the first 12 characters of their id.

### Fixed

- NAT Gateway processing in `eu-west-3` costs $0.05 per GiB, not the $0.045
  of the US regions.
- The egress program attaches again. Aya 0.16 passed BPF_F_ALLOW_MULTI to
  `bpf_link_create`, which the kernel refuses with EINVAL, so nothing was
  counted.
- A load or attach error now carries the errno.
- Every manifest declares MIT, the one license the repository ships; the
  kernel crate's said Apache-2.0 OR MIT. The workspace points at the
  repository where it lives.
- A large TCP or UDP send that GSO cuts into segments counts the headers of
  every segment, not of the first alone.
- A full flow map no longer evicts counted flows: it refuses new ones, and a
  warning gives the bytes the totals miss. As an LRU, it lost them silently.
- A process that reuses a PID gets its own row. The identity cached for a PID
  could hand it the cost of the PID's previous holder; it is now read from
  `/proc` on every poll.
- Traffic to CloudFront is free, as AWS bills it from EC2. It was priced as
  cross-region.
- `--nat auto` charges no NAT processing to an AWS or GCP instance with a
  public address of its own. Every instance has a private address on its
  interface, so every one was charged.
- A rate table with a negative rate is refused when it loads.

## [0.0.1] - 2026-08-28

### Added

- Per-process egress attribution using two cooperating eBPF programs joined by
  socket cookie: `cgroup_skb/egress` counts wire bytes, `fentry` probes in
  process context record socket ownership. The join happens in the kernel, so
  the byte counter is keyed by process rather than by socket.
- Cost model covering intra-AZ, cross-AZ, intra-region, cross-region, internet
  and inter-cloud paths, plus NAT Gateway processing as a separate component.
- Destination resolution for AWS, GCP and Azure by longest-prefix match against
  a compiled table.
- Interactive ncdu-style view with five pivots, filtering, freeze and export.
- One-shot reports in table, JSON and CSV.
- Record and replay: a versioned JSON Lines capture, so a recording can be
  priced and inspected on any operating system.
- `preflight`, which turns every startup failure into a sentence with a remedy.
- `prices`, which shows the loaded rates and where each came from.

### Known gaps

Listed because a first release that hides these is not honest.

- **The eBPF datapath has not been run against a real kernel.** The programs
  type-check and lint clean for `bpfel-unknown-none`; they have never been
  linked or loaded. See the `kernel` workflow.
- **Kernel-side overhead is unmeasured.** `scripts/bench-overhead.sh` exists to
  measure it and has not been run.
- **Kubernetes enrichment is not implemented.** Container IDs are read from
  `/proc/<pid>/cgroup`, but nothing resolves them to pod or container names, so
  the pod pivot shows `(not in a pod)` on a live host.
- **Rates are transcribed list prices**, each with a source URL and a retrieval
  date, but not individually verified against the live pages.

## Notes on versioning

The two formats that outlive a release are versioned independently of it:

- `CAPTURE_VERSION` in `egresscost-collect::capture`, for recordings.
- `FORMAT_VERSION` in `egresscost-netmap::table`, for the compiled prefix table.

Either changing is a breaking change for the artefacts people already have, and
is called out here regardless of what the crate version does.
