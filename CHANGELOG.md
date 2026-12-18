# Changelog

Notable changes to egresscost. Kept by hand, because a generated list of commit
subjects is not a changelog.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- The minimum supported Rust is 1.98, which aya 0.16 requires; it was 1.88.
  The pinned toolchain moves from 1.90.0 to 1.100.1.
- The rate table is refreshed: retrieved 2026-12-18.
- The README has an example for each cloud: AWS in `eu-west-3`, GCP in
  `europe-west9`, Azure in `francecentral`.

### Fixed

- NAT Gateway processing in `eu-west-3` costs $0.05 per GiB, not the $0.045
  of the US regions.
- The egress program attaches again. aya 0.16 passed BPF_F_ALLOW_MULTI to
  `bpf_link_create`, which the kernel refuses with EINVAL, so nothing was
  counted.
- A load or attach error now carries the errno.
- The manifest declares MIT, the one license the repository ships, and
  points at the repository where it lives.

## [0.1.0] - 2026-08-28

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
