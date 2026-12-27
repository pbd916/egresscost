# Contributing

Issues and pull requests are welcome. A capture of a host where a figure looks
wrong helps as much as code: `egresscost record` turns it into a file, and the
bug form asks for it.

By taking part, you agree to the [code of conduct](CODE_OF_CONDUCT.md). Report
a vulnerability privately, as [SECURITY.md](SECURITY.md) says, not in an issue.

## Setup

- Rust: [`rust-toolchain.toml`](rust-toolchain.toml) pins the toolchain, and
  rustup installs it by itself.
- For the kernel programs only: nightly with `rust-src`, and bpf-linker's
  prebuilt binary (`cargo binstall bpf-linker`). Most changes need neither.
- macOS works for everything but live collection: use `egresscost replay`.

## Build

```sh
git clone https://github.com/pbd916/egresscost
cd egresscost

# Kernel programs: nightly and bpf-linker's prebuilt binary, since
# cargo install needs a matching system LLVM.
rustup toolchain install nightly --component rust-src
cargo binstall bpf-linker
cargo xtask build-ebpf --release

# Cloud IP ranges. Azure has no stable URL for its weekly file: download it and
# pass it, or Azure addresses resolve as plain internet.
cargo xtask fetch-data --azure ~/Downloads/ServiceTags_Public_20260824.json

cargo build --release --features embed-bpf
```

Without `embed-bpf`, the binary reads the object from
`/usr/lib/egresscost/egresscost.bpf.o`, or from `--bpf-object` unless it runs
with capabilities. That is the usual development build: `cargo check` and
`cargo test` then need no bpf-linker.

## Layout

Only two crates touch the kernel. The rest is pure and builds on any OS, behind
the `Collector` trait (`EbpfCollector` on Linux, `ReplayCollector` anywhere,
`MockCollector` in tests).

```mermaid
flowchart TD
  bin[egresscost<br/>CLI, interactive view, reports] --> collect
  bin --> core
  collect["egresscost-collect<br/>Linux loader, replay, mock"] --> core
  collect --> abi
  core["egresscost-core<br/>model, aggregation tree"] --> pricing
  core --> abi
  pricing["egresscost-pricing<br/>path classes, money"] --> netmap["egresscost-netmap<br/>IP → provider, region"]
  ebpf["egresscost-ebpf<br/>kernel programs, own workspace"] --> abi["egresscost-abi<br/>no_std types shared with the kernel"]
```

## Before opening a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

When the kernel programs change, also type-check them and, on Linux, run the
kernel tests: [AGENTS.md](AGENTS.md#commands) has the commands. CI runs all of
it, and the kernel tests on a real kernel.

A change keeps [the invariants](AGENTS.md#the-invariants), which hold for
people as well as agents. A new rate cites its source in `prices.toml`.

## Scripts

| Script | Does |
|---|---|
| `scripts/install-bpf-linker.sh` | installs bpf-linker against the LLVM that rustc uses |
| `scripts/test-ebpf.sh` | builds the object if needed, runs preflight, then the kernel tests |
| `scripts/demo-workload.sh` | generates some egress to look at |
| `scripts/bench-overhead.sh` | measures what the kernel programs cost |

`cargo bench -p egresscost --bench pipeline` runs the userspace benchmark;
results, and what is not measured yet, are in
[`docs/benchmarking.md`](docs/benchmarking.md).

## CI

| Workflow | Checks |
|---|---|
| `CI` | format, clippy `pedantic` as errors, tests on Linux and macOS, three Linux cross-builds, BPF type-check, MSRV, licences and advisories, coverage, docs, spelling, rate-table age |
| `Kernel` | builds the object, loads it into the runner's kernel, and checks byte counts and attribution against real traffic; on `main`, again under 5.15, 6.1, 6.6, 6.12 and 6.18 (LTS) and 7.3 (newest) |
| `Data` | weekly: fetches the IP-range files and fails if a provider changed their format; opens an issue when the rate table is over 90 days old |
| `Release` | when `main` sets a version that has no tag: builds static musl binaries for x86-64 and ARM64, tags the commit and publishes them, with checksums |

## Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org/):
  `type(scope): subject`, lower case, imperative, as `git log` shows.
- One concern per commit: code, its tests, then the documentation.
- A pull request says what changes, why, and how it was checked. When a user
  would notice, it is also a release: see below.
- A push straight to `main` adds its line, if any, to the last release in
  [CHANGELOG.md](CHANGELOG.md), without a new version. "Unreleased" stays empty.
- Pull requests are merged with rebase, so each commit lands as it is.

## Releasing

A release is a pull request that sets the new version in the workspace
`Cargo.toml`, in the kernel crate's, and in both `Cargo.lock`, and adds its
changes to `CHANGELOG.md` under `## [x.y.z] - YYYY-MM-DD`. Once it is merged,
the [release workflow](.github/workflows/release.yml) finds a version with no
tag. It builds static musl binaries for x86-64 and ARM64, with the eBPF object
and the AWS and GCP ranges inside, then publishes `vx.y.z` with that changelog
section as its notes and a `.sha256` per archive. Started by hand, the workflow
only builds: a dry run that publishes nothing.
