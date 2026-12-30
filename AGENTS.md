# Working on egresscost

Per-process cloud egress cost, on Linux, with eBPF. The README says what the
tool is for; this file is for whoever changes the code.

## When implementing

- **Security is non-negotiable.** Treat every input, boundary, capability,
  kernel/userspace ABI, file path, capture, `/proc` read, dependency, parser
  and workflow permission as hostile: fail closed, enforce least privilege,
  avoid implicit trust, and cover security invariants with tests before
  finishing. Never relax a check, a capability bound, a permission or a
  workflow boundary to make a change pass.
- **Keep a running list of taste and design decisions.** Non-negotiable on
  every implementation task: while implementing, keep a running list of the
  taste and design decisions you run into that were not in the user's prompt,
  and output them at the end alongside the other options you considered for
  each one.

## The invariants

Each one is there because breaking it makes the tool lie without a sound.
Breaking one is a design decision, not a refactor: say so in the pull request.

- **Bytes are never lost silently, only sometimes unattributed.** A packet with
  no known owner is counted in a `tgid == 0` bucket, shown as its own row. A
  packet the full flow map refuses is counted in `STATS` and reported. Never
  drop a flow because its owner is unknown, and never make the flow map an LRU:
  an eviction loses counted bytes without a trace.
- **No kernel struct field is read in BPF.** Every value in `egresscost-ebpf`
  comes from a helper, from the packet, or from `__sk_buff`, the UAPI context
  the verifier rewrites at load time. Aya resolves struct offsets at build
  time, so one `sk->field` read ties the object to one kernel layout. Hence the
  destination from the IP header, the IP version from the packet's first
  nibble, the 5.12 floor, and the PID start time read from `/proc`.
- **No float on a cost path.** `Money` is `i128` nano-USD. Cost comes from a
  byte total, never from a sum of per-delta costs, which would accumulate
  truncation; a property test in `egresscost-pricing::money` pins it. Rates in
  TOML are strings, and a TOML float is refused by the type.
- **Every figure carries its confidence.** `Priced`, `NoRate` and
  `NotPriceable` never render as the same `$0.00`. Up the tree, confidence is a
  floor, not an average: one unpriceable flow makes its branch unpriceable.
- **Unknown is not free.** A private destination stays `PrivateUnknown` until
  `--az-map` says which zone it is in.
- **Group by identity, not by name.** Two processes can share a name, and a
  recycled PID its number. `a_recycled_pid_gets_a_new_identity` covers the
  version that merged a recycled PID's cost into its predecessor's row.

## Layout

Only `egresscost-ebpf` and `egresscost-collect` touch the kernel; the rest is
pure and sits behind `Collector`. OS-specific code in a pure crate is the
change most likely to be wrong here: it stops the cost model and the interface
from being built and tested off Linux.

```text
crates/
├── egresscost-abi/      no_std repr(C) types shared by kernel and userspace
├── egresscost-ebpf/     no_std kernel programs, own workspace, own toolchain
├── egresscost-collect/  [Linux] loader, replay and mock backends, preflight
├── egresscost-netmap/   pure: IP -> provider, region, service; compiled table
├── egresscost-pricing/  pure: path classes, rate table, money
├── egresscost-core/     pure: domain model, aggregation tree, snapshots
└── egresscost/          binary: CLI, interactive view, reports, setup
```

## Commands

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all
cargo fmt --manifest-path crates/egresscost-ebpf/Cargo.toml
```

`egresscost-ebpf` is its own workspace: `--workspace` and `--all` do not reach
it, so format and check it on its own. CI does both.

```sh
# Kernel programs, without bpf-linker:
cargo +nightly check --manifest-path crates/egresscost-ebpf/Cargo.toml \
  --target bpfel-unknown-none -Zbuild-std=core

# Linux-only code from macOS (no linker, so everything but link errors):
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu

# Kernel tests: Linux, a built object, privileges. Loopback only.
cargo xtask build-ebpf                       # nightly + bpf-linker
sudo env "PATH=$PATH" EGRESSCOST_BPF_OBJECT=data/compiled/egresscost.bpf.o \
  cargo test -p egresscost-collect --test kernel -- --ignored --test-threads=1
```

Use bpf-linker's prebuilt binary (`cargo binstall bpf-linker`, or the release
tarball as CI does). `cargo install` links against the system LLVM, which must
be the version bpf-linker was built for.

## Testing

- **Watch a test fail before making it pass.** A test that passes as soon as it
  is written gets a mutation of the code to prove it can fail. This caught a
  container-id test that compared `None` to `None`, and an assertion that
  compared a value to itself.
- **Real objects over mocks.** The netmap, the rate table and the aggregator are
  cheap to build in a test. `MockCollector` is for scripting collector failures.
- `pricing/tests/shipped_prices.rs` reads the real `prices.toml`: every provider
  prices every billable path, cites an `https` source, and no region override
  is cheaper than its default (what a swapped digit breaks).
- `egresscost/tests/end_to_end.rs` drives the built binary through replay. Its
  capture is written out literally, so a change that breaks existing recordings
  fails there.
- `collect/tests/kernel.rs` is the only test that loads the real programs.

## Data

`data/pricing/prices.toml` is committed: list prices, each provider with a
`source` URL and a `retrieved` date. CI fails past 90 days and opens an issue.
Prices are updated by hand, in a reviewed pull request.

`data/compiled/ranges.bin` and `data/compiled/egresscost.bpf.o` are build
outputs, not committed: `cargo xtask fetch-data` and `cargo xtask build-ebpf`
make them. The build embeds them when present and an empty placeholder when
not, so a first `cargo test` downloads nothing. Until `fetch-data` has run:

- `cargo build` warns `no compiled IP ranges ... embedding an empty table`;
- the header reads `NO IP RANGES LOADED` and every cloud address resolves as
  internet.

Neither is a bug. Azure has no stable URL for its weekly `ServiceTags_Public`
file: pass it with `--azure <path>`, or accept the gap with
`--allow-missing-azure`.

## Code map

Names are stable, line numbers are not.

### The path of a byte

| Step | File | Item |
|---|---|---|
| 1. count wire bytes | `egresscost-ebpf/src/main.rs` | `fn egress` (`cgroup_skb`), `fn on_the_wire` |
| 2. record socket owners | `egresscost-ebpf/src/main.rs` | `fn tcp_sendmsg` and siblings, `fn claim` |
| 3. drain the map | `egresscost-collect/src/ebpf.rs` | `EbpfCollector::drain_flows` |
| 4. identify the process | `egresscost-collect/src/ebpf.rs`, `procfs.rs` | `EbpfCollector::identify_flows`, `Identities::identify` |
| 5. resolve the destination | `egresscost-netmap/src/resolver.rs` | `NetMap::lookup` |
| 6. classify the path | `egresscost-pricing/src/path.rs` | `Classifier::classify` |
| 7. price it | `egresscost-pricing/src/model.rs` | `CostModel::cost` |
| 8. group | `egresscost-core/src/aggregate.rs` | `Aggregator::ingest`, `Aggregator::snapshot` |
| 9. show | `egresscost/src/tui/view.rs`, `egresscost/src/report.rs` | `render`, `write` |

### By crate

| Crate | Files worth knowing |
|---|---|
| `abi` | `lib.rs`: `FlowKey`, `FlowStat`, `SockOwner`, `ProcInfo`. `abi_structs_have_no_padding_holes` is the test that matters |
| `ebpf` | `main.rs`: maps `SOCK_OWNER`, `PROC_INFO`, `FLOW_BYTES`, `STATS`; `egress` counts and joins, `on_the_wire` adds the headers of every GSO segment, `claim` records owners. Tested by `collect/tests/kernel.rs` |
| `netmap` | `prefix.rs` CIDR parsing; `resolver.rs` longest-prefix match, and on an equal prefix a named service beats `EC2`, which beats `AMAZON`; `table.rs` the compiled table format |
| `pricing` | `money.rs` (its `Deserialize` refuses floats and negative amounts); `path.rs` the local, private or cloud decision; `table.rs` region overrides; `model.rs` `CostModel::cost`, `traverses_nat`; `staleness.rs` |
| `core` | `aggregate.rs`, the largest file: read `build` and `key_for` first. `snapshot.rs`, `flow.rs` are plain data |
| `collect` | `collector.rs` the trait; `ebpf.rs` the loader (Linux); `replay.rs`, `mock.rs`; `capture.rs` the file format; `preflight.rs`; `procfs.rs`; `route.rs` NAT detection; `identity.rs` instance metadata |
| `egresscost` | `main.rs` (the SIGINT handler does one atomic store); `cli.rs`; `setup.rs` options into a `CostModel`; `app.rs` the commands; `report.rs`; `terminal.rs` the loop; `tui/state.rs` behaviour, `tui/view.rs` drawing |
| `xtask` | `main.rs` `fetch-data`, `compile-data`, `build-ebpf`, `check-prices`, downloads with `curl`; `ingest.rs` the three providers' formats |

Keep behaviour in `tui/state.rs` and drawing in `tui/view.rs`: navigation is
tested by pressing keys and reading the state.

### Where to start

| Question | Read first |
|---|---|
| Why is this figure wrong? | `CostModel::cost`, then `Classifier::classify` |
| Why is this row labelled that? | `Aggregator::describe_key` |
| Why is nothing attributed? | `lookup_owner` in the eBPF crate, then `EbpfCollector::identify_flows` |
| Why will it not start? | `preflight::run` |
| Why is a destination "internet"? | `NetMap::lookup`, and check the table is not empty |
| Where is a number rounded? | `money.rs` `Display` for amounts, `format::usd_rate` for rates |
| What does a key do? | `UiState::on_key` |

## Where to be careful

- **`egresscost-abi`** is the layout of the BPF maps, read byte for byte.
  Padding is explicit and its size asserted: an implicit hole is uninitialised
  memory in a hash key, and equal keys then compare unequal at random. A field
  change also breaks recorded captures.
- **`collect::capture`** is a versioned public format, written through its own
  DTOs, so a refactor of the model cannot change it unnoticed. Bump
  `CAPTURE_VERSION` on any layout change. **`netmap::table`** is the same for
  the compiled prefix table embedded in binaries.
- **`aya` is Linux-only:** its dependency in `egresscost-abi` is optional and
  gated on the target. Without the gate, `--all-features` on macOS builds a
  netlink client against Darwin's libc.

## Rules of the code

- **MSRV 1.98**, set in the workspace `Cargo.toml`, which CI reads. It follows
  the dependencies (Aya 0.16 needs 1.98). Before raising it, run
  `cargo +1.98 check --workspace --all-targets`. The toolchain that builds and
  lints is pinned apart, in `rust-toolchain.toml`.
- **Clippy `pedantic`, warnings as errors.** Each entry of the `allow` list in
  `[workspace.lints.clippy]` says why. Fix the code before growing the list.
- **Comments say why,** not what.
- **Errors name the remedy.** `preflight` is the model: every failure says what
  to do. A first run should not turn into an investigation.

## Commits and pull requests

- **Conventional Commits:** `type(scope): subject`, lower case, imperative.
  Types: `feat`, `fix`, `docs`, `ci`, `build`, `refactor`, `test`, `chore`. A
  body when the reason is not in the diff.
- **One concern per commit.** Code, then its tests, then the documentation.
- **No AI attribution:** no `Co-Authored-By` trailer, no "Generated with" line.
- **Code, CI and dependency changes go through a pull request,** with a branch
  named `<type>/<short-description>`. The body says what changes, why, what was
  checked and what was not. Merge with **Rebase and merge**, once CI is green.
  Never force-push `main`: the ruleset refuses it.
- **`CHANGELOG.md`** gets a line for anything a user or a maintainer would
  notice, in Keep a Changelog order. A pull request that adds one dates its own
  release and sets the version (`CONTRIBUTING.md`, "Releasing"). A push straight
  to `main` adds its line to the last release, without a new version.
  `Unreleased` stays empty.
- **Every change fixes the documents it makes wrong,** in the same pull
  request: grep the Markdown for the name, path, version or count that changed.

## Rules of the pipeline

- **Actions are pinned to a commit SHA,** with the version in a trailing
  comment; the repository refuses anything else. Dependabot updates them.
- **YAML files start with `---`.**
- **A downloaded tool is pinned by version and checked against its sha256,**
  like bpf-linker in `kernel` and `release`.
- **The kernel matrix (the LTS kernels from 5.15, and the newest stable) runs
  on `main`, or by hand, never on a pull request:** booting kernels
  under QEMU is slow, and its failures are about kernel support, not about the
  change.
- **A new check is verified before it is added.** A check that fails for no
  reason teaches everyone to ignore red.
