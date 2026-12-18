# Working on egresscost

Per-process cloud egress cost attribution, Linux, eBPF. The README explains what
the tool is for; this file is for whoever changes the code.

## The invariants

These are load-bearing. Each one exists because the alternative makes the tool
lie quietly, which is worse than it failing loudly. Breaking one is a design
decision, not a refactor — say so out loud.

**Bytes are never lost, only sometimes unattributed.** A packet the kernel
cannot attach to a process is still counted, into a `tgid == 0` bucket that
surfaces as an explicit row. Totals stay correct even when attribution does not.
Never drop a flow because its owner is unknown.

**No kernel struct field reads in BPF.** Every value in `egresscost-ebpf` comes
from a BPF helper or from the packet itself. aya resolves struct offsets at
compile time rather than relocating them at load time, so one `sk->field` read
ties a built artefact to a single kernel layout. This is why the destination
comes off the IP header and the IP version off the packet's first nibble rather
than `__sk_buff.protocol`. It is also why the kernel floor is 5.12 and why PID
start time is read from `/proc` in userspace.

**No floating point in any cost path.** `Money` is `i128` nano-USD. Cost is
computed from a byte *total*, never by summing per-delta costs — truncation on
each delta accumulates. A property test in `egresscost-pricing::money` pins
this. Rates in TOML are decimal strings; a TOML float is refused at the type
level.

**Confidence travels with every figure.** `Priced`, `NoRate` and `NotPriceable`
are different answers and must never render as the same `$0.00`. Confidence
propagates up the aggregation tree as a *floor*, not an average: one unpriceable
flow makes its whole branch unpriceable.

**Unknown is not free.** Private destinations stay `PrivateUnknown` unless an
`--az-map` supplies the evidence. No provider publishes availability zone in its
IP-range file, so a cross-AZ charge inferred from a packet would be invented.

**Grouping keys on identity, not on display name.** Two processes can share a
name and a recycled PID can share a number without being the same thing. There
is a regression test for this; it caught a version that pooled a recycled PID's
cost into its predecessor's row.

## Layout

Everything that can be pure, is pure. Only two crates touch the kernel, and they
sit behind `Collector`.

```text
crates/
├── egresscost-abi/      no_std repr(C) types shared kernel <-> userspace
├── egresscost-ebpf/     no_std kernel programs, own workspace, own toolchain
├── egresscost-collect/  [Linux] loader + replay + mock backends, preflight
├── egresscost-netmap/   pure: IP -> provider/region/service, compiled table
├── egresscost-pricing/  pure: path classification, rate table, money
├── egresscost-core/     pure: domain model, aggregation tree, snapshots
└── egresscost/          binary: cli, tui, reports, setup wiring
```

Adding OS-dependent code to a pure crate is the change most likely to be wrong
here: it is what stops the cost model and the interface being developable and
testable away from Linux.

## Commands

```sh
cargo test --workspace --all-features       # everything pure, any OS
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all
cargo fmt --manifest-path crates/egresscost-ebpf/Cargo.toml   # see below
```

`egresscost-ebpf` is **its own workspace**, so `cargo fmt --all`, `cargo test
--workspace` and `cargo clippy --workspace` do not reach it. Format and check it
separately. CI does both.

Type-check the kernel programs without needing `bpf-linker`:

```sh
cargo +nightly check --manifest-path crates/egresscost-ebpf/Cargo.toml \
  --target bpfel-unknown-none -Zbuild-std=core
```

Type-check the Linux-only loader from a Mac — `cargo check` needs no linker, so
this catches everything but link errors:

```sh
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu
```

The kernel tests are the only thing that proves the eBPF half works. Ignored by
default; they generate traffic over loopback, so they need no network:

```sh
cargo xtask build-ebpf                       # needs nightly + bpf-linker
EGRESSCOST_BPF_OBJECT=data/compiled/egresscost.bpf.o \
  sudo -E cargo test -p egresscost-collect --test kernel -- --ignored --test-threads=1
```

## Testing

Test-first, and **watch the test fail before implementing**. Where a test passes
the moment it is written, mutate the code to prove the test can fail — a test
that has never failed has not been shown to test anything. Two examples that
survived only because of this: a container-id test comparing `None` to `None`,
and an assertion comparing a value to itself.

Prefer real objects to mocks. `MockCollector` exists for scripting collector
failures; the netmap, the price table and the aggregator are cheap enough to
build for real in a test, and doing so exercises the types the tool actually
produces.

Integration tests worth knowing about:

- `crates/egresscost-pricing/tests/shipped_prices.rs` reads the real
  `data/pricing/prices.toml`, not a fixture. Every provider must price every
  billable path, cite an `https` source, and no region override may be cheaper
  than the default it replaces — that last one is what a transposed digit breaks.
- `crates/egresscost/tests/end_to_end.rs` drives the built binary through
  replay. The capture in it is written out literally rather than generated, so a
  change that breaks other people's recordings fails here.
- `crates/egresscost-collect/tests/kernel.rs` loads the real programs.

## Data

`data/pricing/prices.toml` is committed: published list prices with a `source`
URL and a `retrieved` date per provider. CI fails when it passes 90 days old and
opens an issue. Prices are **not** scraped automatically — the pages change
shape and the Price List APIs want credentials this tool deliberately does not
ask for.

`data/compiled/ranges.bin` and `data/compiled/egresscost.bpf.o` are **build
artefacts, not committed**. Produce them with `cargo xtask fetch-data` and
`cargo xtask build-ebpf`. Both are embedded by build scripts when present, and
both fall back to an empty placeholder when absent so a first `cargo test` works
without downloading sixty thousand prefixes.

Consequences that look like bugs but are not:

- `cargo build` prints `no compiled IP ranges ... embedding an empty table`.
  Expected until `fetch-data` has run.
- The binary header reads `NO IP RANGES LOADED` in that state, and every cloud
  address resolves as plain internet. That is the honest reading, and it is
  shouted about rather than hidden.

Azure has no stable URL for its weekly `ServiceTags_Public` file, so `fetch-data`
cannot get it unattended. Supply it with `--azure <path>`, or accept the gap with
`--allow-missing-azure`.

## Code map

Line numbers drift; the file and item names are the stable part. Test counts are
there to show where the behaviour is actually pinned down.

### The path a byte takes

Follow this to understand the system. Everything else is support.

| Step | Where | Key item |
|---|---|---|
| 1. count wire bytes | `egresscost-ebpf/src/main.rs` | `fn egress` (`cgroup_skb`) |
| 2. learn who owns a socket | `egresscost-ebpf/src/main.rs` | `fn tcp_sendmsg` and siblings, `fn claim` |
| 3. drain the map | `egresscost-collect/src/ebpf.rs` | `EbpfCollector::drain_flows` |
| 4. attach a real identity | `egresscost-collect/src/ebpf.rs` | `EbpfCollector::identify` → `procfs::parse_start_time` |
| 5. resolve the destination | `egresscost-netmap/src/resolver.rs` | `NetMap::lookup` |
| 6. classify the path | `egresscost-pricing/src/path.rs` | `Classifier::classify` |
| 7. price it | `egresscost-pricing/src/model.rs` | `CostModel::cost` |
| 8. accumulate and group | `egresscost-core/src/aggregate.rs` | `Aggregator::ingest`, `Aggregator::snapshot` |
| 9. draw or print it | `egresscost/src/tui/view.rs`, `egresscost/src/report.rs` | `render`, `write` |

### egresscost-abi — 1 file, 10 tests

`src/lib.rs` — `FlowKey`, `FlowStat`, `SockOwner`, `ProcInfo`, `ProcKey`,
`Proto`, `mod stat`. The `repr(C)` wire format. `abi_structs_have_no_padding_holes`
is the test that matters most here.

### egresscost-ebpf — 1 file, kernel-side

`src/main.rs` — four maps (`SOCK_OWNER`, `PROC_INFO`, `FLOW_BYTES`, `STATS`) and
five programs. `egress` counts and joins; `claim_socket`/`claim` record
ownership. `read_ipv4`/`read_ipv6`/`read_dport` parse the packet. No tests here
by construction — see `egresscost-collect/tests/kernel.rs`.

### egresscost-netmap — pure, 34 tests

| File | Holds |
|---|---|
| `prefix.rs` | `Prefix` — CIDR parsing and containment, host bits normalised |
| `resolver.rs` | `NetMap`, `NetMapBuilder`, `Provider`, `Destination`. Longest-prefix match, bucketed by length; a specific service tag beats the generic one on an identical prefix |
| `table.rs` | `encode`/`decode` of the compiled binary table, `MAGIC`, `FORMAT_VERSION`, `Row` |

### egresscost-pricing — pure, 67 tests

| File | Holds |
|---|---|
| `money.rs` | `Money` (i128 nano-USD), `Rate`, `BillingUnit`, `from_usd_str`. The `Deserialize` impl is what refuses a TOML float |
| `path.rs` | `PathClass`, `Classifier`, `HostIdentity`, `AzMap`. `classify` is the local/private/cloud decision tree |
| `table.rs` | `PriceTable`, region-override merge, `TableMeta` provenance |
| `model.rs` | `CostModel::cost`, `FlowCost`, `Confidence`, `traverses_nat` |
| `staleness.rs` | `age_in_days`, `days_from_civil`. Shared by CI and the freshness test |
| `tests/shipped_prices.rs` | reads the real `data/pricing/prices.toml` |

### egresscost-core — pure, 33 tests

| File | Holds |
|---|---|
| `flow.rs` | `FlowId`, `FlowDelta`, `ProcessMeta`, `ContainerRef`, `PodRef`, `KernelStats` — plain data |
| `snapshot.rs` | `Snapshot`, `Node`, `Totals`, `Warning`, `Dimension`, `Pivot`, `SnapshotContext` |
| `aggregate.rs` | `Aggregator`. The dense part: `snapshot`, `totals`, `warnings`, `build` (recursive grouping), `group_for` (identity vs. label), `least_certain` |

`aggregate.rs` is the largest file in the workspace and where most of the
behaviour lives. `build` and `group_for` are the two functions to read first.

### egresscost-collect — 64 tests + 6 kernel tests

| File | Holds |
|---|---|
| `collector.rs` | `Collector` trait, `Poll`, `CollectorInfo`, `CollectError` — the seam |
| `ebpf.rs` | `EbpfCollector`, `EbpfConfig`, `LoadError`, `load_object`. Linux only |
| `replay.rs` | `ReplayCollector`. Reports capture time, not wall-clock |
| `mock.rs` | `MockCollector`, including `fail_next` |
| `capture.rs` | the versioned file format: `CaptureHeader`, `CaptureFrame`, `CaptureWriter`, `read_capture` |
| `preflight.rs` | `MIN_KERNEL`, `run`, and the pure parsers (`parse_kernel_version`, `parse_cap_eff`, `capabilities_sufficient`, `is_cgroup_v2`) |
| `procfs.rs` | `parse_start_time` (the last-`)` trap), `parse_comm`, `parse_cmdline`, `parse_container_id` |
| `route.rs` | `NatMode`, `implies_nat`, `source_address_for`, `detect_egress_via_nat` |
| `identity.rs` | IMDS detection, `http_get` (hand-rolled), `aws_region_from_az`, `gcp_zone_and_region`, `azure_location_and_zone` |
| `tests/kernel.rs` | the only tests that load real programs. `#[ignore]`d |

### egresscost — the binary, 137 tests

| File | Holds |
|---|---|
| `main.rs` | `run` dispatch, the SIGINT handler (`on_interrupt` does one atomic store and nothing else) |
| `cli.rs` | `Cli`, `Command`, `Common`, `parse_duration` |
| `setup.rs` | `build` — options into a `CostModel`; `parse_az_map`; embeds `prices.toml` and `ranges.bin` |
| `collector.rs` | `open_live` / `open_replay`; the non-Linux `open_live` explains the alternative |
| `app.rs` | `run_report`, `run_replay_report`, `run_record`, `run_preflight`, `run_prices` |
| `report.rs` | `write` for table/JSON/CSV, `Context`, `describe_warning`, `csv_field` |
| `format.rs` | `bytes`, `rate`, `duration`, `usd_rate`, `truncate` (character-safe) |
| `terminal.rs` | `watch` — the interactive loop; `Guard` restores the terminal on panic; `translate` maps keys |
| `tui/state.rs` | `UiState` — navigation, pivots, filter, `visible_rows`, `prune`. No terminal involved, so it is all unit-testable |
| `tui/view.rs` | `render` and its sections. Tested through ratatui's `TestBackend` |
| `tests/end_to_end.rs` | drives the built binary through replay |

`tui/state.rs` and `tui/view.rs` are split precisely so navigation can be tested
by pressing keys and asserting on state. Put behaviour in `state.rs`, drawing in
`view.rs`.

### xtask — 12 tests

| File | Holds |
|---|---|
| `main.rs` | `fetch-data`, `compile-data`, `build-ebpf`, `check-prices`. Downloads via `curl`, not an HTTP crate |
| `ingest.rs` | the three providers' JSON shapes and their quirks: AWS's split v4/v6 arrays and `GLOBAL`, GCP's `scope`, Azure's mixed-family list and empty `systemService` |

### Reaching for something specific

| Question | Start here |
|---|---|
| Why is this figure wrong? | `pricing/src/model.rs::CostModel::cost`, then `path.rs::Classifier::classify` |
| Why is this row labelled that? | `core/src/aggregate.rs::group_for` |
| Why did nothing get attributed? | `ebpf/src/main.rs::lookup_owner`, then `collect/src/ebpf.rs::identify` |
| Why will it not start? | `collect/src/preflight.rs::run` |
| Why is a destination "internet"? | `netmap/src/resolver.rs::NetMap::lookup`; check the table is not empty |
| Where does a number get rounded? | `pricing/src/money.rs` — `Display` for bills, `format::usd_rate` for rates |
| What does a key press do? | `egresscost/src/tui/state.rs::UiState::on_key` |

## Conventions

- MSRV is **1.98**, declared in the workspace `Cargo.toml` and read from there by
  CI. It is driven by dependencies (`aya` 0.16 needs 1.98), not by anything in
  this code. Verify a change with `cargo +1.98 check --workspace --all-targets`
  before raising it. The toolchain that builds and lints is pinned apart, in
  `rust-toolchain.toml`.
- Clippy runs at `pedantic` with warnings as errors. The `allow` list in
  `[workspace.lints.clippy]` is short and each entry is there because the lint
  fights readable numeric or domain code. Prefer fixing the code to extending
  that list.
- Comments explain **why**, not what. The code says what it does; a comment earns
  its place by recording the reason a non-obvious choice was made, or the failure
  mode the alternative had.
- Errors name the remedy. `egresscost-collect::preflight` is the model: every
  failure carries a sentence saying what to do about it. A user's first run
  should not become an investigation.
- New third-party GitHub Actions are pinned to a tag, never a branch. A project
  that runs `cargo-deny` should not float an unpinned dependency in its own
  pipeline.

## Where to be careful

**`egresscost-abi`** is the wire format between the two halves of the tool and
the on-disk layout read out of BPF maps byte for byte. Padding is explicit and
size-asserted; an implicit hole is uninitialised memory inside a hash key, which
makes equal keys compare unequal at random. Changing a field is a breaking
change to recorded captures as much as to the loader.

**`egresscost-collect::capture`** is a versioned public file format written by
hand-rolled DTOs rather than by deriving serialization on the domain types —
deliberately, so refactoring the model cannot silently change a format other
people's recordings are written in. Bump `CAPTURE_VERSION` on any layout change.

**`egresscost-netmap::table`** is the same story for the compiled prefix table,
which is embedded in shipped binaries.

**aya is Linux-only**, so its dependency in `egresscost-abi` is target-gated as
well as optional. Without that, `--all-features` on macOS tries to compile a
netlink client against Darwin's libc — which is exactly what it did before it was
fixed.
