# egresscost

**ncdu for your cloud bill.** Attributes network egress cost to individual
processes, in real time, on Linux, using eBPF.

```text
egresscost  aws us-east-1 (us-east-1a)
  ebpf (kernel 6.8.0, programs: egress, tcp_sendmsg, udp_sendmsg) for 4m12s
  1.31 TiB at 1.28 GiB/s
  $118.42 egress + $59.21 NAT = $177.63   projected $1830.44/month
  rates 2026-08-27 - first tier  |  71482 prefixes  |  NAT on

WHAT                                    BYTES     SHARE     COST
- backup-agent                       892 GiB     66.5%   $118.68
  - internet                         892 GiB     66.5%   $118.68
      52.94.12.7                     892 GiB     66.5%   $118.68   aws us-east-1 S3
+ nginx                              310 GiB     23.1%    $41.27
+ prometheus                          98 GiB      7.3%    $13.04
+ (unattributed)                      41 GiB      3.1%     $5.46

! 41.0 GiB (3%) could not be attached to a process; the totals include them
```

## Why this exists

Two kinds of tool already exist. `nethogs` and `iftop` show bytes per process
but know nothing about money. Cost Explorer and Kubecost show money but arrive a
day late, aggregated per account, with no idea which process on which host
caused it.

Nothing joins the two. "Which process on this box is generating egress charges,
to where, and at what dollar rate" has no answer today that does not involve
correlating a bill with a graph by hand.

That question is worth answering because egress is the cloud line item people
are worst at predicting. It is invisible during development, it has no quota to
hit, and the surprise arrives four weeks later attached to an account, not to a
cause.

## What it actually measures

This matters more than the feature list, so it comes first.

**Byte counts are wire bytes.** IP header and TCP header included, retransmits
included, Ethernet framing excluded. That is the closest available proxy to what
providers bill. It is measured at the cgroup v2 egress hook, not inferred from
what a process handed to a socket, so `sendfile()` and retransmissions are
counted rather than missed.

**Bytes are never lost, only sometimes unattributed.** If the kernel cannot
attach a packet to a process, it still counts the packet, into a row that says
so. Totals stay correct even when attribution does not, and the interface shows
the miss rate rather than hiding it.

**Prices are published list prices**, retrieved on the date shown in the header,
from the source URLs in `data/pricing/prices.toml`. They are almost certainly
not what your organisation pays. Copy that file, put your negotiated rates in
it, and pass `--prices`.

**Costs are computed at the first paid tier.** Egress is billed against a
fleet-wide monthly total that a single host cannot see, so this always shows the
first-tier rate. If you are past the first tier, your real cost is lower than
what is on screen, never higher.

**Private traffic is left unpriced unless you say otherwise.** No provider
publishes availability zone in its IP-range file, so traffic to a private
address cannot be told apart from cross-zone traffic by looking at the packet.
Rather than invent a cross-AZ charge, those rows read `private (unpriced)`.
Supply `--az-map` and they become real numbers. This is the single biggest
caveat in the tool, and it is deliberate: a plausible wrong number is worse than
a visible gap.

**Every figure carries a confidence.** `priced`, `no rate`, and `not priceable`
are different answers and never render as the same `$0.00`.

## Requirements

| Requirement | Value |
|---|---|
| Kernel | **5.12 or newer**, with BTF (`/sys/kernel/btf/vmlinux`) |
| cgroups | v2, mounted (usually `/sys/fs/cgroup`) |
| Privileges | `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN`, **not root** |
| Architectures | x86-64, aarch64 |

Run `egresscost preflight` and it will tell you which of these your host fails
and what to do about it.

The 5.12 floor is not arbitrary. It is where `bpf_get_socket_cookie` became
available to tracing programs, which is what lets exact byte counts be joined to
the process that produced them without reading fields out of kernel structs.
This excludes Amazon Linux 2 (5.10) and RHEL 8 (4.18). AL2023, RHEL 9,
Ubuntu 22.04, Debian 12 and current managed-Kubernetes node images are all fine.

## Install

Download a release. The binary is static and self-contained: the eBPF programs
and the cloud IP ranges are compiled in.

```sh
tar xzf egresscost-v0.1.0-x86_64-unknown-linux-musl.tar.gz
sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep ./egresscost
./egresscost preflight
./egresscost
```

### From source

```sh
git clone https://github.com/cbernet/egresscost
cd egresscost

# Kernel programs: needs a nightly toolchain and bpf-linker.
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
cargo xtask build-ebpf --release

# Cloud IP ranges. Azure publishes no stable URL for its weekly file, so it
# must be supplied; without it, Azure destinations resolve as plain internet.
cargo xtask fetch-data --azure ~/Downloads/ServiceTags_Public_20260824.json

cargo build --release --features embed-bpf
```

Without `--features embed-bpf` the binary looks for the object at
`/usr/lib/egresscost/egresscost.bpf.o`, or wherever `--bpf-object` points. That
is the ordinary development build, and it means `cargo check` and `cargo test`
do not need `bpf-linker` installed.

### Try it without a Linux box

A recorded capture ships with the repository. Replaying it needs no kernel, no
privileges and no cloud account, and it prices itself from the identity recorded
in its own header:

```sh
cargo run -p egresscost -- replay docs/example-capture.jsonl
```

## Using it

```sh
egresscost                              # interactive, the default
egresscost report --duration 60s        # sample and print
egresscost report --format json         # for scripting
egresscost record -o capture.jsonl      # record for later
egresscost replay capture.jsonl         # inspect a recording, anywhere
egresscost prices                       # what rates are loaded, and from where
egresscost preflight                    # can this host run it
```

### Keys

| Key | Does |
|---|---|
| `↑` `↓` or `j` `k` | move |
| `→` `Enter` or `l` | open a row |
| `←` or `h` | close a row, or go to its parent |
| `p` | change what the tree groups by |
| `/` | filter, `Enter` to apply |
| `f` | freeze the numbers while collection continues |
| `r` | forget everything counted so far |
| `e` | write a JSON snapshot |
| `?` | help |
| `q` | quit |

`p` cycles through five groupings: by process, by destination, by path class, by
container, by Kubernetes pod. The tree re-pivots without re-reading the kernel.

### Pricing private traffic

Write a zone map:

```text
# vpc-0abc, us-east-1
10.0.1.0/24 = us-east-1a
10.0.2.0/24 = us-east-1b
10.0.3.0/24 = us-east-1c
```

```sh
egresscost --az-map /etc/egresscost/zones.txt
```

Rows in your own zone become free, rows in another become cross-AZ at the real
rate. A malformed line is an error naming the line, not a silent skip: a typo
that quietly left a subnet unmapped would render as "unpriced", which looks
exactly like the tool working correctly.

### Your own rates

```sh
egresscost --prices /etc/egresscost/our-rates.toml
```

The `source` field is free text. Point it at your enterprise agreement so a
figure on screen stays traceable to a document.

### Recording and replaying

```sh
# On the Linux host, with privileges:
egresscost record -o capture.jsonl --duration 5m

# Anywhere, including macOS, with no privileges:
egresscost replay capture.jsonl
```

A capture is JSON Lines with an explicit versioned format. It makes a bug report
into a file, makes tests deterministic, and is how this tool's interface and
cost model are developed on a machine that cannot run eBPF at all.

## How it works

Counting egress accurately and attributing it to a process pull in opposite
directions.

The place where the byte count is exact — the packet on its way out — runs
partly in softirq, where there is no meaningful "current process". The place
where the process is known — a `sendmsg` call — sees only the payload handed to
the socket, missing headers, retransmits and `sendfile`.

So both run, joined by socket cookie:

```text
 kernel
   cgroup_skb/egress ──┐  counts wire bytes, looks up the owner
                       ├──► FLOW_BYTES  (LRU per-CPU hash, keyed by process)
   fentry/tcp_sendmsg ─┘  records which process owns a socket cookie
   fentry/udp_sendmsg
   fentry/tcp_sendpage
   fentry/tcp_sendmsg_locked
                              │  polled every 500ms, delete-on-read
                              ▼
 userspace
   collector ──► netmap: destination IP → provider / region / service
             ──► pricing: path class → $/GiB → $/hour
             ──► aggregation tree ──► interactive view | report | capture
```

**The join happens in the kernel**, so the byte counter is keyed by process
rather than by socket. Ten thousand sockets to one destination collapse into one
map entry instead of ten thousand.

**Nothing reads a field out of a kernel struct.** Every value comes from a BPF
helper or from the packet itself — the destination address off the IP header,
the version off the packet's own first nibble rather than `__sk_buff.protocol`.
This is deliberate: aya resolves struct offsets at compile time rather than
relocating them at load time, so a single struct read would tie a built artefact
to one kernel layout. Avoiding them entirely is what lets one binary load across
kernel versions. The cost is the 5.12 floor.

**Draining deletes as it reads**, which yields exact deltas without keeping a
shadow copy of every counter, and stops a finished flow from being re-reported
for the rest of the capture.

**PID reuse is guarded in userspace**, by pairing the thread group id with the
start time from `/proc/<pid>/stat`. Reading task start time in BPF would mean a
struct read, so this is the one thing that moved out of the kernel. The bound is
stated rather than hidden: a PID recycled within a single poll interval can have
at most that interval's bytes attributed to its predecessor.

### Cost model

| Path | What it means | Charged |
|---|---|---|
| `local` | loopback, link-local, multicast | never |
| `intra-az` | same zone | free by construction |
| `cross-az` | another zone, same region | yes |
| `intra-region` | our provider's public endpoint in our region, such as in-region S3 | table decides; usually free |
| `cross-region` | our provider, another region | yes |
| `internet` | anywhere not in a known cloud range | yes |
| `inter-cloud` | a different cloud | yes, at the internet rate |
| `private (unpriced)` | a private address with no zone map | shown, not priced |

Link-local is excluded explicitly rather than incidentally: `169.254.169.254` is
the metadata service, and every cloud host talks to it constantly. Counting that
as internet egress would put a small permanent fake charge on every machine.

**NAT Gateway processing is a separate cost component**, applied to public
destinations only. This is what lets the tool show the thing that surprises
people most: pulling from in-region S3 is advertised as free, and still costs
$0.045 per GiB through a NAT Gateway. Detection asks the kernel which source
address it would use to reach the internet, by connecting a UDP socket — a route
lookup that sends no packet. A private answer means something is translating our
traffic. The decision carries its reason into the header, because an unexplained
charge is a bug report.

**Money is an integer count of nano-USD.** No cost path touches a float. Cost is
computed from a byte total rather than by summing per-delta costs, so repeated
small transfers cannot accumulate rounding drift. Rates are decimal strings in
TOML, and a TOML float is refused at the type level: `0.09` has no exact binary
representation and a price table is the wrong place to start rounding.

## Layout

Everything that can be pure, is pure. Two crates touch the kernel, and they sit
behind a trait — which is what makes the money arithmetic testable without root
and the whole interface developable on a machine that cannot run eBPF.

```text
crates/
├── egresscost-abi/      no_std repr(C) types shared kernel <-> userspace
├── egresscost-ebpf/     no_std kernel programs, built for bpfel-unknown-none
├── egresscost-collect/  [Linux] the loader, plus replay and mock backends
├── egresscost-netmap/   pure: IP → provider / region / service
├── egresscost-pricing/  pure: path classification and cost arithmetic
├── egresscost-core/     pure: domain model and the aggregation tree
└── egresscost/          the binary: command line, interactive view, reports
```

```rust
pub trait Collector {
    fn poll(&mut self) -> Result<Poll, CollectError>;
    fn info(&self) -> CollectorInfo;
}
```

Three implementations: `EbpfCollector` (Linux, real), `ReplayCollector` (any OS,
reads a capture), `MockCollector` (tests).

## Developing

```sh
cargo test --workspace          # everything pure, on any OS
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all

# Type-check the kernel programs without bpf-linker:
cargo +nightly check --manifest-path crates/egresscost-ebpf/Cargo.toml \
  --target bpfel-unknown-none -Zbuild-std=core

# Type-check the Linux-only loader from a Mac:
cargo check --workspace --target x86_64-unknown-linux-gnu
```

Helper scripts for the parts that are fiddly:

| Script | Does |
|---|---|
| `scripts/install-bpf-linker.sh` | installs `bpf-linker` against the LLVM version rustc expects |
| `scripts/test-ebpf.sh` | builds the object if needed, runs preflight, then the kernel tests |
| `scripts/demo-workload.sh` | generates egress worth looking at |
| `scripts/bench-overhead.sh` | measures what the kernel programs cost |

The kernel tests are the only ones that prove the eBPF half works. They need
Linux, a compiled object, and privileges, so they are ignored by default:

```sh
cargo xtask build-ebpf
EGRESSCOST_BPF_OBJECT=data/compiled/egresscost.bpf.o \
  sudo -E cargo test -p egresscost-collect --test kernel -- --ignored --test-threads=1
```

They generate traffic over loopback, so they need no network and no cloud
account. Or use `scripts/test-ebpf.sh`, which does the above and checks
preflight first.

### Benchmarks

```sh
cargo bench -p egresscost --bench pipeline
```

Measured figures and, more importantly, what is **not** measured, are in
[`docs/benchmarking.md`](docs/benchmarking.md).

### Continuous integration

| Workflow | What it protects |
|---|---|
| `ci` | format, clippy at `pedantic` with warnings as errors, tests on Linux and macOS, cross-compilation for three Linux targets, BPF-target type check, MSRV, licences and advisories, coverage, docs, spelling, rate-table freshness |
| `kernel` | builds the object with `bpf-linker`, loads it into the runner kernel, and asserts byte counts and per-process attribution against real traffic; a scheduled matrix repeats that under 5.15, 6.1 and 6.6 |
| `data` | fetches the upstream range files weekly and fails if a provider changed the shape of their JSON; opens an issue when the rate table ages past 90 days |
| `release` | static musl binaries for x86-64 and aarch64, with the eBPF object and IP ranges compiled in, checksummed |

The kernel matrix does not run on pull requests. Booting kernels under QEMU is
slow, and a failure there is about kernel compatibility rather than about the
change at hand.

## What this does not do

Listed because the boundary is a design decision, not an oversight.

- **Ingress.** Almost always free, and not the problem.
- **Volume tiering and free-tier accounting.** A per-host agent cannot see the
  fleet-wide monthly total that decides the tier, so pretending to would be
  fiction. First tier, stated in the header and in the JSON.
- **Prometheus, OTLP, alerting, fleet aggregation.** This is a diagnostic tool
  you point at a host, not an observability pipeline.
- **cgroup v1.** Counting happens at the cgroup v2 egress hook. On a v1 host the
  tool refuses with a diagnostic rather than silently falling back to
  approximate counting, because shipping two accuracy regimes that look
  identical on screen would undermine every number it prints.
- **Automatic price scraping.** Prices live on marketing pages whose markup
  changes, and the Price List APIs want credentials this tool deliberately does
  not ask for. Scraping unattended is how a tool starts quietly reporting wrong
  money. CI fails on a stale table and a person updates it.

## Further reading

| Document | Covers |
|---|---|
| [`docs/capture-model.md`](docs/capture-model.md) | exactly what is counted, what is excluded, and the error bars |
| [`docs/benchmarking.md`](docs/benchmarking.md) | measured costs, and what is still unmeasured |
| [`AGENTS.md`](AGENTS.md) | the invariants, the code map, and how to work on it |
| [`CHANGELOG.md`](CHANGELOG.md) | what changed, and the known gaps in this release |

## Licence

 MIT.
