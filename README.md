# egresscost

[![Rust](https://img.shields.io/badge/rust-1.100.1-B7410E?style=flat-square&logo=rust)](rust-toolchain.toml)
[![MSRV](https://img.shields.io/badge/msrv-1.98-B7410E?style=flat-square)](Cargo.toml)
[![Linux](https://img.shields.io/badge/linux-5.12%2B-FCC624?style=flat-square&logo=linux&logoColor=black)](#requirements)
[![eBPF](https://img.shields.io/badge/eBPF-aya_0.16-6C3483?style=flat-square)](crates/egresscost-ebpf)
[![License](https://img.shields.io/badge/license-MIT-2E7D32?style=flat-square)](LICENSE-MIT)

Shows what each process on a Linux host spends on network egress, in dollars,
live. eBPF counts the bytes; a table of published rates prices them.

```text
egresscost aws eu-west-3 (eu-west-3a)
  ebpf (kernel 6.8.0, programs: egress, tcp_sendmsg, udp_sendmsg) for 4m12s - 62.2 GiB at 253 MiB/s
  $1.91 egress + $3.11 NAT = $5.02   projected $51613.71/month
  rates 2026-12-18 - first tier  |  71482 prefixes  |  NAT on

WHAT                                    BYTES     SHARE     COST
- backup-agent                       41.0 GiB     65.9%     $2.05
  - intra-region                     41.0 GiB     65.9%     $2.05
      52.95.154.12                   41.0 GiB     65.9%     $2.05   aws eu-west-3 S3
+ nginx                              14.6 GiB     23.5%     $2.04
+ prometheus                         4.70 GiB      7.6%     $0.66
+ (unattributed)                     1.90 GiB      3.1%     $0.27

! 1.90 GiB (3%) could not be attached to a process; the totals include them
```

<details>
<summary>GCP, <code>europe-west9</code>, no NAT: a cross-region transfer</summary>

```text
egresscost gcp europe-west9 (europe-west9-a)
  ebpf (kernel 6.8.0, programs: egress, tcp_sendmsg, udp_sendmsg) for 2m30s - 30.2 GiB at 206 MiB/s
  $1.78 egress + $0.00 NAT = $1.78   projected $30827.52/month
  rates 2026-12-18 - first tier  |  71482 prefixes  |  NAT off

WHAT                                    BYTES     SHARE     COST
+ api-server                         9.30 GiB     30.8%     $1.12
- etl-worker                         18.4 GiB     60.9%     $0.37
  - cross-region                     18.4 GiB     60.9%     $0.37
      35.192.18.40                   18.4 GiB     60.9%     $0.37   gcp us-central1
+ grafana-agent                      2.10 GiB      7.0%     $0.25
+ (unattributed)                      410 MiB      1.3%     $0.05

! 410 MiB (1%) could not be attached to a process; the totals include them
```

</details>

<details>
<summary>Azure, <code>francecentral</code>, behind a NAT Gateway: in-region storage still costs</summary>

```text
egresscost azure francecentral (francecentral-1)
  ebpf (kernel 6.8.0, programs: egress, tcp_sendmsg, udp_sendmsg) for 3m05s - 33.0 GiB at 183 MiB/s
  $0.70 egress + $1.49 NAT = $2.18   projected $30557.58/month
  rates 2026-12-18 - first tier  |  71482 prefixes  |  NAT on

WHAT                                    BYTES     SHARE     COST
- sql-backup                         25.0 GiB     75.8%     $1.13
  - intra-region                     25.0 GiB     75.8%     $1.13
      20.209.12.36                   25.0 GiB     75.8%     $1.13   azure francecentral AzureStorage
+ web                                6.30 GiB     19.1%     $0.83
+ otel-collector                     1.20 GiB      3.6%     $0.16
+ (unattributed)                      512 MiB      1.5%     $0.07

! 512 MiB (1%) could not be attached to a process; the totals include them
```

</details>

## Why

`nethogs` and `iftop` show bytes per process and nothing about money. Cost
Explorer and Kubecost show money a day late, per account, with no idea which
process caused it. To find out which process on a host costs what, you would
have to line up a bill with a graph by hand.

Egress is the line of the bill that people predict worst: it has no quota, it is
invisible in development, and the surprise arrives weeks later.

## What the numbers mean

- **Bytes are wire bytes,** for every IP protocol: headers and retransmits
  included, and the headers of every segment a large send is cut into.
  Ethernet framing excluded. They are counted at the cgroup v2 egress hook, so
  `sendfile()` traffic is counted too.
- **No byte is lost without a warning.** A packet that cannot be tied to a
  process is still counted, in an `(unattributed)` row. If the kernel's flow
  map fills up, a warning says how many bytes the totals are missing.
- **Prices are list prices**, with the date and source in
  [`data/pricing/prices.toml`](data/pricing/prices.toml). Your organisation
  probably pays less: copy the file, put your rates in it, pass `--prices`.
- **Always the first paid tier.** Tiers depend on a fleet-wide monthly total that
  one host cannot see. Past the first tier, the real cost is lower, never higher.
- **Private traffic is not priced** without `--az-map`. No provider publishes
  zones in its IP ranges, so a private address could be same-zone (free) or
  cross-zone (paid). Those rows read `private (unpriced)` instead of a guess.
- **Every figure says how sure it is:** `priced`, `no rate` and `not priceable`
  never show as the same `$0.00`.

The details and error bars are in [`docs/capture-model.md`](docs/capture-model.md).

## Requirements

| | |
|---|---|
| Kernel | 5.12 or newer, with BTF (`/sys/kernel/btf/vmlinux`) |
| cgroups | v2 |
| Privileges | `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN`; root is not needed |
| Architectures | x86-64, aarch64 |

`egresscost preflight` says which of these the host fails, and what to do.

5.12 is where tracing programs got `bpf_get_socket_cookie`, which is how a byte
count is joined to its process without reading kernel structs. That rules out
Amazon Linux 2 (5.10) and RHEL 8 (4.18); AL2023, RHEL 9, Ubuntu 22.04, Debian 12
and current managed Kubernetes nodes are fine.

## Install

No release is published yet. Pushing a `v*` tag runs the `release` workflow,
which builds static musl binaries with the eBPF object and the IP ranges inside.
With one:

```sh
tar xzf egresscost-v0.1.0-x86_64-unknown-linux-musl.tar.gz
sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep ./egresscost
./egresscost preflight
./egresscost
```

From source:

```sh
git clone https://github.com/pbd916/egresscost
cd egresscost

# Kernel programs: nightly and bpf-linker. Take bpf-linker's prebuilt binary
# (cargo binstall bpf-linker); cargo install needs a matching system LLVM.
rustup toolchain install nightly --component rust-src
cargo binstall bpf-linker
cargo xtask build-ebpf --release

# Cloud IP ranges. Azure has no stable URL for its weekly file: download it and
# pass it, or Azure addresses resolve as plain internet.
cargo xtask fetch-data --azure ~/Downloads/ServiceTags_Public_20260824.json

cargo build --release --features embed-bpf
```

Without `embed-bpf`, the binary reads the object from
`/usr/lib/egresscost/egresscost.bpf.o` or from `--bpf-object`. That is the usual
development build: `cargo check` and `cargo test` then need no bpf-linker.

### Without a Linux host

The repository ships a recorded capture. Replaying it needs no kernel, no
privileges and no cloud account:

```sh
cargo run -p egresscost -- replay docs/example-capture.jsonl
```

## Usage

```sh
egresscost                              # interactive view
egresscost report --duration 60s        # sample, then print
egresscost report --format json
egresscost record -o capture.jsonl      # record, to replay later
egresscost replay capture.jsonl         # any OS, no privileges
egresscost prices                       # the loaded rates and their source
egresscost preflight                    # can this host run it
```

| Key | Action |
|---|---|
| `↑` `↓` or `j` `k` | move |
| `→` `Enter` or `l` | open a row |
| `←` or `h` | close a row, or go to its parent |
| `p` | group by process, destination, path or container |
| `/` | filter, `Enter` to apply |
| `f` | freeze the numbers, collection goes on |
| `r` | reset the counts |
| `e` | write a JSON snapshot |
| `?` | help |
| `q` | quit |

### Pricing private traffic

A zone map, one subnet per line:

```text
# vpc-0abc, eu-west-3
10.0.1.0/24 = eu-west-3a
10.0.2.0/24 = eu-west-3b
10.0.3.0/24 = eu-west-3c
```

```sh
egresscost --az-map /etc/egresscost/zones.txt
```

Traffic to your own zone becomes free, to another zone cross-AZ at its rate. A
malformed line is an error that names the line: skipping it would leave a subnet
`unpriced`, which looks like a normal result.

### Your own rates

```sh
egresscost --prices /etc/egresscost/our-rates.toml
```

`source` is free text: point it at your contract, so that a figure on screen
leads back to a document.

### Record and replay

```sh
# On the Linux host:
egresscost record -o capture.jsonl --duration 5m

# Anywhere, macOS included:
egresscost replay capture.jsonl
```

A capture is versioned JSON Lines. It turns a bug report into a file, keeps
tests deterministic, and lets the interface and the cost model be worked on
where eBPF cannot run.

## How it works

The exact byte count is on the outgoing packet, which partly runs in softirq,
where there is no current process. The process is known at `sendmsg`, which
sees only the payload: no headers, no retransmits, no `sendfile`. So both run,
joined in the kernel by socket cookie.

```mermaid
flowchart LR
  subgraph kernel
    probes["fentry tcp_sendmsg,<br/>udp_sendmsg, ..."] -- "cookie → process" --> owner[(SOCK_OWNER)]
    egress["cgroup_skb/egress"] -- "wire bytes, keyed by process" --> flows[(FLOW_BYTES)]
    owner -. lookup .-> egress
  end
  subgraph userspace
    collector["collector<br/>every 500 ms, delete on read"] --> netmap["netmap<br/>IP → provider, region, service"]
    netmap --> pricing["pricing<br/>path → $/GiB"]
    pricing --> tree[aggregation tree]
    tree --> out["interactive view, report, capture"]
  end
  flows --> collector
```

- **The counter is keyed by process and destination,** not by socket, port or
  protocol, none of which changes the price: ten thousand sockets to one
  destination make one map entry.
- **The flow map evicts nothing.** When it is full, a new flow is refused and
  its bytes are counted apart, for the warning. An LRU map would drop counted
  bytes without a trace.
- **No kernel struct is read.** Every value comes from a BPF helper, from the
  packet, or from `__sk_buff`, which the kernel rewrites at load time. Aya
  resolves struct offsets at build time, so one struct read would tie the
  binary to one kernel layout. The price is the 5.12 floor.
- **Reading the map deletes what it read,** which gives exact deltas without a
  shadow copy, and a finished flow is not reported again.
- **PID reuse is handled in userspace:** the start time in `/proc/<pid>/stat`
  is read again on every poll. A PID recycled within one poll interval can put
  at most that interval's bytes in the wrong row.

### Cost model

| Path | Meaning | Charged |
|---|---|---|
| `local` | loopback, link-local, multicast | never |
| `intra-az` | same zone | no |
| `cross-az` | another zone, same region | yes |
| `intra-region` | the provider's public endpoint in this region, such as S3, and CloudFront | per the table, usually free |
| `public-ip` | the public address of an AWS instance or load balancer in this region | yes |
| `cross-region` | same provider, another region | yes |
| `internet` | outside every known cloud range | yes |
| `inter-cloud` | another provider | yes, at the internet rate |
| `private (unpriced)` | private address, no zone map | shown, not priced |

Link-local is excluded on purpose: `169.254.169.254` is the metadata service,
which every cloud host calls all the time.

**NAT Gateway processing** is a separate charge, on public destinations only.
It is why in-region S3, free on paper, still costs $0.045 per GiB through a NAT
Gateway in `us-east-1` ($0.05 in `eu-west-3`). An AWS or GCP instance whose
metadata service gives it a public address of its own needs no NAT Gateway.
Otherwise the tool connects a UDP socket, which sends nothing, and reads the
source address the kernel picks: a private one means something translates the
traffic. The header gives the reason for the decision.

The host cannot see two cases. A gateway endpoint for S3 or DynamoDB takes
that traffic past the NAT Gateway for free, yet those rows still show NAT
processing. On Azure, a NAT Gateway on the subnet overrides a VM's public
address, so a public address proves nothing there and is not read. `--nat on`
and `--nat off` override the detection.

**Money is an integer count of nano-USD.** No float on any cost path. Cost is
computed from a byte total, so small transfers do not pile up rounding errors.
Rates are decimal strings in TOML, and a TOML float is refused: `0.09` has no
exact binary form.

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

## Development

```sh
cargo test --workspace                  # everything pure, any OS
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all

# Kernel programs, without bpf-linker:
cargo +nightly check --manifest-path crates/egresscost-ebpf/Cargo.toml \
  --target bpfel-unknown-none -Zbuild-std=core

# Linux-only code, from macOS:
cargo check --workspace --target x86_64-unknown-linux-gnu
```

Only the kernel tests prove the eBPF half. They need Linux, a built object and
privileges, so they are ignored by default. They send their traffic over
loopback: no network, no cloud account.

```sh
cargo xtask build-ebpf
sudo env "PATH=$PATH" EGRESSCOST_BPF_OBJECT=data/compiled/egresscost.bpf.o \
  cargo test -p egresscost-collect --test kernel -- --ignored --test-threads=1
```

| Script | Does |
|---|---|
| `scripts/install-bpf-linker.sh` | installs bpf-linker against the LLVM that rustc uses |
| `scripts/test-ebpf.sh` | builds the object if needed, runs preflight, then the kernel tests |
| `scripts/demo-workload.sh` | generates some egress to look at |
| `scripts/bench-overhead.sh` | measures what the kernel programs cost |

`cargo bench -p egresscost --bench pipeline` runs the userspace benchmark;
results, and what is not measured yet, are in
[`docs/benchmarking.md`](docs/benchmarking.md).

### CI

| Workflow | Checks |
|---|---|
| `ci` | format, clippy `pedantic` as errors, tests on Linux and macOS, three Linux cross-builds, BPF type-check, MSRV, licences and advisories, coverage, docs, spelling, rate-table age |
| `kernel` | builds the object, loads it into the runner's kernel, and checks byte counts and attribution against real traffic; on `main`, again under 5.15, 6.1, 6.6, 6.12 and 6.18 (LTS) and 7.3 (newest) |
| `data` | weekly: fetches the IP-range files and fails if a provider changed their format; opens an issue when the rate table is over 90 days old |
| `release` | on a `v*` tag: static musl binaries for x86-64 and aarch64, with checksums |

## Out of scope

- **Ingress:** almost always free.
- **Volume tiers and free tiers:** one host cannot see the fleet total.
- **Prometheus, OTLP, alerts, fleet views:** this is a diagnostic you point at
  one host.
- **cgroup v1:** the tool refuses to run rather than fall back to a rougher count
  that would look the same on screen.
- **Price scraping:** pricing pages change, and the price APIs want credentials.
  CI fails on a stale table and a person updates it.

## Further reading

| Document | Covers |
|---|---|
| [`docs/capture-model.md`](docs/capture-model.md) | what is counted, what is not, the error bars |
| [`docs/benchmarking.md`](docs/benchmarking.md) | measured costs, and what is not measured |
| [`AGENTS.md`](AGENTS.md) | invariants, code map, how to work on the code |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | setup, checks, commits, releasing |
| [`SECURITY.md`](SECURITY.md) | reporting a vulnerability, what the tool is trusted with |
| [`CHANGELOG.md`](CHANGELOG.md) | what changed |

## License

MIT, see [LICENSE-MIT](LICENSE-MIT).
