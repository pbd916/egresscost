# egresscost

[![CI](https://img.shields.io/github/actions/workflow/status/pbd916/egresscost/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/pbd916/egresscost/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.101.0-B7410E?style=flat-square&logo=rust)](rust-toolchain.toml)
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

`nethogs` shows bytes per process and `iftop` per connection, not what they
cost. Cost Explorer and Kubecost show cost a day late, per account, not per
process. Egress is the line of the bill people predict worst: it has no quota,
it is invisible in development, and the surprise comes weeks later.

## What the numbers mean

- **Bytes are wire bytes,** for every IP protocol: headers, retransmits and
  `sendfile()` included, Ethernet framing excluded.
- **No byte is lost without a warning.** A byte no process can be tied to is
  counted in an `(unattributed)` row. If the kernel's flow map fills up, or the
  tool already holds 250,000 flows, a warning says how many bytes the totals
  miss.
- **Prices are list prices, at the first tier,** dated and sourced in
  [`data/pricing/prices.toml`](data/pricing/prices.toml). Tiers depend on a
  fleet-wide total that one host cannot see, so the real cost is never higher.
  For your own rates, copy the file, cite your contract in `source`, and pass
  `--prices`.
- **Private traffic is not priced** without a
  [zone map](#pricing-private-traffic): a private address could be in your
  zone (free) or in another (paid), and no provider publishes which. Those rows
  read `private (unpriced)`.
- **Every figure says how sure it is:** `priced`, `no rate` and
  `not priceable` never show as the same `$0.00`.

Details and error bars: [`docs/capture-model.md`](docs/capture-model.md).

## Requirements

| | |
|---|---|
| Kernel | 5.12 or newer, with BTF (`/sys/kernel/btf/vmlinux`) |
| cgroups | v2 |
| Privileges | `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN`; root is not needed |
| Architectures | x86-64, ARM64 |

Amazon Linux 2 (5.10) and RHEL 8 (4.18) are too old; AL2023, RHEL 9, Ubuntu
22.04, Debian 12 and current managed Kubernetes nodes are fine.
`egresscost preflight` says what a host lacks, and what to do about it.

## Install

Each [release](https://github.com/pbd916/egresscost/releases) has static
binaries for x86-64 and ARM64, with the eBPF programs and the cloud IP ranges
inside:

```sh
gh release download --repo pbd916/egresscost --pattern "*$(uname -m)-unknown-linux-musl.tar.gz*"
sha256sum -c egresscost-*.sha256
tar xzf egresscost-*.tar.gz
sudo groupadd --system egresscost
sudo usermod -aG egresscost "$USER"     # then log in again
sudo install -o root -g egresscost -m 0750 egresscost-*/egresscost /usr/local/bin/
sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep /usr/local/bin/egresscost
egresscost preflight
```

The binary sees every process's traffic, so only root and the `egresscost`
group may run it. `setcap` comes last: changing the file clears the
capabilities. Installed this way, it attaches only at the root of the cgroup v2
hierarchy, and refuses a `--cgroup` below it, or the one a container sees.

Azure's ranges are not inside, because Microsoft moves its file every week. On
Azure, build a table from a clone with `cargo xtask fetch-data --azure <file>`
and pass it with `--ranges data/compiled/ranges.bin`. Building the binary
itself is in [CONTRIBUTING.md](CONTRIBUTING.md#build).

## Usage

```sh
egresscost                              # interactive view
egresscost report --duration 60s        # sample, then print
egresscost report --format json         # or csv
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

A zone map has one subnet per line:

```text
# vpc-0abc, eu-west-3
10.0.1.0/24 = eu-west-3a
10.0.2.0/24 = eu-west-3b
10.0.3.0/24 = eu-west-3c
```

```sh
egresscost --az-map /etc/egresscost/zones.txt
```

Traffic to your own zone is then free, and to another zone charged cross-AZ. A
malformed line is an error that names it: skipping it would leave a subnet
unpriced, which looks like a normal result.

### Without a Linux host

`record` writes a capture, in versioned JSON Lines, that `replay` shows
anywhere, macOS included. The repository ships one; replaying it needs no
kernel, no privileges and no cloud account:

```sh
cargo run -p egresscost -- replay docs/example-capture.jsonl
```

A capture holds every process's destinations, byte counts and command line,
and is written readable by its owner only. An existing file is replaced, not
written over, so whoever has it open does not see the new one; a link is
refused. Read it before sharing it.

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
  binary to one kernel layout. The price is the 5.12 floor, where tracing
  programs got `bpf_get_socket_cookie`.
- **Reading the map deletes what it read,** which gives exact deltas without a
  shadow copy, and a finished flow is not reported again.
- **PID reuse is handled in userspace:** the start time in `/proc/<pid>/stat`
  is read again on every poll. A PID recycled within one poll interval can put
  at most that interval's bytes in the wrong row. Processes too short-lived for
  a poll to read them get a row each, even when they had the same PID.
  The name the kernel keeps for a process is renewed on each send, so a
  reused PID does not show the name of the process that held it before.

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
It is why in-region S3, free on paper, still costs $0.05 per GiB through a NAT
Gateway in `eu-west-3`. An AWS or GCP instance with a public address of its
own, as its metadata service reports, has none. Otherwise, a private source
address on the way out means something translates the traffic. The header
gives the reason for the decision, and `--nat on` or `--nat off` overrides it.

The host cannot see two cases. A gateway endpoint for S3 or DynamoDB takes that
traffic past the NAT Gateway for free, yet those rows still show NAT
processing. On Azure, a NAT Gateway on the subnet overrides a VM's public
address, so that address proves nothing and is not read.

**Money is an integer count of nano-USD,** with no float on any cost path. Cost
is computed from byte totals, so small transfers pile up no rounding error.
Rates are decimal strings in TOML, and a TOML float is refused: `0.09` has no
exact binary form.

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
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | building, layout, checks, CI, releasing |
| [`AGENTS.md`](AGENTS.md) | invariants, code map, how to work on the code |
| [`SECURITY.md`](SECURITY.md) | reporting a vulnerability, what the tool is trusted with |
| [`CHANGELOG.md`](CHANGELOG.md) | what changed |

## License

MIT, see [LICENSE-MIT](LICENSE-MIT).
