# egresscost — Design

**Date:** 2026-08-27
**Status:** Approved (sections 1–2 explicitly; sections 3–4 decided by the implementer and recorded here for review)

## 1. Purpose

`egresscost` is `ncdu` for a cloud bill. It attributes **network egress cost to
individual processes** in real time, on Linux, using eBPF.

The gap it fills: tools exist that show bytes per process (`nethogs`), and tools
exist that show cloud spend (Cost Explorer, Kubecost). No tool joins the two —
"which process on this host is generating egress charges, to where, and at what
dollar rate". Cost data arrives 24h late and is aggregated per-account; this
shows it live and per-PID.

### Success criteria

1. Point it at a busy host, see within one second which process is burning money.
2. Byte counts match the NIC counters to within a stated, documented tolerance.
3. Dollar figures are defensible — every rate traceable to a vendored, diffable
   price table entry.
4. Runs on a stock managed-Kubernetes node image with three capabilities, not root.
5. When it cannot know something, it says so instead of guessing.

## 2. Scope

**In:**
- Linux hosts, containers, and Kubernetes nodes — one binary, enrichment layered.
- AWS, GCP, Azure destination resolution and egress pricing.
- Path classification: intra-AZ, cross-AZ, cross-region, internet, inter-cloud.
- NAT Gateway per-GB processing charges.
- Interactive TUI (flagship), plus one-shot report and record/replay.

**Out (deliberately deferred):**
- Ingress cost (almost always free; not the problem).
- Volume tiering and free-tier accounting — a per-host agent cannot know
  fleet-wide monthly totals, so tiers would require a fiction.
- Prometheus/OTLP export, alerting, fleet aggregation.
- Degraded "approximate" collection mode on cgroup v1 hosts.

## 3. Architecture

Organizing rule: **everything that can be pure, is pure.** Only two crates touch
the kernel, and they sit behind a trait. This keeps the money math testable
without root and makes the whole TUI developable on macOS.

```
crates/
├── egresscost-abi/      no_std, repr(C) POD types shared kernel<->user
├── egresscost-ebpf/     no_std kernel programs (aya-ebpf), built by bpf-linker
├── egresscost-collect/  [Linux] Collector trait + aya loader + enrichment
├── egresscost-netmap/   pure: IP -> {provider, region, service}
├── egresscost-pricing/  pure: path classification + rate lookup + cost math
├── egresscost-core/     pure: domain types, aggregation tree, snapshot model
└── egresscost/          bin: clap CLI, ratatui TUI, report/JSON writers
```

### The seam

```rust
pub trait Collector {
    fn poll(&mut self) -> Result<Vec<FlowDelta>>;   // drained since last call
}
```

Three implementors: `EbpfCollector` (Linux, real), `ReplayCollector` (any OS,
reads a recorded capture), `MockCollector` (tests, scripted flows).

Record/replay is first-class, not a debug affordance:
`egresscost record -o cap.jsonl` on Linux, `egresscost replay cap.jsonl`
anywhere. It makes the TUI developable from macOS, makes every golden test
deterministic, and turns a user bug report into a file.

### Data flow

```
kernel: cgroup_skb/egress ─┐
                           ├─► per-CPU map ─poll 500ms─► Collector ─► FlowDelta
kernel: fentry/tcp_sendmsg ┘   (bytes)                                   │
                                                                         ▼
                                                    netmap: dst IP → region/service
                                                                         ▼
                                                    pricing: path class → $/GB → $/hr
                                                                         ▼
                                                    core: aggregation tree (Snapshot)
                                                                         ▼
                                                              tui | json | report
```

The aggregation tree is the ncdu part: an immutable snapshot the TUI renders and
re-pivots by process / destination / region / service without re-reading kernel
state.

## 4. eBPF datapath

Chosen approach: **hybrid** — exact wire bytes from the skb path, process
ownership from the process-context path, joined by socket cookie.

Rejected alternatives:
- *Socket kprobes only*: counts payload handed to the socket, missing IP/TCP
  headers, retransmits, and `sendfile()`. Under-reports precisely on
  file-serving workloads, the egress-heavy case.
- *`cgroup_skb` only*: exact bytes, but runs partly in softirq where
  `bpf_get_current_pid_tgid()` is meaningless. Attributes to cgroups, not
  processes — losing the novel capability.

### Programs

| Program | Context | Job |
|---|---|---|
| `cgroup_skb/egress` @ cgroup v2 root | softirq or process | count wire bytes, join to owner in-kernel |
| `fentry/tcp_sendmsg`, `fentry/udp_sendmsg` | always process | record cookie → owner, refresh on every send |
| `fexit/inet_csk_accept` | process | seed ownership for accepted sockets |
| `fentry/tcp_sendpage` | process | seed ownership for `sendfile()` |

**The join happens in the kernel, not userspace.** `cgroup_skb` looks up the
owner by socket cookie and keys the byte counter by process, not by socket. Ten
thousand sockets to S3 collapse into one map entry instead of ten thousand.

### Maps

```
SOCK_OWNER  LRU_HASH     cookie → {tgid, start_time_ns, cgroup_id}
PROC_INFO   LRU_HASH     (tgid, start_time) → {comm[16], ppid}
FLOW_BYTES  PERCPU_HASH  {tgid, start_time, cgroup_id, daddr[16], dport, proto} → {bytes, packets}
STATS       PERCPU_ARRAY drops, evictions, unattributed_bytes
```

`start_time_ns` is the PID-reuse guard: a recycled PID cannot inherit a dead
process's cost.

No ring buffer. Everything is polled, so there are no lost events and no
per-packet userspace wakeups.

### Core invariant

**Bytes are never lost, only sometimes unattributed.** An owner-lookup miss
still counts the packet, into a `tgid=0` bucket surfaced as an explicit
"unattributed" row. Totals stay correct; `STATS` makes the miss rate observable.

### Draining

Userspace polls every 500ms with `BPF_MAP_LOOKUP_AND_DELETE_BATCH`.
Delete-on-read yields deltas for free and bounds map growth without a GC pass.

### Portability

- **Kernel floor: 5.10.** Covers Amazon Linux 2023, Ubuntu 20.04-HWE+, RHEL 9,
  and current managed-Kubernetes node images. RHEL/CentOS 8 (4.18) is excluded.
- `bpf_get_socket_cookie(struct sock *)` reaches tracing programs only on ~5.12+.
  On 5.10–5.11 we fall back to reading `sk->sk_cookie` via CO-RE, seeded by the
  skb side. A startup capability probe selects the path and **reports which one
  it took** — no silent degradation.
- Preflight fails fast with actionable errors: BTF at `/sys/kernel/btf/vmlinux`,
  cgroup v2 mounted, helpers available, capabilities held.
- Required capabilities: `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN`. Not root.
- If `cgroup_skb` cannot attach (cgroup v1), v1 **refuses with a diagnostic**
  rather than silently switching to approximate counting.

### Byte semantics

We count **IP-layer bytes** — headers and retransmits included, Ethernet framing
excluded. This is the closest available proxy to billed bytes. The delta is
documented in the README rather than hand-waved.

## 5. Resolution and pricing

### netmap

Vendored upstream data, compiled at build time into a compact embedded table,
loaded into an LPM trie at startup:

- AWS `ip-ranges.json` — prefix, region, service, network border group
- GCP `cloud.json` — prefix, scope
- Azure `ServiceTags_Public` — prefix, region, systemService

Resolution yields `Destination { provider, region, service }`.

**AZ is not derivable from any published IP-range file.** This is the honesty
constraint that shapes the cost model below.

### Local identity

Detected via IMDS (AWS IMDSv2 token flow, GCP metadata server, Azure IMDS) with a
200ms timeout, cached, and overridable by `--provider` / `--region` / `--az`.
Egress price depends on the *source* region, so this must be right; when
detection fails the tool says so rather than defaulting to `us-east-1`.

### Path classification

`PathClass ∈ { Loopback, IntraAz, CrossAz, CrossRegion, Internet, InterCloud,
PrivateUnknown }`

Because AZ cannot be inferred from a private destination IP, traffic to RFC1918
addresses classifies as `PrivateUnknown` and is displayed as **`private
(unpriced)`** by default. Supplying `--az-map <file>` (subnet → AZ) promotes
those flows to `IntraAz` (free) or `CrossAz` (charged). Inventing cross-AZ
charges without that evidence would be worse than showing zero.

### NAT Gateway

`--nat auto|on|off`, default `auto`: if the egress interface has no public IPv4
and the destination is public, egress is assumed to traverse a NAT Gateway and
per-GB processing is added as a **separate, labelled cost component** so the TUI
can break down egress vs NAT.

### Money

`i128` nano-USD throughout. No floating point in any cost path. Rates live in
diffable TOML keyed by provider + source region + path class.

## 6. TUI

ratatui + crossterm.

- **Header:** host identity (provider/region/az), capture duration, total bytes,
  total $/hr, projected $/month, collector mode, accuracy banner.
- **Body:** ncdu-style drill-down tree, re-pivotable between Process →
  Destination → Region → Service.
- **Columns:** bytes, %, rate, $/hr, projected $/mo, path class, destination.
- **Keys:** `↑↓` navigate, `→`/`Enter` drill in, `←` out, `s` sort, `p` pivot,
  `/` filter, `f` freeze, `r` reset, `e` export snapshot, `?` help, `q` quit.
- Rates are EWMA-smoothed; refresh interval configurable.
- Degrades correctly: small terminals, `NO_COLOR`, and non-tty stdout
  (auto-falls back to report mode).

## 7. Testing

| Layer | Method | Runs on |
|---|---|---|
| Pure logic | unit + `proptest` (LPM correctness, money arithmetic, aggregation) | macOS + Linux |
| Golden output | replay capture → `insta` JSON snapshot | macOS + Linux |
| TUI | ratatui `TestBackend` → `insta` buffer snapshot | macOS + Linux |
| eBPF integration | netns + traffic generator, assert byte counts and per-process attribution | Linux, Docker + CI |
| Kernel portability | `vmtest` matrix, 5.10 + 6.x | CI |

The two-kernel matrix exists specifically to exercise the 5.10/5.12 cookie
fallback, otherwise the riskiest untested path in the design.

## 8. CI/CD

**Every PR:** `fmt`, `clippy -D warnings`, tests on macOS + Linux, `cargo-deny`
(licenses + advisories), `cargo-audit`, `llvm-cov` coverage, MSRV check, doc
build, typo check.

**eBPF job:** nightly toolchain + `bpf-linker`, builds the kernel crate and runs
integration tests.

**Scheduled:** refresh vendored IP ranges and price tables from upstream, open a
PR on diff. Price changes become reviewable commits, not silent drift.

**On tag:** static musl binaries for `x86_64` and `aarch64`, checksums,
generated changelog, GitHub Release.

## 9. Open questions

None blocking. Revisit if they arise:
- Destination-IP cardinality on CDN-like workloads (mitigated by LRU bounds and
  a visible eviction counter; an in-kernel LPM trie could collapse it further if
  measurements justify it).
- Whether a degraded cgroup-v1 mode is worth adding once real deployments ask.
