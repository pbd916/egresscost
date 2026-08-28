# What egresscost measures

The README says this briefly. This says it precisely, because a cost tool that
is vague about what it counted is a cost tool nobody should believe.

## The number on screen

For every flow, the figure is:

```
cost = egress_rate(source_region, path_class) x bytes
     + nat_rate(source_region) x bytes        (public destinations only)
```

with `bytes` being **IP-layer bytes counted at the cgroup v2 egress hook**.

## What is inside `bytes`

| Included | Excluded |
|---|---|
| IP header | Ethernet framing |
| TCP or UDP header | Anything the kernel drops before `ip_output` |
| Payload | Ingress, in either direction |
| **Retransmissions** | Non-TCP, non-UDP protocols (counted separately as `unsupported_proto`) |
| `sendfile()` and splice traffic | |

Retransmissions are included deliberately: the provider bills for them, so a
tool that excluded them would under-report exactly on the lossy links where the
bill is worst.

Ethernet framing is excluded because the hook sits above it. For a 1500-byte
MTU that is 14 bytes in ~1514, about 0.9 %, and providers do not bill for it
either.

## Where the count comes from

`cgroup_skb/egress`, attached at the cgroup v2 root, sees every packet leaving
every process on the host. That is the only place the byte count is exact.

It is *not* taken from what a process handed to a socket. A `sendmsg`-based
count misses headers, misses retransmissions, and misses `sendfile()` entirely
— and `sendfile()` is what a file-serving workload, the egress-heavy case, uses.

## Where the attribution comes from

The skb hook runs partly in softirq, where there is no meaningful current
process. So a second set of programs runs in process context on `tcp_sendmsg`
and its siblings, recording which process owns a socket cookie. The skb hook
looks the owner up and keys the byte counter by process.

**A lookup miss still counts the packet**, into a `tgid == 0` bucket that
appears as an explicit `(unattributed)` row. Totals stay correct even when
attribution does not. Two independent sources report that gap — the tgid-0 rows
themselves, and a kernel counter — and the larger wins, because an LRU eviction
of those rows is exactly the case where they disagree.

## The error bars, stated

| Source | Direction | Size |
|---|---|---|
| Ethernet framing excluded | under-reports | ~0.9 % at 1500 MTU, and not billed anyway |
| Packets before a socket's first `sendmsg` | unattributed, not lost | a handful per connection |
| PID recycled within one poll interval | misattributed | at most one interval of that PID's bytes |
| Volume tiering ignored | **over**-reports | first-tier rate always; your real rate is lower or equal |
| Flow map full | under-reports | zero unless `flow_map_full` is non-zero, which raises a warning |

Every one of these except the last is bounded and known. The last one announces
itself.

## What is deliberately not priced

**Private destinations.** No provider publishes availability zone in its
IP-range file, so a packet to `10.0.2.17` cannot be told apart from a
same-zone packet by looking at it. Those rows read `private (unpriced)` until an
`--az-map` supplies the evidence.

This is the largest gap in the tool, and it is a choice. Cross-AZ traffic is
frequently the biggest surprise on a bill, so the temptation to guess is real.
A guessed charge would be indistinguishable on screen from a measured one, and
that is the property worth protecting.

## Confidence

Every figure carries one of three states, and they never render alike:

- **priced** — a rate was found, or the path is free by construction
- **no rate** — the path is billable but the table has no rate for it
- **not priceable** — we lack the evidence to attach a price

Confidence propagates up the tree as a **floor**, not an average: one
unpriceable flow makes its whole branch unpriceable. A total that reads as exact
while quietly missing something is worse than one that admits the gap.
