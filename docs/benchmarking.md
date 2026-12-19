# Benchmarking

Two halves, measured separately, because they cost in different currencies: the
kernel programs cost per *packet*, and userspace costs per *snapshot*.

## Userspace

```sh
cargo bench -p egresscost --bench pipeline
```

A plain binary rather than a criterion harness: the figures that matter here
are milliseconds per snapshot on realistic data, not nanosecond deltas, and it
keeps a heavyweight dev-dependency out of the tree. It reports the **best of
seven batches**: on a laptop a mean measures whatever else the machine was
doing, and the first version of this page reported the smallest prefix table as
slower than the largest because of exactly that.

### Measured

Apple M-series laptop, `--release`, 2026-08-28. Treat these as shape, not as
your numbers.

| What | Cost | Per unit |
|---|---|---|
| netmap lookup, 1 000 prefixes | 22.8 µs / 1 000 | ~23 ns |
| netmap lookup, 10 000 prefixes | 21.8 µs / 1 000 | ~22 ns |
| netmap lookup, 70 000 prefixes | 25.9 µs / 1 000 | ~26 ns |
| resolve + classify + price | 83.5 µs / 1 000 | ~83 ns |
| aggregator ingest | 229 µs / 10 000 | ~23 ns |
| snapshot, 100 flows / 10 processes | 86 µs | |
| snapshot, 1 000 flows / 50 processes | 868 µs | |
| snapshot, 10 000 flows / 200 processes | 8.99 ms | |
| snapshot, 32 000 flows / 500 processes | **29.8 ms** | |

### What these say

**Lookup is flat in table size**, which is the point of bucketing prefixes by
length: going from 1 000 to 70 000 prefixes costs about 3 ns per lookup, not 70×.

**The snapshot is the ceiling, and it is superlinear.** At the flow map's
capacity of 32 768 flows a snapshot costs ~30 ms. The interactive view takes
one per poll, or when the grouping changes, never per frame: with the default
500 ms interval that is **6 % of one core spent rebuilding the tree**, before
any drawing. Acceptable, not comfortable.

If that becomes a problem, the next step is to rebuild only the branches that
changed. The aggregation already keeps accumulation apart from snapshotting, so
that is a contained change. Nothing needs it yet.

## Kernel

```sh
sudo ./scripts/bench-overhead.sh 20
```

Pushes a fixed amount of traffic over loopback with the programs detached, then
attached, and compares wall time and CPU. Needs Linux, a compiled object, and an
otherwise idle host: on a shared CI runner the noise exceeds the effect.

**This has not been run.** The per-packet path is one hash lookup plus one
per-CPU update, with no allocation and no per-packet userspace wakeup, so the
cost should be small. "Should be" is not a measurement, though, and until somebody
runs this on a real kernel the README makes no claim about it.

## What is not measured

Named so nobody mistakes silence for a good result:

- **Kernel-side overhead.** See above.
- **Behaviour at the map ceiling.** The kernel test
  `a_full_flow_map_counts_what_it_leaves_out` fills the map and checks what it
  reports. What running full costs under sustained load is not measured.
- **Long runs.** Nothing has run for more than a minute. Memory over hours is
  unobserved: the aggregator keeps every flow since the start or the last
  reset, up to 250,000, and counts what new flows carry past that in a
  warning. `Identities` forgets a process once it has exited.
- **High packet rates.** Everything above is at laptop loopback rates.
