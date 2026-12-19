# Security

## Reporting a vulnerability

Please report it privately, not in a public issue: through a
[private security advisory](https://github.com/pbd916/egresscost/security/advisories/new),
or the contact in
[`security.txt`](https://clementbernet.com/.well-known/security.txt). You
should get an answer within a week.

## Supported versions

The latest release. A fix ships in a new release.

## What it is trusted with

egresscost loads eBPF programs into the kernel, with `CAP_BPF`, `CAP_PERFMON`
and `CAP_NET_ADMIN`. It sees the destination, size and owning process of every
outgoing packet on the host, and the name of every process that sends one. It
reads no payload, and sends nothing anywhere: the only network calls are to the
cloud's instance metadata service, to learn the region, the zone, and
whether the instance has a public address.

In scope: a way to make it read or change more than that, to crash or hang the
kernel through its programs, to run code through a crafted capture, rate table
or zone map, or to leak what it sees to another user of the host. Out of scope:
what anyone who holds those capabilities can do anyway.

## What is checked

- `cargo deny` on every pull request and every push to `main`: advisories,
  licences and sources of every dependency.
- Dependabot every week for the crates, and every month for the actions.
- Actions pinned to a commit SHA; tools downloaded in CI checked against their
  sha256.
- CI jobs get a read-only token that no checkout keeps on disk, the test
  kernels are pulled by digest, and the release build restores no cache.
- Release binaries built by CI from the commit their tag points at, each with
  its `.sha256`.
