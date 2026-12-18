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

## Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org/):
  `type(scope): subject`, lower case, imperative, as `git log` shows.
- One concern per commit: code, its tests, then the documentation.
- A pull request says what changes, why, and how it was checked. It adds a line
  under "Unreleased" in [CHANGELOG.md](CHANGELOG.md) when a user would notice.
- Pull requests are merged with rebase, so each commit lands as it is.

## Releasing

1. Set the version in the workspace `Cargo.toml`, move "Unreleased" in
   `CHANGELOG.md` under it, dated, and commit.
2. Tag that commit and push the tag: `git tag v0.1.0 && git push origin v0.1.0`.

The [release workflow](.github/workflows/release.yml) builds static musl
binaries for x86-64 and aarch64, with the eBPF object and the IP ranges inside,
each with its `.sha256`, and publishes the release.
