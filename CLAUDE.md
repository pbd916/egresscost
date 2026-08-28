# CLAUDE.md

The guidance for working on this repository lives in one place, so the two files
cannot drift apart:

@AGENTS.md

Start with its **Code map** section: it gives the path a byte takes through the
system, then a file-by-file index, then a table mapping common questions
("why is this figure wrong?", "why is this row labelled that?") to the function
to read first. That is a faster way in than grepping.

## Claude Code specifics

Nothing in `AGENTS.md` is Claude-specific, but two things about this repository
interact badly with the usual defaults:

**`cargo test --workspace` is not the whole suite.** `crates/egresscost-ebpf` is
its own cargo workspace, and the kernel tests in
`crates/egresscost-collect/tests/kernel.rs` are `#[ignore]`d. A green
`--workspace` run says nothing about the eBPF half. `AGENTS.md` has the commands
for both.

**On macOS, live collection cannot work at all**, so do not read
`egresscost report` failing here as a bug. Use `egresscost replay` against a
capture; that path is fully functional off Linux and is how the interface and the
cost model are meant to be developed. `cargo check --target
x86_64-unknown-linux-gnu` type-checks the Linux-only code without a linker.
