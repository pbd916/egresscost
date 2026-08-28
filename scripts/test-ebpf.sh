#!/usr/bin/env bash
# Runs the kernel tests: the only ones that prove the eBPF half works.
#
# They need Linux, a compiled object, and privileges, so they are #[ignore]d and
# the invocation is long enough to be worth wrapping. Traffic is generated over
# loopback, so no network and no cloud account are involved.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "these tests need Linux; this is $(uname -s)" >&2
    exit 1
fi

object="${EGRESSCOST_BPF_OBJECT:-data/compiled/egresscost.bpf.o}"

if [[ ! -f "$object" ]]; then
    echo "no compiled object at $object; building it"
    cargo xtask build-ebpf
fi

echo "preflight:"
cargo build --quiet -p egresscost
sudo ./target/debug/egresscost preflight || {
    echo
    echo "preflight failed; the tests below would fail for the same reason." >&2
    exit 1
}

# Compiled unprivileged, run privileged: this keeps the build cache owned by the
# invoking user rather than by root.
echo
echo "building the test binary"
cargo test --quiet -p egresscost-collect --test kernel --no-run

echo
echo "running the kernel tests"
EGRESSCOST_BPF_OBJECT="$(realpath "$object")" \
    sudo -E env "PATH=$PATH" \
    cargo test -p egresscost-collect --test kernel -- \
    --ignored --test-threads=1 --nocapture
