#!/usr/bin/env bash
# Installs bpf-linker, which is the fiddly part of building the kernel programs.
#
# bpf-linker links against LLVM, and it must be the same major version rustc
# was built with. Getting that wrong produces an error deep inside llvm-sys
# that says nothing useful, so this works it out rather than guessing.

set -euo pipefail

if command -v bpf-linker >/dev/null 2>&1; then
    echo "bpf-linker already installed: $(bpf-linker --version 2>/dev/null || echo 'unknown version')"
    exit 0
fi

if [[ "$(uname -s)" != "Linux" ]]; then
    cat >&2 <<'EOF'
bpf-linker is only needed to build the kernel programs, which only run on Linux.

On another operating system you can still type-check them:

  cargo +nightly check --manifest-path crates/egresscost-ebpf/Cargo.toml \
    --target bpfel-unknown-none -Zbuild-std=core

and develop everything else against a recorded capture:

  egresscost replay docs/example-capture.jsonl
EOF
    exit 1
fi

rustc_llvm=$(rustc --version --verbose | awk '/^LLVM version:/ {split($3, v, "."); print v[1]}')
echo "rustc was built against LLVM ${rustc_llvm}"

if ! command -v "llvm-config-${rustc_llvm}" >/dev/null 2>&1 && ! command -v llvm-config >/dev/null 2>&1; then
    cat >&2 <<EOF

No LLVM ${rustc_llvm} development files found.

  Debian/Ubuntu:  sudo apt-get install -y llvm-${rustc_llvm}-dev libclang-${rustc_llvm}-dev
                  (add https://apt.llvm.org if that version is not packaged)
  Fedora/RHEL:    sudo dnf install -y llvm-devel clang-devel
  Arch:           sudo pacman -S llvm clang

Then re-run this script.
EOF
    exit 1
fi

if ! rustup toolchain list | grep -q '^nightly'; then
    echo "installing the nightly toolchain, which the BPF target needs"
    rustup toolchain install nightly --component rust-src --profile minimal
fi

echo "installing bpf-linker"
cargo install bpf-linker --locked

echo
echo "done. Build the programs with:"
echo "  cargo xtask build-ebpf --release"
