#!/usr/bin/env bash
# Sets the workspace version, which every crate inherits.
#
#   ./scripts/set-version.sh 0.2.0
#
# Does not commit: releases are published automatically once a pull request
# bumping the version and CHANGELOG.md is merged into main.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="${1:-}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "usage: $0 <semver>   e.g. $0 0.2.0" >&2
    exit 1
fi

current=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
echo "$current -> $version"

# Update [workspace.package] and internal workspace dependencies.
perl -0pi -e "s/^version = \"[^\"]+\"/version = \"$version\"/m" Cargo.toml
perl -pi -e "s/^egresscost-[a-z]+ = \{ path = \"[^\"]+\", version = \K\"[^\"]+\"/\"$version\"/" Cargo.toml

# The eBPF crate is its own workspace and cannot inherit.
perl -0pi -e "s/^version = \"[^\"]+\"/version = \"$version\"/m" crates/egresscost-ebpf/Cargo.toml

cargo metadata --format-version 1 >/dev/null
cargo metadata --manifest-path crates/egresscost-ebpf/Cargo.toml --format-version 1 >/dev/null

echo
echo "Updated. Now:"
echo "  1. move the CHANGELOG's [Unreleased] section under [$version] - YYYY-MM-DD"
echo "  2. commit on a branch and open a pull request"
echo "  3. merging to main publishes v$version automatically"
