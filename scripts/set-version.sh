#!/usr/bin/env bash
# Sets the workspace version, which every crate inherits.
#
#   ./scripts/set-version.sh 0.2.0
#
# Does not tag and does not commit: releases are cut by pushing a tag, and
# doing both from one script makes it too easy to tag the wrong tree.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="${1:-}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "usage: $0 <semver>   e.g. $0 0.2.0" >&2
    exit 1
fi

current=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
echo "$current -> $version"

# Only the [workspace.package] entry; every crate inherits from it.
perl -0pi -e "s/^version = \"[^\"]+\"/version = \"$version\"/m" Cargo.toml

# The eBPF crate is its own workspace and cannot inherit.
perl -0pi -e "s/^version = \"[^\"]+\"/version = \"$version\"/m" crates/egresscost-ebpf/Cargo.toml

cargo metadata --format-version 1 >/dev/null   # refreshes Cargo.lock

echo
echo "Updated. Now:"
echo "  1. move the CHANGELOG's [Unreleased] section under [$version]"
echo "  2. commit"
echo "  3. git tag -a v$version -m 'v$version' && git push --tags"
