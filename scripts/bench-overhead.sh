#!/usr/bin/env bash
# Measures what the kernel programs cost, which the userspace benchmark cannot.
#
# Method: push a fixed amount of traffic over loopback with the programs
# detached, then again with them attached, and compare wall time and CPU. Run it
# on an otherwise idle host; on a shared runner the noise exceeds the effect.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "this measures kernel programs, so it needs Linux" >&2
    exit 1
fi

seconds="${1:-20}"
object="${EGRESSCOST_BPF_OBJECT:-data/compiled/egresscost.bpf.o}"
[[ -f "$object" ]] || { echo "no object at $object; run: cargo xtask build-ebpf" >&2; exit 1; }

pump() {
    python3 -c '
import socket, threading, time, sys
server = socket.socket(); server.bind(("127.0.0.1", 0)); server.listen(1)
port = server.getsockname()[1]
total = 0
def drain():
    conn, _ = server.accept()
    while conn.recv(1 << 16):
        pass
threading.Thread(target=drain, daemon=True).start()
client = socket.create_connection(("127.0.0.1", port))
block = b"x" * (1 << 16)
deadline = time.time() + float(sys.argv[1])
while time.time() < deadline:
    client.sendall(block); total += len(block)
print(f"{total / (1 << 30):.2f} GiB")
' "$1"
}

echo "baseline, programs detached (${seconds}s):"
/usr/bin/time -f "  %e s wall, %P cpu" bash -c "$(declare -f pump); pump $seconds"

echo
echo "attached (${seconds}s):"
cargo build --quiet --release -p egresscost
EGRESSCOST_BPF_OBJECT="$(realpath "$object")" \
    sudo -E ./target/release/egresscost record -o /tmp/bench-capture.jsonl --duration "${seconds}s" &
collector=$!
sleep 1
/usr/bin/time -f "  %e s wall, %P cpu" bash -c "$(declare -f pump); pump $seconds"
wait $collector || true

echo
echo "capture written to /tmp/bench-capture.jsonl"
echo "Compare the two figures. The difference is what attribution costs."
