#!/usr/bin/env bash
# Generates egress worth looking at, so a demo or a manual check has something
# on screen.
#
# Deliberately modest and deliberately obvious: a few named processes pulling
# from public endpoints, so the tree has more than one row and the destinations
# resolve to real cloud ranges.

set -euo pipefail

duration="${1:-30}"
echo "generating egress for ${duration}s; run 'egresscost' in another terminal"

pids=()
cleanup() {
    for pid in "${pids[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# An AWS endpoint, so the destination resolves to a real range rather than to
# plain internet.
(
    end=$((SECONDS + duration))
    while [[ $SECONDS -lt $end ]]; do
        curl -s -o /dev/null https://ip-ranges.amazonaws.com/ip-ranges.json || true
        sleep 1
    done
) &
pids+=($!)

# A GCP endpoint, so more than one provider appears.
(
    end=$((SECONDS + duration))
    while [[ $SECONDS -lt $end ]]; do
        curl -s -o /dev/null https://www.gstatic.com/ipranges/cloud.json || true
        sleep 2
    done
) &
pids+=($!)

# Loopback traffic, which is counted but classified local and never charged --
# useful for showing that the tool does not invent a cost for it.
(
    end=$((SECONDS + duration))
    python3 -c '
import socket, threading, time, sys
server = socket.socket(); server.bind(("127.0.0.1", 0)); server.listen(1)
port = server.getsockname()[1]
def drain():
    conn, _ = server.accept()
    while conn.recv(1 << 16):
        pass
threading.Thread(target=drain, daemon=True).start()
client = socket.create_connection(("127.0.0.1", port))
block = b"x" * (1 << 16)
deadline = time.time() + float(sys.argv[1])
while time.time() < deadline:
    client.sendall(block)
' "$duration" || true
) &
pids+=($!)

wait
echo "done"
