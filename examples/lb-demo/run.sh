#!/usr/bin/env bash
# End-to-end load-balancer demo (docs how-to: "Load balancing with Teraplane").
#
# Topology (all on one host, root netns owns the veths teraplane binds via afpacket):
#
#   client-ns 10.1.0.10 ─┐
#                        │ veth
#          teraplane  lbfe 10.1.0.1/24   [DNAT for VIP 198.51.100.100:80]
#          teraplane  lbbe 10.2.0.1/24 ── veth ── bridge lbbr
#                                        ├── origin-1  10.2.0.11  (nginx)
#                                        ├── origin-2  10.2.0.12  (nginx)
#                                        ├── origin-3  10.2.0.13  (nginx)
#                                        ├── origin-4  10.2.0.14  (nginx)
#                                        └── origin-5  10.2.0.15  (nginx, added live)
#
# Each nginx serves its own name ("origin-N"). The balancer runs in DNAT mode so
# the nginx instances are completely unmodified. Backends are pushed over the
# management API (memory-only, no datapath restart) so adding/removing one keeps
# the per-worker flow cache intact -- which is exactly what we measure.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BINDIR=${BINDIR:-/tmp/lbdemo-bin}
RUNDIR=$(mktemp -d /tmp/lbdemo.XXXXXX)
SOCK="$RUNDIR/api.sock"
CONF="$RUNDIR/teraplane.conf"
VIP=198.51.100.100
NBACKENDS=5     # containers to start (LB uses a subset at a time)
REQS=${REQS:-200}
TERAPLANE_PID=""

say() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

cleanup() {
    set +e
    [ -n "$TERAPLANE_PID" ] && kill "$TERAPLANE_PID" 2>/dev/null
    for i in $(seq 1 "$NBACKENDS"); do docker rm -f "lbdemo-ng$i" >/dev/null 2>&1; done
    ip netns del lbcli 2>/dev/null
    ip link del lbfe 2>/dev/null
    ip link del lbbe 2>/dev/null
    for i in $(seq 1 "$NBACKENDS"); do ip link del "ng$i-br" 2>/dev/null; done
    ip link del lbbr 2>/dev/null
    rm -rf "$RUNDIR"
}
trap cleanup EXIT

[ "$(id -u)" = 0 ] || { echo "needs root"; exit 1; }
command -v docker >/dev/null || { echo "needs docker"; exit 1; }

say "Building teraplane + lbtester"
mkdir -p "$BINDIR"
( cd "$ROOT" && go build -o "$BINDIR/teraplane" ./cmd/teraplane && go build -o "$BINDIR/lbtester" ./examples/lb-demo/lbtester )

# ---------------------------------------------------------------- topology ----
say "Wiring the topology"
cleanup 2>/dev/null || true   # clear any leftovers from a prior run
mkdir -p "$RUNDIR"           # cleanup wiped it; recreate for this run's config + json
trap cleanup EXIT

# backend L2 segment
ip link add lbbr type bridge
ip link set lbbr type bridge stp_state 0 forward_delay 0
ip link set lbbr up

# teraplane backend port (afpacket on lbfe/lbbe; the kernel holds no IP on them)
ip link add lbbe type veth peer name be-br
ip link set be-br master lbbr up
ip link set lbbe up
ethtool -K lbbe tx off rx off >/dev/null 2>&1 || true
ethtool -K be-br tx off rx off >/dev/null 2>&1 || true

# teraplane frontend port + client namespace
ip netns add lbcli
ip link add lbfe type veth peer name cli-h netns lbcli
ip link set lbfe up
ip -n lbcli link set cli-h up
ip -n lbcli addr add 10.1.0.10/24 dev cli-h
ip -n lbcli route add "$VIP/32" via 10.1.0.1
ethtool -K lbfe tx off rx off >/dev/null 2>&1 || true
ip netns exec lbcli ethtool -K cli-h tx off rx off >/dev/null 2>&1 || true
ip netns exec lbcli sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec lbcli sysctl -qw net.ipv4.tcp_tw_reuse=1

# nginx backends, each serving its own name
docker pull -q nginx:alpine >/dev/null
for i in $(seq 1 "$NBACKENDS"); do
    name="lbdemo-ng$i"
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" --network none nginx:alpine >/dev/null
    docker exec "$name" sh -c "echo origin-$i > /usr/share/nginx/html/index.html"
    pid=$(docker inspect -f '{{.State.Pid}}' "$name")
    ip link add "ng$i-br" type veth peer name "ng$i-c"
    ip link set "ng$i-br" master lbbr up
    ethtool -K "ng$i-br" tx off rx off >/dev/null 2>&1 || true
    ip link set "ng$i-c" netns "$pid"
    nsenter -t "$pid" -n ip link set "ng$i-c" name eth1
    nsenter -t "$pid" -n ip addr add "10.2.0.$((10 + i))/24" dev eth1
    nsenter -t "$pid" -n ip link set eth1 up
    nsenter -t "$pid" -n ip route add default via 10.2.0.1
    nsenter -t "$pid" -n ethtool -K eth1 tx off rx off >/dev/null 2>&1 || true
    nsenter -t "$pid" -n sysctl -qw net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
done

# ------------------------------------------------------------------ teraplane ----
say "Starting teraplane (VIP $VIP:80, DNAT)"
cat > "$CONF" <<EOF
interfaces {
    lbfe { driver afpacket; address 10.1.0.1/24; }
    lbbe { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } }
loadbalancer {
    vip web { address $VIP; protocol tcp; port 80; mode dnat; }
}
EOF
"$BINDIR/teraplane" -config "$CONF" -socket "$SOCK" -state-dir "" -log-level warn &
TERAPLANE_PID=$!
for _ in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done

api() { curl -s --unix-socket "$SOCK" "$@"; }
sync_backends() { # octets... -> declarative live set for VIP "web"
    local items=""
    for o in "$@"; do items="$items{\"address\":\"10.2.0.$o\",\"weight\":1},"; done
    api -X POST -H 'content-type: application/json' \
        -d "{\"backends\":[${items%,}]}" \
        "http://x/v1/lb/agents/demo/vips/web/backends:sync" >/dev/null
}
tester() { ip netns exec lbcli "$BINDIR/lbtester" -vip "$VIP" -n "$REQS" "$@"; }
warm() { for _ in $(seq 1 15); do ip netns exec lbcli curl -s -m1 -o /dev/null "http://$VIP/" || true; done; }
compare() { # A.json B.json
    python3 - "$RUNDIR/$1" "$RUNDIR/$2" <<'PY'
import json, sys
from collections import Counter
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
keys = set(a) & set(b)
moved = [k for k in keys if a[k] != b[k]]
pct = 100 * len(moved) / max(1, len(keys))
print(f"  flows compared: {len(keys)}   moved: {len(moved)}  ({pct:.1f}%)")
for (x, y), n in sorted(Counter((a[k], b[k]) for k in moved).items()):
    print(f"    {x} -> {y}: {n}")
PY
}

# register a backend-programming agent (no lease; a real deployment heartbeats)
api -X PUT -H 'content-type: application/json' -d '{"ttlSeconds":0}' \
    "http://x/v1/lb/agents/demo" >/dev/null

# --------------------------------------------------------------- scenarios ----
say "A. Four backends {1,2,3,4} -- distribution over 200 client flows"
sync_backends 11 12 13 14
sleep 1
warm   # prime teraplane's ARP to the backend set before measuring
tester -base 20000 -label "A: 4 backends" -out "$RUNDIR/A.json"

say "B. Add origin-5 live -- do EXISTING client flows move? (flow cache)"
sync_backends 11 12 13 14 15
sleep 0.5
warm
tester -base 20000 -label "B: same 200 flows, now 5 backends" -out "$RUNDIR/B.json"
echo "  rehash A -> B (adding a backend should move ~nothing):"
compare A.json B.json

say "C. New client flows now spread across all five backends"
tester -base 30000 -label "C: 200 fresh flows over 5 backends" -out "$RUNDIR/C.json"

say "D. Remove origin-2 live -- only its flows should migrate"
sync_backends 11 13 14 15
sleep 0.5
tester -base 20000 -label "D: original 200 flows, origin-2 gone" -out "$RUNDIR/D.json"
echo "  rehash A -> D (only origin-2's ~1/4 should move, the rest stay put):"
compare A.json D.json

say "Done"
