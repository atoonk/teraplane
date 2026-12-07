#!/usr/bin/env bash
# Tailscale subnet router, end to end (P1 of docs/DESIGN-TAILSCALE.md).
#
# Proves the flagship claim: a remote tailnet peer reaches an on-prem LAN host
# THROUGH the Teraplane dataplane, with WireGuard terminated in userspace and no
# kernel TUN anywhere.
#
#   tailnet peer (another machine)
#      | WireGuard / DERP
#      v
#   teraplane  ts0 (driver tailscale, 100.x learned)   <- decrypt, ip4-input
#      |       nat44 masquerade: 100.64/10 -> the LAN address
#      v
#   tslan (afpacket, 10.77.0.1/24)  ->  LAN host 10.77.0.10:8080
#
# Requirements:
#   - a tailnet auth key in a file (never inline: the daemon rewrites its config)
#   - the advertised subnet APPROVED in the tailnet admin (or an auto-approver);
#     the CLI/API cannot approve its own routes
#   - a second machine on the same tailnet with --accept-routes, to test from
#
# Usage:
#   sudo TS_AUTHKEY_FILE=/path/to/authkey ./subnet-router.sh          # set up + serve
#   then from the peer:  curl http://10.77.0.10:8080/
set -u

KEYFILE=${TS_AUTHKEY_FILE:-/etc/teraplane/ts0.authkey}
LAN_PFX=${LAN_PFX:-10.77.0.0/24}
GW=${GW:-10.77.0.1}
HOST=${HOST:-10.77.0.10}
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RUN=${RUN:-/tmp/ts-subnet-rtr}

[ "$(id -u)" = 0 ] || { echo "run as root (netns + afpacket)"; exit 1; }
[ -r "$KEYFILE" ] || { echo "no auth key at $KEYFILE (set TS_AUTHKEY_FILE)"; exit 1; }

mkdir -p "$RUN"
cleanup() {
	kill "${TERAPLANE:-}" "${HTTPD:-}" 2>/dev/null
	ip netns del tslan-ns 2>/dev/null
	ip link del tslan 2>/dev/null
}
trap cleanup EXIT INT TERM

echo "== build =="
( cd "$REPO" && go build -o bin/teraplane ./cmd/teraplane && go build -o bin/teractl ./cmd/teractl ) || exit 1

echo "== the on-prem LAN: a host reachable only through Teraplane =="
ip netns del tslan-ns 2>/dev/null; ip link del tslan 2>/dev/null
ip netns add tslan-ns
ip link add tslan type veth peer name eth0 netns tslan-ns
ip link set tslan up
# Offloads OFF on both ends. A veth peer would otherwise hand us a partial
# (offload-pending) checksum, and NAT's correct incremental update on an
# incomplete checksum still lands wrong on the wire: the far end drops it and
# TCP retransmits forever. Same rule as the CNI's pod veths.
ethtool -K tslan tx off rx off gso off gro off tso off >/dev/null 2>&1
ip netns exec tslan-ns ethtool -K eth0 tx off rx off gso off gro off tso off >/dev/null 2>&1
ip netns exec tslan-ns ip link set lo up
ip netns exec tslan-ns ip link set eth0 up
ip netns exec tslan-ns ip addr add "$HOST/24" dev eth0
ip netns exec tslan-ns ip route add default via "$GW"
ip netns exec tslan-ns python3 -m http.server 8080 --bind "$HOST" >"$RUN/httpd.log" 2>&1 &
HTTPD=$!
echo "   LAN host $HOST:8080 up (no kernel route to it from outside: tslan has no kernel address)"

cat >"$RUN/teraplane.conf" <<EOF
system { hostname ts-subnet-rtr; }
interfaces {
    tslan { driver afpacket; address $GW/24; nat outside; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname teraplane-subnet-rtr;
            auth-key-file $KEYFILE;
            state-dir $RUN/ts0-state;
            advertise-routes [ $LAN_PFX ];
        }
        nat inside;
    }
}
nat { masquerade tailnet-out { from 100.64.0.0/10; to $GW; } }
routing { table main { } }
EOF

echo "== start the dataplane =="
"$REPO/bin/teraplane" -config "$RUN/teraplane.conf" -socket "$RUN/g.sock" \
	-state-dir "$RUN/state" -log-level info >"$RUN/teraplane.log" 2>&1 &
TERAPLANE=$!
for i in $(seq 1 60); do [ -S "$RUN/g.sock" ] && break; sleep 0.5; done
[ -S "$RUN/g.sock" ] || { echo "daemon did not start"; tail -5 "$RUN/teraplane.log"; exit 1; }

echo "== wait for the tailnet node to register =="
for i in $(seq 1 40); do
	if "$REPO/bin/teractl" -socket "$RUN/g.sock" show tailscale 2>/dev/null | grep -q online; then break; fi
	sleep 1
done

echo ""
"$REPO/bin/teractl" -socket "$RUN/g.sock" show tailscale 2>&1 | head -4
echo ""
echo "== tunnel-egress routes (the return path for tailnet peers) =="
"$REPO/bin/teractl" -socket "$RUN/g.sock" show routes 2>&1 |
	sed 's/\x1b\[[0-9;]*m//g' | grep -iE "100\.64|fd7a|$LAN_PFX" | head -5
echo ""
echo "== proof there is no kernel path =="
echo "   kernel IPv4 addresses on tslan: $(ip -o -4 addr show tslan 2>/dev/null | wc -l) (0 = the kernel cannot route for $GW)"
echo "   kernel tun devices:             $(ip -o link show type tun 2>/dev/null | wc -l) (0 = WireGuard is terminated in userspace)"
echo ""
echo "Now, from another machine on the tailnet (with --accept-routes):"
echo "   curl http://$HOST:8080/"
echo "and watch the counters move here:"
echo "   teractl -socket $RUN/g.sock show tailscale     # rx/tx across the tunnel seam"
echo "   teractl -socket $RUN/g.sock show nat           # the masquerade hits"
echo ""
echo "Ctrl-C to tear down."
wait "$TERAPLANE"
