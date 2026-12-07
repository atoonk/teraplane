#!/usr/bin/env bash
# 459 — TCP through an AF_XDP port that is a kernel VLAN device, with GRO on the
# device below it.
#
# Generic (SKB) XDP runs on an skb, after the NAPI device has had its chance to
# coalesce. The kernel skips GRO on the device the program is attached to
# (netif_elide_gro), but a VLAN device has no NAPI: GRO runs on its LOWER
# device, which has no program, so a TCP stream reaches the VLAN device's hook
# as 64 KB super-frames. A copy-mode AF_XDP socket drops anything longer than
# one UMEM frame (__xsk_rcv, counted in the socket's rx_dropped), and TCP
# collapses. Found on ash-3: vlan.2154 on an X550, 32 Mbit/s with 11k
# retransmits and `xsk: rx-dropped` climbing, while UDP was lossless.
#
# A VLAN device has no native XDP, so this is the shape every VLAN port on a
# real NIC ends up in. On veth the same thing happens once GRO is enabled on the
# lower veth (toggled, because veth only builds its NAPI on a change).
#
# The fix turns coalescing off on the devices below a generic port and puts it
# back on a clean shutdown; both halves are asserted here.
#
#   hostA eth0.7 ─ e459a  (gro on)  e459a.7 (afxdp generic) teraplane e459b.7 ─ e459b ─ eth0.7 hostB
source "$(dirname "$0")/../lib/common.sh"
T=e459
SOCK="$RUNDIR/$T.sock"

command -v iperf3 >/dev/null 2>&1 || { echo "SKIP: iperf3 not installed"; exit "$E2E_SKIP"; }

gro() { ethtool -k "$1" 2>/dev/null | awk '/^generic-receive-offload:/{print $2}'; }

section "Topology (afxdp generic on VLAN devices, GRO on the veths below them)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
for s in a b; do
	# vlink turns checksum offload off on both ends, which also takes TSO off
	# the hosts: the sender emits wire-sized segments and only the router-side
	# lower veth can coalesce them, as eno2 does on hardware.
	ethtool -K ${T}$s gro off >/dev/null 2>&1; ethtool -K ${T}$s gro on >/dev/null 2>&1
	ip link add link ${T}$s name ${T}$s.7 type vlan id 7; ip link set ${T}$s.7 up
	innns $T-$s ip link add link eth0 name eth0.7 type vlan id 7
	innns $T-$s ip link set eth0.7 up
done
innns $T-a ip addr add 10.58.0.10/24 dev eth0.7; innns $T-a ip route add default via 10.58.0.1
innns $T-b ip addr add 10.58.1.10/24 dev eth0.7; innns $T-b ip route add default via 10.58.1.1

if [ "$(gro ${T}a)" = on ] && [ "$(gro ${T}b)" = on ]; then
	pass "precondition: GRO is on on both lower veths"
else
	fail "precondition: GRO is not on on the lower veths (${T}a=$(gro ${T}a) ${T}b=$(gro ${T}b)); the lab would prove nothing"
fi

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a.7 { driver afxdp; generic; address 10.58.0.1/24; }
    ${T}b.7 { driver afxdp; generic; address 10.58.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "the daemon turned coalescing off below its generic ports"
for s in a b; do
	[ "$(gro ${T}$s)" = off ] && pass "GRO is off on ${T}$s while ${T}$s.7 is bound" \
		|| fail "GRO is still on on ${T}$s below the generic port ${T}$s.7"
done
expect_ok "the change is logged, naming the lower device" grep -q "disabled receive coalescing.*lower=${T}a" "$LASTLOG"

section "TCP crosses the VLAN ports at speed, with no xsk drops"
expect_ping "hostA -> hostB through the VLAN ports" $T-a 10.58.1.10
innns $T-b timeout 20 iperf3 -s -1 >/dev/null 2>&1 &
_PIDS+=($!)
sleep 0.5
J=$(innns $T-a timeout 15 iperf3 -c 10.58.1.10 -t 3 -J 2>/dev/null)
read -r MBPS RETR < <(printf '%s' "$J" | python3 -c '
import json,sys
try:
    d=json.load(sys.stdin)["end"]
    print(int(d["sum_received"]["bits_per_second"]/1e6), d["sum_sent"].get("retransmits",-1))
except Exception:
    print(0, -1)')
info "TCP: ${MBPS} Mbit/s, ${RETR} retransmits (before the fix on this box: ~3 Mbit/s, >100 retransmits)"
[ "${MBPS:-0}" -ge 300 ] && pass "TCP throughput ${MBPS} Mbit/s >= 300" \
	|| fail "TCP throughput ${MBPS} Mbit/s < 300: coalesced frames are being dropped"
if rc "$SOCK" show interfaces 2>/dev/null | grep -q "xsk: rx-dropped"; then
	fail "xsk rx-dropped is nonzero: $(rc "$SOCK" show interfaces 2>/dev/null | grep 'xsk: rx-dropped' | tr -s ' ' | head -2 | tr '\n' ';')"
else
	pass "no xsk rx-dropped on either port"
fi

section "a clean shutdown restores GRO on the lower devices"
kill -TERM "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
for s in a b; do
	[ "$(gro ${T}$s)" = on ] && pass "GRO is back on on ${T}$s" || fail "GRO left off on ${T}$s after shutdown"
done

finish
