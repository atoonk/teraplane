#!/usr/bin/env bash
# 340 - Linux Control Plane, Phase 1 (mirror + punt + inject). An interface with
# `linux-cp on` is mirrored to a Linux TAP carrying its MAC/MTU/address; control
# traffic to the router is punted to the TAP so the Linux kernel (standing in for a
# routing daemon) owns it, and the replies it sends are injected back onto the wire.
# Proof: a host on the wire can ARP + ping the router's IP even though the dataplane
# never answers ARP/ICMP itself (it punts) -- so the whole round trip goes through
# the TAP. We also assert the TAP exists with the mirrored address and that frames
# actually traversed it (RX counter > 0).
#
#   host 10.0.0.2 --veth-- e340i (teraplane, linux-cp) --tap--> lcp-e340i (10.0.0.1, kernel)
source "$(dirname "$0")/../lib/common.sh"
T=e340
SOCK="$RUNDIR/$T.sock"
HOSTIF="lcp-${T}i"

section "Topology: one host on a veth into a linux-cp interface"
nsadd $T-h; vlink ${T}i $T-h eth0
innns $T-h ip addr add 10.0.0.2/24 dev eth0
# The dataplane veth is owned by teraplane (afpacket). Turn OFF the root-ns kernel's ARP
# on it so the kernel can't answer for the router IP behind teraplane's back -- ARP must
# resolve through the LCP punt path (afpacket lets the kernel see a copy; a real NIC
# with AF_XDP steals the packet, so this is a lab-only precaution).
ip link set ${T}i arp off 2>/dev/null

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; linux-cp on; }
}
routing { table main { } }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "the Linux TAP mirror is created with the interface's address"
ok=""; for i in $(seq 1 40); do ip link show "$HOSTIF" >/dev/null 2>&1 && { ok=1; break; }; sleep 0.1; done
[ -n "$ok" ] && pass "TAP $HOSTIF exists" || { fail "TAP never created"; tail -5 "$SOCK.log"|sed 's/^/  /'; finish; exit 1; }
ip addr show "$HOSTIF" | grep -qE "inet 10\.0\.0\.1/24" && pass "TAP carries the mirrored address 10.0.0.1/24" || { fail "TAP address not mirrored"; ip addr show "$HOSTIF"|sed 's/^/  /'; }
ip link show "$HOSTIF" | grep -qiE "state (UP|UNKNOWN)" && pass "TAP is up" || fail "TAP not up"
VMAC=$(ip -o link show "${T}i" | grep -oE 'link/ether [0-9a-f:]+' | awk '{print $2}')
TMAC=$(ip -o link show "$HOSTIF" | grep -oE 'link/ether [0-9a-f:]+' | awk '{print $2}')
[ -n "$VMAC" ] && [ "$VMAC" = "$TMAC" ] && pass "TAP MAC mirrors the dataplane interface MAC ($TMAC)" || fail "TAP MAC ($TMAC) != iface MAC ($VMAC)"

section "the host can ARP + ping the router IP -- entirely through the TAP"
# teraplane punts ARP/ICMP for 10.0.0.1 to the TAP; the root-ns kernel (owning 10.0.0.1
# on the TAP) answers; teraplane injects the replies back out the wire.
innns $T-h ping -c 3 -W 2 10.0.0.1 >"$RUNDIR/ping.out" 2>&1
if grep -qE " 0% packet loss| [123] received" "$RUNDIR/ping.out"; then pass "host pinged the router IP 10.0.0.1 via the Linux Control Plane"; else fail "ping failed"; sed 's/^/  /' "$RUNDIR/ping.out"; fi
innns $T-h ip neigh show 10.0.0.1 | grep -qiE "lladdr $TMAC" && pass "host resolved 10.0.0.1 to the router MAC via punted ARP" || { fail "ARP not resolved via LCP"; innns $T-h ip neigh show|sed 's/^/  /'; }

section "frames actually traversed the TAP (punt in, inject out)"
RX=$(ip -s -o link show "$HOSTIF" | grep -oE 'RX:.*' >/dev/null 2>&1; cat /sys/class/net/$HOSTIF/statistics/rx_packets 2>/dev/null)
TX=$(cat /sys/class/net/$HOSTIF/statistics/tx_packets 2>/dev/null)
[ "${RX:-0}" -gt 0 ] 2>/dev/null && pass "TAP RX=$RX (teraplane punted control frames into it)" || fail "no frames punted to the TAP (RX=$RX)"
[ "${TX:-0}" -gt 0 ] 2>/dev/null && pass "TAP TX=$TX (the kernel's replies were read + injected by teraplane)" || fail "no replies read from the TAP (TX=$TX)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket wedged"
finish
