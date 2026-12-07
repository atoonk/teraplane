#!/usr/bin/env bash
# 24 — routing internals: weighted ECMP (a 3:1 split across two next-hops), a
# static neighbor override, and a default route. (Recursive next-hops require a
# non-on-link next-hop, which static config rejects; they are covered via the RIB
# agent in scenario 30.)
#
#   src 10.0.0.10 ─ e24s teraplane ┬ e24a ─ ra 10.1.0.2   (weight 3)
#                              └ e24b ─ rb 10.2.0.2   (weight 1, also the default)
#   10.9.0.0/24 ECMP 3:1 ; 0/0 via rb
source "$(dirname "$0")/../lib/common.sh"
T=e24
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-src; nsadd $T-ra; nsadd $T-rb
vlink ${T}s $T-src eth0; vlink ${T}a $T-ra eth0; vlink ${T}b $T-rb eth0
innns $T-src ip addr add 10.0.0.10/24 dev eth0; innns $T-src ip route add default via 10.0.0.1
innns $T-ra ip addr add 10.1.0.2/24 dev eth0;  innns $T-ra ip route add default via 10.1.0.1
innns $T-rb ip addr add 10.2.0.2/24 dev eth0;  innns $T-rb ip route add default via 10.2.0.1
RAMAC=$(innns $T-ra cat /sys/class/net/eth0/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}s { driver afpacket; address 10.0.0.1/24; }
    ${T}a { driver afpacket; address 10.1.0.1/24; }
    ${T}b { driver afpacket; address 10.2.0.1/24; }
}
routing {
    table main {
        route 10.9.0.0/24  { next-hop 10.1.0.2 weight 3; next-hop 10.2.0.2 weight 1; }
        route 0.0.0.0/0    { next-hop 10.2.0.2; }
    }
    neighbor 10.1.0.2 $RAMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-rb ping -c1 -W1 10.2.0.1 >/dev/null 2>&1   # warm rb's ARP (ra is static)

section "Static neighbor override is present and used"
expect_show "10.1.0.2 shows as a static neighbor" "$SOCK" "10.1.0.2.*static|static.*10.1.0.2" -- show neighbors

section "Weighted ECMP splits ~3:1 across the two next-hops"
CA="$RUNDIR/ra.pcap"; capture $T-ra eth0 "icmp" "$CA"; PA=$_CAP_PID
CB="$RUNDIR/rb.pcap"; capture $T-rb eth0 "icmp" "$CB"; PB=$_CAP_PID
innns $T-src python3 -c "from scapy.all import *
for i in range(1,161): send(IP(dst='10.9.0.%d'%i)/ICMP(), verbose=0)"
sleep 0.5; kill $PA $PB 2>/dev/null; wait $PA $PB 2>/dev/null
na=$(tcpdump -n -r "$CA" 2>/dev/null | grep -c "echo request")
nb=$(tcpdump -n -r "$CB" 2>/dev/null | grep -c "echo request")
info "ra(weight3)=$na  rb(weight1)=$nb"
[ "${na:-0}" -gt 0 ] && [ "${nb:-0}" -gt 0 ] && pass "both next-hops received traffic (ECMP)" || fail "ECMP not splitting (ra=$na rb=$nb)"
[ "${na:-0}" -gt "$(( ${nb:-0} * 3 / 2 ))" ] && pass "the weight-3 hop got substantially more ($na vs $nb)" || fail "weighting not reflected ($na vs $nb)"

section "The ECMP route explains both weighted next-hops"
expect_show "show routes lists the weighted ECMP route" "$SOCK" "10.9.0.0/24" -- show routes
expect_show "a lookup in 10.9.0.0/24 resolves to a weighted hop" "$SOCK" "10.1.0.2|10.2.0.2" -- show route 10.9.0.50

section "Default route catches uncovered destinations"
expect_show "8.8.8.8 resolves via the default 0.0.0.0/0" "$SOCK" "0.0.0.0/0|10.2.0.2" -- show route 8.8.8.8
CD="$RUNDIR/rbd.pcap"; capture $T-rb eth0 "icmp" "$CD"
# a longer probe train: the stub namespaces bounce these (they forward by
# default), so a 2-ping burst can land entirely inside the capture's arming
# window on a loaded box; 6 paced pings make the assertion robust.
innns $T-src ping -c6 -i0.3 -W1 8.8.8.8 >/dev/null 2>&1
stop_capture
pcap_has "traffic to 8.8.8.8 egresses via the default next-hop rb" "$CD" "10\.0\.0\.10 > 8\.8\.8\.8"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
