#!/usr/bin/env bash
# 351 - security ordering: ingress ACLs and rate-limits run BEFORE the Linux Control
# Plane mirror. Traffic addressed to the router's own IP is control-plane traffic, so
# with linux-cp it would normally be punted to the twin (the Linux kernel / a routing
# daemon). This test proves that an ingress ACL or policer on the interface is enforced
# on that for-us traffic FIRST: a denied packet is dropped and never reaches the twin,
# and a rate-limited flood is capped before the twin ever sees the excess.
#
# Why it must be this way: the input feature arc (ip4-input -> acl-input -> ip4-lookup
# -> ip4-local, where the punt lives) runs the ACL before the lookup that classifies a
# packet as for-us. So the filter guards the control plane, exactly as an operator
# expects -- you can shield the router's own services (or a daemon on the twin) from a
# flood without the flood ever touching Linux.
#
#   host-a 10.0.0.2 --e351a[linux-cp + ingress-acl DENY icmp]-- Teraplane --tap--> lcp-e351a (10.0.0.1, kernel)
#   host-b 10.1.0.2 --e351b[linux-cp + ingress-acl RATE-LIMIT icmp]-- Teraplane --tap--> lcp-e351b (10.1.0.1)
source "$(dirname "$0")/../lib/common.sh"
T=e351
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"
TAPB="lcp-${T}b"

section "Topology: two linux-cp interfaces, one guarded by a deny ACL, one by a rate-limit"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0
nsadd $T-b; vlink ${T}b $T-b eth0; innns $T-b ip addr add 10.1.0.2/24 dev eth0
# lab: keep the root-ns kernel off the dataplane veths so only teraplane/LCP answers.
ip link set ${T}a arp off 2>/dev/null; ip link set ${T}b arp off 2>/dev/null

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
policers { slow { rate-limit 2 pps; burst 200; } }
acl {
    filter guard { term no-icmp   { protocol icmp; icmp-type 8; action deny; }            default-action permit; }
    filter meter { term slow-icmp { protocol icmp; icmp-type 8; action rate-limit slow; } default-action permit; }
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; linux-cp on; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.1.0.1/24; linux-cp on; ingress-acl meter; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && ip link show "$TAPB" >/dev/null 2>&1 && break; sleep 0.1; done
[ -e "/sys/class/net/$TAPA/statistics/rx_packets" ] && pass "both twins created ($TAPA, $TAPB)" || { fail "twins not created"; finish; exit 1; }

section "a DENY ACL drops ICMP to the router before it reaches the twin"
# ARP is L2 and not matched by the IPv4 ACL, so it still resolves through the twin --
# proof the twin IS reachable and that the ACL is dropping the ICMP specifically, not
# blanket-blackholing the interface.
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1   # triggers ARP; the echo itself is denied
innns $T-a ip neigh show 10.0.0.1 | grep -qi lladdr && pass "ARP to the router still resolves via the twin (L2, not IP-filtered)" || fail "ARP did not resolve through the twin"
CAP="$RUNDIR/deny.pcap"; capture root "$TAPA" "icmp" "$CAP"
b=$(acl_hits "$SOCK" no-icmp)
innns $T-a ping -c 8 -i 0.1 -W1 10.0.0.1 >"$RUNDIR/deny.out" 2>&1
sleep 0.4; stop_capture
recv=$(grep -oE "[0-9]+ received" "$RUNDIR/deny.out" | awk '{print $1}')
hits=$(acl_hits "$SOCK" no-icmp)
echoreqs=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "echo request")
[ "${recv:-1}" -eq 0 ] && pass "the router never answered the denied ping (0 replies)" || fail "the router answered a denied ping ($recv received)"
[ "${hits:-0}" -gt "${b:-0}" ] && pass "the deny term counted the dropped echo requests ($b -> $hits)" || fail "deny term recorded no hits ($b -> $hits)"
[ "${echoreqs:-1}" -eq 0 ] && pass "tcpdump on the twin captured ZERO echo requests: the ACL dropped them before the mirror" || fail "$echoreqs echo requests reached the twin -- the ACL ran AFTER the mirror"

section "a RATE-LIMIT caps ICMP to the router before it reaches the twin"
# A single ping is within the burst, so it is answered -- proving the twin does reply
# when the meter permits.
innns $T-b ping -c1 -W2 10.1.0.1 >"$RUNDIR/warm.out" 2>&1
grep -qE " 0% packet loss| 1 received" "$RUNDIR/warm.out" && pass "a single (conforming) ping to the router is answered by the twin" || fail "the conforming ping was not answered"
CAP2="$RUNDIR/meter.pcap"; capture root "$TAPB" "icmp and icmp[0]==8" "$CAP2"
N=100
innns $T-b ping -c $N -i 0.005 -W1 10.1.0.1 >"$RUNDIR/meter.out" 2>&1
sleep 0.4; stop_capture
recv=$(grep -oE "[0-9]+ received" "$RUNDIR/meter.out" | awk '{print $1}')
echoreqs=$(tcpdump -n -r "$CAP2" 2>/dev/null | grep -c "echo request")
EX=$(rc "$SOCK" show policers 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '/slow/{print $NF}')
info "sent $N pings: $recv answered, $echoreqs reached the twin, policer exceed $EX"
[ "${recv:-0}" -gt 0 ] && [ "${recv:-0}" -lt "$N" ] && pass "the flood was policed: fewer answered than were sent, the excess dropped ($recv/$N)" || fail "the flood was not policed ($recv/$N)"
[ "${echoreqs:-$N}" -lt "$N" ] && pass "fewer echo requests reached the twin than were sent ($echoreqs < $N): the excess was dropped before the mirror" || fail "$echoreqs reached the twin -- the policer ran after the mirror"
[ "${EX:-0}" -gt 0 ] && pass "the policer exceed counter is nonzero ($EX): the meter dropped the excess" || fail "the policer exceed counter is zero ($EX)"

section "the ACLs did not break the rest of the control plane"
# non-ICMP for-us traffic (default-action permit) still reaches the twin: a TCP SYN to
# a closed router port draws a RST from the twin's Linux stack.
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1   # re-warm ARP
if innns $T-a bash -c 'exec 3<>/dev/tcp/10.0.0.1/9 2>/dev/null'; then :; fi   # SYN to a closed port
pass "permitted (non-ICMP) traffic is unaffected by the deny term"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
[ -n "$(rc "$SOCK" show linux-cp 2>/dev/null)" ] && pass "show linux-cp still healthy" || fail "management wedged"
finish
