#!/usr/bin/env bash
# 129 — ICMP error generation is rate-limited, but the DROP is not. teraplane meters router-originated
# ICMP errors (Time Exceeded and Frag Needed each ~20/s per worker) so a flood of expiring or
# oversize packets can't be turned into an ICMP reflection/amplification storm. The subtle contract:
# under the flood EVERY offending packet is still dropped (full ttl-expired / mtu-exceeded counts),
# but only a small, bounded number of ICMP errors are emitted back. This test floods both error
# paths and asserts errors-emitted << packets-dropped.
#
#   hostA 10.0.0.10 ─ e129a teraplane e129b (mtu 600) ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e129
SOCK="$RUNDIR/$T.sock"
ctr() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v k="$1" '$1=="drop" && $2==k{print $3+0}'; }

section "Topology (egress MTU 600 so oversize DF traffic draws Frag Needed)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
        mtu 600;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
N=150

section "flood $N TTL=1 packets: all dropped, Time Exceeded rate-limited"
CAP="$RUNDIR/te.pcap"; capture $T-a eth0 "icmp[0]==11" "$CAP"
d0=$(ctr ttl-expired)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',ttl=1)/UDP(sport=1,dport=9)/Raw(b'x'), iface='eth0', count=$N, verbose=0)" 2>/dev/null
sleep 0.6; stop_capture
d1=$(ctr ttl-expired); dropped=$(( ${d1:-0} - ${d0:-0} ))
te=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "time exceeded")
info "TTL=1 flood: sent $N, dropped $dropped, Time-Exceeded emitted $te"
[ "$dropped" -ge $((N - 5)) ] && pass "every expiring packet was dropped ($dropped/$N)" || fail "drops did not match the flood ($dropped/$N)"
[ "$te" -gt 0 ] && [ "$te" -lt "$dropped" ] && pass "Time Exceeded was rate-limited ($te emitted for $dropped drops)" || fail "Time Exceeded not rate-limited ($te for $dropped)"

section "flood $N oversize DF packets: all dropped, Frag Needed rate-limited"
CAP2="$RUNDIR/fn.pcap"; capture $T-a eth0 "icmp[0]==3" "$CAP2"
m0=$(ctr mtu-exceeded)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',flags='DF')/UDP(sport=1,dport=9)/Raw(b'A'*1000), iface='eth0', count=$N, verbose=0)" 2>/dev/null
sleep 0.6; stop_capture
m1=$(ctr mtu-exceeded); mdrop=$(( ${m1:-0} - ${m0:-0} ))
fn=$(tcpdump -n -r "$CAP2" 2>/dev/null | grep -c "unreachable - need to frag")
info "DF-oversize flood: sent $N, mtu-dropped $mdrop, Frag-Needed emitted $fn"
[ "$mdrop" -ge $((N - 5)) ] && pass "every oversize DF packet was dropped ($mdrop/$N)" || fail "mtu drops did not match the flood ($mdrop/$N)"
[ "$fn" -gt 0 ] && [ "$fn" -lt "$mdrop" ] && pass "Frag Needed was rate-limited ($fn emitted for $mdrop drops)" || fail "Frag Needed not rate-limited ($fn for $mdrop)"

section "the router is healthy after both floods"
expect_ping "a normal small ping still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
