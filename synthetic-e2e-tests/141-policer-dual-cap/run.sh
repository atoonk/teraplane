#!/usr/bin/env bash
# 141 — a policer can carry BOTH a byte-rate (bps) and a packet-rate (pps) cap at once, and the
# tighter one for the current traffic wins. Scenarios 21/90 isolated pps and bps separately; this
# pins the combination: a tiny-packet flood is shed by the PPS cap while its bandwidth is trivially
# under the bps cap, and a large-packet flood is shed by the BPS cap while its packet rate is far
# under the pps cap. Same two policers, opposite traffic, each proves the OTHER cap is the limiter.
#
#   hostA 10.0.0.10 ─ e141a (ingress-acl guard) teraplane e141b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e141
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        ingress-acl guard;
    }
    ${T}b {
        driver afpacket;
        address 10.0.1.1/24;
    }
}
policers {
    pps-tight {
        rate-limit 1g;
        rate-limit 50 pps;
        burst 4k;
    }
    bps-tight {
        rate-limit 1m;
        rate-limit 500000 pps;
        burst 8k;
    }
}
acl {
    filter guard {
        term small {
            protocol udp;
            destination-port 8001;
            action rate-limit pps-tight;
        }
        term big {
            protocol udp;
            destination-port 8002;
            action rate-limit bps-tight;
        }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
# count large-udp packets reaching hostB for a burst of N packets of PAYLOAD bytes to DPORT
flood() { # $1=dport $2=payload $3=count
	ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/f.pcap" "udp and dst port $1" >/dev/null 2>&1 & local q=$!
	sleep 0.4
	innns $T-a python3 -c "from scapy.all import IP,UDP,Raw,send
send([IP(dst='$D')/UDP(sport=1000,dport=$1)/Raw(load='x'*$2) for _ in range($3)], verbose=0)" 2>/dev/null
	sleep 0.4; kill $q 2>/dev/null; wait $q 2>/dev/null
	tcpdump -n -r "$RUNDIR/f.pcap" 2>/dev/null | grep -c "$1"
}

section "config sanity: show policers reports both dual-capped policers"
expect_show "pps-tight policer is present" "$SOCK" "pps-tight" -- show policers
expect_show "bps-tight policer is present" "$SOCK" "bps-tight" -- show policers

section "tiny-packet flood -> the PPS cap sheds it (bandwidth is trivially under 1g)"
N1=400; R1=$(flood 8001 32 $N1)
info "small flood: sent $N1 x 32B (~$((N1*32/1000))KB, way under 1g bps), delivered $R1"
[ "${R1:-0}" -lt "$N1" ] && pass "the tiny-packet flood was policed ($R1 < $N1)" || fail "nothing policed on the pps path ($R1 >= $N1)"
[ "${R1:-0}" -lt $((N1/2)) ] && pass "the PPS cap was the limiter (only ~pps-worth got through, not a bps effect)" || fail "pps cap did not dominate ($R1)"

section "large-packet flood -> the BPS cap sheds it (packet rate is far under 500k pps)"
N2=200; R2=$(flood 8002 1400 $N2)
info "large flood: sent $N2 x 1400B (~$((N2*1400/1000))KB at ~1m bps cap), delivered $R2"
[ "${R2:-0}" -lt "$N2" ] && pass "the large-packet flood was policed ($R2 < $N2)" || fail "nothing policed on the bps path ($R2 >= $N2)"
[ "${R2:-0}" -lt $((N2/2)) ] && pass "the BPS cap was the limiter (packet rate was well under the pps cap)" || fail "bps cap did not dominate ($R2)"

section "unpoliced traffic (a permitted port) is untouched"
expect_ping "ordinary traffic still flows" $T-a 10.0.1.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
