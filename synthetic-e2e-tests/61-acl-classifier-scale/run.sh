#!/usr/bin/env bash
# 61 — the tuple-space-search (TSS) classifier. A filter with more than ~48 terms
# auto-compiles from a linear scan to a TSS classifier (constant-cost lookup at 1k..1M
# rules). Correctness must be identical to the scan: a term buried DEEP in a large
# filter still fires, first-match still holds, and unmatched traffic follows the default.
# This is the datapath that turns Teraplane's ACL into an inline DDoS scrubber.
#
#   hostA 10.0.0.10 ─ e61a (ingress-acl big) teraplane e61b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e61
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10
snd() { innns $T-a python3 -c "from scapy.all import *; $1" 2>/dev/null; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1

# build a >48-term filter: 55 deny-by-dst-port terms (3001..3055), a NEEDLE deny deep in
# the middle keyed on a specific source, then default permit. 56 terms => TSS classifier.
{
	echo "acl { filter big {"
	for p in $(seq 3001 3055); do echo "    term d$p { protocol tcp; destination-port $p; action deny; }"; done
	echo "    term needle { protocol udp; source 10.0.0.10/32; destination-port 4444; action deny; }"
	echo "    default-action permit;"
	echo "} }"
} >"$RUNDIR/acl.txt"
NTERMS=$(grep -c "term " "$RUNDIR/acl.txt")
info "filter has $NTERMS terms (tssThreshold is 48 -> classifier engaged)"

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl big; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
$(cat "$RUNDIR/acl.txt")
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1   # warm

section "a term near the FRONT of the large filter drops (classifier correctness)"
b=$(acl_hits "$SOCK" d3002); snd "send(IP(dst='$D')/TCP(dport=3002,flags='S'), count=3, verbose=0)"
expect_acl_hit "dst-port 3002 (term #2) hit its term" "$SOCK" d3002 "$b"

section "a term buried DEEP in the middle still fires"
CAP="$RUNDIR/mid.pcap"; capture $T-b eth0 "tcp port 3030" "$CAP"
b=$(acl_hits "$SOCK" d3030); snd "send(IP(dst='$D')/TCP(dport=3030,flags='S'), count=3, verbose=0)"
sleep 0.3; stop_capture
expect_acl_hit "dst-port 3030 (a deep term) hit its term"      "$SOCK" d3030 "$b"
pcap_lacks "the deep-matched packet did not reach hostB" "$CAP" "> 10\.0\.1\.10\.3030"

section "the term at the very END of the deny list fires"
b=$(acl_hits "$SOCK" d3055); snd "send(IP(dst='$D')/TCP(dport=3055,flags='S'), count=3, verbose=0)"
expect_acl_hit "dst-port 3055 (last deny term) hit its term" "$SOCK" d3055 "$b"

section "the NEEDLE (a different tuple: udp + source + port) is found among the tcp terms"
b=$(acl_hits "$SOCK" needle); snd "send(IP(src='10.0.0.10',dst='$D')/UDP(dport=4444), count=3, verbose=0)"
expect_acl_hit "the udp needle term fired (multi-tuple classifier)" "$SOCK" needle "$b"

section "unmatched traffic follows the default (permit) — nothing over-blocks"
CAP2="$RUNDIR/ok.pcap"; capture $T-b eth0 "tcp port 80" "$CAP2"
snd "send(IP(dst='$D')/TCP(dport=80,flags='S'), count=3, verbose=0)"
sleep 0.3; stop_capture
pcap_has "an unmatched TCP :80 reaches hostB (default permit)" "$CAP2" "> 10\.0\.1\.10\.80"
# a port ONE ABOVE the deny range is not wrongly caught
b=$(acl_hits "$SOCK" d3055)
snd "send(IP(dst='$D')/TCP(dport=3056,flags='S'), count=3, verbose=0)"; sleep 0.3
h=$(acl_hits "$SOCK" d3055)
[ "$h" = "$b" ] && pass "dst-port 3056 (just past the range) is not mis-classified" || fail "3056 wrongly hit a term"

section "show acl renders the large filter"
expect_show "show acl lists the big filter" "$SOCK" "big" -- show acl
expect_show "show acl still lists a deep term (d3040)" "$SOCK" "d3040" -- show acl
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
