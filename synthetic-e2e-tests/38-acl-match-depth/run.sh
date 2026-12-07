#!/usr/bin/env bash
# 38 — ACL match dimensions not covered by scenario 04: a protocol NUMBER (GRE=47),
# icmp-type + icmp-code together, source-port and destination-port RANGES, and
# first-match term ordering (a shadowed term never fires). All asserted via per-term
# HITS (the text MATCH column does not render most of these).
#
#   hostA 10.0.0.10 ─ e38a (ingress-acl guard) teraplane e38b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e38
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10
snd() { innns $T-a python3 -c "from scapy.all import *; $1"; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
acl {
    filter guard {
        term proto-gre       { protocol 47; action deny; }
        term icmp-portunreach { protocol icmp; icmp-type 3; icmp-code 3; action deny; }
        term sport-range     { protocol udp; source-port 5000-5010; action deny; }
        term dport-range     { protocol tcp; destination-port 8000-8010; action deny; }
        term first-win       { protocol tcp; destination-port 9090; action deny; }
        term never-reached   { protocol tcp; destination-port 9090; action permit; }
        default-action permit;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1   # warm

section "protocol by NUMBER (GRE = 47)"
b=$(acl_hits "$SOCK" proto-gre); snd "send(IP(dst='$D',proto=47)/Raw(b'x'*20), count=3, verbose=0)"
expect_acl_hit "a proto-47 packet hits the protocol-number term" "$SOCK" proto-gre "$b"

section "icmp-type AND icmp-code together"
b=$(acl_hits "$SOCK" icmp-portunreach)
snd "send(IP(dst='$D')/ICMP(type=3,code=3), count=3, verbose=0)"
expect_acl_hit "type-3/code-3 hits the icmp-code term" "$SOCK" icmp-portunreach "$b"
h=$(acl_hits "$SOCK" icmp-portunreach)
snd "send(IP(dst='$D')/ICMP(type=3,code=0), count=3, verbose=0)"; sleep 0.3
n=$(acl_hits "$SOCK" icmp-portunreach)
[ "$n" = "$h" ] && pass "a DIFFERENT icmp-code (0) does not match (code is checked)" || fail "code-0 wrongly matched code-3 term"

section "source-port and destination-port RANGES"
b=$(acl_hits "$SOCK" sport-range); snd "send(IP(dst='$D')/UDP(sport=5005,dport=1234), count=3, verbose=0)"
expect_acl_hit "udp sport 5005 hits source-port 5000-5010" "$SOCK" sport-range "$b"
b=$(acl_hits "$SOCK" dport-range); snd "send(IP(dst='$D')/TCP(sport=1111,dport=8005,flags='S'), count=3, verbose=0)"
expect_acl_hit "tcp dport 8005 hits destination-port 8000-8010" "$SOCK" dport-range "$b"
# outside the range is not matched
h=$(acl_hits "$SOCK" sport-range); snd "send(IP(dst='$D')/UDP(sport=6000,dport=1234), count=3, verbose=0)"; sleep 0.3
[ "$(acl_hits "$SOCK" sport-range)" = "$h" ] && pass "udp sport 6000 (out of range) does not match" || fail "out-of-range sport matched"

section "first-match ordering: a shadowed term never fires"
b=$(acl_hits "$SOCK" first-win); nb=$(acl_hits "$SOCK" never-reached)
snd "send(IP(dst='$D')/TCP(sport=2222,dport=9090,flags='S'), count=3, verbose=0)"; sleep 0.3
expect_acl_hit "the FIRST matching term (deny) fires"       "$SOCK" first-win "$b"
[ "$(acl_hits "$SOCK" never-reached)" = "$nb" ] && pass "the shadowed term never fires (first-match wins)" || fail "a shadowed term fired"

section "unmatched traffic still passes (default permit)"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "udp port 4321" "$CAP"
snd "send(IP(dst='$D')/UDP(sport=1234,dport=4321)/Raw(b'ok'), count=3, verbose=0)"
sleep 0.3; stop_capture
pcap_has "an unmatched UDP reaches hostB" "$CAP" "> 10\.0\.1\.10\.4321"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
