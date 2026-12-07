#!/usr/bin/env bash
# 97 — a single ACL term ANDs ALL its match fields: source prefix AND destination prefix
# AND protocol AND source-port range AND destination-port. A packet must match EVERY field
# to hit the term; changing any one field misses it. Earlier ACL scenarios varied one
# dimension at a time — this proves the conjunction is exact (no field ignored, none
# over-matching).
#
#   hostA 10.0.0.10 ─ e97a (ingress-acl guard) teraplane e97b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e97
SOCK="$RUNDIR/$T.sock"
snd() { innns $T-a python3 -c "from scapy.all import *; send($1, count=3, verbose=0)" 2>/dev/null; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip addr add 10.0.0.20/24 dev eth0   # a second source for the negative case
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
innns $T-b ip addr add 10.0.1.20/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
acl { filter guard {
    term combo { source 10.0.0.10/32; destination 10.0.1.10/32; protocol tcp;
                 source-port 5000-5100; destination-port 443; action deny; }
    default-action permit;
} }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1

section "a packet matching ALL fields hits the term"
b=$(acl_hits "$SOCK" combo)
snd "IP(src='10.0.0.10',dst='10.0.1.10')/TCP(sport=5050,dport=443,flags='S')"
expect_acl_hit "the exact 5-field match hit combo" "$SOCK" combo "$b"

section "changing ANY one field misses the term (each field is required)"
miss_check() { # <desc> <scapy>
	local h; h=$(acl_hits "$SOCK" combo); snd "$2"; sleep 0.2
	[ "$(acl_hits "$SOCK" combo)" = "$h" ] && pass "$1" || fail "$1 (combo wrongly matched)"
}
miss_check "wrong source (10.0.0.20) misses"        "IP(src='10.0.0.20',dst='10.0.1.10')/TCP(sport=5050,dport=443,flags='S')"
miss_check "wrong destination (10.0.1.20) misses"   "IP(src='10.0.0.10',dst='10.0.1.20')/TCP(sport=5050,dport=443,flags='S')"
miss_check "wrong protocol (UDP) misses"            "IP(src='10.0.0.10',dst='10.0.1.10')/UDP(sport=5050,dport=443)"
miss_check "source-port out of range (6000) misses" "IP(src='10.0.0.10',dst='10.0.1.10')/TCP(sport=6000,dport=443,flags='S')"
miss_check "wrong dest-port (444) misses"           "IP(src='10.0.0.10',dst='10.0.1.10')/TCP(sport=5050,dport=444,flags='S')"

section "the fully-matching packet is actually dropped; a near-miss is forwarded"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "tcp" "$CAP"
snd "IP(src='10.0.0.10',dst='10.0.1.10')/TCP(sport=5050,dport=443,flags='S')"   # exact match -> drop
snd "IP(src='10.0.0.10',dst='10.0.1.10')/TCP(sport=5050,dport=444,flags='S')"   # near miss -> forward
sleep 0.3; stop_capture
pcap_lacks "the exact-match SYN to :443 was dropped" "$CAP" "> 10\.0\.1\.10\.443"
pcap_has   "the near-miss SYN to :444 was forwarded" "$CAP" "> 10\.0\.1\.10\.444"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
