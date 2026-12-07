#!/usr/bin/env bash
# 62 — the DDoS "scrub" filter from the docs: one ACL that drops DNS-amplification
# replies outright, and rate-limits SYN floods, fragment floods, and a DNS service via
# named policers (one with both a bit-rate AND a packet-rate cap, tighter wins). Each
# attack class must hit its own term; the rate-limited classes must actually shed excess
# (policer exceed > 0, fewer packets reach the victim) while a clean packet still passes.
#
#   attacker 10.0.0.10 ─ e62a (ingress-acl scrub) teraplane e62b ─ victim 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e62
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10
snd() { innns $T-a python3 -c "from scapy.all import *; $1" 2>/dev/null; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl scrub; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
policers {
    syn-cap  { rate-limit 20 pps; burst 1k; }
    frag-cap { rate-limit 20 pps; burst 1k; }
    dns-cap  { rate-limit 500m; rate-limit 25 pps; burst 4k; }   # pps is tighter, it wins
}
acl { filter scrub {
    term dns-amp   { protocol udp; source-port 53; packet-length 400-65535; action deny; }
    term dns       { protocol udp; destination-port 53; action rate-limit dns-cap; }
    term syn-flood { protocol tcp; tcp-flags "syn,!ack"; action rate-limit syn-cap; }
    term frags     { fragment yes; action rate-limit frag-cap; }
    default-action permit;
} }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1

# helper: count packets reaching the victim while sending a burst
recv_after() { # <bpf> <scapy>
	local bpf="$1"; shift
	ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/v.pcap" "$bpf" >/dev/null 2>&1 & local q=$!
	sleep 0.4; snd "$1"; sleep 0.4
	kill $q 2>/dev/null; wait $q 2>/dev/null
	tcpdump -n -r "$RUNDIR/v.pcap" 2>/dev/null | wc -l
}
polex() { rc "$SOCK" show policers 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v n="$1" '$0 ~ n {print $NF}'; }

section "DNS-amplification replies (big UDP from :53) are DROPPED outright"
b=$(acl_hits "$SOCK" dns-amp)
r=$(recv_after "udp and dst host $D" "send(IP(src='8.8.8.8',dst='$D')/UDP(sport=53,dport=33333)/Raw(load='A'*600), count=5, verbose=0)")
expect_acl_hit "the amplification reply hit dns-amp" "$SOCK" dns-amp "$b"
[ "${r:-1}" -eq 0 ] && pass "no amplification packet reached the victim (dropped)" || fail "amplification leaked ($r reached)"

section "a SYN flood is rate-limited (excess shed, victim gets fewer)"
b=$(acl_hits "$SOCK" syn-flood)
r=$(recv_after "tcp and dst host $D" "send([IP(dst='$D')/TCP(sport=1000+i,dport=80,flags='S') for i in range(80)], verbose=0)")
expect_acl_hit "the SYN flood hit syn-flood"           "$SOCK" syn-flood "$b"
[ "${r:-0}" -ge 1 ] && [ "${r:-99}" -lt 80 ] && pass "some SYNs conformed, the rest were policed ($r of 80 reached)" || fail "SYN flood not policed ($r of 80)"
[ "$(polex syn-cap)" -gt 0 ] 2>/dev/null && pass "syn-cap exceed counter is nonzero" || fail "syn-cap did not shed ($(polex syn-cap))"

section "a fragment flood is rate-limited too"
b=$(acl_hits "$SOCK" frags)
snd "send([IP(dst='$D',proto=17,flags='MF',frag=0,id=1000+i)/Raw(load='x'*200) for i in range(80)], verbose=0)"; sleep 0.4
expect_acl_hit "the fragment flood hit frags" "$SOCK" frags "$b"
[ "$(polex frag-cap)" -gt 0 ] 2>/dev/null && pass "frag-cap exceed counter is nonzero" || fail "frag-cap did not shed ($(polex frag-cap))"

section "the DNS service policer's TIGHTER (pps) cap wins on a small-packet flood"
b=$(acl_hits "$SOCK" dns)
r=$(recv_after "udp and dst host $D and dst port 53" "send([IP(dst='$D')/UDP(sport=2000+i,dport=53)/Raw(load='q') for i in range(80)], verbose=0)")
expect_acl_hit "the DNS flood hit dns"      "$SOCK" dns "$b"
[ "${r:-99}" -lt 80 ] && pass "the 25-pps cap shed small packets far below the 500m bit cap ($r of 80)" || fail "pps cap did not bite ($r of 80)"

section "a clean packet still passes (default permit)"
r=$(recv_after "tcp and dst host $D and dst port 443" "send(IP(dst='$D')/TCP(sport=5555,dport=443,flags='PA')/Raw(load='hello'), count=3, verbose=0)")
[ "${r:-0}" -ge 1 ] && pass "an established (ACK) HTTPS packet passes untouched" || fail "clean traffic wrongly dropped"

section "show policers accounts all three caps"
expect_show "show policers lists syn-cap"  "$SOCK" "syn-cap" -- show policers
expect_show "show policers lists dns-cap"  "$SOCK" "dns-cap" -- show policers
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
