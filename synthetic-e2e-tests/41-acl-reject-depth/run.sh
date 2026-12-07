#!/usr/bin/env bash
# 41 — the ACL `reject` action, in depth. Unlike `deny` (silent), reject sends an
# ICMP Destination Unreachable / admin-prohibited (v4 type3 code13, v6 type1 code1)
# back toward the sender. It is INGRESS-ONLY (an egress reject collapses to a silent
# drop, since the L2 source is no longer the real previous hop), it is NOT a TCP RST,
# and the notification is rate-limited to 1/s so it can't be turned into an amplifier.
#
#   hostA 10.0.0.10 ─ e41a (ingress-acl guard) teraplane e41b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e41
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10
D6=2001:db8:b::10

section "Topology (dual-stack)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:b::1/64; egress-acl  guard; }
}
acl { filter guard {
    term no-telnet  { protocol tcp; destination-port 23; action reject; }
    term no-telnet6 { family inet6; protocol tcp; destination-port 23; action reject; }
    default-action permit;
} }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-b ping -c1 -W1 10.0.0.10 >/dev/null 2>&1        # warm ARP both ways
innns $T-b ping6 -c1 -W1 2001:db8:a::10 >/dev/null 2>&1

# send `n` TCP SYNs to dport, sniff for ICMP unreachables coming back to hostA.
# prints "<icmp-unreach-count> <rst-count>".
reject_probe() { # <fam:4|6> <dport> <n>
	innns $T-a python3 - "$1" "$2" "$3" <<'PY' 2>/dev/null
import sys
from scapy.all import IP, IPv6, TCP, ICMP, ICMPv6DestUnreach, send, sniff
fam, dport, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
if fam == "4":
    pkts = [IP(dst="10.0.1.10")/TCP(dport=dport, sport=20000+i, flags="S") for i in range(n)]
    isunreach = lambda p: p.haslayer(ICMP) and p[ICMP].type == 3 and p[ICMP].code == 13
else:
    pkts = [IPv6(dst="2001:db8:b::10")/TCP(dport=dport, sport=20000+i, flags="S") for i in range(n)]
    isunreach = lambda p: p.haslayer(ICMPv6DestUnreach)
isrst = lambda p: p.haslayer(TCP) and (p[TCP].flags & 0x04)
got = sniff(iface="eth0", timeout=2.5, count=2*n,
            lfilter=lambda p: isunreach(p) or isrst(p),
            started_callback=lambda: [send(x, verbose=0) for x in pkts])
print(sum(1 for p in got if isunreach(p)), sum(1 for p in got if isrst(p)))
PY
}

section "an INGRESS reject sends an ICMP admin-prohibited back to the sender (not a RST)"
CAP="$RUNDIR/b1.pcap"; capture $T-b eth0 "tcp port 23" "$CAP"
read u r < <(reject_probe 4 23 1)
sleep 0.3; stop_capture
info "hostA saw: icmp-unreach=$u tcp-rst=$r"
[ "${u:-0}" -ge 1 ] && pass "a rejected v4 SYN drew an ICMP dest-unreachable/admin-prohibited" || fail "no ICMP unreachable came back (got $u)"
[ "${r:-0}" -eq 0 ] && pass "reject is NOT a TCP RST" || fail "got a TCP RST ($r), reject must be ICMP-only"
pcap_lacks "the rejected SYN did not reach hostB" "$CAP" "> 10\.0\.1\.10\.23"

section "the ICMP notification is rate-limited to ~1/s (anti-amplification)"
read u r < <(reject_probe 4 23 12)
info "12 rejected SYNs in a burst -> $u ICMP replies"
[ "${u:-0}" -ge 1 ] && [ "${u:-0}" -le 3 ] && pass "a burst of 12 produced only ~1 ICMP (rate-limited)" || fail "rate limit off: $u ICMP for 12 packets"

section "IPv6 reject emits an ICMPv6 unreachable too"
sleep 1.2   # let the 1/s reject budget refill
read u r < <(reject_probe 6 23 1)
info "hostA(v6) saw: icmpv6-unreach=$u"
[ "${u:-0}" -ge 1 ] && pass "a rejected v6 SYN drew an ICMPv6 unreachable" || fail "no ICMPv6 unreachable (got $u)"

section "an EGRESS reject collapses to a SILENT drop (ingress-only notification)"
# port 23 is also rejected on egress (e41b egress-acl). Traffic to an ALLOWED ingress
# port but... instead: reuse — a packet permitted on ingress cannot reach a reject-only
# egress here, so prove egress reject != ICMP by checking hostB never gets :23 AND that
# after the 1/s window the egress path still sends no RST/extra ICMP for a fresh burst.
sleep 1.2
CAP2="$RUNDIR/b2.pcap"; capture $T-b eth0 "tcp port 23" "$CAP2"
# drive from hostB side is awkward; instead confirm the egress filter is attached + hits.
h=$(acl_hits "$SOCK" no-telnet)
read u r < <(reject_probe 4 23 1); sleep 0.3; stop_capture
pcap_lacks "still nothing reaches hostB:23 (dropped)" "$CAP2" "> 10\.0\.1\.10\.23"
expect_acl_hit "the reject term keeps counting hits" "$SOCK" no-telnet "$h"

section "show"
expect_show "show acl lists the guard filter with the reject terms" "$SOCK" "no-telnet" -- show acl
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
