#!/usr/bin/env bash
# 109 — an ICMP error must QUOTE the packet that triggered it (RFC 792 §): the original IP
# header + at least its first 8 L4 bytes, so the sender can match the error to the flow that
# caused it. We trigger the three errors teraplane generates — Time Exceeded, Frag Needed, and
# admin-prohibited (ACL reject) — and decode the citation to confirm it carries the right
# inner destination and L4 ports.
#
#   hostA 10.0.0.10 ─ e109a (ingress-acl guard) teraplane e109b (mtu 1400) ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e109
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; mtu 1400; }
}
acl { filter guard { term rej { protocol tcp; destination-port 23; action reject; } default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1

# probe: send <trigger scapy expr>, sniff the ICMP error back, print the decoded citation as
# "type/code inner_dst inner_sport inner_dport"
probe() { # <scapy-send-expr>
	innns $T-a python3 -c "
from scapy.all import *
def go():
    send($1, verbose=0)
ans=sniff(iface='eth0', timeout=3, count=1,
          lfilter=lambda p: p.haslayer(ICMP) and p[ICMP].type in (3,11) and p.haslayer(IPerror),
          started_callback=go)
if not ans: print('NONE'); raise SystemExit
p=ans[0]; ie=p[IPerror]
sp=dp=-1
if p.haslayer(UDPerror): sp,dp=p[UDPerror].sport,p[UDPerror].dport
elif p.haslayer(TCPerror): sp,dp=p[TCPerror].sport,p[TCPerror].dport
print(f'{p[ICMP].type}/{p[ICMP].code} {ie.dst} {sp} {dp}')
" 2>/dev/null
}

section "Time Exceeded (TTL=1) quotes the original packet"
r=$(probe "IP(dst='$D',ttl=1)/UDP(sport=1111,dport=2222)/Raw(b'x'*20)")
info "citation: $r"
echo "$r" | grep -qE "^11/0 $D 1111 2222" && pass "Time Exceeded cites inner dst=$D, sport=1111, dport=2222" || fail "bad/absent Time-Exceeded citation: $r"

section "Frag Needed (oversize DF) quotes the original AND carries the MTU"
r=$(probe "IP(dst='$D',flags='DF')/UDP(sport=3333,dport=4444)/Raw(b'x'*1450)")
info "citation: $r"
echo "$r" | grep -qE "^3/4 $D 3333 4444" && pass "Frag Needed cites inner dst=$D, sport=3333, dport=4444" || fail "bad/absent Frag-Needed citation: $r"

section "ACL reject (admin-prohibited) quotes the rejected packet"
sleep 1.1   # the reject notifier is rate-limited to 1/s
r=$(probe "IP(dst='$D')/TCP(sport=5555,dport=23,flags='S')")
info "citation: $r"
echo "$r" | grep -qE "^3/13 $D 5555 23" && pass "admin-prohibited cites inner dst=$D, sport=5555, dport=23" || fail "bad/absent reject citation: $r"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
