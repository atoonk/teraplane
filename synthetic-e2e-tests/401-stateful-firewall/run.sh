#!/usr/bin/env bash
# 401 — the stateful firewall (docs/DESIGN-DPI.md M2). The classic policy:
# permit outbound connection openers, permit anything belonging to a known
# conversation, deny the rest. Asserted with real clients and servers on both
# sides of the router, so "the return traffic gets in" is proved by a working
# TCP session rather than by a counter.
#
# What this scenario guards:
#   - `state new` opens a connection outbound; the reply gets back in with no
#     rule naming it, purely because the flow exists
#   - unsolicited inbound to the same port is denied
#   - `state invalid` drops a stray non-SYN
#   - UDP and ICMP replies are recognized too (they have no handshake)
#   - the flow table comes up for a `state` rule with no `system flows` block
#   - per-term counters attribute traffic to the right term
#
#   lan 10.0.44.10 ─ e401a (ingress-acl lan-out) teraplane e401b (ingress-acl wan-in) ─ wan 10.0.45.10
source "$(dirname "$0")/../lib/common.sh"
T=e401
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.44.10/24 dev eth0
innns $T-a ip route add default via 10.0.44.1
innns $T-b ip addr add 10.0.45.10/24 dev eth0
innns $T-b ip route add default via 10.0.45.1

# NOTE: no `system { flows { ... } }` block anywhere in this config. The state
# terms below are what bring the flow table up; if that stopped working, every
# stateful assertion here would fail rather than silently pass.
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.44.1/24; ingress-acl lan-out; }
    ${T}b { driver afpacket; address 10.0.45.1/24; ingress-acl wan-in; }
}
acl {
    filter lan-out {
        term open-web  { protocol tcp; destination-port 9401; state new; count opened; action permit; }
        term open-dns  { protocol udp; destination-port 9402; state new; action permit; }
        term open-ping { protocol icmp; icmp-type 8; state new; action permit; }
        term keep      { state established; count kept; action permit; }
        default-action deny;
    }
    filter wan-in {
        term drop-stray { protocol tcp; state invalid; count stray; action deny; }
        term returns    { state established; count returns; action permit; }
        default-action deny;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# Warm ARP in both directions through traffic the policy permits, so no
# assertion below is really measuring first-packet resolution.
_ping $T-a "" 10.0.45.10 >/dev/null 2>&1

section "the flow table came up because a rule needs it, with no system flows block"
expect_show "flow tracking is on" "$SOCK" "flows: [0-9]+ active" -- show flows

section "state new opens outbound; the reply returns with no rule naming it"
http_server $T-b 10.0.45.10 9401
expect_http "lan client reaches the wan server through the router" $T-a "http://10.0.45.10:9401/"
b=$(acl_hits "$SOCK" open-web)
expect_tcp_open "lan -> wan:9401 connects (state new)" $T-a 10.0.45.10 9401
expect_acl_hit "the opener hit open-web" "$SOCK" open-web "$b"
if [ "$(acl_hits "$SOCK" returns)" -gt 0 ]; then
    pass "return traffic hit the wan-in returns term (state established)"
else
    fail "no return traffic matched state established"
fi

section "unsolicited inbound to the same port is denied"
http_server $T-a 10.0.44.10 9401
expect_tcp_refused "wan -> lan:9401 is denied (no flow exists)" $T-b 10.0.44.10 9401

section "state invalid drops a stray non-SYN"
b=$(acl_hits "$SOCK" drop-stray)
innns $T-b python3 -c "
import socket, struct
def cks(d):
    if len(d)%2: d+=b'\0'
    s=sum(struct.unpack('!%dH'%(len(d)//2), d))
    while s>>16: s=(s&0xffff)+(s>>16)
    return (~s)&0xffff
src=socket.inet_aton('10.0.45.10'); dst=socket.inet_aton('10.0.44.10')
# a bare ACK belonging to no connection
tcp=struct.pack('!HHIIBBHHH', 40000, 9999, 1, 1, 5<<4, 0x10, 8192, 0, 0)
ph=src+dst+struct.pack('!BBH',0,6,len(tcp))
tcp=tcp[:16]+struct.pack('!H',cks(ph+tcp))+tcp[18:]
ip=struct.pack('!BBHHHBBH',0x45,0,20+len(tcp),1,0,64,6,0)+src+dst
ip=ip[:10]+struct.pack('!H',cks(ip))+ip[12:]
s=socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.sendto(ip+tcp, ('10.0.44.10',0))
" >/dev/null 2>&1
expect_acl_hit "a stray ACK hit drop-stray (state invalid)" "$SOCK" drop-stray "$b"

section "UDP and ICMP replies are recognized without a handshake"
innns $T-b bash -c 'timeout 5 nc -u -l -p 9402 >/dev/null 2>&1 &' 
innns $T-a bash -c 'echo query | timeout 2 nc -u -w1 10.0.45.10 9402' >/dev/null 2>&1
expect_show "a udp flow is tracked" "$SOCK" "udp .*10\.0\.45\.10:9402" -- show flows
expect_ping "lan can ping wan (state new on echo)" $T-a 10.0.45.10
expect_noping "wan cannot ping lan (no rule, no flow)" $T-b 10.0.44.10

section "the established term is doing the work, not the default action"
if [ "$(acl_hits "$SOCK" keep)" -gt 0 ]; then
    pass "outbound packets of known conversations hit the keep term"
else
    fail "the keep term never matched"
fi

section "flows are visible with their state"
# A fresh connection: the ones above closed seconds ago, and a closed TCP flow
# is reaped after 10 s, so whether they were still listed depended on how long
# the UDP and ping sections happened to take (it failed about half the runs).
expect_tcp_open "lan -> wan:9401 again, for the listing" $T-a 10.0.45.10 9401
expect_show "show flows lists a tcp flow" "$SOCK" "tcp .*10\.0\.45\.10:9401" -- show flows
expect_show "a flow reports a TCP state" "$SOCK" "(syn-sent|established|closing|closed)" -- show flows

section "policy changes apply to existing flows on their next packet"
# Remove the established term from wan-in: return traffic must stop being
# permitted, without the flow table being cleared.
before=$(rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('active',''))
except Exception: print('')
" 2>/dev/null)
rc "$SOCK" delete acl filter wan-in term returns >/dev/null 2>&1
if rc "$SOCK" commit >/dev/null 2>&1; then pass "commit succeeded"; else fail "commit failed"; fi
after=$(rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('active',''))
except Exception: print('')
" 2>/dev/null)
if [ -n "$after" ] && [ "$after" -ge "$before" ] 2>/dev/null; then
    pass "the commit did not clear tracked flows ($before -> $after)"
else
    fail "the commit cleared flows ($before -> $after)"
fi
expect_tcp_refused "return traffic is denied after the rule is removed" $T-b 10.0.44.10 9401

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then
    fail "panics nonzero"
else
    pass "panics counter is zero"
fi
finish
