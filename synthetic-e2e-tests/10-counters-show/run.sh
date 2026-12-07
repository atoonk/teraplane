#!/usr/bin/env bash
# 10 — observability QA. Drive KNOWN traffic through routing + NAT + an ACL and
# assert every relevant show command reports accurate values, in both text and
# -json: show interfaces RX/TX, show counters (panics stays 0), show neighbors,
# show route, show nat sessions, and show acl per-term HITS (exact delta).
#
#   hostA 10.0.1.10 ─ e10a (10.0.1.1, nat inside + ingress-acl guard) teraplane e10b (10.0.2.1, nat outside) ─ hostB 10.0.2.10
source "$(dirname "$0")/../lib/common.sh"
T=e10
SOCK="$RUNDIR/$T.sock"

# expect_json "<desc>" <socket> <python-check-on-var d> -- <show args...>
expect_json() {
	local d="$1" sock="$2" check="$3"; shift 3; [ "$1" = "--" ] && shift
	if rc "$sock" -json "$@" 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin)
sys.exit(0 if ($check) else 1)" 2>/dev/null; then pass "$d"; else fail "$d (json check '$check' failed for: teractl $*)"; fi
}
# term HITS for a filter term, from -json
acl_hits() { rc "$SOCK" -json show acl 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin)
h=0
for f in d if isinstance(d,list) else d.get('filters',d.get('Filters',[])):
    for t in f.get('terms',f.get('Terms',[])):
        if t.get('name',t.get('Name'))=='$1': h=t.get('hits',t.get('Hits',0))
print(h)" 2>/dev/null || echo 0; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.1.10/24 dev eth0; innns $T-a ip route add default via 10.0.1.1
innns $T-b ip addr add 10.0.2.10/24 dev eth0; innns $T-b ip route add default via 10.0.2.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.1.1/24; nat inside; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.2.1/24; nat outside; }
}
acl {
    filter guard {
        term ping     { protocol icmp; action permit; }
        term no-telnet { protocol tcp; destination-port 23; action deny; }
        default-action permit;
    }
}
routing { table main { } }
nat { masquerade lan { from 10.0.1.0/24; to 10.0.2.1; } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Drive known traffic, then check counters reflect it"
expect_ping "warm: hostA -> hostB (masqueraded)" $T-a 10.0.2.10  # resolves ARP + a session
H0=$(acl_hits ping)
innns $T-a ping -c5 -i0.2 -W2 10.0.2.10 >/dev/null 2>&1
H1=$(acl_hits ping)
D=$((H1 - H0))
[ "$D" = 5 ] && pass "acl term 'ping' HITS increased by exactly 5 (got +$D)" || fail "acl 'ping' HITS delta = $D, want 5"

section "ACL deny is counted"
T0=$(acl_hits no-telnet)
innns $T-a nc -z -w2 10.0.2.10 23 >/dev/null 2>&1   # blocked by term no-telnet
T1=$(acl_hits no-telnet)
[ "$T1" -gt "$T0" ] && pass "acl term 'no-telnet' HITS incremented on a blocked SYN ($T0->$T1)" || fail "acl 'no-telnet' HITS did not increment ($T0->$T1)"
expect_tcp_refused "hostA -> hostB:23 is blocked" $T-a 10.0.2.10 23

section "show interfaces reflects RX/TX"
expect_show "e10a shows nonzero RX packets"   "$SOCK" "${T}a .* [1-9][0-9]* " -- show interfaces
expect_json "show interfaces -json is valid + lists e10a" "$SOCK" \
	"any((i.get('name',i.get('Name'))=='${T}a') for i in (d if isinstance(d,list) else d.get('interfaces',d.get('Interfaces',[]))))" -- show interfaces

section "show neighbors is complete"
expect_show "neighbor hostA present" "$SOCK" "10.0.1.10" -- show neighbors
expect_show "neighbor hostB present" "$SOCK" "10.0.2.10" -- show neighbors

section "show route resolves the right egress"
expect_show "route to hostB egresses ${T}b" "$SOCK" "${T}b" -- show route 10.0.2.10

section "show nat sessions reflects the masqueraded flow"
expect_show "session for hostA present"      "$SOCK" "10.0.1.10" -- show nat sessions
expect_json "show nat -json is valid JSON"   "$SOCK" "isinstance(d,(dict,list))" -- show nat

section "show acl -json + implicit accounting"
expect_json "show acl -json is valid JSON"   "$SOCK" "isinstance(d,(dict,list))" -- show acl
expect_show "show acl lists the guard filter" "$SOCK" "guard" -- show acl

section "panics counter stays 0 throughout"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi

finish
