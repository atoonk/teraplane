#!/usr/bin/env bash
# 558 - `tcp-mss mtu` on a GRE tunnel follows the tunnel's MTU through every way it can change.
#
#   hostA 10.0.0.10 - e558a teraplane (gre0, tcp-mss mtu) === GRE over 192.168.100.0/24 === kernel gre1, L 10.1.0.1
#
# A GRE tunnel's default MTU is 1500 less the encapsulation (1476 here), so a SYN through it must
# carry an MSS of at most 1436. Real kernel SYNs, captured after the tunnel:
#   - into the tunnel (A to L) and out of it (L to A): MSS 1436, TCP checksum correct;
#   - `set interfaces gre0 mtu 1380` by commit: 1340;
#   - the mtu deleted by commit: 1436 again, the tunnel's own default, not 1460 (1500 - 40);
#   - a commit that changes the mtu and then fails at a later step is undone: still 1436;
#   - `show counters` counts the SYNs it lowered.
source "$(dirname "$0")/../lib/common.sh"
T=e558
SOCK="$RUNDIR/$T.sock"

section "Topology (teraplane GRE tunnel to a kernel GRE peer)"
nsadd $T-ha; nsadd $T-l
vlink ${T}a $T-ha eth0; vlink ${T}u $T-l eth0
innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-l ip addr add 192.168.100.2/24 dev eth0
expect_ok "kernel GRE peer" innns $T-l ip tunnel add gre1 mode gre local 192.168.100.2 remote 192.168.100.1 ttl 64
innns $T-l ip addr add 10.1.0.1/24 dev gre1; innns $T-l ip link set gre1 up
# The far end offers 1460 whatever its tunnel carries, so the clamp on the way OUT of the tunnel shows.
innns $T-l ip route add 10.0.0.0/24 dev gre1 advmss 1460
mkconf() { # <system extra> <gre0 extra> [<inside interface extra>]
	cat <<EOC
system { hostname $T; $1 }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ${3:-} }
    ${T}u { driver afpacket; address 192.168.100.1/24; }
    gre0  { tunnel { source 192.168.100.1; destination 192.168.100.2; } tcp-mss mtu; $2 }
}
routing { table main { route 10.1.0.0/24 { tunnel gre0; } } }
EOC
}
mkconf "" "" >"$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 192.168.100.1 >/dev/null 2>&1
expect_ping "a ping through the tunnel works" $T-ha 10.1.0.1

# syn <from-ns> <dst> <port> <sniff-ns> <sniff-if>: one real connect (a kernel SYN, MSS 1460), and
# what the far side captured of it: "MSS <n> CSUM ok|bad", or "none".
syn() {
	local out="$RUNDIR/syn.$3.txt"
	innns "$4" timeout 5 tcpdump -i "$5" -nn -v -c1 "tcp dst port $3 and tcp[tcpflags] & tcp-syn != 0" >"$out" 2>/dev/null &
	local tp=$!
	sleep 0.8
	innns "$1" python3 -c "
import socket
s = socket.socket(); s.settimeout(1)
try: s.connect(('$2', $3))
except OSError: pass" 2>/dev/null
	wait $tp 2>/dev/null
	python3 - "$out" <<'PY'
import re, sys
t = open(sys.argv[1]).read()
m = re.search(r'mss (\d+)', t)
if not m: print('none')
else: print('MSS %s CSUM %s' % (m.group(1), 'ok' if '(correct)' in t and 'incorrect' not in t else 'bad'))
PY
}
expect() { [ "$2" = "$3" ] && pass "$1 ($2)" || fail "$1: got '$2', want '$3'"; }
commit_ok() { local o; o=$(rc "$SOCK" commit 2>&1) && pass "$1" || fail "$1: $(echo "$o" | head -2 | tr '\n' ' ')"; }

section "boot: the tunnel's own MTU (1476) gives 1436, in both directions"
expect "into the tunnel (A to L)" "$(syn $T-ha 10.1.0.1 8001 $T-l gre1)" "MSS 1436 CSUM ok"
expect "out of the tunnel (L to A)" "$(syn $T-l 10.0.0.10 8002 $T-ha eth0)" "MSS 1436 CSUM ok"

rc "$SOCK" show interfaces 2>&1 | awk '$1=="gre0"' | grep -qw 1476 && pass "show interfaces gives the tunnel's mtu as 1476" || fail "show interfaces does not show 1476 for gre0: $(rc "$SOCK" show interfaces 2>&1 | awk '$1=="gre0"')"

section "mtu 1380 set by a commit: 1340"
expect_ok "set interfaces gre0 mtu 1380" rc "$SOCK" set interfaces gre0 mtu 1380
commit_ok "committed"
expect "into the tunnel" "$(syn $T-ha 10.1.0.1 8003 $T-l gre1)" "MSS 1340 CSUM ok"

section "the mtu deleted by a commit: the tunnel's default again, 1436 (not 1460)"
expect_ok "delete interfaces gre0 mtu" rc "$SOCK" delete interfaces gre0 mtu
commit_ok "committed"
expect "into the tunnel" "$(syn $T-ha 10.1.0.1 8004 $T-l gre1)" "MSS 1436 CSUM ok"
expect "out of the tunnel" "$(syn $T-l 10.0.0.10 8005 $T-ha eth0)" "MSS 1436 CSUM ok"

section "a commit that sets the mtu and then fails is undone: still 1436"
# The mtu step is applied, then the geoip database, which is not there, fails the commit.
mkconf "geoip { country-database /nonexistent/e558.mmdb; }" "mtu 1380;" "tcp-mss 1200;" >"$RUNDIR/bad.conf"
expect_ok "loaded a candidate with mtu 1380 and a geoip database that does not exist" rc "$SOCK" config load "$RUNDIR/bad.conf"
rc "$SOCK" show diff 2>&1 | grep -qE "mtu gre0.*1380" && pass "the plan has the mtu change" || fail "the plan has no mtu change"
rc "$SOCK" show diff 2>&1 | grep -qE "tcp-mss ${T}a.*1200" && pass "the plan has a tcp-mss 1200 on the inside interface" || fail "the plan has no tcp-mss change"
# It has to fail in the APPLY, at the geoip step: a commit refused before anything was applied
# would leave 1436 too, and prove nothing about the undo.
if o=$(rc "$SOCK" commit 2>&1); then fail "the commit with a missing geoip database succeeded: the revert is not tested"
elif echo "$o" | grep -q "apply system geoip"; then pass "the commit failed in the apply, at the geoip step"
else fail "the commit failed, but not at the geoip step: $(echo "$o" | tail -1 | cut -c1-90)"; fi
rc "$SOCK" discard >/dev/null 2>&1
expect "into the tunnel, after the undo" "$(syn $T-ha 10.1.0.1 8006 $T-l gre1)" "MSS 1436 CSUM ok"

section "the counter"
c=$(rc "$SOCK" show counters 2>&1) && pass "show counters answers" || fail "show counters failed"
n=$(echo "$c" | awk '/tcp-mss clamped/{print $3}')
[ "${n:-0}" -ge 6 ] && pass "tcp-mss clamped counts the SYNs lowered ($n)" || fail "tcp-mss clamped is '${n:-absent}', want at least 6"
echo "$c" | grep -qiE "panic.*[1-9]" && fail "panics nonzero" || pass "panics counter is zero"
finish
