#!/usr/bin/env bash
# 488 - A twin's carrier follows its interface's link.
#
# A TAP has no cable. A twin was created up with its carrier on and stayed
# that way, so when the port lost its link the routing daemon on the twin saw
# nothing: the BGP session stayed Established and its routes stayed installed
# until the hold timer ran out. With the default timers that is three minutes
# of traffic sent into a dead link, with a backup path configured and idle.
#
#   peer A (FRR bgpd AS 65001, announces 198.51.100.64/28)
#     eth0 10.48.0.2 --e488a [linux-cp, and a VLAN 100 twin]--+
#                                                             Teraplane --e488c-- host 10.48.9.2
#   peer B (no routing protocol, the backup)                  |  (FRR zebra + bgpd + staticd on the twins)
#     eth0 10.48.1.2 --e488b [linux-cp]-----------------------+
#
# The router learns the prefix from A over eBGP (keepalive 60, hold 180) and
# has a floating static to B at distance 200. Both peers own 198.51.100.65, so
# the peer that counts the host's pings is the one the router forwards to.
#
# The link to A is taken down at A's end, as a pulled cable or a dead peer
# port is. The twin must lose its carrier, the session must drop at once
# rather than after the hold time, and the pings must move to B.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-300}
source "$(dirname "$0")/../lib/common.sh"
for d in zebra bgpd staticd; do [ -x /usr/lib/frr/$d ] || { echo "SKIP: FRR $d not installed (apt install frr)"; exit $E2E_SKIP; }; done
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit $E2E_SKIP; }
frr_own_instance zebra bgpd staticd
T=e488
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"; TAPV="lcp-${T}a.100"; TAPB="lcp-${T}b"
PFX=198.51.100.64/28; PFXRE='198\.51\.100\.64/28'; SVC=198.51.100.65
FRR=/run/frr-${T}r; FRP=/run/frr-${T}p
frr_stop() { local d f; for d in "$FRR" "$FRP"; do for f in "$d"/*.pid; do [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null; done; done; }
frr_stop; rm -rf "${FRR:?}" "${FRP:?}"; mkdir -p "$FRR" "$FRP"; chown frr:frr "$FRR" "$FRP"
vr() { vtysh --vty_socket "$FRR" -c "$1" 2>/dev/null; }
fib() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
fib_via() { fib | grep -E "^$PFXRE" | grep -qE "[[:space:]]$1[[:space:]]"; }
established() { vr "show bgp neighbors 10.48.0.2" | grep -q "BGP state = Established"; }
not_established() { vr "show bgp neighbors 10.48.0.2" | grep "BGP state = " | grep -qv Established; }
# link flags and state as `ip` prints them
flags() { ip -o link show "$1" 2>/dev/null | sed -E 's/^[^<]*<([^>]*)>.* state ([A-Z]+) .*/\1 \2/'; }
no_carrier() { flags "$1" | grep -q "NO-CARRIER"; }
has_carrier() { flags "$1" | grep -q "LOWER_UP"; }
state_is() { [ "$(flags "$1" | awk '{print $2}')" = "$2" ]; }
# echo requests a namespace has answered
echos() { ip netns exec "$1" awk '/^Icmp:/ { if (!c) { for (i = 1; i <= NF; i++) if ($i == "InEchos") c = i } else print $c }' /proc/net/snmp; }
# ping_to <desc> <want A> <want B> : ten pings from the host, and who answered
ping_to() {
	local a0 b0 a b got
	a0=$(echos $T-p); b0=$(echos $T-q)
	got=$(ip netns exec $T-h ping -c 10 -i 0.1 -W 1 $SVC 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p')
	a=$(( $(echos $T-p) - a0 )); b=$(( $(echos $T-q) - b0 ))
	if [ "${got:-0}" = 10 ] && [ "$a" = "$2" ] && [ "$b" = "$3" ]; then pass "$1 (10 of 10 answered: A $a, B $b)"
	else fail "$1 (${got:-0} of 10 answered: A $a, B $b; want A $2, B $3)"; fi
}

section "Topology: a BGP peer and a backup peer, each on a linux-cp interface"
nsadd $T-p; vlink ${T}a $T-p eth0
innns $T-p ip addr add 10.48.0.2/24 dev eth0
innns $T-p ip addr add $SVC/32 dev lo
nsadd $T-q; vlink ${T}b $T-q eth0
innns $T-q ip addr add 10.48.1.2/24 dev eth0
innns $T-q ip addr add $SVC/32 dev lo
innns $T-q ip route add 10.48.9.0/24 via 10.48.1.1
nsadd $T-h; vlink ${T}c $T-h eth0
innns $T-h ip addr add 10.48.9.2/24 dev eth0; innns $T-h ip route add default via 10.48.9.1
# The wire ends are Teraplane's: the host kernel must neither answer ARP on
# them nor forward what it also receives there (it would, over the twins'
# routes, and the peer would count every packet twice).
for i in ${T}a ${T}b ${T}c; do
	ip link set $i arp off 2>/dev/null
	sysctl -qw net.ipv4.conf.$i.forwarding=0 net.ipv4.conf.$i.rp_filter=1 net.ipv6.conf.$i.disable_ipv6=1 2>/dev/null
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a {
        driver afpacket;
        address 10.48.0.1/24;
        linux-cp on;
        vlan 100 { address 10.48.2.1/24; linux-cp on; }
    }
    ${T}b { driver afpacket; address 10.48.1.1/24; linux-cp on; }
    ${T}c { driver afpacket; address 10.48.9.1/24; }
}
routing { table main { } }
EOF

section "a twin is created saying what the link says: peer A's end is down at start"
innns $T-p ip link set eth0 down
wait_for 5 no_carrier ${T}a || info "setup: ${T}a still has carrier: $(flags ${T}a)"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
wait_for 6 ip link show "$TAPV"
ip link show "$TAPA" >/dev/null 2>&1 && ip link show "$TAPV" >/dev/null 2>&1 && ip link show "$TAPB" >/dev/null 2>&1 \
  && pass "the three twins exist ($TAPA, $TAPV, $TAPB)" || { fail "twins missing"; ip -br link | grep lcp- | sed 's/^/  /'; finish; exit 1; }
no_carrier "$TAPA" && pass "$TAPA is up with no carrier: <$(flags $TAPA)>" || fail "$TAPA has carrier while ${T}a has no link: <$(flags $TAPA)>"
flags "$TAPA" | grep -qE "(^|,)UP(,| )" && pass "$TAPA is still administratively up" || fail "$TAPA was set down: <$(flags $TAPA)>"
grep -E "interface mirrored to a Linux TAP.*iface=${T}a " "$LASTLOG" | grep -q "carrier=false" \
  && pass "the log says $TAPA was created without carrier" || fail "the log does not say $TAPA was created without carrier"
has_carrier "$TAPB" && pass "$TAPB, whose link is up, has carrier" || fail "$TAPB has no carrier: <$(flags $TAPB)>"
innns $T-p ip link set eth0 up
expect_eventually "peer A's end comes up: $TAPA gets its carrier" 3 has_carrier "$TAPA"
expect_eventually "the VLAN twin $TAPV follows" 3 has_carrier "$TAPV"
# the route to the host is added now: bringing the link down flushed it
innns $T-p ip route replace 10.48.9.0/24 via 10.48.0.1

section "FRR on the twins: eBGP to A with a 180 s hold time, a floating static to B"
printf 'log file %s/zebra.log\n' "$FRR" >"$FRR/zebra.conf"
cat >"$FRR/bgpd.conf" <<EOF
log file $FRR/bgpd.log
router bgp 65000
 bgp router-id 10.48.0.1
 no bgp ebgp-requires-policy
 timers bgp 60 180
 neighbor 10.48.0.2 remote-as 65001
 neighbor 10.48.0.2 timers connect 2
EOF
cat >"$FRR/staticd.conf" <<EOF
log file $FRR/staticd.log
ip route $PFX 10.48.1.2 200
EOF
printf 'log file %s/zebra.log\n' "$FRP" >"$FRP/zebra.conf"
cat >"$FRP/bgpd.conf" <<EOF
log file $FRP/bgpd.log
router bgp 65001
 bgp router-id 10.48.0.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 timers bgp 60 180
 neighbor 10.48.0.1 remote-as 65000
 neighbor 10.48.0.1 timers connect 2
 address-family ipv4 unicast
  network $PFX
 exit-address-family
EOF
chown frr:frr "$FRR"/*.conf "$FRP"/*.conf
frr_start() { # <dir> <bgp listen address> <netns or ""> <daemon>...
	local d=$1 l=$2 pre=() x f; [ -n "$3" ] && pre=(ip netns exec "$3"); shift 3
	"${pre[@]}" /usr/lib/frr/zebra -d -f "$d/zebra.conf" -i "$d/zebra.pid" -z "$d/zserv.api" --vty_socket "$d" -P 0 2>"$d/zebra.err"
	wait_for 5 test -S "$d/zserv.api"
	for x in "$@"; do
		local extra=(); [ "$x" = bgpd ] && extra=(-l "$l")
		"${pre[@]}" /usr/lib/frr/$x -d -f "$d/$x.conf" -i "$d/$x.pid" -z "$d/zserv.api" --vty_socket "$d" -P 0 "${extra[@]}" 2>"$d/$x.err"
		wait_for 5 test -f "$d/$x.pid"
	done
	# The daemons detach: tell the harness, or an aborted lab leaves them
	# running in the root namespace with routes installed.
	for f in "$d"/*.pid; do [ -f "$f" ] && _PIDS+=("$(cat "$f")"); done
}
frr_start "$FRR" 10.48.0.1 "" bgpd staticd
frr_start "$FRP" 10.48.0.2 $T-p bgpd
[ -f "$FRR/zebra.pid" ] && [ -f "$FRR/bgpd.pid" ] && [ -f "$FRR/staticd.pid" ] && [ -f "$FRP/zebra.pid" ] && [ -f "$FRP/bgpd.pid" ] \
  && pass "zebra, bgpd and staticd run on the twins; zebra and bgpd on peer A" \
  || { fail "FRR did not start"; cat "$FRR"/*.err "$FRP"/*.err 2>/dev/null | sed 's/^/  /'; frr_stop; finish; exit 1; }
expect_eventually "the BGP session to A is Established" 60 established
expect_eventually "$PFX is forwarded to A (10.48.0.2), the BGP route" 20 fib_via 10.48.0.2
ping_to "the host's pings are answered by A" 10 0

section "the link to A goes down at A's end"
innns $T-p ip link set eth0 down
expect_eventually "$TAPA loses its carrier" 3 no_carrier "$TAPA"
DOWN_MS=$WAIT_ELAPSED_MS
expect_eventually "the VLAN twin $TAPV reads LOWERLAYERDOWN" 3 state_is "$TAPV" LOWERLAYERDOWN
has_carrier "$TAPB" && pass "$TAPB keeps its carrier" || fail "$TAPB lost its carrier: <$(flags $TAPB)>"
expect_eventually "the BGP session leaves Established at once (the hold time is 180 s)" 8 not_established
expect_eventually "$PFX is forwarded to B (10.48.1.2), the floating static" 8 fib_via 10.48.1.2
ping_to "the host's pings are answered by B" 0 10
grep -E "twin carrier follows the interface's link.*iface=${T}a " "$LASTLOG" | grep -q "carrier=false" \
  && pass "the log names the interface and the netdev the carrier was taken from" || fail "no log line for the carrier change"
info "carrier loss reached the twin in ${DOWN_MS} ms"

section "the link to A comes back"
innns $T-p ip link set eth0 up
innns $T-p ip route replace 10.48.9.0/24 via 10.48.0.1
expect_eventually "$TAPA has its carrier again" 3 has_carrier "$TAPA"
expect_eventually "the VLAN twin $TAPV is UP again" 3 state_is "$TAPV" UP
expect_eventually "the BGP session is Established again" 60 established
expect_eventually "$PFX is forwarded to A again" 20 fib_via 10.48.0.2
ping_to "the host's pings are answered by A again" 10 0

section "the router's own end of the link is set down"
ip link set ${T}a down
expect_eventually "$TAPA loses its carrier" 3 no_carrier "$TAPA"
expect_eventually "the BGP session leaves Established at once" 8 not_established
expect_eventually "$PFX is forwarded to B" 8 fib_via 10.48.1.2
ip link set ${T}a up
expect_eventually "set up again: $TAPA has its carrier" 3 has_carrier "$TAPA"
expect_eventually "the BGP session is Established again" 60 established
expect_eventually "$PFX is forwarded to A again" 20 fib_via 10.48.0.2

section "healthy"
kill -0 "$LASTPID" 2>/dev/null && pass "the daemon is still running" || fail "the daemon exited"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
frr_stop
finish
