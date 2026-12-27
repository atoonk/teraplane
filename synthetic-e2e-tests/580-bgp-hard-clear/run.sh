#!/usr/bin/env bash
# 580 - `clear bgp neighbor` ends the session a neighbor has, and a new one
# comes up: an established session, and one that is stuck connecting.
#
#   BIRD A 65010 10.0.0.10 --veth-- e580a 10.0.0.1 (Teraplane 65001)
#   BIRD B 65020 10.0.1.10 --veth-- e580b 10.0.1.1
#   FRR  F 65030 203.0.113.9 (loopback) -- e580-m -- e580m 10.0.2.1
#
#   - A established and cleared: A is sent Administrative Reset with the reason,
#     its route and the traffic to it are gone, and both are back by themselves
#     within RETURN_BOUND_S (the speaker waits 30 s after a reset). B's session
#     never bounces, and no packet from A's side to B's prefix is lost.
#   - F is one router away and starts without ebgp-multihop: what it sends has a
#     TTL of 1 and never arrives, and Teraplane waits in OPENSENT for an OPEN.
#     ebgp-multihop added on F, a clear brings the session and the traffic up
#     within LATE_BOUND_S. Without the clear that takes minutes.
# The clear used to do nothing to a session that was not shut down.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-300}
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
[ -x /usr/lib/frr/bgpd ] || { echo "SKIP: FRR not installed (apt install frr)"; exit $E2E_SKIP; }
frr_own_instance zebra bgpd
T=e580
SOCK="$RUNDIR/$T.sock"
RETURN_BOUND_S=${RETURN_BOUND_S:-45}
LATE_BOUND_S=${LATE_BOUND_S:-10}
PA=10.0.0.10 PB=10.0.1.10 PF=203.0.113.9
NETA=192.0.2.0/24 NETB=198.51.100.0/24 NETF=198.18.40.0/24

section "Topology: two directly connected BIRDs, and an FRR one router away"
nsadd $T-ra; nsadd $T-rb; nsadd $T-m; nsadd $T-f
vlink ${T}a $T-ra eth0
vlink ${T}b $T-rb eth0
vlink ${T}m $T-m eth0
innns $T-ra ip addr add $PA/24 dev eth0
innns $T-ra ip addr add 192.0.2.1/24 dev eth0
innns $T-ra ip route add default via 10.0.0.1
innns $T-rb ip addr add $PB/24 dev eth0
innns $T-rb ip addr add 198.51.100.1/24 dev eth0
innns $T-rb ip route add default via 10.0.1.1
ip -n $T-m link add eth1 type veth peer name eth0 netns $T-f
ip -n $T-m link set eth1 up; ip -n $T-f link set eth0 up
innns $T-m sysctl -qw net.ipv4.ip_forward=1
innns $T-m ip addr add 10.0.2.10/24 dev eth0
innns $T-m ip addr add 10.98.0.1/30 dev eth1
innns $T-m ip route add default via 10.0.2.1
innns $T-m ip route add $PF/32 via 10.98.0.2
innns $T-m ip route add $NETF via 10.98.0.2
innns $T-f ip addr add 10.98.0.2/30 dev eth0
innns $T-f ip addr add $PF/32 dev lo
innns $T-f ip addr add 198.18.40.1/24 dev lo
innns $T-f ip route add default via 10.98.0.1

bird_conf() { # <rid> <as> <peer> <prefix it announces>
	cat <<CONF
router id $1;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as $2;
    neighbor $3 as 65001;
    hold time 90;
    ipv4 { import all; export filter { if net = $4 then accept; reject; }; };
}
CONF
}
bird_conf $PA 65010 10.0.0.1 $NETA >"$RUNDIR/birda.conf"
bird_conf $PB 65020 10.0.1.1 $NETB >"$RUNDIR/birdb.conf"

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
    ${T}m { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main { route $PF/32 { next-hop 10.0.2.10; } }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor $PA { peer-as 65010; import accept-all; }
        neighbor $PB { peer-as 65020; import accept-all; }
        neighbor $PF { peer-as 65030; local-address 10.0.2.1; import accept-all; }
    }
}
CONF

# FRR in the foreground, with its files where its own user can reach them.
FD=/run/frr-$T
rm -rf "${FD:?}"; mkdir -p "$FD"
trap '_cleanup; rm -rf "${FD:?}"' EXIT
: >"$FD/zebra.conf"
cat >"$FD/bgpd.conf" <<CONF
router bgp 65030
 bgp router-id $PF
 no bgp ebgp-requires-policy
 neighbor 10.0.2.1 remote-as 65001
 neighbor 10.0.2.1 update-source $PF
 neighbor 10.0.2.1 timers connect 5
 address-family ipv4 unicast
  network $NETF
 exit-address-family
CONF
chown -R frr:frr "$FD"
frr() { # <daemon>
	innns $T-f "/usr/lib/frr/$1" -f "$FD/$1.conf" -i "$FD/$1.pid" -z "$FD/zserv.api" --vty_socket "$FD" -P 0 >"$RUNDIR/$1.log" 2>&1 & _PIDS+=($!)
	wait_for 10 test -S "$FD/$1.vty" || { fail "FRR's $1 did not start"; sed 's/^/  /' "$RUNDIR/$1.log"; finish; exit 1; }
}

plain() { sed 's/\x1b\[[0-9;]*m//g'; }
session() { rc "$SOCK" show bgp 2>/dev/null | plain | awk -v n="$1" '$1 == n {print $4}'; }
session_is() { [ "$(session "$1")" = "$2" ]; }
# Whether the RIB has a BGP route for a prefix. An answer that is the RIB's has
# B's connected subnet in it: only then is a route not being there an answer.
rib_has() {
	local o; o=$(rc "$SOCK" show rib 2>/dev/null | plain) || return 2
	grep -qE "^10\.0\.1\.0/24 +connected" <<<"$o" || return 2
	grep -qE "^${1//./\\.} +bgp" <<<"$o"
}
rib_lacks() { rib_has "$1"; [ $? -eq 1 ]; }
reaches() { innns "$1" ping -c1 -W1 "$2"; }
b_since() { innns $T-rb birdc -s "$RUNDIR/birdb.ctl" show protocols teraplane 2>/dev/null | awk '$1 == "teraplane" {print $5, $6}'; }
# OPENs from an address in a capture.
opens() { tcpdump -nr "$1" -v "src host $2" 2>/dev/null | grep -c "Open Message"; }

section "A and B established, their prefixes forwarded to"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
capture $T-ra eth0 "tcp port 179" "$RUNDIR/a.pcap"
innns $T-ra bird -f -c "$RUNDIR/birda.conf" -s "$RUNDIR/birda.ctl" >"$RUNDIR/birda.log" 2>&1 & _PIDS+=($!)
innns $T-rb bird -f -c "$RUNDIR/birdb.conf" -s "$RUNDIR/birdb.ctl" >"$RUNDIR/birdb.log" 2>&1 & _PIDS+=($!)
frr zebra
frr bgpd
expect_eventually "session to A" 60 session_is $PA ESTABLISHED
expect_eventually "session to B" 60 session_is $PB ESTABLISHED
expect_eventually "A's prefix in the RIB" 10 rib_has $NETA
expect_eventually "B's prefix in the RIB" 10 rib_has $NETB
expect_eventually "a ping from B's side to A's prefix" 10 reaches $T-rb 192.0.2.1
expect_eventually "a ping from A's side to B's prefix" 10 reaches $T-ra 198.51.100.1
B_SINCE=$(b_since)
[ -n "$B_SINCE" ] && info "BIRD B: session Established since $B_SINCE" || fail "BIRD B does not say since when its session is up"

# B's session is checked against $B_SINCE below.
rc "$SOCK" clear bgp neighbor $PB soft 2>&1 | grep -q "no session reset" && pass "soft without the dash is soft" || fail "clear $PB soft did not say that it kept the session"

section "clear of the established neighbor A"
# Not innns: PING is the ping's own pid, which is what answers the SIGINT.
ip netns exec $T-ra ping -i 0.05 198.51.100.1 >"$RUNDIR/ping.log" 2>&1 & PING=$!; _PIDS+=($PING)
START=$(date +%s%N)
OUT=$(rc "$SOCK" clear bgp neighbor $PA 2>&1)
info "$OUT"
grep -q "session reset requested" <<<"$OUT" && pass "the clear says it asked for a reset" || fail "the clear says: $OUT"
expect_eventually "A's route withdrawn" 5 rib_lacks $NETA
expect_fail "no ping reaches A's prefix" reaches $T-rb 192.0.2.1
expect_eventually "A's session back by itself" "$RETURN_BOUND_S" session_is $PA ESTABLISHED
session_is $PA ESTABLISHED && info "clear to established: $((($(date +%s%N) - START) / 1000000)) ms"
expect_eventually "A's prefix in the RIB again" 5 rib_has $NETA
expect_eventually "a ping from B's side to A's prefix again" 5 reaches $T-rb 192.0.2.1
stop_capture
NOTE=$(tcpdump -nr "$RUNDIR/a.pcap" -vv "src host 10.0.0.1" 2>/dev/null | grep -A2 "Notification Message")
grep -qE "Cease \(6\).*Administrative Reset \(4\)" <<<"$NOTE" && pass "A was sent Cease, Administrative Reset" || fail "the notification sent to A: '$NOTE'"
grep -aq "cleared by the operator" "$RUNDIR/a.pcap" && pass "with the reason in it" || fail "the reason was not sent"
N=$(opens "$RUNDIR/a.pcap" 10.0.0.1)
[ "$N" -ge 2 ] && pass "Teraplane opened a second session to A ($N OPENs)" || fail "$N OPENs sent to A, want 2 or more"
kill -INT $PING; wait $PING 2>/dev/null
LOSS=$(grep "packets transmitted" "$RUNDIR/ping.log")
grep -q " 0% packet loss" <<<"$LOSS" && pass "nothing lost to B's prefix meanwhile: $LOSS" || fail "traffic to B's prefix: $LOSS"
[ -n "$B_SINCE" ] && [ "$(b_since)" = "$B_SINCE" ] && pass "BIRD B: its session is the one from the start ($B_SINCE)" ||
	fail "BIRD B: session since '$(b_since)', was '$B_SINCE'"

section "clear of a neighbor stuck in OPENSENT: ebgp-multihop added late on F"
expect_eventually "Teraplane waits for F's OPEN" 60 session_is $PF OPENSENT
expect_ok "no route of F's" rib_lacks $NETF
vtysh --vty_socket "$FD" -c "configure terminal" -c "router bgp 65030" -c "neighbor 10.0.2.1 ebgp-multihop" >"$RUNDIR/vtysh.log" 2>&1 ||
	fail "FRR refused ebgp-multihop: $(cat "$RUNDIR/vtysh.log")"
START=$(date +%s%N)
OUT=$(rc "$SOCK" clear bgp neighbor $PF 2>&1)
info "$OUT"
grep -q "connection attempt restarted" <<<"$OUT" && pass "the clear says it restarted the attempt" || fail "the clear says: $OUT"
expect_eventually "session to F" "$LATE_BOUND_S" session_is $PF ESTABLISHED
session_is $PF ESTABLISHED && info "clear to established: $((($(date +%s%N) - START) / 1000000)) ms"
expect_eventually "F's prefix in the RIB" 5 rib_has $NETF
expect_eventually "a ping from B's side to F's prefix" 5 reaches $T-rb 198.18.40.1
session_is $PA ESTABLISHED && pass "A's session is up" || fail "A is $(session $PA)"
[ -n "$B_SINCE" ] && [ "$(b_since)" = "$B_SINCE" ] && pass "BIRD B: its session is still the one from the start" ||
	fail "BIRD B: session since '$(b_since)', was '$B_SINCE'"

section "healthy"
panics=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['panics'])" 2>/dev/null)
[ "$panics" = 0 ] && pass "panics counter is zero" || fail "panics counter: '$panics'"
finish
