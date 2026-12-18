#!/usr/bin/env bash
# 539 - The route to the DHCP server has two next hops, and only one of them
# is on the client's link.
#
#   LAN host 10.0.1.10 -- e539l 10.0.1.1/24 [Teraplane] e539w (dhcp) -- eth0 192.0.2.1/24 [relay, AS 65010] eth1 198.51.100.1/24 -- 198.51.100.10 [server]
#                                           [Teraplane] e539a 10.9.0.1/24 -- eth0 10.9.0.2/24 [other, AS 65020]
#
# 537 with a second way to the server's network. The relay and the other
# router both announce 198.51.100.0/24 by eBGP, and with `multipath;` the
# route has both next hops: a forwarded packet takes one or the other by its
# flow. The other router has no route on to the server: what leaves that way
# is lost. (BGP, because a static route cannot name a next hop in a network
# that is leased.) The server leases one address, 192.0.2.52, so the client's
# flow to the server is the same in every run, and the relay knows where to
# open its BGP session.
#
# What it holds Teraplane to:
#   - the renewal at T1 leaves by the client's own interface, as a unicast
#     frame to the relay's MAC, whichever next hop a forwarded packet of the
#     same flow would take: the server acks it at T1, and no copy of it is
#     seen on the other link;
#   - so does the DHCPRELEASE, when dhcp is deleted by commit.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
LEASE=${LEASE:-192.0.2.52}
DHCP_LOW=$LEASE DHCP_HIGH=$LEASE
T=e539
SOCK="$RUNDIR/$T.sock"
DSRV=198.51.100.10

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p; nsadd $T-s; nsadd $T-b
vlink ${T}w $T-p eth0
vlink ${T}a $T-b eth0
ip -n $T-b addr add 10.9.0.2/24 dev eth0
ip -n $T-p addr add $DHCP_GW/24 dev eth0
ip -n $T-p link add eth1 type veth peer name eth0 netns $T-s
ip -n $T-p link set eth1 up
ip -n $T-p addr add 198.51.100.1/24 dev eth1
ip netns exec $T-p sysctl -qw net.ipv4.ip_forward=1
ip -n $T-s link set eth0 up
ip -n $T-s addr add $DSRV/24 dev eth0
ip -n $T-s route add default via 198.51.100.1

DNSMASQ_LOG="$RUNDIR/dnsmasq.log"; : >"$DNSMASQ_LOG"
ip netns exec $T-s /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --user=root \
	--interface=eth0 --bind-interfaces --dhcp-authoritative \
	--dhcp-range=$DHCP_LOW,$DHCP_HIGH,255.255.255.0,2m --dhcp-option=option:router,$DHCP_GW \
	--dhcp-leasefile="$RUNDIR/dnsmasq.leases" --pid-file="$RUNDIR/dnsmasq.pid" \
	--log-dhcp --log-facility="$DNSMASQ_LOG" >"$RUNDIR/dnsmasq.out" 2>&1 &
_PIDS+=("$!")
ip netns exec $T-p /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --user=root \
	--interface=eth0 --bind-interfaces --dhcp-relay=$DHCP_GW,$DSRV \
	--pid-file="$RUNDIR/relay.pid" --log-dhcp --log-facility="$RUNDIR/relay.log" >"$RUNDIR/relay.out" 2>&1 &
_PIDS+=("$!")
wait_for 5 grep -q "DHCP, IP range" "$DNSMASQ_LOG" || { fail "the server did not start: $(tail -3 "$RUNDIR/dnsmasq.out" "$DNSMASQ_LOG")"; finish; exit 1; }
wait_for 5 grep -q "DHCP relay" "$RUNDIR/relay.log" || { fail "the relay did not start: $(tail -3 "$RUNDIR/relay.out" "$RUNDIR/relay.log")"; finish; exit 1; }

cat >"$RUNDIR/teraplane.conf" <<EOF2
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    ${T}a { driver afpacket; address 10.9.0.1/24; }
    ${T}w { driver afpacket; dhcp; }
}
routing {
    table main {
    }
    bgp {
        local-as 65000;
        router-id 10.0.1.1;
        multipath;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor $DHCP_GW { peer-as 65010; local-address 10.0.1.1; import all-in; }
        neighbor 10.9.0.2 { peer-as 65020; import all-in; }
    }
}
EOF2
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
C=${T}w
peer() { # <ns> <router-id> <as> <our address> [bird neighbor options]
	cat >"$RUNDIR/bird-$1.conf" <<EOF2
router id $2;
protocol device { }
protocol static { ipv4; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 65000; ${5:-}
                    ipv4 { import none; export where source = RTS_STATIC; }; }
EOF2
	ip netns exec "$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 &
	_PIDS+=($!)
}
# The session with the relay is from the LAN address: a BGP session cannot be
# sourced from a leased address. The relay reaches it through the lease.
ip -n $T-p route replace 10.0.1.0/24 via $LEASE
peer $T-p $DHCP_GW 65010 10.0.1.1 "multihop 2; source address $DHCP_GW;"
peer $T-b 10.9.0.2 65020 10.9.0.1

section "the lease, and the two ways to the server"
expect_eventually "$C is bound" 30 dhcp_is "$SOCK" $C bound
secs=$(date +%s)
addr=$(dhcp_field "$SOCK" $C address); a=${addr%/*}
[ "$(dhcp_field "$SOCK" $C server)" = $DSRV ] && pass "its server is $DSRV, behind the relay" || fail "its server is [$(dhcp_field "$SOCK" $C server)], want $DSRV"
PMAC=$(ip -n $T-p -br link show eth0 | awk '{print $3}')
[ "$a" = "$LEASE" ] && pass "its address is the one the server has, $LEASE" || fail "its address is [$a], want $LEASE"
# The route's own row, and no other: a neighbor row of 192.0.2.1 under it is
# not a next hop.
row() { rc "$SOCK" show routes | grep "^198\.51\.100\.0/24 "; }
up() { rc "$SOCK" show bgp | grep -Eq "^$1 +$2 .*ESTABLISHED"; }
both() {
	local o; o=$(row)
	up 10.9.0.2 65020 && up "$DHCP_GW" 65010 && [ "$(wc -l <<<"$o")" = 1 ] \
		&& grep -Eq "[ ,]10\.9\.0\.2[ ,]" <<<"$o" && grep -Eq "[ ,]192\.0\.2\.1[ ,]" <<<"$o" && grep -q "(ecmp)" <<<"$o"
}
expect_eventually "both BGP sessions are up and 198.51.100.0/24 has two next hops" 45 both
routes=$(row)
info "show routes: $(tr -s ' ' <<<"$routes" | paste -sd';' -)"

section "the renewal at T1 leaves by $C, to the relay's MAC"
n=$(acks)
capture $T-p eth0 "udp dst port 67" "$RUNDIR/own.pcap"; OWN=$_CAP_PID
capture $T-b eth0 "udp dst port 67" "$RUNDIR/other.pcap"; OTH=$_CAP_PID
wait_for 80 more_acks "$n"
secs=$(($(date +%s) - secs))
[ "$(acks)" -gt "$n" ] && pass "the server acked a second request, $secs s after the first" || fail "no second DHCPACK in 80 s"
[ "$secs" -ge 50 ] && [ "$secs" -le 70 ] && pass "at T1: $secs s (want 50 to 70)" || fail "the renewal was acked $secs s after the lease, want 50 to 70 (T2 is at 105)"
sleep 0.5
dhcp_is "$SOCK" $C bound && [ "$(dhcp_field "$SOCK" $C address)" = "$addr" ] && pass "$C is still bound to $addr" || fail "after the renewal: [$(dhcp_field "$SOCK" $C state)] [$(dhcp_field "$SOCK" $C address)]"
[ "$(dhcp_field "$SOCK" $C expiresIn)" -ge 110 ] && pass "the lease runs from the renewal: expires in $(dhcp_field "$SOCK" $C expiresIn) s" || fail "the lease expires in [$(dhcp_field "$SOCK" $C expiresIn)] s after the renewal"

section "dhcp deleted by commit: the release leaves by $C too"
expect_ok "delete interfaces $C dhcp; commit" set_commit "$SOCK" delete interfaces $C dhcp
expect_eventually "the server logged a DHCPRELEASE of $a" 5 grep -q "DHCPRELEASE(.*) $a " "$DNSMASQ_LOG"
sleep 0.5
for p in $OWN $OTH; do kill $p 2>/dev/null; wait $p 2>/dev/null; done
REN=$(tcpdump -e -n -r "$RUNDIR/own.pcap" "src host $a and dst host $DSRV" 2>/dev/null)
info "from $a to $DSRV on $C's link: $(sed 's/, ethertype.*: \([0-9.]* > [0-9.]*\).*/ \1/' <<<"$REN" | head -3 | paste -sd';' -)"
[ "$(grep -ci "> $PMAC" <<<"$REN")" -ge 2 ] && ! grep -qi "ff:ff:ff:ff:ff:ff" <<<"$REN" \
	&& pass "the renewal and the release went to the relay's MAC, $PMAC, as unicast frames" \
	|| fail "want two unicast frames from $a to $DSRV for $PMAC on $C's link, got: $REN"
STRAY=$(tcpdump -e -n -r "$RUNDIR/other.pcap" 2>/dev/null)
[ -z "$STRAY" ] && pass "nothing for UDP port 67 left by ${T}a" || fail "DHCP on the other link: $(head -3 <<<"$STRAY")"
finish
