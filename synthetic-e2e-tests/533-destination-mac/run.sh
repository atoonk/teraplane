#!/usr/bin/env bash
# 533 - A router takes a frame only when it is for the router's MAC.
#
#        host 192.0.2.10         vhost 203.0.113.10 (VLAN 100)
#             |                    |
#            ---------------------------- LAN: a switch that floods
#             |              |
#        r1 .2            r2 .3
#             |              |
#            ---------------------------- uplink LAN: floods as well
#                   |
#                 server 198.51.100.10
#
# Both LANs are bridges with learning off, so every frame reaches every port,
# the way a switch treats a destination it has not learned (after a reboot,
# a topology change, an expired entry, or a host that only ever receives).
# The hosts use r1 as their gateway. r2 sees every one of their frames,
# addressed to r1.
#
# What it holds Teraplane to:
#   - a packet a host sends through r1 arrives once, and its answer once:
#     IPv4, IPv6, on a VLAN, and TCP. r2 drops its copy and counts it
#     (not-our-mac). The capture on the server shows each echo request once,
#     from r1's MAC, and none from r2's;
#   - a ping of r1's own address is answered once;
#   - r2 still routes what is sent to r2's MAC;
#   - a frame for a MAC neither router has is dropped by both, and so is one
#     for the MAC of a virtual router that neither runs;
#   - the same after a commit that adds a VLAN to both routers;
#   - with linux-cp on, the same, and the twins still answer;
#   - the contrast: r2 started with TERAPLANE_ACCEPT_ANY_MAC=1 takes them
#     all, and every ping is answered four times. The lab can fail.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e533
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
SRV4=198.51.100.10 SRV6=2001:db8:2::10
BOGUS=02:de:ad:00:00:01

# png <ns> <dst> [count] : "<replies> replies <duplicates> duplicates"
png() {
	ip netns exec "$1" ping -n -c "${3:-20}" -i 0.05 -W 1 $2 2>&1 | awk '
		/packets transmitted/ { d = 0; for (i = 1; i <= NF; i++) if ($i ~ /duplicates/) d = $(i-1); gsub(/\+/, "", d); print $4 " replies " d+0 " duplicates"; f = 1 }
		END { if (!f) print "no summary" }'
}
is() { if [ "$2" = "$3" ]; then pass "$1: $2"; else fail "$1: got '$2', want '$3'"; fi; }
drops() { rc "$1" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1 == "drop" && $2 == "not-our-mac" { n = $3 } END { print n + 0 }'; }
# frames <pcap> <filter> : how many frames of a capture match
# A filter tcpdump cannot apply to a saved file prints "error", never a count.
frames() {
	local out
	out=$(tcpdump -n -e -r "$1" $2 2>&1 >/dev/null | grep -v '^reading from file')
	[ -z "$out" ] || { echo "error: $out"; return; }
	tcpdump -n -e -r "$1" $2 2>/dev/null | wc -l
}
once() { # <what> : every flow through r1 arrives once
	is "$1: host to server, IPv4" "$(png $T-h $SRV4)" "20 replies 0 duplicates"
	is "$1: host to server, IPv6" "$(png $T-h $SRV6)" "20 replies 0 duplicates"
	is "$1: host on VLAN 100 to server, IPv4" "$(png $T-v $SRV4)" "20 replies 0 duplicates"
	is "$1: host on VLAN 100 to server, IPv6" "$(png $T-v $SRV6)" "20 replies 0 duplicates"
	is "$1: host pings r1, IPv4" "$(png $T-h 192.0.2.2)" "20 replies 0 duplicates"
	is "$1: host pings r1, IPv6" "$(png $T-h 2001:db8:1::2)" "20 replies 0 duplicates"
}

section "Topology"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrport ${T}b0 $T-sw b0 lan0
vrport ${T}b1 $T-sw b1 lan1
vrhost $T-h $T-sw h0 lan0 192.0.2.10/24 192.0.2.2 2001:db8:1::10/64 2001:db8:1::2
vrhost $T-s $T-sw s0 lan1 $SRV4/24 198.51.100.2 $SRV6/64 2001:db8:2::2
# the host on VLAN 100: nothing on its untagged interface
nsadd $T-v
ip -n $T-sw link add v0 type veth peer name eth0 netns $T-v
ip -n $T-sw link set v0 master lan0
ip -n $T-sw link set v0 up
innns $T-v ethtool -K eth0 tx off rx off >/dev/null 2>&1
innns $T-sw ethtool -K v0 tx off rx off >/dev/null 2>&1
innns $T-v sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1
ip -n $T-v link set eth0 up
vtag() { # <vlan> <third octet> <v6 net> : a tagged interface on the VLAN host
	ip -n $T-v link add link eth0 name eth0.$1 type vlan id $1
	ip -n $T-v link set eth0.$1 up
	ip -n $T-v addr add 203.0.$2.10/24 dev eth0.$1
	ip -n $T-v -6 addr add 2001:db8:$3::10/64 dev eth0.$1 nodad
}
vtag 100 113 3
ip -n $T-v route add default via 203.0.113.2
ip -n $T-v -6 route add default via 2001:db8:3::2
for p in a0 b0 h0 v0 a1 b1 s0; do innns $T-sw bridge link set dev $p learning off; done
innns $T-sw bridge fdb flush dev lan0 2>/dev/null; innns $T-sw bridge fdb flush dev lan1 2>/dev/null
A0MAC=$(cat /sys/class/net/${T}a0/address); A1MAC=$(cat /sys/class/net/${T}a1/address)
B0MAC=$(cat /sys/class/net/${T}b0/address); B1MAC=$(cat /sys/class/net/${T}b1/address)
conf() { # <file> <name> <port letter> <host part> <linux-cp line>
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 {
        driver afpacket;
        address 192.0.2.$4/24;
        address 2001:db8:1::$4/64;
        $5
        vlan 100 {
            address 203.0.113.$4/24;
            address 2001:db8:3::$4/64;
            $5
        }
    }
    ${T}${3}1 {
        driver afpacket;
        address 198.51.100.$4/24;
        address 2001:db8:2::$4/64;
        $5
    }
}
routing {
    table main {
    }
}
CONF
}
conf "$RUNDIR/r1.conf" r1 a 2 ""
conf "$RUNDIR/r2.conf" r2 b 3 ""
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
wait_for 10 innns $T-h ping -c1 -W1 $SRV4 >/dev/null 2>&1
wait_for 10 innns $T-h ping -6 -c1 -W1 $SRV6 >/dev/null 2>&1
wait_for 10 innns $T-v ping -c1 -W1 $SRV4 >/dev/null 2>&1
wait_for 10 innns $T-v ping -6 -c1 -W1 $SRV6 >/dev/null 2>&1

section "r2 sees every frame the hosts send to r1, and takes none"
D1=$(drops "$S1"); D2=$(drops "$S2")
capture $T-s eth0 "icmp or icmp6" "$RUNDIR/s1.pcap"; CAP=$_CAP_PID
capture $T-sw b0 "icmp or icmp6" "$RUNDIR/b0.pcap"; CAPB=$_CAP_PID
once "two routers"
sleep 0.3; _CAP_PID=$CAP; stop_capture; _CAP_PID=$CAPB; stop_capture
N=$(frames "$RUNDIR/b0.pcap" "ether dst $A0MAC and (icmp[icmptype] == icmp-echo or (icmp6 and ip6[40] == 128))")
[ "$N" -ge 80 ] && pass "the switch handed r2 the hosts' frames for r1's MAC ($N echo requests)" || fail "r2 was handed only $N echo requests for r1's MAC: the LAN does not flood, the lab proves nothing"
is "echo requests the server received, IPv4" "$(frames "$RUNDIR/s1.pcap" "icmp[icmptype] == icmp-echo and dst host $SRV4")" 40
is "echo requests the server received, IPv6" "$(frames "$RUNDIR/s1.pcap" "icmp6 and ip6[40] == 128 and dst host $SRV6")" 40
is "of those, from r1's MAC" "$(frames "$RUNDIR/s1.pcap" "ether src $A1MAC and (icmp[icmptype] == icmp-echo or (icmp6 and ip6[40] == 128))")" 80
is "and from r2's MAC" "$(frames "$RUNDIR/s1.pcap" "ether src $B1MAC")" 0
E2=$(( $(drops "$S2") - D2 ))
# 120 requests on the LAN and 80 answers on the uplink, at the least
[ "$E2" -ge 200 ] && pass "r2 counted them as not for its MAC ($E2)" || fail "r2 counted $E2 frames as not for its MAC, want 200 or more"
is "r1 dropped none for that" "$(( $(drops "$S1") - D1 ))" 0
http_server $T-s $SRV4 8080 "from the server"
expect_http "TCP through r1 with r2 listening" $T-h "http://$SRV4:8080/" "from the server"

section "r2 routes what is sent to r2"
ip -n $T-h route replace default via 192.0.2.3
ip -n $T-h -6 route replace default via 2001:db8:1::3
D1=$(drops "$S1")
capture $T-s eth0 "icmp or icmp6" "$RUNDIR/s2.pcap"
is "host to server through r2, IPv4" "$(png $T-h $SRV4)" "20 replies 0 duplicates"
is "host to server through r2, IPv6" "$(png $T-h $SRV6)" "20 replies 0 duplicates"
is "host pings r2, IPv4" "$(png $T-h 192.0.2.3)" "20 replies 0 duplicates"
sleep 0.3; stop_capture
is "echo requests the server received, from r2's MAC" "$(frames "$RUNDIR/s2.pcap" "ether src $B1MAC and (icmp[icmptype] == icmp-echo or (icmp6 and ip6[40] == 128))")" 40
is "and from r1's MAC" "$(frames "$RUNDIR/s2.pcap" "ether src $A1MAC and (icmp[icmptype] == icmp-echo or (icmp6 and ip6[40] == 128))")" 0
[ "$(( $(drops "$S1") - D1 ))" -ge 40 ] && pass "r1 dropped its copies" || fail "r1 dropped $(( $(drops "$S1") - D1 )) of its copies, want 40 or more"
ip -n $T-h route replace default via 192.0.2.2
ip -n $T-h -6 route replace default via 2001:db8:1::2

section "A gateway MAC neither router has"
ip -n $T-h neigh replace 192.0.2.2 lladdr $BOGUS dev eth0 nud permanent
ip -n $T-h neigh replace 2001:db8:1::2 lladdr $BOGUS dev eth0 nud permanent
D1=$(drops "$S1"); D2=$(drops "$S2")
capture $T-s eth0 "icmp or icmp6" "$RUNDIR/s3.pcap"
is "host to server, IPv4" "$(png $T-h $SRV4 5)" "0 replies 0 duplicates"
is "host to server, IPv6" "$(png $T-h $SRV6 5)" "0 replies 0 duplicates"
is "host pings r1's address, IPv4" "$(png $T-h 192.0.2.2 5)" "0 replies 0 duplicates"
is "host pings r1's address, IPv6" "$(png $T-h 2001:db8:1::2 5)" "0 replies 0 duplicates"
sleep 0.3; stop_capture
is "echo requests the server received" "$(frames "$RUNDIR/s3.pcap" "icmp[icmptype] == icmp-echo or (icmp6 and ip6[40] == 128)")" 0
# 20 echo requests each; a host's unicast neighbor probes for the other
# router come on top
E1=$(( $(drops "$S1") - D1 )); E2=$(( $(drops "$S2") - D2 ))
[ "$E1" -ge 20 ] && [ "$E1" -le 30 ] && pass "r1 counted them ($E1)" || fail "r1 counted $E1, want 20 to 30"
[ "$E2" -ge 20 ] && [ "$E2" -le 30 ] && pass "r2 counted them ($E2)" || fail "r2 counted $E2, want 20 to 30"
# The MAC of a virtual router, on routers that have none configured.
ip -n $T-h neigh replace 192.0.2.2 lladdr 00:00:5e:00:01:0a dev eth0 nud permanent
D1=$(drops "$S1")
is "host to server through a virtual router MAC nobody runs" "$(png $T-h $SRV4 5)" "0 replies 0 duplicates"
[ "$(( $(drops "$S1") - D1 ))" -ge 5 ] && pass "r1 counted them" || fail "r1 counted $(( $(drops "$S1") - D1 )), want 5 or more"
ip -n $T-h neigh del 192.0.2.2 dev eth0
ip -n $T-h neigh del 2001:db8:1::2 dev eth0
is "host to server once the host has asked again, IPv4" "$(png $T-h $SRV4)" "20 replies 0 duplicates"
is "host to server once the host has asked again, IPv6" "$(png $T-h $SRV6)" "20 replies 0 duplicates"

section "After a commit that adds a VLAN to both routers"
for s in "$S1:a:2" "$S2:b:3"; do
	IFS=: read -r sock l n <<<"$s"
	rc "$sock" set interfaces ${T}${l}0 vlan 200 address 203.0.114.$n/24 >/dev/null
	rc "$sock" set interfaces ${T}${l}0 vlan 200 address 2001:db8:4::$n/64 >/dev/null
	rc "$sock" commit >"$RUNDIR/commit.out" 2>&1 || fail "commit on $sock: $(head -3 "$RUNDIR/commit.out")"
done
vtag 200 114 4
ip -n $T-v route add 198.51.100.0/24 via 203.0.114.2 table 200
ip -n $T-v rule add from 203.0.114.10 table 200
ip -n $T-v -6 route add 2001:db8:2::/64 via 2001:db8:4::2 table 200
ip -n $T-v -6 rule add from 2001:db8:4::10 table 200
wait_for 10 innns $T-v ping -c1 -W1 -I 203.0.114.10 $SRV4 >/dev/null 2>&1
wait_for 10 innns $T-v ping -6 -c1 -W1 -I 2001:db8:4::10 $SRV6 >/dev/null 2>&1
wait_for 10 innns $T-h ping -c1 -W1 $SRV4 >/dev/null 2>&1
D2=$(drops "$S2")
once "after the commit"
is "after the commit: host on the new VLAN to server, IPv4" "$(png $T-v "-I 203.0.114.10 $SRV4")" "20 replies 0 duplicates"
is "after the commit: host on the new VLAN to server, IPv6" "$(png $T-v "-I 2001:db8:4::10 $SRV6")" "20 replies 0 duplicates"
[ "$(( $(drops "$S2") - D2 ))" -ge 280 ] && pass "r2 counted its copies" || fail "r2 counted $(( $(drops "$S2") - D2 )) copies, want 280 or more"

section "The contrast: r2 told to take any MAC"
kill -TERM $P2; wait $P2 2>/dev/null
TERAPLANE_ACCEPT_ANY_MAC=1 start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 restart"; finish; exit 1; }
P2=$LASTPID
wait_for 10 innns $T-h ping -c1 -W1 $SRV4 >/dev/null 2>&1
capture $T-s eth0 "icmp" "$RUNDIR/s4.pcap"
R=$(png $T-h $SRV4)
sleep 0.3; stop_capture
case "$R" in "20 replies 0 duplicates") fail "r2 with the check off: $R, the lab cannot see a router that takes any MAC";; "20 replies "*) pass "r2 with the check off: $R";; *) fail "r2 with the check off: $R";; esac
# its copy of the host's frame, and its copy of what r1 sent on to the server
N=$(frames "$RUNDIR/s4.pcap" "ether src $B1MAC and icmp[icmptype] == icmp-echo")
[ "$N" -ge 20 ] && pass "echo requests the server received from r2's MAC: $N" || fail "the server received $N echo requests from r2's MAC, want 20 or more"
is "r2 counted nothing" "$(drops "$S2")" 0

section "With linux-cp on both routers"
kill -TERM $P1 $P2; wait $P1 $P2 2>/dev/null
conf "$RUNDIR/r1.conf" r1 a 2 "linux-cp on;"
conf "$RUNDIR/r2.conf" r2 b 3 "linux-cp on;"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 restart"; finish; exit 1; }
wait_for 10 innns $T-h ping -c1 -W1 $SRV4 >/dev/null 2>&1
wait_for 10 innns $T-h ping -6 -c1 -W1 $SRV6 >/dev/null 2>&1
wait_for 10 innns $T-v ping -c1 -W1 $SRV4 >/dev/null 2>&1
wait_for 10 innns $T-v ping -6 -c1 -W1 $SRV6 >/dev/null 2>&1
wait_for 10 innns $T-h ping -c1 -W1 192.0.2.2 >/dev/null 2>&1
D2=$(drops "$S2")
# What the dataplane hands r2's twin, not what the twin sends: unicast whose
# source is not the twin. A saved file has no direction, so it is told by MAC.
capture root lcp-${T}b0 "not ether multicast and not ether src $B0MAC" "$RUNDIR/twin.pcap"
once "linux-cp"
is "linux-cp: host pings r2, IPv4" "$(png $T-h 192.0.2.3)" "20 replies 0 duplicates"
is "linux-cp: host pings r2, IPv6" "$(png $T-h 2001:db8:1::3)" "20 replies 0 duplicates"
# r2's address at r1's MAC: r2 must leave it to r1, which routes it back to r2.
ip -n $T-h neigh replace 192.0.2.3 lladdr $A0MAC dev eth0 nud permanent
png $T-h 192.0.2.3 >/dev/null
ip -n $T-h neigh del 192.0.2.3 dev eth0
sleep 0.3; stop_capture
N=$(frames "$RUNDIR/twin.pcap" "ether dst $B0MAC and (icmp[icmptype] == icmp-echo or (icmp6 and ip6[40] == 128))")
[ "$N" -ge 40 ] 2>/dev/null && pass "r2's twin got the echo requests for r2 ($N)" || fail "r2's twin got $N echo requests for r2, want 40 or more"
is "frames for another MAC handed to r2's twin" "$(frames "$RUNDIR/twin.pcap" "not ether dst $B0MAC")" 0
[ "$(( $(drops "$S2") - D2 ))" -ge 200 ] && pass "r2 counted its copies" || fail "r2 counted $(( $(drops "$S2") - D2 )) copies, want 200 or more"

finish
