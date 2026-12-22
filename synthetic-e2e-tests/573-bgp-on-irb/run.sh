#!/usr/bin/env bash
# 573 - A BGP neighbor on an irb unit: the built-in speaker's sessions with
# BIRD establish and exchange routes when the neighbor is behind a bridge
# domain, whether the domain's member is an untagged port or a VLAN unit, and
# whichever side opens the connection.
#
#   [x] ------------- e573a  10.73.0.1/24, 2001:db8:73::1/64   (routed, port 0)
#   [u BIRD AS64611] - e573b  bd1 (untagged member)  irb.1 10.73.1.1/24, 2001:db8:73:1::1/64
#   [v BIRD AS64612] - e573c  vlan 100 in bd2        irb.2 10.73.2.1/24, 2001:db8:73:2::1/64
#   [w BIRD AS64613] - e573d  bd3 (untagged member)  irb.3 10.73.3.1/24, table blue
#   [y BIRD AS64614] - e573e  bd4 (untagged member)  irb.4 10.73.4.1/24, table red
#   [z BIRD AS64615] - e573f  vlan 100 in bd5        irb.5 10.73.5.1/24, table red
#
# What the speaker sends to a neighbor on an irb unit has to be bridged into
# the domain: the MAC table picks the member port and the member adds its VLAN
# tag. It was written to the first port of the configuration instead, untagged,
# so a session on an irb unit came up only when the domain's one member was
# that port, untagged. Here the first port (e573a) is a routed one, so neither
# member is it, and x watches for anything of the speaker's that leaves there.
#
# w is the same in a VRF: the irb unit, the neighbor and the address the
# session is sourced from (irb.3's own) are all in table blue.
#
# y and z are neighbors of table red whose sessions are sourced from an
# address of main: `local-address 10.73.0.1`, the routed port's, with a
# next-table route in red for the way back. Every packet of those sessions
# has a source address of main and a destination only red reaches. Looked up
# by its source address it follows main's default route out of the first
# port, to x, and the session never comes up.
#
# Each driver (afpacket, afxdp) runs twice with a fresh daemon:
#   out: BIRD is passive, so the router opens every session;
#   in:  BIRD listens on port 1790, so the router's own attempts to port 179
#        are refused and only BIRD's connection can become the session.
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e573
SOCK="$RUNDIR/$T.sock"
plain() { sed 's/\x1b\[[0-9;]*m//g'; }

section "Topology"
nsadd $T-x; nsadd $T-u; nsadd $T-v; nsadd $T-w; nsadd $T-y; nsadd $T-z
vlink ${T}a $T-x eth0; vlink ${T}b $T-u eth0; vlink ${T}c $T-v eth0; vlink ${T}d $T-w eth0
vlink ${T}e $T-y eth0; vlink ${T}f $T-z eth0
for l in a b c f; do
	ip link set ${T}$l mtu 1504                    # 1500 + the 802.1Q tag
	ethtool -K ${T}$l rxvlan off txvlan off >/dev/null 2>&1
done
for n in x u v z; do
	innns $T-$n ip link set eth0 mtu 1504
	innns $T-$n ethtool -K eth0 rxvlan off txvlan off >/dev/null 2>&1
done
innns $T-x ip addr add 10.73.0.2/24 dev eth0
innns $T-u ip addr add 10.73.1.2/24 dev eth0
innns $T-u ip -6 addr add 2001:db8:73:1::2/64 dev eth0 nodad
ip -n $T-v link add link eth0 name eth0.100 type vlan id 100
ip -n $T-v link set eth0.100 up
innns $T-v ip addr add 10.73.2.2/24 dev eth0.100
innns $T-v ip -6 addr add 2001:db8:73:2::2/64 dev eth0.100 nodad
innns $T-w ip addr add 10.73.3.2/24 dev eth0
innns $T-y ip addr add 10.73.4.2/24 dev eth0
innns $T-y ip route add 10.73.0.1/32 via 10.73.4.1   # the router's local-address, behind its irb unit
ip -n $T-z link add link eth0 name eth0.100 type vlan id 100
ip -n $T-z link set eth0.100 up
innns $T-z ip addr add 10.73.5.2/24 dev eth0.100
innns $T-z ip route add 10.73.0.1/32 via 10.73.5.1

conf() { # <driver>
	local opt=""
	[ "$1" = afxdp ] && opt="generic; queues 1;"   # veth has no native XDP
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver $1; $opt mtu 1504; address 10.73.0.1/24; address 2001:db8:73::1/64; }
    ${T}b { driver $1; $opt mtu 1504; bridge-domain bd1; }
    ${T}c { driver $1; $opt mtu 1504; vlan 100 { bridge-domain bd2; } }
    ${T}d { driver $1; $opt bridge-domain bd3; }
    ${T}e { driver $1; $opt bridge-domain bd4; }
    ${T}f { driver $1; $opt mtu 1504; vlan 100 { bridge-domain bd5; } }
    irb {
        unit 1 { address 10.73.1.1/24; address 2001:db8:73:1::1/64; }
        unit 2 { address 10.73.2.1/24; address 2001:db8:73:2::1/64; }
        unit 3 { table blue; address 10.73.3.1/24; }
        unit 4 { table red; address 10.73.4.1/24; }
        unit 5 { table red; address 10.73.5.1/24; }
    }
}
bridge-domains {
    bd1 { l3-interface irb.1; }
    bd2 { l3-interface irb.2; }
    bd3 { l3-interface irb.3; }
    bd4 { l3-interface irb.4; }
    bd5 { l3-interface irb.5; }
}
routing {
    table main { route 0.0.0.0/0 { next-hop 10.73.0.2; } }
    table blue { }
    table red { route 10.73.0.1/32 { next-table main; } }
    bgp {
        local-as 64601; router-id 10.73.0.1;
        redistribute connected;
        filter any { permit 0.0.0.0/0 orlonger; permit ::/0 orlonger; }
        neighbor 10.73.1.2 { peer-as 64611; import any; export any; }
        neighbor 2001:db8:73:1::2 { peer-as 64611; import any; export any; }
        neighbor 10.73.2.2 { peer-as 64612; import any; export any; }
        neighbor 2001:db8:73:2::2 { peer-as 64612; import any; export any; }
        neighbor 10.73.3.2 { peer-as 64613; table blue; import any; export any; }
        neighbor 10.73.4.2 { peer-as 64614; table red; local-address 10.73.0.1; import any; export any; }
        neighbor 10.73.5.2 { peer-as 64615; table red; local-address 10.73.0.1; import any; export any; }
    }
}
EOF
}
birdconf() { # <ns> <as> <n: third octet> <dir> [v4: no IPv6 session | xt: v4, to the router's address of main]
	local how="passive on;" port="" nbr="10.73.$3.1" via=""
	[ "$4" = in ] && { how=""; port="port 1790"; }
	# the router's address is not on this link: a route to it, and no TTL of 1
	[ "${5:-}" = xt ] && { nbr=10.73.0.1; how="$how multihop 2;"; via="protocol static s0 { ipv4; route 10.73.0.1/32 via 10.73.$3.1; }"; }
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id 10.73.$3.2;
log stderr all;
protocol device { }
protocol static s4 { ipv4; route 198.51.$3.0/24 blackhole; }
protocol static s6 { ipv6; route 2001:db8:f$3::/48 blackhole; }
$via
protocol bgp t4 {
    local 10.73.$3.2 $port as $2; neighbor $nbr as 64601; $how connect retry time 2;
    ipv4 { import all; export where proto = "s4"; };
}
EOF
	[ -n "${5:-}" ] || cat >>"$RUNDIR/bird-$1.conf" <<EOF
protocol bgp t6 {
    local 2001:db8:73:$3::2 $port as $2; neighbor 2001:db8:73:$3::1 as 64601; $how connect retry time 2;
    ipv6 { import all; export where source = RTS_STATIC; };
}
EOF
}
BIRDC() { local n="$1"; shift; innns $T-$n birdc -s "$RUNDIR/bird-$n.ctl" "$@" 2>/dev/null; }
established() { rc "$SOCK" show bgp 2>/dev/null | plain | awk -v n="$1" '$1 == n' | grep -q ESTABLISHED; }
rib_bgp() { rc "$SOCK" show rib ${3:+-table $3} 2>/dev/null | plain | grep -E "^${1//./\\.}[[:space:]]+bgp[[:space:]]" | grep -qE "[[:space:]]$2[[:space:]]"; }
bird_has() { BIRDC "$1" show route "$2" | grep -q "via $3 on"; }   # <ns> <prefix> <next hop>
bird_got() { BIRDC "$1" show route "$2" protocol t4 | grep -qF "$2"; }   # <ns> <prefix>: received on the session
counter() { rc "$SOCK" show counters 2>/dev/null | plain | awk -v k="$1" 'index($0, k) == 1 { print $(NF > 3 ? 3 : NF); exit }'; }

run() { # <driver> <dir>
	local drv="$1" dir="$2" n p birds=() cap="$RUNDIR/x-$1-$2.pcap" capu="$RUNDIR/u-$1-$2.pcap" capv="$RUNDIR/v-$1-$2.pcap"
	section "$drv, $([ "$dir" = out ] && echo "the router connects (BIRD passive)" || echo "BIRD connects (the router's attempts are refused)")"
	conf "$drv"
	birdconf u 64611 1 "$dir"; birdconf v 64612 2 "$dir"; birdconf w 64613 3 "$dir" v4
	birdconf y 64614 4 "$dir" xt; birdconf z 64615 5 "$dir" xt
	capture $T-x eth0 "tcp port 179 or tcp port 1790 or (vlan and tcp)" "$cap"; local capx=$_CAP_PID
	capture $T-u eth0 "tcp port 179 or tcp port 1790" "$capu"; local capupid=$_CAP_PID
	capture $T-v eth0 "vlan 100 and (tcp port 179 or tcp port 1790)" "$capv"; local capvpid=$_CAP_PID
	for n in u v w y z; do   # before the daemon: its first attempt must find the passive peer
		rm -f "$RUNDIR/bird-$n.ctl"
		# not through innns: a function in the background is a subshell, and
		# its pid is not BIRD's, which this run stops before the next starts
		ip netns exec $T-$n bird -f -c "$RUNDIR/bird-$n.conf" -s "$RUNDIR/bird-$n.ctl" >"$RUNDIR/bird-$n-$drv-$dir.log" 2>&1 &
		birds+=($!); _PIDS+=($!)
	done
	wait_for 5 test -S "$RUNDIR/bird-u.ctl" -a -S "$RUNDIR/bird-v.ctl" -a -S "$RUNDIR/bird-w.ctl" -a -S "$RUNDIR/bird-y.ctl" -a -S "$RUNDIR/bird-z.ctl" || fail "BIRD did not start"
	start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start ($drv)"; return; }
	local tp=$LASTPID

	expect_ok "the irb units answer ping (untagged member, VLAN member)" \
		sh -c "ip netns exec $T-u ping -c1 -W2 10.73.1.1 && ip netns exec $T-v ping -c1 -W2 10.73.2.1"
	# One wait for all of them, then each is asserted as it stands: a session that
	# cannot come up costs the scenario one timeout, not one per assertion.
	all_up() { established 10.73.1.2 && established 2001:db8:73:1::2 && established 10.73.2.2 && established 2001:db8:73:2::2 && established 10.73.3.2 &&
		established 10.73.4.2 && established 10.73.5.2; }
	wait_for 40 all_up
	info "sessions settled after ${WAIT_ELAPSED_MS}ms"
	expect_ok "untagged member: the IPv4 session is ESTABLISHED" established 10.73.1.2
	expect_ok "untagged member: the IPv6 session is ESTABLISHED" established 2001:db8:73:1::2
	expect_ok "VLAN member: the IPv4 session is ESTABLISHED" established 10.73.2.2
	expect_ok "VLAN member: the IPv6 session is ESTABLISHED" established 2001:db8:73:2::2
	expect_ok "irb unit, neighbor and source address in table blue: the session is ESTABLISHED" established 10.73.3.2
	expect_ok "neighbor in table red, local-address of main, untagged member: the session is ESTABLISHED" established 10.73.4.2
	expect_ok "neighbor in table red, local-address of main, VLAN member: the session is ESTABLISHED" established 10.73.5.2
	local w=15
	all_up || { w=1; rc "$SOCK" show bgp 2>/dev/null | plain | sed 's/^/    /'; rc "$SOCK" show counters 2>/dev/null | plain | grep -E "host-stack|bridge" | sed 's/^/    /'; }

	expect_eventually "the router learned 198.51.1.0/24 from the untagged member's peer, through irb.1" $w rib_bgp 198.51.1.0/24 irb.1
	expect_eventually "the router learned 2001:db8:f1::/48 through irb.1" $w rib_bgp 2001:db8:f1::/48 irb.1
	expect_eventually "the router learned 198.51.2.0/24 from the VLAN member's peer, through irb.2" $w rib_bgp 198.51.2.0/24 irb.2
	expect_eventually "the router learned 2001:db8:f2::/48 through irb.2" $w rib_bgp 2001:db8:f2::/48 irb.2
	expect_eventually "the router learned 198.51.3.0/24 in table blue, through irb.3" $w rib_bgp 198.51.3.0/24 irb.3 blue
	expect_eventually "the router learned 198.51.4.0/24 in table red, through irb.4, on the session sourced from main" $w rib_bgp 198.51.4.0/24 irb.4 red
	expect_eventually "the router learned 198.51.5.0/24 in table red, through irb.5, on the session sourced from main" $w rib_bgp 198.51.5.0/24 irb.5 red
	expect_eventually "red's untagged-member peer learned 10.73.5.0/24 from the router" $w bird_got y 10.73.5.0/24
	expect_eventually "red's VLAN-member peer learned 10.73.4.0/24 from the router" $w bird_got z 10.73.4.0/24
	expect_eventually "the untagged member's peer learned 10.73.0.0/24 from the router" $w bird_has u 10.73.0.0/24 10.73.1.1
	expect_eventually "the untagged member's peer learned 2001:db8:73::/64 from the router" $w bird_has u 2001:db8:73::/64 2001:db8:73:1::1
	expect_eventually "the VLAN member's peer learned 10.73.0.0/24 from the router" $w bird_has v 10.73.0.0/24 10.73.2.1
	expect_eventually "the VLAN member's peer learned 2001:db8:73::/64 from the router" $w bird_has v 2001:db8:73::/64 2001:db8:73:2::1

	# Which side opened the session that carries the routes: the listener's
	# port names it. The router listens on 179, BIRD (in) on 1790.
	sleep 0.3
	for p in $capx $capupid $capvpid; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done
	local du dv dx
	local readx=1
	du=$(tcpdump -n -e -r "$capu" 2>/dev/null); dv=$(tcpdump -n -e -r "$capv" 2>/dev/null)
	dx=$(tcpdump -n -e -r "$cap" 2>/dev/null) || readx=0
	if [ "$dir" = out ]; then
		grep -qE "10\.73\.1\.2\.179 > 10\.73\.1\.1\.[0-9]+: Flags \[S\.\]" <<<"$du" && grep -qE "vlan 100,.* 10\.73\.2\.2\.179 > 10\.73\.2\.1\.[0-9]+: Flags \[S\.\]" <<<"$dv" \
			&& pass "the peers accepted the router's connections (SYN-ACK from their port 179, tagged 100 on the VLAN member)" \
			|| fail "no SYN-ACK from a peer's port 179: the router's connection is not what established"
		grep -qE "> 10\.73\.[12]\.1\.179: Flags \[S\]" <<<"$du$dv" && fail "a passive BIRD opened a connection" || pass "the peers opened no connection of their own"
	else
		grep -qE "10\.73\.1\.1\.179 > 10\.73\.1\.2\.[0-9]+: Flags \[S\.\]" <<<"$du" && grep -qE "vlan 100,.* 10\.73\.2\.1\.179 > 10\.73\.2\.2\.[0-9]+: Flags \[S\.\]" <<<"$dv" \
			&& pass "the router accepted the peers' connections (SYN-ACK from its port 179, tagged 100 on the VLAN member)" \
			|| fail "no SYN-ACK from the router's port 179 reached a peer"
		grep -qE "10\.73\.[12]\.2\.179 > .*Flags \[S\.\]" <<<"$du$dv" && fail "a peer accepted the router's connection on port 179" || pass "the peers accepted no connection from the router"
	fi
	# The first port carries none of it. A capture that cannot be read back
	# says nothing, and must not read as "nothing left".
	if [ "$readx" = 0 ]; then fail "the capture on the first port cannot be read"
	elif [ -z "$dx" ]; then pass "nothing of the speaker's left the first port"
	else fail "the speaker's packets left the first port ($(wc -l <<<"$dx") frames)"; sed 's/^/    /' <<<"$dx" | head -4; fi

	local inj; inj=$(counter "host-stack injected")
	[ "${inj:-0}" -gt 0 ] 2>/dev/null && pass "the host stack sent through the forwarding graph ($inj packets)" || fail "host-stack injected is ${inj:-absent}"
	if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

	for p in "${birds[@]}" "$tp"; do kill "$p" 2>/dev/null; done
	for p in "${birds[@]}" "$tp"; do wait "$p" 2>/dev/null; done
	[ -z "$(ip netns pids $T-u; ip netns pids $T-v; ip netns pids $T-w; ip netns pids $T-y; ip netns pids $T-z)" ] || fail "a BIRD of this run is still alive: the next run would not be its own"
	rm -f "$SOCK"
}

for drv in afpacket afxdp; do
	run $drv out
	run $drv in
done
finish
