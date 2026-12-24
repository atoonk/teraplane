#!/usr/bin/env bash
# 584 - Routed double-tagged units on AF_XDP: `service-vlan S { vlan C { ... } }` on a `driver afxdp`
# port, of both protocols, in native XDP with one and two queues and in generic (SKB) XDP, then on a
# bond of afxdp members and on a bond that mixes afxdp and afpacket.
#
#   h 10.0.1.10 -- e584l [Teraplane] e584a == trunk == p
#                       (afxdp)      (afxdp)         eth0 > s100 (802.1ad) > c20           192.0.2.2/24  2001:db8:20::2/64
#                                                    eth0 > q300 (802.1Q)  > q10           192.0.6.2/24
#                      e584b (afxdp, no unit: the control port)
#
# An AF_XDP port reads the frame the driver left in the UMEM, so a card that parses or filters the S-tag
# in hardware would hide it. The first pair on a port reopens the ports, and the reopening turns the tag
# offloads off, sizes the frame for two tags and raises the netdev to 1508. This asserts, in each mode
# (the mode is read from `ip link`, because a native attach that cannot be made falls back to generic
# without an error):
#   - before any pair: netdev at 1500, offloads as the veth had them;
#   - the first pair is announced as a port restart with its reason; afterwards the netdev is at 1508
#     and rx-vlan-hw-parse and rx-vlan-stag-hw-parse are off; the neighbouring port is left as it was;
#   - ping v4 and v6, the two tags on the wire in order, DF 1472 crossing and 1473 answered frag-needed,
#     bulk TCP intact in both directions, for the 802.1ad pair;
#   - a second pair, of the other protocol, is added with no restart and no packet lost on the first;
#   - forged and cut frames of both kinds panic nothing;
#   - the netdev and the offloads are given back when Teraplane stops.
# A veth does not strip tags in hardware: it proves the offloads are switched, not that a card would have
# stripped. A card is not available here.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-900}
source "$(dirname "$0")/../lib/common.sh"
T=e584
SOCK="$RUNDIR/$T.sock"

feat() { ethtool -k "$1" 2>/dev/null | grep -E "^$2:" | awk '{print $2}'; }
netdev_mtu() { cat /sys/class/net/$1/mtu; }
xdpmode() { ip link show dev "$1" | sed -n 1p | grep -owE 'xdpgeneric|xdpdrv|xdpoffload|xdp' | head -1; }
conf_set() { rc "$SOCK" "$@" >/dev/null 2>&1; }
panics_zero() { ! rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; }
commit_set() { local c; for c in "$@"; do conf_set $c; done; rc "$SOCK" commit >/dev/null 2>&1 || fail "commit of: $*"; }

tcp_blob() { # <server ns> <server ip> <client ns> <port> : the server sends 3 MB, the client hashes
	innns "$1" python3 -c "
import socket,os
d=os.urandom(3*1024*1024); open('$RUNDIR/blob.$4','wb').write(d)
s=socket.socket(socket.AF_INET6 if ':' in '$2' else socket.AF_INET); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('$2',$4)); s.listen(1); c,_=s.accept(); c.sendall(d); c.close()" &
	local pid=$!; _PIDS+=("$pid"); sleep 0.6
	local got; got=$(innns "$3" python3 -c "
import socket,hashlib
s=socket.socket(socket.AF_INET6 if ':' in '$2' else socket.AF_INET); s.settimeout(15); s.connect(('$2',$4))
h=hashlib.sha256(); n=0
while True:
    b=s.recv(65536)
    if not b: break
    h.update(b); n+=len(b)
print(n,h.hexdigest())" 2>/dev/null)
	wait $pid 2>/dev/null
	echo "$got $(sha256sum "$RUNDIR/blob.$4" | awk '{print $1}')"
}
bulk_ok() { # <desc> <server ns> <server ip> <client ns> <port>
	local n h want
	read -r n h want <<<"$(tcp_blob "$2" "$3" "$4" "$5")"
	[ "$n" = $((3*1024*1024)) ] && [ "$h" = "$want" ] && pass "$1: 3 MB, same SHA-256" || fail "$1: $n bytes, $h vs $want"
}
no_loss() { # <desc> <ns> <ping args> -- <commands>
	local d="$1" ns="$2"; shift 2
	local args=(); while [ "$1" != -- ]; do args+=("$1"); shift; done; shift
	innns "$ns" ping -c 30 -i 0.2 -W1 "${args[@]}" >"$RUNDIR/noloss.txt" 2>&1 & local pp=$!
	_PIDS+=("$pp"); sleep 0.6
	"$@"
	wait $pp 2>/dev/null
	grep -q " 0% packet loss" "$RUNDIR/noloss.txt" && pass "$d" || fail "$d: $(grep 'packet loss' "$RUNDIR/noloss.txt")"
}

iteration() { # <native|generic> <queues>
	local mode="$1" Q="$2" gen="" want
	[ "$mode" = generic ] && gen="generic;"
	section "$mode XDP, $Q queue(s): topology"
	nsadd $T-p; nsadd $T-h
	ip link del ${T}a 2>/dev/null; ip link del ${T}l 2>/dev/null; ip link del ${T}b 2>/dev/null
	ip link add ${T}a numrxqueues $Q numtxqueues $Q type veth peer name eth0 netns $T-p numrxqueues $Q numtxqueues $Q
	ip link add ${T}l numrxqueues $Q numtxqueues $Q type veth peer name eth0 netns $T-h numrxqueues $Q numtxqueues $Q
	ip link add ${T}b numrxqueues $Q numtxqueues $Q type veth peer name ${T}bp numrxqueues $Q numtxqueues $Q
	_LINK+=(${T}a ${T}l ${T}b)
	for d in ${T}a ${T}l ${T}b ${T}bp; do ip link set $d up; ethtool -K $d tx off rx off >/dev/null 2>&1; done
	for ns in $T-p $T-h; do ip -n $ns link set eth0 up; innns $ns ethtool -K eth0 tx off rx off >/dev/null 2>&1; done
	# the peer puts every tag in the frame itself: a veth would otherwise keep it in skb metadata
	innns $T-p ethtool -K eth0 txvlan off tx-vlan-stag-hw-insert off >/dev/null 2>&1
	# the peer's MTU is the netdev's of the pair (1508): a native attach on a veth needs it no bigger than that
	innns $T-p ip link set eth0 mtu 1508
	innns $T-p ip link add link eth0 name s100 type vlan proto 802.1ad id 100
	innns $T-p ip link add link s100 name c20 type vlan id 20
	innns $T-p ip link add link s100 name c30 type vlan id 30
	innns $T-p ip link add link eth0 name q300 type vlan id 300
	innns $T-p ip link add link q300 name q10 type vlan id 10
	for d in s100 q300; do innns $T-p ip link set $d mtu 1504 up; done
	for d in c20 c30 q10; do innns $T-p ip link set $d mtu 1500 up; done
	innns $T-p ip addr add 192.0.2.2/24 dev c20; innns $T-p ip -6 addr add 2001:db8:20::2/64 dev c20 nodad
	innns $T-p ip addr add 192.0.6.2/24 dev q10
	innns $T-p ip route add 10.0.1.0/24 via 192.0.2.1 dev c20
	innns $T-p ip -6 route add 2001:db8:1::/64 via 2001:db8:20::1 dev c20
	innns $T-h ip addr add 10.0.1.10/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
	innns $T-h ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad; innns $T-h ip -6 route add default via 2001:db8:1::1
	local BEFORE_STAG BEFORE_C BEFORE_B
	BEFORE_STAG=$(feat ${T}a rx-vlan-stag-hw-parse); BEFORE_C=$(feat ${T}a rx-vlan-offload); BEFORE_B=$(feat ${T}b rx-vlan-stag-hw-parse)
	info "before: ${T}a rx-vlan-stag-hw-parse=$BEFORE_STAG rx-vlan-offload=$BEFORE_C, ${T}b rx-vlan-stag-hw-parse=$BEFORE_B"
	cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}l { driver afxdp; $gen queues $Q; address 10.0.1.1/24; address 2001:db8:1::1/64; }
    ${T}a { driver afxdp; $gen queues $Q; }
    ${T}b { driver afxdp; $gen queues $Q; address 10.99.0.1/24; }
}
routing { table main { } }
CONF
	start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; return 1; }
	case "$mode" in native) want=xdp;; *) want=xdpgeneric;; esac
	local got; got=$(xdpmode ${T}a)
	if [ "$mode" = native ] && [ "$got" = xdpgeneric ]; then
		info "SKIP $mode/$Q: this kernel's veth fell back to generic XDP; the mode is not the one asked for"
		return 0
	fi
	case "$got" in xdp | xdpdrv) [ "$mode" = native ] && pass "${T}a is attached in native XDP ($got)" || fail "${T}a is $got, want generic";;
		xdpgeneric) [ "$mode" = generic ] && pass "${T}a is attached in generic XDP" || fail "${T}a is $got, want native";;
		*) fail "no XDP program on ${T}a: '$got'";; esac

	section "$mode/$Q: before any pair, nothing is touched"
	[ "$(netdev_mtu ${T}a)" = 1500 ] && pass "netdev ${T}a at 1500" || fail "netdev ${T}a at $(netdev_mtu ${T}a)"
	[ "$(feat ${T}a rx-vlan-stag-hw-parse)" = "$BEFORE_STAG" ] && pass "rx-vlan-stag-hw-parse as the veth had it ($BEFORE_STAG)" || fail "rx-vlan-stag-hw-parse changed with no unit on the port"

	section "$mode/$Q: the first pair reopens the ports"
	conf_set set interfaces ${T}a service-vlan 100 vlan 20 address 192.0.2.1/24
	conf_set set interfaces ${T}a service-vlan 100 vlan 20 address 2001:db8:20::1/64
	local plan; plan=$(rc "$SOCK" show diff 2>&1)
	grep -qi "port restart" <<<"$plan" && grep -q "first service-vlan pair on an afxdp port" <<<"$plan" && pass "show diff announces the reopening and its reason" || { fail "plan: $plan"; }
	expect_ok "commit of the first pair" rc "$SOCK" commit
	got=$(xdpmode ${T}a); [ "$got" = "$want" ] || { [ "$want" = xdp ] && [ "$got" = xdpdrv ]; } && pass "${T}a is still in $mode XDP after the reopening ($got)" || fail "${T}a is $got after the reopening, want $want"
	[ "$(netdev_mtu ${T}a)" = 1508 ] && pass "netdev ${T}a raised to 1508" || fail "netdev ${T}a at $(netdev_mtu ${T}a), want 1508"
	if [ "$BEFORE_STAG" = on ]; then
		[ "$(feat ${T}a rx-vlan-stag-hw-parse)" = off ] && pass "rx-vlan-stag-hw-parse turned off on ${T}a" || fail "rx-vlan-stag-hw-parse is $(feat ${T}a rx-vlan-stag-hw-parse) on ${T}a"
	fi
	[ "$(feat ${T}a rx-vlan-offload)" = off ] && pass "rx-vlan-hw-parse (the C-tag one) is off too" || fail "rx-vlan-hw-parse is $(feat ${T}a rx-vlan-offload) on ${T}a"
	[ "$(feat ${T}b rx-vlan-stag-hw-parse)" = "$BEFORE_B" ] && pass "the neighbouring port ${T}b was left as it was" || fail "${T}b rx-vlan-stag-hw-parse is now $(feat ${T}b rx-vlan-stag-hw-parse)"
	[ "$(netdev_mtu ${T}b)" = 1500 ] && pass "and ${T}b is at 1500" || fail "${T}b at $(netdev_mtu ${T}b)"
	expect_show "show interfaces names the pair" "$SOCK" "${T}a\.100\.20" -- show interfaces

	section "$mode/$Q: the 802.1ad pair"
	capture $T-p eth0 "" "$RUNDIR/ad.pcap"; local CAP=$_CAP_PID
	expect_ping  "p pings the pair (v4)" $T-p 192.0.2.1
	expect_ping6 "p pings the pair (v6)" $T-p 2001:db8:20::1
	expect_ping  "h (behind the router) pings p behind two tags" $T-h 192.0.2.2
	kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
	pcap_has_l2 "the request leaves p behind 0x88a8/100 then 0x8100/20" "$RUNDIR/ad.pcap" "ethertype 802\.1Q-QinQ \(0x88a8\), length [0-9]+: vlan 100, p 0, ethertype 802\.1Q \(0x8100\), vlan 20, p 0, ethertype IPv4 \(0x0800\), 192\.0\.2\.2 > 192\.0\.2\.1: ICMP echo request"
	pcap_has_l2 "the reply comes back behind the same two tags" "$RUNDIR/ad.pcap" "ethertype 802\.1Q-QinQ \(0x88a8\), length [0-9]+: vlan 100, p 0, ethertype 802\.1Q \(0x8100\), vlan 20, p 0, ethertype IPv4 \(0x0800\), 192\.0\.2\.1 > 192\.0\.2\.2: ICMP echo reply"
	local r
	r=$(ping_df $T-h -c2 -W2 -s 1472 192.0.2.2 2>&1); grep -q " 0% packet loss" <<<"$r" && pass "DF 1472 h to p crosses (1500 of L3 behind two tags)" || fail "DF 1472: $r"
	r=$(ping_df $T-p -c2 -W2 -s 1472 10.0.1.10 2>&1); grep -q " 0% packet loss" <<<"$r" && pass "DF 1472 p to h crosses" || fail "DF 1472 p to h: $r"
	r=$(ping_df $T-h -c1 -W2 -s 1473 192.0.2.2 2>&1); grep -qiE "frag(mentation)? needed|mtu = 1500|too long" <<<"$r" && pass "DF 1473 is answered frag-needed" || fail "DF 1473: $r"
	bulk_ok "802.1ad pair, p to h" $T-p 192.0.2.2 $T-h 9201
	bulk_ok "802.1ad pair, h to p" $T-h 10.0.1.10 $T-p 9202

	section "$mode/$Q: a second pair, of the other protocol, with no reopening and no loss"
	conf_set set interfaces ${T}a service-vlan 300 protocol 802.1q
	conf_set set interfaces ${T}a service-vlan 300 vlan 10 address 192.0.6.1/24
	plan=$(rc "$SOCK" show diff 2>&1)
	grep -qi "port restart" <<<"$plan" && fail "the second pair is planned as a restart: $plan" || pass "show diff does not call the second pair a restart"
	no_loss "the first pair answers every ping while the second is committed" $T-p 192.0.2.1 -- rc "$SOCK" commit
	capture $T-p eth0 "" "$RUNDIR/q.pcap"; CAP=$_CAP_PID
	expect_ping "p pings the 802.1q pair" $T-p 192.0.6.1
	kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
	pcap_has_l2 "the request leaves p behind 0x8100/300 then 0x8100/10" "$RUNDIR/q.pcap" "ethertype 802\.1Q \(0x8100\), length [0-9]+: vlan 300, p 0, ethertype 802\.1Q.*vlan 10, p 0, ethertype IPv4 \(0x0800\), 192\.0\.6\.2 > 192\.0\.6\.1: ICMP echo request"
	innns $T-p ip route add 10.0.1.10/32 via 192.0.6.1 dev q10
	r=$(ping_df $T-p -c2 -W2 -s 1472 -I 192.0.6.2 10.0.1.10 2>&1); grep -q " 0% packet loss" <<<"$r" && pass "DF 1472 p to h over the 802.1q pair" || fail "DF 1472 over 802.1q: $r"
	bulk_ok "802.1q pair, p to h" $T-p 192.0.6.2 $T-h 9203
	innns $T-p ip route del 10.0.1.10/32
	[ "$(netdev_mtu ${T}a)" = 1508 ] && pass "the netdev is still at 1508" || fail "netdev ${T}a at $(netdev_mtu ${T}a)"

	section "$mode/$Q: forged and cut frames"
	local TMAC; TMAC=$(cat /sys/class/net/${T}a/address)
	cat >"$RUNDIR/forge.py" <<PY
import random
from scapy.all import *
conf.verb = 0
tm = "$TMAC"; me = "02:00:00:00:00:99"
ip = IP(src="192.0.2.2", dst="10.0.1.10") / ICMP()
fr = []
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=20, type=0x8100) / Dot1Q(vlan=5, type=0x0800) / ip)
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=100, type=0x88a8) / Dot1Q(vlan=20, type=0x0800) / ip)
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=300, type=0x88a8) / Dot1AD(vlan=10, type=0x0800) / ip)
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=100, type=0x8100) / Dot1Q(vlan=20, type=0x0800) / ip)
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=300, type=0x8100) / Dot1Q(vlan=10, type=0x0800) / ip)
fr.append(Ether(dst=tm, src=me, type=0x9100) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=20, type=0x0800) / ip)
for good in (bytes(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=20, type=0x0800) / ip),
             bytes(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=300, type=0x8100) / Dot1Q(vlan=10, type=0x0800) / ip)):
    for n in range(0, 24):
        fr.append(Raw(good[:n]))
    random.seed(5)
    for _ in range(3000):
        b = bytearray(good)
        for _ in range(random.randint(1, 4)):
            b[random.randint(0, len(b) - 1)] = random.randint(0, 255)
        fr.append(Raw(bytes(b[:random.randint(12, len(b))])))
sendp(fr, iface="eth0", verbose=0, inter=0)
PY
	innns $T-p python3 "$RUNDIR/forge.py" >/dev/null 2>&1 && pass "forged frames sent" || fail "forge.py failed"
	sleep 1
	panics_zero && pass "no panic" || fail "panics nonzero"
	kill -0 "$LASTPID" 2>/dev/null && pass "teraplane is still running" || fail "teraplane died"
	expect_ping "routing goes on over the 802.1ad pair" $T-p 192.0.2.1
	expect_ping "and over the 802.1q pair" $T-p 192.0.6.1

	section "$mode/$Q: stop: everything is given back"
	kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; sleep 1
	[ "$(netdev_mtu ${T}a)" = 1500 ] && pass "netdev ${T}a back at 1500" || fail "netdev ${T}a at $(netdev_mtu ${T}a) after the stop"
	[ "$(feat ${T}a rx-vlan-stag-hw-parse)" = "$BEFORE_STAG" ] && pass "rx-vlan-stag-hw-parse restored ($BEFORE_STAG)" || fail "rx-vlan-stag-hw-parse is $(feat ${T}a rx-vlan-stag-hw-parse), was $BEFORE_STAG"
	[ "$(feat ${T}a rx-vlan-offload)" = "$BEFORE_C" ] && pass "rx-vlan-hw-parse restored ($BEFORE_C)" || fail "rx-vlan-hw-parse is $(feat ${T}a rx-vlan-offload), was $BEFORE_C"
	ip link del ${T}a 2>/dev/null; ip link del ${T}l 2>/dev/null; ip link del ${T}b 2>/dev/null
	ip netns del $T-p 2>/dev/null; ip netns del $T-h 2>/dev/null
}

iteration native 1
iteration native 2
iteration generic 1

bond_run() { # <label> <member1 driver> <member2 driver>
	local label="$1" d0="$2" d1="$3"
	section "a bond of two members ($label) behind a Linux bridge, both protocols"
	local BR=${T}br BH=$T-bh
	nsadd $BH
	ip link del $BR 2>/dev/null; ip link add $BR type bridge; _LINK+=("$BR"); ip link set $BR type bridge stp_state 0 forward_delay 0; ip link set $BR up
	for m in ${T}m0 ${T}m1; do
		ip link del "$m" 2>/dev/null
		ip link add "$m" numrxqueues 1 numtxqueues 1 type veth peer name "${m}b" numrxqueues 1 numtxqueues 1; _LINK+=("$m")
		ip link set "${m}b" master $BR up; ip link set "$m" up
		ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
		# the bridge gets each tag as skb metadata (the core strips it on the way in); a bridge port that keeps
		# transmit offload hands it on that way and the member reads a frame without it
		ethtool -K "${m}b" txvlan off tx-vlan-stag-hw-insert off >/dev/null 2>&1
	done
	vlink ${T}bh $BH eth0; ip link set ${T}bh master $BR up
	innns $BH ethtool -K eth0 txvlan off tx-vlan-stag-hw-insert off >/dev/null 2>&1
	innns $BH ip link set eth0 mtu 1508
	innns $BH ip link add link eth0 name s100 type vlan proto 802.1ad id 100
	innns $BH ip link add link s100 name c20 type vlan id 20
	innns $BH ip link add link eth0 name q300 type vlan id 300
	innns $BH ip link add link q300 name q10 type vlan id 10
	for d in s100 q300; do innns $BH ip link set $d mtu 1504 up; done
	for d in c20 q10; do innns $BH ip link set $d mtu 1500 up; done
	innns $BH ip addr add 192.0.2.2/24 dev c20; innns $BH ip addr add 192.0.6.2/24 dev q10
	cat >"$RUNDIR/bond.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}m0 { driver $d0; $(if [ $d0 = afxdp ]; then echo "generic;"; fi) }
    ${T}m1 { driver $d1; $(if [ $d1 = afxdp ]; then echo "generic;"; fi) }
    bond0 {
        bond { member ${T}m0; member ${T}m1; }
        service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }
    }
}
routing { table main { } }
CONF
	start_teraplane "$RUNDIR/bond.conf" "$SOCK" || { fail "teraplane start (bond $label)"; return 1; }
	expect_ping "$label: bond0.100.20 answers behind the bridge (0x88a8 then 0x8100)" $BH 192.0.2.1
	# a pair of the other protocol, at run time: the ports have no reopening to do for it
	conf_set set interfaces bond0 service-vlan 300 protocol 802.1q
	conf_set set interfaces bond0 service-vlan 300 vlan 10 address 192.0.6.1/24
	local plan; plan=$(rc "$SOCK" show diff 2>&1)
	grep -qi "port restart" <<<"$plan" && fail "$label: a second pair is planned as a restart: $plan" || pass "$label: the pair of the other protocol is no restart"
	expect_ok "$label: commit of the 802.1q pair" rc "$SOCK" commit
	expect_ping "$label: bond0.300.10 answers behind the bridge (0x8100 then 0x8100)" $BH 192.0.6.1
	expect_ping "$label: and bond0.100.20 still does" $BH 192.0.2.1
	for m in ${T}m0 ${T}m1; do
		[ "$(netdev_mtu $m)" = 1508 ] && pass "$label: member $m at 1508" || fail "$label: member $m at $(netdev_mtu $m), want 1508"
	done
	[ "$d0" = afxdp ] && { [ "$(feat ${T}m0 rx-vlan-stag-hw-parse)" = off ] && pass "$label: member ${T}m0 has the S-tag offload off" || info "$label: rx-vlan-stag-hw-parse on ${T}m0 is $(feat ${T}m0 rx-vlan-stag-hw-parse)"; }
	panics_zero && pass "$label: no panic" || fail "$label: panics nonzero"
	kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; sleep 1
	for m in ${T}m0 ${T}m1; do ip link del "$m" 2>/dev/null; done
	ip link del $BR 2>/dev/null; ip link del ${T}bh 2>/dev/null; ip netns del $BH 2>/dev/null
}
bond_run "afxdp+afxdp" afxdp afxdp
bond_run "afxdp+afpacket" afxdp afpacket

finish
