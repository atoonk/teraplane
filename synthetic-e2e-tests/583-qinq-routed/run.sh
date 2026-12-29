#!/usr/bin/env bash
# 583 - Routed double-tagged units: `service-vlan 100 { vlan 20 { ... } }` on an afpacket port, and
# the same with `protocol 802.1q`, then on a bond of two members behind a Linux bridge.
#
#   h 10.0.1.10 -- e583l [Teraplane] e583w == trunk == p
#                                              eth0           802.1Q   eth0.100 198.51.100.2/24
#                                              eth0 > s100    802.1ad  (service tag 100)
#                                                s100 > c20   802.1Q   (customer tag 20)  192.0.2.2/24    2001:db8:20::2/64
#                                                s100 > c30   802.1Q   (customer tag 30)  192.0.3.2/24    2001:db8:31::2/64
#                                              eth0 > s200 > c20b       (200.20)    192.0.5.2/24
#                                              eth0 > q300 > q10        (802.1Q over 802.1Q, 300.10)  192.0.6.2/24
#
# A `vlan N` unit is one 802.1Q tag. A `service-vlan S` is the outer tag, 802.1ad (0x88a8) unless it says
# `protocol 802.1q`, and each `vlan C` inside it is a routed unit behind two tags, the inner one 0x8100.
# What it holds Teraplane to:
#   - a pair is its own routed interface: ping and traceroute v4 and v6 both ways, with the two tags
#     on the wire in the right order, and a plain `vlan 100` of the same port beside it;
#   - `service-vlan 100` and `vlan 100` never touch each other: either can go (deleted, deactivated)
#     under a continuous ping of the other without a lost packet;
#   - the pairs of one service tag, and the same inner tag under two service tags, do not see each other;
#   - the first pair raises the netdev from 1500 to 1508 (a 1500-byte packet fits behind both tags),
#     a DF packet of 1472 bytes crosses and one of 1473 is answered "frag needed" with the unit's MTU;
#   - bulk TCP with the offloads on arrives intact through a pair, in both directions;
#   - a pair is added, moved, taken away, deactivated and rolled back by commits, at run time;
#   - `service-vlan 300 { protocol 802.1q; }` against a peer that stacks `type vlan` on `type vlan`:
#     0x8100 then 0x8100 on the wire, ping v4 and v6, DF 1472, bulk TCP; the two protocols do not see
#     each other's frames; `vlan 300` beside it is refused; changing the protocol reopens the port;
#   - DHCP on a pair (when dnsmasq is there);
#   - hostile frames (three tags, VID 0, 0x9100, cut short, random 0x88a8 and 0x8100) panic nothing and
#     routing goes on;
#   - the netdev is given back at its MTU when Teraplane stops;
#   - both protocols on a bond of two veth behind a Linux bridge, a pair added to it at run time.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-300}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
T=e583
SOCK="$RUNDIR/$T.sock"
L2=$RUNDIR/l2.pcap

pairs_conf() { # <extra units of the trunk>
cat <<CONF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; address 2001:db8:1::1/64; }
    ${T}w {
        driver afpacket;
        vlan 100 { address 198.51.100.1/24; $1 }
    }
}
routing { table main { } }
CONF
}
netdev_mtu() { cat /sys/class/net/${T}w/mtu; }
conf_set() { rc "$SOCK" "$@" >/dev/null 2>&1; } # one set/delete/activate line
tags_of() { tcpdump -e -n -r "$1" 2>/dev/null; } # the L2 headers, tags decoded
panics_zero() { ! rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; }

section "Topology"
lan_up $T-h ${T}l # 10.0.1.10 behind e583l, the router has 10.0.1.1
innns $T-h ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad; innns $T-h ip -6 route add default via 2001:db8:1::1
nsadd $T-p
vlink ${T}w $T-p eth0
innns $T-p ip link set eth0 mtu 1508
innns $T-p ip link add link eth0 name eth0.100 type vlan id 100
innns $T-p ip link add link eth0 name s100 type vlan proto 802.1ad id 100
innns $T-p ip link add link s100 name c20 type vlan id 20
innns $T-p ip link add link s100 name c30 type vlan id 30
innns $T-p ip link add link eth0 name s200 type vlan proto 802.1ad id 200
innns $T-p ip link add link s200 name c20b type vlan id 20
innns $T-p ip link set s100 mtu 1504; innns $T-p ip link set s200 mtu 1504
for d in c20 c30 c20b; do innns $T-p ip link set $d mtu 1500; done
for d in eth0.100 s100 c20 c30 s200 c20b; do innns $T-p ip link set $d up; done
innns $T-p ip addr add 198.51.100.2/24 dev eth0.100
innns $T-p ip addr add 192.0.2.2/24 dev c20;  innns $T-p ip -6 addr add 2001:db8:20::2/64 dev c20 nodad
innns $T-p ip addr add 192.0.3.2/24 dev c30;  innns $T-p ip -6 addr add 2001:db8:31::2/64 dev c30 nodad
innns $T-p ip addr add 192.0.5.2/24 dev c20b
innns $T-p ip route add 10.0.1.0/24 via 192.0.2.1 dev c20
innns $T-p ip -6 route add 2001:db8:1::/64 via 2001:db8:20::1 dev c20
innns $T-p sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.ip_forward=1
innns $T-p ip addr add 203.0.113.1/32 dev lo

section "a port with a plain unit 100 and no pair: the netdev stays at 1500"
pairs_conf "" >"$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
[ "$(netdev_mtu)" = 1500 ] && pass "no pair: netdev ${T}w at 1500" || fail "netdev ${T}w at $(netdev_mtu), want 1500"
expect_ping "the plain 802.1Q unit 100 answers" $T-p 198.51.100.1

section "the first pair, added at run time, raises the netdev to 1508"
conf_set set interfaces ${T}w service-vlan 100 vlan 20 address 192.0.2.1/24
conf_set set interfaces ${T}w service-vlan 100 vlan 20 address 2001:db8:20::1/64
expect_ok "commit of the first pair" rc "$SOCK" commit
[ "$(netdev_mtu)" = 1508 ] && pass "first pair: netdev ${T}w now at 1508" || fail "netdev ${T}w at $(netdev_mtu), want 1508"
expect_show "show interfaces names the pair under the port" "$SOCK" "${T}w\.100\.20" -- show interfaces

section "ping v4 and v6 of the pair, the two tags on the wire in order"
capture $T-p eth0 "" "$L2"; CAP=$_CAP_PID
expect_ping  "p pings the pair's address (v4)" $T-p 192.0.2.1
expect_ping6 "p pings the pair's address (v6)" $T-p 2001:db8:20::1
expect_ping  "p pings the plain unit 100 beside it" $T-p 198.51.100.1
expect_ping  "h (behind the router) pings p behind two tags" $T-h 192.0.2.2
expect_ping6 "h pings p behind two tags (v6)" $T-h 2001:db8:20::2
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
pcap_has_l2 "request out of p: 0x88a8 outer VLAN 100 then 0x8100 VLAN 20" "$L2" "ethertype 802\.1Q-QinQ \(0x88a8\), length [0-9]+: vlan 100, p 0, ethertype 802\.1Q \(0x8100\), vlan 20, p 0, ethertype IPv4 \(0x0800\), 192\.0\.2\.2 > 192\.0\.2\.1: ICMP echo request"
pcap_has_l2 "reply out of Teraplane carries the same two tags" "$L2" "ethertype 802\.1Q-QinQ \(0x88a8\), length [0-9]+: vlan 100, p 0, ethertype 802\.1Q \(0x8100\), vlan 20, p 0, ethertype IPv4 \(0x0800\), 192\.0\.2\.1 > 192\.0\.2\.2: ICMP echo reply"
pcap_has_l2 "routed from h: the frame leaves behind two tags too" "$L2" "vlan 100.*vlan 20.*10\.0\.1\.10 > 192\.0\.2\.2: ICMP echo request"
pcap_has_l2 "the plain unit stays a single 0x8100 tag" "$L2" "ethertype 802\.1Q \(0x8100\), length [0-9]+: vlan 100, p 0, ethertype IPv4 \(0x0800\), 198\.51\.100\.1 > 198\.51\.100\.2: ICMP echo reply"
out=$(innns $T-h traceroute -n -q1 -w1 192.0.2.2 2>/dev/null)
grep -q "^ 1  10\.0\.1\.1" <<<"$out" && grep -q "192\.0\.2\.2" <<<"$out" && pass "traceroute h to p: the router, then p" || fail "traceroute: $out"
sleep 1 # the router rate-limits the ICMPv6 errors it originates: probe one at a time
out=$(innns $T-h traceroute -6 -n -N 1 -q3 -w2 2001:db8:20::2 2>/dev/null)
grep -q "^ 1 .*2001:db8:1::1" <<<"$out" && grep -q "2001:db8:20::2" <<<"$out" && pass "traceroute6 h to p: the router, then p" || fail "traceroute6: $out"

section "pairs are isolated: other inner tags, other outer tags"
conf_set set interfaces ${T}w service-vlan 100 vlan 30 address 192.0.3.1/24
conf_set set interfaces ${T}w service-vlan 100 vlan 30 address 2001:db8:31::1/64
conf_set set interfaces ${T}w service-vlan 200 vlan 20 address 192.0.5.1/24
expect_ok "commit of 100.30 and 200.20" rc "$SOCK" commit
expect_ping "100.30" $T-p 192.0.3.1
expect_ping "200.20 is not 100.20 (same inner tag, other outer)" $T-p 192.0.5.1
# the address of 100.30 asked on c20: only 100.20's own addresses answer there
cat >"$RUNDIR/arp.py" <<'PY'
import sys
from scapy.all import *
conf.verb = 0
dst = sys.argv[1]
f = Ether(dst="ff:ff:ff:ff:ff:ff", src="02:00:00:00:00:99", type=0x88a8) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=int(sys.argv[2]), type=0x0806) / ARP(op=1, hwsrc="02:00:00:00:00:99", psrc=sys.argv[3], pdst=dst)
ans = srp1(f, iface="eth0", timeout=1.5)
print("ANSWER" if ans is not None and ARP in ans and ans[ARP].op == 2 else "NONE")
PY
r=$(innns $T-p python3 "$RUNDIR/arp.py" 192.0.3.1 20 192.0.2.77 2>/dev/null)
[ "$r" = NONE ] && pass "ARP for 192.0.3.1 (100.30's address) behind 100.20 gets no answer" || fail "ARP for another pair's address was answered: $r"
r=$(innns $T-p python3 "$RUNDIR/arp.py" 192.0.2.1 20 192.0.2.77 2>/dev/null)
[ "$r" = ANSWER ] && pass "ARP for 192.0.2.1 behind 100.20 is answered" || fail "ARP for the pair's own address: $r"
expect_fail "ping -I c20 192.0.3.1: 100.30's address is not reachable over 100.20" innns $T-p ping -c2 -W1 -I c20 192.0.3.1

section "MTU: a 1500-byte packet crosses, a 1501-byte one is answered frag-needed"
r=$(ping_df $T-h -c2 -W2 -s 1472 192.0.2.2 2>&1); grep -q " 0% packet loss" <<<"$r" && pass "DF 1472 (1500 on the wire at L3) h to p over a pair" || fail "DF 1472: $r"
r=$(ping_df $T-p -c2 -W2 -s 1472 10.0.1.10 2>&1); grep -q " 0% packet loss" <<<"$r" && pass "DF 1472 p to h over a pair" || fail "DF 1472 p to h: $r"
r=$(ping_df $T-h -c1 -W2 -s 1473 192.0.2.2 2>&1); grep -qiE "frag(mentation)? needed|mtu = 1500|too long" <<<"$r" && pass "DF 1473 is answered frag-needed" || fail "DF 1473: $r"

section "bulk TCP through a pair, offloads on, both ways, bytes intact"
NOTV4_0=$(rc "$SOCK" show counters 2>/dev/null | grep -iE "drop not-ipv4" | awk '{print $3}')
for ns in $T-h $T-p; do innns $ns ethtool -K eth0 tso on gso on gro on >/dev/null 2>&1; done
ip link set ${T}w up; ethtool -K ${T}w tso on gso on gro on >/dev/null 2>&1; ethtool -K ${T}l tso on gso on gro on >/dev/null 2>&1
tcp_blob() { # <server ns> <server ip> <client ns> <port> : the server sends 6 MB, the client hashes
	innns "$1" python3 -c "
import socket,os,hashlib
d=os.urandom(6*1024*1024); open('$RUNDIR/blob.$4','wb').write(d)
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
read -r n h want <<<"$(tcp_blob $T-p 192.0.2.2 $T-h 9101)"
[ "$n" = $((6*1024*1024)) ] && [ "$h" = "$want" ] && pass "p to h through the pair: 6 MB, same SHA-256" || fail "p to h: $n bytes, $h vs $want"
read -r n h want <<<"$(tcp_blob $T-h 10.0.1.10 $T-p 9102)"
[ "$n" = $((6*1024*1024)) ] && [ "$h" = "$want" ] && pass "h to p through the pair: 6 MB, same SHA-256" || fail "h to p: $n bytes, $h vs $want"
cnt=$(rc "$SOCK" show counters 2>/dev/null)
info "$(grep -iE "gso segmented|not-ipv4" <<<"$cnt" | tr '\n' ' ')"
grep -iE "gso segmented\s+[1-9]" <<<"$cnt" >/dev/null && pass "super-frames were segmented on the way out" || fail "no gso segmentation seen"
n1=$(grep -iE "drop not-ipv4" <<<"$cnt" | awk '{print $3}'); [ "${n1:-0}" = "${NOTV4_0:-0}" ] && pass "the transfers dropped nothing as not-ipv4 (still ${n1:-0})" || fail "not-ipv4 drops went from ${NOTV4_0:-0} to ${n1:-0}"
tx=$(cat /sys/class/net/${T}w/statistics/tx_dropped); [ "$tx" = 0 ] && pass "the netdev dropped no transmit" || fail "tx_dropped = $tx on ${T}w"

section "live changes: move a pair, delete an outer unit, deactivate, commit confirmed"
conf_set delete interfaces ${T}w service-vlan 100 vlan 30
conf_set set interfaces ${T}w service-vlan 100 vlan 40 address 192.0.4.1/24
expect_ok "commit: 100.30 moves to 100.40" rc "$SOCK" commit
innns $T-p ip link add link s100 name c40 type vlan id 40; innns $T-p ip link set c40 up; innns $T-p ip addr add 192.0.4.2/24 dev c40
expect_ping "100.40 answers" $T-p 192.0.4.1
expect_noping "100.30 is gone" $T-p 192.0.3.1
expect_ping "100.20 untouched by the move" $T-p 192.0.2.1
conf_set deactivate interfaces ${T}w service-vlan 100 vlan 20
expect_ok "commit: deactivate 100.20" rc "$SOCK" commit
expect_noping "a deactivated pair does not answer" $T-p 192.0.2.1
expect_ping "its sibling 100.40 and the plain unit 100 still do" $T-p 192.0.4.1
conf_set activate interfaces ${T}w service-vlan 100 vlan 20
expect_ok "commit: activate 100.20" rc "$SOCK" commit
expect_ping "100.20 is back" $T-p 192.0.2.1
conf_set delete interfaces ${T}w service-vlan 200
expect_ok "commit: delete outer 200 (and 200.20 with it)" rc "$SOCK" commit
expect_noping "200.20 is gone with its outer unit" $T-p 192.0.5.1
conf_set delete interfaces ${T}w service-vlan 100 vlan 40
expect_ok "commit -confirm arms a delete of 100.40" rc "$SOCK" commit -confirm 8s
expect_fail "100.40 is down while the commit waits to be confirmed" innns $T-p ping -c1 -W1 192.0.4.1
expect_eventually "unconfirmed: 100.40 is back by itself" 30 innns $T-p ping -c1 -W1 192.0.4.1
expect_ok "a commit that fails leaves the pair alone" bash -c "! $TERACTL -socket $SOCK set interfaces ${T}w service-vlan 100 vlan 20 vlan 5 address 192.0.9.1/24"
expect_ping "100.20 still answers after the refused change" $T-p 192.0.2.1

section "service-vlan 100 and vlan 100 never touch each other"
# a ping of one runs through the commits that take the other away and bring it back
no_loss() { # <desc> <ns> <ping args> -- <commands>
	local d="$1" ns="$2"; shift 2
	local args=(); while [ "$1" != -- ]; do args+=("$1"); shift; done; shift
	innns "$ns" ping -c 45 -i 0.2 -W1 "${args[@]}" >"$RUNDIR/noloss.txt" 2>&1 & local pp=$!
	_PIDS+=("$pp"); sleep 0.6
	"$@"
	wait $pp 2>/dev/null
	grep -q " 0% packet loss" "$RUNDIR/noloss.txt" && pass "$d" || fail "$d: $(grep 'packet loss' "$RUNDIR/noloss.txt")"
}
commit_set() { local c; for c in "$@"; do conf_set $c; done; rc "$SOCK" commit >/dev/null 2>&1 || fail "commit of: $*"; }
cross_unit() { # the plain unit goes, deactivated and then deleted, and comes back each time
	commit_set "deactivate interfaces ${T}w vlan 100"
	sleep 1; commit_set "activate interfaces ${T}w vlan 100"
	sleep 1; commit_set "delete interfaces ${T}w vlan 100"
	sleep 1; commit_set "set interfaces ${T}w vlan 100 address 198.51.100.1/24"
}
cross_container() { # the container goes, deactivated and then deleted, and comes back each time
	commit_set "deactivate interfaces ${T}w service-vlan 100"
	sleep 1; commit_set "activate interfaces ${T}w service-vlan 100"
	sleep 1; commit_set "delete interfaces ${T}w service-vlan 100"
	sleep 1; commit_set "set interfaces ${T}w service-vlan 100 vlan 20 address 192.0.2.1/24" "set interfaces ${T}w service-vlan 100 vlan 20 address 2001:db8:20::1/64"
}
expect_ping "100.20 (service-vlan 100) answers" $T-p 192.0.2.1
expect_ping "the plain unit 100 answers" $T-p 198.51.100.1
no_loss "100.20 answers every ping while vlan 100 is deactivated, activated, deleted and added" $T-p 192.0.2.1 -- cross_unit
expect_ping "the plain unit 100 is back" $T-p 198.51.100.1
no_loss "the plain unit 100 answers every ping while service-vlan 100 is deactivated, activated, deleted and added" $T-p 198.51.100.1 -- cross_container
expect_ping "100.20 is back with its container" $T-p 192.0.2.1
expect_ping6 "and over IPv6" $T-p 2001:db8:20::1
# the container alone: no vlan 100 at all, the pairs still answer, p's eth0.100 does not
commit_set "delete interfaces ${T}w vlan 100"
expect_ping "service-vlan 100 alone: 100.20 answers" $T-p 192.0.2.1
expect_noping "service-vlan 100 alone: there is no unit for plain tag 100" $T-p 198.51.100.1
commit_set "set interfaces ${T}w vlan 100 address 198.51.100.1/24"
expect_ping "vlan 100 added beside it: the plain unit answers" $T-p 198.51.100.1
expect_ping "and 100.20 still does" $T-p 192.0.2.1

section "service-vlan 300 protocol 802.1q: 0x8100 then 0x8100"
innns $T-p ip link add link eth0 name q300 type vlan id 300
innns $T-p ip link add link q300 name q10 type vlan id 10
innns $T-p ip link set q300 mtu 1504; innns $T-p ip link set q10 mtu 1500
innns $T-p ip link set q300 up; innns $T-p ip link set q10 up
innns $T-p ip addr add 192.0.6.2/24 dev q10; innns $T-p ip -6 addr add 2001:db8:60::2/64 dev q10 nodad
innns $T-p ip route add 10.0.1.10/32 via 192.0.6.1 dev q10 # what the q pair carries goes both ways over it
conf_set set interfaces ${T}w service-vlan 300 protocol 802.1q
conf_set set interfaces ${T}w service-vlan 300 vlan 10 address 192.0.6.1/24
conf_set set interfaces ${T}w service-vlan 300 vlan 10 address 2001:db8:60::1/64
expect_ok "commit of service-vlan 300 protocol 802.1q with a pair" rc "$SOCK" commit
[ "$(netdev_mtu)" = 1508 ] && pass "the netdev stays at 1508" || fail "netdev ${T}w at $(netdev_mtu), want 1508"
expect_show "show interfaces names the pair" "$SOCK" "${T}w\.300\.10" -- show interfaces
capture $T-p eth0 "" "$RUNDIR/q.pcap"; CAP=$_CAP_PID
expect_ping  "p pings the 802.1q pair's address (v4)" $T-p 192.0.6.1
expect_ping6 "p pings it over IPv6" $T-p 2001:db8:60::1
expect_ping  "h pings p behind 0x8100 + 0x8100 (routed)" $T-h 192.0.6.2
expect_ping  "100.20 (802.1ad) is not disturbed" $T-p 192.0.2.1
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
pcap_has_l2 "request out of p: 0x8100 VLAN 300 then 0x8100 VLAN 10" "$RUNDIR/q.pcap" "ethertype 802\.1Q \(0x8100\), length [0-9]+: vlan 300, p 0, ethertype 802\.1Q.*vlan 10, p 0, ethertype IPv4 \(0x0800\), 192\.0\.6\.2 > 192\.0\.6\.1: ICMP echo request"
pcap_has_l2 "the reply carries the same two 0x8100 tags" "$RUNDIR/q.pcap" "ethertype 802\.1Q \(0x8100\), length [0-9]+: vlan 300, p 0, ethertype 802\.1Q.*vlan 10, p 0, ethertype IPv4 \(0x0800\), 192\.0\.6\.1 > 192\.0\.6\.2: ICMP echo reply"
pcap_lacks "no 0x88a8 frame carries the pair's addresses" "$RUNDIR/q.pcap" "88a8.*192\.0\.6\."
r=$(ping_df $T-p -c2 -W2 -s 1472 -I 192.0.6.2 10.0.1.10 2>&1); grep -q " 0% packet loss" <<<"$r" && pass "DF 1472 p to h over the 802.1q pair" || fail "DF 1472: $r"
r=$(ping_df $T-h -c2 -W2 -s 1472 192.0.6.2 2>&1); grep -q " 0% packet loss" <<<"$r" && pass "DF 1472 h to p over the 802.1q pair" || fail "DF 1472 h to p: $r"
r=$(ping_df $T-h -c1 -W2 -s 1473 192.0.6.2 2>&1); grep -qiE "frag(mentation)? needed|mtu = 1500|too long" <<<"$r" && pass "DF 1473 is answered frag-needed" || fail "DF 1473: $r"
read -r n h want <<<"$(tcp_blob $T-p 192.0.6.2 $T-h 9103)"
[ "$n" = $((6*1024*1024)) ] && [ "$h" = "$want" ] && pass "802.1q pair, 6 MB toward h, same SHA-256" || fail "802.1q pair to h: $n bytes, $h vs $want"
read -r n h want <<<"$(tcp_blob $T-h 10.0.1.10 $T-p 9104)"
[ "$n" = $((6*1024*1024)) ] && [ "$h" = "$want" ] && pass "802.1q pair, 6 MB toward p, same SHA-256" || fail "802.1q pair to p: $n bytes, $h vs $want"
# the protocols do not see each other: the same ARP for the pair's address is answered behind the right outer type only
cat >"$RUNDIR/arp2.py" <<'PY'
import sys
from scapy.all import *
conf.verb = 0
outer = Dot1AD if sys.argv[1] == "ad" else Dot1Q
f = Ether(dst="ff:ff:ff:ff:ff:ff", src="02:00:00:00:00:99") / outer(vlan=int(sys.argv[2]), type=0x8100) / Dot1Q(vlan=int(sys.argv[3]), type=0x0806) / ARP(op=1, hwsrc="02:00:00:00:00:99", psrc=sys.argv[5], pdst=sys.argv[4])
ans = srp1(f, iface="eth0", timeout=1.5)
print("ANSWER" if ans is not None and ARP in ans and ans[ARP].op == 2 else "NONE")
PY
r=$(innns $T-p python3 "$RUNDIR/arp2.py" q 300 10 192.0.6.1 192.0.6.77 2>/dev/null)
[ "$r" = ANSWER ] && pass "ARP behind 0x8100/300 + 0x8100/10 for 192.0.6.1 is answered" || fail "ARP behind the 802.1q pair: $r"
r=$(innns $T-p python3 "$RUNDIR/arp2.py" ad 300 10 192.0.6.1 192.0.6.77 2>/dev/null)
[ "$r" = NONE ] && pass "the same ARP behind 0x88a8/300 is not answered (the service-vlan is 802.1q)" || fail "ARP behind 0x88a8 on an 802.1q service-vlan: $r"
r=$(innns $T-p python3 "$RUNDIR/arp2.py" q 100 20 192.0.2.1 192.0.2.77 2>/dev/null)
[ "$r" = NONE ] && pass "ARP behind 0x8100/100 + 0x8100/20 is not answered either (service-vlan 100 is 802.1ad)" || fail "ARP behind 0x8100/100: $r"
# vlan 300 and an 802.1q service-vlan 300 would both take the frames tagged 802.1Q 300
out=$( { rc "$SOCK" set interfaces ${T}w vlan 300 address 192.0.8.1/24; rc "$SOCK" commit; } 2>&1 )
grep -q "vlan 300 and service-vlan 300 (protocol 802.1q) both take frames tagged 802.1Q 300" <<<"$out" && pass "vlan 300 beside an 802.1q service-vlan 300 is refused, with the reason" || fail "collision: $out"
rc "$SOCK" delete interfaces ${T}w vlan 300 >/dev/null 2>&1; rc "$SOCK" discard >/dev/null 2>&1
expect_ping "the refused commit changed nothing: the 802.1q pair answers" $T-p 192.0.6.1
# the protocol changes, the pair keeps its name: the port is reopened and the peer's 802.1ad devices answer
innns $T-p ip link add link eth0 name s300 type vlan proto 802.1ad id 300
innns $T-p ip link add link s300 name a10 type vlan id 10
innns $T-p ip link set s300 mtu 1504; innns $T-p ip link set a10 mtu 1500; innns $T-p ip link set s300 up
conf_set delete interfaces ${T}w service-vlan 300 protocol
expect_ok "commit: service-vlan 300 goes back to 802.1ad (the port is reopened)" rc "$SOCK" commit
innns $T-p ip link set q10 down; innns $T-p ip link set a10 up; innns $T-p ip addr add 192.0.6.2/24 dev a10
innns $T-p ip neigh flush all
expect_eventually "the pair now answers behind 0x88a8" 30 innns $T-p ping -c1 -W1 192.0.6.1
expect_ping "100.20 came back with the port" $T-p 192.0.2.1
[ "$(netdev_mtu)" = 1508 ] && pass "the netdev is still at 1508" || fail "netdev ${T}w at $(netdev_mtu), want 1508"
conf_set set interfaces ${T}w service-vlan 300 protocol 802.1q
expect_ok "commit: and to 802.1q again" rc "$SOCK" commit
innns $T-p ip addr del 192.0.6.2/24 dev a10; innns $T-p ip link set a10 down; innns $T-p ip link set q10 up
innns $T-p ip addr add 192.0.6.2/24 dev q10 2>/dev/null; innns $T-p ip neigh flush all
expect_eventually "and answers behind 0x8100 + 0x8100 again" 30 innns $T-p ping -c1 -W1 192.0.6.1
innns $T-p ip route del 10.0.1.10/32 2>/dev/null

section "a port restart (new MAC) with pairs on the port: they come back, the netdev stays at 1508"
conf_set set interfaces ${T}w mac 02:00:00:57:05:78
expect_ok "commit: the port reopens with another MAC" rc "$SOCK" commit
innns $T-p ip neigh flush all
expect_ping "100.20 answers after the port restart" $T-p 192.0.2.1
expect_ping6 "and over IPv6" $T-p 2001:db8:20::1
expect_ping "h reaches p through the restarted port" $T-h 192.0.2.2
expect_ping "the 802.1q pair answers after the restart" $T-p 192.0.6.1
[ "$(netdev_mtu)" = 1508 ] && pass "the netdev is still at 1508 after the restart" || fail "netdev ${T}w at $(netdev_mtu) after the restart"
r=$(ping_df $T-h -c2 -W2 -s 1472 192.0.2.2 2>&1); grep -q " 0% packet loss" <<<"$r" && pass "DF 1472 crosses after the restart" || fail "DF 1472 after the restart: $r"
conf_set delete interfaces ${T}w mac
expect_ok "commit: the MAC goes back to the port's own" rc "$SOCK" commit
innns $T-p ip neigh flush all
expect_ping "100.20 answers after the second restart" $T-p 192.0.2.1

section "DHCP on a pair (dnsmasq)"
if [ -x /usr/sbin/dnsmasq ]; then
	DHCP_LOW=192.0.7.50 DHCP_HIGH=192.0.7.60 DHCP_GW=192.0.7.1 # a subnet of its own: 192.0.2.0/24 is 100.20's
	conf_set set interfaces ${T}w service-vlan 100 vlan 50 dhcp
	innns $T-p ip link add link s100 name c50 type vlan id 50; innns $T-p ip link set c50 up
	peer_up $T-p c50
	dnsmasq_start $T-p c50 && {
		expect_ok "commit: dhcp on 100.50" rc "$SOCK" commit
		wait_for 30 dhcp_is "$SOCK" ${T}w.100.50 bound
		[ "$(dhcp_field "$SOCK" ${T}w.100.50 state)" = bound ] && pass "100.50 got a lease" || fail "100.50 has no lease"
		a=$(dhcp_field "$SOCK" ${T}w.100.50 address); info "lease: $a"
		case "$a" in 192.0.7.5*|192.0.7.60*) pass "the address is of the server's range";; *) fail "address '$a'";; esac
		conf_set delete interfaces ${T}w service-vlan 100 vlan 50
		expect_ok "commit: delete the pair that holds the lease" rc "$SOCK" commit
		expect_eventually "the lease is gone with the pair" 10 bash -c "! $TERACTL -socket $SOCK show rib | grep -q '^0\.0\.0\.0/0 '"
		kill "$(cat "$RUNDIR/dnsmasq.pid")" 2>/dev/null; innns $T-p ip link del c50
	}
else
	info "SKIP: dnsmasq is not installed (DHCP on a pair)"
fi

section "VRRP, BGP and BFD (FRR bgpd and bfdd) on the pair 100.20"
source "$(dirname "$0")/../lib/vrrp.sh"
HAVE_FRR=""; [ -x /usr/lib/frr/bfdd ] && [ -x /usr/lib/frr/zebra ] && id frr >/dev/null 2>&1 && HAVE_FRR=1
[ -n "$HAVE_FRR" ] || info "SKIP: FRR (zebra, bgpd, bfdd) is not installed: no BGP or BFD on a pair"
innns $T-p ip addr add 198.18.0.1/32 dev lo
cat >"$RUNDIR/proto.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; address 2001:db8:1::1/64; }
    ${T}w {
        driver afpacket;
        vlan 100 { address 198.51.100.1/24; }
        service-vlan 100 {
            vlan 20 { address 192.0.2.1/24; address 2001:db8:20::1/64; vrrp 7 { address 192.0.2.254; priority 200; } }
            vlan 40 { address 192.0.4.1/24; }
        }
        service-vlan 300 { protocol 802.1q; vlan 10 { address 192.0.6.1/24; address 2001:db8:60::1/64; } }
    }
}
routing {
    table main { $( [ -n "$HAVE_FRR" ] && echo "route 203.0.113.0/24 { next-hop 192.0.2.2; bfd; }" ) }
    $( [ -n "$HAVE_FRR" ] && echo "bgp {
        local-as 65001; router-id 10.0.1.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 192.0.2.2 { peer-as 65010; import accept-all; }
    }" )
}
CONF
capture $T-p eth0 "" "$RUNDIR/vrrp.pcap"; CAP=$_CAP_PID
expect_ok "config load: VRRP group, BGP neighbor and BFD route on the pair" rc "$SOCK" config load "$RUNDIR/proto.conf"
expect_ok "commit" rc "$SOCK" commit
expect_eventually "VRRP 7 on 100.20 is Active alone" 20 vr_is "$SOCK" ${T}w.100.20 7 ipv4 state active
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
pcap_has_l2 "its advertisements leave behind two tags" "$RUNDIR/vrrp.pcap" "ethertype 802\.1Q-QinQ \(0x88a8\).*vlan 100, p [0-9], ethertype 802\.1Q \(0x8100\), vlan 20, p [0-9], ethertype IPv4.*VRRPv3, Advertisement"
expect_ping "the virtual address answers from p" $T-p 192.0.2.254
if [ -n "$HAVE_FRR" ]; then
	source "$(dirname "$0")/../lib/bfd.sh"
	est() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qiE "192\.0\.2\.2.*ESTABLISHED"; }
	frr_bfd_start $T-p /run/frr-$T "bfd
 peer 192.0.2.1 interface c20
$BFD_TIMERS
 exit
exit" "router bgp 65010
 bgp router-id 192.0.2.2
 no bgp ebgp-requires-policy
 neighbor 192.0.2.1 remote-as 65001
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
!" && {
		expect_eventually "BGP session to 192.0.2.2 over the pair is ESTABLISHED" 60 est
		learned() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^198\.18\.0\.1/32[[:space:]]+bgp.*192\.0\.2\.2"; }
		expect_eventually "198.18.0.1/32 learned from FRR through the pair" 20 learned
		expect_ping "h reaches 198.18.0.1 through the BGP route and the pair" $T-h 198.18.0.1
		expect_eventually "BFD session to 192.0.2.2 is Up over the pair" 20 bfd_is "$SOCK" 192.0.2.2 up
		[ "$(bfd_field "$SOCK" 192.0.2.2 interface)" = ${T}w.100.20 ] && pass "show bfd names the unit ${T}w.100.20" || fail "bfd interface: $(bfd_field "$SOCK" 192.0.2.2 interface)"
		expect_ping "203.0.113.1 is reached through the BFD-tracked route" $T-h 203.0.113.1
		cut_ms $T-p eth0 bfd_is "$SOCK" 192.0.2.2 down
		expect_cut "BFD over the pair declares the session down"
		uncut $T-p eth0
		expect_eventually "and Up again once the link is back" 20 bfd_is "$SOCK" 192.0.2.2 up
	}
	frr_stop
fi
panics_zero && pass "no panic after the protocols" || fail "panics nonzero"

section "hostile frames: nothing panics, routing goes on"
TMAC=$(cat /sys/class/net/${T}w/address)
cat >"$RUNDIR/hostile.py" <<PY
import random
from scapy.all import *
conf.verb = 0
tm = "$TMAC"; me = "02:00:00:00:00:99"
ip = IP(src="192.0.2.2", dst="10.0.1.10") / ICMP()
fr = []
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=20, type=0x8100) / Dot1Q(vlan=5, type=0x0800) / ip)   # three tags
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=0, type=0x0800) / ip)                                 # C VID 0
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=0, type=0x8100) / Dot1Q(vlan=20, type=0x0800) / ip)                                   # S VID 0
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=100, type=0x88a8) / Dot1Q(vlan=20, type=0x0800) / ip)                                 # inner is 0x88a8
fr.append(Ether(dst=tm, src=me, type=0x9100) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=20, type=0x0800) / ip)                                 # 0x9100 outer
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=999, type=0x8100) / Dot1Q(vlan=20, type=0x0800) / ip)                                 # unknown S
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=999, type=0x0800) / ip)                                # unknown C
# the same against the 802.1q service-vlan 300 (pair 300.10)
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=300, type=0x8100) / Dot1Q(vlan=10, type=0x8100) / Dot1Q(vlan=5, type=0x0800) / ip)  # q: three tags
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=300, type=0x88a8) / Dot1AD(vlan=10, type=0x0800) / ip)                               # q: inner is 0x88a8
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=300, type=0x8100) / Dot1Q(vlan=0, type=0x0800) / ip)                                 # q: C VID 0
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=300, type=0x8100) / Dot1Q(vlan=999, type=0x0800) / ip)                               # q: unknown C
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=999, type=0x8100) / Dot1Q(vlan=10, type=0x0800) / ip)                                # q: unknown S
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=300, type=0x0800) / ip)                                                              # q: S only
fr.append(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=300, type=0x8100) / Dot1Q(vlan=10, type=0x0800) / ip)                               # 0x88a8 on an 802.1q S
fr.append(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=100, type=0x8100) / Dot1Q(vlan=20, type=0x0800) / ip)                                # 0x8100 on an 802.1ad S
goodq = bytes(Ether(dst=tm, src=me, type=0x8100) / Dot1Q(vlan=300, type=0x8100) / Dot1Q(vlan=10, type=0x0800) / ip)
for n in range(0, 24):
    fr.append(Raw(goodq[:n]))
random.seed(7)
for _ in range(10000):
    b = bytearray(goodq)
    for _ in range(random.randint(1, 4)):
        b[random.randint(0, len(b) - 1)] = random.randint(0, 255)
    fr.append(Raw(bytes(b[:random.randint(12, len(b))])))
for _ in range(2000):
    fr.append(Ether(dst=tm, src=me, type=0x8100) / Raw(os.urandom(random.randint(0, 120))))
good = bytes(Ether(dst=tm, src=me, type=0x88a8) / Dot1AD(vlan=100, type=0x8100) / Dot1Q(vlan=20, type=0x0800) / ip)
for n in range(0, 24):
    fr.append(Raw(good[:n]))                                                                                                                      # cut short everywhere
random.seed(5)
for _ in range(10000):
    b = bytearray(good)
    for _ in range(random.randint(1, 4)):
        b[random.randint(0, len(b) - 1)] = random.randint(0, 255)
    fr.append(Raw(bytes(b[:random.randint(12, len(b))])))
for _ in range(2000):
    fr.append(Ether(dst=tm, src=me, type=0x88a8) / Raw(os.urandom(random.randint(0, 120))))
sendp(fr, iface="eth0", verbose=0, inter=0)
PY
innns $T-p python3 "$RUNDIR/hostile.py" >/dev/null 2>&1 && pass "hostile frames sent, 802.1ad and 802.1q" || fail "hostile.py failed"
sleep 1
panics_zero && pass "panics counter is zero" || fail "panics nonzero"
expect_ping "routing goes on over a pair" $T-p 192.0.2.1
expect_ping "and over the 802.1q pair" $T-p 192.0.6.1
expect_ping "and from h through it" $T-h 192.0.2.2
kill -0 "$LASTPID" 2>/dev/null && pass "teraplane is still running" || fail "teraplane died"

section "stop: the netdev is given back at 1500"
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; sleep 1
[ "$(netdev_mtu)" = 1500 ] && pass "netdev ${T}w back at 1500 after the daemon stopped" || fail "netdev ${T}w at $(netdev_mtu) after the stop"

section "a bond of two veth behind a Linux bridge, a service-vlan of each protocol on it"
# model: lab 258. The members trunk into a bridge that forwards any ethertype; a host behind it stacks
# the tags the way a customer's switch would.
BR=${T}br; BH=$T-bh
nsadd $BH
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR type bridge stp_state 0 forward_delay 0; ip link set $BR up
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}bh $BH eth0; ip link set ${T}bh master $BR up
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
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0 {
        bond { member ${T}m0; member ${T}m1; }
        service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }
        service-vlan 300 { protocol 802.1q; vlan 10 { address 192.0.6.1/24; } }
    }
}
routing { table main { } }
CONF
start_teraplane "$RUNDIR/bond.conf" "$SOCK" || { fail "teraplane start (bond)"; finish; exit 1; }
expect_ping "behind the bridge: bond0.100.20 answers (0x88a8 then 0x8100 over the members)" $BH 192.0.2.1
expect_ping "behind the bridge: bond0.300.10 answers (0x8100 then 0x8100 over the members)" $BH 192.0.6.1
# what the router sends leaves on a member, behind the pair's two tags
for kind in ad q; do
	C0="$RUNDIR/b0.pcap"; C1="$RUNDIR/b1.pcap"
	if [ $kind = ad ]; then flt="vlan 100"; src=192.0.2.2; dst=192.0.2.1; else flt="vlan 300"; src=192.0.6.2; dst=192.0.6.1; fi
	tcpdump -ln -Q in -e -i ${T}m0b --immediate-mode -w "$C0" "$flt" >/dev/null 2>&1 & q0=$!
	tcpdump -ln -Q in -e -i ${T}m1b --immediate-mode -w "$C1" "$flt" >/dev/null 2>&1 & q1=$!
	sleep 0.4
	for i in $(seq 1 40); do innns $BH ping -c1 -W1 -I $src $dst >/dev/null 2>&1; done
	sleep 0.5; kill $q0 $q1 2>/dev/null; wait $q0 $q1 2>/dev/null
	n0=$(tcpdump -nr "$C0" 2>/dev/null | grep -c "ICMP echo reply"); n1=$(tcpdump -nr "$C1" 2>/dev/null | grep -c "ICMP echo reply")
	info "$kind: replies on member 0: $n0, on member 1: $n1"
	[ $((n0 + n1)) -ge 40 ] && pass "$kind: the 40 replies left the bond behind the pair's tags" || fail "$kind: $((n0 + n1)) of 40 replies seen"
done
# a pair added at run time joins the members, one of each protocol, and goes again
conf_set set interfaces bond0 service-vlan 100 vlan 30 address 192.0.3.1/24
conf_set set interfaces bond0 service-vlan 300 vlan 11 address 192.0.7.1/24
expect_ok "commit: 100.30 and 300.11 on the bond" rc "$SOCK" commit
innns $BH ip link add link s100 name c30 type vlan id 30; innns $BH ip link set c30 mtu 1500 up; innns $BH ip addr add 192.0.3.2/24 dev c30
innns $BH ip link add link q300 name q11 type vlan id 11; innns $BH ip link set q11 mtu 1500 up; innns $BH ip addr add 192.0.7.2/24 dev q11
expect_ping "bond0.100.30, added live, answers" $BH 192.0.3.1
expect_ping "bond0.300.11, added live, answers" $BH 192.0.7.1
conf_set delete interfaces bond0 service-vlan 100 vlan 30
conf_set delete interfaces bond0 service-vlan 300 vlan 11
expect_ok "commit: both go" rc "$SOCK" commit
expect_noping "bond0.100.30 is gone" $BH 192.0.3.1
expect_noping "bond0.300.11 is gone" $BH 192.0.7.1
expect_ping "the first two pairs are untouched" $BH 192.0.2.1
expect_ping "and so is 300.10" $BH 192.0.6.1
panics_zero && pass "no panic on the bond" || fail "panics nonzero on the bond"
finish
