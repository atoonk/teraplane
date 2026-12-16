#!/usr/bin/env bash
# 531 - An announcement goes out on a link that can carry it, and only for a
#       commit that stood.
#
#        r1 (a1; a2, a3 and a4 arrive by commit)    r1 (bond0 = a1 + a2)
#         |          |                                 |        |
#        lan1       lan2                              lan1     lan2 (down)
#         |          |
#        host h     host j
#
# Lab 530 holds the announcement itself, and lab 532 when it is repeated.
# This one holds where it goes:
#   - the link is down when the commit restarts the ports, and stays down
#     over a second restart: the addresses are announced when it returns;
#   - two restarts that owe the same address, or other addresses of the same
#     port, are one debt: no address is sent twice in a row;
#   - a port the commit opens, new or with other attributes, announces every
#     address it has;
#   - an IRB unit announces when the link of its bridge member returns, on
#     the members its bridge domain has by then: another port, the same port
#     attached another way, a bond with other members;
#   - a bond with no member to send on announces nothing, not through a port
#     that left it and not while it is below min-links;
#   - a bond that comes up inside a commit announces once when the commit
#     stood, and nothing when it failed.
# Each is read from a capture.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e531
S1="$RUNDIR/$T-1.sock"
A1=${T}a1 A2=${T}a2 A3=${T}a3 A4=${T}a4 A6=${T}a6

is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: got [$2], want [$3]"; }
atleast() { [ "$2" -ge 1 ] && pass "$1 ($2)" || fail "$1: none"; }
stopcap() { kill "$@" 2>/dev/null; wait "$@" 2>/dev/null; }
stoprouter() { kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; }
# said <pcap> <address> : gratuitous ARPs and unsolicited neighbor
# advertisements for the address, tagged or not, whatever the source MAC
said() { tcpdump -nne -r "$1" 2>/dev/null | grep -cE "who-has $2 .*tell $2,|tgt is $2,"; }
# saidfrom <pcap> <address> <mac> : the same, from one source MAC
saidfrom() { tcpdump -nne -r "$1" 2>/dev/null | grep -E "who-has $2 .*tell $2,|tgt is $2," | grep -c "^[0-9:.]* $3 "; }
# times <pcap> <address> <mac|irb> : when each announcement of the address
# was captured, from that MAC, or (irb) from any but the virtual ones
times() {
	tcpdump -tt -nne -r "$1" 2>/dev/null | grep -E "who-has $2 .*tell $2,|tgt is $2," |
		if [ "$3" = irb ]; then grep -vE "$VMACS"; else grep -E "^[0-9.]* $3 "; fi | awk '{print $1}'
}
# told <what> <pcap> <address> <mac|irb> : the address is announced, and never
# twice within half a second. A link that comes up has the announcement
# again a second later and at growing intervals (lab 532): how many of those
# a capture holds is a matter of how long it ran. Two debts for one address
# would send it twice in the same instant. With a fifth argument, at least
# that many: a link that is new to an interface which still owes has the
# announcement again, as one that came up does.
told() {
	local t n gap
	t=$(times "$2" "$3" "$4")
	n=$(printf '%s' "$t" | grep -c .)
	gap=$(printf '%s\n' "$t" | awk 'NR > 1 && (m == "" || $1 - p < m) { m = $1 - p } { p = $1 } END { print (m == "" ? 9 : m) }')
	if [ "$n" -ge "${5:-1}" ] && awk "BEGIN { exit !($gap >= 0.5) }"; then pass "$1 ($n in the capture, never twice within half a second)"
	else fail "$1: $n in the capture, the closest two ${gap} s apart"; fi
}
neigh() { ip -n "$1" neigh show "$2" | awk '{for (i = 1; i < NF; i++) if ($i == "lladdr") print $(i+1)}'; }
commit() { # <what> <expect restart: yes|no>
	rc "$S1" show diff >"$RUNDIR/plan.out" 2>&1
	rc "$S1" commit >"$RUNDIR/commit.out" 2>&1 || { fail "$1: commit failed: $(head -3 "$RUNDIR/commit.out")"; rc "$S1" discard >/dev/null 2>&1; return 1; }
	if [ "$2" = yes ]; then
		grep -qi "restart" "$RUNDIR/plan.out" && pass "$1: committed, and the plan names a port restart" || { fail "$1: the plan names no port restart"; sed 's/^/    /' "$RUNDIR/plan.out"; }
	else
		grep -qi "restart" "$RUNDIR/plan.out" && { fail "$1: the plan names a port restart"; sed 's/^/    /' "$RUNDIR/plan.out"; } || pass "$1: committed, no port restart"
	fi
}

section "Topology"
vrswitch $T-sw lan1 lan2
vrport $A1 $T-sw a1 lan1
vrport $A2 $T-sw a2 lan2
vrport $A3 $T-sw a3 lan2
vrport $A4 $T-sw a4 lan1
vrhost $T-h $T-sw h0 lan1 198.51.100.10/24 198.51.100.2 2001:db8:2::10/64 2001:db8:2::2
vrhost $T-j $T-sw j0 lan2 192.0.2.10/24 192.0.2.1 2001:db8:10::10/64 2001:db8:10::1
MAC1=$(cat /sys/class/net/$A1/address)
MAC2=$(cat /sys/class/net/$A2/address)
cat >"$RUNDIR/r1.conf" <<CONF
system { hostname r1; }
interfaces {
    $A1 { driver afpacket; address 198.51.100.2/24; address 2001:db8:2::2/64; }
}
routing { table main { } }
CONF
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
expect_ping "host -> r1" $T-h 198.51.100.2

section "the link is down across a port restart, and across a second one"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/late.pcap"; CAPH=$_CAP_PID
capture $T-j eth0 "arp or icmp6" "$RUNDIR/new.pcap"; CAPJ=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" set interfaces $A2 driver afpacket >/dev/null
rc "$S1" set interfaces $A2 address 192.0.2.1/24 >/dev/null
rc "$S1" set interfaces $A2 address 2001:db8:10::1/64 >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.3/24 >/dev/null
rc "$S1" set interfaces $A1 address 2001:db8:2::3/64 >/dev/null
commit "a new port with addresses, and two addresses on the port whose link is down" yes
sleep 2
rc "$S1" set interfaces $A3 driver afpacket >/dev/null
rc "$S1" set interfaces $A1 linux-cp on >/dev/null
commit "a third port, and the dark port reopened: the second restart" yes
sleep 2
stopcap $CAPJ
atleast "the new port announces its IPv4 address" "$(saidfrom "$RUNDIR/new.pcap" 192.0.2.1 $MAC2)"
atleast "the new port announces its IPv6 address" "$(saidfrom "$RUNDIR/new.pcap" 2001:db8:10::1 $MAC2)"
capture $T-j eth0 "arp or icmp6" "$RUNDIR/replace.pcap"; CAPJ=$_CAP_PID
expect_ping "host j -> the new port" $T-j 192.0.2.1
ip -n $T-sw link set a1 up
sleep 3
stopcap $CAPH
# Both restarts owe the added addresses (the second reopened the port, which
# announces all it has): that is one debt, not two.
told "the IPv4 address is announced when the link is back, two restarts later" "$RUNDIR/late.pcap" 198.51.100.3 $MAC1
told "the IPv6 address is announced when the link is back" "$RUNDIR/late.pcap" 2001:db8:2::3 $MAC1
told "the address the reopened port had is announced" "$RUNDIR/late.pcap" 198.51.100.2 $MAC1
expect_ping "host -> the late address" $T-h 198.51.100.3
expect_ping6 "host -> the late address, IPv6" $T-h 2001:db8:2::3

section "a port reopened with other attributes, and an address more"
rc "$S1" set interfaces $A2 linux-cp on >/dev/null
rc "$S1" set interfaces $A2 address 192.0.2.4/24 >/dev/null
rc "$S1" set interfaces $A2 address 2001:db8:10::4/64 >/dev/null
commit "linux-cp on the port and an address" yes
sleep 3
stopcap $CAPJ
atleast "the added IPv4 address is announced" "$(saidfrom "$RUNDIR/replace.pcap" 192.0.2.4 $MAC2)"
atleast "the added IPv6 address is announced" "$(saidfrom "$RUNDIR/replace.pcap" 2001:db8:10::4 $MAC2)"
atleast "the address it had is announced with it" "$(saidfrom "$RUNDIR/replace.pcap" 192.0.2.1 $MAC2)"
expect_ping "host -> the added address" $T-j 192.0.2.4

section "two restarts that add different addresses to the port whose link is down"
# The second restart names the port again, with other addresses: what the
# first one owes is still owed. Each restart adds two addresses of a family
# to one port, which the plan lists apart: each is one debt all the same.
capture $T-h eth0 "arp or icmp6" "$RUNDIR/apart.pcap"; CAPH=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" set interfaces $A3 linux-cp on >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.7/24 >/dev/null
rc "$S1" set interfaces $A1 address 2001:db8:2::7/64 >/dev/null
commit "two addresses on the dark port, and another port reopened" yes
sleep 1
rc "$S1" set interfaces $A4 driver afpacket >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.8/24 >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.9/24 >/dev/null
rc "$S1" set interfaces $A1 address 2001:db8:2::8/64 >/dev/null
commit "three other addresses on the dark port, and a port added: the second restart" yes
sleep 1
ip -n $T-sw link set a1 up
sleep 3
stopcap $CAPH
for a in 198.51.100.7 2001:db8:2::7 198.51.100.8 198.51.100.9 2001:db8:2::8; do
	told "$a is announced when the link is back" "$RUNDIR/apart.pcap" $a $MAC1
done
expect_ping "host -> an address of the first restart" $T-h 198.51.100.7
expect_ping6 "host -> an address of the second restart, IPv6" $T-h 2001:db8:2::8
rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
stoprouter

section "an IRB unit, the link of its bridge member down at the restart"
VMAC=00:00:5e:00:01:14 VMAC6=00:00:5e:00:02:14
VMACS=" 00:00:5e:00:0[12]:14 "
# Twice: a commit writes the running configuration back to the file.
for f in irb irb2 irb3; do cat >"$RUNDIR/$f.conf" <<CONF
system { hostname r1; }
interfaces {
    $A1 { driver afpacket; bridge-domain bd; }
    $A2 { driver afpacket; address 192.0.2.1/24; vrrp 10 { address 192.0.2.1; } }
    irb { unit 0 { vrrp 20 { address 198.51.100.2/24; address 2001:db8:2::2/64; follow $A2 vrrp 10; } } }
}
bridge-domains { bd { l3-interface irb.0; } }
routing { table main { } }
CONF
done
ip -n $T-h neigh flush dev eth0
start_teraplane "$RUNDIR/irb.conf" "$S1" || { fail "r1 start (irb)"; finish; exit 1; }
wait_for 10 vr_is "$S1" irb.0 20 ipv4 state active || fail "the follower on irb.0 is not Active: $(rc "$S1" show vrrp 2>&1 | head -5)"
expect_ping "host -> the gateway on the IRB" $T-h 198.51.100.2
expect_ping6 "host -> the gateway on the IRB, IPv6" $T-h 2001:db8:2::2
is "the host has the gateway at the virtual MAC" "$(neigh $T-h 198.51.100.2)" "$VMAC"
is "and the IPv6 gateway at the IPv6 virtual MAC" "$(neigh $T-h 2001:db8:2::2)" "$VMAC6"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/irb.pcap"; CAPH=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" delete interfaces irb unit 0 vrrp 20 >/dev/null
rc "$S1" set interfaces irb unit 0 address 198.51.100.2/24 >/dev/null
rc "$S1" set interfaces irb unit 0 address 2001:db8:2::2/64 >/dev/null
rc "$S1" set interfaces $A3 driver afpacket >/dev/null
commit "the virtual router leaves, its addresses stay, and a port is added" yes
sleep 2
ip -n $T-sw link set a1 up
sleep 3
stopcap $CAPH
N4=$(tcpdump -nne -r "$RUNDIR/irb.pcap" 2>/dev/null | grep -E "who-has 198.51.100.2 .*tell 198.51.100.2," | grep -vcE "$VMACS")
N6=$(tcpdump -nne -r "$RUNDIR/irb.pcap" 2>/dev/null | grep -E "tgt is 2001:db8:2::2," | grep -vcE "$VMACS")
atleast "the IRB's IPv4 address is announced from its own MAC when the member's link is back" "$N4"
atleast "the IRB's IPv6 address is announced when the member's link is back" "$N6"
G=$(neigh $T-h 198.51.100.2)
[ -n "$G" ] && [ "$G" != "$VMAC" ] && pass "the host has the gateway at the IRB's MAC, with no flush: $G" || fail "the host still has the gateway at [$G]"
is "and the IPv6 gateway at the same MAC" "$(neigh $T-h 2001:db8:2::2)" "$G"
expect_ping "host -> the gateway afterwards" $T-h 198.51.100.2
expect_ping6 "host -> the gateway afterwards, IPv6" $T-h 2001:db8:2::2
rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
stoprouter

section "an IRB unit whose dark bridge member is replaced while it waits"
# The announcement waits for the link the bridge domain has when it is sent,
# not for the one it had at the commit that owed it.
ip -n $T-h neigh flush dev eth0
start_teraplane "$RUNDIR/irb2.conf" "$S1" || { fail "r1 start (irb, second)"; finish; exit 1; }
wait_for 10 vr_is "$S1" irb.0 20 ipv4 state active || fail "the follower on irb.0 is not Active"
expect_ping "host -> the gateway on the IRB" $T-h 198.51.100.2
expect_ping6 "host -> the gateway on the IRB, IPv6" $T-h 2001:db8:2::2
is "the host has the gateway at the virtual MAC" "$(neigh $T-h 198.51.100.2)" "$VMAC"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/swap.pcap"; CAPH=$_CAP_PID
ip -n $T-sw link set a1 down
ip -n $T-sw link set a4 down
rc "$S1" delete interfaces irb unit 0 vrrp 20 >/dev/null
rc "$S1" set interfaces irb unit 0 address 198.51.100.2/24 >/dev/null
rc "$S1" set interfaces irb unit 0 address 2001:db8:2::2/64 >/dev/null
rc "$S1" set interfaces $A3 driver afpacket >/dev/null
commit "the virtual router leaves, its addresses stay, and a port is added" yes
sleep 1
rc "$S1" delete interfaces $A1 >/dev/null
rc "$S1" set interfaces $A4 driver afpacket >/dev/null
rc "$S1" set interfaces $A4 bridge-domain bd >/dev/null
commit "the dark member leaves the bridge domain and another port joins it" yes
sleep 1
ip -n $T-sw link set a4 up
sleep 3
stopcap $CAPH
told "the IRB's IPv4 address is announced when the new member's link is up" "$RUNDIR/swap.pcap" 198.51.100.2 irb
told "the IRB's IPv6 address is announced" "$RUNDIR/swap.pcap" 2001:db8:2::2 irb
G=$(neigh $T-h 198.51.100.2)
[ -n "$G" ] && [ "$G" != "$VMAC" ] && pass "the host has the gateway at the IRB's MAC, with no flush: $G" || fail "the host still has the gateway at [$G]"
is "and the IPv6 gateway at the same MAC" "$(neigh $T-h 2001:db8:2::2)" "$G"
expect_ping "host -> the gateway through the new member" $T-h 198.51.100.2
expect_ping6 "host -> the gateway through the new member, IPv6" $T-h 2001:db8:2::2
ip -n $T-sw link set a1 up
rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
stoprouter

section "an IRB unit with no bridge member, across a restart that adds an address"
# The bridge domain has no member for a while, and the restart that takes
# the dark one out announces another address: the handoff is still owed, and
# goes out when a member is back.
ip -n $T-h neigh flush dev eth0
start_teraplane "$RUNDIR/irb3.conf" "$S1" || { fail "r1 start (irb, third)"; finish; exit 1; }
wait_for 10 vr_is "$S1" irb.0 20 ipv4 state active || fail "the follower on irb.0 is not Active"
expect_ping "host -> the gateway on the IRB" $T-h 198.51.100.2
expect_ping6 "host -> the gateway on the IRB, IPv6" $T-h 2001:db8:2::2
is "the host has the gateway at the virtual MAC" "$(neigh $T-h 198.51.100.2)" "$VMAC"
is "and the IPv6 gateway at the IPv6 virtual MAC" "$(neigh $T-h 2001:db8:2::2)" "$VMAC6"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/empty.pcap"; CAPH=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" delete interfaces irb unit 0 vrrp 20 >/dev/null
rc "$S1" set interfaces irb unit 0 address 198.51.100.2/24 >/dev/null
rc "$S1" set interfaces irb unit 0 address 2001:db8:2::2/64 >/dev/null
rc "$S1" set interfaces $A3 driver afpacket >/dev/null
commit "the virtual router leaves, its addresses stay, and a port is added" yes
sleep 1
rc "$S1" delete interfaces $A1 >/dev/null
rc "$S1" set interfaces irb unit 0 address 198.51.100.6/24 >/dev/null
commit "the only member leaves the bridge domain, and the IRB gets an address" yes
sleep 1
rc "$S1" set interfaces $A1 driver afpacket >/dev/null
rc "$S1" set interfaces $A1 bridge-domain bd >/dev/null
commit "the member is back in the bridge domain" yes
sleep 1
ip -n $T-sw link set a1 up
sleep 3
stopcap $CAPH
told "the IRB's IPv4 address is announced when a member is back" "$RUNDIR/empty.pcap" 198.51.100.2 irb
told "the IRB's IPv6 address is announced" "$RUNDIR/empty.pcap" 2001:db8:2::2 irb
told "the address added with no member is announced" "$RUNDIR/empty.pcap" 198.51.100.6 irb
G=$(neigh $T-h 198.51.100.2)
[ -n "$G" ] && [ "$G" != "$VMAC" ] && pass "the host has the gateway at the IRB's MAC, with no flush: $G" || fail "the host still has the gateway at [$G]"
is "and the IPv6 gateway at the same MAC" "$(neigh $T-h 2001:db8:2::2)" "$G"
expect_ping "host -> the gateway afterwards" $T-h 198.51.100.2
expect_ping6 "host -> the gateway afterwards, IPv6" $T-h 2001:db8:2::2
rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
stoprouter

# way <down|up|live> : a bridge member the announcement left on is in the
# bridge domain another way, its link down or up while that happens. With
# live no commit restarts a port, and the link is up. With staged the same,
# and the dark member leaves in a commit of its own, two seconds before the
# other is attached another way: nothing is owed by then.
# The port is in the bridge domain with VLAN 100, on another LAN, and up: the
# announcement leaves on it. It is then the untagged member on the host's
# LAN: that is another link, and the announcement is owed to it.
way() {
	cat >"$RUNDIR/way-$1.conf" <<CONF
system { hostname r1; }
interfaces {
    $A1 { driver afpacket; bridge-domain bd; }
    $A2 { driver afpacket; address 192.0.2.1/24; vrrp 10 { address 192.0.2.1; } }
    $A4 { driver afpacket; vlan 100 { bridge-domain bd; } }
    irb { unit 0 { vrrp 20 { address 198.51.100.2/24; address 2001:db8:2::2/64; follow $A2 vrrp 10; } } }
}
bridge-domains { bd { l3-interface irb.0; } }
routing { table main { } }
CONF
	ip -n $T-sw link set a4 master lan2
	ip -n $T-h neigh flush dev eth0
	start_teraplane "$RUNDIR/way-$1.conf" "$S1" || { fail "r1 start (another way, $1)"; finish; exit 1; }
	wait_for 10 vr_is "$S1" irb.0 20 ipv4 state active || fail "the follower on irb.0 is not Active"
	expect_ping "host -> the gateway on the IRB" $T-h 198.51.100.2
	expect_ping6 "host -> the gateway on the IRB, IPv6" $T-h 2001:db8:2::2
	is "the host has the gateway at the virtual MAC" "$(neigh $T-h 198.51.100.2)" "$VMAC"
	capture $T-h eth0 "arp or icmp6" "$RUNDIR/way-$1.pcap"; CAPH=$_CAP_PID
	capture $T-sw a4 "vlan 100 and arp" "$RUNDIR/tag-$1.pcap"; CAPT=$_CAP_PID
	ip -n $T-sw link set a1 down
	rc "$S1" delete interfaces irb unit 0 vrrp 20 >/dev/null
	rc "$S1" set interfaces irb unit 0 address 198.51.100.2/24 >/dev/null
	rc "$S1" set interfaces irb unit 0 address 2001:db8:2::2/64 >/dev/null
	local restart=yes; [ "$1" = live ] || [ "$1" = staged ] && restart=no
	[ $restart = yes ] && rc "$S1" set interfaces $A3 driver afpacket >/dev/null
	commit "the virtual router leaves with one member dark and the tagged one up" $restart
	sleep 1
	stopcap $CAPT
	atleast "the announcement left on the tagged member, on the other LAN" "$(times "$RUNDIR/tag-$1.pcap" 198.51.100.2 irb | grep -c .)"
	is "and the host did not hear it" "$(times "$RUNDIR/way-$1.pcap" 198.51.100.2 irb | grep -c .)" 0
	[ "$1" = down ] && ip -n $T-sw link set a4 down
	if [ $restart = yes ]; then rc "$S1" delete interfaces $A1 >/dev/null; else rc "$S1" delete interfaces $A1 bridge-domain >/dev/null; fi
	if [ "$1" = staged ]; then
		commit "the dark member leaves" no
		sleep 2
	fi
	rc "$S1" delete interfaces $A4 vlan 100 >/dev/null
	rc "$S1" set interfaces $A4 bridge-domain bd >/dev/null
	ip -n $T-sw link set a4 master lan1
	commit "the dark member leaves, and the tagged one is the untagged member" $restart
	sleep 1
	[ "$1" = down ] && ip -n $T-sw link set a4 up
	sleep 3
	stopcap $CAPH
	local least=1; [ "$1" = live ] && least=2
	told "the IRB's IPv4 address is announced on the port as it is attached now" "$RUNDIR/way-$1.pcap" 198.51.100.2 irb $least
	told "the IRB's IPv6 address is announced" "$RUNDIR/way-$1.pcap" 2001:db8:2::2 irb
	G=$(neigh $T-h 198.51.100.2)
	[ -n "$G" ] && [ "$G" != "$VMAC" ] && pass "the host has the gateway at the IRB's MAC, with no flush: $G" || fail "the host still has the gateway at [$G]"
	is "and the IPv6 gateway at the same MAC" "$(neigh $T-h 2001:db8:2::2)" "$G"
	expect_ping "host -> the gateway through the port" $T-h 198.51.100.2
	expect_ping6 "host -> the gateway through the port, IPv6" $T-h 2001:db8:2::2
	ip -n $T-sw link set a1 up
	rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
	stoprouter
}
section "a bridge member the announcement left on, in the bridge domain another way"
way down
section "the same, with the port's link up throughout"
way up
section "the same, in commits that restart no port"
way live
section "the same, the member leaving and the other attached another way in two commits"
way staged

section "a bond in the bridge domain that gets other members"
# The bond is a member of the bridge domain, on another LAN, and up: the
# announcement leaves on it. The commit then gives it another member, on the
# host's LAN: the bond has its name still, and is another link.
vrport $A6 $T-sw a6 lan2
# bswap <restart|live> : with live no commit restarts a port, the dark member
# stays a port outside the bridge domain, and the new member's link is up.
bswap() {
	local restart=yes KEPT=$A3; [ "$1" = live ] && restart=no && KEPT=$A1
	ip -n $T-sw link set a4 master lan2
	cat >"$RUNDIR/bswap-$1.conf" <<CONF
system { hostname r1; }
interfaces {
    $A1 { driver afpacket; bridge-domain bd; }
    $A2 { driver afpacket; address 192.0.2.1/24; vrrp 10 { address 192.0.2.1; } }
    $A4 { driver afpacket; }
    $A6 { driver afpacket; }
    bond0 { bond { member $A6; } bridge-domain bd; }
    irb { unit 0 { vrrp 20 { address 198.51.100.2/24; address 2001:db8:2::2/64; follow $A2 vrrp 10; } } }
}
bridge-domains { bd { l3-interface irb.0; } }
routing { table main { } }
CONF
	cat >"$RUNDIR/bswapped-$1.conf" <<CONF
system { hostname r1; }
interfaces {
    $A2 { driver afpacket; address 192.0.2.1/24; vrrp 10 { address 192.0.2.1; } }
    $KEPT { driver afpacket; }
    $A4 { driver afpacket; }
    $A6 { driver afpacket; }
    bond0 { bond { member $A4; } bridge-domain bd; }
    irb { unit 0 { address 198.51.100.2/24; address 2001:db8:2::2/64; } }
}
bridge-domains { bd { l3-interface irb.0; } }
routing { table main { } }
CONF
	ip -n $T-h neigh flush dev eth0
	start_teraplane "$RUNDIR/bswap-$1.conf" "$S1" || { fail "r1 start (bond in the bridge domain)"; finish; exit 1; }
	wait_for 10 vr_is "$S1" irb.0 20 ipv4 state active || fail "the follower on irb.0 is not Active"
	expect_ping "host -> the gateway on the IRB" $T-h 198.51.100.2
	expect_ping6 "host -> the gateway on the IRB, IPv6" $T-h 2001:db8:2::2
	is "the host has the gateway at the virtual MAC" "$(neigh $T-h 198.51.100.2)" "$VMAC"
	capture $T-h eth0 "arp or icmp6" "$RUNDIR/bswap-$1.pcap"; CAPH=$_CAP_PID
	capture $T-sw a6 "arp" "$RUNDIR/bold-$1.pcap"; CAPT=$_CAP_PID
	ip -n $T-sw link set a1 down
	rc "$S1" delete interfaces irb unit 0 vrrp 20 >/dev/null
	rc "$S1" set interfaces irb unit 0 address 198.51.100.2/24 >/dev/null
	rc "$S1" set interfaces irb unit 0 address 2001:db8:2::2/64 >/dev/null
	[ $restart = yes ] && rc "$S1" set interfaces $A3 driver afpacket >/dev/null
	commit "the virtual router leaves with one member dark and the bond up" $restart
	sleep 1
	stopcap $CAPT
	atleast "the announcement left through the bond's member, on the other LAN" "$(times "$RUNDIR/bold-$1.pcap" 198.51.100.2 irb | grep -c .)"
	[ $restart = yes ] && ip -n $T-sw link set a4 down
	ip -n $T-sw link set a4 master lan1
	rc "$S1" config load "$RUNDIR/bswapped-$1.conf" >/dev/null 2>&1 || fail "load: $(rc "$S1" config load "$RUNDIR/bswapped-$1.conf" 2>&1 | head -2)"
	commit "the dark member leaves, and the bond has another member" $restart
	sleep 1
	ip -n $T-sw link set a4 up
	sleep 3
	stopcap $CAPH
	rc "$S1" show bond >"$RUNDIR/bswap-$1.txt" 2>&1
	grep -qE "$A4 .*up .*yes" "$RUNDIR/bswap-$1.txt" && pass "the new member is up and in use" || { fail "the new member is not in use"; sed 's/^/    /' "$RUNDIR/bswap-$1.txt"; }
	local least=1; [ "$1" = live ] && least=2
	told "the IRB's IPv4 address is announced through the bond's new member" "$RUNDIR/bswap-$1.pcap" 198.51.100.2 irb $least
	told "the IRB's IPv6 address is announced" "$RUNDIR/bswap-$1.pcap" 2001:db8:2::2 irb
	G=$(neigh $T-h 198.51.100.2)
	[ -n "$G" ] && [ "$G" != "$VMAC" ] && pass "the host has the gateway at the IRB's MAC, with no flush: $G" || fail "the host still has the gateway at [$G]"
	is "and the IPv6 gateway at the same MAC" "$(neigh $T-h 2001:db8:2::2)" "$G"
	expect_ping "host -> the gateway through the bond" $T-h 198.51.100.2
	expect_ping6 "host -> the gateway through the bond, IPv6" $T-h 2001:db8:2::2
	ip -n $T-sw link set a1 up
	rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
	stoprouter
}
bswap restart
section "a bond in the bridge domain that gets other members, in commits that restart no port"
bswap live

section "a bond below min-links"
ip -n $T-sw link set a2 down
conf() { # <name> <bond body> <bond addresses> <vlan addresses> <system>
	cat >"$RUNDIR/$1.conf" <<CONF
system { hostname r1; ${5-} }
interfaces {
    $A1 { driver afpacket; }
    $A2 { driver afpacket; }
    bond0 {
        bond { $2 }
        address 192.0.2.1/24;
        ${3-}
        vlan 100 { address 198.51.100.1/24; ${4-} }
    }
}
routing { table main { } }
CONF
}
MIN="member $A1; member $A2; min-links 2;"
ONE="member $A1; member $A2; min-links 1;"
conf bond "$MIN"
conf bad "$ONE" "address 192.0.2.9/24;" "address 198.51.100.9/24;" "geoip { country-database /nonexistent/$T.mmdb; }"
conf down "$MIN" "address 192.0.2.3/24;" "address 198.51.100.3/24;"
conf up "$ONE" "address 192.0.2.4/24;" "address 198.51.100.4/24;"
conf removed "member $A2; lacp active;" "address 192.0.2.4/24; address 192.0.2.5/24;" "address 198.51.100.4/24; address 198.51.100.5/24; address 2001:db8:1::5/64;"
start_teraplane "$RUNDIR/bond.conf" "$S1" || { fail "r1 start (bond)"; finish; exit 1; }
sleep 1
BMAC=$(rc "$S1" show bond 2>/dev/null | awk '$1 == "bond0" && $2 ~ /:/ { print $2; exit }')
[ -n "$BMAC" ] && pass "the bond's MAC: $BMAC" || fail "no MAC in: $(rc "$S1" show bond 2>&1 | head -3)"
# frombond <pcap> : every ARP, IPv6 control or tagged frame from the bond's MAC
frombond() { tcpdump -nne -r "$1" "ether src $BMAC" 2>/dev/null | wc -l; }
step() { # <name> : load it and commit, with a capture on the first member's link
	capture $T-sw a1 "arp or icmp6 or vlan" "$RUNDIR/$1.pcap"; CAP=$_CAP_PID
	rc "$S1" config load "$RUNDIR/$1.conf" >/dev/null 2>&1
	if rc "$S1" commit >"$RUNDIR/commit.out" 2>&1; then COMMITTED=yes; else COMMITTED=no; rc "$S1" discard >/dev/null 2>&1; fi
	sleep 1.5
	stopcap $CAP
}
step down
is "addresses added to a bond below min-links: committed" "$COMMITTED" yes
is "nothing is announced on the one link it has" "$(frombond "$RUNDIR/down.pcap")" 0

section "a commit that would bring the bond up, and fails"
step bad
is "the commit is refused" "$COMMITTED" no
is "nothing is announced" "$(frombond "$RUNDIR/bad.pcap")" 0

section "the commit that brings the bond up"
step up
is "committed" "$COMMITTED" yes
is "the added address is announced once" "$(said "$RUNDIR/up.pcap" 192.0.2.4)" 1
is "the added address on the VLAN is announced once" "$(said "$RUNDIR/up.pcap" 198.51.100.4)" 1
is "the bond's first address is announced once, as the bond came up" "$(said "$RUNDIR/up.pcap" 192.0.2.1)" 1
is "the VLAN's first address is announced once" "$(said "$RUNDIR/up.pcap" 198.51.100.1)" 1

section "a VLAN on the bond asks through the member that is live"
# The router's own ARP on bond0.100 leaves on a member of the bundle now, not
# on the one the bond was made with.
nsadd $T-v
ip -n $T-sw link add v0 type veth peer name eth0 netns $T-v
ip -n $T-sw link set v0 master lan2
ip -n $T-sw link set v0 up
ip -n $T-v link set eth0 up
ip -n $T-v link add link eth0 name eth0.100 type vlan id 100
ip -n $T-v link set eth0.100 up
ip -n $T-v addr add 198.51.100.77/24 dev eth0.100
pinged() { rc "$S1" ping "$1" -count 3 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '/sent,/ && /received/{for(i=1;i<=NF;i++) if($i=="received,") print $(i-1)}'; }
ip -n $T-sw link set a2 up
sleep 1
ip -n $T-sw link set a1 down
sleep 2
R=$(pinged 198.51.100.77)
[ "${R:-0}" -ge 1 ] && pass "the router resolves and reaches a host on the VLAN through the second member ($R of 3)" || fail "the router does not reach the host on the VLAN: [$R] $(rc "$S1" show bond 2>&1 | head -4)"
ip -n $T-sw link set a1 up
sleep 1
ip -n $T-sw link set a2 down
sleep 2

section "the bond's only live member leaves it"
step removed
is "committed" "$COMMITTED" yes
is "nothing is announced through the port that left" "$(frombond "$RUNDIR/removed.pcap")" 0
rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
finish
