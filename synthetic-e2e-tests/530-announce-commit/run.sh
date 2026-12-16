#!/usr/bin/env bash
# 530 - Addresses a commit gives an interface are announced on its LAN.
#
#        r1 (port a1, and a2 which arrives by commit)
#         |
#        --------- LAN, untagged and VLAN 100
#         |
#        host 198.51.100.10 / 2001:db8:2::10, VLAN 100: 203.0.113.10 / 2001:db8:3::10
#
# A host that already has the address in its neighbor cache with another MAC
# keeps sending there until the entry ages out, unless the router says so.
#
# What it holds Teraplane to, each seen in a capture on the host:
#   - a virtual router that owns the interface's address is deleted and the
#     address stays: the address moves from the virtual MAC to the port's own,
#     and one gratuitous ARP from the port's MAC says so. The host's entry
#     changes without a flush and a running ping loses almost nothing;
#   - a new VLAN committed with its addresses: each is announced on that VLAN,
#     IPv4 and IPv6;
#   - an address added in a commit that also adds a port, which restarts the
#     ports: announced once the link is back.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e530
S1="$RUNDIR/$T-1.sock"
A1=${T}a1 A2=${T}a2
VMAC=00:00:5e:00:01:1e

section "Topology"
vrswitch $T-sw lan1 lan2
vrport $A1 $T-sw a1 lan1
vrport $A2 $T-sw a2 lan2
vrhost $T-h $T-sw h0 lan1 198.51.100.10/24 198.51.100.2 2001:db8:2::10/64 2001:db8:2::2
ip -n $T-h link add link eth0 name eth0.100 type vlan id 100
ip -n $T-h link set eth0.100 up
ip -n $T-h addr add 203.0.113.10/24 dev eth0.100
ip -n $T-h -6 addr add 2001:db8:3::10/64 dev eth0.100 nodad
MAC=$(cat /sys/class/net/$A1/address)
cat >"$RUNDIR/r1.conf" <<CONF
system {
    hostname r1;
}
interfaces {
    $A1 {
        driver afpacket;
        address 198.51.100.2/24;
        address 2001:db8:2::2/64;
        vrrp 30 { address 198.51.100.2; }
    }
}
routing {
    table main {
    }
}
CONF
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: got [$2], want [$3]"; }
stopcap() { kill "$@" 2>/dev/null; wait "$@" 2>/dev/null; }
neigh() { ip -n $T-h neigh show "$1" | awk '{for (i = 1; i < NF; i++) if ($i == "lladdr") print $(i+1)}'; }
# garps <pcap> <address> : gratuitous ARPs for the address from the port's own MAC
garps() { tcpdump -n -e -r "$1" "arp and arp[14:4] = arp[24:4] and src host $2 and ether src $MAC and ether dst ff:ff:ff:ff:ff:ff" 2>/dev/null | wc -l; }
# nas <pcap> <address> : unsolicited neighbor advertisements for it, the same
nas() { tcpdump -n -e -r "$1" "icmp6 and ip6[40] = 136 and dst host ff02::1 and ether src $MAC" 2>/dev/null | grep -c "tgt is $2"; }
commit() { # <what> <expect restart: yes|no>
	rc "$S1" show diff >"$RUNDIR/plan.out" 2>&1
	rc "$S1" commit >"$RUNDIR/commit.out" 2>&1 || { fail "$1: commit failed: $(head -3 "$RUNDIR/commit.out")"; rc "$S1" discard >/dev/null 2>&1; return 1; }
	if [ "$2" = yes ]; then
		grep -qi "restart" "$RUNDIR/plan.out" && pass "$1: committed, and the plan names a port restart" || { fail "$1: the plan names no port restart"; sed 's/^/    /' "$RUNDIR/plan.out"; }
	else
		grep -qi "restart" "$RUNDIR/plan.out" && { fail "$1: the plan names a port restart"; sed 's/^/    /' "$RUNDIR/plan.out"; } || pass "$1: committed, no port restart"
	fi
}

start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
wait_for 10 vr_is "$S1" $A1 30 ipv4 state active && pass "r1 is the address owner of VRID 30" || fail "vrrp: $(rc "$S1" show vrrp 2>&1 | head -4)"

section "the virtual router that owns the address is deleted, the address stays"
expect_ping "host -> the address" $T-h 198.51.100.2
is "the host has it at the virtual MAC" "$(neigh 198.51.100.2)" "$VMAC"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/own.pcap"; CAP=$_CAP_PID
pingloss $T-h 198.51.100.2 4 "$RUNDIR/ping.own"
sleep 1
rc "$S1" delete interfaces $A1 vrrp 30 >/dev/null
commit "delete vrrp 30" no
lost_pings "$RUNDIR/ping.own"
stopcap $CAP
is "one gratuitous ARP from the port's own MAC" "$(garps "$RUNDIR/own.pcap" 198.51.100.2)" 1
is "the host has it at the port's MAC, with no flush" "$(neigh 198.51.100.2)" "$MAC"
[ "$LOST" -ge 0 ] && [ "$LOST" -le 3 ] && pass "pings lost across the commit, of one every 20 ms: $LOST" || fail "pings lost across the commit: $LOST"

section "a new VLAN committed with its addresses"
capture $T-h eth0.100 "arp or icmp6" "$RUNDIR/vlan.pcap"; CAP=$_CAP_PID
rc "$S1" set interfaces $A1 vlan 100 address 203.0.113.1/24 >/dev/null
rc "$S1" set interfaces $A1 vlan 100 address 2001:db8:3::1/64 >/dev/null
commit "vlan 100" no
sleep 1
stopcap $CAP
is "one gratuitous ARP on VLAN 100" "$(garps "$RUNDIR/vlan.pcap" 203.0.113.1)" 1
is "one unsolicited neighbor advertisement on VLAN 100" "$(nas "$RUNDIR/vlan.pcap" 2001:db8:3::1)" 1
expect_ping "host -> the VLAN's address" $T-h 203.0.113.1
expect_ping6 "host -> the VLAN's address, IPv6" $T-h 2001:db8:3::1

section "an address added in a commit that restarts the ports"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/restart.pcap"; CAP=$_CAP_PID
rc "$S1" set interfaces $A2 driver afpacket >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.3/24 >/dev/null
rc "$S1" set interfaces $A1 address 2001:db8:2::3/64 >/dev/null
commit "a port and two addresses" yes
# The link is back and the router answers; the announcement is sent as the
# link comes up, so it is in the capture by then. It is sent again a second
# later and at growing intervals after that (lab 532).
wait_for 15 _ping $T-h "" 198.51.100.2 || fail "the router did not come back"
sleep 1
stopcap $CAP
[ "$(nas "$RUNDIR/restart.pcap" 2001:db8:2::3)" -ge 1 ] && pass "the IPv6 address is announced" || fail "no neighbor advertisement for the new address"
N=$(garps "$RUNDIR/restart.pcap" 198.51.100.3)
[ "$N" -ge 1 ] && [ "$N" -le 4 ] && pass "the IPv4 address is announced, and no more often than once a second: $N" || fail "announced $N times"
is "the addresses that did not change are not announced again" "$(garps "$RUNDIR/restart.pcap" 198.51.100.2)" 0
expect_ping "host -> the new address" $T-h 198.51.100.3

rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
finish
