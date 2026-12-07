#!/usr/bin/env bash
# 135 — IPv6 address scopes that a unicast router must NOT forward. teraplane routes global unicast, but
# a multicast destination (it does no multicast routing), a link-local all-nodes address, and a
# link-local unicast destination or SOURCE all have no business crossing a routed hop - each is
# dropped, never leaked out the far interface. The router carries a default route so that the
# link-local cases are decided by scope, not by the absence of a route (RFC 4291 §2.5.6: with
# ::/0 alone, fe80:: traffic left by the far port). Meanwhile ordinary Neighbor Discovery, which
# rides link-local + solicited-node multicast on-link, keeps working so the gateway stays reachable,
# and a host talking to the router FROM its link-local address is still answered.
#
#   hostA 2001:db8:a::10 ─ e135a teraplane e135b ─ hostB 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e135
SOCK="$RUNDIR/$T.sock"
nr() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="no-route"{print $3+0}'; }
ll() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="link-local-scope"{print $3+0}'; }
mc() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="multicast-not-routed"{print $3+0}'; }

section "Topology"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
innns $T-c ip addr add 10.135.0.10/24 dev eth0 # v4 only: the router's side of this link has no global v6
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 2001:db8:a::1/64;
    }
    ${T}b {
        driver afpacket;
        address 2001:db8:b::1/64;
    }
    ${T}c {
        driver afpacket;
        address 10.135.0.1/24;
    }
}
routing {
    table main {
        route ::/0 { next-hop 2001:db8:b::10; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1; innns $T-b ping6 -c1 -W1 2001:db8:b::1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
send() { innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(src='${2:-2001:db8:a::10}',dst='$1')/UDP(sport=1,dport=9)/Raw(b'x'), iface='eth0', count=3, verbose=0)" 2>/dev/null; }

section "ordinary global unicast is routed (control)"
expect_ping6 "hostA -> hostB (global unicast) works" $T-a 2001:db8:b::10

section "an interface with only a link-local still reports ICMPv6 errors (a borrowed global source)"
# e135c carries no global of its own, so the only source it could name is its
# derived fe80:: -- which the next router down the path discards, turning a
# Packet Too Big into a PMTUD black hole. The error is sourced from a global
# of another interface in the same table instead (a router answering from its
# loopback), and only silence when the table has none.
CMAC=$(cat /sys/class/net/${T}c/address)
CAP6="$RUNDIR/te6.pcap"; capture $T-c eth0 "ip6" "$CAP6"
innns $T-c python3 -c "from scapy.all import *; sendp(Ether(dst='$CMAC')/IPv6(src='2001:db8:c::10',dst='2001:db8:b::10',hlim=1)/UDP(sport=1,dport=9)/Raw(b'x'), iface='eth0', count=2, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the router reported the expired hop limit back to the sender" "$CAP6" "time exceeded"
pcap_has "the error is sourced from a global of another interface, not a link-local" "$CAP6" "2001:db8:a::1 > 2001:db8:c::10"
pcap_lacks "no ICMPv6 error left with an fe80:: source" "$CAP6" "fe80.*ICMP6, time exceeded"

section "a global multicast destination is NOT forwarded across the router (the default route covers it)"
CAP="$RUNDIR/mc.pcap"; capture $T-b eth0 "ip6" "$CAP"; d0=$(mc)
send "ff0e::1"
sleep 0.4; stop_capture
pcap_lacks "the ff0e::1 multicast packet did not reach hostB" "$CAP" "ff0e::1"
[ "$(mc)" -ge $((${d0:-0}+3)) ] && pass "the 3 probes were dropped as multicast-not-routed ($(mc))" || fail "multicast packet not counted as multicast-not-routed (before ${d0:-0}, after $(mc))"

section "a link-local all-nodes destination (ff02::1) is not forwarded"
CAP2="$RUNDIR/ln.pcap"; capture $T-b eth0 "ip6" "$CAP2"; d0=$(mc)
send "ff02::1"
sleep 0.4; stop_capture
# match the PROBE precisely (dst.port 9): a bare "ff02::1" substring-matches
# hostB's own solicited-node (ff02::1:ffxx) and MLD (ff02::16) traffic.
pcap_lacks "the ff02::1 link-local multicast did not cross the router" "$CAP2" "> ff02::1\.9"
[ "$(mc)" -ge $((${d0:-0}+3)) ] && pass "the 3 probes were dropped as multicast-not-routed ($(mc))" || fail "ff02::1 not counted as multicast-not-routed (before ${d0:-0}, after $(mc))"

section "a link-local UNICAST destination is not routed off-link (the default route covers it)"
CAP3="$RUNDIR/lu.pcap"; capture $T-b eth0 "ip6" "$CAP3"; d1=$(ll)
send "fe80::dead"
sleep 0.4; stop_capture
pcap_lacks "the fe80::dead link-local unicast did not leak to hostB" "$CAP3" "fe80::dead"
[ "$(ll)" -ge $((${d1:-0}+3)) ] && pass "the 3 probes were dropped as link-local-scope ($(ll))" || fail "link-local destination not counted as link-local-scope (before ${d1:-0}, after $(ll))"

section "a link-local SOURCE is not routed off-link either"
CAP4="$RUNDIR/ls.pcap"; capture $T-b eth0 "ip6" "$CAP4"; d2=$(ll)
send "2001:db8:b::10" "fe80::beef"
sleep 0.4; stop_capture
pcap_lacks "the fe80::beef-sourced packet did not leak to hostB" "$CAP4" "fe80::beef"
[ "$(ll)" -ge $((${d2:-0}+3)) ] && pass "the 3 probes were dropped as link-local-scope ($(ll))" || fail "link-local source not counted as link-local-scope (before ${d2:-0}, after $(ll))"

section "a link-local source addressed to the router itself is local delivery, not forwarding"
LLA=$(innns $T-a ip -6 addr show dev eth0 scope link | sed -n 's/.*inet6 \([^/]*\).*/\1/p' | head -1)
# The host side of the veth answers these with "beyond scope of source address" errors, which
# ping counts against -c; count the router's replies instead of trusting the exit status.
got=$(innns $T-a ping6 -c6 -i 0.3 -W1 -I "$LLA%eth0" 2001:db8:a::1 2>&1 | grep -c 'bytes from 2001:db8:a::1')
[ "$got" -ge 2 ] && pass "the router answered echoes from $LLA ($got replies)" || fail "no echo replies to the link-local source $LLA ($got)"

section "the router's own link-local: derived from the port MAC, listed, answered"
# fe80:: + EUI-64: flip the U/L bit of the first octet, insert ff:fe after the third.
MAC=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys; print([i for i in json.load(sys.stdin) if i["name"]=="'${T}a'"][0]["mac"])')
EXP=$(python3 -c "
m=bytes.fromhex('$MAC'.replace(':',''))
import ipaddress
print(ipaddress.IPv6Address(bytes([0xfe,0x80,0,0,0,0,0,0,m[0]^2,m[1],m[2],0xff,0xfe,m[3],m[4],m[5]])).compressed)")
LISTED=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys; print(",".join([i for i in json.load(sys.stdin) if i["name"]=="'${T}a'"][0].get("addresses",[])))')
case ",$LISTED," in *",$EXP/64,"*) pass "show interfaces lists ${T}a's link-local $EXP/64 (MAC $MAC)";; *) fail "show interfaces lists [$LISTED], expected $EXP/64 from MAC $MAC";; esac
innns $T-a ip -6 neigh flush dev eth0 2>/dev/null
got=$(innns $T-a ping6 -c4 -i 0.3 -W1 "$EXP%eth0" 2>&1 | grep -c "bytes from $EXP")
[ "$got" -ge 2 ] && pass "hostA pings the router's link-local $EXP ($got replies: ND and echo answered for it)" || fail "no echo replies from the router's link-local $EXP ($got)"
innns $T-a ip -6 neigh show dev eth0 | grep -q "^$EXP .*lladdr $MAC" && pass "hostA resolved $EXP to the port MAC $MAC" || fail "hostA's neighbor entry for $EXP: $(innns $T-a ip -6 neigh show dev eth0)"
# The same address is out of scope on the OTHER link: the table is shared, but link-local is per
# link, so a frame hostB hands e135b for e135a's fe80:: is dropped, not delivered.
IMACB=$(cat /sys/class/net/${T}b/address); d3=$(ll)
innns $T-b python3 -c "from scapy.all import *; sendp(Ether(dst='$IMACB')/IPv6(src='2001:db8:b::10',dst='$EXP')/ICMPv6EchoRequest(), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.3
[ "$(ll)" -ge $((${d3:-0}+3)) ] && pass "e135a's link-local arriving on e135b was dropped as link-local-scope ($(ll))" || fail "e135a's link-local was delivered from the wrong link (before ${d3:-0}, after $(ll))"

section "a sibling interface's teardown leaves the port's link-local alone"
# A VLAN unit shares its port's MAC and therefore its link-local: both hold the
# SAME address, and in a shared table that is one local /128. Deleting the unit
# must not take the parent's address with it -- it used to, and nothing said so:
# ND kept answering and `show interfaces` kept listing an address that no longer
# forwarded anywhere.
rc "$SOCK" set interfaces ${T}a vlan 100 address 2001:db8:aa::1/64 >/dev/null 2>&1
rc "$SOCK" set interfaces ${T}a vlan 101 address 2001:db8:ab::1/64 >/dev/null 2>&1
rc "$SOCK" commit -comment "add-units" >/dev/null 2>&1
UNITLL=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys; print(",".join([i for i in json.load(sys.stdin) if i["name"]=="'${T}a'.100"][0].get("addresses",[])))')
case ",$UNITLL," in *",$EXP/64,"*) pass "the VLAN unit shares the port's link-local $EXP (same MAC)";; *) fail "unit lists [$UNITLL], expected the port's $EXP/64";; esac
rc "$SOCK" delete interfaces ${T}a vlan 101 >/dev/null 2>&1
rc "$SOCK" commit -comment "del-unit" >/dev/null 2>&1
UNITLL=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys; print(",".join([i for i in json.load(sys.stdin) if i["name"]=="'${T}a'.100"][0].get("addresses",[])))')
case ",$UNITLL," in *",$EXP/64,"*) pass "the surviving unit still lists $EXP";; *) fail "the surviving unit lost $EXP from [$UNITLL]";; esac
LISTED=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys; print(",".join([i for i in json.load(sys.stdin) if i["name"]=="'${T}a'"][0].get("addresses",[])))')
case ",$LISTED," in *",$EXP/64,"*) pass "the port still lists its link-local $EXP after the unit was deleted";; *) fail "the port lost $EXP from [$LISTED]";; esac
# The reply count cannot be the oracle here: the veth's root-namespace end holds
# the same MAC and answers too (the documented duplicate). What only the ROUTER
# can do is deliver the packet -- if its local /128 went with the unit, the echo
# falls through to ::/0 and the scope guard counts it as link-local-scope.
innns $T-a ip -6 neigh flush dev eth0 2>/dev/null
d4=$(ll)
innns $T-a ping6 -c4 -i 0.3 -W1 "$EXP%eth0" >/dev/null 2>&1
sleep 0.3
[ "$(ll)" -eq "${d4:-0}" ] && pass "the port still DELIVERS to its link-local after the unit was deleted (no link-local-scope drops)" || fail "the port's link-local $EXP fell through to the default route once the VLAN unit was deleted (link-local-scope ${d4:-0} -> $(ll))"

section "Neighbor Discovery still works on-link (gateway stays reachable)"
expect_ping6 "hostA still reaches its gateway 2001:db8:a::1 (ND intact)" $T-a 2001:db8:a::1
expect_ping6 "and still reaches hostB after the scope tests" $T-a 2001:db8:b::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
