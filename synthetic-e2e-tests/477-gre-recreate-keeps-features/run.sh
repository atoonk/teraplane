#!/usr/bin/env bash
# 477: a GRE tunnel rebuilt by a live commit keeps what the config puts on it.
# Changing a tunnel's key (or an endpoint, or its table) is a live commit: the
# runner removes the tunnel and creates it again, and the new one has a new
# interface id. The filter and the NAT role on the interface are programs keyed
# by that id, so they have to follow it. If they do not, the tunnel comes back
# with no ingress filter and its traffic leaves untranslated.
#
#   hostA 10.0.0.10 ─ gA(branch) ═══ GRE ═══ gB(hub: gre0 nat inside + ingress-acl) ─ wan 203.0.113.2
#                     route 0/0 -> gre0                 masquerade 10.0.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e477
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (branch over GRE, hub filters and masquerades)"
nsadd $T-ha; nsadd $T-wan
vlink ${T}la $T-ha eth0
vlink ${T}wan $T-wan eth0
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-ha ip addr add 10.0.0.10/24 dev eth0;  innns $T-ha ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1

confs() { # <tunnel options>, e.g. "key 7;"
	cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}la { driver afpacket; address 10.0.0.1/24; }
    ${T}ua { driver afpacket; address 192.168.80.1/24; }
    gre0   { tunnel { source 192.168.80.1; destination 192.168.80.2; $1 } }
}
routing { table main { route 0.0.0.0/0 { tunnel gre0; } } }
EOF
	cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}ub  { driver afpacket; address 192.168.80.2/24; }
    ${T}wan { driver afpacket; address 203.0.113.1/30; nat outside; }
    gre0    { tunnel { source 192.168.80.2; destination 192.168.80.1; $1 } nat inside; ingress-acl guard; }
}
routing { table main { route 10.0.0.0/24 { tunnel gre0; } } }
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
nat { masquerade branch { from 10.0.0.0/24; to 203.0.113.1; } }
EOF
}
confs ""
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }
http_server $T-wan 203.0.113.2 80 "wan-ok"
http_server $T-wan 203.0.113.2 23 "telnet-open"   # a listener, so "blocked" is the filter and not a closed port

# What the hub must do for the branch, checked before and after the rebuild.
holds() { # <when>
	local when="$1" CAP="$RUNDIR/wan-${1// /-}.pcap" h0
	expect_ping "$when: hostA reaches the wan through the tunnel" $T-ha 203.0.113.2
	capture $T-wan eth0 "icmp" "$CAP"
	_ping $T-ha "" 203.0.113.2 >/dev/null 2>&1
	stop_capture
	pcap_has   "$when: the wan sees the hub's address 203.0.113.1" "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2: ICMP echo request"
	pcap_lacks "$when: the branch's private 10.0.0.10 never reaches the wan" "$CAP" "10\.0\.0\.10 >"
	expect_http "$when: hostA -> wan:80 is allowed" $T-ha "http://203.0.113.2/"
	h0=$(acl_hits "$SB" no-telnet)
	expect_tcp_refused "$when: hostA -> wan:23 is blocked by the filter on gre0" $T-ha 203.0.113.2 23
	expect_acl_hit     "$when: the blocked SYN hit the no-telnet term" "$SB" no-telnet "$h0"
}

section "Before: the filter and the NAT role are on the tunnel"
holds "at boot"

section "A live commit gives the tunnel a key on both ends"
confs "key 7;"
for s in "$SB:b" "$SA:a"; do
	sock=${s%%:*}; f=${s##*:}
	rc "$sock" config load "$RUNDIR/$f.conf" >/dev/null 2>&1
	out=$(rc "$sock" commit -comment "tunnel key" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
	if grep -qiE "restart" <<<"$out"; then fail "the key change on $f restarted the ports: $out"
	else pass "the key change on $f is a live commit"; fi
done
expect_show "the hub's tunnel carries the key" "$SB" "gre0.*(key|7)" -- show tunnels

section "After: the rebuilt tunnel still has its filter and its NAT role"
holds "after the key change"

section "sanity"
for s in "$SA" "$SB"; do
	if rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero on $s"; else pass "panics counter is zero"; fi
done
finish
