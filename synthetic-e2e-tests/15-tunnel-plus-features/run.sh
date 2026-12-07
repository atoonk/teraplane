#!/usr/bin/env bash
# 15 — features composed with a tunnel: a branch site sends ALL traffic through a
# GRE tunnel to a hub, which applies an ingress ACL AND masquerades the branch out
# to the internet. Exercises decap -> acl-input -> route -> masquerade -> tx on one
# path, i.e. feature nodes on top of tunnel encap/decap.
#
#   hostA 10.0.0.10 ─ gA(branch) ═══ GRE ═══ gB(hub: gre0 nat-inside + acl) ─ wan 203.0.113.2
#                     route 0/0 -> gre0                  masquerade 10.0.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e15
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (branch over GRE, hub does NAT + ACL)"
nsadd $T-ha; nsadd $T-wan
vlink ${T}la $T-ha eth0        # branch LAN
vlink ${T}wan $T-wan eth0      # hub internet side
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-ha ip addr add 10.0.0.10/24 dev eth0;  innns $T-ha ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1

cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}la { driver afpacket; address 10.0.0.1/24; }
    ${T}ua { driver afpacket; address 192.168.80.1/24; }
    gre0   { tunnel { source 192.168.80.1; destination 192.168.80.2; } }
}
routing { table main { route 0.0.0.0/0 { tunnel gre0; } } }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}ub  { driver afpacket; address 192.168.80.2/24; }
    ${T}wan { driver afpacket; address 203.0.113.1/30; nat outside; }
    gre0    { tunnel { source 192.168.80.2; destination 192.168.80.1; } nat inside; ingress-acl guard; }
}
routing { table main { route 10.0.0.0/24 { tunnel gre0; } } }
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
nat { masquerade branch { from 10.0.0.0/24; to 203.0.113.1; } }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "Branch reaches the internet through GRE + hub masquerade"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "icmp" "$CAP"
_ping $T-ha "" 203.0.113.2 >/dev/null 2>&1
stop_capture
expect_ping "hostA -> wan (tunneled then masqueraded)" $T-ha 203.0.113.2
pcap_has  "wan sees the hub's external source 203.0.113.1" "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2: ICMP echo request"
pcap_lacks "the branch private 10.0.0.10 never reaches the wan" "$CAP" "10\.0\.0\.10 >"

section "The hub ingress ACL filters DECAPPED tunnel traffic"
http_server $T-wan 203.0.113.2 80 "wan-ok"
expect_http        "hostA -> wan:80 allowed (tunnel + NAT + acl permit)" $T-ha "http://203.0.113.2/"
expect_tcp_refused "hostA -> wan:23 blocked by the hub's gre0 ingress ACL" $T-ha 203.0.113.2 23
expect_acl_hit     "the blocked SYN hit the no-telnet term" "$SB" no-telnet 0

section "Hub NAT session + tunnel state"
expect_show "hub show nat sessions has the branch flow" "$SB" "10.0.0.10" -- show nat sessions
expect_show "hub show tunnels lists gre0"               "$SB" "gre0" -- show tunnels
if rc "$SB" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "hub panicked"; else pass "hub panics counter is zero"; fi

finish
