#!/usr/bin/env bash
# 118 — ACLs on a BVI. An IRB gateway is a real L3 interface, so it can carry filters just
# like a routed port. This tests both directions on the BVI: an egress-acl (router -> bridge)
# controls which bridged hosts a routed client may reach, and an ingress-acl (bridge -> router)
# controls what the bridged hosts may send out. Composes IRB routing (117) + ACL matching +
# per-term HITS, a gap the earlier IRB tests (05/16/31/75/117) never touched.
#
#   client 10.60.0.10 ─ e118c teraplane (BVI irb.10 = 10.50.0.1, egress-acl to-lan / ingress-acl from-lan)
#     bd bridge ── h1 10.50.0.11 , h2 10.50.0.12
source "$(dirname "$0")/../lib/common.sh"
T=e118
SOCK="$RUNDIR/$T.sock"

section "Topology (routed client + a bridged LAN behind a filtered BVI)"
nsadd $T-cl; nsadd $T-h1; nsadd $T-h2
vlink ${T}c $T-cl eth0
innns $T-cl ip addr add 10.60.0.10/24 dev eth0; innns $T-cl ip route add default via 10.60.0.1
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}bd type veth peer name ${T}bdp; _LINK+=(${T}bd)
ip link set ${T}bdp master ${T}br up; ip link set ${T}bd up
ethtool -K ${T}bd tx off rx off >/dev/null 2>&1; ethtool -K ${T}bdp tx off rx off >/dev/null 2>&1
i=1; for ns in $T-h1 $T-h2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.50.0.1$i/24 dev eth0; innns $ns ip route add default via 10.50.0.1
	i=$((i+1))
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c  { driver afpacket; address 10.60.0.1/24; }
    ${T}bd { driver afpacket; bridge-domain bd; }
    irb    { unit 10 { address 10.50.0.1/24; egress-acl to-lan; ingress-acl from-lan; } }
}
bridge-domains { bd { l3-interface irb.10; mac 02:00:00:00:50:01; } }
acl {
    filter to-lan {
        term block-h2 { destination 10.50.0.12/32; count hit-h2; action deny; }
        default-action permit;
    }
    filter from-lan {
        term no-telnet { protocol tcp; destination-port 23; count hit-telnet; action deny; }
        default-action permit;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# warm ARP/MAC learning both ways
innns $T-cl ping -c1 -W1 10.50.0.1 >/dev/null 2>&1
innns $T-h1 ping -c1 -W1 10.50.0.1 >/dev/null 2>&1

section "egress-acl on the BVI: which bridged host the routed client may reach"
expect_ping   "client -> h1 (10.50.0.11) is permitted into the bridge" $T-cl 10.50.0.11
expect_noping "client -> h2 (10.50.0.12) is blocked by the BVI egress-acl" $T-cl 10.50.0.12
[ "$(acl_hits "$SOCK" block-h2)" -gt 0 ] && pass "the to-lan block-h2 term counted the dropped packets" || fail "block-h2 term recorded no hits"

section "ingress-acl on the BVI: what a bridged host may send OUT to the client"
expect_ping "h1 -> client (icmp) is permitted out of the bridge" $T-h1 10.60.0.10
# a telnet attempt from the bridged host toward the client is dropped by from-lan
http_server $T-cl 10.60.0.10 23 "clienttelnet"
if innns $T-h1 nc -w2 -z 10.60.0.10 23 >/dev/null 2>&1; then fail "h1 -> client tcp/23 should be blocked by the BVI ingress-acl"; else pass "h1 -> client tcp/23 blocked by the BVI ingress-acl"; fi
[ "$(acl_hits "$SOCK" no-telnet)" -gt 0 ] && pass "the from-lan no-telnet term counted the dropped SYN" || fail "no-telnet term recorded no hits"
# but a permitted port from the same bridged host still works
http_server $T-cl 10.60.0.10 80 "clientweb"
expect_http "h1 -> client tcp/80 still works (not matched by the deny term)" $T-h1 "http://10.60.0.10/"

section "the OTHER bridged host is filtered by the same BVI acl (shared, not per-host)"
expect_noping "client -> h2 still blocked (default path unaffected by h1 traffic)" $T-cl 10.50.0.12

section "show"
expect_show "show acl lists both BVI filters"   "$SOCK" "to-lan|from-lan" -- show acl
# `count <name>` is a counter of its own, shown under the terms with packets and bytes.
expect_show "show acl shows the named counter hit-h2 with what it counted"     "$SOCK" "^hit-h2 +[1-9][0-9]* +[1-9][0-9]*$" -- show acl
expect_show "show acl shows the named counter hit-telnet with what it counted" "$SOCK" "^hit-telnet +[1-9][0-9]* +[1-9][0-9]*$" -- show acl
expect_show "show bridge-domains shows the BVI"  "$SOCK" "irb.10|bd" -- show bridge-domains
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
