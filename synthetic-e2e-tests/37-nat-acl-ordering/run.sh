#!/usr/bin/env bash
# 37 — ACL vs NAT ordering. acl-input runs BEFORE NAT (it sees the pre-NAT / private
# source), acl-output runs AFTER NAT (it sees the post-NAT / external source). Proven
# by per-term HITS: a source-match term for the private address fires only on ingress,
# and a source-match term for the external address fires only on egress.
#
#   inside 10.0.0.10 ─ e37i (ingress-acl in-acl, nat inside) teraplane e37o (egress-acl out-acl, nat outside) ─ wan 203.0.113.2
#   masquerade 10.0.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e37
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-in; nsadd $T-wan
vlink ${T}i $T-in eth0; vlink ${T}o $T-wan eth0
innns $T-in ip addr add 10.0.0.10/24 dev eth0;  innns $T-in ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24;    nat inside;  ingress-acl in-acl; }
    ${T}o { driver afpacket; address 203.0.113.1/30; nat outside; egress-acl  out-acl; }
}
acl {
    filter in-acl {
        term in-sees-private  { source 10.0.0.10/32;   action permit; }
        term in-sees-external { source 203.0.113.1/32;  action permit; }
        default-action permit;
    }
    filter out-acl {
        term out-sees-external { source 203.0.113.1/32; action permit; }
        term out-sees-private  { source 10.0.0.10/32;   action permit; }
        default-action permit;
    }
}
routing { table main { } }
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-wan 203.0.113.2 80 "wan"

section "Drive inside -> wan traffic through both NAT and the ACLs"
a=$(acl_hits "$SOCK" in-sees-private); b=$(acl_hits "$SOCK" in-sees-external)
c=$(acl_hits "$SOCK" out-sees-external); d=$(acl_hits "$SOCK" out-sees-private)
expect_http "inside -> wan:80 (masqueraded)" $T-in "http://203.0.113.2/"
innns $T-in ping -c2 -i0.2 -W2 203.0.113.2 >/dev/null 2>&1

section "acl-input runs PRE-NAT (sees the private source, not the external)"
expect_acl_hit "ingress ACL matched the PRIVATE source 10.0.0.10"        "$SOCK" in-sees-private "$a"
a2=$(acl_hits "$SOCK" in-sees-external)
[ "${a2:-0}" -eq "${b:-0}" ] && pass "ingress ACL did NOT match the external source (pre-NAT)" || fail "ingress saw the external source ($b -> $a2)"

section "acl-output runs POST-NAT (sees the external source, not the private)"
expect_acl_hit "egress ACL matched the EXTERNAL source 203.0.113.1"      "$SOCK" out-sees-external "$c"
d2=$(acl_hits "$SOCK" out-sees-private)
[ "${d2:-0}" -eq "${d:-0}" ] && pass "egress ACL did NOT match the private source (post-NAT)" || fail "egress saw the private source ($d -> $d2)"

section "show"
expect_show "show acl lists both filters" "$SOCK" "in-acl|out-acl" -- show acl
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
