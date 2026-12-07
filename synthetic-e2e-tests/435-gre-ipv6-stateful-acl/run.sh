#!/usr/bin/env bash
# 435 — State tracked before GRE encapsulation must match after IPv6/GRE
# decapsulation.  This is deliberately a two-daemon test: a local shortcut
# cannot make the return packet look like it traversed a tunnel.
source "$(dirname "$0")/../lib/common.sh"
T=e435; SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology: tenant IPv6 across keyed GRE over an IPv6 underlay"
nsadd $T-ha; nsadd $T-hb
vlink ${T}ha $T-ha eth0; vlink ${T}hb $T-hb eth0
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1 || true
ethtool -K ${T}ub tx off rx off >/dev/null 2>&1 || true
_LINK+=(${T}ua)
innns $T-ha ip -6 addr add 2001:db8:435:a::10/64 dev eth0 nodad
innns $T-ha ip -6 route add default via 2001:db8:435:a::1
innns $T-hb ip -6 addr add 2001:db8:435:b::10/64 dev eth0 nodad
innns $T-hb ip -6 route add default via 2001:db8:435:b::1

cat >"$RUNDIR/a.conf" <<EOF
system { hostname $T-a; }
interfaces {
 ${T}ua { driver afpacket; address 2001:db8:435:ff::1/64; }
 ${T}ha { driver afpacket; address 2001:db8:435:a::1/64; ingress-acl lan-out; }
 gre0 { ingress-acl gre-in; tunnel { source 2001:db8:435:ff::1; destination 2001:db8:435:ff::2; key 435; } }
}
acl {
 filter lan-out {
  term web { protocol tcp; destination-port 9401; state new; count opened; action permit; }
  term ping { protocol icmpv6; icmp-type 128; state new; count ping-opened; action permit; }
  term known { state established; count known; action permit; }
  default-action deny;
 }
 filter gre-in {
  term return { state established; count returned; action permit; }
  default-action deny;
 }
}
routing { table main { route 2001:db8:435:b::/64 { tunnel gre0; } } }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname $T-b; }
interfaces {
 ${T}ub { driver afpacket; address 2001:db8:435:ff::2/64; }
 ${T}hb { driver afpacket; address 2001:db8:435:b::1/64; }
 gre0 { tunnel { source 2001:db8:435:ff::2; destination 2001:db8:435:ff::1; key 435; } }
}
routing { table main { route 2001:db8:435:a::/64 { tunnel gre0; } } }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "router A starts"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "router B starts"; finish; exit 1; }

section "State survives IPv6 GRE encapsulation and decapsulation"
http_server $T-hb '[2001:db8:435:b::10]' 9401
expect_http "permitted tenant TCP receives its reply" $T-ha "http://[2001:db8:435:b::10]:9401/"
expect_ping6 "ICMPv6 echo and reply cross the stateful tunnel" $T-ha 2001:db8:435:b::10
[ "$(acl_hits "$SA" return)" -gt 0 ] && pass "decapsulated replies matched state established" || fail "no return matched established"

section "A tunneled connection with no corresponding flow is denied"
http_server $T-ha '[2001:db8:435:a::10]' 9401
expect_tcp_refused "unsolicited remote TCP is denied after decapsulation" $T-hb 2001:db8:435:a::10 9401

section "Changing the return policy takes effect without flushing state"
before=$(rc "$SA" -json show flows 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("active", ""))' 2>/dev/null)
rc "$SA" delete acl filter gre-in term return >/dev/null
rc "$SA" commit >/dev/null && pass "return-policy commit succeeds" || fail "return-policy commit fails"
after=$(rc "$SA" -json show flows 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("active", ""))' 2>/dev/null)
[ -n "$after" ] && [ "$after" -ge "$before" ] 2>/dev/null && pass "commit retained existing flows" || fail "commit unexpectedly cleared flows ($before -> $after)"
expect_noping "existing policy no longer permits ICMPv6 replies" $T-ha 2001:db8:435:b::10

CAP="$RUNDIR/underlay.pcap"; capture root ${T}ua 'ip6 proto 47' "$CAP"
_ping $T-ha -6 2001:db8:435:b::10 >/dev/null 2>&1 || true
stop_capture
pcap_has "underlay is IPv6 GRE with key 435" "$CAP" 'GREv0.*key=0x1b3|GREv0.*key=435'
if rc "$SA" show counters 2>/dev/null | grep -qiE 'panic.*[1-9]'; then fail "router A panics nonzero"; else pass "router A panics counter is zero"; fi
finish
