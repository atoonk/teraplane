#!/usr/bin/env bash
# 433 — IPv6-only WireGuard transport, IPv6 BGP across the encrypted tunnel,
# and stateful IPv6 return traffic.  Existing WG/BGP coverage uses IPv4 for
# the outer transport and inner routes; this deliberately makes every layer
# IPv6 except WireGuard's UDP port.
#
# host A 2001:db8:aa::10 -- A [LAN | wg 2001:db8:9::1]
#       === encrypted UDP/IPv6 === B [wg 2001:db8:9::2 | LAN] -- host B
# Native eBGP exchanges the two LAN prefixes over wg0.  A's LAN ACL permits
# only a new HTTPS flow; its tunnel ACL permits only the established reply.
source "$(dirname "$0")/../lib/common.sh"
T=e433
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools not installed"; exit "$E2E_SKIP"; }
A_PRIV=$(wg genkey); A_PUB=$(printf '%s' "$A_PRIV" | wg pubkey)
B_PRIV=$(wg genkey); B_PUB=$(printf '%s' "$B_PRIV" | wg pubkey)

section "Topology: two IPv6-only routers, LANs, and encrypted underlay"
nsadd $T-ha; nsadd $T-hb
vlink ${T}ha $T-ha eth0; vlink ${T}hb $T-hb eth0
ip link del ${T}ua 2>/dev/null || true
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-ha ip -6 addr add 2001:db8:aa::10/64 dev eth0 nodad
innns $T-ha ip -6 route add default via 2001:db8:aa::1
innns $T-hb ip -6 addr add 2001:db8:bb::10/64 dev eth0 nodad
innns $T-hb ip -6 route add default via 2001:db8:bb::1

mkconf() { # file under lan under-ip lan-ip wg-ip key peer-key endpoint peer-wg as peer-as rid acl
cat >"$1" <<EOF
system { hostname $T; flows { enable; } }
interfaces {
  $2 { driver afpacket; address $4/64; }
  $3 { driver afpacket; $5${14} }
  wg0 {
    driver wireguard;
    wireguard {
      private-key $7;
      listen-port 51820;
      listen-address6 $4;
      peer other { public-key $8; endpoint "$9"; allowed-ips [ ::/0 ]; }
    }
    address $6/64;${15}
  }
}
acl {
  filter lan-new {
    term https { family inet6; protocol tcp; destination-port 8443; state new; action permit; }
    term lan-established { family inet6; state established; action permit; }
    default-action deny;
  }
  # BGP is locally originated by the host stack, so it has no dataplane flow
  # record. Permit the routing control session explicitly; data replies below
  # must still match state established.
  filter wg-return {
    term bgp { family inet6; protocol tcp; destination-port 179; action permit; }
    term wg-established { family inet6; state established; action permit; }
    default-action deny;
  }
}
routing {
  table main { }
  bgp {
    local-as ${11}; router-id ${13}; redistribute connected;
    filter v6 { permit ::/0 orlonger; }
    neighbor ${10} { peer-as ${12}; import v6; export v6; }
  }
}
EOF
}
# Arguments after router-id append ACL clauses to LAN/WG independently.
mkconf "$RUNDIR/a.conf" ${T}ua ${T}ha 2001:db8:feed::1 "address 2001:db8:aa::1/64;" 2001:db8:9::1 "$A_PRIV" "$B_PUB" "[2001:db8:feed::2]:51820" 2001:db8:9::2 65001 65002 10.0.0.1 " ingress-acl lan-new;" " ingress-acl wg-return;"
# The second connected prefix is deliberately not used by a host.  It makes
# BGP export and later withdrawal observable without disturbing the service
# prefix used by the HTTP assertion below.
mkconf "$RUNDIR/b.conf" ${T}ub ${T}hb 2001:db8:feed::2 "address 2001:db8:bb::1/64; address 2001:db8:beef::1/64;" 2001:db8:9::2 "$B_PRIV" "$A_PUB" "[2001:db8:feed::1]:51820" 2001:db8:9::1 65002 65001 10.0.0.2 "" ""
# teraplane persists commits to its -config file. Keep a separate, immutable copy
# for the later restore; otherwise the withdrawal commit overwrites its own
# source and a purported restore is correctly a no-op.
mkconf "$RUNDIR/b-restore.conf" ${T}ub ${T}hb 2001:db8:feed::2 "address 2001:db8:bb::1/64; address 2001:db8:beef::1/64;" 2001:db8:9::2 "$B_PRIV" "$A_PUB" "[2001:db8:feed::1]:51820" 2001:db8:9::1 65002 65001 10.0.0.2 "" ""
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "router A did not start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "router B did not start"; finish; exit 1; }

section "BGP establishes over a WireGuard tunnel with IPv6 outer endpoints"
expect_eventually "A establishes the IPv6 BGP peer" 90 sh -c "\"$TERACTL\" -socket \"$SA\" show bgp 2>/dev/null | grep -qi established"
expect_eventually "B establishes the IPv6 BGP peer" 30 sh -c "\"$TERACTL\" -socket \"$SB\" show bgp 2>/dev/null | grep -qi established"
expect_show "A installed B's LAN as a BGP route" "$SA" "2001:db8:bb::/64" -- show routes
expect_show "A identifies the learned route as BGP" "$SA" "bgp" -- show rib
expect_show "A also received B's withdrawable connected prefix" "$SA" "2001:db8:beef::/64" -- show routes

section "withdraw and restore a connected IPv6 prefix without breaking the encrypted BGP session"
mkconf "$RUNDIR/b-withdraw.conf" ${T}ub ${T}hb 2001:db8:feed::2 "address 2001:db8:bb::1/64;" 2001:db8:9::2 "$B_PRIV" "$A_PUB" "[2001:db8:feed::1]:51820" 2001:db8:9::1 65002 65001 10.0.0.2 "" ""
expect_ok "B loads the prefix-withdrawal config" rc "$SB" config load "$RUNDIR/b-withdraw.conf"
expect_ok "B commits the prefix withdrawal" rc "$SB" commit -comment withdraw-v6-connected
no_beef() { ! rc "$SA" show routes 2>/dev/null | grep -q "2001:db8:beef::/64"; }
expect_eventually "A withdraws the IPv6 prefix over WireGuard BGP" 30 no_beef
expect_eventually "the encrypted BGP session remains established" 30 sh -c "\"$TERACTL\" -socket \"$SA\" show bgp 2>/dev/null | grep -qi established"
expect_ok "B reloads the prefix config" rc "$SB" config load "$RUNDIR/b-restore.conf"
expect_ok "B commits the prefix restoration" rc "$SB" commit -comment restore-v6-connected
have_beef() { rc "$SA" show routes 2>/dev/null | grep -q '2001:db8:beef::/64'; }
expect_eventually "A learns the restored IPv6 prefix again" 30 have_beef

section "IPv6 HTTPS is permitted only as a new flow; its encrypted return is stateful"
innns $T-hb python3 -m http.server 8443 --bind 2001:db8:bb::10 >"$RUNDIR/http.log" 2>&1 & _PIDS+=($!)
sleep 0.3
CAP="$RUNDIR/underlay.pcap"; capture root ${T}ua "ip6" "$CAP"
expect_http "host A reaches the IPv6 service through BGP plus WireGuard" $T-ha "http://[2001:db8:bb::10]:8443/"
stop_capture
pcap_has "underlay contains encrypted WireGuard UDP" "$CAP" "51820"
pcap_lacks "underlay contains no cleartext BGP" "$CAP" "\.179[ :]|179 >"
pcap_lacks "underlay contains no cleartext LAN endpoints" "$CAP" "2001:db8:(aa|bb)::"
if [ "$(acl_hits "$SA" wg-established)" -gt 0 ] 2>/dev/null; then
  pass "the reply was accepted as established on the tunnel"
else
  fail "the tunnel established-state term saw no reply"
fi

section "an unsolicited IPv6 inbound connection is denied by the tunnel ACL"
# The listener is checked from its own host first: "denied" read off a
# connection to a port nothing listens on proves nothing.
http_server $T-ha 2001:db8:aa::10 9443
expect_tcp_open "a service listens on host A's IPv6 address" $T-ha 2001:db8:aa::10 9443
expect_tcp_refused "unsolicited IPv6 inbound tunnel traffic was denied" $T-hb 2001:db8:aa::10 9443

section "healthy"
for s in "$SA" "$SB"; do
  if rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panic counter nonzero"; else pass "panic counter is zero"; fi
done
finish
