#!/usr/bin/env bash
# 472 — A tailscale interface whose node is not up fails closed.
#
# ts0 points at a login server that does not answer, so the node never comes
# up. The router has a default route, IPv4 and IPv6. What it does with a packet
# for the tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48) is the whole test: the
# packet belongs to the tunnel, and with no tunnel it must go nowhere.
#
# It used to follow the default route, unencrypted. The tailnet ranges were
# written to the forwarding table by the node, once it was up: until then, and
# on every boot for the seconds a login takes, the router had no route for the
# tailnet and the covering route took the packet.
#
# The ranges are now routes of the RIB (source "tailscale") from the moment
# the interface is configured, whatever the node's state. Being ordinary
# routes they also lose to what the operator configures:
#
#   * a longer static inside the range is followed (longest match), and
#   * a static for the range itself wins on distance, and its removal gives
#     the range back to the tunnel.
#
#   host e472h 10.72.0.2, 2001:db8:72::2 ─ e472i ═ [teraplane: 10.72.0.1, 2001:db8:72::1 | ts0 (node down)]
source "$(dirname "$0")/../lib/common.sh"
T=e472
SOCK="$RUNDIR/$T.sock"
H=${T}h

section "Topology: one host behind the router; ts0 pointed at a dead login server"
nsadd $H
vlink ${T}i $H ${T}p
innns $H ip addr add 10.72.0.2/24 dev ${T}p
innns $H ip -6 addr add 2001:db8:72::2/64 dev ${T}p nodad
innns $H ip route add default via 10.72.0.1
innns $H ip -6 route add default via 2001:db8:72::1
KEY="$RUNDIR/$T.authkey"; echo "tskey-auth-not-a-real-key" >"$KEY"; chmod 0600 "$KEY"

cat >"$RUNDIR/$T.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.72.0.1/24; address 2001:db8:72::1/64; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname $T-node;
            login-server http://127.0.0.1:1;
            ephemeral;
            auth-key-file $KEY;
        }
    }
}
routing { table main {
    route 0.0.0.0/0 { next-hop 10.72.0.2; }
    route ::/0 { next-hop 2001:db8:72::2; }
    route 100.100.50.0/24 { next-hop 10.72.0.2; }
} }
EOF
start_teraplane "$RUNDIR/$T.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# wire <pcap> <cmd...>: run the command with a capture of what the router
# sends to the host.
wire() {
	local out="$1"; shift
	capture $H ${T}p "-Q in" "$out"
	"$@"
	stop_capture
}
ping4() { innns $H ping -c5 -i 0.2 -W1 "$1" >/dev/null 2>&1; }

section "The rig: the node is down, the router routes, the capture sees what it sends"
expect_ping  "the host reaches the router (IPv4)" $H 10.72.0.1
expect_ping6 "the host reaches the router (IPv6)" $H 2001:db8:72::1
expect_show "ts0 is offline" "$SOCK" "offline" -- show tailscale
# Positive controls: a packet the default route sends back out must be in the
# capture, in both families, or "not on the wire" below proves nothing.
wire "$RUNDIR/ctl.pcap" bash -c "ip netns exec $H ping -c3 -i 0.2 -W1 198.51.100.7 >/dev/null 2>&1; ip netns exec $H ping -6 -c3 -i 0.2 -W1 2001:db8:ffff::7 >/dev/null 2>&1"
pcap_has "the capture sees an IPv4 packet the default route sends out" "$RUNDIR/ctl.pcap" "> 198\.51\.100\.7: ICMP echo request"
pcap_has "the capture sees an IPv6 packet the default route sends out" "$RUNDIR/ctl.pcap" "> 2001:db8:ffff::7: ICMP6, echo request"

section "Node down: nothing for the tailnet reaches the wire"
expect_show "the IPv4 range is a route into ts0 with the node down" "$SOCK" "100\.64\.0\.0/10.*tailscale.*tunnel ts0" -- show rib
expect_show "the IPv6 range is a route into ts0 with the node down" "$SOCK" "fd7a:115c:a1e0::/48.*tailscale.*tunnel ts0" -- show rib
wire "$RUNDIR/down.pcap" bash -c "ip netns exec $H ping -c5 -i 0.2 -W1 100.100.100.100 >/dev/null 2>&1; ip netns exec $H ping -6 -c5 -i 0.2 -W1 fd7a:115c:a1e0::5 >/dev/null 2>&1; ip netns exec $H ping -c3 -i 0.2 -W1 100.100.50.1 >/dev/null 2>&1"
pcap_lacks "no cleartext for 100.100.100.100: it does not fall to the default route" "$RUNDIR/down.pcap" "> 100\.100\.100\.100: ICMP echo request"
pcap_lacks "no cleartext for fd7a:115c:a1e0::5: it does not fall to the default route" "$RUNDIR/down.pcap" "> fd7a:115c:a1e0::5: ICMP6, echo request"
pcap_has   "a longer static inside the range is followed (100.100.50.1)" "$RUNDIR/down.pcap" "> 100\.100\.50\.1: ICMP echo request"

section "A static for the range itself wins, and its removal gives the range back"
expect_ok "set a static for 100.64.0.0/10" rc "$SOCK" set routing table main route 100.64.0.0/10 next-hop 10.72.0.2
expect_ok "commit" rc "$SOCK" commit -comment static-over-tailnet
expect_show "the tailnet route is listed as shadowed by the static" "$SOCK" "100\.64\.0\.0/10.*tailscale.*tunnel ts0.*shadowed" -- show rib
wire "$RUNDIR/static.pcap" ping4 100.100.100.100
pcap_has "the operator's static carries 100.100.100.100" "$RUNDIR/static.pcap" "> 100\.100\.100\.100: ICMP echo request"
expect_ok "delete the static" rc "$SOCK" delete routing table main route 100.64.0.0/10
expect_ok "commit" rc "$SOCK" commit -comment tailnet-again
expect_noshow "the tailnet route is no longer shadowed" "$SOCK" "100\.64\.0\.0/10.*shadowed" -- show rib
wire "$RUNDIR/back.pcap" bash -c "ip netns exec $H ping -c5 -i 0.2 -W1 100.100.100.100 >/dev/null 2>&1; ip netns exec $H ping -c3 -i 0.2 -W1 198.51.100.7 >/dev/null 2>&1"
pcap_lacks "100.100.100.100 is the tunnel's again: not on the wire" "$RUNDIR/back.pcap" "> 100\.100\.100\.100: ICMP echo request"
pcap_has   "and the capture was live (the default route's packet is in it)" "$RUNDIR/back.pcap" "> 198\.51\.100\.7: ICMP echo request"

section "The interface goes, and its routes with it"
expect_ok "delete ts0" rc "$SOCK" delete interfaces ts0
expect_ok "commit" rc "$SOCK" commit -comment no-ts0
expect_ping "the router answers after the commit (it restarts the ports)" $H 10.72.0.1
expect_noshow "no tailnet route is left in the RIB" "$SOCK" "tunnel ts0" -- show rib
wire "$RUNDIR/gone.pcap" ping4 100.100.100.100
pcap_has "with no tailscale interface 100.100.100.100 is the default route's" "$RUNDIR/gone.pcap" "> 100\.100\.100\.100: ICMP echo request"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "no worker panic"; fi
finish
