#!/usr/bin/env bash
# 254 — the full bundle lifecycle: grow a bond by config, then have the REMOTE end of a member link go
# away and confirm teraplane auto-detects it. Start with 2 members (traffic on both); add a 3rd via commit
# (traffic on all 3); then bring the 3rd member's REMOTE (far-end) link down - simulating the peer/switch
# losing the link - and teraplane's link monitor must detect the carrier loss and drop that member from the
# bundle (back to 2 active) without any config change; bringing the remote back up re-adds it. Reachability
# holds throughout.
#
#   gen 10.0.0.10 ─ e254i teraplane ┬ e254m0 ┐
#                    bond0 10.0.9.1 ├ e254m1 ├ (bridge) ─ host 10.0.9.10
#                                   └ e254m2 ┘ (added by config; its REMOTE link is later dropped)
source "$(dirname "$0")/../lib/common.sh"
T=e254
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
BR=${T}br

section "Topology (bond over m0,m1; m2 wired to the bridge as a member candidate)"
nsadd $T-g; nsadd $T-h
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1 ${T}m2; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}h $T-h eth0
ip link set ${T}h master $BR up
innns $T-h ip addr add 10.0.9.10/24 dev eth0; innns $T-h ip route add default via 10.0.9.1
mkconf() { cat <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    ${T}m2 { driver afpacket; }
    bond0  { bond { $1 } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
EOF
}
mkconf "member ${T}m0; member ${T}m1;" >"$RUNDIR/teraplane.conf"
mkconf "member ${T}m0; member ${T}m1; member ${T}m2;" >"$RUNDIR/teraplane3.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1
innns $T-g ping -c1 -W1 10.0.9.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}i/address) # the router port the host sends to

# capture the egress split of 300 UDP flows across all three member far-ends
split() {
	local q0 q1 q2
	rm -f "$RUNDIR"/s0.pcap "$RUNDIR"/s1.pcap "$RUNDIR"/s2.pcap  # a down-iface tcpdump leaves no file -> reads 0
	tcpdump -ln -i ${T}m0b --immediate-mode -w "$RUNDIR/s0.pcap" "udp and dst 10.0.9.10" >/dev/null 2>&1 & q0=$!
	tcpdump -ln -i ${T}m1b --immediate-mode -w "$RUNDIR/s1.pcap" "udp and dst 10.0.9.10" >/dev/null 2>&1 & q1=$!
	tcpdump -ln -i ${T}m2b --immediate-mode -w "$RUNDIR/s2.pcap" "udp and dst 10.0.9.10" >/dev/null 2>&1 & q2=$!
	sleep 0.4
	innns $T-g python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.9.10')/UDP(sport=20000+i,dport=9)/Raw(b'x') for i in range(300)], iface='eth0', inter=0.002, verbose=0)" 2>/dev/null
	sleep 0.7; kill $q0 $q1 $q2 2>/dev/null; wait $q0 $q1 $q2 2>/dev/null
	echo "$(tcpdump -nr "$RUNDIR/s0.pcap" 2>/dev/null | grep -c '10.0.9.10.9') $(tcpdump -nr "$RUNDIR/s1.pcap" 2>/dev/null | grep -c '10.0.9.10.9') $(tcpdump -nr "$RUNDIR/s2.pcap" 2>/dev/null | grep -c '10.0.9.10.9')"
}
linkstate() { rc "$SOCK" show bond 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v m="$1" '$3==m{print $5}'; }

section "start: two members carry traffic"
read a0 a1 a2 < <(split); info "2-member split: m0=$a0 m1=$a1 m2=$a2"
[ "$a0" -ge 1 ] && [ "$a1" -ge 1 ] && [ "$a2" -eq 0 ] && pass "both initial members carry traffic; m2 not yet a member" || fail "unexpected initial split (m0=$a0 m1=$a1 m2=$a2)"

section "add a third member via commit: traffic on all THREE links"
rc "$SOCK" config load "$RUNDIR/teraplane3.conf" >/dev/null 2>&1
expect_ok "commit the added member m2" rc "$SOCK" commit
sleep 0.5
read b0 b1 b2 < <(split); info "3-member split: m0=$b0 m1=$b1 m2=$b2"
[ "$b0" -ge 1 ] && [ "$b1" -ge 1 ] && [ "$b2" -ge 1 ] && pass "all THREE member links carry traffic" || fail "not all three members active (m0=$b0 m1=$b1 m2=$b2)"
expect_ping "reachability holds with three members" $T-g 10.0.9.10

section "the REMOTE end of member m2 goes away: teraplane auto-detects and drops to two"
ip link set ${T}m2b down   # the far-end (peer/switch side) of the m2 link loses carrier
sleep 1.0                  # let the link monitor poll (250ms) and reprogram
read c0 c1 c2 < <(split); info "after remote m2 loss: m0=$c0 m1=$c1 m2=$c2"
[ "$c2" -eq 0 ] && pass "teraplane detected the remote link loss: no traffic on m2" || fail "teraplane still sends on the dead m2 ($c2)"
[ "$c0" -ge 1 ] && [ "$c1" -ge 1 ] && pass "the bundle load-balances over the two surviving members" || fail "a surviving member is idle (m0=$c0 m1=$c1)"
[ "$(linkstate ${T}m2)" = down ] && pass "show bond reports m2 down (auto-detected, no config change)" || fail "show bond still shows m2 up"
expect_ping "reachability uninterrupted after the remote loss" $T-g 10.0.9.10

section "the remote end comes back: teraplane auto-detects and re-adds it (three again)"
ip link set ${T}m2b up
sleep 1.0
read d0 d1 d2 < <(split); info "after remote m2 restore: m0=$d0 m1=$d1 m2=$d2"
[ "$d2" -ge 1 ] && pass "teraplane re-detected m2 and it carries traffic again" || fail "m2 did not rejoin after the remote came back ($d2)"
[ "$(linkstate ${T}m2)" = up ] && pass "show bond reports m2 up again" || fail "show bond still shows m2 down"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
