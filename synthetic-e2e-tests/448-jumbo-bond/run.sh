#!/usr/bin/env bash
# 448 - Jumbo frames over a bond. The bond owns its members' MTU (validate
# refuses `mtu` on a member), and what the bond is configured with is what
# every member netdev is raised to, at open and on a live `set mtu`: the
# kernel decides what comes off a member's wire, so a member left at 1500
# under a 9000-byte bond would take nothing larger than 1500 on RX and
# silently lose half the flows the hash sends its way on TX. This asserts:
# a member with its own mtu is refused; both member netdevs sit at 9000 after
# the open; 9000-byte DF pings cross both ways; jumbo UDP flows spread over
# BOTH members at full length with valid checksums; 9004 draws Frag Needed
# mtu 9000 from the bond; a live shrink to 1500 and raise back to 9000 apply
# on the wire and to both member netdevs; nothing counts oversize or dropped.
#
# The hosts and the bridge sit at 9216 so a 9004-byte probe leaves the host
# and it is the router that answers; after a shrink the gen's PMTU cache is
# flushed, or its own kernel would refuse the next jumbo before it is sent.
#
#   gen 10.0.0.10 (9216) - e448i teraplane bond0 10.0.9.1 (9000) ┬ e448m0 ┐ bridge (9216) - host 10.0.9.10 (9216)
#                                                            └ e448m1 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e448
SOCK="$RUNDIR/$T.sock"
BR=${T}br

netdev_mtu() { ip -o link show "$1" 2>/dev/null | sed -n 's/.* mtu \([0-9]*\) .*/\1/p'; }
edit() { local kv; for kv in "$@"; do rc "$SOCK" set $kv >/dev/null 2>&1 || return 1; done; rc "$SOCK" commit; }
# probe <ns> <dst> <ip-bytes> -> "crossed" | "frag-needed <mtu>" | "lost"
probe() {
	sleep 0.1
	local o; o=$(ping_df "$1" -c 2 -i 0.2 -W 1 -s $(( $3 - 28 )) "$2" 2>&1)
	if echo "$o" | grep -qE "^$(( $3 - 20 )) bytes from"; then echo crossed
	elif echo "$o" | grep -qE "Frag needed"; then echo "frag-needed $(echo "$o" | grep -oE "mtu = [0-9]+" | grep -oE "[0-9]+" | head -1)"
	else echo lost; fi
}

section "Topology (gen host; bond0 over two members into a Linux bridge; dest host)"
nsadd $T-g; nsadd $T-h
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
innns $T-g ip link set eth0 mtu 9216
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" mtu 9216 master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}h $T-h eth0
ip link set ${T}h mtu 9216 master $BR up
ip link set $BR mtu 9216
innns $T-h ip addr add 10.0.9.10/24 dev eth0; innns $T-h ip route add default via 10.0.9.1
innns $T-h ip link set eth0 mtu 9216

section "validate: the bond owns the MTU"
cat >"$RUNDIR/member-mtu.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; mtu 9000; }
    ${T}m0 { driver afpacket; mtu 9000; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; mtu 9000; }
}
routing { table main { } }
EOF
expect_reject_config "a bond member with its own mtu is refused (the bond owns all L3 config)" "$RUNDIR/member-mtu.conf" "bond member \"${T}m0\" must not carry its own address, mac, mtu"
cat >"$RUNDIR/big.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; mtu 9000; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; mtu 9217; }
}
routing { table main { } }
EOF
expect_reject_config "bond mtu 9217 is refused (above MaxMTU 9216)" "$RUNDIR/big.conf" "bond0: mtu 9217 out of range"

section "open: the bond's mtu 9000 raises both member netdevs"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; mtu 9000; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; mtu 9000; }
}
routing { table main { } }
EOF
[ "$(netdev_mtu ${T}m0)" = 1500 ] && [ "$(netdev_mtu ${T}m1)" = 1500 ] && pass "member netdevs start at 1500" || fail "members before the open: ${T}m0=$(netdev_mtu ${T}m0) ${T}m1=$(netdev_mtu ${T}m1)"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
sleep 0.5
[ "$(netdev_mtu ${T}m0)" = 9000 ] && [ "$(netdev_mtu ${T}m1)" = 9000 ] && pass "both member netdevs raised to 9000 by the open (the bond's mtu)" || fail "members after the open: ${T}m0=$(netdev_mtu ${T}m0) ${T}m1=$(netdev_mtu ${T}m1)"
expect_show "show bond lists bond0 with both members" "$SOCK" "${T}m0" -- show bond
expect_show "show interfaces reports bond0 at mtu 9000" "$SOCK" "bond0.*9000|mtu.*9000" -- show interfaces bond0
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1

section "9000-byte frames cross the bond both ways; 9004 draws Frag Needed from the bond"
expect_ping "gen -> host across the bond (warm-up)" $T-g 10.0.9.10
expect_ok "gen -> host 9000-byte DF ping" innns $T-g ping -c3 -i0.2 -W2 -M do -s 8972 10.0.9.10
expect_ok "host -> gen 9000-byte DF ping (RX on a member at 9000)" innns $T-h ping -c3 -i0.2 -W2 -M do -s 8972 10.0.0.10
expect_ok "gen -> bond0's own address, 9000-byte DF ping (in-graph echo)" innns $T-g ping -c2 -i0.2 -W2 -M do -s 8972 10.0.9.1
r=$(probe $T-g 10.0.9.10 9004); [ "$r" = "frag-needed 9000" ] && pass "9004-byte DF ping draws Frag Needed mtu 9000 (the bond's MTU, applied at the bond egress)" || fail "9004 across the bond: $r"

section "jumbo UDP flows load-balance across BOTH members at full length"
C0="$RUNDIR/m0.pcap"; C1="$RUNDIR/m1.pcap"; CH="$RUNDIR/h.pcap"
tcpdump -ln -i ${T}m0b --immediate-mode -w "$C0" "udp and dst 10.0.9.10" >/dev/null 2>&1 & Q0=$!
tcpdump -ln -i ${T}m1b --immediate-mode -w "$C1" "udp and dst 10.0.9.10" >/dev/null 2>&1 & Q1=$!
capture $T-h eth0 "udp and dst 10.0.9.10" "$CH"
sleep 0.4
IMAC=$(cat /sys/class/net/${T}i/address)
# 120 flows (source ports vary) of 9000-byte IP datagrams: 20 + 8 + 8972
innns $T-g python3 -c "
from scapy.all import *
pl = bytes((i*131+7)&0xff for i in range(8972))
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.9.10')/UDP(sport=20000+i,dport=6600)/Raw(pl) for i in range(120)], iface='eth0', inter=0.004, verbose=0)
" 2>/dev/null
sleep 0.8; kill $Q0 $Q1 2>/dev/null; wait $Q0 $Q1 2>/dev/null; stop_capture
n0=$(tcpdump -nr "$C0" 2>/dev/null | grep -c "10.0.9.10.6600"); n1=$(tcpdump -nr "$C1" 2>/dev/null | grep -c "10.0.9.10.6600")
info "egress split across members: m0=$n0 m1=$n1"
[ "$n0" -ge 20 ] && [ "$n1" -ge 20 ] && pass "BOTH member links carried jumbo flows (m0=$n0 m1=$n1)" || fail "a member got too few jumbo flows (m0=$n0 m1=$n1)"
big0=$(tcpdump -vnr "$C0" 2>/dev/null | grep -c "length 9000"); big1=$(tcpdump -vnr "$C1" 2>/dev/null | grep -c "length 9000")
[ "$big0" -eq "$n0" ] && [ "$big1" -eq "$n1" ] && pass "every frame on both members carries the full 9000-byte datagram" || fail "short datagrams on a member: m0 $big0/$n0 full, m1 $big1/$n1 full"
dec=$(tcpdump -vnr "$CH" 2>/dev/null)
got=$(grep -c "10\.0\.0\.10\.[0-9]* > 10\.0\.9\.10\.6600" <<<"$dec"); full=$(grep -c "length 9000" <<<"$dec"); badc=$(grep -c "bad udp cksum" <<<"$dec")
[ "$got" -eq 120 ] && [ "$full" -eq 120 ] && pass "all 120 jumbo datagrams reached the host at full length (through the bridge)" || fail "host got $got datagrams, $full at full length"
[ "$badc" -eq 0 ] && pass "every checksum valid after forwarding" || fail "$badc bad checksums at the host"

section "live: shrink the bond to 1500, then raise it back -- member netdevs follow the raise"
edit "interfaces bond0 mtu 1500" >/dev/null 2>&1 && pass "set bond0 mtu 1500 commits live" || fail "shrink refused"
r=$(probe $T-g 10.0.9.10 1504); [ "$r" = "frag-needed 1500" ] && pass "1504-byte DF ping now draws Frag Needed mtu 1500 from the bond" || fail "after shrinking: $r"
r=$(probe $T-g 10.0.9.10 1500); [ "$r" = crossed ] && pass "1500-byte DF ping still crosses" || fail "1500 at bond mtu 1500: $r"
[ "$(netdev_mtu ${T}m0)" = 9000 ] && pass "member netdevs stay at 9000 (the kernel side is raise-only; the graph enforces the smaller mtu)" || fail "member netdev after the shrink: $(netdev_mtu ${T}m0)"
# Now the case that matters: members whose netdevs really are at 1500 and a
# live raise on the bond. Recreate that by restarting with the bond at 1500
# (the gen port keeps the pool in the jumbo tier, so the raise is in-tier).
kill -TERM $LASTPID 2>/dev/null; wait $LASTPID 2>/dev/null; sleep 0.3
[ "$(netdev_mtu ${T}m0)" = 1500 ] && [ "$(netdev_mtu ${T}m1)" = 1500 ] && pass "teraplane's exit restored both member netdevs to 1500" || fail "members after exit: ${T}m0=$(netdev_mtu ${T}m0) ${T}m1=$(netdev_mtu ${T}m1)"
sed -i 's/address 10.0.9.1\/24; mtu 9000;/address 10.0.9.1\/24;/' "$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane restart"; finish; exit 1; }
sleep 0.5
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1
[ "$(netdev_mtu ${T}m0)" = 1500 ] && pass "restarted with bond0 at 1500: member netdevs at 1500" || fail "member netdev at the restart: $(netdev_mtu ${T}m0)"
r=$(probe $T-g 10.0.9.10 1504); [ "$r" = "frag-needed 1500" ] && pass "1504-byte DF ping draws Frag Needed mtu 1500" || fail "at bond mtu 1500: $r"
edit "interfaces bond0 mtu 9000" >/dev/null 2>&1 && pass "set bond0 mtu 9000 commits live (in the jumbo tier)" || fail "live raise refused"
[ "$(netdev_mtu ${T}m0)" = 9000 ] && [ "$(netdev_mtu ${T}m1)" = 9000 ] && pass "the live raise lifted BOTH member netdevs to 9000" || fail "members after the live raise: ${T}m0=$(netdev_mtu ${T}m0) ${T}m1=$(netdev_mtu ${T}m1)"
innns $T-g ip route flush cache # the Frag Needed above left a 1500 PMTU entry for the host
expect_ok "gen -> host 9000-byte DF ping after the live raise" innns $T-g ping -c3 -i0.2 -W2 -M do -s 8972 10.0.9.10
expect_ok "host -> gen 9000-byte DF ping after the live raise (RX on a member the raise lifted)" innns $T-h ping -c3 -i0.2 -W2 -M do -s 8972 10.0.0.10
# a second flow set: the hash must still send jumbo to both members after the raise
tcpdump -ln -i ${T}m0b --immediate-mode -w "$C0" "udp and dst 10.0.9.10" >/dev/null 2>&1 & Q0=$!
tcpdump -ln -i ${T}m1b --immediate-mode -w "$C1" "udp and dst 10.0.9.10" >/dev/null 2>&1 & Q1=$!
sleep 0.4
innns $T-g python3 -c "
from scapy.all import *
pl = bytes((i*131+7)&0xff for i in range(8972))
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.9.10')/UDP(sport=30000+i,dport=6600)/Raw(pl) for i in range(120)], iface='eth0', inter=0.004, verbose=0)
" 2>/dev/null
sleep 0.8; kill $Q0 $Q1 2>/dev/null; wait $Q0 $Q1 2>/dev/null
n0=$(tcpdump -vnr "$C0" 2>/dev/null | grep -c "length 9000"); n1=$(tcpdump -vnr "$C1" 2>/dev/null | grep -c "length 9000")
[ "$n0" -ge 20 ] && [ "$n1" -ge 20 ] && pass "after the live raise both members carry full-length jumbo flows (m0=$n0 m1=$n1)" || fail "jumbo after the live raise: m0=$n0 m1=$n1"

section "healthy"
export ST=$(api "$SOCK" http://x/v1/state/interfaces)
python3 - <<'PY' && pass "no oversize/drop counters on the ports or the bond" || fail "port counters"
import json, os, sys
d = json.loads(os.environ["ST"]); ifs = d.get("result", d) if isinstance(d, dict) else d
bad = 0
for i in ifs:
    if not (i["name"].startswith("e448") or i["name"] == "bond0"): continue
    print(f"  {i['name']}: mtu={i.get('mtu')} rx={i.get('rxPackets',0)} tx={i.get('txPackets',0)} rxOversize={i.get('rxOversize',0)} txOversize={i.get('txOversize',0)} txDrops={i.get('txDrops',0)}")
    if i.get("rxOversize",0) or i.get("txOversize",0) or i.get("txDrops",0): bad += 1
sys.exit(1 if bad else 0)
PY
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
