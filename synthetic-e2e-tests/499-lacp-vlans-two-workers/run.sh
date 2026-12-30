#!/usr/bin/env bash
# 499 - An LACP bond that carries VLANs, on two workers, across a restart.
#
# The other LACP labs run one worker on driver afpacket over an untagged bond.
# Here every interface is AF_XDP with two queues, so two workers each hold
# their own copy of what LACP decided, and the bond has two VLANs beside its
# untagged address. The partner is the kernel's 802.3ad bond with a VLAN
# device for each.
#
#   gen 10.49.0.10 -- e499i Teraplane +-- e499m0 ==== m0 --+ kernel bond0   10.49.9.10
#   (2 queues)        bond0 10.49.9.1 +-- e499m1 ==== m1 --+ bond0.100      10.49.100.10
#                     vlan 100, 200     (2 queues each)      bond0.200      10.49.200.10
#
# What it holds Teraplane to:
#   - the bundle forms with both workers running, and tagged and untagged
#     traffic passes both ways, the tag on the wire and the bond's MAC as its
#     source;
#   - flows are spread over both members whichever worker forwards them, on
#     the bond and on each VLAN;
#   - when the partner stops speaking LACP on one member whose link stays up,
#     neither worker sends on it and neither worker accepts what arrives on
#     it, tagged or not;
#   - a VLAN added by commit works without the bundle being renegotiated;
#   - after a restart the bond has the same MAC, the partner sees the same
#     system, and all of it works again.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e499
Q=2
SOCK="$RUNDIR/$T.sock"
kbond_need

# mqlink <rootif> <ns> <hostif> : a link with Q queues at each end, so the
# sender's flow hash picks the queue, and with it the worker, at the far end.
# The interfaces are native-mode AF_XDP for that reason: in generic mode a
# veth delivers transmit queue k on receive queue k-1 (and queue 0 on 0), so
# with two queues every frame lands on worker 0 (measured; with four, worker 3
# never receives).
# The partner's end puts 802.1Q tags in the frame (a veth otherwise carries
# them beside it, where an AF_XDP socket cannot see them: lab 432).
mqlink() {
	ip link del "$1" 2>/dev/null
	ip link add "$1" numrxqueues $Q numtxqueues $Q type veth peer name "$3" netns "$2" numrxqueues $Q numtxqueues $Q
	ip link set "$1" up
	ethtool -K "$1" tx off rx off >/dev/null 2>&1
	sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1"
	ip -n "$2" link set "$3" up
	ip netns exec "$2" ethtool -K "$3" tx off rx off txvlan off >/dev/null 2>&1
	_LINK+=("$1")
}
F() { lacp_field "$SOCK" bond0 ${T}$1 $2; }
both_bundled() {
	lacp_is "$SOCK" bond0 ${T}m0 state distributing && lacp_is "$SOCK" bond0 ${T}m1 state distributing &&
		kbond_bundled $T-s bond0 m0 && kbond_bundled $T-s bond0 m1
}
# What each worker has received so far: "<worker 0> <worker 1>".
wrx() {
	rc "$SOCK" -json show workers 2>/dev/null | python3 -c "
import json, sys
print(' '.join(str(w.get('rxPackets', 0)) for w in sorted(json.load(sys.stdin), key=lambda w: w['id'])))"
}
# both_workers <what> <wrx before> <wrx after> : each worker took a real share.
both_workers() {
	local b0 b1 a0 a1; read -r b0 b1 <<<"$2"; read -r a0 a1 <<<"$3"
	[ $((a0 - b0)) -ge 20 ] && [ $((a1 - b1)) -ge 20 ] && pass "$1: both workers handled it ($((a0 - b0)) and $((a1 - b1)) packets)" ||
		fail "$1: worker 0 +$((a0 - b0)), worker 1 +$((a1 - b1)) packets, want a share on each"
}
# raw <member> <src ip> <vid|0> <first source port> : 64 UDP flows, 3 packets
# each, to gen, put straight on one of the partner's member links. The bond
# above it has no say: this is what a partner sends on a link it should not use.
# The flows differ in length as well as source port: for a tagged frame from a
# packet socket the kernel's queue hash does not reach the ports (it reads the
# IP header as a second tag), so with one length they would all take one queue
# and reach one worker.
raw() {
	innns $T-s python3 - "$1" "$KMAC" "$BMAC" "$2" 10.49.0.10 "$3" "$4" <<'PY'
import socket, struct, sys
iface, smac, dmac, src, dst, vid, base = sys.argv[1:8]
vid, base = int(vid), int(base)
mac = lambda m: bytes.fromhex(m.replace(":", ""))
def csum(b):
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
eth = mac(dmac) + mac(smac) + (struct.pack("!HH", 0x8100, vid) if vid else b"") + b"\x08\x00"
for sport in range(base, base + 64):
    n = 32 + (sport - base) % 16
    udp = struct.pack("!HHHH", sport, 9000, 8 + n, 0) + b"x" * n
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), sport, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    for _ in range(3):
        s.send(eth + ip + udp)
PY
}
# raw_to_gen <member> <src ip> <vid|0> <port> : send raw, print how many of the
# 192 reached gen. The capture is one that counts a burst (capture_burst in
# lib/common.sh): it waits for all 192, or until nothing more comes.
# gen_totals : that capture's own totals, for a count that is wrong.
raw_to_gen() {
	rm -f "$RUNDIR/gen.pcap"
	capture_burst $T-g eth0 "udp and dst port 9000 and src host $2" "$RUNDIR/gen.pcap" >/dev/null; local c=$_CAP_PID
	raw "$@"
	capture_settle 192 "$RUNDIR/gen.pcap"
	capture_end "$c"
	capture_count "$RUNDIR/gen.pcap"
}
gen_totals() { echo "the capture at gen: $(capture_totals "$RUNDIR/gen.pcap")"; }
conf() { # <file> [extra vlan lines]
	cat >"$1" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afxdp; queues $Q; address 10.49.0.1/24; }
    ${T}m0 { driver afxdp; queues $Q; }
    ${T}m1 { driver afxdp; queues $Q; }
    bond0  {
        bond { member ${T}m0; member ${T}m1; lacp active; }
        address 10.49.9.1/24;
        vlan 100 { address 10.49.100.1/24; }
        vlan 200 { address 10.49.200.1/24; }
        ${2:-}
    }
}
routing {
    table main {
    }
}
CONF
}
# kvlan <vid> <cidr> <gateway> : a VLAN on the partner's bond whose address
# answers through that VLAN, not through the untagged default route.
kvlan() {
	ip -n $T-s link add link bond0 name bond0.$1 type vlan id $1
	ip -n $T-s link set bond0.$1 up
	ip -n $T-s addr add $2 dev bond0.$1
	ip -n $T-s rule add from ${2%/*} lookup $1
	ip -n $T-s route add default via $3 table $1
}

section "Topology (three two-queue AF_XDP interfaces; the bond carries VLAN 100 and 200)"
nsadd $T-g; nsadd $T-s
mqlink ${T}i $T-g eth0
innns $T-g ip addr add 10.49.0.10/24 dev eth0; innns $T-g ip route add default via 10.49.0.1
mqlink ${T}m0 $T-s m0
mqlink ${T}m1 $T-s m1
kbond $T-s bond0 10.49.9.10/24 "lacp_rate fast" m0 m1
innns $T-s ethtool -K bond0 txvlan off >/dev/null 2>&1
innns $T-s ip route add default via 10.49.9.1
kvlan 100 10.49.100.10/24 10.49.100.1
kvlan 200 10.49.200.10/24 10.49.200.1
KMAC=$(innns $T-s cat /sys/class/net/bond0/address)
conf "$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
BMAC=$(lacp_field "$SOCK" bond0 - mac)
info "Teraplane bond0 $BMAC, kernel bond0 $KMAC"
ok=$(rc "$SOCK" -json show workers 2>/dev/null | python3 -c "
import json, sys
ws = json.load(sys.stdin)
want = lambda w: sorted('%s:q%d' % (i, w['id']) for i in ('${T}i', '${T}m0', '${T}m1'))
print('yes' if len(ws) == $Q and all(sorted(w.get('queues', [])) == want(w) for w in ws) else 'no')" 2>/dev/null)
[ "$ok" = yes ] && pass "$Q workers, each with its own queue of the three interfaces" ||
	{ fail "worker placement"; rc "$SOCK" show workers 2>&1 | sed 's/^/    /'; }

section "the bundle forms"
expect_eventually "both members in the bundle at both ends" 20 both_bundled
info "$WAIT_ELAPSED_MS ms"
rc "$SOCK" show bonds 2>/dev/null | sed 's/^/    /'

section "untagged and tagged traffic, both ways"
expect_ping "gen -> the partner's bond address" $T-g 10.49.9.10
expect_ping "gen -> the partner on VLAN 100" $T-g 10.49.100.10
expect_ping "gen -> the partner on VLAN 200" $T-g 10.49.200.10
expect_ok "the partner -> the router's VLAN 100 address" innns $T-s ping -c 3 -i 0.2 -W 1 -I bond0.100 10.49.100.1
expect_ok "the partner's VLAN 200 address -> gen" innns $T-s ping -c 3 -i 0.2 -W 1 -I 10.49.200.10 10.49.0.10
for v in 100 200; do
	got=$(ip -n $T-s neigh show 10.49.$v.1 dev bond0.$v 2>/dev/null | sed -n 's/.* lladdr \([0-9a-f:]*\) .*/\1/p')
	[ "$got" = "$BMAC" ] && pass "the partner has the router's VLAN $v address at the bond's MAC" || fail "VLAN $v: the partner has 10.49.$v.1 at [$got], the bond is $BMAC"
done

section "the wire: VLAN traffic carries its tag and the bond's MAC, on both members"
for m in m0 m1; do capture $T-s $m "vlan and ip" "$RUNDIR/tag.$m.pcap"; eval "C_$m=$_CAP_PID"; done
W0=$(wrx)
SPREAD_VLAN=100 spread $T-g 10.49.0.10 10.49.100.10 $T-s m0 m1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] &&
	pass "VLAN 100: 192 packets, tagged 100, spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "VLAN 100 spread: ${SPREAD[*]}, want 192 in all and some on each"
SPREAD_VLAN=200 spread $T-g 10.49.0.10 10.49.200.10 $T-s m0 m1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] &&
	pass "VLAN 200: 192 packets, tagged 200, spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "VLAN 200 spread: ${SPREAD[*]}, want 192 in all and some on each"
both_workers "gen -> the two VLANs" "$W0" "$(wrx)"
W0=$(wrx)
spread $T-g 10.49.0.10 10.49.9.10 $T-s m0 m1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] &&
	pass "untagged: 192 packets spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "untagged spread: ${SPREAD[*]}"
both_workers "gen -> the bond's own subnet" "$W0" "$(wrx)"
kill $C_m0 $C_m1 2>/dev/null; wait $C_m0 $C_m1 2>/dev/null
for m in m0 m1; do
	n=$(tcpdump -e -n -r "$RUNDIR/tag.$m.pcap" "ether src $BMAC" 2>/dev/null | wc -l)
	other=$(tcpdump -e -n -r "$RUNDIR/tag.$m.pcap" "not ether src $BMAC and not ether src $KMAC" 2>/dev/null | wc -l)
	wrong=$(tcpdump -e -n -r "$RUNDIR/tag.$m.pcap" "ether src $BMAC" 2>/dev/null | grep -vcE "vlan (100|200),")
	[ "$n" -gt 20 ] && [ "$other" -eq 0 ] && [ "$wrong" -eq 0 ] && pass "$m: $n tagged frames from the router, all from the bond's MAC, all VLAN 100 or 200" ||
		fail "$m: $n tagged frames from $BMAC, $other from a MAC that is neither end's, $wrong with another tag"
done

section "the partner's own traffic arrives on both workers"
# The kernel hashes these over its two members; each member has two queues.
W0=$(wrx)
rm -f "$RUNDIR/gen.pcap"
capture_burst $T-g eth0 "udp and dst port 9000" "$RUNDIR/gen.pcap"; G=$_CAP_PID
udp_flows $T-s 10.49.100.10 10.49.0.10 22000
udp_flows $T-s 10.49.9.10 10.49.0.10 23000
capture_settle 384 "$RUNDIR/gen.pcap"
capture_end $G
n=$(capture_count "$RUNDIR/gen.pcap")
[ "$n" -eq 384 ] && pass "all 384 packets from the partner (192 on VLAN 100, 192 untagged) reached gen" || fail "$n of 384 packets from the partner reached gen ($(gen_totals))"
both_workers "the partner -> gen" "$W0" "$(wrx)"

section "frames put straight on one member, while it is in the bundle (the control for below)"
W0=$(wrx)
n=$(raw_to_gen m1 10.49.9.10 0 24000)
[ "$n" -eq 192 ] && pass "192 of 192 untagged frames sent on m1 reached gen" || fail "$n of 192 untagged frames sent on m1 reached gen ($(gen_totals))"
both_workers "untagged frames arriving on e499m1" "$W0" "$(wrx)"
W0=$(wrx)
n=$(raw_to_gen m1 10.49.100.10 100 25000)
[ "$n" -eq 192 ] && pass "192 of 192 frames tagged 100 sent on m1 reached gen" || fail "$n of 192 tagged frames sent on m1 reached gen ($(gen_totals))"
both_workers "tagged frames arriving on e499m1" "$W0" "$(wrx)"

section "the partner stops speaking LACP on m1, whose link stays up"
innns $T-s tc qdisc add dev m1 clsact
innns $T-s tc filter add dev m1 ingress protocol 0x8809 matchall action drop
innns $T-s tc filter add dev m1 egress protocol 0x8809 matchall action drop
expect_eventually "${T}m1 leaves the load-balance set" 10 lacp_is "$SOCK" bond0 ${T}m1 up false
info "$WAIT_ELAPSED_MS ms after the partner's last LACPDU (the timeout is 3 s)"
[ "$(cat /sys/class/net/${T}m1/operstate)" = up ] && pass "${T}m1's link is still up" || fail "${T}m1 operstate $(cat /sys/class/net/${T}m1/operstate)"
[ "$(F m0 state)" = distributing ] && pass "${T}m0 is still distributing" || fail "${T}m0 is $(F m0 state)"
rc "$SOCK" show bonds 2>/dev/null | sed -n '/STATE/,$p' | sed 's/^/    /'
# Sending: every flow on m0, from both workers.
W0=$(wrx)
spread $T-g 10.49.0.10 10.49.9.10 $T-s m0 m1
[ "${SPREAD[0]}" -eq 192 ] && [ "${SPREAD[1]}" -eq 0 ] && pass "untagged: all 192 packets on m0, none on m1" || fail "untagged with m1 out: ${SPREAD[*]}, want 192 0"
SPREAD_VLAN=100 spread $T-g 10.49.0.10 10.49.100.10 $T-s m0 m1
[ "${SPREAD[0]}" -eq 192 ] && [ "${SPREAD[1]}" -eq 0 ] && pass "VLAN 100: all 192 packets on m0, none on m1" || fail "VLAN 100 with m1 out: ${SPREAD[*]}, want 192 0"
both_workers "gen -> the partner, one member out" "$W0" "$(wrx)"
# Receiving: what still arrives on m1 is refused, by both workers.
W0=$(wrx); D0=$(lacp_drops "$SOCK")
n=$(raw_to_gen m1 10.49.9.10 0 26000)
[ "$n" -eq 0 ] && pass "none of 192 untagged frames sent on m1 reached gen" || fail "$n of 192 untagged frames sent on m1 reached gen: a worker still accepts them"
both_workers "untagged frames arriving on e499m1, refused" "$W0" "$(wrx)"
W0=$(wrx)
n=$(raw_to_gen m1 10.49.100.10 100 27000)
[ "$n" -eq 0 ] && pass "none of 192 frames tagged 100 sent on m1 reached gen" || fail "$n of 192 tagged frames sent on m1 reached gen: a worker still accepts them"
both_workers "tagged frames arriving on e499m1, refused" "$W0" "$(wrx)"
D1=$(lacp_drops "$SOCK")
[ $((D1 - D0)) -ge 384 ] && [ $((D1 - D0)) -le 400 ] && pass "they were counted: lacp-not-collecting +$((D1 - D0)) for 384 frames" || fail "lacp-not-collecting +$((D1 - D0)), want 384"
# The same frames on the member that is in the bundle still pass.
n=$(raw_to_gen m0 10.49.100.10 100 28000)
[ "$n" -eq 192 ] && pass "192 of 192 tagged frames sent on m0 reached gen" || fail "$n of 192 tagged frames sent on m0 reached gen ($(gen_totals))"

section "the partner speaks again: m1 is back on both workers"
innns $T-s tc qdisc del dev m1 clsact
expect_eventually "both members in the bundle at both ends" 20 both_bundled
info "$WAIT_ELAPSED_MS ms"
expect_ping "gen -> the partner on VLAN 100" $T-g 10.49.100.10
W0=$(wrx)
SPREAD_VLAN=200 spread $T-g 10.49.0.10 10.49.200.10 $T-s m0 m1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] &&
	pass "VLAN 200: spread over both members again (${SPREAD[0]} + ${SPREAD[1]})" || fail "VLAN 200 spread after recovery: ${SPREAD[*]}"
n=$(raw_to_gen m1 10.49.100.10 100 29000)
[ "$n" -eq 192 ] && pass "192 of 192 tagged frames sent on m1 reach gen again" || fail "$n of 192 tagged frames sent on m1 reached gen after recovery ($(gen_totals))"
both_workers "after recovery" "$W0" "$(wrx)"

section "a VLAN added by commit"
EXP0="$(F m0 expiries) $(F m1 expiries)"; PDU0=$(F m0 rxPdus)
AGG0="$(kbond_member $T-s bond0 m0 aggregator) $(kbond_member $T-s bond0 m1 aggregator)"
innns $T-g ping -q -c 60 -i 0.05 -W 1 10.49.100.10 >"$RUNDIR/ping.commit" 2>&1 & PING=$!
sleep 0.5
conf "$RUNDIR/vlan300.conf" "vlan 300 { address 10.49.30.1/24; }"
rc "$SOCK" config load "$RUNDIR/vlan300.conf" >/dev/null 2>&1
expect_ok "commit: vlan 300 on bond0" rc "$SOCK" commit
kvlan 300 10.49.30.10/24 10.49.30.1
wait $PING
grep -q ' 0% packet loss' "$RUNDIR/ping.commit" && pass "no ping on VLAN 100 lost across the commit (60 sent, one every 50 ms)" ||
	info "pings on VLAN 100 across the commit: $(grep 'packet loss' "$RUNDIR/ping.commit")"
expect_eventually "both members in the bundle" 20 both_bundled
expect_eventually "gen -> the partner on the new VLAN 300" 10 innns $T-g ping -c 1 -W 1 10.49.30.10
[ "$(F m0 expiries) $(F m1 expiries)" = "$EXP0" ] && pass "the partner was never timed out (expiries still $EXP0)" || fail "expiries: $EXP0, then $(F m0 expiries) $(F m1 expiries)"
[ "$(kbond_member $T-s bond0 m0 aggregator) $(kbond_member $T-s bond0 m1 aggregator)" = "$AGG0" ] && pass "the kernel kept both members in the same aggregator" || fail "the kernel's aggregators changed"
[ "$(F m0 rxPdus)" -ge "$PDU0" ] && pass "LACP kept its state across the commit (the LACPDU count went on from $PDU0)" || fail "the LACPDU count restarted: $PDU0, then $(F m0 rxPdus): the bond was rebuilt"
SPREAD_VLAN=300 spread $T-g 10.49.0.10 10.49.30.10 $T-s m0 m1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] &&
	pass "VLAN 300: 192 packets, tagged 300, spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "VLAN 300 spread: ${SPREAD[*]}"

section "the router restarts"
PID=$LASTPID
kill -TERM "$PID" 2>/dev/null
wait_for 10 bash -c "! kill -0 $PID 2>/dev/null" || fail "teraplane did not exit"
start_teraplane "$RUNDIR/vlan300.conf" "$SOCK" || { fail "teraplane restart"; finish; exit 1; }
BMAC2=$(lacp_field "$SOCK" bond0 - mac)
[ "$BMAC2" = "$BMAC" ] && pass "the bond has the same MAC after the restart ($BMAC)" || fail "the bond's MAC changed across the restart: $BMAC, then $BMAC2"
expect_eventually "both members in the bundle at both ends" 20 both_bundled
info "$WAIT_ELAPSED_MS ms after the restart"
for m in m0 m1; do
	got=$(kbond_member $T-s bond0 $m partner-system)
	[ "$got" = "$BMAC" ] && pass "the kernel's partner on $m is the same system" || fail "the kernel's partner on $m is [$got], want $BMAC"
done
for a in 10.49.9.10 10.49.100.10 10.49.200.10 10.49.30.10; do
	expect_eventually "gen -> $a" 10 innns $T-g ping -c 1 -W 1 $a
done
W0=$(wrx)
SPREAD_VLAN=100 spread $T-g 10.49.0.10 10.49.100.10 $T-s m0 m1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] &&
	pass "VLAN 100: spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "VLAN 100 spread after the restart: ${SPREAD[*]}"
n=$(raw_to_gen m1 10.49.30.10 300 30000)
[ "$n" -eq 192 ] && pass "192 of 192 frames tagged 300 sent on m1 reached gen" || fail "$n of 192 frames tagged 300 sent on m1 reached gen ($(gen_totals))"
both_workers "after the restart" "$W0" "$(wrx)"

section "counters"
[ "$(F m0 rxBad)$(F m1 rxBad)" = 00 ] && pass "no bad frames on either member" || fail "rxBad: $(F m0 rxBad) $(F m1 rxBad)"
p=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1 == "panics" { print $2 }')
[ "${p:-0}" = 0 ] && pass "panics counter is zero" || fail "panics: $p"
finish
