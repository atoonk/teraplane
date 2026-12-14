#!/usr/bin/env bash
# 501 - The Linux twin of an LACP bond.
#
#   this host (the twins)                                   a Linux 802.3ad bond
#     lcp-bond0      10.51.0.1                               bond0     10.51.0.10
#     lcp-bond0.100  10.51.100.1                             bond0.100 10.51.100.10
#          |
#   gen 10.51.9.2 -- e501i Teraplane bond0 +-- e501m0 ==== m0 --+
#                    lacp active, linux-cp +-- e501m1 ==== m1 --+
#
# A routing daemon on the host speaks through the twin, so the twin has to be
# the bond as its neighbors see it:
#
#   - It has the bond's MAC. It kept a random one, so a neighbor that learned
#     the router's address from the daemon's own packets sent to a MAC the
#     bond does not accept.
#   - Its carrier is the bundle, not the members' links. With no partner, or a
#     partner that has stopped answering LACP on links that are still up, the
#     twin has no carrier, and the daemon's sessions drop at once.
#   - With one member left, the bundle is still up and so is the twin.
#   - A VLAN on the bond has a twin of its own that does the same.
#   - What arrives on a member outside the bundle is not handed to the twin.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e501
SOCK="$RUNDIR/$T.sock"
TW=lcp-bond0; TWV=lcp-bond0.100
kbond_need
ip link show $TW >/dev/null 2>&1 && { echo "SKIP: this host already has a $TW"; exit $E2E_SKIP; }

flags() { ip -o link show "$1" 2>/dev/null | sed -E 's/^[^<]*<([^>]*)>.* state ([A-Z]+) .*/\1 \2/'; }
no_carrier() { flags "$1" | grep -q "NO-CARRIER"; }
has_carrier() { flags "$1" | grep -q "LOWER_UP"; }
mac_of() { cat "/sys/class/net/$1/address" 2>/dev/null; }
F() { lacp_field "$SOCK" bond0 ${T}$1 $2; }
both_bundled() {
	lacp_is "$SOCK" bond0 ${T}m0 state distributing && lacp_is "$SOCK" bond0 ${T}m1 state distributing &&
		kbond_bundled $T-s bond0 m0 && kbond_bundled $T-s bond0 m1
}
none_bundled() { [ "$(F m0 up)$(F m1 up)" = falsefalse ]; }
# from this host, through a twin
hping() { ping -c 3 -i 0.2 -W 1 -I "$1" "$2" >/dev/null 2>&1; }
# The partner's neighbor entry for an address, and what the twin's kernel has.
partner_lladdr() { ip -n $T-s neigh show "$1" dev "$2" 2>/dev/null | sed -n 's/.* lladdr \([0-9a-f:]*\) .*/\1/p'; }
# tcp <download|upload> <own address> <partner address> : 400 kB over a TCP
# connection from this host through the twin, checked byte for byte.
tcp() {
	timeout 15 python3 - "$1" "$2" "$3" <<'PY'
import socket, sys
what, src, dst = sys.argv[1:4]
want = bytes(range(256)) * 1600
s = socket.socket(); s.settimeout(8); s.bind((src, 0)); s.connect((dst, 9179))
s.sendall(what[:1].encode())
if what == "download":
    got = b""
    while len(got) < len(want):
        b = s.recv(65536)
        if not b:
            break
        got += b
    sys.exit(0 if got == want else 1)
s.sendall(want); s.shutdown(socket.SHUT_WR)
sys.exit(0 if s.recv(16) == b"ok" else 1)
PY
}

section "Topology"
nsadd $T-g; nsadd $T-s
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.51.9.2/24 dev eth0; innns $T-g ip route add default via 10.51.9.1
mlink ${T}m0 $T-s m0
mlink ${T}m1 $T-s m1
# The wire ends are Teraplane's: the host's kernel, which has the twins'
# addresses, must not answer or forward on them as well.
for i in ${T}m0 ${T}m1 ${T}i; do
	ip link set $i arp off
	sysctl -qw net.ipv4.conf.$i.forwarding=0 net.ipv4.conf.$i.rp_filter=1 net.ipv6.conf.$i.disable_ipv6=1
done
cat >"$RUNDIR/teraplane.conf" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.51.9.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0 {
        bond { member ${T}m0; member ${T}m1; lacp active; }
        address 10.51.0.1/24;
        linux-cp on;
        vlan 100 { address 10.51.100.1/24; linux-cp on; }
    }
}
routing {
    table main {
    }
}
CONF
# The partner's ends are plain interfaces for now: nobody answers LACP.
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
wait_for 6 ip link show $TWV
ip link show $TW >/dev/null 2>&1 && ip link show $TWV >/dev/null 2>&1 && pass "the two twins exist ($TW, $TWV)" ||
	{ fail "twins missing"; ip -br link | grep lcp- | sed 's/^/    /'; finish; exit 1; }
BMAC=$(lacp_field "$SOCK" bond0 - mac)
PM0=$(mac_of ${T}m0); PM1=$(mac_of ${T}m1)

section "the twin is the bond: its MAC, its addresses"
[ -n "$BMAC" ] && [ "$(mac_of $TW)" = "$BMAC" ] && pass "$TW has the bond's MAC ($BMAC)" || fail "$TW has $(mac_of $TW), the bond $BMAC"
[ "$(mac_of $TWV)" = "$BMAC" ] && pass "$TWV has it too" || fail "$TWV has $(mac_of $TWV), the bond $BMAC"
[ "$BMAC" != "$PM0" ] && [ "$BMAC" != "$PM1" ] && pass "which is neither member's own MAC" || fail "the bond's MAC is a member's"
ip -4 -o addr show dev $TW | grep -q "10\.51\.0\.1/24" && pass "$TW has the bond's address" || fail "$TW addresses: $(ip -4 -o addr show dev $TW | awk '{print $4}')"
ip -4 -o addr show dev $TWV | grep -q "10\.51\.100\.1/24" && pass "$TWV has the VLAN's address" || fail "$TWV addresses: $(ip -4 -o addr show dev $TWV | awk '{print $4}')"

section "no partner yet: the members' links are up, the twin has no carrier"
has_carrier ${T}m0 && has_carrier ${T}m1 && pass "both member links are up" || fail "member links: <$(flags ${T}m0)> <$(flags ${T}m1)>"
no_carrier $TW && pass "$TW is up with no carrier: <$(flags $TW)>" || fail "$TW has carrier with no bundle: <$(flags $TW)>"
no_carrier $TWV && pass "$TWV has none either: <$(flags $TWV)>" || fail "$TWV has carrier with no bundle: <$(flags $TWV)>"
flags $TW | grep -qE "(^|,)UP(,| )" && pass "$TW is still administratively up" || fail "$TW was set down: <$(flags $TW)>"
grep -E "interface mirrored to a Linux TAP.*iface=bond0 " "$LASTLOG" | grep -q "carrier=false" &&
	pass "the log says $TW was created without carrier" || { fail "the log does not say $TW was created without carrier"; grep -E "Linux TAP|twin" "$LASTLOG" | head -5 | sed 's/^/    /'; }
ip -4 route show dev $TW | grep -q linkdown && pass "the host's route out $TW is marked linkdown" || fail "route out $TW: $(ip -4 route show dev $TW)"

section "the partner starts LACP: the bundle forms and the twins get their carrier"
kbond $T-s bond0 10.51.0.10/24 "lacp_rate fast" m0 m1
ip -n $T-s link add link bond0 name bond0.100 type vlan id 100
ip -n $T-s addr add 10.51.100.10/24 dev bond0.100
ip -n $T-s link set bond0.100 up
innns $T-s ip route add 10.51.9.0/24 via 10.51.0.1
T0=$(date +%s%N)
expect_eventually "both members in the bundle at both ends" 15 both_bundled
expect_eventually "$TW has its carrier" 3 has_carrier $TW
info "$(( ($(date +%s%N) - T0) / 1000000 )) ms from the partner's bond being created to the twin's carrier"
expect_eventually "$TWV follows" 3 has_carrier $TWV
grep -E "twin carrier follows.*iface=bond0 " "$LASTLOG" | grep -q "carrier=true" && pass "the log says the twin's carrier came on with the bundle" ||
	{ fail "no log line for the twin's carrier coming on"; grep -E "twin carrier" "$LASTLOG" | tail -3 | sed 's/^/    /'; }
rc "$SOCK" show bonds 2>&1 | sed 's/^/    /'

section "this host talks through the twin, and the partner sees the bond's MAC"
ip neigh flush dev $TW 2>/dev/null; ip -n $T-s neigh flush dev bond0 2>/dev/null
# (untagged frames only: a filter that names no VLAN does not match a tagged frame)
capture $T-s bond0 "ip src 10.51.0.1 or arp src host 10.51.0.1" "$RUNDIR/twin.pcap"; CT=$_CAP_PID
expect_ok "ping from this host out $TW to the partner" hping $TW 10.51.0.10
expect_ping "ping from the partner to the bond's address" $T-s 10.51.0.1
[ "$(partner_lladdr 10.51.0.1 bond0)" = "$BMAC" ] && pass "the partner resolved 10.51.0.1 to the bond's MAC" || fail "the partner has 10.51.0.1 at [$(partner_lladdr 10.51.0.1 bond0)], the bond is $BMAC"
# the daemon that answered ran in a namespace with no resolver: a raw socket
innns $T-s python3 - <<'PY' &
import socket
want = bytes(range(256)) * 1600
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 9179)); s.listen(8)
while True:
    c, _ = s.accept()
    try:
        c.settimeout(8)
        if c.recv(1) == b"d":
            c.sendall(want)
        else:
            got = b""
            while True:
                b = c.recv(65536)
                if not b:
                    break
                got += b
            c.sendall(b"ok" if got == want else b"no")
    except OSError:
        pass
    c.close()
PY
_PIDS+=("$!")
wait_for 3 innns $T-s nc -z -w1 10.51.0.10 9179
expect_ok "TCP from this host through $TW: 400 kB down, byte for byte" tcp download 10.51.0.1 10.51.0.10
expect_ok "TCP from this host through $TW: 400 kB up, byte for byte" tcp upload 10.51.0.1 10.51.0.10
kill $CT 2>/dev/null; wait $CT 2>/dev/null
n=$(tcpdump -n -e -r "$RUNDIR/twin.pcap" 2>/dev/null | wc -l)
other=$(tcpdump -n -e -r "$RUNDIR/twin.pcap" not ether src "$BMAC" 2>/dev/null | wc -l)
[ "$n" -gt 20 ] && [ "$other" -eq 0 ] && pass "wire: all $n frames the router sent the partner carry the bond's MAC" || {
	fail "wire: $other of $n frames from 10.51.0.1 do not carry the bond's MAC"
	tcpdump -n -e -r "$RUNDIR/twin.pcap" not ether src "$BMAC" 2>/dev/null | head -3 | sed 's/^/    /'; }
arps=$(tcpdump -n -e -r "$RUNDIR/twin.pcap" arp 2>/dev/null | wc -l)
[ "$arps" -gt 0 ] && pass "wire: that includes its ARP ($arps frames)" || fail "wire: no ARP from the router in the capture: the check above did not cover it"

section "the VLAN on the bond, through its own twin"
ip neigh flush dev $TWV 2>/dev/null; ip -n $T-s neigh flush dev bond0.100 2>/dev/null
capture $T-s bond0 "vlan 100 and (ip src 10.51.100.1 or arp src host 10.51.100.1)" "$RUNDIR/twinv.pcap"; CT=$_CAP_PID
expect_ok "ping from this host out $TWV to the partner's VLAN 100" hping $TWV 10.51.100.10
expect_ping "ping from the partner's VLAN 100 to the router" $T-s 10.51.100.1
[ "$(partner_lladdr 10.51.100.1 bond0.100)" = "$BMAC" ] && pass "the partner resolved 10.51.100.1 to the bond's MAC" || fail "the partner has 10.51.100.1 at [$(partner_lladdr 10.51.100.1 bond0.100)]"
expect_ok "TCP through $TWV: 400 kB down" tcp download 10.51.100.1 10.51.100.10
expect_ok "TCP through $TWV: 400 kB up" tcp upload 10.51.100.1 10.51.100.10
kill $CT 2>/dev/null; wait $CT 2>/dev/null
n=$(tcpdump -n -e -r "$RUNDIR/twinv.pcap" 2>/dev/null | wc -l)
other=$(tcpdump -n -e -r "$RUNDIR/twinv.pcap" not ether src "$BMAC" 2>/dev/null | wc -l)
[ "$n" -gt 20 ] && [ "$other" -eq 0 ] && pass "wire: all $n tagged frames carry the bond's MAC" || fail "wire: $other of $n tagged frames do not carry the bond's MAC"

section "routed traffic does not go near the twin"
RX0=$(cat /sys/class/net/$TW/statistics/rx_packets)
expect_ping "gen -> partner, forwarded" $T-g 10.51.0.10
spread $T-g 10.51.9.2 10.51.0.10 $T-s m0 m1
[ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] && [ "$SPREAD_SUM" -eq 192 ] && pass "192 forwarded packets, spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "m0=${SPREAD[0]} m1=${SPREAD[1]}"
RX1=$(cat /sys/class/net/$TW/statistics/rx_packets)
[ $((RX1 - RX0)) -lt 20 ] && pass "the twin was handed none of them (+$((RX1 - RX0)) packets on $TW)" || fail "$TW received $((RX1 - RX0)) packets while 195 were forwarded"

section "one member's link goes down: the bundle, and the twin, stay up"
innns $T-s ip link set m1 down
expect_eventually "${T}m1 is out of the load-balance set" 3 lacp_is "$SOCK" bond0 ${T}m1 up false
has_carrier $TW && has_carrier $TWV && pass "both twins keep their carrier" || fail "twins: <$(flags $TW)> <$(flags $TWV)>"
expect_ok "ping from this host out $TW still passes" hping $TW 10.51.0.10
expect_ok "TCP through $TW on the one link" tcp download 10.51.0.1 10.51.0.10
innns $T-s ip link set m1 up
expect_eventually "the link is back: both members in the bundle" 15 both_bundled

section "the partner stops answering LACP on links that stay up: the twins lose their carrier"
D0=$(lacp_drops "$SOCK")
for m in m0 m1; do
	innns $T-s tc qdisc add dev $m clsact
	innns $T-s tc filter add dev $m ingress protocol 0x8809 matchall action drop
	innns $T-s tc filter add dev $m egress protocol 0x8809 matchall action drop
done
T0=$(date +%s%N)
expect_eventually "$TW loses its carrier" 8 no_carrier $TW
info "$(( ($(date +%s%N) - T0) / 1000000 )) ms after the partner's last LACPDU (the timeout is 3 s)"
expect_eventually "$TWV loses its carrier" 2 no_carrier $TWV
has_carrier ${T}m0 && has_carrier ${T}m1 && pass "both member links are still up: <$(flags ${T}m0)>" || fail "member links: <$(flags ${T}m0)> <$(flags ${T}m1)>"
none_bundled && pass "neither member is in the load-balance set" || fail "m0 up=$(F m0 up), m1 up=$(F m1 up)"
grep -E "twin carrier follows.*iface=bond0 " "$LASTLOG" | tail -1 | grep -q "carrier=false" && pass "the log says the twin's carrier went with the bundle" ||
	{ fail "no log line for the twin's carrier going off"; grep -E "twin carrier" "$LASTLOG" | tail -3 | sed 's/^/    /'; }
ip -4 route show dev $TW | grep -q linkdown && pass "the host's route out $TW is linkdown again" || fail "route out $TW: $(ip -4 route show dev $TW)"
expect_fail "this host can no longer send out $TW" hping $TW 10.51.0.10
# The partner has given up on LACP as well and falls back to sending on one
# link. Teraplane does not: what arrives is counted, not handed to the twin.
RX0=$(cat /sys/class/net/$TW/statistics/rx_packets)
ip -n $T-s neigh replace 10.51.0.1 lladdr "$BMAC" dev bond0
innns $T-s ping -c 5 -i 0.2 -W 1 10.51.0.1 >/dev/null 2>&1 && fail "the partner's ping was answered with no bundle" || pass "the partner's ping to the bond's address is not answered"
D1=$(lacp_drops "$SOCK")
[ "$D1" -gt "$D0" ] && pass "what it sent was refused on arrival and counted (lacp-not-collecting $D0 -> $D1)" || fail "lacp-not-collecting did not rise ($D0 -> $D1): did the partner send anything?"
RX1=$(cat /sys/class/net/$TW/statistics/rx_packets)
[ "$RX1" -eq "$RX0" ] && pass "none of it reached the twin" || fail "$TW received $((RX1 - RX0)) packets from a member outside the bundle"
ip -n $T-s neigh del 10.51.0.1 dev bond0 2>/dev/null

section "the partner answers again: the bundle and the carrier come back"
for m in m0 m1; do innns $T-s tc qdisc del dev $m clsact; done
T0=$(date +%s%N)
expect_eventually "both members in the bundle at both ends" 20 both_bundled
expect_eventually "$TW has its carrier" 3 has_carrier $TW
info "$(( ($(date +%s%N) - T0) / 1000000 )) ms from the partner hearing LACP again to the twin's carrier"
expect_eventually "$TWV has its carrier" 3 has_carrier $TWV
expect_eventually "ping from this host out $TW passes again" 5 hping $TW 10.51.0.10
expect_ok "ping from this host out $TWV" hping $TWV 10.51.100.10
expect_ping "ping from the partner to the bond's address" $T-s 10.51.0.1
expect_ok "TCP through $TW" tcp upload 10.51.0.1 10.51.0.10
[ "$(mac_of $TW)" = "$BMAC" ] && [ "$(mac_of $TWV)" = "$BMAC" ] && pass "the twins still have the bond's MAC" || fail "twin MACs: $(mac_of $TW) $(mac_of $TWV)"

section "counters"
[ "$(F m0 rxBad)$(F m1 rxBad)" = 00 ] && pass "no bad frames on either member" || fail "rxBad $(F m0 rxBad) $(F m1 rxBad)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi
finish
