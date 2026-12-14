#!/usr/bin/env bash
# 494 - LACP (IEEE 802.1AX) against the Linux bonding driver.
#
# bond0 runs `lacp active` over two member links, each a cable straight to a
# member of a kernel 802.3ad bond. The lab reads the negotiation off the wire
# and from both ends' own account of it, then sends traffic over the bundle.
#
#   gen 10.0.0.10 -- e494i Teraplane +-- e494m0 ==== m0 --+ kernel bond0 (802.3ad)
#                     bond0 10.0.9.1 +-- e494m1 ==== m1 --+ 10.0.9.10
#
# What it holds Teraplane to:
#   - every LACPDU is well formed and comes from the member's own MAC, with
#     the bond's MAC as the system ID, one key for both members and a
#     different port number on each;
#   - it never claims to be in sync before it has heard the partner, and
#     never distributes without collecting;
#   - both ends agree: Teraplane shows the kernel as partner, the kernel
#     shows Teraplane, on both members;
#   - at the fast rate each end sends about one LACPDU a second;
#   - traffic passes both ways and is spread over both members by each end;
#   - `traffic capture` on a member shows the LACPDUs in both directions.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e494
SOCK="$RUNDIR/$T.sock"
kbond_need

section "Topology (two member links, each straight to a kernel 802.3ad bond)"
nsadd $T-g; nsadd $T-s
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
mlink ${T}m0 $T-s m0
mlink ${T}m1 $T-s m1
# The wire, from the partner's side of each link, from before either end speaks.
capture $T-s m0 "ether proto 0x8809" "$RUNDIR/m0.pcap"; CAP0=$_CAP_PID
capture $T-s m1 "ether proto 0x8809" "$RUNDIR/m1.pcap"; CAP1=$_CAP_PID
kbond $T-s bond0 10.0.9.10/24 "lacp_rate fast" m0 m1
innns $T-s ip route add default via 10.0.9.1
KMAC=$(innns $T-s cat /sys/class/net/bond0/address)
cat >"$RUNDIR/teraplane.conf" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; lacp active; } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
BMAC=$(lacp_field "$SOCK" bond0 - mac)
info "Teraplane bond0 $BMAC, kernel bond0 $KMAC"

section "the bundle forms"
for m in m0 m1; do
	expect_eventually "Teraplane has ${T}$m distributing" 15 lacp_is "$SOCK" bond0 ${T}$m state distributing
	expect_eventually "the kernel has $m collecting and distributing, and sees the same of Teraplane" 15 kbond_bundled $T-s bond0 $m
done
rc "$SOCK" show bonds 2>/dev/null | sed 's/^/    /'

section "both ends name each other"
for m in m0 m1; do
	got=$(lacp_field "$SOCK" bond0 ${T}$m partner.system)
	[ "$got" = "$KMAC" ] && pass "Teraplane's partner on ${T}$m is the kernel bond ($KMAC)" || fail "Teraplane's partner on ${T}$m is [$got], want $KMAC"
	got=$(kbond_member $T-s bond0 $m partner-system)
	[ "$got" = "$BMAC" ] && pass "the kernel's partner on $m is Teraplane's bond0 ($BMAC)" || fail "the kernel's partner on $m is [$got], want $BMAC"
	[ "$(lacp_field "$SOCK" bond0 ${T}$m flags)" = "AFGSCD--" ] && pass "${T}$m: Teraplane's own state is AFGSCD--" || fail "${T}$m: own flags [$(lacp_field "$SOCK" bond0 ${T}$m flags)]"
	[ "$(lacp_field "$SOCK" bond0 ${T}$m partner.flags)" = "AFGSCD--" ] && pass "${T}$m: the partner's state is AFGSCD--" || fail "${T}$m: partner flags [$(lacp_field "$SOCK" bond0 ${T}$m partner.flags)]"
	[ "$(lacp_field "$SOCK" bond0 ${T}$m up)" = true ] && pass "${T}$m is in the load-balance set" || fail "${T}$m is not in the load-balance set"
done
a0=$(kbond_member $T-s bond0 m0 aggregator); a1=$(kbond_member $T-s bond0 m1 aggregator)
[ -n "$a0" ] && [ "$a0" = "$a1" ] && pass "the kernel put both members in one aggregator ($a0)" || fail "kernel aggregators differ: m0=$a0 m1=$a1"
[ "$(lacp_field "$SOCK" bond0 - lacp.mode)" = active ] && [ "$(lacp_field "$SOCK" bond0 - lacp.rate)" = fast ] &&
	pass "show bonds: lacp active, rate fast (the default)" || fail "show bonds mode/rate wrong"

section "traffic over the bundle, both ways"
expect_ping "gen -> the host behind the kernel bond" $T-g 10.0.9.10
expect_ping "the host -> gen" $T-s 10.0.0.10

section "each end spreads flows over both members"
# Teraplane's choice: 64 UDP flows from gen, counted where they arrive.
capture $T-s m0 "udp and dst host 10.0.9.10" "$RUNDIR/d0.pcap"; D0=$_CAP_PID
capture $T-s m1 "udp and dst host 10.0.9.10" "$RUNDIR/d1.pcap"; D1=$_CAP_PID
innns $T-g python3 - <<'PY'
import socket
for sport in range(20000, 20064):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.0.0.10", sport))
    for _ in range(3):
        s.sendto(b"x" * 32, ("10.0.9.10", 9000))
    s.close()
PY
sleep 0.5
kill $D0 $D1 2>/dev/null; wait $D0 $D1 2>/dev/null
n0=$(tcpdump -n -r "$RUNDIR/d0.pcap" 2>/dev/null | wc -l); n1=$(tcpdump -n -r "$RUNDIR/d1.pcap" 2>/dev/null | wc -l)
info "Teraplane -> kernel: $n0 packets on m0, $n1 on m1"
[ "$n0" -gt 0 ] && [ "$n1" -gt 0 ] && [ $((n0 + n1)) -eq 192 ] && pass "Teraplane sent all 192 packets, some on each member ($n0 + $n1)" || fail "Teraplane's spread: m0=$n0 m1=$n1, want 192 in all and some on each"
# A flow stays on one member.
split=$(for f in d0 d1; do tcpdump -n -r "$RUNDIR/$f.pcap" 2>/dev/null | awk -v f=$f '{ split($3, a, "."); print a[5], f }'; done | sort -u | awk '{ c[$1]++ } END { for (p in c) if (c[p] > 1) n++; print n + 0 }')
[ "$split" -eq 0 ] && pass "no flow was split across members" || fail "$split flows were sent on both members"
# The kernel's choice: 64 flows the other way, counted by Teraplane per member.
rxof() { rc "$SOCK" -json show bonds | python3 -c "import json,sys; print([m['rxPkts'] for b in json.load(sys.stdin) for m in b['members'] if m['name']=='$1'][0])"; }
r0=$(rxof ${T}m0); r1=$(rxof ${T}m1)
capture $T-g eth0 "udp and dst host 10.0.0.10" "$RUNDIR/g.pcap"; G=$_CAP_PID
innns $T-s python3 - <<'PY'
import socket
for sport in range(21000, 21064):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.0.9.10", sport))
    for _ in range(3):
        s.sendto(b"x" * 32, ("10.0.0.10", 9000))
    s.close()
PY
sleep 0.5
kill $G 2>/dev/null; wait $G 2>/dev/null
d0=$(($(rxof ${T}m0) - r0)); d1=$(($(rxof ${T}m1) - r1))
ng=$(tcpdump -n -r "$RUNDIR/g.pcap" 2>/dev/null | wc -l)
info "kernel -> Teraplane: $d0 frames in on ${T}m0, $d1 on ${T}m1; $ng delivered to gen"
[ "$d0" -ge 20 ] && [ "$d1" -ge 20 ] && pass "Teraplane received on both members ($d0, $d1)" || fail "receive spread: ${T}m0=$d0 ${T}m1=$d1"
[ "$ng" -eq 192 ] && pass "all 192 packets the kernel sent reached gen" || fail "$ng of 192 reached gen"

section "the wire: what Teraplane sent"
sleep 4   # steady state, to count the periodic rate below
kill $CAP0 $CAP1 2>/dev/null; wait $CAP0 $CAP1 2>/dev/null
for i in 0 1; do
	m=m$i
	PM=$(cat /sys/class/net/${T}$m/address)
	all=$(python3 "$LACPDUMP" "$RUNDIR/$m.pcap")
	mine=$(python3 "$LACPDUMP" "$RUNDIR/$m.pcap" "$PM")
	echo "$all" | head -8 | sed 's/^/    /'
	nm=$(grep -c . <<<"$mine")
	[ "$nm" -ge 3 ] && pass "$m: $nm LACPDUs from ${T}$m's own MAC $PM" || fail "$m: $nm LACPDUs from $PM"
	bad=$(grep -c "MALFORMED\|OTHER" <<<"$all")
	[ "$bad" -eq 0 ] && pass "$m: every slow-protocol frame on the link is a well-formed LACPDU" || fail "$m: $bad malformed frames"
	notmine=$(grep -vc " len=124 v1 actor=32768,$BMAC," <<<"$mine")
	[ "$notmine" -eq 0 ] && pass "$m: all are 124 bytes, version 1, system priority 32768, system ID $BMAC" || fail "$m: $notmine LACPDUs with another length, version or system ID"
	# actor=<sysprio>,<system>,<key>,<portprio>,<port>,<flags>
	keys=$(sed -E 's/.* actor=[^,]*,[^,]*,([^,]*),.*/\1/' <<<"$mine" | sort -u | tr '\n' ' ')
	ports=$(sed -E 's/.* actor=[^,]*,[^,]*,[^,]*,([^,]*),([^,]*),.*/\1,\2/' <<<"$mine" | sort -u | tr '\n' ' ')
	eval "KEY$i='$keys'; PORT$i='$ports'"
	# In sync is a claim about a partner: never made in a frame whose partner is still empty.
	early=$(awk '$5 ~ /^actor=.*,...S....$/ && $6 ~ /^partner=[0-9]+,00:00:00:00:00:00,/' <<<"$mine" | wc -l)
	[ "$early" -eq 0 ] && pass "$m: never in sync toward a partner it had not heard" || fail "$m: $early LACPDUs claim sync with no partner"
	dnoc=$(awk '$5 ~ /^actor=.*,....-D..$/' <<<"$mine" | wc -l)
	[ "$dnoc" -eq 0 ] && pass "$m: never distributing without collecting" || fail "$m: $dnoc LACPDUs distributing without collecting"
	last=$(tail -1 <<<"$mine")
	grep -q "actor=32768,$BMAC,[0-9]*,32768,[0-9]*,AFGSCD-- partner=[0-9]*,$KMAC,[0-9]*,[0-9]*,[0-9]*,AFGSCD-- " <<<"$last" &&
		pass "$m: the last LACPDU has both ends collecting and distributing" || fail "$m: last LACPDU: $last"
	# The periodic rate, once settled: frames in the last 4 seconds of the capture.
	end=$(tail -1 <<<"$all" | awk '{ print $1 }')
	tp=$(awk -v e="$end" '$1 > e - 4' <<<"$mine" | wc -l)
	kn=$(awk -v e="$end" -v pm="$PM" '$1 > e - 4 && $2 != pm' <<<"$all" | wc -l)
	[ "$tp" -ge 3 ] && [ "$tp" -le 6 ] && pass "$m: Teraplane sent $tp LACPDUs in the last 4 s (fast rate: one a second)" || fail "$m: Teraplane sent $tp LACPDUs in 4 s"
	[ "$kn" -ge 3 ] && [ "$kn" -le 6 ] && pass "$m: the kernel sent $kn in the same 4 s (it was asked for the fast rate)" || fail "$m: the kernel sent $kn LACPDUs in 4 s"
done
[ "$KEY0" = "$KEY1" ] && [ "$(wc -w <<<"$KEY0")" -eq 1 ] && pass "one key on both members ($KEY0)" || fail "keys: m0 [$KEY0] m1 [$KEY1]"
[ "$PORT0" != "$PORT1" ] && [ "$(wc -w <<<"$PORT0")" -eq 1 ] && [ "$(wc -w <<<"$PORT1")" -eq 1 ] &&
	pass "a different port number on each member (priority,port: $PORT0 and $PORT1)" || fail "ports: m0 [$PORT0] m1 [$PORT1]"

section "traffic capture on a member shows the negotiation"
rc "$SOCK" traffic capture -i ${T}m0 -count 6 -dir both -o "$RUNDIR/own.pcap" >/dev/null 2>&1 &
CP=$!; _PIDS+=("$CP")
wait_for 12 test ! -d /proc/$CP
own=$(python3 "$LACPDUMP" "$RUNDIR/own.pcap" 2>/dev/null)
PM=$(cat /sys/class/net/${T}m0/address)
sent=$(awk -v pm="$PM" '$2 == pm' <<<"$own" | wc -l); heard=$(awk -v pm="$PM" '$2 != pm' <<<"$own" | wc -l)
[ "$sent" -ge 1 ] && [ "$heard" -ge 1 ] && pass "the daemon's own capture on ${T}m0 has LACPDUs both ways ($sent sent, $heard received)" || fail "own capture: $sent sent, $heard received"

section "counters"
for m in m0 m1; do
	[ "$(lacp_field "$SOCK" bond0 ${T}$m rxBad)" = 0 ] && [ "$(lacp_field "$SOCK" bond0 ${T}$m expiries)" = 0 ] && [ "$(lacp_field "$SOCK" bond0 ${T}$m rxLoop)" = 0 ] &&
		pass "${T}$m: no bad frames, no loop, the partner never timed out" || fail "${T}$m: rxBad=$(lacp_field "$SOCK" bond0 ${T}$m rxBad) expiries=$(lacp_field "$SOCK" bond0 ${T}$m expiries) rxLoop=$(lacp_field "$SOCK" bond0 ${T}$m rxLoop)"
done
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi
finish
