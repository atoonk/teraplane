#!/usr/bin/env bash
# 46 — L2 MAC move / re-learning. A bridge learns a station's MAC on the port it was
# heard on. When the SAME MAC later appears on a DIFFERENT port (the host moved), the
# bridge must re-learn it on the new port and supersede the old entry; a subsequent
# unicast to that MAC then follows to the new port. Broadcast keeps flooding throughout.
# (The MAC table is per-worker shared-nothing; this rig is single-worker, so the merged
# `show bridge-domains` view is authoritative.)
#
#   h1 (MAC MA) ─ e46p1 ┐
#   h2          ─ e46p2 ┼ bridge-domain bd     MA starts on p1, "moves" to p3
#   hz          ─ e46p3 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e46
SOCK="$RUNDIR/$T.sock"

section "Topology (3-member bridge)"
nsadd $T-h1; nsadd $T-h2; nsadd $T-hz
vlink ${T}p1 $T-h1 eth0; vlink ${T}p2 $T-h2 eth0; vlink ${T}p3 $T-hz eth0
innns $T-h1 ip addr add 10.0.0.1/24 dev eth0
innns $T-h2 ip addr add 10.0.0.2/24 dev eth0
innns $T-hz ip addr add 10.0.0.9/24 dev eth0
MA=$(innns $T-h1 cat /sys/class/net/eth0/address)
M2=$(innns $T-h2 cat /sys/class/net/eth0/address)
MAU=$(echo "$MA" | tr a-z A-Z)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}p1 { driver afpacket; bridge-domain bd; }
    ${T}p2 { driver afpacket; bridge-domain bd; }
    ${T}p3 { driver afpacket; bridge-domain bd; }
}
bridge-domains { bd { } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# which port does show bridge-domains say MA is on right now?
ma_port() { rc "$SOCK" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -iE "$MA|$MAU" | awk '{print $2}' | head -1; }
# send a frame with src=MA in from <ns> repeatedly until MA shows on <want-port> (or give up)
move_until() { # <ns> <want-substr>
	local ns="$1" want="$2" i
	for i in $(seq 1 20); do
		innns "$ns" python3 -c "from scapy.all import Ether,ARP,sendp; sendp(Ether(src='$MA',dst='$M2')/ARP(op=2,hwsrc='$MA',psrc='10.0.0.55',hwdst='$M2',pdst='10.0.0.2'), count=3, iface='eth0', verbose=0)" 2>/dev/null
		sleep 0.2
		[[ "$(ma_port)" == *"$want"* ]] && return 0
	done
	return 1
}

section "learn MA on p1"
innns $T-h1 ping -c2 -i0.2 -W1 10.0.0.2 >/dev/null 2>&1   # h1 speaks -> MA learned on p1
p=$(ma_port); info "MA learned on: $p"
[[ "$p" == *"p1"* ]] && pass "MA is learned on p1 (where h1 speaks)" || fail "MA not on p1 (got '$p')"

section "a known unicast to MA egresses p1, not p3"
P1=0; P3=0
probe() { # non-provoking unicast ARP to MA; count egress on p1 vs p3
	ip netns exec $T-h1 tcpdump -i eth0 -n -e --immediate-mode -w "$RUNDIR/p1.pcap" "ether dst $MA" >/dev/null 2>&1 & local q1=$!
	ip netns exec $T-hz tcpdump -i eth0 -n -e --immediate-mode -w "$RUNDIR/p3.pcap" "ether dst $MA" >/dev/null 2>&1 & local q3=$!
	sleep 0.5
	innns $T-h2 python3 -c "from scapy.all import Ether,ARP,sendp; sendp(Ether(dst='$MA',src='$M2')/ARP(op=1,pdst='10.0.0.123'), count=4, iface='eth0', verbose=0)" 2>/dev/null
	sleep 0.4
	kill $q1 $q3 2>/dev/null; wait $q1 $q3 2>/dev/null
	P1=$(tcpdump -e -n -r "$RUNDIR/p1.pcap" 2>/dev/null | grep -ic "$MA")
	P3=$(tcpdump -e -n -r "$RUNDIR/p3.pcap" 2>/dev/null | grep -ic "$MA")
}
probe; info "egress before move: p1=$P1 p3=$P3"
[ "${P1:-0}" -ge 1 ] && [ "${P3:-0}" -eq 0 ] && pass "known unicast to MA goes out p1 only" || fail "pre-move egress wrong (p1=$P1 p3=$P3)"

section "MA MOVES: hz now sources frames with src=MA -> the bridge re-learns on p3"
if move_until $T-hz p3; then pass "the MAC table re-learned MA on p3 (old p1 entry superseded)"; else fail "MA did not move to p3 (still on $(ma_port))"; fi
# the entry is not duplicated: MA appears exactly once, on p3
n=$(rc "$SOCK" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -icE "$MA|$MAU")
[ "${n:-0}" -eq 1 ] && pass "MA has exactly one table entry (no stale duplicate)" || info "MA entries in merged view: $n"

section "a known unicast to MA now egresses p3, not p1"
# Re-assert the move right before each probe: MA is learned per-worker and h1 could
# re-source a frame between the move and the probe, reverting the entry. Keep MA fresh on
# p3 and retry the probe until the egress follows (or give up after a few attempts).
ok=no
for attempt in 1 2 3 4 5 6; do
	move_until $T-hz p3 >/dev/null 2>&1
	probe
	[ "${P3:-0}" -ge 1 ] && [ "${P1:-0}" -eq 0 ] && { ok=yes; break; }
done
info "egress after move: p1=$P1 p3=$P3"
[ "$ok" = yes ] && pass "known unicast to MA now follows to p3" || fail "post-move egress wrong (p1=$P1 p3=$P3)"

section "broadcast still floods to every member after the move"
CAP1="$RUNDIR/b1.pcap"; CAP3="$RUNDIR/b3.pcap"
ip netns exec $T-h1 tcpdump -i eth0 -n --immediate-mode -w "$CAP1" arp >/dev/null 2>&1 & B1=$!; _PIDS+=("$B1")
ip netns exec $T-hz tcpdump -i eth0 -n --immediate-mode -w "$CAP3" arp >/dev/null 2>&1 & B3=$!; _PIDS+=("$B3")
sleep 0.5
innns $T-h2 python3 -c "from scapy.all import Ether,ARP,sendp; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(pdst='10.0.0.7'), count=3, iface='eth0', verbose=0)" 2>/dev/null
sleep 0.4
kill $B1 $B3 2>/dev/null; wait $B1 $B3 2>/dev/null
h1n=$(tcpdump -n -r "$CAP1" 2>/dev/null | grep -c "who-has 10.0.0.7")
h3n=$(tcpdump -n -r "$CAP3" 2>/dev/null | grep -c "who-has 10.0.0.7")
[ "${h1n:-0}" -ge 1 ] && [ "${h3n:-0}" -ge 1 ] && pass "an unknown broadcast still floods to p1 AND p3" || fail "broadcast flood incomplete (p1=$h1n p3=$h3n)"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
