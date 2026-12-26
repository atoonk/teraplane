#!/usr/bin/env bash
# 436 — the dpdk driver on virtual devices (net_af_packet over veths): the
# whole driver except the NIC. Two dpdk ports forward dual-stack, one of them
# named for nothing the kernel knows (dv0: its identity comes from the PMD and
# its host-stack traffic leaves by injection), the other named for its own
# netdev; `queues 2` reaches the PMD as qpairs; a commit that changes the port
# reopens it in the SAME process (the EAL survives a Close); a dpdk port sits
# beside an afpacket one in the multi-interface topology; the two commits
# that cannot take effect while the EAL is up are refused with the fix; and
# native BGP over the netdev-less port proves the injection egress. A second
# daemon in the same lab proves a fresh process gets a fresh EAL.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e436a ═ [dv0 (dpdk vdev)] teraplane [e436b (dpdk vdev)] ═ e436b ─ hostB
#
# Needs a binary built with the dpdk tag (E2E_TAGS=dpdk, or E2E_PREBUILT=1
# against `make build DPDK=1`); without one this lab SKIPs (77) rather than
# passing hollowly.
source "$(dirname "$0")/../lib/common.sh"
T=e436
SOCK="$RUNDIR/$T.sock"

if ! "$TERAPLANE" -drivers 2>/dev/null | grep -qx dpdk; then
    echo "SKIP: teraplane was built without the dpdk driver (make build DPDK=1 / E2E_TAGS=dpdk)"
    exit "$E2E_SKIP"
fi

section "Topology (two vdevs, one named for no netdev, one for its own)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
MACA=$(cat /sys/class/net/${T}a/address)
MACB=$(cat /sys/class/net/${T}b/address)

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; dpdk { hugepages off; memory 256; } }
interfaces {
    dv0    { driver dpdk; queues 2; dpdk { device "net_af_packet0,iface=${T}a"; }
             address 10.0.0.1/24; address 2001:db8:a::1/64; ingress-acl guard; }
    ${T}b { driver dpdk; dpdk { device "net_af_packet1,iface=${T}b"; }
             address 10.0.1.1/24; address 2001:db8:b::1/64; }
}
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
routing { table main { } }
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
LOG="$LASTLOG"

section "The PMD is what the daemon thinks it is"
grep -q 'dpdk via packetio.*interface=dv0.*driver=net_af_packet.*rx_queues=2 tx_queues=2' "$LOG" \
    && pass "dv0 opened as net_af_packet with 2 queue pairs (qpairs reached the PMD)" \
    || { fail "dv0 did not open as expected"; grep "dpdk" "$LOG" | sed 's/^/  /' | cut -c1-200; }
grep -q "interface=dv0.*mac=$MACA" "$LOG" && pass "dv0's MAC came from the PMD ($MACA: the veth's)" || fail "dv0 MAC is not the veth's ($MACA)"
grep -q 'no kernel netdev to count queues on' "$LOG" && fail "dv0 has queues 2 written; the default-to-1 log must not fire" || pass "a written queue count is not defaulted"
expect_show "show interfaces lists dv0 as dpdk with 2 queues" "$SOCK" "dv0 +dpdk +$MACA +1500 +2 " -- show interfaces
expect_show "show interfaces lists ${T}b as dpdk" "$SOCK" "${T}b +dpdk +$MACB" -- show interfaces
# The API row carries the PMD's own identity, which is what an operator on a
# vfio port (no netdev to ask) has to go on.
ident=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c '
import json,sys
for i in json.load(sys.stdin):
    if i["name"] == "dv0":
        print(i.get("dpdkDevice",""), i.get("dpdkDriver",""), i.get("dpdkCoexists"), i.get("dpdkLinkUp"), i.get("rxNicDrops",0))
' 2>/dev/null)
case "$ident" in
    "net_af_packet0,iface=${T}a,qpairs=2 net_af_packet True True 0") pass "show interfaces -json reports the device AS OPENED (qpairs injected), PMD net_af_packet, coexists, link up, no NIC drops" ;;
    *) fail "show interfaces -json dpdk identity: '$ident'" ;;
esac

grep -q "interface=${T}b.*rx_queues=1 tx_queues=1" "$LOG" && pass "${T}b (a 1-queue vdev beside a 2-queue one) opened ONE pair: its transmit queue is shared, not a second unswept pair" || { fail "${T}b did not open as one pair"; grep "interface=${T}b" "$LOG" | sed 's/^/  /' | cut -c1-200; }

section "Dual-stack forwarding across two dpdk ports"
expect_ping  "v4: hostA -> hostB"  $T-a 10.0.1.10
expect_ping6 "v6: hostA -> hostB"  $T-a 2001:db8:b::10
expect_ping  "hostA reaches the gateway (ARP over dpdk)"    $T-a 10.0.0.1
expect_ping6 "hostA reaches the v6 gateway (ND over dpdk)"  $T-a 2001:db8:a::1
expect_ping  "hostB -> hostA (the other direction)" $T-b 10.0.0.10

section "Idle workers with a dpdk queue poll, with nothing configured"
# CPUs the daemon used over two seconds without traffic, times 100. Two workers
# own dpdk receive queues here. Asleep they would lose what overflows the
# receive ring at the start of a burst.
idle_cpu() {
    local a b
    a=$(awk '{print $14+$15}' "/proc/$LASTPID/stat"); sleep 2
    b=$(awk '{print $14+$15}' "/proc/$LASTPID/stat")
    echo $(( (b - a) * 50 / $(getconf CLK_TCK) ))
}
# Two workers can only use two CPUs where there are two, and one for the rest.
polls_cpu() { # <what>
    local cpu; cpu=$(idle_cpu)
    if [ "$(nproc)" -lt 3 ]; then info "$(nproc) CPUs: not checking that two workers use two ($cpu%)"
    elif [ "$cpu" -ge 150 ]; then pass "$1: the two idle workers poll ($cpu%)"
    else fail "$1: idle CPU is $cpu%, the workers sleep"; fi
}
said() { grep -c "worker polls and uses a whole CPU.*setting=$1 " "$LOG"; }
[ "$(said auto)" = 2 ] && grep -q "worker polls.*would lose packets.*receive_queues=\"\[dv0:q0 ${T}b:q0\]\"" "$LOG" \
    && pass "the log names both polling workers, their queues and why" || { fail "$(said auto) polling workers in the log, want 2"; grep "worker-idle" "$LOG" | sed 's/^/  /'; }
polls_cpu "nothing configured"
expect_show "show workers says that worker 0 polls" "$SOCK" "^0 .* polls *$" -- show workers
idle=$(rc "$SOCK" -json show workers 2>/dev/null | python3 -c "import json,sys; print([w.get('idle') for w in json.load(sys.stdin)])")
[ "$idle" = "['polls', 'polls']" ] && pass "both workers poll in the JSON" || fail "idle in the JSON is $idle"
opens=$(grep -c 'dpdk via packetio.*interface=' "$LOG")
expect_ok "set worker-idle poll" rc "$SOCK" set system worker-idle poll
expect_ok "commit it" rc "$SOCK" commit -comment poll
[ "$(said poll)" = 2 ] && pass "the log says it was applied" || fail "$(said poll) lines for the new setting, want 2"
polls_cpu "worker-idle poll"
expect_ping "forwarding goes on" $T-a 10.0.1.10
expect_ok "set worker-idle auto" rc "$SOCK" set system worker-idle auto
expect_ok "commit it" rc "$SOCK" commit -comment auto
polls_cpu "worker-idle auto"
expect_ok "delete worker-idle" rc "$SOCK" delete system worker-idle
expect_ok "commit it" rc "$SOCK" commit -comment none
[ "$(grep -c 'dpdk via packetio.*interface=' "$LOG")" = "$opens" ] && pass "no port was reopened for it" || fail "worker-idle restarted the ports"

section "A feature (ingress ACL) applies over dpdk"
b=$(acl_hits "$SOCK" no-telnet)
innns $T-a python3 -c "from scapy.all import *; send(IP(dst='10.0.1.10')/TCP(dport=23,flags='S'), count=3, verbose=0)" 2>/dev/null
sleep 0.3
expect_acl_hit "the deny term fired over dpdk" "$SOCK" no-telnet "$b"

section "A burst spreads over both queues and the counters move"
r0=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('rxPackets',0))" 2>/dev/null)
innns $T-a ping -c40 -i0.02 -q 10.0.1.10 >/dev/null 2>&1
sleep 0.3
r1=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('rxPackets',0))" 2>/dev/null)
[ "${r1:-0}" -gt "${r0:-0}" ] && pass "the dpdk datapath forwarded the burst (RX $r0 -> $r1)" || fail "RX did not advance ($r0 -> $r1)"

section "A port change reopens the device in the same process (EAL survives Close)"
n0=$(grep -c 'dpdk via packetio.*interface=dv0' "$LOG")
expect_ok "set dv0 devargs" rc "$SOCK" set interfaces dv0 dpdk devargs "qpairs=2"
expect_ok "commit the port restart" rc "$SOCK" commit -comment reopen
sleep 1
n1=$(grep -c 'dpdk via packetio.*interface=dv0' "$LOG")
[ "$n1" -gt "$n0" ] && pass "dv0 was opened again ($n0 -> $n1 opens)" || { fail "dv0 was not reopened"; tail -5 "$LOG" | sed 's/^/  /' | cut -c1-200; }
grep -qiE "error.*dpdk|dpdk.*error" "$LOG" && { fail "dpdk errors in the log after the reopen"; grep -iE "error.*dpdk|dpdk.*error" "$LOG" | sed 's/^/  /' | cut -c1-200; } || pass "no dpdk errors across the reopen"
expect_eventually "forwarding resumed after the reopen" 10 innns $T-a ping -c1 -W1 10.0.1.10

section "A dpdk port beside an afpacket one (mixed multi-interface topology)"
expect_ok "switch ${T}b to afpacket" rc "$SOCK" set interfaces ${T}b driver afpacket
expect_ok "drop its dpdk block" rc "$SOCK" delete interfaces ${T}b dpdk
expect_ok "commit the driver change" rc "$SOCK" commit -comment mixed
grep -q "multi-interface topology.*dv0(dpdk rx 2 tx 2).*${T}b(afpacket" "$LOG" && pass "the planner placed dpdk and afpacket side by side" || { fail "no mixed topology line"; grep "topology" "$LOG" | sed 's/^/  /' | cut -c1-200; }
expect_eventually "v4 forwards across the mixed pair" 10 innns $T-a ping -c1 -W1 10.0.1.10
expect_ping6 "v6 forwards across the mixed pair" $T-a 2001:db8:b::10

section "What cannot change while the EAL is up is refused, with the fix"
rc "$SOCK" set system dpdk memory 128 >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment eal 2>&1)
echo "$out" | grep -q "configured once per process" && pass "a system dpdk edit is refused: $(echo "$out" | grep -o 'stop teraplane[^(]*')" || { fail "system dpdk edit was not refused"; echo "$out" | sed 's/^/  /'; }
rc "$SOCK" set system dpdk memory 256 >/dev/null 2>&1   # back to what is running
rc "$SOCK" set interfaces dv0 mtu 1600 >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment mtu 2>&1)
echo "$out" | grep -q "above the 1500 this port was opened at" && pass "an mtu above the PMD's ceiling is refused (net_af_packet stops at 1500)" || { fail "mtu 1600 was not refused"; echo "$out" | sed 's/^/  /'; }
rc "$SOCK" set interfaces dv0 mtu 1400 >/dev/null 2>&1
expect_ok "an mtu below the ceiling commits" rc "$SOCK" commit -comment mtu-down
expect_show "and shows" "$SOCK" "dv0 +dpdk +$MACA +1400" -- show interfaces
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

section "A second process gets a fresh EAL: native BGP over the netdev-less port"
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; rm -f "$SOCK"
pass "first daemon stopped"
# teraplane A: dv1 is a vdev over ${T}c, which the config never names, so the
# runner has no netdev for it: host-stack egress must go by injection.
# teraplane B: plain afpacket on the other end of the same veth.
ip link del ${T}c 2>/dev/null
ip link add ${T}c type veth peer name ${T}d
_LINK+=(${T}c)
for l in ${T}c ${T}d; do ip link set "$l" up; ethtool -K "$l" tx off rx off >/dev/null 2>&1; done
MACC=$(cat /sys/class/net/${T}c/address)
MACD=$(cat /sys/class/net/${T}d/address)
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"
export TERAPLANE_HOST_STACK_STATS=1
cat >"$RUNDIR/a.conf" <<CONF
system { hostname ${T}-a; dpdk { hugepages off; memory 256; } }
interfaces {
    dv1 { driver dpdk; dpdk { device "net_af_packet0,iface=${T}c"; } address 10.213.0.1/24; address 10.215.0.1/24; }
}
routing {
    neighbor 10.213.0.2 $MACD;
    neighbor 10.215.0.2 02:aa:bb:cc:dd:ee;
    table main { route 198.51.100.0/24 { next-hop 10.215.0.2; } }
    bgp {
        local-as 65010; router-id 10.213.0.1; redistribute static;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 10.213.0.2 { peer-as 64500; import any; export any; }
    }
}
CONF
cat >"$RUNDIR/b.conf" <<CONF
system { hostname ${T}-b; }
interfaces { ${T}d { driver afpacket; address 10.213.0.2/24; } }
routing {
    neighbor 10.213.0.1 $MACC;
    table main { }
    bgp {
        local-as 64500; router-id 10.213.0.2;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 10.213.0.1 { peer-as 65010; import any; export any; }
    }
}
CONF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start (second EAL in the lab)"; finish; exit 1; }
LOGA="$LASTLOG"
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }
grep -q "interface=dv1.*driver=net_af_packet" "$LOGA" && pass "a fresh process initialised its own EAL and opened dv1" || fail "dv1 did not open in the second process"

bgpst() { rc "$1" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 80); do bgpst "$SA" | grep -qE "ESTABLISHED" && bgpst "$SB" | grep -qE "ESTABLISHED" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "both speakers ESTABLISHED (A's SYN left a port with no kernel netdev)" || { fail "session stuck: injection egress on the netdev-less dpdk port"; bgpst "$SA" | sed 's/^/  A: /'; bgpst "$SB" | sed 's/^/  B: /'; }
ok=""; for i in $(seq 1 40); do rc "$SB" show rib 2>/dev/null | grep -qE "198\.51\.100\.0/24" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "B learned 198.51.100.0/24 from A" || fail "route not learned"
sleep 1.2
cnt=$(rc "$SA" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
# The netdev-less port has no socket to send on: the row that moves is
# "injected" (through the graph), the same row a WireGuard tunnel moves.
echo "$cnt" | grep -qE "^host-stack injected[[:space:]]+[1-9]" && pass "A's host stack left by injection ($(echo "$cnt" | grep -oE '^host-stack injected[[:space:]]+[0-9]+' | awk '{print $3}') packets)" || { fail "A's host stack injected nothing"; echo "$cnt" | grep host-stack | sed 's/^/  /'; }
echo "$cnt" | grep -qE "^host-stack sent[[:space:]]+[1-9]" && fail "packets went out a kernel socket: dv1 has no netdev, which socket?" || pass "nothing went out a kernel socket"
echo "$cnt" | grep -qE "^host-stack drop no-kernel-port" && fail "no-kernel-port drops: the port was not marked for injection" || pass "no no-kernel-port drops (egress went by injection)"

section "A bond member with no netdev is refused, before anything forwards"
# A bond watches each member's carrier through its netdev's operstate, so a
# member without one is permanently "down": the bond keeps it and never
# activates it, and half the link silently carries nothing. Validation
# refuses the case it can see -- a dpdk member addressed by PCI -- but it
# must not probe hardware, so a vdev gets past it and only the runner knows
# there is no netdev called dvb.
cat >"$RUNDIR/bond.conf" <<CONF
system { hostname ${T}-bond; dpdk { hugepages off; memory 256; } }
interfaces {
    dvb  { driver dpdk; dpdk { device "net_af_packet0,iface=${T}c"; } }
    dvc  { driver dpdk; dpdk { device "net_af_packet1,iface=${T}d"; } }
    bond0 { bond { member dvb; member dvc; } address 10.219.0.1/24; }
}
routing { table main { } }
CONF
out=$("$TERAPLANE" -config "$RUNDIR/bond.conf" -socket "$RUNDIR/bond.sock" -state-dir '' -log-level error 2>&1)
rm -f "$RUNDIR/bond.sock"
# The daemon logs the error as JSON-ish key=value, so the member name comes
# through as \"dvb\" -- match loosely around it rather than counting quotes.
echo "$out" | grep -q "bond member .*dvb.* is a dpdk port with no kernel netdev" \
    && pass "the daemon refuses a netdev-less dpdk bond member and names it" \
    || { fail "a netdev-less dpdk bond member was accepted"; echo "$out" | tail -3 | sed 's/^/  /' | cut -c1-200; }

section "No panics"
if grep -l "panic" "$LOG" "$LOGA" "$RUNDIR"/b.sock.log 2>/dev/null | grep -q .; then fail "panic in a daemon log"; else pass "no panics in any daemon log"; fi

finish
