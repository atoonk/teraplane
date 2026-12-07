#!/usr/bin/env bash
# 376 — PCP behind a shared CGNAT with two overlapping VPCs. Two VRFs carry the
# SAME subnet, the SAME gateway address and a subscriber on the SAME address.
# A PCP reply is built from the gateway address, which names both VRFs; it has
# to leave through the interface the request arrived on, or one VPC's clients
# get answered into the other VPC (where a host with the same address, which
# never asked, receives the reply). The review round found exactly that
# leak; this lab pins the fix.
#
# What it pins:
#   * both overlapping subscribers are answered, each in its own VPC
#   * the reply for VPC B is never seen on VPC A's link
#   * the two leases have the same (address, port) key and different tables
#   * `clear nat pcp -inside <ip>` names an address, so it clears BOTH VPCs'
#     leases for that address: documented, and pinned here
#
#   vpcA host 100.64.0.10 (vrf vpc-a) ┐  next-table wan       pool 198.51.100.64/29
#   vpcB host 100.64.0.10 (vrf vpc-b) ┤ teraplane  e376w 203.0.113.1/30 (vrf wan) ── wan 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e376
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
PCPC="$BIN/pcpc"
( cd "$REPO" && go build -o "$PCPC" ./test/pcp/pcpc ) || { echo "FATAL: pcpc build failed"; exit 2; }

pcpfrom() { local ns="$1"; shift; OUT=$(innns "$ns" "$PCPC" -server 100.64.0.1 -timeout 2s "$@" 2>&1); RC=$?; }
field() { echo "$OUT" | sed -n "s/^$1=//p" | head -1; }
leases() {
    rc "$SOCK" -json show nat pcp 2>/dev/null | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("total", -1))
except Exception: print(-1)' 2>/dev/null || echo -1
}

section "Topology (two overlapping VPCs, one CGNAT pool)"
nsadd $T-va; nsadd $T-vb; nsadd $T-wan
vlink ${T}a $T-va eth0; vlink ${T}b $T-vb eth0; vlink ${T}w $T-wan eth0
innns $T-va ip addr add 100.64.0.10/24 dev eth0; innns $T-va ip route add default via 100.64.0.1
innns $T-vb ip addr add 100.64.0.10/24 dev eth0; innns $T-vb ip route add default via 100.64.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; table vpc-a; address 100.64.0.1/24;  nat inside;  }
    ${T}b { driver afpacket; table vpc-b; address 100.64.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; table wan;   address 203.0.113.1/30; nat outside; }
}
routing {
    table vpc-a { route 0.0.0.0/0 { next-table wan; } }
    table vpc-b { route 0.0.0.0/0 { next-table wan; } }
    table wan   { }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat va { in-table vpc-a; from 100.64.0.0/24; pool public; max-ports-per-subscriber 8; }
    cgnat vb { in-table vpc-b; from 100.64.0.0/24; pool public; max-ports-per-subscriber 8; }
    pcp { lifetime { minimum 120; maximum 600; } }
    timeouts { udp 30; }
}
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-va ping -c1 -W1 100.64.0.1 >/dev/null 2>&1
innns $T-vb ping -c1 -W1 100.64.0.1 >/dev/null 2>&1

section "each VPC's subscriber is answered in its own VPC"
CAPA="$RUNDIR/vpca.pcap"; capture $T-va eth0 "udp port 5351" "$CAPA"
pcpfrom $T-vb -op map -proto udp -iport 5000 -lifetime 300
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "VPC B's 100.64.0.10 got its mapping ($(field ext))" || fail "VPC B: rc=$RC $(field result) $OUT"
EXTB=$(field ext)
sleep 0.3; stop_capture
pcap_lacks "VPC B's reply was not delivered into VPC A" "$CAPA" "100\.64\.0\.1\.5351 > 100\.64\.0\.10"
pcpfrom $T-va -op map -proto udp -iport 5000 -lifetime 300
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "VPC A's 100.64.0.10 got its mapping ($(field ext))" || fail "VPC A: rc=$RC $(field result) $OUT"
EXTA=$(field ext)
[ -n "$EXTA" ] && [ -n "$EXTB" ] && [ "$EXTA" != "$EXTB" ] && pass "the two subscribers hold different external ports" || fail "externals: A=$EXTA B=$EXTB"

section "the lease table keeps the two apart by table"
[ "$(leases)" = 2 ] && pass "two leases for one (address, port) key" || fail "$(leases) leases"
expect_show "one lease is in vpc-a" "$SOCK" "100.64.0.10 +vpc-a" -- show nat pcp
expect_show "one lease is in vpc-b" "$SOCK" "100.64.0.10 +vpc-b" -- show nat pcp

section "the mapping admits inbound traffic into the right VPC"
CAPB="$RUNDIR/vpcb-in.pcap"; capture $T-vb eth0 "udp port 5000" "$CAPB"
innns $T-wan bash -c "echo knock | timeout 2 nc -u -w1 -p 33333 ${EXTB%%:*} ${EXTB##*:}" >/dev/null 2>&1 || true
sleep 0.3; stop_capture
pcap_has "the WAN packet to $EXTB reached VPC B's subscriber" "$CAPB" "203\.0\.113\.2\.33333 > 100\.64\.0\.10\.5000"

section "clear nat pcp -inside names an address, not a VPC"
out=$(rc "$SOCK" clear nat pcp -inside 100.64.0.10 2>&1); rc_=$?
[ "$rc_" = 0 ] && echo "$out" | grep -q "cleared 2" && pass "both VPCs' leases for 100.64.0.10 were cleared" || fail "clear: rc=$rc_ $out"
[ "$(leases)" = 0 ] && pass "no leases remain" || fail "$(leases) leases remain"

section "sanity"
expect_show "the NAT store is consistent" "$SOCK" "^ok" -- show nat consistency
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
