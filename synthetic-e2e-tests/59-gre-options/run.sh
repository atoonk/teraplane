#!/usr/bin/env bash
# 59 — GRE tunnel OPTIONS on the wire (RFC 2784 + RFC 2890). A keyless tunnel encaps with
# a bare GRE header (no K/S flags); a tunnel configured with a key sets the K flag and
# carries that key; a tunnel with `sequence` sets the S flag and stamps a monotonically
# increasing sequence number per packet. Two tunnels on one daemon prove each option is
# emitted independently and correctly.
#
#   hostA 10.0.0.10 ─ e59a teraplane e59u ─ remote (10.0.9.2 + 10.0.9.3, passive)
#   gre0 -> .2 keyless ;  gre1 -> .3 key 42 + sequence
source "$(dirname "$0")/../lib/common.sh"
T=e59
SOCK="$RUNDIR/$T.sock"

section "Topology (two GRE tunnels, one keyless, one keyed+sequenced)"
nsadd $T-a; nsadd $T-u
vlink ${T}a $T-a eth0; vlink ${T}u $T-u eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-u ip addr add 10.0.9.2/24 dev eth0; innns $T-u ip addr add 10.0.9.3/24 dev eth0
innns $T-u ip route add default via 10.0.9.1
UMAC=$(innns $T-u cat /sys/class/net/eth0/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}u { driver afpacket; address 10.0.9.1/24; }
    gre0 { tunnel { source 10.0.9.1; destination 10.0.9.2; } }
    gre1 { tunnel { source 10.0.9.1; destination 10.0.9.3; key 42; sequence; } }
}
routing {
    table main { route 10.5.0.0/24 { tunnel gre0; } route 10.6.0.0/24 { tunnel gre1; } }
    neighbor 10.0.9.2 $UMAC; neighbor 10.0.9.3 $UMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "capture the encapsulated GRE frames on the underlay"
CAP="$RUNDIR/gre.pcap"
ip netns exec $T-u tcpdump -i eth0 -n -v --immediate-mode -w "$CAP" "proto gre" >/dev/null 2>&1 & QP=$!; _PIDS+=("$QP")
sleep 0.5
innns $T-a python3 -c "from scapy.all import IP,ICMP,send
for i in range(5): send(IP(dst='10.5.0.5')/ICMP(), verbose=0)   # -> gre0 (keyless)
for i in range(5): send(IP(dst='10.6.0.5')/ICMP(), verbose=0)   # -> gre1 (keyed+seq)" 2>/dev/null
sleep 0.5
kill $QP 2>/dev/null; wait $QP 2>/dev/null
V="$RUNDIR/gre.txt"; tcpdump -n -v -r "$CAP" 2>/dev/null >"$V"
info "keyless (to .2): $(grep -c '10.0.9.1 > 10.0.9.2' "$V")  keyed (to .3): $(grep -c '10.0.9.1 > 10.0.9.3' "$V")"

section "the KEYLESS tunnel (gre0) emits a bare GRE header — no key, no sequence"
grep -A1 "10.0.9.1 > 10.0.9.2" "$V" | grep -qE "GREv0, Flags \[none\]" && pass "gre0 frames carry a bare GRE header (Flags [none])" || { fail "gre0 not keyless"; grep -A1 "> 10.0.9.2" "$V" | head -2; }
grep -A1 "10.0.9.1 > 10.0.9.2" "$V" | grep -q "key=" && fail "keyless tunnel wrongly carried a key" || pass "the keyless tunnel carries no key"

section "the KEYED tunnel (gre1) sets the K flag and carries key 0x2a (42)"
grep "10.0.9.1 > 10.0.9.3" "$V" | grep -qE "key present" && pass "gre1 sets the key-present flag" || fail "gre1 missing key flag"
grep "10.0.9.1 > 10.0.9.3" "$V" | grep -qE "key=0x2a" && pass "gre1 carries the configured key 0x2a (42)" || { fail "wrong/absent key"; grep "> 10.0.9.3" "$V" | head -2; }

section "the SEQUENCE option stamps a monotonically increasing sequence number"
grep "10.0.9.1 > 10.0.9.3" "$V" | grep -qE "sequence# present" && pass "gre1 sets the sequence-present flag" || fail "gre1 missing sequence flag"
# take the seq ONLY from the GRE header line (the one bearing key=0x2a), not the
# inner ICMP echo's own sequence number.
seqs=$(grep "key=0x2a" "$V" | grep -oE "seq [0-9]+" | grep -oE "[0-9]+" | tr '\n' ' ')
info "observed GRE sequence numbers: $seqs"
# check the sequence is strictly increasing
inc=$(echo "$seqs" | awk '{ok=1; for(i=2;i<=NF;i++) if($i<=$(i-1)) ok=0; print (NF>=2 && ok)?"yes":"no"}')
[ "$inc" = "yes" ] && pass "the GRE sequence numbers strictly increase per packet" || fail "sequence not monotonic ($seqs)"

section "show tunnels lists both tunnels with their options"
expect_show "show tunnels lists gre0" "$SOCK" "gre0" -- show tunnels
expect_show "show tunnels lists gre1" "$SOCK" "gre1" -- show tunnels
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
