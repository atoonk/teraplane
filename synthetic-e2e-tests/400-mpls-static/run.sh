#!/usr/bin/env bash
# 400 — static MPLS across THREE teraplane daemons: hostA - PE1 - P - PE2 - hostB.
# One label-switched path per direction plus a PHP variant, so every label
# operation appears on a wire segment where tcpdump can prove it:
#
#   forward  203.0.113.0/24: PE1 imposes 16101 -> P swaps to 16102 -> PE2 pops
#   return   192.0.2.0/24:   PE2 imposes 16201 -> P swaps to EXPLICIT NULL (0)
#                            -> PE1 terminates via the reserved label
#   php      198.18.1.0/24:  PE1 imposes 16301 -> P pops-and-forwards (swap 3)
#                            -> the P->PE2 segment carries plain IP
#
# Also: MPLS TTL expiry produces ICMP Time Exceeded (traceroute shows the P
# hop), per-label counters move, show mpls renders, bad configs are refused.
source "$(dirname "$0")/../lib/common.sh"
T=e400
S1="$RUNDIR/pe1.sock"; SP="$RUNDIR/p.sock"; S2="$RUNDIR/pe2.sock"

section "Topology (three daemons, two core links)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}a $T-ha eth0            # hostA <-> PE1 access
vlink ${T}b $T-hb eth0            # hostB <-> PE2 access
for pair in u1a:u1b u2a:u2b; do   # core links: PE1-P and P-PE2 (root-ns veths)
    A=${T}${pair%%:*}; B=${T}${pair##*:}
    ip link del "$A" 2>/dev/null
    ip link add "$A" type veth peer name "$B"
    ip link set "$A" up; ip link set "$B" up
    ethtool -K "$A" tx off rx off >/dev/null 2>&1; ethtool -K "$B" tx off rx off >/dev/null 2>&1
    _LINK+=("$A")
done

innns $T-ha ip addr add 192.0.2.10/24 dev eth0
innns $T-ha ip route add default via 192.0.2.1
innns $T-hb ip addr add 203.0.113.10/24 dev eth0
innns $T-hb ip addr add 198.18.1.10/24 dev eth0
innns $T-hb ip route add default via 203.0.113.1

cat >"$RUNDIR/pe1.conf" <<EOF
system { hostname ${T}-pe1; }
interfaces {
    ${T}a   { driver afpacket; address 192.0.2.1/24; }
    ${T}u1a { driver afpacket; address 198.51.100.1/29; }
}
routing { table main {
    route 203.0.113.0/24 { next-hop 198.51.100.2 labels [ 16101 ]; }
    route 198.18.1.0/24  { next-hop 198.51.100.2 labels [ 16301 ]; }
} }
mpls { interface ${T}u1a; }
EOF
cat >"$RUNDIR/p.conf" <<EOF
system { hostname ${T}-p; }
interfaces {
    ${T}u1b { driver afpacket; address 198.51.100.2/29; }
    ${T}u2a { driver afpacket; address 198.51.100.9/29; }
}
routing { table main { } }
mpls {
    interface ${T}u1b;
    interface ${T}u2a;
    label 16101 { swap 16102; next-hop 198.51.100.10; }
    label 16201 { swap 0; next-hop 198.51.100.1; }
    label 16301 { swap 3; next-hop 198.51.100.10; }
}
EOF
cat >"$RUNDIR/pe2.conf" <<EOF
system { hostname ${T}-pe2; }
interfaces {
    ${T}u2b { driver afpacket; address 198.51.100.10/29; }
    ${T}b   { driver afpacket; address 203.0.113.1/24; }
}
routing { table main {
    route 192.0.2.0/24  { next-hop 198.51.100.9 labels [ 16201 ]; }
    route 198.18.1.0/24 { next-hop 203.0.113.10; }
} }
mpls {
    interface ${T}u2b;
    label 16102 { pop; }
}
EOF
start_teraplane "$RUNDIR/pe1.conf" "$S1" || { fail "teraplane PE1 start"; finish; exit 1; }
start_teraplane "$RUNDIR/p.conf"   "$SP" || { fail "teraplane P start";   finish; exit 1; }
start_teraplane "$RUNDIR/pe2.conf" "$S2" || { fail "teraplane PE2 start"; finish; exit 1; }

section "End-to-end reachability across the LSP"
expect_ping "hostA -> hostB (impose/swap/pop forward, explicit-null return)" $T-ha 203.0.113.10
expect_ping "hostB -> hostA (reverse direction)"                             $T-hb 192.0.2.10
expect_ping "hostA -> hostB second prefix (PHP: P pops, P->PE2 is plain IP)" $T-ha 198.18.1.10

section "On-wire proof: labels on each segment"
# A daemon's own afpacket TX is invisible on its bound veth end, so each round
# captures on the RECEIVING daemon's end (one round at a time: the capture
# helper tracks a single tcpdump).
CAP1="$RUNDIR/u1b.pcap"; capture root ${T}u1b "mpls" "$CAP1" # sees PE1 -> P
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
_ping $T-ha "" 198.18.1.10 >/dev/null 2>&1
stop_capture
pcap_has "PE1->P carries label 16101 (imposed, TTL 63)" "$CAP1" "MPLS \(label 16101,.*ttl 63\)"
pcap_has "PE1->P PHP prefix carries label 16301"        "$CAP1" "MPLS \(label 16301,"

CAP2="$RUNDIR/u1a.pcap"; capture root ${T}u1a "mpls" "$CAP2" # sees P -> PE1
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
stop_capture
pcap_has "P->PE1 return carries EXPLICIT NULL (label 0)" "$CAP2" "MPLS \(label 0,"

# NOTE filter order: after tcpdump's `mpls` keyword, later terms match INSIDE
# the label stack — "mpls or icmp" never matches plain ICMP. icmp must come first.
CAP3="$RUNDIR/u2b.pcap"; capture root ${T}u2b "icmp or mpls" "$CAP3" # sees P -> PE2
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
_ping $T-ha "" 198.18.1.10 >/dev/null 2>&1
stop_capture
pcap_has "P->PE2 carries the SWAPPED label 16102 (TTL 62)" "$CAP3" "MPLS \(label 16102,.*ttl 62\)"
pcap_has "P->PE2 PHP traffic is plain IP (echo, no label)" "$CAP3" "198\.18\.1\.10: ICMP echo request"
pcap_lacks "PHP traffic is NOT labelled on P->PE2"         "$CAP3" "MPLS \(label 16301"

section "MPLS TTL expiry: traceroute sees every LSR hop"
TR=$(innns $T-ha traceroute -n -q1 -w2 -m6 203.0.113.10 2>/dev/null)
echo "$TR" | grep -q "198\.51\.100\.2" && pass "P appears as a traceroute hop (MPLS TTL ICMP)" || fail "P hop missing (no MPLS Time Exceeded): $TR"
echo "$TR" | grep -q "203\.0\.113\.10" && pass "traceroute reaches hostB" || fail "traceroute did not reach hostB: $TR"

section "Operator view: show mpls + counters"
expect_show "P show mpls lists the swap"           "$SP" "16101.*swap.*16102" -- show mpls
expect_show "P show mpls lists the explicit-null"  "$SP" "16201.*swap.*0" -- show mpls
expect_show "P show mpls lists the PHP"            "$SP" "16301.*php" -- show mpls
expect_show "PE2 show mpls lists the pop"          "$S2" "16102.*pop" -- show mpls
expect_show "P per-label counter moved for 16101"  "$SP" "16101.*swap.*16102.*[1-9][0-9]*" -- show mpls
expect_show "P counts switched packets"            "$SP" "switched [1-9][0-9]*" -- show mpls
expect_show "PE1 counts imposed packets"           "$S1" "imposed [1-9][0-9]*" -- show mpls
expect_show "PE2 counts disposed packets"          "$S2" "disposed [1-9][0-9]*" -- show mpls

section "Live commit on P: retarget the forward LSP label"
rc "$SP" set mpls label 16101 swap 16150 >/dev/null || fail "set swap label"
rc "$SP" commit >/dev/null || fail "commit label change"
# PE2 no longer knows 16150 -> forward path black-holes; return still fine
expect_noping "forward LSP broken after unmatched relabel" $T-ha 203.0.113.10
rc "$SP" set mpls label 16101 swap 16102 >/dev/null
rc "$SP" commit >/dev/null
expect_ping "forward LSP restored" $T-ha 203.0.113.10
expect_show "PE2 counts mpls-no-label drops from the broken window" "$S2" "mpls-no-label" -- show counters

section "Config validation refuses malformed mpls"
cat >"$RUNDIR/bad1.conf" <<EOF
system { hostname ${T}-bad; }
interfaces { badif { driver afpacket; address 198.51.100.2/29; } }
routing { table main { } }
mpls { label 7 { pop; } }
EOF
expect_reject_config "reserved local label refused" "$RUNDIR/bad1.conf" "reserved"
cat >"$RUNDIR/bad2.conf" <<EOF
system { hostname ${T}-bad; }
interfaces { badif { driver afpacket; address 198.51.100.2/29; } }
routing { table main { } }
mpls { label 16400 { swap 16401; pop; } }
EOF
expect_reject_config "swap+pop together refused" "$RUNDIR/bad2.conf" "mutually exclusive"

if rc "$SP" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "P panics nonzero"; else pass "P panics counter is zero"; fi

finish
