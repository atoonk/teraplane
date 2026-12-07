#!/usr/bin/env bash
# 244 — live GRE sequence-flag rotation (the complement of scenario 223's key rotation, and the sequence
# half of fix #17). Enabling RFC 2890 sequence numbers on an existing tunnel via commit must take effect
# on the wire: the encapsulated frames start setting the S flag and stamping a monotonically increasing
# sequence. Before the fix the diff summarized a tunnel by endpoints only, so a sequence-only change was
# a silent no-op in the dataplane.
#
#   gen 10.5.0.10 ─ e244g teraplane ═GRE═> underlay peer 10.0.9.2   [10.6.0.0/24 via gre1]
source "$(dirname "$0")/../lib/common.sh"
T=e244
SOCK="$RUNDIR/$T.sock"

section "Topology (a keyed GRE tunnel, sequence OFF to start)"
nsadd $T-g; nsadd $T-u
vlink ${T}g $T-g eth0; vlink ${T}u $T-u eth0
innns $T-g ip addr add 10.5.0.10/24 dev eth0; innns $T-g ip route add default via 10.5.0.1
innns $T-u ip addr add 10.0.9.2/24 dev eth0; innns $T-u ip route add default via 10.0.9.1
mkconf() { cat <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}g { driver afpacket; address 10.5.0.1/24; }
    ${T}u { driver afpacket; address 10.0.9.1/24; }
    gre1 { tunnel { source 10.0.9.1; destination 10.0.9.2; key 42; $1 } }
}
routing {
    table main {
        route 10.6.0.0/24 { tunnel gre1; }
    }
}
EOF
}
mkconf "" >"$RUNDIR/teraplane.conf"; mkconf "sequence;" >"$RUNDIR/teraplaneseq.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.5.0.1 >/dev/null 2>&1; innns $T-u ping -c1 -W1 10.0.9.1 >/dev/null 2>&1
GMAC=$(cat /sys/class/net/${T}g/address)
grecap() {
	local CAP="$RUNDIR/g$1.pcap"
	ip netns exec $T-u tcpdump -n -v --immediate-mode -i eth0 -w "$CAP" "proto gre" >/dev/null 2>&1 & local q=$!
	sleep 0.4
	innns $T-g python3 -c "from scapy.all import *; sendp([Ether(dst='$GMAC')/IP(src='10.5.0.10',dst='10.6.0.5')/ICMP()]*6, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
	sleep 0.4; kill $q 2>/dev/null; wait $q 2>/dev/null
	tcpdump -nvr "$CAP" 2>/dev/null
}

section "before: frames carry the key but NO sequence"
d1=$(grecap 1)
echo "$d1" | grep -qE "key=0x2a" && pass "the tunnel carries key 0x2a (42)" || fail "no key on the wire"
echo "$d1" | grep -qE "sequence# present" && fail "sequence present before it was enabled" || pass "no sequence number before enabling it"

section "enable sequence via commit"
rc "$SOCK" config load "$RUNDIR/teraplaneseq.conf" >/dev/null 2>&1
expect_ok "commit enabling sequence" rc "$SOCK" commit
sleep 1.0

section "after: frames now set the sequence flag and stamp increasing numbers"
d2=$(grecap 2)
echo "$d2" | grep -qE "key=0x2a" && pass "the key is still 0x2a after the change" || fail "the key changed unexpectedly"
if echo "$d2" | grep -qE "sequence# present"; then pass "the tunnel now stamps a GRE sequence number (#17 sequence half)"; else fail "enabling sequence did not take effect on the wire"; fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
