#!/usr/bin/env bash
# 223 — live GRE key rotation. An operator rotates a GRE tunnel's key without tearing down the config by
# hand: after committing a new key, the encapsulated frames on the underlay must carry the NEW key value,
# and inner forwarding keeps working. This encaps through a keyed tunnel, rotates the key via commit, and
# confirms the wire key changes from the old value to the new one.
#
# Regression note: this caught bug #17 - the config diff summarized a GRE tunnel by source/destination
# only (not the key/sequence), so a key-only change produced an EMPTY diff, no KindTunnel reconcile fired,
# and the dataplane kept encapsulating with the old key while `show tunnels` reported the new one. Fixed
# in internal/config/diff.go (greSummary now includes key + sequence); regression TestDiffDetectsGREKeyChange.
#
#   hostA 10.0.0.10 ─ e223a teraplane ═GRE(key)═> underlay peer 10.0.9.2   [10.6.0.0/24 via gre1]
source "$(dirname "$0")/../lib/common.sh"
T=e223
SOCK="$RUNDIR/$T.sock"

section "Topology (a keyed GRE tunnel over an underlay)"
nsadd $T-a; nsadd $T-u
vlink ${T}a $T-a eth0; vlink ${T}u $T-u eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-u ip addr add 10.0.9.2/24 dev eth0; innns $T-u ip route add default via 10.0.9.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}u { driver afpacket; address 10.0.9.1/24; }
    gre1 { tunnel { source 10.0.9.1; destination 10.0.9.2; key 42; } }
}
routing {
    table main {
        route 10.6.0.0/24 { tunnel gre1; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-u ping -c1 -W1 10.0.9.1 >/dev/null 2>&1   # resolve the underlay next-hop for encap
IMAC=$(cat /sys/class/net/${T}a/address)

grekey() { # captures GRE to the peer while sending inner traffic; prints the observed key
	local CAP="$RUNDIR/g$1.pcap"
	ip netns exec $T-u tcpdump -n -v --immediate-mode -i eth0 -w "$CAP" "proto gre" >/dev/null 2>&1 & local q=$!
	sleep 0.4
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.6.0.5')/ICMP()]*5, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
	sleep 0.5; kill $q 2>/dev/null; wait $q 2>/dev/null
	tcpdump -nvr "$CAP" 2>/dev/null | grep -oE "key=0x[0-9a-f]+" | head -1
}

section "before rotation: frames carry the original key 0x2a (42)"
k1=$(grekey 1)
info "observed GRE key: '$k1'"
[ "$k1" = "key=0x2a" ] && pass "the tunnel encapsulates with the original key 0x2a (42)" || fail "expected key 0x2a, saw '$k1'"

section "rotate the key to 99 via commit"
rc "$SOCK" set interfaces gre1 tunnel key 99 >/dev/null 2>&1
expect_ok "commit the new key" rc "$SOCK" commit
sleep 1.0   # let the tunnel reprogram
innns $T-u ping -c1 -W1 10.0.9.1 >/dev/null 2>&1

section "after rotation: frames carry the new key 0x63 (99)"
k2=$(grekey 2)
info "observed GRE key: '$k2'"
[ "$k2" = "key=0x63" ] && pass "the tunnel now encapsulates with the rotated key 0x63 (99)" || fail "expected key 0x63 after rotation, saw '$k2'"
[ "$k2" != "$k1" ] && pass "the wire key actually changed across the rotation" || fail "the key did not change"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
