#!/usr/bin/env bash
# 426 — native BGP over the embedded host stack on AF_XDP, across 802.1Q
# subinterfaces. The exact shape of the physical three-host lab, and the lab
# class that did not exist when the portIfIndex bug shipped: every lab that
# used bgp or the host stack ran driver afpacket, so host-stack egress on an
# AF_XDP box silently dropped every packet at the port->kernel-ifindex step
# while ARP, the FIB, and `show neighbors` all looked healthy.
#
#   teraplane A ── e426a ═══ veth ═══ e426b ── teraplane B
#   vlan 2131: 10.213.0.1/24  <── eBGP ──>  10.213.0.2/24
#   A also has vlan 2154 + a static route it redistributes to B.
#
# Static neighbors on both sides are deliberate (same control as the physical
# repro): they remove the ARP-resolving window, so host-stack drop=0 is a
# meaningful assertion rather than a race with the first SYN.
source "$(dirname "$0")/../lib/common.sh"
T=e426
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (one veth, AF_XDP both ends, tagged VLANs only)"
ip link del ${T}a 2>/dev/null
ip link add ${T}a type veth peer name ${T}b
_LINK+=(${T}a)
for l in ${T}a ${T}b; do
	ip link set "$l" mtu 1504 up        # 1504 = 1500 + the 4-byte 802.1Q tag
	ethtool -K "$l" tx off rx off >/dev/null 2>&1   # veth checksum offload confuses captures
done
# `generic` in the configs below forces SKB-mode XDP: veth has no native XDP.
MACA=$(cat /sys/class/net/${T}a/address)
MACB=$(cat /sys/class/net/${T}b/address)

export TERAPLANE_HOST_STACK_STATS=1
cat >"$RUNDIR/a.conf" <<CONF
system { hostname ${T}-a; }
interfaces {
    ${T}a { driver afxdp; generic; queues 1; mtu 1504;
        vlan 2131 { address 10.213.0.1/24; mtu 1504; }
        vlan 2154 { address 10.215.0.1/24; mtu 1504; }
    }
}
routing {
    neighbor 10.213.0.2 $MACB;
    # Nothing lives at 10.215.0.2; the made-up MAC only makes the static
    # route's next-hop resolvable, so the route installs and can be
    # redistributed into BGP.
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
interfaces {
    ${T}b { driver afxdp; generic; queues 1; mtu 1504;
        vlan 2131 { address 10.213.0.2/24; mtu 1504; }
    }
}
routing {
    neighbor 10.213.0.1 $MACA;
    table main { }
    bgp {
        local-as 64500; router-id 10.213.0.2;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 10.213.0.1 { peer-as 65010; import any; export any; }
    }
}
CONF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "BGP reaches Established through the host stack on AF_XDP"
bgpst() { rc "$1" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 80); do bgpst "$SA" | grep -qE "ESTABLISHED" && bgpst "$SB" | grep -qE "ESTABLISHED" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "both speakers ESTABLISHED" || { fail "session stuck (the exact physical symptom)"; bgpst "$SA" | sed 's/^/  A: /'; bgpst "$SB" | sed 's/^/  B: /'; }

# message counters prove real wire exchange, not just state optimism
msgs=$(bgpst "$SB" | awk '/10\.213\.0\.1/ {print $NF}')   # MSG-RX/TX column
rx=${msgs%%/*}; tx=${msgs##*/}
if [ "${rx:-0}" -gt 0 ] 2>/dev/null && [ "${tx:-0}" -gt 0 ] 2>/dev/null; then
	pass "B exchanged messages with A (rx/tx: $msgs)"
else
	fail "B msg counters did not advance (rx/tx: ${msgs:-none})"
fi

section "A's redistributed static arrives on B"
ok=""; for i in $(seq 1 40); do rc "$SB" show rib 2>/dev/null | grep -qE "198\.51\.100\.0/24" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "B learned 198.51.100.0/24 from A" || { fail "route not learned"; rc "$SB" show rib 2>/dev/null | sed 's/^/  /'; }

section "Host-stack egress counters: packets actually left, none dropped"
sleep 1.2   # let one more stats interval land after the session settled
for side in a b; do
	log="$RUNDIR/$side.sock.log"
	sent=$(grep -F "host-stack egress/s" "$log" | grep -oE "sent=[0-9]+" | cut -d= -f2 | awk '{s+=$1} END {print s+0}')
	drop=$(grep -F "host-stack egress/s" "$log" | grep -oE "drop=[0-9]+" | cut -d= -f2 | awk '{s+=$1} END {print s+0}')
	[ "$sent" -gt 0 ] && pass "$side: host stack sent $sent packet(s) to the wire" || fail "$side: sent=0 — egress still blackholed"
	[ "$drop" -eq 0 ] && pass "$side: zero host-stack drops (static neighbors: no resolve window)" || fail "$side: $drop host-stack drop(s)"
done

section "show counters reports the host stack without any env var"
# The original bug was invisible: the only signal was a per-second log line
# behind TERAPLANE_HOST_STACK_STATS. These rows must be there for everyone.
cnt=$(rc "$SA" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
echo "$cnt" | grep -qE "^host-stack sent[[:space:]]+[1-9]" && pass "show counters has a host-stack sent row" || { fail "no host-stack sent row in show counters"; echo "$cnt" | sed 's/^/  /' | head -20; }
echo "$cnt" | grep -qE "^host-stack drop no-kernel-port" && fail "no-kernel-port drops on a working AF_XDP router" || pass "no no-kernel-port drops (the bug's signature is absent)"

section "No panics"
if grep -l "panic" "$RUNDIR"/a.sock.log "$RUNDIR"/b.sock.log 2>/dev/null | grep -q .; then
	fail "panic in a daemon log"
else
	pass "no panics in either daemon log"
fi

finish
