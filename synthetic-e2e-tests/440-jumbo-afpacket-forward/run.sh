#!/usr/bin/env bash
# 440 — jumbo forwarding on afpacket, both backends. Two hosts through teraplane at mtu 9216 on both
# ports; a 9000-byte v4 and v6 DF ping each way, a max-size UDP datagram (9180-byte payload) that
# must arrive at full length with a valid checksum, and the same over an 802.1Q sub-interface at
# mtu 9000 on a 9216 parent (the tag rides on top: a 9018-byte frame). Then the counters, exactly:
# no rx-oversize, no tx-oversize, no drops. Run twice, on the packetio afpacket backend (default,
# TPACKET_V3 with multi-descriptor frames linearized into one jumbo-tier buffer) and on the native
# one (TERAPLANE_AFPACKET_PKTIO=0), because they are different receive paths.
#
#   hostA 10.0.0.10 / vlan 10: 10.10.0.10 ─ e440a teraplane e440b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e440

run_backend() { # <label> <env...>
	local label="$1"; shift
	local SOCK="$RUNDIR/$T-$label.sock"
	section "[$label] topology: mtu 9216 both ports, a vlan 10 sub-interface at mtu 9000"
	nsadd $T-a; nsadd $T-b
	vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
	innns $T-a ip link set eth0 mtu 9216; innns $T-b ip link set eth0 mtu 9216
	innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
	innns $T-a ip -6 addr add 2001:db8:440:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:440:a::1
	innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
	innns $T-b ip -6 addr add 2001:db8:440:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:440:b::1
	innns $T-a ip link add link eth0 name eth0.10 type vlan id 10
	innns $T-a ip link set eth0.10 mtu 9000 up
	innns $T-a ip addr add 10.10.0.10/24 dev eth0.10
	innns $T-a ip route add 10.9.0.0/24 via 10.10.0.1 dev eth0.10 metric 50 # hostB via the sub-interface
	cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:440:a::1/64; mtu 9216;
            vlan 10 { address 10.10.0.1/24; mtu 9000; } }
    ${T}b { driver afpacket; address 10.9.0.1/24; address 2001:db8:440:b::1/64; mtu 9216; }
}
routing { table main { } }
CONF
	env "$@" "$TERAPLANE" -config "$RUNDIR/teraplane.conf" -socket "$SOCK" -state-dir "" -log-level info >"$SOCK.log" 2>&1 &
	_PIDS+=($!); LASTPID=$!; LASTLOG="$SOCK.log"
	wait_for 10 test -S "$SOCK" || { fail "[$label] teraplane start"; sed 's/^/    /' "$SOCK.log" | tail -5; return; }
	sleep 0.3
	[ "$(cat /sys/class/net/${T}a/mtu)" = 9216 ] && pass "[$label] teraplane set its port netdev to mtu 9216" || fail "[$label] port netdev mtu is $(cat /sys/class/net/${T}a/mtu)"
	innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.0.0.10 >/dev/null 2>&1
	innns $T-a ping -6 -c1 -W1 2001:db8:440:b::10 >/dev/null 2>&1

	section "[$label] 9000-byte DF pings cross whole, v4 and v6, both directions"
	# 8972 + 8 + 20 = 9000-byte IPv4 packet; 8952 + 8 + 40 = 9000-byte IPv6 packet.
	expect_ok "[$label] hostA -> hostB v4 9000-byte DF ping (via vlan 10, mtu 9000)" innns $T-a ping -c3 -i0.2 -W2 -M do -s 8972 10.9.0.10
	expect_ok "[$label] hostB -> hostA v4 9000-byte DF ping" innns $T-b ping -c3 -i0.2 -W2 -M do -s 8972 10.0.0.10
	expect_ok "[$label] hostA -> hostB v6 9000-byte DF ping" innns $T-a ping -6 -c3 -i0.2 -W2 -M do -s 8952 2001:db8:440:b::10
	expect_ok "[$label] hostB -> hostA v6 9000-byte DF ping" innns $T-b ping -6 -c3 -i0.2 -W2 -M do -s 8952 2001:db8:440:a::10
	# hostB's link is 9216, so a 9001-byte DF packet to hostA's vlan-10 address leaves hostB fine
	# and it is teraplane's 9000-byte sub-interface egress that must refuse it, naming its mtu.
	local CAPF="$RUNDIR/$label-frag.pcap"; capture $T-b eth0 "icmp" "$CAPF"
	innns $T-b ping -c2 -i0.2 -W1 -M do -s 8973 10.10.0.10 >/dev/null 2>&1
	sleep 0.3; stop_capture
	pcap_has "[$label] one byte past the vlan 10 mtu (9001, DF) gets Fragmentation Needed naming 9000 from the sub-interface egress" "$CAPF" "need to frag \(mtu 9000\)"
	expect_ok "[$label] hostB -> hostA's vlan 10 address, 9000-byte DF ping crosses" innns $T-b ping -c2 -i0.2 -W2 -M do -s 8972 10.10.0.10

	section "[$label] a max-size UDP datagram arrives at full length with a valid checksum"
	local CAP="$RUNDIR/$label-b.pcap"; capture $T-b eth0 "udp port 6600" "$CAP"
	local IMAC; IMAC=$(cat /sys/class/net/${T}a/address)
	# untagged on the 9216 parent: 20 + 8 + 9188 = 9216 bytes of IP
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/UDP(sport=1,dport=6600)/Raw(bytes((i*131+7)&0xff for i in range(9188)))]*5, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
	# tagged on vlan 10: 20 + 8 + 8972 = 9000 bytes of IP inside a 9018-byte frame
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/Dot1Q(vlan=10)/IP(src='10.10.0.10',dst='10.9.0.10')/UDP(sport=2,dport=6600)/Raw(bytes((i*131+7)&0xff for i in range(8972)))]*5, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
	sleep 0.5; stop_capture
	local dec; dec=$(tcpdump -vnr "$CAP" 2>/dev/null)
	local full tagged badc
	full=$(grep -c "10\.0\.0\.10\.1 > 10\.9\.0\.10\.6600" <<<"$dec"); tagged=$(grep -c "10\.10\.0\.10\.2 > 10\.9\.0\.10\.6600" <<<"$dec"); badc=$(grep -c "bad udp cksum" <<<"$dec")
	info "[$label] 9216-byte untagged datagrams at hostB: $full ; 9000-byte via vlan 10: $tagged ; bad checksums: $badc"
	[ "$full" -eq 5 ] && grep -q "length 9216" <<<"$dec" && pass "[$label] all 5 untagged 9216-byte datagrams arrived at full length" || fail "[$label] untagged jumbo datagrams: $full of 5 (full length: $(grep -c 'length 9216' <<<"$dec"))"
	[ "$tagged" -eq 5 ] && grep -q "length 9000" <<<"$dec" && pass "[$label] all 5 vlan-10 9000-byte datagrams arrived at full length" || fail "[$label] vlan-10 jumbo datagrams: $tagged of 5"
	[ "$badc" -eq 0 ] && pass "[$label] every checksum valid after forwarding" || fail "[$label] $badc bad checksums"

	section "[$label] counters: nothing oversize, nothing dropped"
	local st; st=$(api "$SOCK" http://x/v1/state/interfaces)
	ST="$st" python3 - "$label" <<PY && pass "[$label] rx-oversize, tx-oversize and tx-drops are zero on both ports" || fail "[$label] a port counted an oversize or a drop"
import json,os,sys
label=sys.argv[1]; d=json.loads(os.environ["ST"])
ifs=d.get("result",d) if isinstance(d,dict) else d
bad=0
for i in ifs:
    if i.get("name") not in ("${T}a","${T}b"): continue
    o=(i.get("rxOversize",0),i.get("txOversize",0),i.get("txDrops",0))
    print(f"  .... [{label}] {i['name']}: rx {i.get('rxPackets')} tx {i.get('txPackets')} rx-oversize/tx-oversize/tx-drops {o}")
    if any(o) or not i.get("rxPackets") or not i.get("txPackets"): bad=1
sys.exit(bad)
PY
	if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "[$label] panics nonzero"; else pass "[$label] panics counter is zero"; fi
	kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
	ip link del ${T}a 2>/dev/null; ip link del ${T}b 2>/dev/null
}

run_backend pktio  TERAPLANE_AFPACKET_PKTIO=1
run_backend native TERAPLANE_AFPACKET_PKTIO=0
finish
