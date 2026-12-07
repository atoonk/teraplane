#!/usr/bin/env bash
# 441 — jumbo on AF_XDP. An AF_XDP socket delivers one packet per UMEM chunk with 256 bytes of XDP
# headroom in front of it, so a 2048-byte chunk carries 1792 bytes: the old default could not even
# deliver mtu 1966 (a 1984-byte frame) -- the first run pins that hole closed (4096 chunks from
# mtu 1775 up). Above one 4096 chunk (3840 bytes) the socket is bound multi-buffer: the kernel
# chains descriptors, teraplane gathers them into one jumbo-tier buffer on receive and scatters on
# transmit, and in-place mode (pool = UMEM, one chunk per buffer) is declined for such a port.
# Runs at mtu 1966 (one chunk), 9216 single-queue and 9216 with two queues (the multi-queue open
# builds its socket options separately, and the shape that would otherwise run in-place).
# Then one port alone (the shape that runs in-place): a max-size ping answered on the same socket,
# in-place at 1966 and declined at 9216, read from the teraplane log since the state API has no mode
# field. Generic mode on veth: correctness only.
#
#   hostA 10.0.0.10 ─ e441a teraplane e441b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e441

run_shape() { # <label> <mtu> <queues> <ip-payload-size>
	local label="$1" mtu="$2" q="$3" ps="$4"
	local SOCK="$RUNDIR/$T-$label.sock"
	section "[$label] topology: afxdp generic, mtu $mtu, queues $q"
	nsadd $T-a; nsadd $T-b
	for x in a b; do
		ip link del ${T}$x 2>/dev/null
		ip link add ${T}$x numrxqueues $q numtxqueues $q type veth peer name eth0 netns $T-$x numrxqueues $q numtxqueues $q
		ip link set ${T}$x up; ethtool -K ${T}$x tx off rx off >/dev/null 2>&1; _LINK+=(${T}$x)
		innns $T-$x ethtool -K eth0 tx off rx off >/dev/null 2>&1
		innns $T-$x ip link set eth0 mtu $mtu up
	done
	innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
	innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
	innns $T-a ip -6 addr add 2001:db8:441:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:441:a::1
	innns $T-b ip -6 addr add 2001:db8:441:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:441:b::1
	local qline=""; [ "$q" -gt 1 ] && qline="queues $q;"
	cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afxdp; generic; $qline address 10.0.0.1/24; address 2001:db8:441:a::1/64; mtu $mtu; }
    ${T}b { driver afxdp; generic; $qline address 10.9.0.1/24; address 2001:db8:441:b::1/64; mtu $mtu; }
}
routing { table main { } }
CONF
	start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "[$label] teraplane start"; return; }
	sleep 2 # AF_XDP flaps the link on bind
	innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.0.0.10 >/dev/null 2>&1
	innns $T-a ping -6 -c1 -W1 2001:db8:441:b::10 >/dev/null 2>&1

	section "[$label] a full-mtu DF ping crosses whole each way, v4 and v6"
	local v4=$((ps - 28)) v6=$((ps - 48))
	expect_ok "[$label] hostA -> hostB v4 $ps-byte DF ping"  innns $T-a ping -c3 -i0.2 -W2 -M do -s $v4 10.9.0.10
	expect_ok "[$label] hostB -> hostA v4 $ps-byte DF ping"  innns $T-b ping -c3 -i0.2 -W2 -M do -s $v4 10.0.0.10
	expect_ok "[$label] hostA -> hostB v6 $ps-byte DF ping"  innns $T-a ping -6 -c3 -i0.2 -W2 -M do -s $v6 2001:db8:441:b::10
	expect_ok "[$label] hostB -> hostA v6 $ps-byte DF ping"  innns $T-b ping -6 -c3 -i0.2 -W2 -M do -s $v6 2001:db8:441:a::10
	local CAP="$RUNDIR/$label-b.pcap"; capture $T-b eth0 "udp port 6600" "$CAP"
	local IMAC; IMAC=$(cat /sys/class/net/${T}a/address)
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/UDP(sport=1,dport=6600)/Raw(bytes((i*131+7)&0xff for i in range($ps-28)))]*20, iface='eth0', inter=0.01, verbose=0)" 2>/dev/null
	sleep 0.5; stop_capture
	local dec; dec=$(tcpdump -vnr "$CAP" 2>/dev/null)
	local got full badc
	got=$(grep -c "10\.0\.0\.10\.1 > 10\.9\.0\.10\.6600" <<<"$dec"); full=$(grep -c "length $ps" <<<"$dec"); badc=$(grep -c "bad udp cksum" <<<"$dec")
	info "[$label] $ps-byte datagrams at hostB: $got of 20, at full length: $full, bad checksums: $badc"
	[ "$got" -eq 20 ] && [ "$full" -eq 20 ] && pass "[$label] all 20 max-size datagrams arrived whole" || fail "[$label] $got arrived, $full at full length"
	[ "$badc" -eq 0 ] && pass "[$label] checksums valid" || fail "[$label] $badc bad checksums"

	section "[$label] counters and mode"
	local st; st=$(api "$SOCK" http://x/v1/state/interfaces)
	ST="$st" python3 - "$label" "${T}a" "${T}b" <<PY && pass "[$label] rx-oversize, tx-oversize and tx-drops zero on both ports" || fail "[$label] a port counted an oversize or a drop"
import json,os,sys
label=sys.argv[1]; names=sys.argv[2:]; d=json.loads(os.environ["ST"])
ifs=d.get("result",d) if isinstance(d,dict) else d
bad=0
for i in ifs:
    if i.get("name") not in names: continue
    o=(i.get("rxOversize",0),i.get("txOversize",0),i.get("txDrops",0))
    print(f"  .... [{label}] {i['name']}: rx {i.get('rxPackets')} tx {i.get('txPackets')} rx-oversize/tx-oversize/tx-drops {o}")
    if any(o) or not i.get("rxPackets") or not i.get("txPackets"): bad=1
sys.exit(bad)
PY
	if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "[$label] panics nonzero"; else pass "[$label] panics counter is zero"; fi
	kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
	ip link del ${T}a 2>/dev/null; ip link del ${T}b 2>/dev/null
}

# One port only: this is the shape that runs in-place (pool = UMEM) when the frame fits a chunk,
# and must decline it when it does not. teraplane answers a max-size ping on the port itself, so the
# same socket gathers the request and scatters the reply.
run_single() { # <label> <mtu> <queues>
	local label="$1" mtu="$2" q="$3"
	local SOCK="$RUNDIR/$T-$label.sock"
	section "[$label] single port: afxdp generic, mtu $mtu, queues $q"
	nsadd $T-a
	ip link del ${T}a 2>/dev/null
	ip link add ${T}a numrxqueues $q numtxqueues $q type veth peer name eth0 netns $T-a numrxqueues $q numtxqueues $q
	ip link set ${T}a up; ethtool -K ${T}a tx off rx off >/dev/null 2>&1; _LINK+=(${T}a)
	innns $T-a ethtool -K eth0 tx off rx off >/dev/null 2>&1
	innns $T-a ip link set eth0 mtu $mtu up
	innns $T-a ip addr add 10.0.0.10/24 dev eth0
	local qline=""; [ "$q" -gt 1 ] && qline="queues $q;"
	cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces { ${T}a { driver afxdp; generic; $qline address 10.0.0.1/24; mtu $mtu; } }
routing { table main { } }
CONF
	start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "[$label] teraplane start"; return; }
	sleep 2
	innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
	expect_ok "[$label] hostA -> teraplane $mtu-byte DF ping answered on the same port" innns $T-a ping -c3 -i0.2 -W2 -M do -s $((mtu - 28)) 10.0.0.1
	if [ "$mtu" -gt 3822 ]; then
		grep -q "in-place mode declined" "$LASTLOG" && pass "[$label] in-place mode declined for the multi-buffer port (logged)" || fail "[$label] no 'in-place mode declined' line: a chained port must not run in-place"
		grep -q "in-place mode: " "$LASTLOG" && fail "[$label] the port opened in-place anyway" || pass "[$label] no in-place open on the multi-buffer port"
	else
		grep -q "in-place mode: " "$LASTLOG" && pass "[$label] one-chunk port runs in-place as before" || fail "[$label] expected in-place mode at mtu $mtu"
	fi
	kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
	ip link del ${T}a 2>/dev/null
}

run_shape one-chunk-1966 1966 1 1966
run_shape jumbo-9216    9216 1 9216
run_shape jumbo-9216-mq 9216 2 9216
run_single inplace-1966     1966 1
run_single inplace-9216     9216 1
run_single inplace-9216-mq  9216 2
finish
