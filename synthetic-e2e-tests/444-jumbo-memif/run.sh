#!/usr/bin/env bash
# 444 — jumbo over memif. A memif buffer is the unit a frame must fit on transmit (v1 does not chain on
# TX), so a 9000-byte MTU needs `buffer-size 10240` on the master AND the same on the peer: the
# default 2048 at mtu 9000 is refused at validation, not discovered as a counted drop. With 10240 on
# both sides a 9000-byte packet crosses whole in each direction: peer -> teraplane -> hostA on the wire at
# full length with a valid checksum, and hostA -> teraplane -> peer read back from the ring byte-for-byte.
# The protocol never negotiates buffer sizes (a mismatched peer is a misconfiguration nobody can
# detect from the ring), so the receive-side chain reassembly is covered by internal/memif's unit
# tests, not here. The memif interface's own mtu is still the egress check: 9100 bytes toward the
# peer draws Frag Needed 9000. m0 is routed only while a peer is connected (its link is the peer),
# so every check toward the peer has one connected first.
#
#   hostA 10.0.0.10 ─ e444a teraplane m0 (memif master 10.2.0.1) ═ shm ═ memif-peer 10.2.0.100
source "$(dirname "$0")/../lib/common.sh"
T=e444
SOCK="$RUNDIR/$T.sock"
MSOCK="$RUNDIR/m0.sock"
MMAC=02:44:00:00:00:01; PMAC=02:44:00:00:00:02
PEER="$BIN/memif-peer"
[ -x "$PEER" ] || { echo "SKIP: $PEER not built (make build)"; exit 77; }

section "the default 2048-byte memif buffer at mtu 9000 is refused at validation"
cat >"$RUNDIR/bad.conf" <<CONF
system { hostname $T; }
interfaces { m0 { driver memif; memif { socket $MSOCK; id 0; role master; mode ethernet; } mac $MMAC; address 10.2.0.1/24; mtu 9000; } }
routing { table main { } }
CONF
expect_reject_config "memif buffer-size 2048 cannot carry mtu 9000" "$RUNDIR/bad.conf" "buffer-size|buffer"

section "Topology (memif master buffer-size 10240 at mtu 9000, hostA on a 9216 port)"
nsadd $T-a; vlink ${T}a $T-a eth0
ip link set ${T}a mtu 9216; innns $T-a ip link set eth0 mtu 9216
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; mtu 9216; }
    m0 { driver memif; memif { socket $MSOCK; id 0; role master; mode ethernet; ring-size 1024; buffer-size 10240; } mac $MMAC; address 10.2.0.1/24; mtu 9000; }
}
routing { table main { } neighbor 10.2.0.100 $PMAC; }
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
HAMAC=$(innns $T-a cat /sys/class/net/eth0/address)
# a 9000-byte IPv4/UDP packet from the peer to hostA, payload byte i = (i*13+5)&0xff
FRAME=$(python3 -c "
from scapy.all import *
p=Ether(src='$PMAC',dst='$MMAC')/IP(src='10.2.0.100',dst='10.0.0.10',ttl=64)/UDP(sport=4444,dport=6600)/Raw(bytes((i*13+5)&0xff for i in range(8972)))
print(bytes(p).hex())")
[ ${#FRAME} -eq $((9014*2)) ] && pass "built a 9014-byte frame for injection" || fail "frame is ${#FRAME} hex chars"

section "peer -> teraplane -> hostA: five 9000-byte packets arrive whole (one 10240-byte buffer each)"
CAP="$RUNDIR/a.pcap"; capture $T-a eth0 "udp port 6600" "$CAP"
"$PEER" -socket "$MSOCK" -id 0 -buffer-size 10240 -inject "$FRAME" -count 5 -recv 500ms >"$RUNDIR/peer1.out" 2>"$RUNDIR/peer1.err"
grep -q "injected 5" "$RUNDIR/peer1.err" && pass "the peer connected and injected 5 frames" || fail "peer: $(cat "$RUNDIR/peer1.err")"
sleep 0.3; stop_capture
DEC=$(tcpdump -n -v -r "$CAP" 2>/dev/null)
N=$(grep -c "10\.2\.0\.100\.4444 > 10\.0\.0\.10\.6600" <<<"$DEC"); F=$(grep -c "length 9000" <<<"$DEC"); BAD=$(grep -c "bad udp cksum" <<<"$DEC")
info "at hostA: $N datagrams, $F at IP length 9000, $BAD bad checksums"
[ "$N" -eq 5 ] && [ "$F" -eq 5 ] && pass "all 5 jumbos reached hostA at full length" || fail "$N arrived, $F at full length"
[ "$BAD" -eq 0 ] && pass "checksums valid (payload intact)" || fail "$BAD bad checksums"
grep -q "ttl 63" <<<"$DEC" && pass "the packets were routed (TTL 64 -> 63)" || fail "TTL not decremented"

# m0 is routed only while a peer is connected, and from the up hold (1 s) after
# it connects: its connected 10.2.0.0/24 is not in the table before that.
m0_routed() {
	rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c '
import json,sys
sys.exit(0 if any(i["name"] == "m0" and i.get("eligible") for i in json.load(sys.stdin)) else 1)'
}

section "hostA -> teraplane -> peer: five 9000-byte packets read back from the ring byte-for-byte"
"$PEER" -socket "$MSOCK" -id 0 -buffer-size 10240 -recv 5s >"$RUNDIR/peer2.out" 2>"$RUNDIR/peer2.err" &
PPID2=$!; _PIDS+=("$PPID2")
expect_eventually "m0 is routed once the peer is connected" 3 m0_routed
innns $T-a python3 -c "
from scapy.all import *
p=IP(src='10.0.0.10',dst='10.2.0.100')/UDP(sport=6601,dport=4444)/Raw(bytes((i*7+3)&0xff for i in range(8972)))
send([p]*5, inter=0.05, verbose=0)" 2>/dev/null
wait "$PPID2" 2>/dev/null
python3 - "$RUNDIR/peer2.out" "$PMAC" "$MMAC" <<'PY' && pass "the peer received 5 frames of 9014 bytes with the exact payload, addressed to its MAC" || fail "peer readback mismatch: $(cat "$RUNDIR/peer2.err" | tail -1)"
import sys
lines=[l.strip() for l in open(sys.argv[1]) if l.strip()]
want=bytes((i*7+3)&0xff for i in range(8972))
pm=bytes.fromhex(sys.argv[2].replace(':','')); mm=bytes.fromhex(sys.argv[3].replace(':',''))
good=0
for l in lines:
    b=bytes.fromhex(l)
    if len(b)!=9014: print(f"  .... frame of {len(b)} bytes"); continue
    if b[0:6]!=pm or b[6:12]!=mm: print("  .... wrong MACs"); continue
    if b[14+20+8:]!=want: print("  .... payload differs"); continue
    good+=1
print(f"  .... peer read {len(lines)} frames, {good} exact 9014-byte matches")
sys.exit(0 if good==5 else 1)
PY

section "the memif egress MTU is enforced: a 9100-byte DF packet toward the peer draws Frag Needed 9000"
"$PEER" -socket "$MSOCK" -id 0 -buffer-size 10240 -recv 4s >/dev/null 2>&1 &
PPID3=$!; _PIDS+=("$PPID3")
expect_eventually "m0 is routed again with a peer" 3 m0_routed
CAPP="$RUNDIR/pmtu.pcap"; capture $T-a eth0 "icmp" "$CAPP"
innns $T-a ping -c2 -i0.3 -W1 -M do -s 9072 10.2.0.100 >/dev/null 2>&1; sleep 0.3; stop_capture
wait "$PPID3" 2>/dev/null
pcap_has "hostA receives Frag Needed naming the memif interface's mtu 9000" "$CAPP" "need to frag \(mtu 9000\)"
export ST=$(api "$SOCK" http://x/v1/state/interfaces)
python3 - <<'PY' && pass "m0: no rx-drops, no tx-drops, rx and tx both moved" || fail "m0 counted a drop or an oversize (see the line above)"
import json,os,sys
d=json.loads(os.environ["ST"]); ifs=d.get("result",d) if isinstance(d,dict) else d
m=[i for i in ifs if i.get("name")=="m0"][0]
print(f"  .... m0: rx {m.get('rxPackets')} tx {m.get('txPackets')} txDrops {m.get('txDrops',0)} rxDrops {m.get('rxDrops',0)} rxOversize {m.get('rxOversize',0)}")
sys.exit(0 if m.get("rxPackets") and m.get("txPackets") and not m.get("txDrops") and not m.get("rxDrops") and not m.get("rxOversize") else 1)
PY

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
