#!/usr/bin/env bash
# 447 - GSO passthrough meets an egress that cannot take the super-frame.
#
# Two ways a passed-through chain goes wrong on a smaller or lesser egress,
# both found writing this lab:
#
# 1. The egress MTU. A jumbo host with TSO on hands the router 64 KiB
#    super-frames with gso_size 8960; passing that descriptor to a 1500-byte
#    egress would have the NIC cut 9000-byte segments onto a 1500-byte link.
#    The pass decision (gsoPassFits) includes the egress MTU: a super-frame
#    whose segments would not fit is software-segmented to the egress MTU.
#    Once PMTUD has shrunk the sender's MSS to 1448 the super-frames fit again
#    and pass through intact -- the term is exact, not a jumbo-wide off switch.
#
# 2. The egress offloads. An AF_PACKET port hands super-frames to the kernel
#    with PACKET_QDISC_BYPASS set, and on that path the kernel does NOT
#    segment in software: a super-frame the netdev cannot segment itself
#    (`ethtool -K tso off`, or a driver without TSO) is dropped, counted as the
#    device's tx_dropped. Before the fix every bulk TCP flow through such a
#    port collapsed to one MSS per RTO. The runner now reads the netdev's
#    tx-tcp-segmentation / tx-tcp6-segmentation / tx-udp-segmentation at open
#    and passes only the types the device takes; the rest are cut here.
#
# A veth peer never cuts a GSO skb (the receiver takes it whole, whatever its
# gso_size), so for part 1 the proof is the router's own cut: before the first
# Frag Needed reaches hostA every frame at hostB is <= 1514 bytes, and after
# PMTUD the 1448-byte super-frames arrive intact. Part 2 has the wire truth
# directly: nothing but <= 1514-byte frames, the transfer completes, no drops.
#
#   hostA 10.47.0.10 (mtu 9000, tso on) --e447ha[9000]-- Teraplane --e447hb[1500]-- hostB 10.48.0.10 (mtu 9000, gro off)
source "$(dirname "$0")/../lib/common.sh"
T=e447
SOCK="$RUNDIR/$T.sock"

section "Topology (host links keep their offloads ON)"
nsadd $T-ha; nsadd $T-hb
for side in ha hb; do
	ip link del ${T}$side 2>/dev/null
	ip link add ${T}$side type veth peer name eth0 netns $T-$side
	ip link set ${T}$side up
	innns $T-$side ip link set eth0 up
	innns $T-$side ip link set lo up
	innns $T-$side ethtool -K eth0 tso on gso on gro on >/dev/null 2>&1
	_LINK+=(${T}$side)
done
ip link set ${T}ha mtu 9000; innns $T-ha ip link set eth0 mtu 9000
# hostB is a jumbo host too (it advertises MSS 8960), on a 1500 link out of the
# router: two jumbo LANs joined by a 1500 core. That is what makes hostA's
# super-frames carry gso_size 8960 -- with hostB at 1500 the MSS negotiation
# would clamp the segments to 1460 and the router would never have to cut.
innns $T-hb ip link set eth0 mtu 9000
innns $T-hb ethtool -K eth0 gro off >/dev/null 2>&1 # what arrives is what the capture shows
innns $T-ha ip addr add 10.47.0.10/24 dev eth0; innns $T-ha ip route add default via 10.47.0.1
innns $T-hb ip addr add 10.48.0.10/24 dev eth0; innns $T-hb ip route add default via 10.48.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}ha { driver afpacket; address 10.47.0.1/24; mtu 9000; }
    ${T}hb { driver afpacket; address 10.48.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
expect_ping "hostA -> hostB" $T-ha 10.48.0.10

gso_segmented() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="gso" && $2=="segmented" {print $3}'; }
# bulk <from-ns> <from-ip> <to-ns> <to-ip> <bytes> <port> -> sender line; receiver line in $RUNDIR/rx-<port>.out
bulk() {
	local fns=$1 fip=$2 tns=$3 tip=$4 size=$5 port=$6
	innns $tns python3 - "$tip" "$port" "$size" >"$RUNDIR/rx-$port.out" 2>&1 <<'PYEOF' &
import socket, sys
ip, port, want = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((ip, port)); s.listen(1); s.settimeout(30)
c, _ = s.accept(); c.settimeout(30)
got = 0
while got < want:
    b = c.recv(1 << 20)
    if not b: break
    got += len(b)
print("received", got)
PYEOF
	local rxpid=$!
	sleep 0.5
	innns $fns timeout 25 python3 - "$tip" "$port" "$size" <<'PYEOF'
import socket, sys, time
ip, port, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
buf = bytes(1 << 20)
s = socket.create_connection((ip, port), timeout=10)
t0 = time.time(); sent = 0
while sent < size:
    s.sendall(buf); sent += len(buf)
s.close()
dt = time.time() - t0
print(f"sent {sent} bytes in {dt:.2f}s = {sent*8/dt/1e6:.0f} Mbit/s")
PYEOF
	local rcv=$?
	wait $rxpid 2>/dev/null
	return $rcv
}
# transfer <port> <label>: 32 MiB hostA -> hostB, asserting completion.
SIZE=$((32 * 1024 * 1024))
transfer() {
	local port=$1 label=$2 out rcv
	out=$(bulk $T-ha 10.47.0.10 $T-hb 10.48.0.10 $SIZE $port); rcv=$?
	echo "  sender:   $out"; echo "  receiver: $(cat "$RUNDIR/rx-$port.out")"
	[ $rcv -eq 0 ] && pass "bulk TCP hostA -> hostB completed, $label ($out)" || fail "bulk TCP hostA -> hostB did not complete in 25s, $label"
	grep -q "received $SIZE" "$RUNDIR/rx-$port.out" && pass "receiver got every byte" || fail "receiver short: $(cat "$RUNDIR/rx-$port.out")"
}
# frame lengths at hostB, one per line
frames() { tcpdump -n -e -r "$1" 2>/dev/null | grep -oE "length [0-9]+:" | grep -oE "[0-9]+"; }

section "jumbo TSO sender -> 1500 egress (netdev TSO on): the router cuts what would not fit"
b0=$(gso_segmented)
# Two captures. At hostA, its own super-frames and the Frag Needed share one
# tap, so the super-frames it sent BEFORE the ICMP arrived are known: those
# carry gso_size 8960. At hostB, what the router made of them is either the
# cut (<= 1514-byte frames) or the super-frame itself. Linux answers the Frag
# Needed by retransmitting everything outstanding at the new MSS, over the
# same byte ranges, so the two are told apart by IP ID (see the judge).
ip netns exec $T-ha tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/at-a.pcap" "tcp or icmp" >/dev/null 2>&1 & APID=$!
capture $T-hb eth0 "tcp and src 10.47.0.10" "$RUNDIR/to-b.pcap"
transfer 5447 "netdev TSO on"
stop_capture; kill $APID; wait $APID 2>/dev/null
b1=$(gso_segmented)
[ "${b1:-0}" -gt "${b0:-0}" ] && pass "gso segmented counter rose (${b0:-0} -> $b1): super-frames with gso_size 8960 were cut to the 1500 egress" || fail "gso segmented did not move (${b0:-0} -> ${b1:-0}): the 8960-gso super-frames were passed to the 1500 egress"
fn=$(tcpdump -n -r "$RUNDIR/at-a.pcap" 2>/dev/null | grep -c "unreachable - need to frag (mtu 1500)")
[ "$fn" -ge 1 ] && pass "$fn Frag Needed (mtu 1500) reached hostA: PMTUD shrinks the MSS after the first cuts" || fail "no Frag Needed at hostA"
python3 - "$RUNDIR/at-a.pcap" "$RUNDIR/to-b.pcap" <<'PY' && pass "the gso_size-8960 super-frames arrived at hostB as <= 1514-byte frames; after PMTUD the 1448-byte ones pass through intact" || fail "frame sizes at hostB (see above)"
import re, subprocess, sys
def frames(pcap):
    txt = subprocess.run(["tcpdump", "-n", "-e", "-tt", "-S", "-v", "-r", pcap], capture_output=True, text=True).stdout
    recs = []
    for l in txt.splitlines():
        if l[:1].isspace() and recs: recs[-1] += " " + l.strip()
        else: recs.append(l)
    out = []
    for r in recs:
        m = re.match(r"^(?P<t>[0-9.]+) .*? length (?P<len>\d+): \(.*? id (?P<id>\d+), .*?\) (?P<src>[0-9.]+) > (?P<dst>[0-9.]+): (?P<rest>.*)$", r)
        if not m:
            continue
        d = {"t": float(m["t"]), "len": int(m["len"]), "id": int(m["id"]), "src": m["src"], "dst": m["dst"],
             "icmp": "need to frag (mtu 1500)" in m["rest"]}
        s = re.search(r"seq (\d+):(\d+)", m["rest"])
        if s: d["a"], d["b"] = int(s[1]), int(s[2])
        out.append(d)
    return out
ata = frames(sys.argv[1]); atb = frames(sys.argv[2])
ticmp = min((f["t"] for f in ata if f["icmp"]), default=None)
if ticmp is None: print("  no Frag Needed at hostA"); sys.exit(1)
data = [f for f in ata if not f["icmp"] and f["src"].startswith("10.47.0.10.") and "a" in f]
pre = [f for f in data if f["t"] < ticmp and f["len"] > 9014]   # gso_size 8960 super-frames
lone = [f for f in data if f["t"] < ticmp and f["len"] == 9014]  # the packet that drew the Frag Needed
if not pre or not lone: print("  nothing to judge: hostA sent no jumbo super-frame, or no lone 9000-byte packet, before PMTUD"); sys.exit(1)
# IP IDs: Linux numbers DF TCP packets from a per-socket counter, one per
# segment, so everything hostA sent after the Frag Needed (its retransmission
# of the same bytes at the new MSS) carries an id past the lone packet's.
# Wrap-safe: ids within 32768 before the lone one are "before".
loneid = lone[0]["id"]
before = lambda i: (loneid - i) % 65536 < 32768
inpre = lambda f: any(p["a"] <= f["a"] < p["b"] for p in pre)
cut = [f for f in atb if "a" in f and inpre(f) and before(f["id"]) and f["len"] <= 1514]
passed = [f for f in atb if "a" in f and inpre(f) and before(f["id"]) and f["len"] > 1514]
later = [f for f in atb if "a" in f and not before(f["id"]) and f["len"] > 1514]
print(f"  hostA before the Frag Needed: {len(pre)} super-frames (gso_size 8960, {sum(p['len'] for p in pre)} bytes), then a lone {lone[0]['len']}-byte packet (ip id {loneid})")
print(f"  at hostB from those super-frames: {len(cut)} frames <= 1514 bytes, {len(passed)} larger; {len(later)} super-frames sent after PMTUD (passthrough)")
ok = True
if passed: print(f"  a gso_size-8960 super-frame reached the 1500 side intact ({', '.join(str(f['len']) for f in passed)} bytes): the pass decision ignored the egress MTU"); ok = False
if len(cut) < 4: print("  too few cut segments to say the router segmented them"); ok = False
if not later: print("  no super-frame after PMTUD: passthrough did not resume for segments that fit"); ok = False
sys.exit(0 if ok else 1)
PY

section "1500 GRO sender -> 9000 egress: the ordinary passthrough still rides"
# hostB's interface is at 9000 on a 1500 link (see the topology), so it has to
# be told what the link carries. Left alone it sends 8948-byte segments: the
# veth takes them inside a super-frame and drops each one sent on its own,
# with no error back. Kernels up to 6.12 got the transfer through all the same;
# on 7.0 the connection stalls on the first lone packet and is aborted.
innns $T-hb ip route add 10.47.0.10/32 via 10.48.0.1 mtu 1500
b0=$(gso_segmented)
out=$(bulk $T-hb 10.48.0.10 $T-ha 10.47.0.10 $SIZE 5448); rcv=$?
innns $T-hb ip route del 10.47.0.10/32
echo "  sender:   $out"; echo "  receiver: $(cat "$RUNDIR/rx-5448.out")"
[ $rcv -eq 0 ] && pass "bulk TCP hostB -> hostA completed ($out)" || fail "reverse bulk TCP did not complete in 25s"
grep -q "received $SIZE" "$RUNDIR/rx-5448.out" && pass "receiver got every byte" || fail "receiver short: $(cat "$RUNDIR/rx-5448.out")"
b1=$(gso_segmented)
[ "${b1:-0}" -eq "${b0:-0}" ] && pass "gso segmented unchanged ($b1): 1500-byte segments fit the 9000 egress and passed through" || fail "the router segmented frames that fit ($b0 -> $b1)"

section "healthy (TSO on)"
export ST=$(api "$SOCK" http://x/v1/state/interfaces)
python3 - <<'PY' && pass "no oversize/drop counters on the ports" || fail "port counters"
import json, os, sys
ifs = json.loads(os.environ["ST"])["result"]
bad = 0
for i in ifs:
    if not i["name"].startswith("e447"): continue
    print(f"  {i['name']}: mtu={i.get('mtu')} rx={i.get('rxPackets',0)} tx={i.get('txPackets',0)} rxOversize={i.get('rxOversize',0)} txOversize={i.get('txOversize',0)} txDrops={i.get('txDrops',0)}")
    if i.get("rxOversize",0) or i.get("txOversize",0) or i.get("txDrops",0): bad += 1
sys.exit(1 if bad else 0)
PY

section "the 1500 netdev loses TSO (ethtool -K tso off): the port passes no TCP chain, the router cuts every one"
kill -TERM $LASTPID; wait $LASTPID 2>/dev/null
ethtool -K ${T}hb tso off >/dev/null 2>&1
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane restart"; finish; exit 1; }
sleep 0.5
grep -q "GSO passthrough narrowed.*interface=${T}hb.*tx-tcp-segmentation" "$LASTLOG" && pass "teraplane logged the narrowed passthrough on ${T}hb with the ethtool remedy" || fail "no narrowed-passthrough log line for ${T}hb"
expect_ping "hostA -> hostB" $T-ha 10.48.0.10
b0=$(gso_segmented)
capture $T-hb eth0 "tcp and src 10.47.0.10" "$RUNDIR/to-b2.pcap"
transfer 5449 "netdev TSO off"
stop_capture
b1=$(gso_segmented)
frames "$RUNDIR/to-b2.pcap" >"$RUNDIR/to-b2.txt"
maxlen=$(sort -n "$RUNDIR/to-b2.txt" | tail -1); total=$(wc -l <"$RUNDIR/to-b2.txt")
full=$(grep -cx 1514 "$RUNDIR/to-b2.txt")
[ -n "$maxlen" ] && [ "$maxlen" -le 1514 ] && pass "largest frame at hostB is $maxlen bytes (<= 1514) over $total frames" || fail "a ${maxlen:-?}-byte frame reached hostB through a netdev without TSO"
[ "$full" -ge 1000 ] && pass "$full full-size 1514-byte segments: every super-frame was cut here, none handed to the kernel" || fail "only $full 1514-byte frames"
[ "${b1:-0}" -ge $((${b0:-0} + 100)) ] && pass "gso segmented ${b0:-0} -> $b1: the whole transfer was segmented in software" || fail "gso segmented ${b0:-0} -> ${b1:-0}"
kdrop=$(ip -s -s link show ${T}hb | awk '/TX:/{getline; print $4}')
[ "$kdrop" = 0 ] && pass "kernel tx_dropped on ${T}hb is 0: nothing the netdev could not segment reached it" || fail "kernel tx_dropped on ${T}hb is $kdrop: super-frames were handed to a netdev without TSO"
export ST=$(api "$SOCK" http://x/v1/state/interfaces)
python3 - <<'PY' && pass "no transmit drops on the ports" || fail "port counters"
import json, os, sys
ifs = json.loads(os.environ["ST"])["result"]
bad = 0
for i in ifs:
    if not i["name"].startswith("e447"): continue
    print(f"  {i['name']}: rx={i.get('rxPackets',0)} tx={i.get('txPackets',0)} txDrops={i.get('txDrops',0)}")
    if i.get("rxOversize",0) or i.get("txOversize",0) or i.get("txDrops",0): bad += 1
sys.exit(1 if bad else 0)
PY
if rc "$SOCK" show counters 2>/dev/null | grep -q "gso drop bad-frame"; then fail "gso bad-frame drops reported"; else pass "no gso bad-frame drops"; fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
