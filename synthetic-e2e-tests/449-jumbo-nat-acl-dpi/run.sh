#!/usr/bin/env bash
# 449 - Jumbo frames through the head-only nodes: CGNAT, ACL and (when the
# binary carries a classifier) DPI. NAT rewrites addresses and ports in the
# head and folds the change into the L4 checksum incrementally; the ACL and
# the classifier read the head; none of them may touch or truncate the
# 9000-byte payload behind it. Everything is asserted on the wire at the far
# host: full length, valid checksum, the translated address, and a TCP
# transfer that the receiving kernel would drop on any checksum error.
#
#   sub 100.64.0.10 (9216) - e449i (nat inside, acl in) teraplane e449w (nat outside, acl out) - wan 203.0.113.2 (9216)
#                            pool 198.51.100.64/29, everything at 9000
source "$(dirname "$0")/../lib/common.sh"
T=e449
SOCK="$RUNDIR/$T.sock"
HAS_DPI=0; grep -qa ndpi_finalize_initialization "$TERAPLANE" 2>/dev/null && HAS_DPI=1

section "Topology"
nsadd $T-s; nsadd $T-w
vlink ${T}i $T-s eth0; vlink ${T}w $T-w eth0
innns $T-s ip addr add 100.64.0.10/24 dev eth0; innns $T-s ip route add default via 100.64.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
innns $T-s ip link set eth0 mtu 9216; innns $T-w ip link set eth0 mtu 9216
# tso stays on at the sub: the router must carry jumbo super-frames through NAT as well as plain jumbo frames
DPI_SYS=""; DPI_TERMS=""
if [ $HAS_DPI = 1 ]; then
	cat >"$RUNDIR/protos.txt" <<'EOP'
host:"teraplane-e2e.test"@TeraplaneE2E
EOP
	DPI_SYS="flows { enable; } dpi { enable; packet-budget 8; classify-timeout 2; protocols-file $RUNDIR/protos.txt; }"
	DPI_TERMS="term app-seen { protocol tcp; destination-port 8080; application teraplanee2e; count app-seen; action permit; }
        term app-deny { protocol tcp; destination-port 8081; application teraplanee2e; count app-deny; action deny; }"
fi
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; $DPI_SYS }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/24;  mtu 9000; nat inside;  ingress-acl sub-in; }
    ${T}w { driver afpacket; address 203.0.113.1/30; mtu 9000; nat outside; egress-acl wan-out; }
}
acl {
    filter sub-in {
        term allowed { protocol udp; destination-port 6600; count allowed; action permit; }
        term blocked { protocol udp; destination-port 6601; count blocked; action deny; }
        $DPI_TERMS
        default-action permit;
    }
    filter wan-out {
        term no-9 { protocol udp; destination-port 9; count no-9; action deny; }
        default-action permit;
    }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat subs { from 100.64.0.0/10; pool public; }
    timeouts { udp 300; icmp 60; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
sleep 0.5
innns $T-s ping -c1 -W1 100.64.0.1 >/dev/null 2>&1; innns $T-w ping -c1 -W1 203.0.113.1 >/dev/null 2>&1
innns $T-w ip route add 198.51.100.64/29 via 203.0.113.1
IMAC=$(cat /sys/class/net/${T}i/address)

section "9000-byte ICMP through CGNAT"
expect_ping "sub -> wan (warm-up, translated)" $T-s 203.0.113.2
expect_ok "sub -> wan 9000-byte DF ping through the NAT" innns $T-s ping -c3 -i0.2 -W2 -M do -s 8972 203.0.113.2
o=$(ping_df $T-s -c 2 -i 0.2 -W 1 -s 8976 203.0.113.2 2>&1)
echo "$o" | grep -q "Frag needed and DF set (mtu = 9000)" && pass "9004-byte DF ping draws Frag Needed mtu 9000 back to the subscriber" || { fail "9004 through the NAT: no Frag Needed"; echo "$o" | sed 's/^/  /' | tail -3; }
ext=$(rc "$SOCK" -json show nat sessions 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); ss=d if isinstance(d,list) else d.get("sessions",[])
print(sorted({s.get("external",s.get("External","")).split(":")[0] for s in ss if "100.64.0.10" in json.dumps(s)})[:1][0] if ss else "")' 2>/dev/null)
info "subscriber 100.64.0.10 translates to: ${ext:-?}"
# The probe above needed the subscriber ABOVE the router's MTU (a 9004-byte
# packet at a 9000 netdev fails locally with EMSGSIZE). From here the
# subscriber sits at 9000 like a real access port would; the Frag Needed
# it just received also left a PMTU cache entry, which goes with it.
innns $T-s ip link set eth0 mtu 9000; innns $T-s ip route flush cache

section "9000-byte UDP through CGNAT + ingress ACL: translated, full length, checksum valid"
CW="$RUNDIR/wan.pcap"; capture $T-w eth0 "udp" "$CW"
b_allowed=$(acl_hits "$SOCK" allowed); b_blocked=$(acl_hits "$SOCK" blocked)
# 9000-byte IP datagrams: 20 + 8 + 8972, a payload the far side can verify
innns $T-s python3 -c "
from scapy.all import *
pl = bytes((i*131+7)&0xff for i in range(8972))
sendp([Ether(dst='$IMAC')/IP(src='100.64.0.10',dst='203.0.113.2')/UDP(sport=40000+i,dport=6600)/Raw(pl) for i in range(20)], iface='eth0', inter=0.01, verbose=0)
sendp([Ether(dst='$IMAC')/IP(src='100.64.0.10',dst='203.0.113.2')/UDP(sport=41000+i,dport=6601)/Raw(pl) for i in range(5)], iface='eth0', inter=0.01, verbose=0)
" 2>/dev/null
sleep 0.6; stop_capture
dec=$(tcpdump -vnr "$CW" 2>/dev/null)
n_ok=$(grep -cE "198\.51\.100\.(6[4-9]|7[01])\.[0-9]+ > 203\.0\.113\.2\.6600" <<<"$dec"); n_full=$(grep -cE ", length 9000\)" <<<"$dec"); n_priv=$(grep -c "100\.64\.0\.10" <<<"$dec"); n_bad=$(grep -c "bad udp cksum" <<<"$dec"); n_blk=$(grep -c "\.6601" <<<"$dec")
info "at wan: $n_ok translated datagrams to 6600 ($n_full at 9000 bytes), $n_priv untranslated, $n_bad bad checksums, $n_blk to the denied port"
[ "$n_ok" -eq 20 ] && pass "all 20 jumbo datagrams reached the wan from a pool address" || fail "translated jumbo datagrams at wan: $n_ok of 20"
[ "$n_full" -eq 20 ] && pass "every one at its full 9000 bytes (NAT rewrote the head only)" || fail "full-length datagrams: $n_full of 20"
[ "$n_bad" -eq 0 ] && pass "every UDP checksum valid after the NAT's incremental update on a jumbo" || fail "$n_bad bad checksums after NAT"
[ "$n_priv" -eq 0 ] && pass "nothing leaked untranslated" || fail "$n_priv datagrams with the private source at the wan"
[ "$n_blk" -eq 0 ] && pass "the jumbo datagrams to port 6601 were denied by the ingress ACL" || fail "$n_blk denied jumbo datagrams reached the wan"
expect_acl_hit "the permit term counted 20 jumbo datagrams" "$SOCK" allowed "$b_allowed"
expect_acl_hit "the deny term counted the 5 jumbo datagrams" "$SOCK" blocked "$b_blocked"
python3 - <<PY | grep -q "^payload ok" && pass "the payload arrived byte-exact (pattern verified over all 8972 bytes)" || fail "payload corrupted through NAT"
import subprocess
from scapy.all import rdpcap, UDP, Raw
want = bytes((i*131+7)&0xff for i in range(8972))
pk = [p for p in rdpcap("$CW") if UDP in p and p[UDP].dport == 6600]
print("payload ok" if pk and all(bytes(p[Raw].load) == want for p in pk) else "payload BAD")
PY

section "9000-byte UDP replies come back through the NAT to the subscriber"
CS="$RUNDIR/sub.pcap"; capture $T-s eth0 "udp and dst port 6600" "$CS"
# The wan server must be bound before the subscriber speaks: a hello that
# reaches a closed port is answered with Port Unreachable and nothing else, and
# both ends then wait out their timeouts.
innns $T-w python3 - >"$RUNDIR/wan-srv.out" 2>&1 <<'PY' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("203.0.113.2", 6600)); s.settimeout(8)
d, a = s.recvfrom(65535)
print(f"wan server: got {d!r} from {a[0]}:{a[1]}, replying 8972 bytes")
s.sendto(bytes((i*131+7)&0xff for i in range(8972)), a)
PY
SRVPID=$!
wan_bound() { innns $T-w ss -Hlun | grep -q '203\.0\.113\.2:6600 '; }
wait_for 5 wan_bound || info "the wan server did not bind 203.0.113.2:6600 within 5s"
innns $T-s python3 - >"$RUNDIR/sub-rx.out" 2>&1 <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("100.64.0.10", 6600)); s.settimeout(8)
s.sendto(b"hello", ("203.0.113.2", 6600))
try:
    d, a = s.recvfrom(65535)
    print("reply", len(d), "from", a[0], "ok" if d == bytes((i*131+7)&0xff for i in range(8972)) else "BAD")
except Exception as e:
    print("no reply:", e)
PY
wait $SRVPID; stop_capture
sed 's/^/  /' "$RUNDIR/wan-srv.out"
cat "$RUNDIR/sub-rx.out" | sed 's/^/  /'
grep -q "reply 8972 from 203.0.113.2 ok" "$RUNDIR/sub-rx.out" && pass "the 8972-byte reply was translated back and arrived intact at the subscriber" || fail "inbound jumbo through the NAT: $(cat "$RUNDIR/sub-rx.out")"

section "the wan's PMTUD works through the NAT: a 1500 subscriber port behind the 9000 uplink"
# Lowering an MTU is live. The wan host answers the subscriber's flow with
# 9000-byte DF datagrams; the inside egress now refuses them, and the Frag
# Needed the router raises has to quote the tuple the wan sent to (the pool
# mapping), not the restored private destination, or the wan's kernel can
# match it to nothing it has and never learns the path MTU (the router's own
# error takes the RFC 5508 translation an inside host's error would).
rc "$SOCK" set interfaces ${T}i mtu 1500 >/dev/null 2>&1 && rc "$SOCK" commit >/dev/null 2>&1 && pass "inside port lowered to mtu 1500 live" || fail "live mtu 1500 on the inside port"
innns $T-w ip route flush cache
CP="$RUNDIR/pmtu.pcap"; capture $T-w eth0 "icmp" "$CP"
# The wan end is bound before the subscriber speaks, as above.
innns $T-w python3 - >"$RUNDIR/wan-tx2.out" 2>&1 <<'PY2' &
import socket, time, errno
IP_MTU_DISCOVER, IP_PMTUDISC_DO, IP_MTU = 10, 2, 14
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("203.0.113.2", 6602)); s.settimeout(8)
d, a = s.recvfrom(65535); s.connect(a)
s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
print("peer", a[0], a[1])
def send(label, n):
    try:
        s.send(bytes(n)); print(label, "sent")
    except OSError as e:
        print(label, "err", errno.errorcode.get(e.errno, e.errno))
    print("IP_MTU", s.getsockopt(socket.IPPROTO_IP, IP_MTU))
send("first-8972", 8972); time.sleep(0.5)
send("second-8972", 8972)
# the ICMP's EMSGSIZE is also reported once as a hard error on a later call
send("1400", 1400); send("1400-again", 1400)
PY2
SRVPID=$!
wan_bound2() { innns $T-w ss -Hlun | grep -q '203\.0\.113\.2:6602 '; }
wait_for 5 wan_bound2 || info "the wan end did not bind 203.0.113.2:6602 within 5s"
innns $T-s python3 - >"$RUNDIR/sub-rx2.out" 2>&1 <<'PY2'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("100.64.0.10", 6602)); s.settimeout(8)
s.sendto(b"hello", ("203.0.113.2", 6602))
got = []
try:
    while True:
        d, a = s.recvfrom(65535); got.append(len(d))
        if len(d) == 1400: break
except Exception as e:
    pass
print("got", got)
PY2
wait $SRVPID; stop_capture
sed 's/^/  wan: /' "$RUNDIR/wan-tx2.out"; sed 's/^/  sub: /' "$RUNDIR/sub-rx2.out"
extp=$(awk '$1=="peer"{print $2"."$3}' "$RUNDIR/wan-tx2.out")
grep -q "first-8972 sent" "$RUNDIR/wan-tx2.out" && grep -q "second-8972 err EMSGSIZE" "$RUNDIR/wan-tx2.out" && grep -q "IP_MTU 1500" "$RUNDIR/wan-tx2.out" && pass "the wan's first 9000-byte DF datagram left, the second was refused locally: it learned mtu 1500 from the router's Frag Needed" || fail "the wan did not learn the path MTU through the NAT"
grep -q "1400.* sent" "$RUNDIR/wan-tx2.out" && grep -q "got \[.*1400" "$RUNDIR/sub-rx2.out" && pass "a datagram under the learned MTU reached the subscriber" || fail "the sub-MTU datagram did not arrive"
pm=$(innns $T-w ip route get ${extp%.*} | grep -oE "mtu [0-9]+" | head -1)
[ "$pm" = "mtu 1500" ] && pass "the wan's route cache toward the mapping ${extp%.*} says $pm" || fail "wan PMTU cache toward ${extp%.*}: '${pm:-none}'"
dec=$(tcpdump -vnr "$CP" 2>/dev/null)
grep -q "need to frag (mtu 1500)" <<<"$dec" && pass "the wan saw Frag Needed mtu 1500" || { fail "no Frag Needed at the wan"; echo "  icmp seen at the wan:"; head -8 <<<"$dec" | sed 's/^/    /'; }
grep -q "100.64.0.10" <<<"$dec" && fail "the Frag Needed quoted the private address 100.64.0.10" || pass "the quote names the mapping, not the private subscriber"
grep -qE "203.0.113.2.6602 > ${extp}:" <<<"$dec" && pass "the quoted tuple is the one the wan sent to (203.0.113.2.6602 > $extp)" || { fail "quoted tuple"; grep -A2 "need to frag" <<<"$dec" | sed 's/^/  /' | head -6; }
rc "$SOCK" set interfaces ${T}i mtu 9000 >/dev/null 2>&1 && rc "$SOCK" commit >/dev/null 2>&1 && pass "inside port back at mtu 9000" || fail "restore mtu 9000"
innns $T-w ip route flush cache

section "egress ACL on the outside interface sees the translated jumbo"
b_no9=$(acl_hits "$SOCK" no-9)
innns $T-s python3 -c "
from scapy.all import *
sendp([Ether(dst='$IMAC')/IP(src='100.64.0.10',dst='203.0.113.2')/UDP(sport=42000,dport=9)/Raw(bytes(8972))]*5, iface='eth0', inter=0.01, verbose=0)
" 2>/dev/null
sleep 0.3
expect_acl_hit "the egress deny (udp/9) counted the 5 jumbo datagrams after NAT" "$SOCK" no-9 "$b_no9"

section "bulk TCP through CGNAT at 9000 (TSO on): every byte, no checksum failures at the receiver"
SIZE=$((32 * 1024 * 1024))
innns $T-w python3 - 203.0.113.2 5449 $SIZE >"$RUNDIR/rx.out" 2>&1 <<'PY' &
import socket, sys
ip, port, want = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((ip, port)); s.listen(1); s.settimeout(30)
c, a = s.accept(); c.settimeout(30)
got = 0
while got < want:
    b = c.recv(1 << 20)
    if not b: break
    got += len(b)
print("received", got, "from", a[0])
PY
RXPID=$!; sleep 0.5
CT="$RUNDIR/tcp.pcap"; capture $T-w eth0 "tcp and port 5449" "$CT"
out=$(innns $T-s timeout 25 python3 - 203.0.113.2 5449 $SIZE <<'PY'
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
PY
); rcv=$?
wait $RXPID; stop_capture
echo "  sender:   $out"; echo "  receiver: $(cat "$RUNDIR/rx.out")"
[ $rcv -eq 0 ] && pass "32 MiB TCP sub -> wan through the NAT completed ($out)" || fail "bulk TCP through the NAT did not complete in 25s"
grep -q "received $SIZE from 198.51.100" "$RUNDIR/rx.out" && pass "receiver got every byte, from a pool address" || fail "receiver: $(cat "$RUNDIR/rx.out")"
big=$(tcpdump -nr "$CT" 2>/dev/null | grep -cE "length (8960|89[0-9][0-9])"); tot=$(tcpdump -nr "$CT" 2>/dev/null | grep -c "198.51.100")
[ "$big" -ge 1000 ] && pass "the wan saw $big full-MSS (8960-byte) segments of $tot from the NAT: jumbo TCP end to end" || fail "full-MSS segments at the wan: $big of $tot"

if [ $HAS_DPI = 1 ]; then
	section "DPI: the classifier reads a jumbo head and the application terms act on it"
	b_seen=$(acl_hits "$SOCK" app-seen); b_deny=$(acl_hits "$SOCK" app-deny)
	# an HTTP POST whose first segment carries the Host header, then a 4 MiB body in 9000-byte frames
	httpxfer() { # <port> -> receiver line
		local port=$1
		innns $T-w python3 - 203.0.113.2 $port >"$RUNDIR/http-$port.out" 2>&1 <<'PY' &
import socket, sys
ip, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((ip, port)); s.listen(1); s.settimeout(12)
try:
    c, a = s.accept(); c.settimeout(6)
    got = 0
    while True:
        b = c.recv(1 << 20)
        if not b: break
        got += len(b)
except Exception as e:
    print("stalled after", got if 'got' in dir() else 0, "bytes:", type(e).__name__); sys.exit(0)
print("received", got)
PY
		local rx=$!; sleep 0.4
		innns $T-s timeout 15 python3 - 203.0.113.2 $port <<'PY' >/dev/null 2>&1
import socket, sys
ip, port = sys.argv[1], int(sys.argv[2])
body = bytes(4 << 20)
s = socket.create_connection((ip, port), timeout=5)
try:
    s.sendall(b"POST /upload HTTP/1.1\r\nHost: teraplane-e2e.test\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
except Exception: pass
s.close()
PY
		wait $rx 2>/dev/null; cat "$RUNDIR/http-$port.out"
	}
	r=$(httpxfer 8080); echo "  8080 receiver: $r"
	hdr=$(python3 -c 'print(len(b"POST /upload HTTP/1.1\r\nHost: teraplane-e2e.test\r\nContent-Length: %d\r\n\r\n" % (4 << 20)) + (4 << 20))')
	echo "$r" | grep -q "received $hdr" && pass "the POST to 8080 (application permit+count) arrived whole: $hdr bytes" || fail "POST to 8080: $r"
	expect_acl_hit "the application term matched the jumbo flow (classified from its head)" "$SOCK" app-seen "$b_seen"
	r=$(httpxfer 8081); echo "  8081 receiver: $r"
	echo "$r" | grep -q "received $hdr" && fail "the POST to 8081 (application deny) arrived whole" || pass "the POST to 8081 was cut off by the application deny once classified ($r)"
	expect_acl_hit "the application deny term counted the jumbo flow" "$SOCK" app-deny "$b_deny"
else
	info "teraplane was built without a classifier: the DPI section is not run (make build NDPI=static, or E2E_TAGS=ndpi)"
fi

section "healthy"
export ST=$(api "$SOCK" http://x/v1/state/interfaces)
python3 - <<'PY' && pass "no oversize/drop counters on the ports" || fail "port counters"
import json, os, sys
d = json.loads(os.environ["ST"]); ifs = d.get("result", d) if isinstance(d, dict) else d
bad = 0
for i in ifs:
    if not i["name"].startswith("e449"): continue
    print(f"  {i['name']}: mtu={i.get('mtu')} rx={i.get('rxPackets',0)} tx={i.get('txPackets',0)} rxOversize={i.get('rxOversize',0)} txOversize={i.get('txOversize',0)} txDrops={i.get('txDrops',0)}")
    if i.get("rxOversize",0) or i.get("txOversize",0) or i.get("txDrops",0): bad += 1
sys.exit(1 if bad else 0)
PY
if rc "$SOCK" show nat errors 2>/dev/null | grep -qE "[1-9]"; then info "nat errors: $(rc "$SOCK" show nat errors 2>/dev/null | grep -E '[1-9]' | head -3 | tr '\n' ';')"; fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
