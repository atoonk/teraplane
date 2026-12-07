#!/usr/bin/env bash
# 480 - NAT with the hosts' offloads left ON.
#
# Every other NAT lab turns checksum and segmentation offload off on its veth
# pairs, so the router only ever sees wire-sized frames with finished
# checksums. A real host behind a virtio or veth port sends TSO super-frames
# whose TCP/UDP checksum is not filled in yet (only the pseudo-header sum is
# there). A translator that patches that field as if it were a finished
# checksum, or that forwards a super-frame it should have cut, delivers
# packets the far end throws away, and a lab with offloads off cannot see it.
#
# Here both host links keep TSO/GSO/GRO and checksum offload on. Through a
# masquerade and through a port-forward, in both directions: bulk TCP arrives
# byte for byte (SHA-256 of a seeded stream) at real throughput, UDP gets its
# answer, a UDP_SEGMENT burst arrives whole, and every packet the router sent
# carries either a finished checksum or the exact unfinished one (the
# pseudo-header sum of the packet as translated). The second kind is what a
# veth receiver trusts without looking, so the bytes arriving intact does not
# prove it: tools/csumcheck.py recomputes it from the capture. The port-forward
# changes the port as well as the address, because the unfinished sum covers
# addresses and not ports and a translator must treat the two differently.
#
#   inside 10.0.0.10 --- i (nat inside)  teraplane  o (nat outside 203.0.113.1) --- wan 203.0.113.2
#       masquerade lan : 10.0.0.0/24 -> 203.0.113.1
#       port-forward   : 203.0.113.1:8080 -> 10.0.0.10:8081
source "$(dirname "$0")/../lib/common.sh"
T=e480
SOCK="$RUNDIR/$T.sock"

section "Topology (offloads stay ON on both host links)"
nsadd $T-in; nsadd $T-wan
# Built by hand: vlink turns checksum offload off, which also disables TSO.
for side in in wan; do
	ip link del ${T}$side 2>/dev/null
	ip link add ${T}$side type veth peer name eth0 netns $T-$side
	ip link set ${T}$side up
	innns $T-$side ip link set eth0 up
	innns $T-$side ip link set lo up
	innns $T-$side ethtool -K eth0 tx on rx on tso on gso on gro on >/dev/null 2>&1
	_LINK+=(${T}$side)
done
innns $T-in  ip addr add 10.0.0.10/24 dev eth0;   innns $T-in  ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1
if innns $T-in ethtool -k eth0 2>/dev/null | grep -q "^tcp-segmentation-offload: on" &&
	innns $T-in ethtool -k eth0 2>/dev/null | grep -q "^tx-checksumming: on"; then
	pass "the inside host really has TSO and checksum offload on"
else
	fail "the inside host's offloads are off: the lab would prove nothing"
fi

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}in  { driver afpacket; address 10.0.0.1/24;    nat inside;  }
    ${T}wan { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat {
    masquerade lan   { from 10.0.0.0/24; to 203.0.113.1; }
    port-forward web { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.10 port 8081; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
expect_ping "inside reaches the wan through the masquerade" $T-in 203.0.113.2

# The two ends of a bulk transfer. Each side sends SIZE bytes of its own seeded
# stream and prints the SHA-256 of what it received, so a single flipped byte
# in either direction shows.
cat >"$RUNDIR/bulk.py" <<'PYEOF'
import hashlib, random, socket, sys, threading, time
role, bind_or_dst, port, size, my_seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
block = random.Random(my_seed).getrandbits(8 * (1 << 20)).to_bytes(1 << 20, "little")
if role == "listen":
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind_or_dst, port)); s.listen(1); s.settimeout(30)
    c, peer = s.accept()
else:
    c = socket.create_connection((bind_or_dst, port), timeout=10); peer = None
c.settimeout(30)
def send():
    sent = 0
    while sent < size:
        c.sendall(block); sent += len(block)
    c.shutdown(socket.SHUT_WR)
t0 = time.time()
th = threading.Thread(target=send); th.start()
h = hashlib.sha256(); got = 0
while True:
    b = c.recv(1 << 20)
    if not b: break
    h.update(b); got += len(b)
th.join(); dt = time.time() - t0
print(f"received {got} sha {h.hexdigest()} mbit {int(2*size*8/dt/1e6)} peer {peer[0] if peer else '-'}")
PYEOF
SIZE=$((16 * 1024 * 1024))
want_sha() { python3 -c '
import hashlib, random, sys
b = random.Random(int(sys.argv[1])).getrandbits(8 * (1 << 20)).to_bytes(1 << 20, "little"); h = hashlib.sha256()
for _ in range(int(sys.argv[2]) >> 20): h.update(b)
print(h.hexdigest())' "$1" "$SIZE"; }

# bulk <label> <listen ns> <listen ip> <connect ns> <connect dst> <port> <peer the listener must see> [listen port]
bulk() {
	local label="$1" lns="$2" lip="$3" cns="$4" dst="$5" port="$6" seen="$7" lport="${8:-$6}" lout cout rc_c
	innns "$lns" python3 "$RUNDIR/bulk.py" listen "$lip" "$lport" "$SIZE" 1 >"$RUNDIR/$label-l.out" 2>&1 &
	local lp=$!
	sleep 0.5
	innns "$cns" timeout 40 python3 "$RUNDIR/bulk.py" connect "$dst" "$port" "$SIZE" 2 >"$RUNDIR/$label-c.out" 2>&1; rc_c=$?
	wait $lp 2>/dev/null
	lout=$(cat "$RUNDIR/$label-l.out"); cout=$(cat "$RUNDIR/$label-c.out")
	info "$label listener: $lout"; info "$label connector: $cout"
	[ "$rc_c" -eq 0 ] && pass "$label: the transfer completed" || fail "$label: the transfer did not complete in 40 s"
	grep -q "received $SIZE sha $(want_sha 2) " <<<"$lout" && pass "$label: the listener got every byte unchanged" || fail "$label: the listener's bytes differ or are short"
	grep -q "received $SIZE sha $(want_sha 1) " <<<"$cout" && pass "$label: the connector got every byte unchanged" || fail "$label: the connector's bytes differ or are short"
	grep -q " peer $seen\$" <<<"$lout" && pass "$label: the listener saw the translated peer $seen" || fail "$label: the listener saw another peer"
	local mbit; mbit=$(grep -oE 'mbit [0-9]+' <<<"$cout" | grep -oE '[0-9]+')
	if [ "${mbit:-0}" -ge 100 ]; then pass "$label: ${mbit} Mbit/s (>= 100: super-frames are handled, not retransmitted one by one)"
	else fail "$label: ${mbit:-?} Mbit/s is below the 100 Mbit/s floor"; fi
}

# One capture per phase and per host, of what that host RECEIVED (so: what the
# router sent). A single capture with a packet limit would fill up during the
# first transfer and never see the port-forward, the one phase that rewrites a
# port.
# `ip netns exec` spelled out: a backgrounded shell function (innns) is a
# subshell, and killing it leaves its tcpdump capturing into the next phase.
cap_start() {
	ip netns exec $T-wan tcpdump -i eth0 -n -Q in --immediate-mode -w "$RUNDIR/wan-$1.pcap" "tcp or udp" >/dev/null 2>&1 & WCAP=$!; _PIDS+=($WCAP)
	ip netns exec $T-in  tcpdump -i eth0 -n -Q in --immediate-mode -w "$RUNDIR/in-$1.pcap"  "tcp or udp" >/dev/null 2>&1 & ICAP=$!; _PIDS+=($ICAP)
	sleep 0.5
}
cap_stop() { sleep 0.3; kill $WCAP $ICAP 2>/dev/null; wait $WCAP $ICAP 2>/dev/null; }

section "Bulk TCP both ways through the masquerade (inside connects out)"
cap_start masq
bulk masq $T-wan 203.0.113.2 $T-in 203.0.113.2 5480 203.0.113.1
cap_stop

section "Bulk TCP both ways through the port-forward (the wan connects in, the port changes)"
cap_start fwd
bulk fwd $T-in 10.0.0.10 $T-wan 203.0.113.1 8080 203.0.113.2 8081
cap_stop
cap_start udp

section "UDP through the masquerade: a request gets its answer"
innns $T-wan python3 - >"$RUNDIR/udp-srv.out" 2>&1 <<'PYEOF' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("203.0.113.2", 5481)); s.settimeout(15)
n = 0
try:
    while n < 20:
        b, a = s.recvfrom(4096); s.sendto(b[::-1], a); n += 1
except socket.timeout:
    pass
print("answered", n, "from", a[0] if n else "-")
PYEOF
USRV=$!
sleep 0.5
UOUT=$(innns $T-in python3 - <<'PYEOF'
import random, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.connect(("203.0.113.2", 5481))
ok = 0
for i in range(20):
    p = random.Random(i).getrandbits(8 * 1200).to_bytes(1200, "little")
    s.send(p)
    try:
        if s.recv(4096) == p[::-1]: ok += 1
    except socket.timeout:
        pass
print("ok", ok)
PYEOF
)
wait $USRV 2>/dev/null
info "client: $UOUT; server: $(cat "$RUNDIR/udp-srv.out")"
[ "$UOUT" = "ok 20" ] && pass "all 20 UDP requests got their answer unchanged" || fail "UDP through the masquerade: $UOUT of 20"
grep -q "answered 20 from 203.0.113.1" "$RUNDIR/udp-srv.out" && pass "the server saw the masquerade address" || fail "the server saw: $(cat "$RUNDIR/udp-srv.out")"

section "UDP GSO (UDP_SEGMENT) through the masquerade arrives whole"
uso_as_told "$SOCK.log" $T-in eth0
UDP_TOTAL=$((20 * 60000))
innns $T-wan python3 - "$UDP_TOTAL" >"$RUNDIR/udp-rx.out" 2>&1 <<'PYEOF' &
import socket, sys
want = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("203.0.113.2", 5482)); s.settimeout(10)
got = pkts = 0
try:
    while got < want:
        b = s.recv(65535); got += len(b); pkts += 1
except socket.timeout:
    pass
print("received", got, "bytes in", pkts, "datagrams")
PYEOF
URX=$!
sleep 0.5
innns $T-in python3 - <<'PYEOF'
import socket, time
UDP_SEGMENT = 103
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_UDP, UDP_SEGMENT, 1200)
s.connect(("203.0.113.2", 5482))
for _ in range(20):
    s.send(bytes(60000)); time.sleep(0.02)
PYEOF
wait $URX 2>/dev/null
info "receiver: $(cat "$RUNDIR/udp-rx.out")"
grep -q "received $UDP_TOTAL bytes in 1000 datagrams" "$RUNDIR/udp-rx.out" \
	&& pass "all 1000 UDP_SEGMENT datagrams arrived" || fail "UDP GSO delivery short: $(cat "$RUNDIR/udp-rx.out")"

section "On the wire: every checksum the router sent is finished or exactly unfinished"
cap_stop
# wirecheck <capture> <fewest packets> <fewest unfinished checksums>
wirecheck() {
	local out crc n part
	out=$(python3 -I -B "$(dirname "$0")/../tools/csumcheck.py" "$RUNDIR/$1.pcap" 2>&1); crc=$?
	info "$1: $(head -1 <<<"$out")"
	grep "^truncated: " <<<"$out" | while read -r l; do info "$1 $l"; done
	n=$(grep -oE '^packets [0-9]+' <<<"$out" | grep -oE '[0-9]+')
	part=$(grep -oE ' partial [0-9]+' <<<"$out" | grep -oE '[0-9]+')
	if [ "$crc" -eq 0 ] && [ "${n:-0}" -ge "$2" ]; then pass "$1: $n packets from the router, none with a wrong checksum"
	else fail "$1: $(tr '\n' ';' <<<"$out" | cut -c1-600)"; fi
	# Without unfinished checksums in the capture the check above looked at
	# nothing the other NAT labs do not already look at.
	[ "$3" -eq 0 ] && return
	[ "${part:-0}" -ge "$3" ] && pass "$1: $part of them arrived unfinished (the offloads were really in use)" \
		|| fail "$1: only ${part:-0} unfinished checksums in the capture: the offload path was not exercised"
}
for c in wan-masq in-masq wan-fwd in-fwd; do wirecheck $c 100 20; done
# The 20 requests arrive finished and the 20 UDP_SEGMENT super-frames do not.
# Where the sender had to segment for itself there are no super-frames, and
# its kernel finished every checksum. (The count is a floor: the receiver
# above is what proves all 1000 arrived, and a capture in a slow VM has
# missed some of them.)
if [ -n "$USO_OFF" ]; then wirecheck wan-udp 30 0; else wirecheck wan-udp 30 10; fi
wirecheck in-udp 15 0

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -q "gso drop bad-frame"; then fail "the router reports gso bad-frame drops"; else pass "no gso bad-frame drops"; fi
info "gso counters: $(rc "$SOCK" show counters 2>/dev/null | grep -i gso | tr -s ' ' | tr '\n' ';')"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
