#!/usr/bin/env bash
# Milestone-1 gate, one box, no rig: teraplane's wg0 against a wgswarm fleet over
# a veth pair, plus a plain veth for the forwarded side. Proves, before any
# 100G number is taken:
#   1. wgswarm's handshakes complete against the DUT (static keys, no wg(8))
#   2. decrypt direction: injected inner load arrives at the plain-side sink
#   3. encrypt direction: plain load returns through the DUT and is counted
#      by the fleet's inline-decrypt sink (fastpath, not slow path)
#   4. the fleet's replay counter is WIRED: a deliberately re-injected
#      ciphertext frame shows up in `replayed` (replay is silent loss; a
#      counter that cannot count it would let a lossy rung report lossless)
#
#   [wgswarm: N peers, AF_XDP] = wgv1--wgv0 = [teraplane wg0] = plv0--plv1 = [kernel sink]
#
# Needs root. Self-contained: builds binaries, creates and removes the veths.
set -u
cd "$(dirname "$0")/../.."
RUN=/tmp/wgb-onebox
N=2
PPS_PER_PEER=${PPS_PER_PEER:-20k}
DUR=${DUR:-30}
PASS=0; FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }

cleanup() {
	pkill -f "^$RUN/teraplane " 2>/dev/null
	pkill -f "$RUN/wgswarm" 2>/dev/null
	sleep 0.5
	ip link del wgv0 2>/dev/null
	ip link del wgv1 2>/dev/null
	ip link del wgbr 2>/dev/null
	ip link del plv0 2>/dev/null
	true
}
trap cleanup EXIT
cleanup
rm -rf "$RUN"; mkdir -p "$RUN"

echo "== build =="
go build -o "$RUN/teraplane" ./cmd/teraplane || exit 1
go build -o "$RUN/teractl" ./cmd/teractl || exit 1
go build -o "$RUN/wgswarm" ./cmd/wgswarm || exit 1

echo "== topology =="
# The encrypted segment goes THROUGH a kernel bridge (wgv0=wgv0b [wgbr] wgv1b=wgv1)
# instead of a bare veth pair: both endpoints are AF_XDP, whose RX steal runs
# before tcpdump's tap and whose TX (dev_direct_xmit) bypasses taps, so on a
# direct pair NO vantage point can capture the ciphertext the replay probe
# needs. The bridge ports are plain kernel devices; tcpdump sees everything
# crossing them, and a raw send out wgv1b delivers straight into the fleet.
ip link add wgv0 type veth peer name wgv0b
ip link add wgv1 type veth peer name wgv1b
ip link add wgbr type bridge
ip link set wgv0b master wgbr
ip link set wgv1b master wgbr
ip link add plv0 type veth peer name plv1
for l in wgv0 wgv0b wgv1 wgv1b wgbr plv0 plv1; do
	ip link set "$l" up
	ethtool -K "$l" tx off rx off gro off gso off tso off >/dev/null 2>&1 || true
done
ip addr add 192.168.49.2/24 dev wgv1
ip addr add 192.168.53.2/24 dev plv1
ip addr add 10.122.0.10/32 dev plv1
DUT_WG_MAC=$(cat /sys/class/net/wgv0/address)

echo "== keys + config =="
"$RUN/wgswarm" keys -n $N > "$RUN/keys.json"
DUT_PRIV=$(python3 -c "import json;print(json.load(open('$RUN/keys.json'))['dut']['private'])")
PEER_PUBS=$(python3 -c "
import json
for i,p in enumerate(json.load(open('$RUN/keys.json'))['peers']):
    print(f'            peer p{i} {{ public-key {p[\"public\"]}; endpoint 192.168.49.2:{51000+i}; allowed-ips [ 10.111.{i}.0/24 ]; }}')")
cat > "$RUN/dut.conf" <<EOF
system { hostname wgb-onebox; }
interfaces {
    wgv0 { driver afxdp; generic; address 192.168.49.1/24; }
    plv0 { driver afxdp; generic; address 192.168.53.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $DUT_PRIV;
            listen-port 51820;
            listen-address 192.168.49.1;
$PEER_PUBS
        }
        address 10.9.0.1/24;
    }
}
routing { table main {
    route 10.111.0.0/16 { tunnel wg0; }
    route 10.122.0.0/16 { next-hop 192.168.53.2; }
} }
EOF

echo "== teraplane up =="
"$RUN/teraplane" -config "$RUN/dut.conf" -socket "$RUN/teraplane.sock" -state-dir "$RUN/state" \
    -log-level warn > "$RUN/teraplane.log" 2>&1 &
GPID=$!
for i in $(seq 1 40); do [ -S "$RUN/teraplane.sock" ] && break; sleep 0.5; done
[ -S "$RUN/teraplane.sock" ] || { fail "teraplane never came up"; tail -20 "$RUN/teraplane.log"; exit 1; }
rc() { "$RUN/teractl" -socket "$RUN/teraplane.sock" "$@"; }
wgstat() { rc -json show wireguard | python3 -c "
import json,sys
st = json.load(sys.stdin)['interfaces'][0]
print(st.get('$1', 0))"; }

# Prime the kernel's neighbor entries for the DUT on both veths NOW: a burst
# later must not lose its first seconds to ARP retries (a sub-second burst can
# lose ALL of itself — the kernel parks 3 packets per unresolved neighbor and
# silently drops the rest).
ping -c 2 -W 2 -I plv1 192.168.53.1 >/dev/null 2>&1
ping -c 2 -W 2 -I wgv1 192.168.49.1 >/dev/null 2>&1
ip neigh show dev plv1 | grep -q REACHABLE || fail "DUT did not answer ARP on plv0"

echo "== decrypt-direction sink (kernel UDP on 10.122.0.10:9001) =="
python3 - > "$RUN/sink.count" <<'EOF' &
import socket, signal, sys
n = 0
def done(*a):
    print(n, flush=True); sys.exit(0)
signal.signal(signal.SIGTERM, done)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 20)
s.bind(("10.122.0.10", 9001))
while True:
    s.recvfrom(2048)
    n += 1
EOF
SINKPID=$!
sleep 0.5

echo "== wgswarm fleet up + inject ($N peers x $PPS_PER_PEER pps, ${DUR}s) =="
"$RUN/wgswarm" load -keys "$RUN/keys.json" -n $N \
    -afxdp wgv1 -transport-ip 192.168.49.2 -port-base 51000 \
    -dut 192.168.49.1:51820 -next-hop-mac "$DUT_WG_MAC" \
    -inner-net 10.111.0.0/16 \
    -inject -target 10.122.0.10:9001 -size 400 -pps "$PPS_PER_PEER" \
    -duration "${DUR}s" -json > "$RUN/swarm.json" 2> "$RUN/swarm.err" &
SWPID=$!

# Wait for the ramp line (handshakes confirmed), then run the two probes that
# need the fleet live: the encrypt-direction burst and the replay re-injection.
RAMPED=""
for i in $(seq 1 60); do
	grep -q "handshakes confirmed" "$RUN/swarm.err" && { RAMPED=1; break; }
	kill -0 $SWPID 2>/dev/null || break
	sleep 0.5
done
if [ -n "$RAMPED" ]; then
	pass "all $N handshakes confirmed ($(grep -o '[0-9]*/[0-9]* handshakes confirmed' "$RUN/swarm.err" | tail -1))"
else
	fail "fleet never ramped"; cat "$RUN/swarm.err"
fi

echo "== encrypt-direction burst (kernel -> DUT -> fleet) =="
ip route replace 10.111.0.0/16 via 192.168.53.1 dev plv1
# Guard against address collisions on a dev box (a local or more-specific
# route steals the burst and the DUT never sees a packet — cost a debugging
# session when a leftover lab held 10.99.0.1 as a LOCAL address).
ip route get 10.111.0.1 | grep -q "dev plv1" || fail "10.111.0.1 does not egress plv1 (address collision?): $(ip route get 10.111.0.1 | head -1)"
# Start the replay capture BEFORE the burst, on a BRIDGE port (see topology
# comment: the AF_XDP endpoints themselves are invisible to taps).
timeout 20 tcpdump -i wgv0b -c 1 -w "$RUN/cap.pcap" 'udp and dst port 51000' 2>/dev/null &
CAPPID=$!
sleep 1
SENT_ENC=$(python3 - <<'EOF'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.168.53.2", 0))
payload = b"E" * 400
n = 0
end = time.time() + 5
while time.time() < end:
    for i in range(2):
        s.sendto(payload, (f"10.111.{i}.1", 9001))
        n += 1
    if n % 2000 == 0:
        time.sleep(0.01)
print(n)
EOF
)
echo "   sent $SENT_ENC datagrams toward the fleet"

echo "== replay probe: re-inject a captured DUT->peer0 ciphertext frame =="
wait $CAPPID 2>/dev/null
if [ -s "$RUN/cap.pcap" ]; then
	python3 - <<EOF
import socket, struct
with open("$RUN/cap.pcap", "rb") as f:
    hdr = f.read(24)
    magic = struct.unpack("<I", hdr[:4])[0]
    endian = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"
    ph = f.read(16)
    incl = struct.unpack(endian + "I", ph[8:12])[0]
    frame = f.read(incl)
# Send the SAME frame 5 times out of the fleet-side bridge port; it arrives
# at the fleet as a duplicate of a ciphertext it already accepted, so the
# replay window must reject every copy.
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("wgv1b", 0))
for _ in range(5):
    s.send(frame)
print("re-injected 5 copies of a", len(frame), "byte ciphertext frame")
EOF
else
	fail "replay probe: no ciphertext captured on wgv1"
fi

echo "== waiting for the run to finish =="
wait $SWPID
# Belt and braces: only proceed once the report is complete, valid JSON.
for i in $(seq 1 20); do
	python3 -c "import json;json.load(open('$RUN/swarm.json'))" 2>/dev/null && break
	sleep 0.5
done
kill -TERM $SINKPID 2>/dev/null; wait $SINKPID 2>/dev/null
SUNK_PLAIN=$(cat "$RUN/sink.count")

echo "== verdicts =="
python3 - "$RUN/swarm.json" "$SUNK_PLAIN" "$SENT_ENC" <<'EOF'
import json, sys
doc = json.load(open(sys.argv[1]))
sunk_plain, sent_enc = int(sys.argv[2]), int(sys.argv[3])
t = doc["total"]
ok = True
def check(cond, msg):
    global ok
    print(("PASS: " if cond else "FAIL: ") + msg)
    ok = ok and cond

check(t["sent"] > 1000, f"fleet injected inner load (sent={t['sent']})")
# Decrypt direction: what the fleet sent must arrive at the plain sink. The
# kernel sink can shed a little under burst; 95% proves the path.
check(sunk_plain >= 0.95 * t["sent"], f"decrypt direction delivered: sink got {sunk_plain} of {t['sent']} injected")
# Encrypt direction: the kernel burst must come back through the DUT and be
# counted by the fleet's fastpath sink, not the slow path.
check(t["sunk"] >= 0.95 * sent_enc, f"encrypt direction delivered: fleet sunk {t['sunk']} of {sent_enc} offered")
check(t["decrypted"] >= 0.95 * t["sunk"], f"fleet RX fastpath engaged (decrypted={t['decrypted']}, sunk={t['sunk']})")
check(t["failed"] == 0, f"no AEAD failures (failed={t['failed']})")
check(t["unallowed"] == 0, f"no cryptokey rejects (unallowed={t['unallowed']})")
# The replay probe re-injected 5 copies of an already-delivered ciphertext.
check(t["replayed"] >= 5, f"replay counter is WIRED (replayed={t['replayed']}, expected >=5 from the probe)")
sys.exit(0 if ok else 1)
EOF
[ $? -eq 0 ] || FAIL=$((FAIL+1))

# DUT-side fastpath engagement, both directions.
DEC=$(wgstat fastPathDecrypted); ENC=$(wgstat txFastPathEncrypted)
PUNT=$(wgstat fastPathPunted); REPL=$(wgstat fastPathReplayed)
[ "${DEC:-0}" -gt 1000 ] && pass "DUT RX fastpath engaged (decrypted=$DEC, punted=$PUNT)" \
	|| fail "DUT RX fastpath not engaging (decrypted=$DEC, punted=$PUNT)"
[ "${ENC:-0}" -gt 1000 ] && pass "DUT TX fastpath engaged (encrypted=$ENC)" \
	|| fail "DUT TX fastpath not engaging (encrypted=$ENC)"
echo "   DUT counters: decrypted=$DEC punted=$PUNT replayed=$REPL encrypted=$ENC"

echo
echo "== $PASS pass, $FAIL fail =="
[ "$FAIL" = 0 ]
