#!/usr/bin/env bash
# 483 - the CNI plugin leaves a pod's offloads on when the port can carry them.
#
# The plugin used to turn checksum and segmentation offload off on both ends
# of every pod's veth. A pod then sent wire-sized segments, and bulk TCP
# between two pods ran at a fifth to a ninth of what the same ports do with a
# pod sending 64 KB super-frames (two-node k3s in VMs: 1.0-1.5 Gbit/s against
# 7-9 across nodes, 4.6 against 13 on one node). The offloads were off for a
# reason that holds only for a port opened without the virtio-net header: such
# a port forwards an unfinished checksum as it reads it.
#
# The attach reply now says which kind of port it is, and the plugin turns the
# offloads off only for the kind that needs it. This runs the real plugin
# binary, the way kubelet does, against both kinds of daemon:
#
#   default daemon              the pod keeps TSO and checksum offload, bulk
#                               TCP and UDP arrive byte for byte, and the
#                               frames a pod receives carry a finished
#                               checksum or the exact unfinished one
#   TERAPLANE_AFPACKET_GSO=0    the plugin turns the offloads off on both
#                               ends, and the same traffic is still correct
#
# The node's own interface (deploy/k8s/node-setup.sh) follows the same rule by
# hand: offloads left on under the default daemon, where a pod's transfer to
# the node measured 14 Gbit/s against 2.3 with them off, and off for a daemon
# started without the header.
#   a daemon restarted from the first kind into the second, pods running
#                               the pods cannot be repaired from outside, so
#                               the daemon says which ports are affected
#
#   pod-a --tp<a>[eph]-- teraplane --tp<b>[eph]-- pod-b
#             node: kernel 10.254.0.1 --e483h[cfg]-- 10.254.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e483
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
NODE=10.254.0.1
PODNET=10.45.3.0/24

CNIPATH=""
for d in /opt/cni/bin /usr/lib/cni /usr/libexec/cni /var/lib/rancher/k3s/data/current/bin; do
	[ -x "$d/host-local" ] && { CNIPATH="$d"; break; }
done
if [ -z "$CNIPATH" ]; then
	echo "SKIP: no host-local CNI plugin (containernetworking-plugins) on this box"
	exit $E2E_SKIP
fi
SHIM="$BIN/teraplane-cni"
if [ "${E2E_PREBUILT:-}" != 1 ] || [ ! -x "$SHIM" ]; then
	SHIM="$RUNDIR/teraplane-cni"
	( cd "$REPO" && go build -trimpath -o "$SHIM" ./cmd/teraplane-cni ) || { echo "FATAL: teraplane-cni build failed"; exit 2; }
fi
info "plugin $(sha256sum "$SHIM" | cut -c1-12), host-local from $CNIPATH"

section "Topology: a node interface, and two pods wired by the plugin"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}h { driver afpacket; address 10.254.0.2/29; }
}
routing { table main { } }
EOF
# The node's own interface, as deploy/k8s/node-setup.sh makes it: offloads on.
ip link del ${T}h 2>/dev/null
ip link add ${T}hk type veth peer name ${T}h
ip addr add $NODE/29 dev ${T}hk
ip link set ${T}hk up; ip link set ${T}h up
ip link set ${T}h arp off
ip route add $PODNET via 10.254.0.2 2>/dev/null
_LINK+=("${T}hk")

# host-local keeps its leases under dataDir. The default is the directory a
# real cluster on this box uses, so it is never left to the default here.
cat >"$RUNDIR/cni.conf" <<EOF
{ "cniVersion": "1.0.0", "name": "$T-net", "type": "teraplane",
  "socket": "$SOCK", "gateway": "169.254.1.1",
  "ipam": { "type": "host-local", "dataDir": "$RUNDIR/ipam",
            "ranges": [[{ "subnet": "$PODNET" }]], "routes": [{ "dst": "0.0.0.0/0" }] } }
EOF
CID_A="${T}a0000001"; CID_B="${T}b0000001"
HOST_A="tp${CID_A:0:11}"; HOST_B="tp${CID_B:0:11}"
_LINK+=("$HOST_A" "$HOST_B")
# cni <ADD|DEL> <pod> <container id> : what kubelet does
cni() {
	CNI_COMMAND="$1" CNI_CONTAINERID="$3" CNI_NETNS="/var/run/netns/$T-$2" CNI_IFNAME=eth0 \
		CNI_PATH="$CNIPATH" "$SHIM" <"$RUNDIR/cni.conf"
}
# add_pod <pod> <container id> : sets POD_IP
add_pod() {
	local out
	nsadd "$T-$1"
	out=$(cni ADD "$1" "$2" 2>&1) || { fail "CNI ADD for pod-$1: $out"; POD_IP=""; return 1; }
	POD_IP=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["ips"][0]["address"].split("/")[0])' <<<"$out" 2>/dev/null)
	[ -n "$POD_IP" ] && pass "CNI ADD wired pod-$1 as $POD_IP" || fail "CNI ADD for pod-$1 returned no address: $out"
}
# port_offloads <port> : true, false, or absent when the port is not listed
port_offloads() {
	api "$SOCK" http://teraplane/v1/ports | python3 -c '
import json, sys
for p in json.load(sys.stdin).get("result") or []:
    if p["name"] == sys.argv[1]:
        print("true" if p.get("offloads") else "false"); break
else:
    print("absent")' "$1" 2>/dev/null
}
# port_no_uso <port> : true when the daemon says the port cannot be handed a
# UDP segmentation super-frame (a kernel before Linux 6.2)
port_no_uso() {
	api "$SOCK" http://teraplane/v1/ports | python3 -c '
import json, sys
for p in json.load(sys.stdin).get("result") or []:
    if p["name"] == sys.argv[1]:
        print("true" if p.get("noUDPSegmentation") else "false"); break
else:
    print("absent")' "$1" 2>/dev/null
}
# offl <ns or -> <dev> <feature> : on or off
offl() {
	local pre=(); [ "$1" != - ] && pre=(ip netns exec "$1")
	"${pre[@]}" ethtool -k "$2" 2>/dev/null | awk -v f="$3:" '$1 == f { print $2 }'
}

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
SIZE=$((48 * 1024 * 1024))
want_sha() { python3 -c '
import hashlib, random, sys
b = random.Random(int(sys.argv[1])).getrandbits(8 * (1 << 20)).to_bytes(1 << 20, "little"); h = hashlib.sha256()
for _ in range(int(sys.argv[2]) >> 20): h.update(b)
print(h.hexdigest())' "$1" "$SIZE"; }
SHA1=$(want_sha 1); SHA2=$(want_sha 2)

# bulk <label> <listen ns or -> <listen ip> <connect ns> <port> : SIZE bytes each
# way at once, each side printing the SHA-256 of what it received. Sets MBIT.
bulk() {
	local label="$1" lns="$2" lip="$3" cns="$4" port="$5" lout cout rc_c lpre=()
	[ "$lns" != - ] && lpre=(ip netns exec "$lns")
	"${lpre[@]}" python3 "$RUNDIR/bulk.py" listen "$lip" "$port" "$SIZE" 1 >"$RUNDIR/$label-l.out" 2>&1 &
	local lp=$!; _PIDS+=("$lp")
	sleep 0.5
	innns "$cns" timeout 60 python3 "$RUNDIR/bulk.py" connect "$lip" "$port" "$SIZE" 2 >"$RUNDIR/$label-c.out" 2>&1; rc_c=$?
	wait $lp 2>/dev/null
	lout=$(cat "$RUNDIR/$label-l.out"); cout=$(cat "$RUNDIR/$label-c.out")
	info "$label listener: $lout"; info "$label connector: $cout"
	[ "$rc_c" -eq 0 ] && pass "$label: the transfer completed" || fail "$label: the transfer did not complete in 60 s"
	grep -q "received $SIZE sha $SHA2 " <<<"$lout" && pass "$label: the listener got every byte unchanged" || fail "$label: the listener's bytes differ or are short"
	grep -q "received $SIZE sha $SHA1 " <<<"$cout" && pass "$label: the connector got every byte unchanged" || fail "$label: the connector's bytes differ or are short"
	MBIT=$(grep -oE 'mbit [0-9]+' <<<"$cout" | grep -oE '[0-9]+')
}
# udp_echo <label> <server ns> <server ip> <client ns> <port> : 20 requests of
# 1200 bytes, each answered reversed and compared.
udp_echo() {
	local label="$1" sns="$2" sip="$3" cns="$4" port="$5" out
	innns "$sns" python3 - "$sip" "$port" >"$RUNDIR/$label-udp.out" 2>&1 <<'PYEOF' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2]))); s.settimeout(15)
n = 0
try:
    while n < 20:
        b, a = s.recvfrom(4096); s.sendto(b[::-1], a); n += 1
except socket.timeout:
    pass
PYEOF
	local sp=$!; _PIDS+=("$sp")
	sleep 0.5
	out=$(innns "$cns" python3 - "$sip" "$port" <<'PYEOF'
import random, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.connect((sys.argv[1], int(sys.argv[2])))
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
	wait $sp 2>/dev/null
	[ "$out" = "ok 20" ] && pass "$label: all 20 UDP requests got their answer unchanged" || fail "$label: UDP $out of 20"
}
# udp_segment <label> <receiver ns> <receiver ip> <sender ns> <port> : 20 sends
# of 60000 bytes with UDP_SEGMENT, which the sender's kernel hands over as 20
# super-frames when its interface has the offload and as 1000 datagrams when
# it does not. Either way 1000 datagrams arrive.
udp_segment() {
	local label="$1" rns="$2" rip="$3" sns="$4" port="$5" out
	innns "$rns" python3 - "$rip" "$port" >"$RUNDIR/$label-useg.out" 2>&1 <<'PYEOF' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2]))); s.settimeout(5)
got = pkts = 0
try:
    while got < 20 * 60000:
        b = s.recv(65535); got += len(b); pkts += 1
except socket.timeout:
    pass
print("received", got, "bytes in", pkts, "datagrams")
PYEOF
	local rp=$!; _PIDS+=("$rp")
	sleep 0.5
	innns "$sns" python3 - "$rip" "$port" <<'PYEOF'
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_UDP, 103, 1200)  # UDP_SEGMENT
s.connect((sys.argv[1], int(sys.argv[2])))
for _ in range(20):
    s.send(bytes(60000)); time.sleep(0.02)
PYEOF
	wait $rp 2>/dev/null
	out=$(cat "$RUNDIR/$label-useg.out")
	[ "$out" = "received 1200000 bytes in 1000 datagrams" ] && pass "$label: all 1000 UDP_SEGMENT datagrams arrived" \
		|| fail "$label: UDP_SEGMENT delivery short: $out"
}
cap_start() { # <name> : what pod-b receives
	ip netns exec $T-b tcpdump -i eth0 -n -Q in --immediate-mode -w "$RUNDIR/$1.pcap" "tcp or udp" >/dev/null 2>&1 & CAP=$!; _PIDS+=($CAP)
	sleep 0.5
}
cap_stop() { sleep 0.3; kill $CAP 2>/dev/null; wait $CAP 2>/dev/null; }
# wirecheck <capture> : sets WIRE_N and WIRE_PARTIAL, fails on a wrong checksum
wirecheck() {
	local out crc
	out=$(python3 -I -B "$(dirname "$0")/../tools/csumcheck.py" "$RUNDIR/$1.pcap" 2>&1); crc=$?
	info "$1: $(head -1 <<<"$out")"
	WIRE_N=$(grep -oE '^packets [0-9]+' <<<"$out" | grep -oE '[0-9]+')
	WIRE_PARTIAL=$(grep -oE ' partial [0-9]+' <<<"$out" | grep -oE '[0-9]+')
	if [ "$crc" -eq 0 ] && [ "${WIRE_N:-0}" -ge 100 ]; then pass "$1: $WIRE_N packets reached pod-b, none with a wrong checksum"
	else fail "$1: $(tr '\n' ';' <<<"$out" | cut -c1-600)"; fi
}
csum_errors() { # <ns> : TCP and UDP checksum errors the pod's kernel counted
	innns "$1" nstat -az 2>/dev/null | awk '$1 == "TcpInCsumErrors" || $1 == "UdpInCsumErrors" { n += $2 } END { print n + 0 }'
}
# traffic <label> : everything a pod does, between the pods and to the node
traffic() {
	local l="$1"
	expect_ping "$l: pod-a reaches pod-b" $T-a "$IP_B"
	cap_start "$l"
	bulk "$l-pods" $T-b "$IP_B" $T-a 5483
	POD_MBIT=$MBIT
	udp_echo "$l-pods" $T-b "$IP_B" $T-a 5484
	cap_stop
	wirecheck "$l"
	bulk "$l-node" - $NODE $T-a 5485
	NODE_MBIT=$MBIT
	local e; e=$(( $(csum_errors $T-a) + $(csum_errors $T-b) ))
	[ "$e" -eq 0 ] && pass "$l: neither pod counted a checksum error" || fail "$l: the pods counted $e checksum errors"
}

section "default daemon: the pod keeps its offloads"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
add_pod a "$CID_A"; IP_A=$POD_IP
add_pod b "$CID_B"; IP_B=$POD_IP
[ -n "$IP_A" ] && [ -n "$IP_B" ] || { finish; exit 1; }
[ "$(port_offloads "$HOST_A")" = true ] && [ "$(port_offloads "$HOST_B")" = true ] \
	&& pass "the daemon reports both ports as carrying offloads" \
	|| fail "port list says offloads $(port_offloads "$HOST_A") and $(port_offloads "$HOST_B"), want true"
if [ "$(offl $T-a eth0 tcp-segmentation-offload)" = on ] && [ "$(offl $T-a eth0 tx-checksumming)" = on ] &&
	[ "$(offl - "$HOST_A" tcp-segmentation-offload)" = on ] && [ "$(offl - "$HOST_A" tx-checksumming)" = on ]; then
	pass "pod-a's veth has TSO and checksum offload on at both ends"
else
	fail "the plugin turned pod-a's offloads off although the port carries them"
fi
# UDP segmentation is the one offload that depends on the kernel: before
# Linux 6.2 a super-frame of that kind is dropped on its way to the daemon, so
# the daemon says so with the port and the plugin turns it off in the pod.
NO_USO=$(port_no_uso "$HOST_A"); POD_USO=$(offl $T-a eth0 tx-udp-segmentation)
info "kernel $(uname -r): the port reports noUDPSegmentation=$NO_USO; pod-a's eth0 has tx-udp-segmentation $POD_USO"
if [ "$NO_USO" = true ]; then
	[ "$POD_USO" = off ] && pass "the port cannot take UDP segmentation and the plugin turned it off in pod-a" \
		|| fail "the port cannot take UDP segmentation and pod-a still has it $POD_USO: what it sends that way is dropped"
else
	[ "$POD_USO" = on ] && pass "the port takes UDP segmentation and pod-a kept it" \
		|| fail "the port takes UDP segmentation and pod-a has it $POD_USO"
fi
traffic on
udp_segment on-pods $T-b "$IP_B" $T-a 5486
ON_MBIT=$POD_MBIT; ON_NODE_MBIT=$NODE_MBIT
if grep -q "GSO passthrough narrowed" "$LASTLOG"; then
	fail "the daemon segments in software for an interface that has its offloads on: $(grep -m1 'GSO passthrough narrowed' "$LASTLOG" | cut -c1-200)"
else
	pass "no port had its offloads narrowed: super-frames pass whole to the pods and to the node"
fi
[ "${WIRE_PARTIAL:-0}" -ge 20 ] && pass "$WIRE_PARTIAL of the packets reached pod-b unfinished (the offloads were really in use)" \
	|| fail "only ${WIRE_PARTIAL:-0} unfinished checksums reached pod-b: the offload path was not exercised"
if rc "$SOCK" show counters 2>/dev/null | grep -q "gso drop bad-frame"; then fail "the router reports gso bad-frame drops"; else pass "no gso bad-frame drops"; fi

section "the daemon comes back as the other kind while the pods run"
kill "$LASTPID"; wait "$LASTPID" 2>/dev/null; rm -f "$SOCK"
# What whoever starts a daemon without the header has to do for the node's
# interface; the plugin does it for the pods.
ethtool -K ${T}hk tx off rx off >/dev/null 2>&1
ethtool -K ${T}h tx off rx off >/dev/null 2>&1
TERAPLANE_AFPACKET_GSO=0 start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane restart"; finish; exit 1; }
ports_back() { [ "$(port_offloads "$HOST_A")" = false ] && [ "$(port_offloads "$HOST_B")" = false ]; }
wait_for 5 ports_back
[ "$(port_offloads "$HOST_A")" = false ] && [ "$(port_offloads "$HOST_B")" = false ] \
	&& pass "both ports came back, and neither is reported as carrying offloads" \
	|| fail "after the restart the port list says offloads $(port_offloads "$HOST_A") and $(port_offloads "$HOST_B"), want false"
# Nothing outside the pod can turn its offloads off, so the daemon has to say
# which ports are now sending checksums nobody finishes.
for h in "$HOST_A" "$HOST_B"; do
	grep "reopened without checksum and segmentation offload" "$LASTLOG" | grep -q "port=$h" \
		&& pass "the daemon names $h as a port whose pod must be recreated" \
		|| fail "no warning for $h: its pod's TCP is broken and nothing says so"
done

section "CNI DEL removes what ADD made"
cni DEL a "$CID_A" >/dev/null 2>&1 && pass "CNI DEL for pod-a" || fail "CNI DEL for pod-a failed"
cni DEL b "$CID_B" >/dev/null 2>&1 && pass "CNI DEL for pod-b" || fail "CNI DEL for pod-b failed"
[ "$(port_offloads "$HOST_A")" = absent ] && [ "$(port_offloads "$HOST_B")" = absent ] \
	&& pass "both ports are detached" || fail "a port is still attached after DEL"
ip link show "$HOST_A" >/dev/null 2>&1 && fail "pod-a's veth is still there" || pass "pod-a's veth is gone"
[ -z "$(ls "$RUNDIR/ipam/$T-net" 2>/dev/null | grep -E '^[0-9]+\.')" ] \
	&& pass "both addresses are free again" || fail "an address is still leased: $(ls "$RUNDIR/ipam/$T-net")"
cni DEL a "$CID_A" >/dev/null 2>&1 && pass "a second DEL succeeds" || fail "a repeated DEL failed"

section "a daemon without the virtio-net header: the plugin turns the offloads off"
add_pod a "$CID_A"; IP_A=$POD_IP
add_pod b "$CID_B"; IP_B=$POD_IP
[ -n "$IP_A" ] && [ -n "$IP_B" ] || { finish; exit 1; }
[ "$(port_offloads "$HOST_A")" = false ] && [ "$(port_offloads "$HOST_B")" = false ] \
	&& pass "the daemon reports neither port as carrying offloads" \
	|| fail "port list says offloads $(port_offloads "$HOST_A") and $(port_offloads "$HOST_B"), want false"
if [ "$(offl $T-a eth0 tcp-segmentation-offload)" = off ] && [ "$(offl $T-a eth0 tx-checksumming)" = off ] &&
	[ "$(offl - "$HOST_A" tcp-segmentation-offload)" = off ] && [ "$(offl - "$HOST_A" tx-checksumming)" = off ]; then
	pass "pod-a's veth has TSO and checksum offload off at both ends"
else
	fail "pod-a kept offloads the port cannot carry: its checksums would arrive unfinished"
fi
if grep "reopened without checksum and segmentation offload" "$LASTLOG" | grep -c "port=$HOST_A" | grep -qx 1; then
	pass "no warning for the new pod-a: its offloads are off"
else
	fail "the daemon warned about a port whose offloads the plugin turned off"
fi
traffic off
[ "${WIRE_PARTIAL:-0}" -eq 0 ] && pass "every packet that reached pod-b carried a finished checksum" \
	|| fail "$WIRE_PARTIAL packets reached pod-b unfinished through a port that cannot carry them"
info "bulk TCP between the pods: ${ON_MBIT:-?} Mbit/s with offloads, ${POD_MBIT:-?} Mbit/s without"
info "bulk TCP between pod-a and the node: ${ON_NODE_MBIT:-?} Mbit/s with offloads, ${NODE_MBIT:-?} Mbit/s without"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
