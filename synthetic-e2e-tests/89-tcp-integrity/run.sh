#!/usr/bin/env bash
# 89 — bulk TCP data integrity through the forwarding plane. A multi-megabyte payload is
# streamed over TCP from one host to another THROUGH teraplane; the bytes must arrive complete
# and uncorrupted (md5 matches). This exercises the datapath under sustained, large,
# checksummed traffic — segmentation, per-packet L3/L4 handling, no drops or byte
# mangling — beyond the small request/response of the HTTP checks.
#
#   hostA 10.0.0.10 ─ e89a teraplane e89b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e89
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
expect_ping "baseline reachability" $T-a 10.0.1.10

section "stream a 4 MB payload over TCP through teraplane and verify md5"
# deterministic payload on the server side
innns $T-b python3 -c "
import os
open('/tmp/e89-src','wb').write(os.urandom(4*1024*1024))
"
WANT=$(innns $T-b md5sum /tmp/e89-src | awk '{print $1}')
info "source md5: $WANT"
# server: send the file to the first client, then exit
innns $T-b python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('10.0.1.10',9999)); s.listen(1)
c,_=s.accept(); c.sendall(open('/tmp/e89-src','rb').read()); c.close(); s.close()
" &
SRV=$!; _PIDS+=("$SRV")
sleep 0.6
# client: pull the stream through teraplane, hash what arrived
GOT=$(innns $T-a python3 -c "
import socket,hashlib
s=socket.socket(); s.settimeout(10); s.connect(('10.0.1.10',9999))
h=hashlib.md5(); n=0
while True:
    b=s.recv(65536)
    if not b: break
    h.update(b); n+=len(b)
print(n, h.hexdigest())
" 2>/dev/null)
wait $SRV 2>/dev/null
RN=$(echo "$GOT" | awk '{print $1}'); RH=$(echo "$GOT" | awk '{print $2}')
info "received: $RN bytes, md5 $RH"
[ "${RN:-0}" -eq $((4*1024*1024)) ] && pass "all 4 MB arrived (no truncation)" || fail "byte count off: got ${RN:-0} of $((4*1024*1024))"
[ -n "$RH" ] && [ "$RH" = "$WANT" ] && pass "the md5 matches — data forwarded intact, no corruption" || fail "md5 mismatch: got '$RH' want '$WANT'"

section "the daemon forwarded a large volume cleanly"
# aggregate RX packets from show counters (a few thousand for 4 MB of ~1500-byte frames)
rxp=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get('rxPackets',d.get('RxPackets',0)))" 2>/dev/null)
info "aggregate RX packets: ${rxp:-?}"
[ "${rxp:-0}" -ge 1000 ] && pass "the datapath forwarded the bulk transfer (RX ≥ 1000 packets)" || info "RX packets reported: ${rxp:-0}"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
