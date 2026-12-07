#!/usr/bin/env bash
# 356 — offloads ON over a VLAN subinterface.
#
# The kernel strips the 802.1Q tag off an AF_PACKET frame and reports it in the
# frame header instead, so the driver has to put it back or a subinterface never
# sees its own traffic. On the offload path that reinsertion also has to shift
# the GSO descriptor's hdr_len/csum_start by the 4 tag bytes, or the kernel
# segments the frame against the wrong header geometry on the way out.
#
# Scenario 300 covers offloads through a GRE tunnel; nothing covered offloads
# over a VLAN, which is exactly the combination that broke. Bulk TCP here rides
# TSO super-frames that arrive tagged: if the tag is lost the frames never
# classify to the subif and the transfer cannot complete at all.
#
#   hostA 10.40.0.10 ─ VLAN 100 ─ [teraplane e356ha.100 | e356hb] ─ hostB 10.41.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e356
SOCK="$RUNDIR/$T.sock"

section "Topology (host links keep their offloads ON)"
nsadd $T-ha; nsadd $T-hb
# Built by hand, not with vlink: vlink turns checksum offloads off, and without
# them the kernel never emits TSO super-frames — the whole point of this test.
for side in ha hb; do
	ip link del ${T}$side 2>/dev/null
	ip link add ${T}$side type veth peer name eth0 netns $T-$side
	ip link set ${T}$side up
	innns $T-$side ip link set eth0 up
	innns $T-$side ip link set lo up
	innns $T-$side ethtool -K eth0 tso on gso on gro on >/dev/null 2>&1
	_LINK+=(${T}$side)
done

# hostA reaches the router over VLAN 100; hostB is untagged.
innns $T-ha ip link add link eth0 name eth0.100 type vlan id 100
innns $T-ha ip link set eth0.100 up
innns $T-ha ethtool -K eth0.100 tso on gso on gro on >/dev/null 2>&1
innns $T-ha ip addr add 10.40.0.10/24 dev eth0.100
innns $T-ha ip route add default via 10.40.0.1
innns $T-hb ip addr add 10.41.0.10/24 dev eth0
innns $T-hb ip route add default via 10.41.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}ha { driver afpacket;
        vlan 100 { address 10.40.0.1/24; ingress-acl guard; }
    }
    ${T}hb { driver afpacket; address 10.41.0.1/24; }
}
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

expect_ping "hostA -> hostB across the VLAN subif" $T-ha 10.41.0.10

# bulk_tcp <what>: 16 MiB from hostA (tagged) to hostB, every byte accounted for.
SIZE=$((16 * 1024 * 1024))
bulk_tcp() {
	local what="$1" RXPID TCP_OUT RC
	innns $T-hb python3 - "$SIZE" >"$RUNDIR/tcp-rx.out" 2>&1 <<'PYEOF' &
import socket, sys
want = int(sys.argv[1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.41.0.10", 5356)); s.listen(1); s.settimeout(30)
c, _ = s.accept(); c.settimeout(30)
got = 0
while got < want:
    b = c.recv(1 << 20)
    if not b: break
    got += len(b)
print("received", got)
PYEOF
	RXPID=$!
	sleep 0.5
	TCP_OUT=$(innns $T-ha timeout 25 python3 - "$SIZE" <<'PYEOF'
import socket, sys, time
size = int(sys.argv[1])
buf = bytes(1 << 20)
s = socket.create_connection(("10.41.0.10", 5356), timeout=10)
t0 = time.time()
sent = 0
while sent < size:
    s.sendall(buf); sent += len(buf)
s.close()
dt = time.time() - t0
print(f"sent {sent} bytes in {dt:.2f}s = {sent*8/dt/1e6:.0f} Mbit/s")
PYEOF
	)
	RC=$?
	wait $RXPID 2>/dev/null
	echo "  sender:   $TCP_OUT"
	echo "  receiver: $(cat "$RUNDIR/tcp-rx.out")"
	if [ $RC -ne 0 ]; then
		fail "$what: bulk TCP over the VLAN subif did not complete in 25s"
	else
		pass "$what: bulk TCP completed with offloads on ($TCP_OUT)"
	fi
	grep -q "received $SIZE" "$RUNDIR/tcp-rx.out" \
		&& pass "$what: receiver got every byte" \
		|| fail "$what: receiver short: $(cat "$RUNDIR/tcp-rx.out")"
}

section "Bulk TCP with TSO on, tagged: the subif must see super-frames"
bulk_tcp "passed through whole"

section "The subif ACL still binds under offloads"
b=$(acl_hits "$SOCK" no-telnet)
CAP="$RUNDIR/telnet.pcap"; capture $T-hb eth0 "tcp port 23" "$CAP"
innns $T-ha timeout 3 python3 -c "
import socket
s = socket.socket(); s.settimeout(2)
try: s.connect(('10.41.0.10', 23))
except Exception: pass
" >/dev/null 2>&1
sleep 0.3; stop_capture
expect_acl_hit "the VLAN-100 subif ACL fired on tagged traffic" "$SOCK" no-telnet "$b"
pcap_lacks "telnet did NOT reach hostB" "$CAP" "> 10\.41\.0\.10\.23"

section "No offload-path damage reported"
if rc "$SOCK" show counters 2>/dev/null | grep -q "gso drop bad-frame"; then
	fail "gso bad-frame drops reported"
else
	pass "no gso bad-frame drops"
fi
if rc "$SOCK" show interfaces 2>/dev/null | grep -q "rx-oversize"; then
	fail "rx-oversize reported: offload passthrough is not carrying these frames"
else
	pass "no rx-oversize (super-frames rode the passthrough path)"
fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

section "An egress that cannot segment: tagged super-frames are cut in software"
# A super-frame keeps its tag until the egress rewrite, so the software
# segmenter meets it tagged. It used to accept untagged frames only: with a
# VLAN ingress, every destination that needs software segmentation (a port
# without TSO, a tunnel, the router's own stack) got nothing but the packets
# small enough to arrive unmerged. The mask of what a port passes whole is read
# when the port opens, so the daemon restarts with TSO off on the egress link.
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
ethtool -K ${T}hb tso off >/dev/null 2>&1
ethtool -k ${T}hb | grep -q '^tcp-segmentation-offload: off' \
	&& pass "the egress link has TSO off" || fail "could not turn TSO off on ${T}hb"
rm -f "$SOCK"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane restart"; finish; exit 1; }
expect_ping "hostA -> hostB after the restart" $T-ha 10.41.0.10
bulk_tcp "segmented in software"
CTR=$(rc "$SOCK" show counters 2>/dev/null)
SEG=$(echo "$CTR" | awk '/^gso segmented/{print $3}')
[ "${SEG:-0}" -gt 0 ] \
	&& pass "$SEG tagged super-frames were segmented in software" \
	|| fail "no super-frame was segmented in software: the section did not test what it names"
if echo "$CTR" | grep -qE "gso drop bad-frame|gso-bad-frame"; then
	fail "the segmenter refused tagged super-frames: $(echo "$CTR" | grep -E 'bad-frame' | tr -s ' \t' ' ' | head -2)"
else
	pass "no super-frame refused as a bad frame"
fi

finish
