#!/usr/bin/env bash
# 267 - host stack: HTTP hello-world + throughput characterization. Proves an
# ordinary net/http server runs on a dataplane IP (curl http://router/ -> hello),
# then measures TCP throughput through the userspace stack in both directions:
#   - download (/bulk): stack -> client, exercises the worker-0 InjectLocal funnel
#     (a mailbox round-trip per outbound packet) - the expected bottleneck.
#   - upload   (/sink): client -> stack, exercises InjectInbound (RX).
# Prints Gbps/MB/s; asserts a modest floor so it stays a repeatable measurement.
#
#   host 10.0.0.10 --veth-- e267i 10.0.0.1 (teraplane, host stack: :80 http, :7777 echo)
source "$(dirname "$0")/../lib/common.sh"
T=e267
SOCK="$RUNDIR/$T.sock"

section "Topology + host stack enabled"
nsadd $T-g
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
EOF
export TERAPLANE_HOST_STACK=1
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
unset TERAPLANE_HOST_STACK
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "hello world: a net/http server on the dataplane IP"
HELLO=""
for i in $(seq 1 20); do
	HELLO=$(innns $T-g curl -s --max-time 2 http://10.0.0.1/ 2>/dev/null)
	[ -n "$HELLO" ] && break
	sleep 0.3
done
echo "$HELLO" | grep -q "hello from the host stack" && pass "curl http://10.0.0.1/ served hello world over the userspace stack" || fail "no HTTP hello (got: '$HELLO')"

gbps() { awk -v b="$1" 'BEGIN{printf "%.2f", b*8/1e9}'; }  # bytes/sec -> Gbit/s
mbps() { awk -v b="$1" 'BEGIN{printf "%.0f", b/1e6}'; }     # bytes/sec -> MB/s

section "download throughput (stack -> client, /bulk): the InjectLocal funnel path"
DL=$(innns $T-g curl --max-time 15 -s -o /dev/null -w '%{speed_download}' "http://10.0.0.1/bulk?mb=2000" 2>/dev/null || true)
DL=${DL%.*}; DL=${DL:-0}
info "download: $(gbps $DL) Gbit/s ($(mbps $DL) MB/s)"
# floor 30 MB/s: catches the 100ms-idle-ppoll regression (which capped TX at ~3 MB/s)
[ "${DL:-0}" -gt 30000000 ] && pass "stack->client throughput healthy ($(gbps $DL) Gbit/s)" || fail "download throughput low ($(mbps $DL) MB/s) - TX-injection likely poll-starved"

section "upload throughput (client -> stack, /sink): the InjectInbound path"
UL=$(head -c 2000000000 /dev/zero | innns $T-g curl --max-time 15 -s -o /dev/null -w '%{speed_upload}' -T - "http://10.0.0.1/sink" 2>/dev/null || true)
UL=${UL%.*}; UL=${UL:-0}
info "upload:   $(gbps $UL) Gbit/s ($(mbps $UL) MB/s)"
[ "${UL:-0}" -gt 30000000 ] && pass "client->stack throughput healthy ($(gbps $UL) Gbit/s)" || fail "upload throughput low ($(mbps $UL) MB/s)"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy after the load" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
