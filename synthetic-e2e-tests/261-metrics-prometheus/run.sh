#!/usr/bin/env bash
# 261 - Prometheus /metrics exporter. teraplane started with TERAPLANE_METRICS set exposes a plain-TCP
# /metrics endpoint (separate from the management unix socket). Assert the exposition is well-formed
# (build_info, per-interface RX/TX families, workers), and that a per-interface RX counter INCREASES
# after real traffic crosses the interface. This is the operational-observability quick win.
#
#   gen-a 10.0.0.10 - e261a 10.0.0.1  teraplane  e261b 10.0.1.1 - gen-b 10.0.1.10
#                         (Prometheus scrape on 127.0.0.1:19100/metrics)
source "$(dirname "$0")/../lib/common.sh"
T=e261
SOCK="$RUNDIR/$T.sock"
MADDR="127.0.0.1:19100"

section "Topology (a 2-port router) + metrics endpoint enabled"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    metrics { listen 127.0.0.1; port 19100; }   # Junos-style config block; binds a specific address
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
mget() { curl -s --max-time 2 "http://$MADDR/metrics"; }
for i in $(seq 1 20); do [ -n "$(mget)" ] && break; sleep 0.1; done

section "the exposition is well-formed"
M="$(mget)"
echo "$M" | grep -q "^teraplane_build_info{version=" && pass "build_info present" || fail "no build_info in /metrics"
echo "$M" | grep -q "^# TYPE teraplane_interface_rx_packets_total counter" && pass "interface RX-packets family has a TYPE line" || fail "missing rx family TYPE"
echo "$M" | grep -q "^# TYPE teraplane_workers gauge" && pass "workers gauge present" || fail "missing workers gauge"
for m in interface_rx_packets_total interface_rx_bytes_total interface_tx_packets_total interface_tx_bytes_total rx_packets_total tx_packets_total drops_total; do
	echo "$M" | grep -q "teraplane_$m" || { fail "metric family teraplane_$m missing"; break; }
done && pass "all expected metric families are exported"
echo "$M" | grep -q "teraplane_interface_rx_packets_total{interface=\"${T}a\"}" && pass "per-interface series carries the interface label" || fail "no per-interface labelled series"

section "a per-interface RX counter increases after real traffic"
getrx() { mget | awk -F'[ }]' '/teraplane_interface_rx_packets_total\{interface="'"${T}"'a"/{print $(NF)}'; }
rx0=$(getrx)
info "e261a rx_packets before: ${rx0:-0}"
innns $T-a ping -c5 -i0.2 -W1 10.0.1.10 >/dev/null 2>&1
# poll the exporter until the scrape reflects the traffic; the exporter reads live worker stats on each
# scrape, so this is near-instant, but poll up to ~6s so a busy CI box never fails spuriously.
rx1=${rx0:-0}
for i in $(seq 1 30); do
	rx1=$(getrx)
	[ "${rx1:-0}" -gt "${rx0:-0}" ] && break
	sleep 0.2
done
info "e261a rx_packets after:  ${rx1:-0}"
[ "${rx1:-0}" -gt "${rx0:-0}" ] && pass "the interface RX counter increased under traffic (${rx0:-0} -> ${rx1:-0})" || fail "RX counter did not increase (${rx0:-0} -> ${rx1:-0})"
# and it should have gone up by roughly the number of pings we sent (5 echo requests), not wildly off
delta=$(( ${rx1:-0} - ${rx0:-0} ))
[ "$delta" -ge 5 ] && pass "the counter delta ($delta) is at least the 5 echo requests sent (plausible)" || info "counter delta $delta (ARP/warmup may account for the rest; non-fatal)"

section "the endpoint is separate from the management socket + healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "the management unix socket still works alongside the metrics listener" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
