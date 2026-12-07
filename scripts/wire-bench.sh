#!/usr/bin/env bash
# wire-bench.sh — the real-NIC benchmark: ash-3 (gen) -> ash-1 (router, this
# box) -> ash-2 (sink) over the 10G lab wire (eno2, VLAN 2131), comparing
# -io afpacket | afpacketmmap | afxdp on the same hardware.
#
# Prerequisites (see docs/DESIGN-AFXDP.md):
#   - tailscaled-afxdp stopped (owns eno2's XDP hook otherwise)
#   - eno2 at 1 combined channel (ethtool -X eno2 equal 1; ethtool -L eno2 combined 1)
#   - peers configured: ash-3 10.3.0.2/16 + neigh/route, ash-2 10.2.0.2/16 +
#     neigh/route via ash-1's eno2 MAC; binaries scp'd (sender->ash-3,
#     receiver->ash-2); performance governor everywhere
#   - control connections over the PUBLIC IPs (XDP attach blips eno2 5-8s)
#
# Router-on-a-stick: one port (eno2 / vlan.2131), three routes:
#   10.2.0.0/16 -> ash-2, 10.3.0.0/16 -> ash-3, 1.0.0.0/16 -> ash-2 (raw flood)
#
# NB: GRO/LRO must be OFF on eno2 (ethtool -K eno2 gro off lro off). With GRO
# on, the kernel coalesces TCP wire frames into >2KB superframes before the
# packet socket sees them, truncating them in the 2KB pool and killing TCP
# for the afpacket/afpacketmmap phases. AF_XDP runs before GRO and is immune
# — a forwarding box shouldn't coalesce anyway.
set -e
cd "$(dirname "$0")/.."

DUR=${DUR:-8}
REPS=${REPS:-3}
BIN=${BIN:-/tmp/teraplane-wire}
OUT=${OUT:-/tmp/teraplane-wire-results}
CPU_ROUTER=${CPU_ROUTER:-4}
PHASES="${PHASES:-afpacket afpacketmmap afxdp}"
TESTS="${TESTS:-tcp udp64 udp512 udp1400 raw64}"

# The two peer hosts of the three-box lab, by management address. With SSHPASS set, ssh
# logs in with that password; without it, with your keys.
: "${ASH2:?set ASH2 to the management address of the second lab host}"
: "${ASH3:?set ASH3 to the management address of the third lab host}"
SSH2="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH2"
SSH3="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH3"
ASH1MAC=$(cat /sys/class/net/eno2/address)
ASH2MAC=$($SSH2 cat /sys/class/net/vlan.2131/address)
ASH3MAC=$($SSH3 cat /sys/class/net/vlan.2131/address)

mkdir -p "$BIN" "$OUT"
go build -o "$BIN/" ./examples/router

RPID=""
cleanup() { [ -n "$RPID" ] && kill -INT $RPID 2>/dev/null || true; $SSH2 'pkill iperf3' 2>/dev/null || true; }
trap cleanup EXIT

start_router() { # $1 io-backend, $2 tag
    local extra=""
    local iface="vlan.2131"
    if [ "$1" = afxdp ]; then
        iface="eno2@2131" # 802.1Q subinterface: graph-level VLAN handling
        extra="-xdp-zerocopy"
    fi
    # no MACs configured: next hops resolve via ARP in the graph
    taskset -c $CPU_ROUTER "$BIN/router" -io "$1" $extra \
        -port $iface,10.1.0.1,10.2.0.1,10.3.0.1 \
        -route 10.2.0.0/16,10.2.0.2 \
        -route 10.3.0.0/16,10.3.0.2 \
        -route 1.0.0.0/16,10.2.0.2 \
        ${ROUTER_EXTRA:-} > "$OUT/router-$1-$2.log" 2>&1 &
    RPID=$!
    if [ "$1" = afxdp ]; then sleep 15; else sleep 2; fi # XDP attach link blip
    local ok="" i
    for i in $(seq 8); do # retries ride out residual link blips on either box
        if $SSH3 "ping -c 1 -W 2 10.2.0.2 >/dev/null 2>&1"; then ok=1; break; fi
        sleep 2
    done
    [ -n "$ok" ] || { echo "$1 path broken ($OUT/router-$1-$2.log)"; exit 1; }
}
stop_router() { kill -INT $RPID 2>/dev/null; wait $RPID 2>/dev/null || true; RPID=""; }

busy_from_mpstat() { awk '/Average/ && $2 ~ /^[0-9]+$/ {b += (100-$NF)/100} END {printf "%.2f", b}' "$1"; }

run_tcp() { # ash-3 iperf3 client -> ash-2 server, routed through us
    $SSH3 "iperf3 -c 10.2.0.2 -B 10.3.0.2 -t $DUR -J" | python3 -c '
import json,sys
d=json.load(sys.stdin)
print("%.2f %d" % (d["end"]["sum_received"]["bits_per_second"]/1e9, d["end"]["sum_sent"]["retransmits"]))'
}

run_udp() { # $1 payload -> rx_mpps lost_pct
    $SSH3 "iperf3 -c 10.2.0.2 -B 10.3.0.2 -u -b 0 -l $1 -t $DUR -J" | python3 -c '
import json,sys
d=json.load(sys.stdin)
if "error" in d or "sum" not in d.get("end",{}): print("nan nan")
else:
    s=d["end"]["sum"]; tx=s["packets"]/s["seconds"]/1e6; lp=s["lost_percent"]
    print("%.3f %.1f" % (tx*(1-lp/100.0), lp))'
}

# raw64: AF_XDP sender on ash-3 floods 1.0.x.x (64B, VLAN-tagged) at the
# router; delivered rate = ash-2 vlan.2131 rx counter delta. The sender is
# started once per phase (sender_on/off) because its XDP attach blips
# ash-3's link; runs just sample counters.
sender_on() {
    $SSH3 "systemctl stop tera-sender 2>/dev/null; systemd-run --collect --unit=tera-sender -p CPUAffinity=2 /tmp/tera-sender -iface eno2 -io afxdp -vlan 2131 -duration 30m -routes 1 -flows 1024 -dst-mac $ASH1MAC" >/dev/null 2>&1
    sleep 14 # ash-3 attach blip + WaitLinkUp
}
sender_off() {
    $SSH3 "systemctl stop tera-sender" 2>/dev/null || true
    # stopping the sender detaches its XDP program -> ash-3 link blip
    $SSH3 'for i in $(seq 20); do [ "$(cat /sys/class/net/eno2/carrier 2>/dev/null)" = 1 ] && exit 0; sleep 1; done; exit 1' \
        || echo "warn: ash-3 link slow to recover" >&2
    sleep 2
}

run_raw64() {
    local a b
    a=$($SSH2 cat /sys/class/net/vlan.2131/statistics/rx_packets)
    sleep $DUR
    b=$($SSH2 cat /sys/class/net/vlan.2131/statistics/rx_packets)
    python3 -c "print('%.3f -' % ((${b}-${a})/${DUR}/1e6))"
}

measure() { # $1 phase $2 test $3 rep
    mpstat -P ALL $DUR 1 > "$OUT/mpstat.tmp" &
    local MPPID=$!
    perf stat -e raw_syscalls:sys_enter -p $RPID -o "$OUT/sysc.tmp" -- sleep $DUR &
    local SYSCPID=$!
    local result
    case "$2" in
        tcp)   result=$(run_tcp) ;;
        udp*)  result=$(run_udp "${2#udp}") ;;
        raw64) result=$(run_raw64) ;;
    esac
    wait $MPPID; wait $SYSCPID 2>/dev/null || true
    local sysc busy
    sysc=$(awk '/raw_syscalls/ {gsub(",","",$1); printf "%.0f", $1/'"$DUR"'}' "$OUT/sysc.tmp")
    busy=$(busy_from_mpstat "$OUT/mpstat.tmp")
    echo "$1,$2,$3,$(echo $result | tr ' ' ','),$busy,$sysc"
}

echo "phase,test,rep,metric1,metric2,busy_cores(ash1),router_syscalls_per_s"
$SSH2 "pkill iperf3 2>/dev/null; systemd-run --collect --unit=teraplane-iperf iperf3 -s -B 10.2.0.2" >/dev/null 2>&1 || true
sleep 1

for phase in $PHASES; do
    for t in $TESTS; do
        start_router $phase $t
        [ "$t" = raw64 ] && sender_on
        for r in $(seq $REPS); do measure $phase $t $r; done
        [ "$t" = raw64 ] && sender_off
        stop_router
    done
done
$SSH2 "systemctl stop teraplane-iperf" 2>/dev/null || true
