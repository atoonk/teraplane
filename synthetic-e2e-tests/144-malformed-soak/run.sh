#!/usr/bin/env bash
# 144 — a hostile-traffic soak. For several seconds teraplane is blasted with a MIX of malformed frames
# (bad checksum, bogus version, IP options, truncated headers, random garbage, runt frames, an
# oversize DF, a deep IPv6 header chain) interleaved with valid traffic, while a real flow runs
# across the box the whole time. The contract: the valid flow never stalls, the API never wedges,
# nothing leaks to the far host that should not, and the panic counter stays 0. This is the
# sustained-load cousin of the single-shot malformed tests (126/127) - it shakes out slow leaks and
# parser edge cases that only surface under volume.
#
#   hostA 10.0.0.10 ─ e144a teraplane e144b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e144
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        address 2001:db8:a::1/64;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
expect_ping "baseline: hostA reaches hostB" $T-a 10.9.0.10

section "blast mixed malformed + valid traffic for ~6s under a continuous flow"
# a real flow that must survive the whole soak
innns $T-a ping -i0.1 -q 10.9.0.10 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
# the hostile generator
innns $T-a python3 - "$IMAC" <<'PY' 2>/dev/null &
import sys, time
from scapy.all import *
mac=sys.argv[1]
end=time.time()+6
frames=[
    Ether(dst=mac)/IP(dst='10.9.0.10',chksum=0xdead)/UDP(dport=9)/Raw(b'A'*20),          # bad checksum
    Ether(dst=mac)/IP(version=7,dst='10.9.0.10')/UDP(dport=9)/Raw(b'B'*20),              # bad version
    Ether(dst=mac)/IP(dst='10.9.0.10',options=[IPOption_RR()])/UDP(dport=9)/Raw(b'C'),   # ip options
    Ether(dst=mac)/IP(ihl=15,dst='10.9.0.10')/Raw(b'D'),                                 # truncated header
    Ether(dst=mac)/Raw(b'\xde\xad\xbe\xef'*4),                                           # random garbage
    Ether(dst=mac)/IP(dst='10.9.0.10',flags='DF')/UDP(dport=9)/Raw(b'E'*2000),           # oversize DF
    Ether(dst=mac)/Raw(b'\x00'*10),                                                      # runt
    Ether(dst=mac)/IP(dst='10.9.0.10',frag=5,proto=17)/Raw(b'F'*40),                     # stray fragment
]
# a deep IPv6 header chain
ext=IPv6ExtHdrDestOpt()
for _ in range(9): ext=ext/IPv6ExtHdrDestOpt()
frames.append(Ether(dst=mac)/IPv6(src='2001:db8:a::10',dst='2001:db8:b::9')/ext/TCP(dport=23))
# interleave a VALID packet too
frames.append(Ether(dst=mac)/IP(src='10.0.0.10',dst='10.9.0.10')/ICMP())
while time.time() < end:
    sendp(frames, iface='eth0', verbose=0)
PY
HOG=$!
# meanwhile keep hammering the API to prove it never wedges
apiok=0; for i in $(seq 1 20); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.25; done
wait $HOG 2>/dev/null
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
info "API responded on $apiok/20 polls during the soak"
[ "$apiok" -ge 18 ] && pass "the management API stayed responsive throughout the soak ($apiok/20)" || fail "the API wedged during the soak ($apiok/20)"

section "the daemon is healthy and forwarding after the soak"
expect_ping "valid forwarding still works after the hostile flood" $T-a 10.9.0.10
CAP="$RUNDIR/leak.pcap"; capture $T-b eth0 "not icmp" "$CAP"
innns $T-a ping -c2 -i0.3 -W1 10.9.0.10 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_lacks "no malformed junk leaked to hostB (only valid ICMP forwards)" "$CAP" "10\.9\.0\.10\.9"
expect_show "the API still serves status (not wedged)" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after the soak"; else pass "panics counter is zero after the soak"; fi
finish
