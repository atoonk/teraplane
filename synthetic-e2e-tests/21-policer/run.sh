#!/usr/bin/env bash
# 21 — traffic policing: a standalone policer, referenced from an ACL term via
# `action rate-limit`, caps a flow. A burst that exceeds the rate is partly
# forwarded (conform) and partly dropped (exceed); the destination receives fewer
# packets than were sent, and show policers accounts conform/exceed.
#
#   hostA 10.0.0.10 ─ e21a (ingress ACL: rate-limit ICMP via policer "slow") teraplane e21b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e21
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-ha; nsadd $T-hb
vlink ${T}a $T-ha eth0; vlink ${T}b $T-hb eth0
innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-hb ip addr add 10.0.1.10/24 dev eth0; innns $T-hb ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
policers { slow { rate-limit 25 pps; burst 2k; } }
acl {
    filter guard {
        term limited { protocol icmp; action rate-limit slow; }
        default-action permit;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-ha "" 10.0.1.10 >/dev/null 2>&1   # warm both directions

section "show policers reports the configured policer"
expect_show "show policers lists 'slow'"        "$SOCK" "slow" -- show policers
expect_show "show policers shows a pps rate"    "$SOCK" "25|pps" -- show policers

section "A burst above the rate is partly dropped (conform + exceed)"
SENT=400
CAP="$RUNDIR/hb.pcap"; capture $T-hb eth0 "icmp" "$CAP"
innns $T-ha python3 -c "from scapy.all import *
send(IP(dst='10.0.1.10')/ICMP()/Raw(b'x'*32), count=$SENT, verbose=0)"
sleep 0.6; stop_capture
RECV=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "echo request")
info "sent=$SENT received-at-hostB=$RECV"
[ "${RECV:-0}" -gt 0 ]       && pass "conforming packets are forwarded ($RECV reached hostB)" || fail "no packets reached hostB"
[ "${RECV:-0}" -lt "$SENT" ] && pass "the policer dropped the excess ($RECV < $SENT)"          || fail "nothing was policed ($RECV >= $SENT)"

section "show policers accounts conform + exceed"
if rc "$SOCK" show policers 2>/dev/null | grep -E "slow" | grep -qE "[1-9]"; then pass "policer counters are nonzero"; else fail "policer counters stayed zero"; fi
# exceed must be nonzero (we sent well above the rate)
EX=$(rc "$SOCK" show policers 2>/dev/null | awk '/slow/{print $NF}')
[ "${EX:-0}" -gt 0 ] && pass "exceed counter is nonzero (excess dropped): $EX" || fail "exceed counter is zero: $EX"

section "Non-policed traffic is unaffected"
expect_ping "a normal-rate ping still succeeds" $T-ha 10.0.1.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
