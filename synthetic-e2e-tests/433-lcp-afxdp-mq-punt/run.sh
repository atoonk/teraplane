#!/usr/bin/env bash
# 433 — Linux-CP control-plane throughput on MULTI-QUEUE AF_XDP.
#
# Every other linux-cp lab runs afpacket on one queue, and every multi-queue
# AF_XDP lab tests forwarding rather than the control plane. Nothing covered the
# intersection, which is where this bug lived: on a 12-queue box a 50 pps ping to
# an LCP address lost 98-100% of packets while OSPF and BGP stayed up, because
# sparse control traffic fits under the ceiling the bug imposes.
#
# The cause was that a posted command could not wake an idle AF_XDP worker (its
# Read parks in poll(2) and the wake eventfd was only wired for vhost-user), so
# the runner mailbox was serviced once per park. TxRawFrame then waited on EVERY
# worker, and the LCP inject pump is serial, so control-plane egress capped at
# roughly one frame per park.
#
# READ THIS BEFORE TRUSTING IT: this lab does NOT reproduce that defect, and it
# passes on the pre-fix binary. Verified, at queues 4 and 12, generic and native.
# The bug needs an idle worker to actually PARK in poll(2), and AF_XDP over veth
# never does — the mailbox round trip measures 4ms here on the broken build
# versus 369ms on a real NIC. It is the driver's NEED_WAKEUP and fill-ring
# behaviour that produces the park, and veth does not have it.
#
# So the regression guard for that defect is the UNIT test,
# internal/runner/pollwake_test.go, which parks a stub in a real poll(2) and
# fails without the fix. This lab is here because linux-cp + multi-queue AF_XDP
# + sustained control traffic was a genuinely untested intersection (every other
# linux-cp lab is afpacket, single queue) and it will catch regressions that DO
# manifest on veth. Do not read a pass here as "the punt/inject path is fast".
#
#   host 10.0.0.2 --[e433a, afxdp, N queues, linux-cp]-- Teraplane
source "$(dirname "$0")/../lib/common.sh"
T=e433
Q=4
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"

section "Topology: a host on a multi-queue AF_XDP linux-cp interface"
nsadd $T-p
# numrxqueues/numtxqueues so the veth really has Q queues to bind (lab 356).
ip link add ${T}a numrxqueues $Q numtxqueues $Q type veth peer name ${T}a-p 2>/dev/null; _LINK+=(${T}a)
ip link set ${T}a-p netns $T-p; ip link set ${T}a up; innns $T-p ip link set ${T}a-p up
innns $T-p ip link set lo up
innns $T-p ethtool -K ${T}a-p tx off rx off >/dev/null 2>&1
ethtool -K ${T}a tx off rx off >/dev/null 2>&1
innns $T-p ip addr add 10.0.0.2/24 dev ${T}a-p
innns $T-p ip -6 addr add 2001:db8:433::2/64 dev ${T}a-p

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afxdp; generic; queues $Q; address 10.0.0.1/24; address 2001:db8:433::1/64; linux-cp on; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 60); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done
if ! ip link show "$TAPA" >/dev/null 2>&1; then fail "the linux-cp TAP never appeared"; finish; exit 1; fi
# AF_XDP flaps the link on bind; let it settle before measuring anything.
sleep 3

section "the mirror is up and addressed"
expect_show "linux-cp mirrored ${T}a to $TAPA" "$SOCK" "$TAPA" -- show linux-cp

section "sparse control traffic (this passes even on the broken build)"
# Recorded deliberately: it is the reading that made the bug invisible for so
# long. A lab that stops here reports a healthy box.
lo_sparse=$(innns $T-p ping -q -c 5 -i 1 -W2 10.0.0.1 2>&1 | grep -oE "[0-9]+% packet loss" | tr -d '%packet los')
info "5 pings at 1 pps: ${lo_sparse:-100}% loss"
if [ "${lo_sparse:-100}" -le 20 ]; then
    pass "sparse control traffic reaches the host stack"
else
    fail "even sparse control traffic is failing: something more basic is wrong"
fi

section "SUSTAINED control traffic must not be dropped (the regression)"
# 50 pps for 4s against Q idle-ish queues. On the broken build the mailbox is
# serviced once per 100ms park and TxRawFrame waits on all Q workers, so the
# inject path caps near 20 frames/s and this loses most of the run.
run_ladder() { # $1=addr $2=family
    local out loss
    out=$(innns $T-p ping -q -c 200 -i .02 -W1 "$1" 2>&1)
    loss=$(echo "$out" | grep -oE "[0-9]+% packet loss" | tr -d '%packet los')
    echo "${loss:-100}"
}
l4=$(run_ladder 10.0.0.1 v4)
info "IPv4 200 pings at 50 pps: ${l4}% loss"
if [ "${l4:-100}" -le 5 ]; then
    pass "IPv4 sustained control traffic: ${l4}% loss"
else
    fail "IPv4 sustained control traffic lost ${l4}% at 50 pps — the LCP punt/inject \
path is rate-capped (an idle AF_XDP worker is not being woken by the mailbox)"
fi

l6=$(run_ladder 2001:db8:433::1 v6)
info "IPv6 200 pings at 50 pps: ${l6}% loss"
if [ "${l6:-100}" -le 5 ]; then
    pass "IPv6 sustained control traffic: ${l6}% loss"
else
    fail "IPv6 sustained control traffic lost ${l6}% at 50 pps"
fi

section "a burst must not leave a backlog draining for minutes"
# The inject channel is 1024 deep. At the broken drain rate a burst turned into
# ~100s of head-of-line blocking, so traffic offered AFTER the burst appeared
# lost too. Assert the box is usable immediately afterwards.
innns $T-p ping -q -c 400 -i .01 -W1 10.0.0.1 >/dev/null 2>&1
after=$(innns $T-p ping -q -c 10 -i .2 -W1 10.0.0.1 2>&1 | grep -oE "[0-9]+% packet loss" | tr -d '%packet los')
info "right after a 400-packet burst: ${after:-100}% loss"
if [ "${after:-100}" -le 20 ]; then
    pass "no lasting backlog after a burst (${after}% loss)"
else
    fail "still ${after}% loss right after a burst — the inject queue is draining \
far slower than it filled, so a transient burst wedges the control plane"
fi

section "the mailbox itself answers promptly while queues are idle"
# The mechanism, measured directly: `show workers` is one all-worker round trip.
st=$(date +%s%N); rc "$SOCK" show workers >/dev/null 2>&1; en=$(date +%s%N)
ms=$(( (en-st)/1000000 ))
info "one all-worker mailbox round trip: ${ms}ms"
if [ "$ms" -le 60 ]; then
    pass "mailbox round trip ${ms}ms"
else
    fail "mailbox round trip took ${ms}ms with $Q idle AF_XDP queues — commands are \
waiting out the poll timeout instead of being woken"
fi

finish
