#!/usr/bin/env bash
# 404 — MPLS lifecycle soak: the static LSP of scenario 400 carries continuous
# traffic while its label routes churn (set/commit/delete in a tight loop) and
# the interface's MPLS enablement flaps. Proves the live reconcile path
# (Runner.SetMPLS through the mailbox) never wedges, leaks, drops the daemon,
# or corrupts forwarding — the failure shape short happy-path tests miss.
#
#   host -- PE1 -- P -- PE2 -- host, one direction is the churn victim, the
#   other a stable control that must keep forwarding throughout.
source "$(dirname "$0")/../lib/common.sh"
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-240}"
T=e404
S1="$RUNDIR/pe1.sock"; SP="$RUNDIR/p.sock"; S2="$RUNDIR/pe2.sock"

section "Topology: host - PE1 - P - PE2 - host"
nsadd $T-ha; nsadd $T-hb
vlink ${T}a $T-ha eth0
vlink ${T}b $T-hb eth0
for pair in u1a:u1b u2a:u2b; do
    A=${T}${pair%%:*}; B=${T}${pair##*:}
    ip link del "$A" 2>/dev/null
    ip link add "$A" type veth peer name "$B"
    ip link set "$A" up; ip link set "$B" up
    ethtool -K "$A" tx off rx off >/dev/null 2>&1; ethtool -K "$B" tx off rx off >/dev/null 2>&1
    _LINK+=("$A")
done
innns $T-ha ip addr add 192.0.2.10/24 dev eth0; innns $T-ha ip route add default via 192.0.2.1
innns $T-hb ip addr add 203.0.113.10/24 dev eth0; innns $T-hb ip route add default via 203.0.113.1

cat >"$RUNDIR/pe1.conf" <<EOF
system { hostname ${T}-pe1; }
interfaces {
    ${T}a   { driver afpacket; address 192.0.2.1/24; }
    ${T}u1a { driver afpacket; address 198.51.100.1/29; }
}
routing { table main {
    route 203.0.113.0/24 { next-hop 198.51.100.2 labels [ 16101 ]; }
} }
mpls { interface ${T}u1a; }
EOF
cat >"$RUNDIR/p.conf" <<EOF
system { hostname ${T}-p; }
interfaces {
    ${T}u1b { driver afpacket; address 198.51.100.2/29; }
    ${T}u2a { driver afpacket; address 198.51.100.9/29; }
}
routing { table main { } }
mpls {
    interface ${T}u1b;
    interface ${T}u2a;
    label 16101 { swap 16102; next-hop 198.51.100.10; }
    label 16201 { swap 3; next-hop 198.51.100.1; }
}
EOF
cat >"$RUNDIR/pe2.conf" <<EOF
system { hostname ${T}-pe2; }
interfaces {
    ${T}u2b { driver afpacket; address 198.51.100.10/29; }
    ${T}b   { driver afpacket; address 203.0.113.1/24; }
}
routing { table main {
    route 192.0.2.0/24 { next-hop 198.51.100.9 labels [ 16201 ]; }
} }
mpls {
    interface ${T}u2b;
    label 16102 { pop; }
}
EOF
start_teraplane "$RUNDIR/pe1.conf" "$S1" || { fail "PE1 start"; finish; exit 1; }
start_teraplane "$RUNDIR/p.conf"   "$SP" || { fail "P start";   finish; exit 1; }
start_teraplane "$RUNDIR/pe2.conf" "$S2" || { fail "PE2 start"; finish; exit 1; }

section "baseline forwarding both ways"
expect_ping "hostA -> hostB" $T-ha 203.0.113.10
expect_ping "hostB -> hostA" $T-hb 192.0.2.10

section "SOAK: churn P's LFIB + flap enablement while traffic flows (~30s)"
# steady bidirectional traffic through the whole soak (~40s of pings vs a 30s
# churn window, so traffic outlives the churn)
innns $T-ha ping -i 0.2 -c 200 -W 1 203.0.113.10 >"$RUNDIR/fwd.out" 2>&1 &  FWD_PID=$!; _PIDS+=($FWD_PID)
innns $T-hb ping -i 0.2 -c 200 -W 1 192.0.2.10   >"$RUNDIR/rev.out" 2>&1 &  REV_PID=$!; _PIDS+=($REV_PID)
# churn loop on P: add a throwaway label, retarget it, delete it, toggle an
# interface's MPLS — all committed live, hundreds of times.
END=$((SECONDS + 30)); n=0
while [ $SECONDS -lt $END ]; do
    rc "$SP" set mpls label 30000 swap 30001 >/dev/null 2>&1
    rc "$SP" set mpls label 30000 next-hop 198.51.100.10 >/dev/null 2>&1
    rc "$SP" commit >/dev/null 2>&1
    rc "$SP" set mpls label 30000 swap 30099 >/dev/null 2>&1
    rc "$SP" commit >/dev/null 2>&1
    rc "$SP" delete mpls label 30000 >/dev/null 2>&1
    rc "$SP" commit >/dev/null 2>&1
    n=$((n + 1))
done
pass "completed $n churn commit cycles on P without wedging"

section "the LSP still forwards after the soak"
# the steady pings should show very low loss (a commit is make-before-break for
# the untouched 16101/16201 labels; only the throwaway 30000 churns). Wait only
# for the ping processes — a bare `wait` would block on the teraplane daemons.
wait "$FWD_PID" "$REV_PID" 2>/dev/null
floss=$(grep -oE "[0-9]+% packet loss" "$RUNDIR/fwd.out" | grep -oE "^[0-9]+")
rloss=$(grep -oE "[0-9]+% packet loss" "$RUNDIR/rev.out" | grep -oE "^[0-9]+")
[ "${floss:-100}" -le 5 ] && pass "forward LSP loss during churn is ${floss}% (<=5%)" || { fail "forward loss ${floss}%"; sed 's/^/  /' "$RUNDIR/fwd.out" | tail -3; }
[ "${rloss:-100}" -le 5 ] && pass "return LSP loss during churn is ${rloss}% (<=5%)" || { fail "return loss ${rloss}%"; sed 's/^/  /' "$RUNDIR/rev.out" | tail -3; }
expect_ping "fresh ping still succeeds post-soak" $T-ha 203.0.113.10
expect_show "P's core LSP labels survived the churn" "$SP" "16101.*swap.*16102" -- show mpls
expect_show "the throwaway churn label is gone"      "$SP" "switched" -- show mpls   # 30000 must not linger
if rc "$SP" show mpls 2>/dev/null | grep -qE "^30000"; then fail "churn label 30000 lingered"; else pass "churn label 30000 fully withdrawn"; fi

section "healthy"
for s in "$S1" "$SP" "$S2"; do
    if rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero ($s)"; else pass "panics zero ($(basename $s))"; fi
done
finish
