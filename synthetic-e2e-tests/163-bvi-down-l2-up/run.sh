#!/usr/bin/env bash
# 163 — the BVI (the L3 gateway of a bridge domain) can go down while the L2 domain keeps switching.
# Deactivating the IRB unit removes the routed gateway - a client on another subnet can no longer
# reach the bridged hosts, and the gateway IP stops answering - but the bridged hosts still reach
# EACH OTHER at L2, because switching does not depend on the BVI. Re-activating the IRB restores the
# gateway. This separates the L2 plane from the L3 gateway in an IRB, a distinction operators rely on.
#
#   client 10.60.0.10 ─ e163c teraplane (BVI irb.10 = 10.50.0.1) bd ── h1 10.50.0.10 , h2 10.50.0.11
source "$(dirname "$0")/../lib/common.sh"
T=e163
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology (a bridged LAN with a BVI gateway + a routed client)"
nsadd $T-cl; nsadd $T-h1; nsadd $T-h2
vlink ${T}c $T-cl eth0
innns $T-cl ip addr add 10.60.0.10/24 dev eth0; innns $T-cl ip route add default via 10.60.0.1
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}bd type veth peer name ${T}bdp; _LINK+=(${T}bd)
ip link set ${T}bdp master ${T}br up; ip link set ${T}bd up
ethtool -K ${T}bd tx off rx off >/dev/null 2>&1; ethtool -K ${T}bdp tx off rx off >/dev/null 2>&1
i=10; for ns in $T-h1 $T-h2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.50.0.$i/24 dev eth0; innns $ns ip route add default via 10.50.0.1
	i=$((i+1))
done
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}c  { driver afpacket; address 10.60.0.1/24; }
    ${T}bd { driver afpacket; bridge-domain bd; }
    irb    { unit 10 { address 10.50.0.1/24; } }
}
bridge-domains {
    bd {
        l3-interface irb.10;
        mac 02:00:00:00:50:01;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
# warm both planes: L2 learning for the bridged hosts + the routed client path into the BVI
innns $T-h1 ping -c1 -W1 10.50.0.1 >/dev/null 2>&1; innns $T-h2 ping -c1 -W1 10.50.0.1 >/dev/null 2>&1
innns $T-cl ping -c1 -W1 10.60.0.1 >/dev/null 2>&1; innns $T-cl ping -c1 -W1 10.50.0.10 >/dev/null 2>&1

section "baseline: L2 switching AND the L3 gateway both work"
expect_ping "h1 -> h2 (bridged L2)"                 $T-h1 10.50.0.11
expect_ping "h1 -> BVI gateway 10.50.0.1 (L3)"      $T-h1 10.50.0.1
expect_ping "client -> h1 routed IN via the BVI"    $T-cl 10.50.0.10

section "bring the BVI L3 down (remove its address): the L3 gateway goes away"
rc "$SOCK" delete interfaces irb unit 10 address 10.50.0.1/24 >/dev/null 2>&1
rc "$SOCK" commit -comment "bvi-down" >/dev/null 2>&1
expect_noping "the BVI gateway 10.50.0.1 no longer answers"      $T-h1 10.50.0.1
expect_noping "the client can no longer route in to h1"          $T-cl 10.50.0.10

section "...but the L2 domain keeps switching (independent of the BVI)"
expect_ping "h1 -> h2 STILL works at L2 with the BVI down" $T-h1 10.50.0.11

section "restore the BVI L3 (re-add the address): the L3 gateway comes back"
rc "$SOCK" set interfaces irb unit 10 address 10.50.0.1/24 >/dev/null 2>&1
rc "$SOCK" commit -comment "bvi-up" >/dev/null 2>&1
innns $T-h1 ping -c1 -W1 10.50.0.1 >/dev/null 2>&1; innns $T-cl ping -c1 -W1 10.50.0.10 >/dev/null 2>&1
expect_ping "h1 -> BVI gateway answers again"        $T-h1 10.50.0.1
expect_ping "client -> h1 routed IN again"           $T-cl 10.50.0.10

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
