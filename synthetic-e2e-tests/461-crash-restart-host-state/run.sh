#!/usr/bin/env bash
# 461 - a SIGKILL, a restart, and the host's NIC settings.
#
# On AF_XDP the daemon changes three things on the host for as long as a port is
# bound, and puts them back on a clean shutdown:
#   - the NIC's RX queue count, narrowed to the queues it binds (channels);
#   - the receive VLAN offloads of a trunk port (rx-vlan-hw-parse);
#   - GRO on the device below a generic-mode VLAN port.
# The XDP program (a BPF link), the TAPs and the promiscuous hold die with the
# process. These three do not: they are ethtool settings, and a SIGKILL (an OOM
# kill, systemd's stop timeout, a crash) leaves them changed.
#
# Contract: the daemon that comes up after the crash treats the leftovers as
# its own, not as the host's settings: it puts them back before opening a port.
# So a config a clean host accepts (here every queue of the NIC) still boots, and
# a clean stop leaves every device as it was before the FIRST daemon.
#
#   e461q (4 rx queues, queues 1)   e461t (trunk, vlan 7)   e461g.7 (generic, GRO on e461g)
source "$(dirname "$0")/../lib/common.sh"
T=e461
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/$T-state"
mkdir -p "$STATE"

rxq()  { ls -d /sys/class/net/"$1"/queues/rx-* 2>/dev/null | wc -l; }
feat() { ethtool -k "$1" 2>/dev/null | awk -v k="$2:" '$1==k{print $2}'; }
snap() { echo "q=$(rxq ${T}q) rxvlan=$(feat ${T}t rx-vlan-offload) gro=$(feat ${T}g generic-receive-offload)"; }

section "Topology"
nsadd $T-q; nsadd $T-t; nsadd $T-g
ip link del ${T}q 2>/dev/null
ip link add ${T}q numrxqueues 4 numtxqueues 4 type veth peer name eth0 numrxqueues 4 numtxqueues 4 netns $T-q
_LINK+=(${T}q)
ip link set ${T}q up; ethtool -K ${T}q tx off rx off >/dev/null 2>&1
innns $T-q ip link set eth0 up; innns $T-q ethtool -K eth0 tx off rx off >/dev/null 2>&1
innns $T-q ip addr add 10.61.1.10/24 dev eth0

vlink ${T}t $T-t eth0
ethtool -K ${T}t rxvlan on >/dev/null 2>&1
# The tag goes in the frame, not in skb metadata, as it would off a real wire.
innns $T-t ethtool -K eth0 txvlan off >/dev/null 2>&1
innns $T-t ip link add link eth0 name eth0.7 type vlan id 7
innns $T-t ip link set eth0.7 up
innns $T-t ip addr add 10.61.2.10/24 dev eth0.7

mkg() { # <gro on|off>: (re)create e461g and the VLAN on top; a new veth has GRO off
	vlink ${T}g $T-g eth0
	[ "$1" = on ] && { ethtool -K ${T}g gro off >/dev/null 2>&1; ethtool -K ${T}g gro on >/dev/null 2>&1; }
	ip link add link ${T}g name ${T}g.7 type vlan id 7; ip link set ${T}g.7 up
	innns $T-g ip link add link eth0 name eth0.7 type vlan id 7
	innns $T-g ip link set eth0.7 up
	innns $T-g ip addr add 10.61.3.10/24 dev eth0.7
}
mkg on

BASE=$(snap)
[ "$BASE" = "q=4 rxvlan=on gro=on" ] \
	&& pass "precondition: $BASE" || fail "precondition not met, the lab would prove nothing: $BASE"

mk() { # <file> <queues on e461q>
	cat >"$1" <<EOF
system { hostname $T; }
interfaces {
    ${T}q { driver afxdp; generic; queues $2; address 10.61.1.1/24; }
    ${T}t { driver afxdp; generic; vlan 7 { address 10.61.2.1/24; } }
    ${T}g.7 { driver afxdp; generic; address 10.61.3.1/24; }
}
routing { table main { } }
EOF
}
mk "$RUNDIR/one.conf" 1
mk "$RUNDIR/four.conf" 4

pingall() {
	expect_ping "$1: e461q forwards" $T-q 10.61.1.1
	expect_ping "$1: the trunk's vlan 7 answers" $T-t 10.61.2.1
	expect_ping "$1: the generic VLAN port answers" $T-g 10.61.3.1
}

stopd() { kill "$1"; for _ in $(seq 1 50); do kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
	kill -0 "$1" 2>/dev/null && fail "the daemon did not stop on SIGTERM"; rm -f "$SOCK"; }
crash() { # <conf> <label>: boot, check it changed all three, SIGKILL it
	start_teraplane "$1" "$SOCK" "$STATE" || { fail "$2: daemon start"; finish; exit 1; }
	pingall "$2"
	local s; s=$(snap)
	[ "$s" = "q=1 rxvlan=off gro=off" ] && pass "$2, while bound: $s" || fail "$2, while bound, expected all changed: $s"
	kill -9 "$LASTPID"; wait "$LASTPID" 2>/dev/null; rm -f "$SOCK"
	info "after the SIGKILL (the kernel keeps ethtool settings): $(snap)"
}

section "1. crash, restart on the same config, clean stop: the host is put back"
crash "$RUNDIR/one.conf" "first daemon"
start_teraplane "$RUNDIR/one.conf" "$SOCK" "$STATE" || { fail "restart after the crash"; finish; exit 1; }
pingall "after the crash"
expect_ok "the restart says what it put back" grep -q "restored a NIC setting a previous daemon left changed" "$LASTLOG"
stopd "$LASTPID"
S=$(snap)
[ "$S" = "$BASE" ] && pass "clean stop restored the host: $S" || fail "not restored: $S (before the first daemon: $BASE)"

section "2. crash, then a config a clean host accepts (every queue of the NIC) still boots"
crash "$RUNDIR/one.conf" "second daemon"
if start_teraplane "$RUNDIR/four.conf" "$SOCK" "$STATE"; then
	pass "restarted with queues 4 on a NIC the crash left at 1"
	pingall "queues 4 after the crash"
	[ "$(rxq ${T}q)" = 4 ] && pass "e461q bound with all 4 queues" || fail "e461q has $(rxq ${T}q) rx queues, wanted 4"
	stopd "$LASTPID"
else
	fail "restart refused after the crash"
fi

section "3. a second daemon on other devices leaves a live daemon's changes alone"
nsadd $T-x; vlink ${T}x $T-x eth0; innns $T-x ip addr add 10.61.9.10/24 dev eth0
cat >"$RUNDIR/x.conf" <<EOF
system { hostname ${T}x; }
interfaces { ${T}x { driver afpacket; address 10.61.9.1/24; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/one.conf" "$SOCK" "$STATE" || fail "daemon A"
PA=$LASTPID
start_teraplane "$RUNDIR/x.conf" "$RUNDIR/x.sock" "$RUNDIR/x-state" || fail "daemon B"
PB=$LASTPID; LB=$LASTLOG
expect_ping "daemon B forwards" $T-x 10.61.9.1
S=$(snap)
[ "$S" = "q=1 rxvlan=off gro=off" ] && pass "daemon A's changes are still in place: $S" || fail "daemon B's start undid daemon A's changes: $S"
grep -q "restored a NIC setting" "$LB" && fail "daemon B restored something a live daemon owns" || pass "daemon B restored nothing"
pingall "daemon A beside daemon B"

section "4. a live port restart releases the removed port's GRO, and a crash after it does not bring the entry back"
rc "$SOCK" delete interfaces ${T}g.7 >/dev/null 2>&1
if rc "$SOCK" commit >/dev/null 2>&1; then pass "commit removing ${T}g.7"; else fail "commit removing ${T}g.7"; fi
[ "$(feat ${T}g generic-receive-offload)" = on ] && pass "GRO is back on ${T}g once the port left" || fail "GRO on ${T}g: $(feat ${T}g generic-receive-offload)"
ethtool -K ${T}g gro off >/dev/null 2>&1   # the operator's own choice now; a stale restore would undo it
expect_ping "after the port restart: e461q forwards" $T-q 10.61.1.1
expect_ping "after the port restart: the trunk's vlan 7 answers" $T-t 10.61.2.1
kill -9 "$PA"; wait "$PA" 2>/dev/null; rm -f "$SOCK"
start_teraplane "$RUNDIR/x.conf" "$RUNDIR/x2.sock" "$RUNDIR/x2-state" || fail "daemon C"
if grep -q "iface=${T}g " "$LASTLOG"; then fail "the crash restored GRO the live commit had already released"
else pass "${T}g left as the operator set it (GRO $(feat ${T}g generic-receive-offload))"; fi
if [ "$(rxq ${T}q)" = 4 ] && [ "$(feat ${T}t rx-vlan-offload)" = on ]; then
	pass "daemon C, on other devices, restored the dead daemon's queues and offloads"
else fail "after daemon A's crash: $(snap)"; fi
stopd "$LASTPID"; kill "$PB"; wait "$PB" 2>/dev/null

section "5. a device recreated while no daemon runs gets nothing of the old one's settings"
mkg on
# Section 4's commit rewrote one.conf without e461g.7 (a commit writes the file
# it booted from). It must keep `queues 1`: unset means every queue the NIC has,
# and the printer used to drop a 1, so the next boot took all four.
grep -q "queues 1;" "$RUNDIR/one.conf" && pass "the rewritten config keeps queues 1" \
	|| fail "the commit's rewrite dropped queues 1: $(tr -s ' \n' ' ' <"$RUNDIR/one.conf")"
mk "$RUNDIR/one.conf" 1
crash "$RUNDIR/one.conf" "fifth daemon"
mkg off   # the same name, a new ifindex, a new veth's defaults (GRO off)
start_teraplane "$RUNDIR/one.conf" "$SOCK" "$STATE" || fail "restart after recreating ${T}g"
if grep -q "iface=${T}g " "$LASTLOG"; then fail "restored GRO onto a device that never had it"
else pass "nothing restored onto the recreated ${T}g"; fi
stopd "$LASTPID"
[ "$(feat ${T}g generic-receive-offload)" = off ] && pass "the recreated ${T}g keeps its own default (GRO off)" || fail "the recreated ${T}g has GRO $(feat ${T}g generic-receive-offload)"
mkg on   # back to the baseline for the last section

section "6. with no crash, a clean run leaves nothing behind"
start_teraplane "$RUNDIR/one.conf" "$SOCK" "$STATE" || fail "third daemon"
stopd "$LASTPID"
S=$(snap)
[ "$S" = "$BASE" ] && pass "clean run restored: $S" || fail "clean run left: $S"
grep -q "restored a NIC setting" "$LASTLOG" && fail "a clean boot claimed to restore something" || pass "a boot after a clean stop restores nothing"
finish
