#!/usr/bin/env bash
# 450 - the Linux Control Plane TAP carries the port MAC, and keeps it. Two
# things can put another MAC on the TAP: the host (systemd-udevd's persistent
# MACAddressPolicy handles the TAP's add event asynchronously and can land after
# teraplane's own SetMAC -- seen on AL2023, one bring-up in ~15, kernel frames then
# carry a source the fabric drops and BGP never comes up), and a port restart
# that changes the port's MAC while the mirror topology is unchanged (the
# mirror used to keep the old MAC, and a guard pinned to it would fight the
# operator). The link listener restores the port MAC on any rewrite; a restart
# whose MAC differs rebuilds the mirror. Proof: change the veth's MAC, force a
# same-topology restart with a driver change, and the TAP follows; rewrite the
# TAP by hand, and it is put back.
#
#   host 10.0.0.2 --veth-- e450i (teraplane, linux-cp) --tap--> lcp-e450i (10.0.0.1, kernel)
source "$(dirname "$0")/../lib/common.sh"
T=e450
SOCK="$RUNDIR/$T.sock"; HOSTIF="lcp-${T}i"
nsadd $T-h; vlink ${T}i $T-h eth0
innns $T-h ip addr add 10.0.0.2/24 dev eth0
ip link set ${T}i arp off 2>/dev/null
conf() { cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces { ${T}i { driver $1; address 10.0.0.1/24; linux-cp on; } }
routing { table main { } }
EOC
}
conf afpacket
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$HOSTIF" >/dev/null 2>&1 && break; sleep 0.1; done
mac() { ip -o link show "$1" | grep -oE 'link/ether [0-9a-f:]+' | awk '{print $2}'; }
section "1. mirror up with the port MAC"
[ "$(mac ${T}i)" = "$(mac $HOSTIF)" ] && pass "TAP MAC $(mac $HOSTIF) == port" || fail "TAP $(mac $HOSTIF) != port $(mac ${T}i)"
innns $T-h ping -c 2 -W 2 10.0.0.1 >/dev/null 2>&1 && pass "ping through the TAP" || fail "ping"

section "2. operator changes the port MAC, then a same-topology port restart (driver afpacket -> afxdp generic)"
NEW=02:aa:bb:cc:dd:01
ip link set ${T}i down; ip link set ${T}i address $NEW; ip link set ${T}i up
conf "afxdp; generic"
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "driver change after a mac change" 2>&1)
echo "$out" | grep -qi "commit complete" && pass "commit applied" || fail "commit: $out"
ok=""; for i in $(seq 1 60); do [ "$(mac $HOSTIF 2>/dev/null)" = "$NEW" ] && { ok=1; break; }; sleep 0.1; done
[ -n "$ok" ] && pass "TAP carries the new port MAC $NEW after the restart" || fail "TAP MAC is $(mac $HOSTIF), port is $NEW"
innns $T-h ip neigh flush all
innns $T-h ping -c 2 -W 2 10.0.0.1 >/dev/null 2>&1 && pass "ping through the rebuilt TAP" || fail "ping after rebuild"

section "3. the guard now defends the NEW mac, not the old one"
ip link set $HOSTIF address 1a:ec:96:db:7a:91
ok=""; for i in $(seq 1 30); do [ "$(mac $HOSTIF)" = "$NEW" ] && { ok=1; break; }; sleep 0.1; done
[ -n "$ok" ] && pass "rewrite undone to $NEW" || fail "TAP left at $(mac $HOSTIF)"
grep -c "restored the port mac" "$SOCK.log" | grep -q '^[1-9]' && pass "restore logged" || fail "no restore log"
grep -q "rewrote the tap mac.*failed" "$SOCK.log" && fail "a restore failed" || pass "no failed restore"
grep -qiE "panic|fatal" "$SOCK.log" && fail "panic" || pass "no panics"
grep -i "lcp" "$SOCK.log" | grep -iE "warn|error" | grep -v "restored the port mac" | sed 's/^/  /' | tail -5
finish
