#!/usr/bin/env bash
# 428 — dual-homed eBGP between ONE FRR speaker and ONE Teraplane native speaker
# over two links. Both sessions therefore carry the same pair of BGP Identifiers,
# which is an ordinary operator design (two subinterfaces to the same neighbour,
# one primary and one live standby) and must not be mistaken for a connection
# collision.
#
# It also guards what actually broke on the physical lab: FRR could not bring up
# the SECOND session because zebra had never learned the second LCP twin's IPv4
# address, so it could not resolve the connection's local address to an
# interface ("nexthop_set failed ... intf (Unknown)") and reset each connection
# just after OPEN. The address was present in the kernel the whole time, which
# is what made it look like a BGP problem. Section 5 restarts the router with
# the routing daemons left running, which is the shape that exposed it.
#
#   FRR (AS 64500, router-id 10.10.0.1)            Teraplane native (AS 65010)
#     on lcp-e428a.2131 / .2154                      router-id 10.231.31.2
#        e428a =========== veth (tagged 2131 + 2154) =========== e428b
#            .213.1 / .215.3                         .213.2 / .215.2
SCENARIO_TIMEOUT=300   # the restart section rides FRR's reconnect backoff
# Addressing is lab-private on purpose. The sweep gives this lab a namespace of
# its own (lab.env), but run.sh started by hand runs FRR in the ROOT namespace,
# and a dev box that also hosts the physical dual-homed rig has ITS addresses
# on lcp-eno2.2154 there. Sharing that space made the lab's backup peer resolve
# to the box's own address, and the session sat Idle whenever the rig was up.
source "$(dirname "$0")/../lib/common.sh"
[ -x /usr/lib/frr/bgpd ] || { echo "SKIP: FRR not installed (apt install frr)"; exit 0; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit 0; }
frr_own_instance bgpd
T=e428
SOCKA="$RUNDIR/a.sock"   # the LCP/FRR router
SOCKB="$RUNDIR/b.sock"   # the native BGP speaker
TAP="lcp-${T}a"
V31="$TAP.2131"; V54="$TAP.2154"
FR=/run/frr-$T
frr_stop() { for d in bgpd zebra; do [ -f $FR/$d.pid ] && kill -9 "$(cat $FR/$d.pid)" 2>/dev/null; done; }
frr_stop; rm -rf $FR; mkdir -p $FR; chown frr:frr $FR
V() { vtysh --vty_socket $FR "$@"; }

section "Topology: two tagged links between the same two routers"
ip link del ${T}a 2>/dev/null
ip link add ${T}a type veth peer name ${T}b
_LINK+=(${T}a)
for l in ${T}a ${T}b; do ip link set "$l" up; ethtool -K "$l" tx off rx off >/dev/null 2>&1; done
# a service network behind the native speaker: `redistribute static` advertises
# routes that have a next-hop, so the advertised prefix needs somewhere to point.
nsadd $T-s; vlink ${T}c $T-s eth0
innns $T-s ip addr add 10.231.98.2/24 dev eth0
innns $T-s ip addr add 10.231.99.10/32 dev lo
innns $T-s ip route add default via 10.231.98.1

cat >"$RUNDIR/a.conf" <<CONF
system { hostname $T-a; }
interfaces {
    ${T}a { driver afpacket; linux-cp on;
        vlan 2131 { address 10.231.31.1/24; linux-cp on; }
        vlan 2154 { address 10.231.54.3/24; linux-cp on; }
    }
}
routing { table main { } }
CONF
cat >"$RUNDIR/b.conf" <<CONF
system { hostname $T-b; }
interfaces {
    ${T}b { driver afpacket;
        vlan 2131 { address 10.231.31.2/24; }
        vlan 2154 { address 10.231.54.2/24; }
    }
    ${T}c { driver afpacket; address 10.231.98.1/24; }
}
routing {
    table main { route 10.231.99.0/24 { next-hop 10.231.98.2; } }
    bgp {
        local-as 65010; router-id 10.231.31.2; redistribute static;
        filter accept { permit 0.0.0.0/0 orlonger; }
        neighbor 10.231.31.1 { peer-as 64500; import accept; export accept; }
        neighbor 10.231.54.3 { peer-as 64500; import accept; export accept; }
    }
}
CONF
start_teraplane "$RUNDIR/a.conf" "$SOCKA" || { fail "teraplane(a) start"; finish; exit 1; }
PIDA="$LASTPID"   # LASTPID is whichever daemon started LAST; remember this one
start_teraplane "$RUNDIR/b.conf" "$SOCKB" || { fail "teraplane(b) start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$V54" >/dev/null 2>&1 && break; sleep 0.1; done

section "both LCP twins carry their address, in the kernel AND in zebra"
ip -o addr show "$V31" | grep -q "10.231.31.1/24" && pass "kernel: $V31 has its address" || fail "kernel: $V31 missing its address"
ip -o addr show "$V54" | grep -q "10.231.54.3/24" && pass "kernel: $V54 has its address" || fail "kernel: $V54 missing its address"

cat >$FR/zebra.conf <<EOF
log file $FR/zebra.log
hostname $T-frr
debug zebra kernel
EOF
cat >$FR/bgpd.conf <<EOF
log file $FR/bgpd.log
hostname $T-frr
router bgp 64500
 bgp router-id 10.10.0.1
 neighbor 10.231.31.2 remote-as 65010
 neighbor 10.231.31.2 route-map PRIMARY-IN in
 neighbor 10.231.54.2 remote-as 65010
 neighbor 10.231.54.2 route-map BACKUP-IN in
 address-family ipv4 unicast
  neighbor 10.231.31.2 activate
  neighbor 10.231.54.2 activate
 exit-address-family
route-map PRIMARY-IN permit 10
 set local-preference 200
route-map BACKUP-IN permit 10
 set local-preference 150
EOF
chown frr:frr $FR/*.conf
/usr/lib/frr/zebra -d -f $FR/zebra.conf -i $FR/zebra.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/zebra.err
for i in $(seq 1 40); do [ -S $FR/zserv.api ] && break; sleep 0.1; done
/usr/lib/frr/bgpd -d -f $FR/bgpd.conf -i $FR/bgpd.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/bgpd.err
for i in $(seq 1 40); do [ -f $FR/bgpd.pid ] && break; sleep 0.1; done
[ -f $FR/zebra.pid ] && [ -f $FR/bgpd.pid ] || { fail "FRR did not start"; cat $FR/*.err 2>/dev/null | sed 's/^/  /'; frr_stop; finish; exit 1; }

# zebra must see BOTH addresses: FRR resolves a session's local address to an
# interface through zebra, and an address it never learned makes the session
# unbringable even though the kernel has it.
zaddr() { V -c "show interface $1" 2>/dev/null | grep -c "inet $2"; }
for i in $(seq 1 60); do [ "$(zaddr $V31 10.231.31.1/24)" = 1 ] && [ "$(zaddr $V54 10.231.54.3/24)" = 1 ] && break; sleep 0.5; done
[ "$(zaddr $V31 10.231.31.1/24)" = 1 ] && pass "zebra learned $V31's address" || fail "zebra never learned $V31's address"
[ "$(zaddr $V54 10.231.54.3/24)" = 1 ] && pass "zebra learned $V54's address" || { fail "zebra never learned $V54's address (the second session cannot come up)"; V -c "show interface $V54" | sed 's/^/  /'; }

section "both sessions establish, with the same router-id pair on each"
bgpup() { V -c "show bgp summary" 2>/dev/null | grep -E "^$1 " | grep -qvE "Active|Idle|Connect"; }
ok=""; for i in $(seq 1 80); do bgpup 10.231.31.2 && bgpup 10.231.54.2 && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "FRR: both neighbours to the same router are up" || { fail "a session to the same router never came up"; V -c "show bgp summary" | sed 's/^/  /'; grep -iE "nexthop_set|collision|Unknown" $FR/bgpd.log 2>/dev/null | tail -5 | sed 's/^/  /'; }
nb=$(rc "$SOCKB" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -c ESTABLISHED)
[ "$nb" = 2 ] && pass "native speaker: both sessions ESTABLISHED" || { fail "native speaker has $nb of 2 sessions"; rc "$SOCKB" show bgp | sed 's/^/  /'; }
# Same identifier on both sessions is the whole point: prove it rather than assume it.
ids=$(V -c "show bgp neighbors" 2>/dev/null | grep -c "remote router ID 10.231.31.2")
[ "${ids:-0}" -ge 2 ] && pass "both FRR sessions report the same remote router ID (no collision)" || fail "expected the same remote router ID on both sessions, got $ids"

section "local-pref picks the primary; the backup is a live standby"
sel() { V -c "show ip route 10.231.99.0/24" 2>/dev/null | grep -oE "10\.231\.(31|54)\.2" | head -1; }
ok=""; for i in $(seq 1 60); do [ "$(sel)" = "10.231.31.2" ] && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "primary (local-pref 200, via 10.231.31.2) is selected" || { fail "primary not selected, got '$(sel)'"; V -c "show bgp ipv4 unicast 10.231.99.0/24" | sed 's/^/  /'; }
V -c "show bgp ipv4 unicast 10.231.99.0/24" 2>/dev/null | grep -q "10.231.54.2" && pass "the backup path is present and ready" || fail "the backup path is not in the BGP table"

section "the primary fails: the backup takes over"
V -c "configure terminal" -c "router bgp 64500" -c "neighbor 10.231.31.2 shutdown" -c "end" >/dev/null 2>&1
ok=""; for i in $(seq 1 60); do [ "$(sel)" = "10.231.54.2" ] && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "backup (local-pref 150, via 10.231.54.2) took over" || { fail "backup did not take over, got '$(sel)'"; V -c "show bgp summary" | sed 's/^/  sum: /'; V -c "show ip route 10.231.99.0/24" | sed 's/^/  rt: /'; V -c "show bgp ipv4 unicast 10.231.99.0/24" | sed 's/^/  bgp: /'; }
V -c "configure terminal" -c "router bgp 64500" -c "no neighbor 10.231.31.2 shutdown" -c "end" >/dev/null 2>&1
ok=""; for i in $(seq 1 60); do [ "$(sel)" = "10.231.31.2" ] && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "the primary is preferred again once it returns" || fail "the primary did not win back the route"

section "the router restarts under a running FRR: both twins come back"
# lost <device> : says so when zebra threw the device's address away. zebra 8.4.4
# reads devices and addresses on two sockets; on a busy host it can come to the
# address of a new device first, and then drops it. Teraplane announces it again
# after 1, 5 and 15 s, so zebra has it in the end.
lost() {
	local n; n=$(cat /sys/class/net/$1/ifindex)
	grep -A1 "INTF_ADDR_ADD, ifindex ($n)" $FR/zebra.log | grep "can't find ifp" | sed 's/^/  zebra dropped an address: /'
}
# The physical failure's shape: the routing daemons outlive the dataplane, so a
# twin address the daemon never learns is never re-announced either.
kill "$PIDA" 2>/dev/null; wait "$PIDA" 2>/dev/null
# One twin is left over with its address, as after a crash. A daemon that missed
# the address the first time learns it only if Teraplane announces it again.
# announced : the kernel said that the twin has its address (not that it lost it:
# those lines begin with "Deleted").
announced() { grep -qE "^$LEFT: $V54 .*inet 10\.231\.54\.3/24" "$RUNDIR/addr.log"; }
_LINK+=($TAP); ip tuntap add dev $TAP mode tap && ip link add link $TAP name $V54 type vlan id 2154; LEFT=$(cat /sys/class/net/$V54/ifindex)
ip monitor address >>"$RUNDIR/addr.log" & MON=$!; _PIDS+=($MON)
for i in 1 2 3; do sleep 0.5; ip addr replace 10.231.54.3/24 dev $V54 && wait_for 3 announced && break; done
if [ -n "$LEFT" ] && announced; then pass "a twin is left over, with its address"; else fail "no twin with its address could be left over: the checks on it below prove nothing"; fi
: >"$RUNDIR/addr.log" # from here on it is Teraplane that announces
start_teraplane "$RUNDIR/a.conf" "$SOCKA" || { fail "teraplane(a) restart"; frr_stop; finish; exit 1; }
for i in $(seq 1 60); do ip link show "$V54" >/dev/null 2>&1 && break; sleep 0.1; done
for i in $(seq 1 60); do [ "$(zaddr $V31 10.231.31.1/24)" = 1 ] && [ "$(zaddr $V54 10.231.54.3/24)" = 1 ] && break; sleep 0.5; done
[ "$(zaddr $V31 10.231.31.1/24)" = 1 ] && pass "after restart, zebra has $V31's address" || { fail "after restart, zebra lost $V31's address"; lost $V31; }
[ "$(zaddr $V54 10.231.54.3/24)" = 1 ] && pass "after restart, zebra has $V54's address" || { fail "after restart, zebra lost $V54's address: the session on it can never come up"; lost $V54; ip -o addr show $V54 | sed 's/^/  kernel: /'; V -c "show interface $V54" | grep inet | sed 's/^/  zebra: /'; }
[ -n "$LEFT" ] && [ "$(cat /sys/class/net/$V54/ifindex)" = "$LEFT" ] && pass "the twin left over was taken over, not made anew" || fail "$V54 is another device: the next check proves nothing"
wait_for 5 announced; kill $MON 2>/dev/null; announced && pass "its address was announced again" || fail "its address was not announced again: a daemon that missed it never learns it"
V -c "clear bgp *" >/dev/null 2>&1   # skip FRR's reconnect backoff; the assertion is that they CAN come back, not how patiently
ok=""; for i in $(seq 1 300); do bgpup 10.231.31.2 && bgpup 10.231.54.2 && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "both sessions re-establish after the restart" || { fail "a session did not come back after the restart"; V -c "show bgp summary" | sed 's/^/  /'; rc "$SOCKA" show bgp 2>/dev/null | sed 's/^/  a: /'; rc "$SOCKB" show bgp | sed 's/^/  b: /'; grep -iE "nexthop_set|intf \(Unknown\)" $FR/bgpd.log 2>/dev/null | tail -3 | sed 's/^/  /'; }

section "No panics"
grep -lq panic "$RUNDIR"/a.sock.log "$RUNDIR"/b.sock.log 2>/dev/null && fail "panic in a daemon log" || pass "no panics"
frr_stop
finish
