#!/usr/bin/env bash
# 104 — interface MTU limits. The configurable L3 MTU is 68..9216 (the largest buffer tier), and an
# IPv6-bearing interface may not drop below the RFC 8200 floor of 1280. Out-of-range values
# are rejected at config; the maximum (9216) is valid and actually forwards a jumbo frame.
source "$(dirname "$0")/../lib/common.sh"
T=e104
SOCK="$RUNDIR/$T.sock"

# reject <desc> <conf> <errstr>
reject() { local d="$1" f="$RUNDIR/bad.conf"; printf '%s\n' "$2" >"$f"; expect_reject_config "$d" "$f" "$3"; }

section "out-of-range and IPv6-floor MTUs are rejected at config"
reject "mtu below the 68 minimum" \
'system { hostname e104; }
interfaces { e104a { driver afpacket; address 10.0.0.1/24; mtu 67; } }' \
'out of range|68'
reject "mtu above the 9216 maximum" \
'system { hostname e104; }
interfaces { e104a { driver afpacket; address 10.0.0.1/24; mtu 9217; } }' \
'out of range|9216'
reject "mtu below the IPv6 minimum 1280 on a v6 interface" \
'system { hostname e104; }
interfaces { e104a { driver afpacket; address 2001:db8::1/64; mtu 1000; } }' \
'IPv6 minimum|1280'
reject "a VLAN subif mtu out of range" \
'system { hostname e104; }
interfaces { e104a { driver afpacket; vlan 10 { address 10.0.0.1/24; mtu 10000; } } }' \
'out of range|9216'
reject "a VLAN subif mtu above its parent's" \
'system { hostname e104; }
interfaces { e104a { driver afpacket; mtu 1500; vlan 10 { address 10.0.0.1/24; mtu 9000; } } }' \
"exceeds the parent's mtu"
reject "a VLAN subif mtu above a parent left at the default 1500" \
'system { hostname e104; }
interfaces { e104a { driver afpacket; vlan 10 { address 10.0.0.1/24; mtu 9000; } } }' \
"exceeds the parent's mtu 1500"

section "the maximum MTU (9216) is valid and forwards a jumbo frame"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
# teraplane raises its own veth ends to the configured MTU at open; the hosts' ends are ours to set.
innns $T-a ip link set eth0 mtu 9216; innns $T-b ip link set eth0 mtu 9216
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; mtu 9216; }
    ${T}b { driver afpacket; address 10.0.1.1/24; mtu 9216; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start with mtu 9216"; finish; exit 1; }
expect_show "show interfaces reports mtu 9216" "$SOCK" "9216" -- show interfaces
[ "$(cat /sys/class/net/${T}a/mtu)" = 9216 ] && pass "teraplane raised its veth end to 9216 at open" || fail "teraplane's veth end is at mtu $(cat /sys/class/net/${T}a/mtu), not 9216"
expect_ping "a normal ping forwards at mtu 9216" $T-a 10.0.1.10

section "a 9000-byte frame (fits the 9216 MTU) forwards intact, unfragmented"
CAP="$RUNDIR/big.pcap"; capture $T-b eth0 "icmp" "$CAP"
innns $T-a ping -c2 -i0.3 -W2 -M do -s 9000 10.0.1.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "a 9000-byte ping reaches hostB whole (DF set, under the 9216 MTU)" "$CAP" "10\.0\.0\.10 > 10\.0\.1\.10.*length 9008"
if rc "$SOCK" show interfaces 2>/dev/null | grep -qiE "oversize.*[1-9]"; then fail "an oversize drop was counted at 9000 bytes"; else pass "no oversize drops: the frame fit one buffer"; fi

section "the IPv6 floor (1280) is exactly the boundary: 1279 rejected, 1280 accepted"
# use dummy netdevs (free — not the live daemon's veths) so a fresh teraplane can bind them
for d in ${T}z1 ${T}z2; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
printf 'system { hostname %s; }\ninterfaces { %sz1 { driver afpacket; address 2001:db8::1/64; mtu 1279; } }\nrouting { table main { } }\n' "$T" "$T" >"$RUNDIR/below.conf"
printf 'system { hostname %s; }\ninterfaces { %sz1 { driver afpacket; address 2001:db8::1/64; mtu 1280; } %sz2 { driver afpacket; address 10.9.0.1/24; } }\nrouting { table main { } }\n' "$T" "$T" "$T" >"$RUNDIR/floor.conf"
expect_reject_config "mtu 1279 (one below the v6 floor) is rejected" "$RUNDIR/below.conf" "IPv6 minimum|1280"
expect_accept_config "mtu 1280 (exactly the v6 floor) is accepted"    "$RUNDIR/floor.conf"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
