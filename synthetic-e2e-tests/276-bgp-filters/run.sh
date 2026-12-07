#!/usr/bin/env bash
# 276 - BGP import filters. A peer advertises two prefixes; teraplane's per-neighbor
# import filter denies one. Only the permitted prefix is accepted into the RIB and
# forwards; the denied one is still RECEIVED (adj-rib-in) but not ACCEPTED, so
# show bgp reports received=2 accepted=1. Then a live commit tightens the filter
# and the newly-denied prefix is withdrawn.
#
#   BIRD 10.0.0.10 (owns 192.0.2.1 + 198.51.100.1) --veth-- e276i 10.0.0.1 (teraplane)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e276
SOCK="$RUNDIR/$T.sock"

section "Topology: one peer advertising two prefixes"
nsadd $T-r; nsadd $T-c
vlink ${T}i $T-r eth0
vlink ${T}j $T-c eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip addr add 192.0.2.1/24 dev eth0
innns $T-r ip addr add 198.51.100.1/24 dev eth0
innns $T-r ip route add default via 10.0.0.1
innns $T-c ip addr add 10.0.1.10/24 dev eth0
innns $T-c ip route add default via 10.0.1.1

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as 65010;
    neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export filter { if net = 192.0.2.0/24 || net = 198.51.100.0/24 then accept; reject; }; };
}
EOF

# teraplane with an import filter that DENIES 198.51.100.0/24 (default-accept the rest).
gen() { # <import-rules>
	cat <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter from-peer {
$1
        }
        neighbor 10.0.0.10 {
            peer-as 65010;
            import from-peer;
        }
    }
}
EOF
}
gen "            deny 198.51.100.0/24;
            permit 0.0.0.0/0 orlonger;" >"$RUNDIR/teraplane.conf"

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-c ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
haveN() { for i in $(seq 1 40); do rib | grep -qE "$1" && return 0; sleep 0.25; done; return 1; }
goneN() { for i in $(seq 1 40); do rib | grep -qE "$1" || return 0; sleep 0.25; done; return 1; }

section "the session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail; finish; exit 1; }

section "the permitted prefix is accepted; the denied one is not"
haveN "^192\.0\.2\.0/24[[:space:]]+bgp" && pass "192.0.2.0/24 (permitted) learned" || fail "permitted prefix missing"
# 198.51.100.0/24 must NOT be installed. Give the session time to fully converge first.
sleep 1
if rib | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp"; then fail "198.51.100.0/24 (denied) leaked into the RIB"; else pass "198.51.100.0/24 (denied) not in the RIB"; fi

section "show bgp shows it was RECEIVED but not ACCEPTED (received=2 accepted=1)"
# columns: NEIGHBOR PEER-AS TABLE STATE UPTIME RECEIVED ACCEPTED MSG-RX/TX
line=$(bgp | grep -E "10\.0\.0\.10")
recv=$(echo "$line" | awk '{print $6}'); acc=$(echo "$line" | awk '{print $7}')
echo "  bgp: $line"
[ "$recv" = "2" ] && pass "received = 2 (both prefixes in adj-rib-in)" || fail "received=$recv, want 2"
[ "$acc" = "1" ]  && pass "accepted = 1 (import filter dropped one)"   || fail "accepted=$acc, want 1"

section "data plane: permitted forwards, denied does not"
expect_ping   "client -> 192.0.2.1 (permitted route)" $T-c 192.0.2.1
expect_noping "client -> 198.51.100.1 (denied, no route)" $T-c 198.51.100.1

section "tighten the filter live: also deny 192.0.2.0/24 -> it withdraws"
gen "            deny 198.51.100.0/24;
            deny 192.0.2.0/24;
            permit 0.0.0.0/0 orlonger;" >"$RUNDIR/teraplane.conf"
expect_ok "config load (add a deny)" rc "$SOCK" config load "$RUNDIR/teraplane.conf"
expect_ok "commit" rc "$SOCK" commit -comment tighten
goneN "^192\.0\.2\.0/24[[:space:]]+bgp" && pass "192.0.2.0/24 withdrawn after the filter change (live)" || fail "route not withdrawn after filter tightened"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
