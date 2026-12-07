#!/usr/bin/env bash
# 324 - AS-path regex matching. A peer sends two prefixes; one has AS 65099 injected
# into its AS-path and one does not. `_65099_` (present anywhere) denies only the one
# carrying 65099; `_65011_` (the peer's own AS, in both paths) denies both -- showing a
# specific-AS filter and a transit-AS filter.
#
#   peer 10.0.0.10 (AS 65011) --e324i 10.0.0.1  teraplane
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e324
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-1; vlink ${T}i $T-1 eth0
innns $T-1 ip addr add 10.0.0.10/24 dev eth0
innns $T-1 ip route add default via 10.0.0.1

apply() { # <deny-rule>
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
 local-as 65001; router-id 10.0.0.1;
        filter f {
            $1
            permit 0.0.0.0/0 orlonger;
        }
        neighbor 10.0.0.10 { peer-as 65011; import f; }
    }
}
EOF
}

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane {
    local as 65011; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export filter {
        if source != RTS_STATIC then reject;
        if net = 198.51.100.0/24 then bgp_path.prepend(65099);
        accept;
    }; };
}
EOF

apply 'deny as-path "_65099_";'
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-1 bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
has() { for i in $(seq 1 40); do rib | grep -qE "^$1[[:space:]]+bgp" && return 0; sleep 0.25; done; return 1; }
gone() { for i in $(seq 1 30); do rib | grep -qE "^$1[[:space:]]+bgp" || return 0; sleep 0.25; done; return 1; }
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 1.5; }

section "session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }

section "_65099_ (present anywhere) denies only the prefix carrying AS 65099"
has "203\.0\.113\.0/24" && pass "203.0.113.0/24 kept (its path has no 65099)" || fail "203 wrongly denied"
gone "198\.51\.100\.0/24" && pass "198.51.100.0/24 denied (its path contains 65099)" || { fail "_65099_ did not match"; rib|grep bgp|sed 's/^/  /'; }

section "_65011_ (anywhere) denies BOTH (65011 is in both paths)"
reload 'deny as-path "_65011_";' anywhere
gone "203\.0\.113\.0/24"  && pass "203.0.113.0/24 denied (65011 present)" || fail "203 not denied by _65011_"
gone "198\.51\.100\.0/24" && pass "198.51.100.0/24 denied (65011 present)" || fail "198 not denied by _65011_"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
