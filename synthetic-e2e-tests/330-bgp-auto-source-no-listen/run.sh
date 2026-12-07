#!/usr/bin/env bash
# 330 - `listen` is optional; a directly-connected peer is auto-sourced from the
# router's address on its own link (like Junos). Two eBGP peers on two interfaces,
# NO listen statement at all: both sessions must establish (each sourced from its
# link's address), and re-advertised routes must carry the correct per-link next-hop.
# Also checks that show bgp reports the effective (auto-derived) sources, and that a
# multihop peer with no listen is rejected at commit.
#
#   peer-A 10.0.0.2 (AS 65011, announces 203.0.113.0/24) --e330i 10.0.0.1  teraplane  (no listen)
#   peer-B 10.0.1.2 (AS 65012, receiver)                 --e330j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e330
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.2/30 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.2/30 dev eth0
innns $T-b ip route add default via 10.0.1.1

# NO listen statement -- sources are auto-derived from the connected interfaces.
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/30; }
    ${T}j { driver afpacket; address 10.0.1.1/30; }
}
routing {
    table main { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter full { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.2 { peer-as 65011; import full; export full; }
        neighbor 10.0.1.2 { peer-as 65012; import full; export full; }
    }
}
EOF

cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.2;
protocol device { }
protocol bgp teraplane { local as 65012; neighbor 10.0.1.1 as 65001; ipv4 { import all; export none; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start (no-listen config was rejected?)"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
adv() { rc "$SOCK" show bgp neighbor "$1" advertised 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish with NO listen configured (auto-sourced per link)"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED without a listen statement" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "show bgp reports the effective (auto-derived) sources"
bgp | grep -qE "sources 10\.0\.0\.1, 10\.0\.1\.1" && pass "show bgp lists both auto-derived sources" || { fail "effective sources not shown"; bgp|head -1|sed 's/^/  /'; }

section "re-advertised route carries the correct per-link next-hop"
ok=""; for i in $(seq 1 40); do adv 10.0.1.2 | grep -qE "^203\.0\.113\.0/24" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer-B is advertised 203.0.113.0/24" || { fail "not advertised to B"; adv 10.0.1.2|sed 's/^/  /'; }
adv 10.0.1.2 | grep -E "^203\.0\.113\.0/24" | grep -qE "10\.0\.1\.1" && pass "next-hop is 10.0.1.1 (our address on peer-B's link, auto-sourced)" || { fail "wrong next-hop"; adv 10.0.1.2|sed 's/^/  /'; }

section "a multihop neighbor with no listen is rejected (no source address)"
cat >"$RUNDIR/multihop.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/30; } }
routing { table main { }
    bgp { local-as 65001; router-id 10.0.0.1;
        filter full { permit 0.0.0.0/0 orlonger; }
        neighbor 203.0.113.9 { peer-as 65099; import full; } } }
EOF
expect_reject_config "multihop neighbor with no local-address rejected" "$RUNDIR/multihop.conf" "no local-address set"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
