#!/usr/bin/env bash
# 78 — `config load <file>`: replace the whole candidate from a file, review the diff, and
# commit it atomically. An operator ships a full config as one document rather than a
# stream of set commands. Proven end to end: a loaded multi-feature config takes effect
# (routing + an ACL), the diff previews it before commit, and a syntactically bad file is
# rejected at load without touching the candidate.
#
#   hostA 10.0.0.10 ─ e78a teraplane e78b ─ hostB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e78
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology + a minimal starting config"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/32 dev eth0
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/base.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing { table main { } neighbor 10.9.0.2 $BMAC; }
EOF
start_teraplane "$RUNDIR/base.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
expect_noping "the remote 10.20.0.10 is unreachable under the base config" $T-a 10.20.0.10

section "config load a fuller config (route + ACL), preview the diff, commit"
cat >"$RUNDIR/full.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
routing { table main { route 10.20.0.0/24 { next-hop 10.9.0.2; } } neighbor 10.9.0.2 $BMAC; }
EOF
expect_ok   "config load the full file" rc "$SOCK" config load "$RUNDIR/full.conf"
expect_show "the diff previews the new route" "$SOCK" "10.20.0.0/24" -- show diff
expect_show "the diff previews the new ACL"   "$SOCK" "acl .*filter|attachment" -- show diff
expect_noping "still unreachable before commit (candidate only)" $T-a 10.20.0.10
expect_ok   "commit the loaded config" rc "$SOCK" commit -comment load-78

section "the loaded config's features are now live"
expect_ping "the loaded route forwards to 10.20.0.10" $T-a 10.20.0.10
b=$(acl_hits "$SOCK" no-telnet)
innns $T-a python3 -c "from scapy.all import *; send(IP(dst='10.20.0.10')/TCP(dport=23,flags='S'), count=3, verbose=0)" 2>/dev/null
expect_acl_hit "the loaded ACL's deny term fires" "$SOCK" no-telnet "$b"

section "a syntactically bad file is rejected at load; the candidate is untouched"
printf 'system { hostname x; } interfaces { this is not valid teraplane syntax {{{ \n' >"$RUNDIR/bad.conf"
expect_fail   "config load of a malformed file is refused" rc "$SOCK" config load "$RUNDIR/bad.conf"
expect_show   "the active config still has the good route" "$SOCK" "10.20.0.0/24" -- show config
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
