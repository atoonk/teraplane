#!/usr/bin/env bash
# 278 - filter safety: default-deny + prefix-length matching. One BIRD peer
# advertises five prefixes of varying length; we change teraplane's import filter live
# (config load + commit) across phases and check exactly what lands in the RIB.
#
# Advertised by BIRD:
#   203.0.113.0/24        203.0.113.128/25   (a more-specific of the /24)
#   198.51.100.0/24       198.51.100.0/28
#   192.0.2.0/30          (a too-specific /30)
#
#   BIRD 10.0.0.10 --veth-- e278i 10.0.0.1 (teraplane + GoBGP)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e278
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-r
vlink ${T}i $T-r eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip route add default via 10.0.0.1

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static {
    ipv4;
    route 203.0.113.0/24   blackhole;
    route 203.0.113.128/25 blackhole;
    route 198.51.100.0/24  blackhole;
    route 198.51.100.0/28  blackhole;
    route 192.0.2.0/30     blackhole;
}
protocol bgp teraplane {
    local as 65010;
    neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export all; };
}
EOF

# teraplane config parameterized by the bgp inner body ($1 = filter defs + neighbor block).
apply() { # <bgp-inner>
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
$1
    }
}
EOF
}
NBR_NOFILTER="        neighbor 10.0.0.10 { peer-as 65010; }"

apply "$NBR_NOFILTER"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# reconfigure to a new bgp inner body and wait for convergence
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 1.5; }
# assert a prefix IS / IS NOT a learned bgp route (poll briefly)
have() { for i in $(seq 1 20); do rib | grep -qE "^$1[[:space:]]+bgp" && return 0; sleep 0.2; done; return 1; }
hasnt() { for i in $(seq 1 15); do rib | grep -qE "^$1[[:space:]]+bgp" || return 0; sleep 0.2; done; return 1; }
count_bgp() { rib | grep -cE "[[:space:]]bgp[[:space:]]"; }

section "session establishes (route exchange is filter-gated, session is not)"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail; finish; exit 1; }

section "1. NO filter -> default-deny: nothing is learned"
sleep 1.5
n=$(count_bgp)
[ "$n" = "0" ] && pass "no bgp routes learned without a filter (default-deny)" || { fail "learned $n routes with no filter"; rib | sed 's/^/  rib: /'; }

section "2. import accept-all (permit 0.0.0.0/0 orlonger) -> everything is learned"
reload "        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }" accept-all
ok=1
for p in "203\.0\.113\.0/24" "203\.0\.113\.128/25" "198\.51\.100\.0/24" "198\.51\.100\.0/28" "192\.0\.2\.0/30"; do
	have "$p" || { ok=0; info "missing $p"; }
done
[ "$ok" = 1 ] && pass "all 5 prefixes learned with accept-all" || fail "accept-all did not learn everything"

section "3. exact: 'permit 203.0.113.0/24' takes the /24 only, not its more-specific"
reload "        filter only24 { permit 203.0.113.0/24; }
        neighbor 10.0.0.10 { peer-as 65010; import only24; }" exact
have "203\.0\.113\.0/24"     && pass "203.0.113.0/24 learned (exact match)" || fail "exact /24 not learned"
hasnt "203\.0\.113\.128/25"  && pass "203.0.113.128/25 NOT learned (exact excludes more-specifics)" || fail "exact leaked a more-specific"
hasnt "198\.51\.100\.0/24"   && pass "unrelated prefixes still denied (default-deny)" || fail "default-deny leaked"

section "4. orlonger: 'permit 203.0.113.0/24 orlonger' takes the /24 AND its more-specific"
reload "        filter under24 { permit 203.0.113.0/24 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import under24; }" orlonger
have "203\.0\.113\.0/24"    && pass "203.0.113.0/24 learned" || fail "orlonger base not learned"
have "203\.0\.113\.128/25"  && pass "203.0.113.128/25 learned (orlonger includes more-specifics)" || fail "orlonger more-specific not learned"

section "5. length cap: reject anything /29 or longer, accept the rest"
reload "        filter ix { deny 0.0.0.0/0 length 29-32; permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import ix; }" lengthcap
hasnt "192\.0\.2\.0/30"     && pass "192.0.2.0/30 rejected (longer than /28)" || fail "the /30 was not filtered"
have "198\.51\.100\.0/28"   && pass "198.51.100.0/28 kept (/28 is allowed)" || fail "the /28 was wrongly filtered"
have "203\.0\.113\.0/24"    && pass "203.0.113.0/24 kept" || fail "the /24 was wrongly filtered"

section "6. upto: 'permit 198.51.100.0/24 upto 26' takes the /24 but not the /28"
# `upto` had NO runtime coverage anywhere before this: it was arithmetic in a
# unit test and a config-reject case, never a rule an actual session enforced.
reload "        filter cap { permit 198.51.100.0/24 upto 26; permit 203.0.113.0/24; }
        neighbor 10.0.0.10 { peer-as 65010; import cap; }" upto
have "198\.51\.100\.0/24"  && pass "198.51.100.0/24 accepted (at the upto floor)" || fail "the /24 was wrongly filtered"
hasnt "198\.51\.100\.0/28" && pass "198.51.100.0/28 rejected (longer than upto 26)" || fail "upto did not cap the length"
have "203\.0\.113\.0/24"   && pass "203.0.113.0/24 accepted (its own exact rule)" || fail "the exact rule stopped working"

section "7. deny orlonger: one prefix and every more-specific of it, gone"
# `deny ... orlonger` had no coverage either -- every orlonger in the suite was
# on a permit, so the deny half of the keyword was never asked.
reload "        filter noblock { deny 203.0.113.0/24 orlonger; permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import noblock; }" denyorlonger
hasnt "203\.0\.113\.0/24"   && pass "203.0.113.0/24 denied" || fail "the base prefix survived a deny orlonger"
hasnt "203\.0\.113\.128/25" && pass "203.0.113.128/25 denied (orlonger covers the more-specific)" || fail "a more-specific survived a deny orlonger"
have "198\.51\.100\.0/24"   && pass "198.51.100.0/24 still accepted (the deny was scoped)" || fail "deny orlonger took an unrelated prefix"

section "8. a filter CHAIN: import [ a b ], first match across both wins"
# The chain form was parsed by a unit test and never executed.
reload "        filter first { deny 198.51.100.0/24; }
        filter second { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import [ first second ]; }" chain
hasnt "198\.51\.100\.0/24" && pass "198.51.100.0/24 denied by the FIRST filter in the chain" || fail "the chain's first filter did not decide"
have "203\.0\.113\.0/24"   && pass "203.0.113.0/24 permitted by the second" || fail "the second filter in the chain never applied"

section "9. the effective policy is visible, and it is the one that is running"
# `show config` shows what was asked for; this shows what gobgp holds -- the
# distinction that matters when a filter fails to install.
FILT=$(rc "$SOCK" show bgp neighbor 10.0.0.10 filters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
echo "$FILT" | grep -qE "198\.51\.100\.0/24" && pass "the installed chain names the denied prefix" || { fail "the installed policy view is missing the rule"; echo "$FILT" | sed 's/^/  /'; }
echo "$FILT" | grep -qE "reject[[:space:]]+any" && pass "the trailing default-deny is visible (this is where default-deny lives)" || { fail "the trailing deny is not rendered"; echo "$FILT" | sed 's/^/  /'; }
rc "$SOCK" show bgp 2>/dev/null | grep -qiE "^!!" && fail "show bgp reports a filter fault" || pass "show bgp reports no filter fault (filters are enforcing)"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
