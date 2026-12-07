#!/usr/bin/env bash
# 279 - IPv6 unicast BGP: a v6 session over the host stack, learning v6 prefixes,
# with the same default-deny + prefix-length filtering as v4. A v6 BIRD peer
# advertises four v6 prefixes; we change teraplane's import filter live and check the
# RIB, exactly like the v4 safety test (278) but for IPv6.
#
# Advertised by BIRD (v6):
#   2001:db8:a::/48   2001:db8:a:1::/64   (a more-specific)
#   2001:db8:b::/48   2001:db8:c::/127    (a too-long /127)
#
#   BIRD 2001:db8:1::2 --veth-- e279i 2001:db8:1::1 (teraplane + GoBGP)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e279
SOCK="$RUNDIR/$T.sock"

section "Topology (IPv6)"
nsadd $T-r
vlink ${T}i $T-r eth0
innns $T-r sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0 2>/dev/null
innns $T-r ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
innns $T-r ip -6 route add default via 2001:db8:1::1

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static {
    ipv6;
    route 2001:db8:a::/48    blackhole;
    route 2001:db8:a:1::/64  blackhole;
    route 2001:db8:b::/48    blackhole;
    route 2001:db8:c::/127   blackhole;
}
protocol bgp teraplane {
    local 2001:db8:1::2 as 65010;
    neighbor 2001:db8:1::1 as 65001;
    ipv6 { import all; export all; };
}
EOF

# teraplane config parameterized by the bgp inner body ($1 = filter defs + neighbor block).
apply() { # <bgp-inner>
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 2001:db8:1::1/64; } }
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
NBR_NOFILTER="        neighbor 2001:db8:1::2 { peer-as 65010; }"

apply "$NBR_NOFILTER"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -6 -c1 -W1 2001:db8:1::1 >/dev/null 2>&1   # warm ND both ways
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 1.5; }
have() { for i in $(seq 1 20); do rib | grep -qiE "^$1[[:space:]]+bgp" && return 0; sleep 0.2; done; return 1; }
hasnt() { for i in $(seq 1 15); do rib | grep -qiE "^$1[[:space:]]+bgp" || return 0; sleep 0.2; done; return 1; }
count_bgp() { rib | grep -cE "[[:space:]]bgp[[:space:]]"; }

section "the v6 session establishes over the host stack"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "2001:db8:1::2.*ESTABLISHED" && pass "v6 session ESTABLISHED" || { fail "no v6 session"; bgp | sed 's/^/  bgp: /'; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail; finish; exit 1; }

section "1. NO filter -> default-deny: nothing learned"
sleep 1.5
n=$(count_bgp)
[ "$n" = "0" ] && pass "no v6 routes learned without a filter (default-deny)" || { fail "learned $n routes with no filter"; rib | sed 's/^/  rib: /'; }

section "2. import accept-all (permit ::/0 orlonger) -> all v6 prefixes learned"
reload "        filter accept-all { permit ::/0 orlonger; }
        neighbor 2001:db8:1::2 { peer-as 65010; import accept-all; }" accept-all
ok=1
for p in "2001:db8:a::/48" "2001:db8:a:1::/64" "2001:db8:b::/48" "2001:db8:c::/127"; do
	have "$(echo "$p" | sed 's/[.]/\\./g;s/:/\\:/g')" || { ok=0; info "missing $p"; }
done
[ "$ok" = 1 ] && pass "all 4 v6 prefixes learned with accept-all" || { fail "accept-all did not learn everything"; rib | grep -i bgp | sed 's/^/  rib: /'; }

section "3. exact: 'permit 2001:db8:a::/48' takes the /48 only, not its more-specific"
reload "        filter only48 { permit 2001:db8:a::/48; }
        neighbor 2001:db8:1::2 { peer-as 65010; import only48; }" exact
have "2001\\:db8\\:a\\:\\:/48"       && pass "2001:db8:a::/48 learned (exact)" || fail "exact /48 not learned"
hasnt "2001\\:db8\\:a\\:1\\:\\:/64"  && pass "2001:db8:a:1::/64 NOT learned (exact excludes more-specifics)" || fail "exact leaked a more-specific"
hasnt "2001\\:db8\\:b\\:\\:/48"      && pass "unrelated v6 prefix still denied (default-deny)" || fail "default-deny leaked"

section "4. orlonger: takes the /48 AND its more-specific"
reload "        filter under48 { permit 2001:db8:a::/48 orlonger; }
        neighbor 2001:db8:1::2 { peer-as 65010; import under48; }" orlonger
have "2001\\:db8\\:a\\:\\:/48"      && pass "2001:db8:a::/48 learned" || fail "orlonger base not learned"
have "2001\\:db8\\:a\\:1\\:\\:/64"  && pass "2001:db8:a:1::/64 learned (orlonger includes more-specifics)" || fail "orlonger more-specific not learned"

section "5. length cap: reject anything /120 or longer, accept the rest"
reload "        filter ix { deny ::/0 length 120-128; permit ::/0 orlonger; }
        neighbor 2001:db8:1::2 { peer-as 65010; import ix; }" lengthcap
hasnt "2001\\:db8\\:c\\:\\:/127"    && pass "2001:db8:c::/127 rejected (longer than /119)" || fail "the /127 was not filtered"
have "2001\\:db8\\:a\\:\\:/48"      && pass "2001:db8:a::/48 kept" || fail "the /48 was wrongly filtered"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
