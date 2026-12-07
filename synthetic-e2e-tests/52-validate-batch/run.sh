#!/usr/bin/env bash
# 52 — the live `config validate` path (POST /v1/config/validate). Where scenario 08
# rejects bad configs at BOOT, this feeds bad candidates to a RUNNING daemon: validate
# reports the semantic problems, the raw API returns HTTP 400 (KindValidation), the
# ACTIVE config is never touched by a failed validate, and a good candidate validates
# clean and then commits. Semantic (not syntax) errors are used, since those survive
# parsing to reach the validation layer.
source "$(dirname "$0")/../lib/common.sh"
T=e52
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Start a valid base config"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
cat >"$RUNDIR/base.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
acl { filter good { term t1 { source 10.0.0.0/24; action permit; } default-action permit; } }
routing { table main { route 10.5.0.0/24 { next-hop 10.1.0.2; } } }
EOF
start_teraplane "$RUNDIR/base.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

# load a candidate file, run `config validate`, capture output+status.
val_out=""; val_rc=0
validate_file() { local f="$1"; rc "$SOCK" config load "$f" >/dev/null 2>&1; val_out=$(rc "$SOCK" config validate 2>&1); val_rc=$?; }

section "a v6-route-with-v4-next-hop candidate FAILS validation"
cat >"$RUNDIR/bad1.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; address 2001:db8::1/64; } ${T}b { driver afpacket; address 10.1.0.1/24; } }
routing { table main { route 2001:db8:9::/64 { next-hop 10.0.0.2; } } }
EOF
validate_file "$RUNDIR/bad1.conf"
[ "$val_rc" -ne 0 ] && pass "config validate rejected the bad candidate (nonzero)" || fail "validate wrongly succeeded"
echo "$val_out" | grep -qiE "family mismatch" && pass "the error names the family mismatch" || { fail "wrong error: $val_out"; }
rc "$SOCK" discard >/dev/null 2>&1

section "an ingress-acl referencing an UNKNOWN filter FAILS validation"
cat >"$RUNDIR/bad2.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl nope; } ${T}b { driver afpacket; address 10.1.0.1/24; } }
routing { table main { } }
EOF
validate_file "$RUNDIR/bad2.conf"
[ "$val_rc" -ne 0 ] && pass "config validate rejected the unknown-filter candidate" || fail "validate wrongly succeeded"
echo "$val_out" | grep -qiE "unknown filter|references unknown" && pass "the error names the unknown filter reference" || fail "wrong error: $val_out"
rc "$SOCK" discard >/dev/null 2>&1

section "the raw API POST /v1/config/validate returns HTTP 400 (KindValidation)"
rc "$SOCK" config load "$RUNDIR/bad1.conf" >/dev/null 2>&1
code=$(curl -s -o "$RUNDIR/vresp.json" -w '%{http_code}' --unix-socket "$SOCK" -X POST "http://x/v1/config/validate")
info "validate API status: $code"
[ "$code" = "400" ] && pass "the validate API returned 400 for the bad candidate" || fail "expected 400, got $code"
grep -qiE "validation|family mismatch" "$RUNDIR/vresp.json" && pass "the 400 body carries a validation problem" || fail "400 body lacked a validation kind/problem"
rc "$SOCK" discard >/dev/null 2>&1

section "through all the bad attempts, the ACTIVE config is untouched"
expect_show   "the original 10.5.0.0/24 route is still active" "$SOCK" "10.5.0.0/24" -- show config
expect_noshow "no bad v6 route leaked into the active config"  "$SOCK" "2001:db8:9" -- show config
expect_noshow "no dangling ingress-acl leaked in"             "$SOCK" "ingress-acl nope" -- show config

section "a VALID candidate validates clean and then commits"
cat >"$RUNDIR/good.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; address 10.0.0.1/24; } ${T}b { driver afpacket; address 10.1.0.1/24; } }
acl { filter good { term t1 { source 10.0.0.0/24; action permit; } default-action permit; } }
routing { table main { route 10.5.0.0/24 { next-hop 10.1.0.2; } route 10.7.0.0/24 { next-hop 10.1.0.2; } } }
EOF
validate_file "$RUNDIR/good.conf"
[ "$val_rc" -eq 0 ] && pass "config validate succeeded on the good candidate" || fail "good candidate wrongly rejected: $val_out"
echo "$val_out" | grep -qiE "succeeds|success" && pass "validate reported success" || info "validate output: $val_out"
expect_ok   "commit the good candidate" rc "$SOCK" commit -comment good-52
expect_show "the new 10.7.0.0/24 route is now active" "$SOCK" "10.7.0.0/24" -- show config
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
