#!/usr/bin/env bash
# 406 — geo-IP policy: country and AS number as ordinary ACL match primitives,
# enforced on the wire against a real MMDB database. Block a country outbound,
# rate-limit another, drop a source AS on the return path, do it for IPv6 too,
# and reload the database live without restarting a port.
#
# The database is a fixture written by test/geoip/mkmmdb — the real files are
# 130 MB monthly downloads, which is neither committable nor reproducible.
#
#   lan 10.0.60.10 ─ e406a (ingress-acl lan-out) teraplane e406b (ingress-acl wan-in) ─ wan
#     wan holds 203.0.113.10 (RU, AS64500), 198.51.100.10 (CA, AS64501),
#     192.0.2.10 (DE, AS64502) and 2001:db8:6::10 (RU)
source "$(dirname "$0")/../lib/common.sh"
T=e406
SOCK="$RUNDIR/$T.sock"
GEO="$RUNDIR/geo"

section "Geo database fixtures"
mkdir -p "$GEO"
( cd "$REPO" && go build -o "$BIN/mkmmdb" ./test/geoip/mkmmdb ) || { echo "FATAL: mkmmdb build failed"; exit 2; }
"$BIN/mkmmdb" -o "$GEO/country.mmdb" -type Teraplane-Test-Country \
	203.0.113.0/24=RU 198.51.100.0/24=CA 192.0.2.0/24=DE 2001:db8:6::/48=RU || { fail "country fixture"; finish; exit 1; }
"$BIN/mkmmdb" -o "$GEO/asn.mmdb" -type Teraplane-Test-ASN \
	203.0.113.0/24=AS64500 198.51.100.0/24=AS64501 192.0.2.0/24=AS64502 || { fail "asn fixture"; finish; exit 1; }
# The next month's file: 198.51.100.0/24 has moved from CA to RU. Geo data is
# an assignment, not a fact, and assignments change.
"$BIN/mkmmdb" -o "$GEO/country-next.mmdb" -type Teraplane-Test-Country \
	203.0.113.0/24=RU 198.51.100.0/24=RU 192.0.2.0/24=DE 2001:db8:6::/48=RU
info "country.mmdb $(stat -c%s "$GEO/country.mmdb") bytes, asn.mmdb $(stat -c%s "$GEO/asn.mmdb") bytes"

section "Topology"
nsadd $T-lan; nsadd $T-wan
vlink ${T}a $T-lan eth0
vlink ${T}b $T-wan eth0
innns $T-lan ip addr add 10.0.60.10/24 dev eth0
innns $T-lan ip addr add 2001:db8:60::10/64 dev eth0
innns $T-lan ip route add default via 10.0.60.1
innns $T-lan ip -6 route add default via 2001:db8:60::1
for a in 203.0.113.10/24 198.51.100.10/24 192.0.2.10/24; do
	innns $T-wan ip addr add "$a" dev eth0
done
innns $T-wan ip addr add 2001:db8:6::10/64 dev eth0
innns $T-wan ip route add 10.0.60.0/24 via 203.0.113.1
innns $T-wan ip -6 route add 2001:db8:60::/64 via 2001:db8:6::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    geoip {
        country-database $GEO/country.mmdb;
        asn-database     $GEO/asn.mmdb;
    }
}
interfaces {
    ${T}a { driver afpacket; address 10.0.60.1/24; address 2001:db8:60::1/64; ingress-acl lan-out; }
    ${T}b { driver afpacket; address 203.0.113.1/24; address 198.51.100.1/24; address 192.0.2.1/24; address 2001:db8:6::1/64; ingress-acl wan-in; }
}
policers { slow { rate-limit 25 pps; burst 2k; } }
acl {
    filter lan-out {
        term block-russia   { destination-country ru; count ru-blocked; action deny; }
        term throttle-canada { destination-country ca; count ca-limited; action rate-limit slow; }
        default-action permit;
    }
    filter wan-in {
        term block-as64502 { source-asn 64502; count as-blocked; action deny; }
        default-action permit;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "show geoip reports what was loaded"
expect_show "both database files are listed"     "$SOCK" "country.mmdb" -- show geoip
expect_show "the ASN database is listed too"     "$SOCK" "asn.mmdb" -- show geoip
expect_show "distinct countries are counted"     "$SOCK" "3 countries" -- show geoip

section "show geoip <ip>: what the router thinks an address is"
# The `show nat lookup` of this feature — the fastest answer to "why did my
# country term not match".
expect_show "203.0.113.10 resolves to RU and its AS" "$SOCK" "RU.*64500" -- show geoip 203.0.113.10
expect_show "198.51.100.10 resolves to CA"           "$SOCK" "CA"         -- show geoip 198.51.100.10
expect_show "2001:db8:6::10 resolves to RU (v6)"     "$SOCK" "RU"         -- show geoip 2001:db8:6::10
expect_show "an address in no network is unknown"    "$SOCK" "not in the loaded database" -- show geoip 10.0.60.10

section "show acl renders the geo criteria"
expect_show "the term's MATCH column shows dst-cc ru" "$SOCK" "dst-cc ru" -- show acl
expect_show "the ASN term shows src-as 64502"         "$SOCK" "src-as 64502" -- show acl

section "destination-country blocks on the FIRST packet"
# No classification window: country is a pure function of the address, so
# unlike an application term there is nothing to leak while identifying.
RU0=$(acl_hits "$SOCK" block-russia)
expect_noping "traffic to RU (203.0.113.10) is denied" $T-lan 203.0.113.10
expect_acl_hit "the block-russia term counted it" "$SOCK" block-russia "$RU0"

section "a different country is unaffected"
expect_ping "traffic to CA (198.51.100.10) is permitted" $T-lan 198.51.100.10

section "destination-country works for IPv6"
RU1=$(acl_hits "$SOCK" block-russia)
expect_noping6 "v6 traffic to RU (2001:db8:6::10) is denied" $T-lan 2001:db8:6::10
expect_acl_hit "the same term counted the v6 packet" "$SOCK" block-russia "$RU1"

section "rate-limit by country caps the traffic it does not block"
CA0=$(acl_hits "$SOCK" throttle-canada)
SENT=400
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "icmp and host 198.51.100.10" "$CAP"
innns $T-lan python3 -c "from scapy.all import *
send(IP(dst='198.51.100.10')/ICMP()/Raw(b'x'*32), count=$SENT, verbose=0)"
sleep 0.6; stop_capture
RECV=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "echo request")
info "sent=$SENT arrived-at-wan=$RECV"
[ "${RECV:-0}" -gt 0 ]       && pass "conforming CA traffic is forwarded ($RECV arrived)" || fail "the country rate-limit dropped everything"
[ "${RECV:-0}" -lt "$SENT" ] && pass "excess CA traffic is policed ($RECV < $SENT)"       || fail "nothing was policed ($RECV >= $SENT)"
expect_acl_hit "the throttle-canada term counted it" "$SOCK" throttle-canada "$CA0"

section "source-asn drops on the return path"
# Outbound to DE is permitted; the reply is from AS64502 and is dropped
# INGRESS on the wan port, so the ping fails asymmetrically.
AS0=$(acl_hits "$SOCK" block-as64502)
expect_noping "replies from AS64502 are dropped inbound" $T-lan 192.0.2.10
expect_acl_hit "the block-as64502 term counted it" "$SOCK" block-as64502 "$AS0"

section "A geo term with no database is refused at commit"
cat >"$RUNDIR/nogeo.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; address 10.0.60.1/24; ingress-acl f; } }
acl { filter f { term t { destination-country ru; action deny; } default-action permit; } }
routing { table main { } }
EOF
expect_reject_config "a country term with no geoip block is refused" "$RUNDIR/nogeo.conf" "geoip"

section "A missing database file is refused, and says how to get one"
sed "s|$GEO/country.mmdb|$GEO/not-downloaded-yet.mmdb|" "$RUNDIR/teraplane.conf" >"$RUNDIR/missing.conf"
expect_reject_config "the error names the file"       "$RUNDIR/missing.conf" "not-downloaded-yet.mmdb"
expect_reject_config "the error names the command"    "$RUNDIR/missing.conf" "request geoip download"

section "request geoip download -dry-run finds the URL so the operator does not have to"
DRY=$(rc "$SOCK" request geoip download -dry-run 2>&1)
echo "$DRY" | grep -q "download.db-ip.com" && pass "the default provider is DB-IP, which needs no signup" || fail "dry run URL: $DRY"
echo "$DRY" | grep -qE "dbip-country-lite-[0-9]{4}-[0-9]{2}" && pass "the URL carries the current month" || fail "no month in: $DRY"
DRYA=$(rc "$SOCK" request geoip download -asn -dry-run 2>&1)
echo "$DRYA" | grep -q "dbip-asn-lite" && pass "-asn fetches the ASN database" || fail "asn dry run: $DRYA"
CRED=$(rc "$SOCK" request geoip download -provider ipinfo -dry-run 2>&1)
echo "$CRED" | grep -q "token" && pass "a provider needing a credential names the flag" || fail "ipinfo error: $CRED"

section "A bad database is refused at COMMIT, and the running one keeps working"
# Boot-time refusal is one path; a commit on a RUNNING router is another, and
# the dangerous one: config validation never opens a file, so this failure can
# only come from the apply. It has to be atomic — the generation must not
# advance and the loaded table must keep enforcing.
GEN0=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin).get('generation',0))" 2>/dev/null)
BAD0=$(acl_hits "$SOCK" block-russia)
printf '<html>404 Not Found</html>' >"$GEO/corrupt.mmdb"
for bad in "$GEO/never-downloaded.mmdb:a missing file" "$GEO/corrupt.mmdb:a file that is not a database"; do
	path=${bad%%:*}; what=${bad#*:}
	sed "s|$GEO/country.mmdb|$path|" "$RUNDIR/teraplane.conf" >"$RUNDIR/bad.conf"
	rc "$SOCK" discard >/dev/null 2>&1
	rc "$SOCK" config load "$RUNDIR/bad.conf" >/dev/null 2>&1
	OUT=$(rc "$SOCK" commit -comment bad 2>&1); RC=$?
	[ "$RC" != 0 ] && pass "$what fails the commit" || fail "$what committed (rc=$RC)"
	echo "$OUT" | grep -q "$(basename "$path")" && pass "$what: the error names the file" \
		|| fail "$what: error does not name the file: $OUT"
done
rc "$SOCK" discard >/dev/null 2>&1
GEN1=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin).get('generation',0))" 2>/dev/null)
[ "$GEN0" = "$GEN1" ] && pass "the config generation did not advance ($GEN1)" || fail "generation moved $GEN0 -> $GEN1"
expect_show "the working database is still loaded" "$SOCK" "country.mmdb" -- show geoip
expect_noping "policy still enforces after the refused commits" $T-lan 203.0.113.10
expect_acl_hit "the term still counts" "$SOCK" block-russia "$BAD0"

section "Reloading the database is a live update, not a port restart"
# Next month's file moves 198.51.100.0/24 from CA to RU. The verdict must flip
# without the ACL's accumulated counters resetting.
RU2=$(acl_hits "$SOCK" block-russia)
sed "s|$GEO/country.mmdb|$GEO/country-next.mmdb|" "$RUNDIR/teraplane.conf" >"$RUNDIR/next.conf"
expect_ok "load the config naming the new database" rc "$SOCK" config load "$RUNDIR/next.conf"
expect_ok "commit it"                               rc "$SOCK" commit -comment "geo reload"
expect_show "show geoip now names the new file" "$SOCK" "country-next.mmdb" -- show geoip
expect_noping "198.51.100.10, now RU, is denied" $T-lan 198.51.100.10
NOW=$(acl_hits "$SOCK" block-russia)
[ "${NOW:-0}" -gt "${RU2:-0}" ] && pass "the term counted the newly-RU address ($RU2 -> $NOW)" \
	|| fail "the reload did not change the verdict (HITS $RU2 -> $NOW)"
[ "${NOW:-0}" -ge "${RU2:-0}" ] && pass "hit counters survived the reload (no port restart)" \
	|| fail "counters reset across the reload: $RU2 -> $NOW"

section "Health"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
GJ=$(rc "$SOCK" -json show geoip 2>/dev/null)
LK=$(echo "$GJ" | python3 -c "import json,sys; print(json.load(sys.stdin).get('lookups',0))" 2>/dev/null)
ND=$(echo "$GJ" | python3 -c "import json,sys; print(json.load(sys.stdin).get('noDatabase',0))" 2>/dev/null)
info "geo lookups=$LK no-database=$ND"
[ "${LK:-0}" -gt 0 ] && pass "lookups were counted ($LK)" || fail "no geo lookups were counted"
[ "${ND:-0}" = 0 ]   && pass "no packet hit a geo term with no database" || fail "no-database counter is $ND"

finish
