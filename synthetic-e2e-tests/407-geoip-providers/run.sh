#!/usr/bin/env bash
# 407 — the real providers, end to end. 406 proves the policy against a fixture;
# this proves the two shipped download paths against the live services and then
# enforces traffic from what they returned. The two files disagree in schema in
# ways that are not guessable from documentation (DB-IP nests country.iso_code
# and stores the AS number as a NUMBER; IPinfo uses a flat country_code and the
# STRING "AS13335"), so "it downloaded" is not the same as "it works".
#
# Needs outbound HTTPS, so it is opt-in:
#
#   E2E_GEOIP_LIVE=1 [IPINFO_TOKEN=...] make 407-geoip-providers
#
# IPINFO_TOKEN is read from the environment and never written anywhere.
source "$(dirname "$0")/../lib/common.sh"
T=e407
SOCK="$RUNDIR/$T.sock"

if [ "${E2E_GEOIP_LIVE:-}" != 1 ]; then
	echo "SKIP: set E2E_GEOIP_LIVE=1 to download real geo databases (needs outbound HTTPS)"
	exit $E2E_SKIP
fi

section "Topology"
nsadd $T-lan; nsadd $T-wan
vlink ${T}a $T-lan eth0
vlink ${T}b $T-wan eth0
innns $T-lan ip addr add 10.0.74.10/24 dev eth0
innns $T-lan ip route add default via 10.0.74.1
innns $T-wan ip addr add 10.0.75.9/24 dev eth0
# Two well-known addresses whose assignment every provider agrees on. They are
# answered locally by the wan namespace; nothing leaves the box.
innns $T-wan ip addr add 1.1.1.1/32 dev eth0   # Cloudflare, AS13335
innns $T-wan ip addr add 8.8.8.8/32 dev eth0   # Google, AS15169, US
innns $T-wan ip route add 10.0.74.0/24 via 10.0.75.1
mkdir -p "$RUNDIR/state"

cat >"$RUNDIR/boot.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.74.1/24; }
    ${T}b { driver afpacket; address 10.0.75.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/boot.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }

# geo_conf <country-db> <asn-db> : a policy that blocks AS13335 by AS number and
# nothing else, so the verdict comes from the database and not from an address.
geo_conf() {
	cat <<EOF
system {
    hostname $T;
    geoip { country-database $1; asn-database $2; }
}
interfaces {
    ${T}a { driver afpacket; address 10.0.74.1/24; ingress-acl lan-out; }
    ${T}b { driver afpacket; address 10.0.75.1/24; }
}
acl {
    filter lan-out {
        term block-cloudflare { destination-asn 13335; count cf; action deny; }
        term us-ok           { destination-country us; count us; action permit; }
        default-action permit;
    }
}
routing { table main {
    route 1.1.1.1/32 { next-hop 10.0.75.9; }
    route 8.8.8.8/32 { next-hop 10.0.75.9; }
} }
EOF
}

# prove <label> : with a policy already committed, check both the lookup answers
# and the wire verdict.
prove() {
	local label="$1" before now
	rc "$SOCK" show geoip
	expect_show "$label: 8.8.8.8 is AS15169 in the US" "$SOCK" "US.*15169" -- show geoip 8.8.8.8
	expect_show "$label: 1.1.1.1 is AS13335"           "$SOCK" "13335"     -- show geoip 1.1.1.1
	before=$(acl_hits "$SOCK" block-cloudflare)
	expect_ping   "$label: 8.8.8.8 (AS15169) is permitted" $T-lan 8.8.8.8
	expect_noping "$label: 1.1.1.1 (AS13335) is denied"    $T-lan 1.1.1.1
	expect_acl_hit "$label: the ASN term counted it" "$SOCK" block-cloudflare "$before"
	now=$(rc "$SOCK" -json show geoip | python3 -c "import json,sys; print(json.load(sys.stdin).get('noDatabase',0))" 2>/dev/null)
	[ "${now:-1}" = 0 ] && pass "$label: no packet hit a geo term with no database" \
		|| fail "$label: no-database counter is $now"
}

section "DB-IP Lite: two files, no account"
D="$RUNDIR/state/geoip"
rc "$SOCK" request geoip download >/dev/null 2>&1 \
	&& pass "country database downloaded" || { fail "country download"; finish; exit 1; }
rc "$SOCK" request geoip download -asn >/dev/null 2>&1 \
	&& pass "asn database downloaded" || { fail "asn download"; finish; exit 1; }
geo_conf "$D/dbip-country-lite.mmdb" "$D/dbip-asn-lite.mmdb" >"$RUNDIR/dbip.conf"
expect_ok "load the DB-IP policy" rc "$SOCK" config load "$RUNDIR/dbip.conf"
expect_ok "commit it"             rc "$SOCK" commit -comment dbip
prove "DB-IP"

if [ -z "${IPINFO_TOKEN:-}" ]; then
	info "IPINFO_TOKEN not set; skipping the IPinfo half"
	finish
fi

section "IPinfo Lite: one file carrying both, under both keywords"
rc "$SOCK" request geoip download -provider ipinfo -token "$IPINFO_TOKEN" \
	-dest "$D/ipinfo-lite.mmdb" >/dev/null 2>&1 \
	&& pass "database downloaded" || { fail "ipinfo download"; finish; exit 1; }
geo_conf "$D/ipinfo-lite.mmdb" "$D/ipinfo-lite.mmdb" >"$RUNDIR/ipinfo.conf"
expect_ok "load the IPinfo policy" rc "$SOCK" config load "$RUNDIR/ipinfo.conf"
expect_ok "commit it"              rc "$SOCK" commit -comment ipinfo
SRC=$(rc "$SOCK" -json show geoip | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('sources',[])))" 2>/dev/null)
[ "$SRC" = 1 ] && pass "one file named twice is loaded once ($SRC source)" || fail "sources=$SRC, expected 1"
prove "IPinfo"

section "Health"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
