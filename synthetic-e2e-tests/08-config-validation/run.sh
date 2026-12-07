#!/usr/bin/env bash
# 08 — the "user does something wrong" battery. Feed teraplane a series of BAD
# configs and assert each is REJECTED at boot (exit != 0) with the right error,
# then assert a VALID config boots. No namespaces/traffic: this exercises the
# config/validation layer of the real binary (the same layer POST /v1/config
# uses, which returns HTTP 400).
source "$(dirname "$0")/../lib/common.sh"
T=e08

# expect_reject_config <desc> <conf-text> <errstr-regex>
reject() {
	local d="$1" conf="$2" err="$3" f="$RUNDIR/bad.conf"
	printf '%s\n' "$conf" >"$f"
	expect_reject_config "$d" "$f" "$err"
}

section "Address / next-hop family mismatches"
reject "v6 route with a v4 next-hop" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 2001:db8::1/64; } }
routing { table main { route 2001:db8:9::/64 { next-hop 10.0.0.2; } } }' \
'family mismatch'

reject "v4 address where the route family is v6 (dangling v6 nh)" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; } }
routing { table main { route 10.9.0.0/24 { next-hop 2001:db8::2; } } }' \
'family mismatch'

section "NAT is IPv4-only"
reject "static-nat with an IPv6 address" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 2001:db8::1/64; nat inside; }
             e08b { driver afpacket; address 2001:db8:1::1/64; nat outside; } }
nat { static-nat bad { internal 2001:db8::5; external 2001:db8:1::5; } }' \
'must be IPv4|bad IPv4'

reject "masquerade with an IPv6 range" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 2001:db8::1/64; nat inside; }
             e08b { driver afpacket; address 2001:db8:1::1/64; nat outside; } }
nat { masquerade bad { from 2001:db8::/64; to 2001:db8:1::1; } }' \
'must be IPv4|bad IPv4'

section "Out-of-range scalars"
reject "VLAN id > 4094" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; vlan 5000 { address 10.0.0.1/24; } } }' \
'bad VLAN id'

reject "port-forward port > 65535" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; nat inside; }
             e08b { driver afpacket; address 203.0.113.1/30; nat outside; } }
nat { port-forward bad { protocol tcp; external 203.0.113.1 port 70000; internal 10.0.0.5 port 80; } }' \
'bad port'

reject "interface MTU out of range" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; mtu 99999; } }' \
'mtu .* out of range'

reject "VXLAN VNI out of range" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; } }
bridge-domains { bd { vxlan { vni 20000000; local 10.0.0.1; remote 10.0.0.2; } } }' \
'vni .* out of range'

section "L2/L3 confusion (bridge member cannot carry L3 config)"
reject "nat on a bridge member" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; vlan 10 { bridge-domain bd; nat inside; } } }
bridge-domains { bd { } }' \
'nat requires a routed|bridge-domain and addresses are mutually exclusive|nat must be inside'

reject "address on a bridge member" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; vlan 10 { bridge-domain bd; address 10.0.0.1/24; } } }
bridge-domains { bd { } }' \
'mutually exclusive'

section "Dangling references"
reject "route into a nonexistent next-table" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; } }
routing { table main { route 10.9.0.0/24 { next-table nope; } } }' \
'next-table .* does not exist'

reject "interface bound to a nonexistent table" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; table ghost; } }' \
'table .* does not exist'

reject "bridge-domain l3-interface names a missing irb unit" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; vlan 10 { bridge-domain bd; } } }
bridge-domains { bd { l3-interface irb.99; } }' \
'l3-interface .* does not exist'

section "ACL term sanity"
reject "tcp-flags on a non-tcp term" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; ingress-acl f; } }
acl { filter f { term t { protocol udp; tcp-flags syn; action permit; } } }' \
'tcp-flags|requires protocol tcp'

reject "port on an icmp term" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; ingress-acl f; } }
acl { filter f { term t { protocol icmp; destination-port 80; action permit; } } }' \
'source/destination-port requires protocol tcp or udp'

reject "interface references a nonexistent filter" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; ingress-acl ghost; } }' \
'filter|ghost|does not exist'

reject "mismatched-family ACL prefixes in one term" \
'system { hostname e08; }
interfaces { e08a { driver afpacket; address 10.0.0.1/24; ingress-acl f; } }
acl { filter f { term t { source 10.0.0.0/24; destination 2001:db8::/64; action permit; } } }' \
'same IP family|not in family'

section "A VALID config still boots"
# the reject cases fail in the validation layer, before any device is opened.
# the accept case gets past validation and actually binds afpacket, so its
# interfaces must exist as netdevs; dummies suffice (no traffic needed here).
for d in e08a e08b e08c; do
	ip link del "$d" 2>/dev/null
	ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up
	_LINK+=("$d")
done
cat >"$RUNDIR/ok.conf" <<'EOF'
system { hostname e08-ok; }
interfaces {
    e08a { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; nat inside; ingress-acl f; }
    e08b { driver afpacket; address 203.0.113.1/30; nat outside; }
    e08c { driver afpacket; vlan 10 { bridge-domain bd; } }
    irb  { unit 10 { address 10.10.0.1/24; } }
}
bridge-domains { bd { l3-interface irb.10; } }
acl { filter f { term web { protocol tcp; destination-port 80; action permit; } term drop { action deny; } } }
routing { table main { route 10.9.0.0/24 { next-hop 203.0.113.2; } } }
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
EOF
expect_accept_config "the kitchen-sink valid config boots cleanly" "$RUNDIR/ok.conf"

finish
