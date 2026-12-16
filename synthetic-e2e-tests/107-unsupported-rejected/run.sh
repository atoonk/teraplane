#!/usr/bin/env bash
# 107 — features Teraplane does NOT implement (uRPF, spanning-tree, QinQ/double-tagging,
# VRRP/anycast gateways) — and plain typos — must be REJECTED at config with a clear
# "unknown ..." error, never silently accepted. An operator who tries an unsupported knob
# should be told, not left thinking it took effect. A valid config still boots.
source "$(dirname "$0")/../lib/common.sh"
T=e107

reject() { local d="$1" f="$RUNDIR/bad.conf"; printf '%s\n' "$2" >"$f"; expect_reject_config "$d" "$f" "$3"; }

section "unsupported interface/bridge features are rejected as unknown statements"
reject "uRPF (source-address validation) is not a knob" \
'system { hostname e107; }
interfaces { e107a { driver afpacket; address 10.0.0.1/24; urpf strict; } }' \
'unknown interface statement'
reject "spanning-tree on a bridge-domain is unknown" \
'system { hostname e107; }
interfaces { e107a { driver afpacket; bridge-domain bd; } }
bridge-domains { bd { spanning-tree on; } }' \
'unknown bridge-domain field'
reject "QinQ / double-tagging (a vlan inside a vlan) is unknown" \
'system { hostname e107; }
interfaces { e107a { driver afpacket; vlan 10 { vlan 20 { address 10.0.0.1/24; } } } }' \
'unknown vlan statement'
reject "VRRP on an IRB unit that no bridge domain uses is refused, with the reason" \
'system { hostname e107; }
interfaces { irb { unit 1 { address 10.0.0.1/24; vrrp 5 { priority 100; } } } }' \
'vrrp needs a bridge domain whose l3-interface is irb.1'

section "typos and unknown blocks are rejected too"
reject "a misspelled action keyword" \
'system { hostname e107; }
interfaces { e107a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; } }
acl { filter guard { term t { protocol tcp; destination-port 23; action blork; } } }' \
'action|blork|unknown'
reject "an unknown top-level block" \
'system { hostname e107; }
firewall { policy default drop; }' \
'unknown'

section "a VALID config still boots (rejection is specific, not blanket)"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
printf 'system { hostname %s; }\ninterfaces { %sa { driver afpacket; address 10.0.0.1/24; } %sb { driver afpacket; address 10.1.0.1/24; } }\nrouting { table main { route 10.5.0.0/24 { next-hop 10.1.0.2; } } }\n' "$T" "$T" "$T" >"$RUNDIR/good.conf"
expect_accept_config "a plain routing config is accepted and boots" "$RUNDIR/good.conf"

finish
