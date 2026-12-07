#!/usr/bin/env bash
# 274 - BGP config validation battery. teraplane must refuse a malformed routing {
# bgp { } } block at boot with a clear error, and accept a well-formed one. No
# peers or dataplane needed - pure config validation.
source "$(dirname "$0")/../lib/common.sh"
T=e274

IFACES='interfaces { eno2 { driver afpacket; address 192.168.0.1/24; } }'
# reject cases: <name> | <bgp-block> | <expected error substring>
gen() { # <bgp-inner> [extra-routing]
	cat <<EOF
system { hostname $T; }
$IFACES
routing { table main { } ${2:-}
    bgp {
$1
    }
}
EOF
}

section "malformed BGP blocks are rejected at boot"
gen "        router-id 192.168.0.1;" >"$RUNDIR/no-localas.conf"
expect_reject_config "missing local-as" "$RUNDIR/no-localas.conf" "local-as is required"

gen "        local-as 65001;" >"$RUNDIR/no-rid.conf"
expect_reject_config "missing router-id" "$RUNDIR/no-rid.conf" "router-id is required"

# a per-neighbor local-address that is not one of the router's own addresses
gen "        local-as 65001; router-id 192.168.0.1;
        neighbor 192.168.0.2 { peer-as 2; local-address 10.9.9.9; }" >"$RUNDIR/bad-localaddr.conf"
expect_reject_config "local-address not a router address" "$RUNDIR/bad-localaddr.conf" "not a configured interface address"

gen "        local-as 65001; router-id 192.168.0.1;
        neighbor 192.168.0.2 { }" >"$RUNDIR/no-peeras.conf"
expect_reject_config "neighbor missing peer-as" "$RUNDIR/no-peeras.conf" "peer-as is required"

# a v6 peer with a v4 local-address -> family mismatch
gen "        local-as 65001; router-id 192.168.0.1;
        neighbor 2001:db8::2 { peer-as 2; local-address 192.168.0.1; }" >"$RUNDIR/family.conf"
expect_reject_config "local-address of a different family than the peer" "$RUNDIR/family.conf" "different family than the peer"

# a multihop peer (not directly connected) with no local-address has no source
gen "        local-as 65001; router-id 192.168.0.1;
        neighbor 203.0.113.9 { peer-as 2; }" >"$RUNDIR/no-source.conf"
expect_reject_config "multihop neighbor with no local-address" "$RUNDIR/no-source.conf" "no local-address set"

gen "        local-as 65001; router-id 192.168.0.1;
        neighbor 192.168.0.2 { peer-as 2; table nope; }" >"$RUNDIR/bad-table.conf"
expect_reject_config "neighbor table does not exist" "$RUNDIR/bad-table.conf" 'table "nope" does not exist'

# neighbor bound to a table it is NOT reachable in (peer is directly connected in
# a DIFFERENT table). Two interfaces in two tables; peer 10.2.0.9 lives on the
# red interface but the neighbor claims table blue.
cat >"$RUNDIR/wrong-table.conf" <<EOF
system { hostname $T; }
interfaces {
    a { driver afpacket; table blue; address 10.1.0.1/24; }
    b { driver afpacket; table red;  address 10.2.0.1/24; }
}
routing {
    table main { } table blue { } table red { }
    bgp {
        local-as 65001; router-id 10.1.0.1;
        neighbor 10.2.0.9 { peer-as 2; table blue; }   # 10.2.0.9 is in red, not blue
    }
}
EOF
expect_reject_config "neighbor bound to a table it isn't reachable in" "$RUNDIR/wrong-table.conf" "not reachable in table"

gen "        local-as 65001; router-id 192.168.0.1;
        filter f { permit 192.168.0.0/24 upto 20; }
        neighbor 192.168.0.2 { peer-as 2; import f; }" >"$RUNDIR/bad-len.conf"
expect_reject_config "filter length bound out of range" "$RUNDIR/bad-len.conf" "out of range"

# An as-path regex the speaker cannot compile. Accepting it is worse than it
# looks: gobgp refuses the defined-set, the rule vanishes from the policy chain,
# and the permit behind it answers for the routes the deny was written to stop --
# a deny that silently stops denying, with the rule still in `show config`.
gen "        local-as 65001; router-id 192.168.0.1;
        filter f { deny as-path \"*_174_\"; permit 0.0.0.0/0 orlonger; }
        neighbor 192.168.0.2 { peer-as 2; import f; }" >"$RUNDIR/bad-aspath.conf"
expect_reject_config "as-path regex that does not compile" "$RUNDIR/bad-aspath.conf" "not a valid regular expression"

# ... and a valid one still loads (the check must not reject real filters).
gen "        local-as 65001; router-id 192.168.0.1;
        filter f { deny as-path \"_174_\"; deny as-path \"^65001_\"; permit 0.0.0.0/0 orlonger; }
        neighbor 192.168.0.2 { peer-as 2; import f; }" >"$RUNDIR/good-aspath.conf"
expect_accept_config "as-path regexes that compile" "$RUNDIR/good-aspath.conf"

gen "        local-as 65001; router-id 192.168.0.1;
        neighbor 192.168.0.2 { peer-as 2; }
        neighbor 192.168.0.2 { peer-as 3; }" >"$RUNDIR/dupnbr.conf"
expect_reject_config "duplicate neighbor" "$RUNDIR/dupnbr.conf" "duplicate bgp neighbor"

section "a well-formed BGP block is accepted"
gen "        local-as 65001; router-id 192.168.0.1;
        neighbor 192.168.0.2 { peer-as 65002; }" >"$RUNDIR/ok.conf"
expect_accept_config "valid single-neighbor BGP config" "$RUNDIR/ok.conf"

# valid VRF: the peer's interface is bound to the SAME table as the neighbor.
cat >"$RUNDIR/okvrf.conf" <<EOF
system { hostname $T; }
interfaces { eno2 { driver afpacket; table blue; address 192.168.0.1/24; } }
routing {
    table main { } table blue { }
    bgp {
        local-as 65001; router-id 192.168.0.1;
        neighbor 192.168.0.2 { peer-as 65002; table blue; }
    }
}
EOF
expect_accept_config "valid per-neighbor VRF config (interface + neighbor in the same table)" "$RUNDIR/okvrf.conf"

finish
