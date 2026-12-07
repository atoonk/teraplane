#!/usr/bin/env bash
# 108 — config parser robustness. A real operator config has comments, blank lines, uneven
# indentation, inline end-of-line comments, and blocks in whatever order they wrote them.
# The parser must accept all of that and produce EXACTLY the same forwarding behavior as a
# tidy config — semantics come from content, not layout.
#
#   hostA 10.0.0.10 ─ e108a (ingress-acl guard) teraplane e108b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e108
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1

# a deliberately messy but semantically-normal config: # comments (full-line + inline),
# blank lines, tabs+spaces, and blocks in an unusual order (acl and routing before interfaces).
cat >"$RUNDIR/teraplane.conf" <<EOF
# ===== edge router config (messy on purpose) =====

    #  the ACL comes first here, just to prove block order does not matter
acl {
	filter guard {

		term no-telnet { protocol tcp; destination-port 23; action deny; }   # block legacy telnet
		default-action permit;    # everything else is fine
	}
}


routing {                      # routing block before interfaces
    table main {
        route 10.20.0.0/24 { next-hop 10.0.1.10; }   # a static route
        # route 9.9.9.0/24 { next-hop 10.0.1.10; }   # DISABLED — commented out, must NOT install
    }
}

system { hostname $T; }   # hostname down here

interfaces {

    ${T}a {   driver afpacket;   address 10.0.0.1/24;   ingress-acl guard;   }  # lan
	${T}b { driver afpacket;
            address 10.0.1.1/24;      # wan-side
    }
}
# ===== end =====
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "the messy-but-valid config did not boot"; finish; exit 1; }
pass "the comment/whitespace-heavy config booted"

section "it forwards exactly like a tidy config would"
expect_ping "hostA -> hostB forwards" $T-a 10.0.1.10
expect_show "the static route (in a reordered block) is active" "$SOCK" "10.20.0.0/24" -- show routes
expect_show "the hostname (declared last) took effect" "$SOCK" "$T" -- status

section "the inline-commented ACL term still filters"
b=$(acl_hits "$SOCK" no-telnet)
innns $T-a python3 -c "from scapy.all import *; send(IP(dst='10.0.1.10')/TCP(dport=23,flags='S'), count=3, verbose=0)" 2>/dev/null
expect_acl_hit "the deny term (with a trailing comment) fired" "$SOCK" no-telnet "$b"

section "a comment that looks like config is NOT parsed as config"
# '# route 9.9.9.0/24 ...' inside a comment must not create a route
expect_noshow "a commented-out 'route' line did not become a real route" "$SOCK" "9.9.9.0/24" -- show routes
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
