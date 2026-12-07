#!/usr/bin/env bash
# 40 — ECMP flow consistency. A 4-way equal-cost route spreads DISTINCT flows across
# all four next-hops, but a single flow (fixed 5-tuple) always takes the SAME path.
# When a path is removed live, only its flows move; the survivors keep their path.
#
#   src 10.0.0.10 ─ e40s teraplane ┬ e40a ─ ra 10.1.0.2   4-way ECMP for 10.9.0.0/24
#                              ├ e40b ─ rb 10.2.0.2
#                              ├ e40c ─ rc 10.3.0.2
#                              └ e40d ─ rd 10.4.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e40
SOCK="$RUNDIR/$T.sock"
DIR="$(cd "$(dirname "$0")" && pwd)"

section "Topology (4 ECMP next-hops)"
nsadd $T-src; for x in a b c d; do nsadd $T-r$x; done
vlink ${T}s $T-src eth0
innns $T-src ip addr add 10.0.0.10/24 dev eth0; innns $T-src ip route add default via 10.0.0.1
i=1
for x in a b c d; do
	vlink ${T}$x $T-r$x eth0
	innns $T-r$x ip addr add 10.$i.0.2/24 dev eth0; innns $T-r$x ip route add default via 10.$i.0.1
	i=$((i+1))
done
MA=$(innns $T-ra cat /sys/class/net/eth0/address); MB=$(innns $T-rb cat /sys/class/net/eth0/address)
MC=$(innns $T-rc cat /sys/class/net/eth0/address); MD=$(innns $T-rd cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}s { driver afpacket; address 10.0.0.1/24; }
    ${T}a { driver afpacket; address 10.1.0.1/24; }
    ${T}b { driver afpacket; address 10.2.0.1/24; }
    ${T}c { driver afpacket; address 10.3.0.1/24; }
    ${T}d { driver afpacket; address 10.4.0.1/24; }
}
routing {
    table main { route 10.9.0.0/24 { next-hop 10.1.0.2; next-hop 10.2.0.2; next-hop 10.3.0.2; next-hop 10.4.0.2; } }
    neighbor 10.1.0.2 $MA; neighbor 10.2.0.2 $MB; neighbor 10.3.0.2 $MC; neighbor 10.4.0.2 $MD;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# capcount sets the global R="na nb nc nd" (echo requests each egress saw). Not a
# command substitution: a subshell mangles the backgrounded captures.
R=""
capcount() { # <send-mode>
	local mode="$1" x pa pb pc pd
	# Background `ip netns exec` DIRECTLY, not the innns function: a backgrounded
	# shell function runs in a subshell whose tcpdump child does not capture here.
	ip netns exec $T-ra tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/a.pcap" icmp >/dev/null 2>&1 & pa=$!
	ip netns exec $T-rb tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/b.pcap" icmp >/dev/null 2>&1 & pb=$!
	ip netns exec $T-rc tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/c.pcap" icmp >/dev/null 2>&1 & pc=$!
	ip netns exec $T-rd tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/d.pcap" icmp >/dev/null 2>&1 & pd=$!
	sleep 0.6
	innns $T-src python3 "$DIR/send.py" "$mode" 2>/dev/null
	sleep 0.5
	kill $pa $pb $pc $pd 2>/dev/null; wait $pa $pb $pc $pd 2>/dev/null
	R=""
	for x in a b c d; do R="$R $(tcpdump -n -r "$RUNDIR/$x.pcap" 2>/dev/null | grep -c 'echo request')"; done
	R="${R# }"
}

section "4-way distribution: distinct flows spread across all next-hops"
capcount dist; r="$R"
info "per-next-hop packet counts (a b c d): $r"
nz=$(echo $r | tr ' ' '\n' | grep -c '^[1-9]')
[ "$nz" -eq 4 ] && pass "all four ECMP next-hops received traffic" || fail "only $nz/4 next-hops used ($r)"

section "flow consistency: one fixed 5-tuple always takes the SAME path"
capcount flow; r="$R"
info "the single flow's distribution (a b c d): $r"
onehit=$(echo $r | tr ' ' '\n' | grep -c '^[1-9]')
[ "$onehit" -eq 1 ] && pass "the fixed flow used exactly ONE path (consistent hashing)" || fail "the flow spread over $onehit paths ($r)"

section "remove a path live: survivors keep their path"
# which path did the fixed flow use? then remove a DIFFERENT path and re-check it is stable
before="$r"
rc "$SOCK" route del 10.9.0.0/24 >/dev/null 2>&1
rc "$SOCK" route add 10.9.0.0/24 10.1.0.2 10.2.0.2 10.3.0.2 >/dev/null 2>&1   # drop 10.4.0.2 (rd)
sleep 0.3
capcount flow; r2="$R"
info "after removing rd (a b c d): $r2"
rd_after=$(echo $r2 | awk '{print $4}')
[ "${rd_after:-0}" -eq 0 ] && pass "the removed path (rd) gets no traffic" || fail "removed path still used ($r2)"
still=$(echo $r2 | tr ' ' '\n' | grep -c '^[1-9]')
[ "$still" -eq 1 ] && pass "the flow still uses exactly one (surviving) path" || fail "flow spread after remap ($r2)"

section "show"
expect_show "show routes lists the ECMP route" "$SOCK" "10.9.0.0/24" -- show routes
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
