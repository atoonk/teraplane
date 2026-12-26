#!/usr/bin/env bash
# 412 — BGP multipath, end to end. Two eBGP peers advertise the SAME prefix with
# EQUAL AS-path length, so neither wins. With `multipath;` in the bgp block, both
# paths are installed and traffic is spread over the two; without it, exactly one
# is (which is what 288 asserts, and stays true).
#
# This is the gap that made multi-homing dishonest: every dynamic route source
# could express one next-hop per prefix, so a router with two upstreams to the
# same destination forwarded over one of them whatever its routing said.
#
#   peer-A 10.0.0.10 (AS 65010) ── e412i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (AS 65020) ── e412j 10.0.1.1
#   client 10.0.2.10            ── e412k 10.0.2.1     both announce 203.0.113.0/24
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e412
SOCK="$RUNDIR/$T.sock"

section "Topology: two upstreams announcing one prefix, equal AS-path length"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
nsadd $T-c; vlink ${T}k $T-c eth0
innns $T-c ip addr add 10.0.2.10/24 dev eth0; innns $T-c ip route add default via 10.0.2.1
CMAC=$(cat /sys/class/net/${T}k/address)

mkconf() { # $1 = extra bgp statements
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
    ${T}k { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.0.2.1;
        $1
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import all-in; }
        neighbor 10.0.1.10 { peer-as 65020; import all-in; }
    }
}
EOF
}

peer() { # <ns-suffix> <router-id> <as> <our-ip> [extra export statement]
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 65000;
                    ipv4 { import all; export filter { if source != RTS_STATIC then reject; ${5:-} accept; }; }; }
EOF
	innns "$T-$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 & _PIDS+=($!)
}

section "WITHOUT multipath: exactly one path is installed (the 288 behaviour)"
mkconf ""
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# Peer A sends MED 0 and peer B no MED at all, as FRR and BIRD do by default.
# The two mean the same, so the paths are still equally good.
peer a 10.0.0.10 65010 10.0.0.1 "bgp_med = 0;"
peer b 10.0.1.10 65020 10.0.1.1
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions established" || { fail "sessions not up"; bgp | sed 's/^/  /'; finish; exit 1; }
for i in $(seq 1 40); do routes | grep -qE "203\.0\.113\.0/24" && break; sleep 0.25; done
row=$(routes | grep -E "203\.0\.113\.0/24")
info "route row: $row"
if printf '%s' "$row" | grep -q "ecmp"; then
	fail "one path expected with multipath off, got an ECMP route"
else
	pass "best-path installs exactly one path when multipath is off"
fi

section "WITH multipath: both equal-best paths are installed"
mkconf "multipath;"
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit 2>&1) || info "commit said: $out"
# The speaker restarts its sessions on a bgp change; wait for both again.
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
for i in $(seq 1 60); do routes | grep -E "203\.0\.113\.0/24" | grep -q "ecmp" && break; sleep 0.5; done
row=$(routes | grep -E "203\.0\.113\.0/24")
info "route row: $row"
if printf '%s' "$row" | grep -q "ecmp" && printf '%s' "$row" | grep -q "10.0.0.10" && printf '%s' "$row" | grep -q "10.0.1.10"; then
	pass "both equal-best paths are installed as one multipath route"
else
	fail "multipath did not reach the FIB"
	rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "203\.0\.113" | sed 's/^/  rib: /'
fi

section "DATA PLANE: flows spread over the two upstreams"
CA="$RUNDIR/a.pcap"; CB="$RUNDIR/b.pcap"
ip netns exec $T-a tcpdump -ln -i eth0 -w "$CA" "ip and dst net 203.0.113.0/24" >/dev/null 2>&1 & QA=$!
ip netns exec $T-b tcpdump -ln -i eth0 -w "$CB" "ip and dst net 203.0.113.0/24" >/dev/null 2>&1 & QB=$!
sleep 0.4
innns $T-c python3 -c "
from scapy.all import *
pkts=[Ether(dst='$CMAC')/IP(src='10.0.2.10',dst='203.0.113.%d'%(1+i%200))/UDP(sport=1024+i,dport=80)/Raw(b'x') for i in range(120)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
sleep 0.8; kill $QA $QB 2>/dev/null; wait $QA $QB 2>/dev/null
na=$(tcpdump -nr "$CA" 2>/dev/null | grep -c "203.0.113"); nb=$(tcpdump -nr "$CB" 2>/dev/null | grep -c "203.0.113")
# DISTINCT source ports, which is what "a flow" means here: each of the 120
# packets carries its own. Counting packets instead compared a packet total to
# a flow total, and the packet total is not 120: the upstream namespaces have a
# default route back at the router, so each packet loops between them until its
# TTL runs out and is captured on every pass. That inflated the old count into
# the thousands, where a ">= 100 of 120" test could not fail for the reason it
# claimed.
flows() { tcpdump -nr "$1" 2>/dev/null | grep -oE "10\.0\.2\.10\.[0-9]+" | sort -u | wc -l; }
fa=$(flows "$CA"); fb=$(flows "$CB")
tot=$((fa+fb))
info "peer A saw $na packets / $fa flows, peer B saw $nb packets / $fb flows (total $tot of 120 flows)"
[ "$tot" -ge 100 ] && [ "$tot" -le 120 ] && pass "nearly every flow was forwarded ($tot/120), and none twice" \
	|| fail "flow count out of range ($tot of 120; A=$fa B=$fb)"
[ "$fa" -gt 0 ] && [ "$fb" -gt 0 ] && pass "traffic uses BOTH upstreams, which is the whole point" \
	|| fail "one upstream carried everything (A=$fa B=$fb)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
