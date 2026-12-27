#!/usr/bin/env bash
# 418 — BGP-aware forwarding eligibility with FRR as the control plane, over BMP
# (docs/DESIGN-IBF.md, F2, M5).
#
# Labs 415-417 use Teraplane's own embedded speaker, which knows which peer
# contributed which path because it did the peering. FRR does not tell anyone
# that. It hands Teraplane its routes through linux-cp and netlink, and the
# kernel FIB fundamentally does not record which BGP peer a route came from —
# so on an FRR router, everything eligibility needs is missing.
#
# BMP is the channel that carries it. FRR is the sender, Teraplane the
# monitoring station, and the Per-Peer Header on every message is the fact
# netlink cannot express.
#
# The feed is deliberately run through socat, so this lab can cut it, restore
# it, and cut it again mid-rebuild at exact moments. That is not a convenience:
# the invariant under test is that a PARTIALLY REBUILT TABLE IS NEVER PUBLISHED,
# and it cannot be tested without controlling when the feed dies.
#
#   lan 10.0.0.10 ─ e418l  teraplane (BMP receiver :11019)  e418x ─┬─ ISP A 198.51.100.2  AS 64501
#     2001:db8::10                    ▲                        └─ ISP B 198.51.100.3  AS 64502
#                                     │ socat :11020 (the cuttable feed)
#                                FRR bgpd -M bmp on lcp-e418x, AS 65000
#
#   A announces 100.100.0.0/16 + 100.101.0.0/16 and the v6 twins
#   B announces 100.100.0.0/16 only, and its v6 twin only
#
# ORDERING, and why it is not incidental: the feed is started only after every
# session is established. FRR 8.4's post-policy monitoring gets IPv6 wrong on the
# INCREMENTAL path — a v6 prefix learned while the feed is already connected is
# reported as an MP_UNREACH withdrawal rather than an announcement (verified on
# the wire; IPv4 in the same run is correct, and the same v6 route dumps
# correctly when the feed connects to a router that already holds it). A router
# whose BMP feed came up before its peers therefore leaves IPv6 members
# ineligible: fail-closed, so traffic still moves, but through the fallback.
# The workaround is to bounce the feed after the sessions settle, which is what
# section (7) does anyway. Nothing about it is Teraplane's to fix, and papering
# over it by accepting pre-policy would be worse.
# The lifecycle under test is made of timers — a settle window, an expiry, a
# sender's own retry backoff — and they do not compress. Run under
# `make TEST_TIMEOUT=420 418-ibf-frr-bmp`.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-420}"
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/caps.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
command -v socat >/dev/null 2>&1 || { echo "SKIP: socat not installed"; exit $E2E_SKIP; }
[ -x /usr/lib/frr/bgpd ] && [ -x /usr/lib/frr/zebra ] || { echo "SKIP: FRR not installed (apt install frr)"; exit $E2E_SKIP; }
[ -f /usr/lib/x86_64-linux-gnu/frr/modules/bgpd_bmp.so ] || { echo "SKIP: FRR has no bgpd_bmp.so"; exit $E2E_SKIP; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit $E2E_SKIP; }
frr_own_instance bgpd

T=e418
SOCK="$RUNDIR/$T.sock"
BR=${T}br
TAPX="lcp-${T}x"
FR=/run/frr-$T          # frr-owned, in a path frr can traverse (not the scratchpad)
RELAY_PID=""
BMP_PORT=11019          # Teraplane's receiver
RELAY_PORT=11020        # what FRR connects to; socat forwards it

frr_stop() { for d in bgpd zebra; do [ -f $FR/$d.pid ] && kill -9 "$(cat $FR/$d.pid)" 2>/dev/null; done; }
relay_start() {
	socat TCP-LISTEN:$RELAY_PORT,reuseaddr,fork TCP:127.0.0.1:$BMP_PORT >/dev/null 2>&1 &
	RELAY_PID=$!
	# socat's children hold the forwarded connections; killing the parent alone
	# leaves the feed alive and every "the feed is gone" assertion would be a
	# lie. relay_cut kills the whole process group.
	sleep 0.3
}
relay_cut() {
	[ -n "$RELAY_PID" ] && { pkill -9 -P "$RELAY_PID" 2>/dev/null; kill -9 "$RELAY_PID" 2>/dev/null; }
	pkill -9 -f "TCP-LISTEN:$RELAY_PORT" 2>/dev/null
	RELAY_PID=""
	sleep 0.3
}
cleanup_local() { relay_cut; frr_stop; rm -rf $FR; }
# CHAINED, not replaced: a bare `trap ... EXIT` here would drop the harness's own
# cleanup, and a run that timed out left teraplane, the namespaces and the shared
# e2e lock behind — which then failed the NEXT lab for a reason that had nothing
# to do with it.
trap 'cleanup_local; _cleanup; exit 143' INT TERM
trap 'cleanup_local; _cleanup' EXIT
frr_stop; rm -rf $FR; mkdir -p $FR; chown frr:frr $FR

section "Topology: one exchange segment, two peers, FRR on the linux-cp TAP"
nsadd $T-l; nsadd $T-a; nsadd $T-b
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0
innns $T-l ip -6 addr add 2001:db8::10/64 dev eth0 nodad
innns $T-l ip route add default via 10.0.0.1
innns $T-l ip -6 route add default via 2001:db8::1
IMAC=$(cat /sys/class/net/${T}l/address)

ip link del $BR 2>/dev/null
ip link add $BR type bridge; ip link set $BR up
_LINK+=("$BR")
ixport() { # <root-if> <ns> <v4/len> <v6/len>
	vlink "$1" "$2" eth0
	ip link set "$1" master $BR
	innns "$2" ip addr add "$3" dev eth0
	innns "$2" ip -6 addr add "$4" dev eth0 nodad
}
ip link del ${T}x 2>/dev/null
ip link add ${T}x type veth peer name ${T}xb
ip link set ${T}x up; ip link set ${T}xb up; ip link set ${T}xb master $BR
ethtool -K ${T}x tx off rx off >/dev/null 2>&1
_LINK+=("${T}x")
ixport ${T}a $T-a 198.51.100.2/24 2001:db8:1::2/64
ixport ${T}b $T-b 198.51.100.3/24 2001:db8:1::3/64

# settle 1s / expiry 12s: short enough for a lab, long enough that a rebuild
# that is merely slow is not mistaken for one that died.
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; flows { enable; } }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; forwarding-policy egress; }
    ${T}x { driver afpacket; address 198.51.100.1/24; address 2001:db8:1::1/64; linux-cp on; }
}
routing {
    table main { }
    bmp {
        listen "127.0.0.1:$BMP_PORT";
        table main;
        settle 1000;
        expiry 12;
    }
}
forwarding {
    group all-isps {
        bgp-eligibility;
        member isp-a { next-hop 198.51.100.2; weight 50; }
        member isp-b { next-hop 198.51.100.3; weight 50; }
    }
    group all-isps6 {
        bgp-eligibility;
        member isp-a6 { next-hop 2001:db8:1::2; weight 50; }
        member isp-b6 { next-hop 2001:db8:1::3; weight 50; }
    }
    policy egress {
        term v6 { destination 2001:db8:100::/44; forward all-isps6; }
        term rest { forward all-isps; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPX" >/dev/null 2>&1 && break; sleep 0.1; done
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-l ping6 -c1 -W1 2001:db8::1 >/dev/null 2>&1

section "FRR (zebra + bgpd -M bmp) peers with both ISPs and reports to Teraplane"
cat >$FR/zebra.conf <<EOF
log file $FR/zebra.log
EOF
cat >$FR/bgpd.conf <<EOF
log file $FR/bgpd.log
router bgp 65000
 bgp router-id 198.51.100.1
 no bgp ebgp-requires-policy
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.3 remote-as 64502
 neighbor 2001:db8:1::2 remote-as 64501
 neighbor 2001:db8:1::3 remote-as 64502
 address-family ipv4 unicast
  neighbor 198.51.100.2 activate
  neighbor 198.51.100.3 activate
 exit-address-family
 address-family ipv6 unicast
  neighbor 2001:db8:1::2 activate
  neighbor 2001:db8:1::3 activate
 exit-address-family
 bmp targets teraplane
  bmp connect 127.0.0.1 port $RELAY_PORT min-retry 1000 max-retry 2000
  bmp monitor ipv4 unicast post-policy
  bmp monitor ipv6 unicast post-policy
 exit
!
EOF
chown frr:frr $FR/*.conf
# The relay stays DOWN until every session is established. See the note on FRR
# 8.4's IPv6 incremental monitoring at the top of this file: the feed must
# connect to a router that already holds its routes.
/usr/lib/frr/zebra -d -f $FR/zebra.conf -i $FR/zebra.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/zebra.err
sleep 1
/usr/lib/frr/bgpd -M bmp -d -f $FR/bgpd.conf -i $FR/bgpd.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/bgpd.err
sleep 1
[ -f $FR/bgpd.pid ] || { fail "FRR bgpd did not start"; cat $FR/*.err 2>/dev/null | sed 's/^/  /'; finish; exit 1; }
vt() { vtysh --vty_socket $FR -c "$*" 2>/dev/null; }
vt "show bmp" | grep -qi "bmp" && pass "FRR loaded the bmp module and took the target config" \
	|| { fail "FRR has no bmp target (module not loaded?)"; vt "show bmp" | sed 's/^/  /'; }

# the two ISPs
birdcfg() { # <suffix> <router-id> <as> <v4-extra> <v6-extra>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 100.100.0.0/16 blackhole;
$4
}
protocol static s6 { ipv6; route 2001:db8:100::/48 blackhole;
$5
}
protocol bgp tera4 { local as $3; neighbor 198.51.100.1 as 65000;
                     ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp teraplane6 { local as $3; neighbor 2001:db8:1::1 as 65000;
                     ipv6 { import all; export where source = RTS_STATIC; }; }
EOF
}
A4='    route 100.101.0.0/16 blackhole;'
A6='    route 2001:db8:101::/48 blackhole;'
birdcfg a 198.51.100.2 64501 "$A4" "$A6"
birdcfg b 198.51.100.3 64502 "" ""
for p in a b; do
	innns "$T-$p" bird -f -c "$RUNDIR/bird-$p.conf" -s "$RUNDIR/bird-$p.ctl" >"$RUNDIR/bird-$p.log" 2>&1 & _PIDS+=($!)
done

bmp() { rc "$SOCK" show bmp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
fwd() { rc "$SOCK" show forwarding 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# xpl <dst> [sport] — the dry run for one destination
xpl() { rc "$SOCK" explain forwarding ${T}l 10.0.0.10 "$1" tcp 443 -sport "${2:-40001}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
xpl6() { rc "$SOCK" explain forwarding ${T}l 2001:db8::10 "$1" tcp 443 -sport "${2:-40001}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# Shell functions, not `bash -c`: a subshell would not have rc/bmp/fwd, and
# every poll would fail for that reason rather than the one under test.
prov_is() { bmp | grep -qE "^provenance $1"; }
elig_is() { fwd | grep -qE "$1[[:space:]].*[[:space:]]$2[[:space:]]"; }
frr_sessions() { vt "show bgp summary" | grep -cE "^(198\.51\.100\.[23]|2001:db8:1::[23])[[:space:]]"; }

section "(1) initial sync: FRR's sessions come up, THEN the feed connects"
for i in $(seq 1 90); do [ "$(vt 'show bgp ipv4 summary' | grep -cE '^198\.51\.100\.[23] ')" -ge 2 ] && break; sleep 0.5; done
[ "$(vt 'show bgp ipv4 summary' | grep -cE '^198\.51\.100\.[23] ')" -ge 2 ] \
	&& pass "FRR established both IPv4 sessions" || { fail "FRR sessions not up"; vt "show bgp summary" | sed 's/^/  /'; }
# "Established" in FRR's summary is a NUMBER in the PfxRcd column; an
# unestablished peer prints a state word there instead.
v6_up() { [ "$(vt 'show bgp ipv6 unicast summary' | grep -cE '^2001:db8:1::[23][[:space:]].*[[:space:]][0-9]+[[:space:]]+[0-9]+ N/A')" -ge 2 ]; }
if wait_for 90 v6_up; then
	pass "FRR established both IPv6 sessions"
else
	fail "FRR's IPv6 sessions did not come up"
	vt "show bgp ipv6 unicast summary" | sed 's/^/  /'
fi
relay_start
expect_eventually "the BMP feed connects and its provenance becomes fresh" 60 prov_is fresh
expect_show "the receiver reports the feed connected" "$SOCK" "feed connected" -- show bmp
expect_show "peer A is reported up BY THE FEED" "$SOCK" "198\.51\.100\.2[[:space:]]+up" -- show bmp
expect_show "peer B is reported up BY THE FEED" "$SOCK" "198\.51\.100\.3[[:space:]]+up" -- show bmp
expect_show "both peers are bound to a forwarding member" "$SOCK" "yes" -- show bmp
# A pre-policy message CARRYING PREFIXES is the single most common way to
# configure this feature wrongly, and there must be none here: FRR was told
# post-policy. FRR 8.4 sends pre-policy end-of-RIB markers whatever the monitor
# mode; they are counted apart and are not a complaint. FRR 10.5 sends none,
# and then there is no count to show.
expect_noshow "no pre-policy ROUTES were ignored (the sender is configured right)" "$SOCK" \
	"pre-policy route monitoring messages ignored" -- show bmp
FRR_VER=$(/usr/lib/frr/bgpd --version 2>/dev/null | sed -n '1s/.*version \([0-9.]*\).*/\1/p')
if [ "${FRR_VER%%.*}" -le 8 ] 2>/dev/null || rc "$SOCK" show bmp 2>/dev/null | grep -q "pre-policy end-of-rib markers"; then
	expect_show "the sender's pre-policy end-of-rib markers are counted as benign" "$SOCK" \
		"pre-policy end-of-rib markers [0-9]+" -- show bmp
else
	info "FRR $FRR_VER sent no pre-policy end-of-rib marker"
fi
expect_show "the group's eligibility names its source" "$SOCK" "bgp-eligibility fresh \\(bmp\\)" -- show forwarding

section "(2) per-peer provenance: only A announces the second prefix"
expect_eventually "ISP A is eligible for the prefixes it announces" 20 elig_is isp-a partial
expect_eventually "ISP B is eligible for the prefix it announces" 20 elig_is isp-b partial
out=$(xpl 100.101.0.5)
printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& pass "explain: for A's own prefix, B has no accepted path" \
	|| { fail "explain did not distinguish the peers for this destination"; printf '%s\n' "$out" | sed 's/^/  /'; }
printf '%s' "$out" | grep -q "isp-a" && printf '%s' "$out" | grep -q "takes isp-a" \
	&& pass "the flow to A's own prefix takes ISP A" \
	|| { fail "the flow did not take the only member with a path"; printf '%s\n' "$out" | sed 's/^/  /'; }

# --- traffic -----------------------------------------------------------------
caps() {
	CA="$RUNDIR/a$1.pcap"; CB="$RUNDIR/b$1.pcap"
	local f="dst net 100.96.0.0/11 or dst net 2001:db8:100::/44"
	wire_cap $T-a "$CA" "$f"; QA=$WCAP
	wire_cap $T-b "$CB" "$f"; QB=$WCAP
}
count() { # <dst-pattern> : the flows to it that each upstream has got
	f() { tcpdump -nr "$1" 2>/dev/null | grep "$2" | grep -oE "(10\.0\.0\.10\.[0-9]+|2001:db8::10\.[0-9]+)" | sort -u | wc -l; }
	NA=$(f "$CA" "$1"); NB=$(f "$CB" "$1"); TOT=$((NA+NB))
}
arrived() { count "$1"; [ "$TOT" -ge "$2" ]; }
endcaps() { # <dst-pattern> <flows> : wait for that many, 5 s at most
	wait_for 5 arrived "$1" "$2"; sleep 0.2; kill $QA $QB 2>/dev/null; wait $QA $QB 2>/dev/null
	count "$1"
}
flows() { # <first-sport> <count> <dst-prefix e.g. 100.100.0.>
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='$3%d'%(1+(i%250)))/TCP(sport=$1+i,dport=443,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}
flows6() { # <first-sport> <count> <dst-prefix e.g. 2001:db8:100::>
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IPv6(src='2001:db8::10',dst='$3%x'%(1+(i%250)))/TCP(sport=$1+i,dport=443,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}

section "(2b) on the wire: the shared prefix splits, A's own prefix does not"
caps 1; flows 10000 120 "100.100.0."; endcaps "100.100" 120
info "shared prefix: A=$NA B=$NB of $TOT"
[ "$NA" -ge 1 ] && [ "$NB" -ge 1 ] && pass "the prefix both peers announce is spread over both members" \
	|| fail "the shared prefix did not spread (A=$NA B=$NB)"
caps 2; flows 11000 120 "100.101.0."; endcaps "100.101" 120
info "A's own prefix: A=$NA B=$NB of $TOT"
[ "$NB" -eq 0 ] && [ "$NA" -ge 100 ] && pass "every flow to A's own prefix left by ISP A, none by B" \
	|| fail "a flow took a member with no path to the destination (A=$NA B=$NB)"

section "(10) IPv6 rides the same feed"
expect_eventually "ISP A is eligible for the IPv6 prefixes it announces" 40 elig_is isp-a6 partial
expect_eventually "ISP B is eligible for the IPv6 prefix it announces" 40 elig_is isp-b6 partial
out=$(xpl6 2001:db8:101::5)
printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& pass "explain: for A's own IPv6 prefix, B has no accepted path" \
	|| { fail "IPv6 per-peer provenance is not visible in explain"; printf '%s\n' "$out" | sed 's/^/  /'; }
caps 3; flows6 12000 120 "2001:db8:100::"; endcaps "2001:db8:100" 120
info "v6 shared prefix: A=$NA B=$NB of $TOT"
[ "$NA" -ge 1 ] && [ "$NB" -ge 1 ] && pass "IPv6 traffic to the shared prefix spreads over both members" \
	|| fail "IPv6 did not spread (A=$NA B=$NB)"
caps 4; flows6 13000 120 "2001:db8:101::"; endcaps "2001:db8:101" 120
info "v6, A's own prefix: A=$NA B=$NB of $TOT"
# On its own this could be the FIB fallback rather than eligibility — the FIB's
# best path is A too. The group's own decision counter is what tells them apart.
V6DEC=$(rc "$SOCK" show forwarding all-isps6 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -oE "decisions [0-9]+" | head -1 | awk '{print $2}')
info "the v6 group decided $V6DEC flows"
[ "$NB" -eq 0 ] && [ "$NA" -ge 100 ] && [ "${V6DEC:-0}" -ge 100 ] \
	&& pass "IPv6 per-peer provenance holds: the group itself put every flow on A" \
	|| fail "an IPv6 flow took a member with no path, or never reached the group (A=$NA B=$NB decisions=${V6DEC:-0})"

section "(3) a single prefix is withdrawn — the session stays up"
birdcfg a 198.51.100.2 64501 "" "$A6"     # drop 100.101.0.0/16, keep everything else
innns $T-a birdc -s "$RUNDIR/bird-a.ctl" configure >/dev/null 2>&1
sleep 3
[ "$(vt 'show bgp ipv4 summary' | grep -cE '^198\.51\.100\.[23] ')" -ge 2 ] \
	&& pass "both sessions are still established: this is a withdrawal, not a failure" \
	|| { fail "a session dropped"; vt "show bgp summary" | sed 's/^/  /'; }
ok=""; for i in $(seq 1 40); do
	printf '%s' "$(xpl 100.101.0.5)" | grep -q "no term matched\|fallback\|routed normally" && { ok=1; break; }
	printf '%s' "$(xpl 100.101.0.5)" | grep -qi "no accepted BGP path" && { ok=1; break; }
	sleep 0.5
done
[ -n "$ok" ] && pass "the withdrawn prefix has no eligible member and falls back" \
	|| { fail "the withdrawal never reached the eligibility table"; xpl 100.101.0.5 | sed 's/^/  /'; }
caps 5; flows 14000 60 "100.100.0."; endcaps "100.100" 60
[ "$TOT" -ge 50 ] && pass "the prefix that was NOT withdrawn is undisturbed ($TOT/60)" \
	|| fail "an unrelated destination was disturbed by the withdrawal ($TOT/60)"
birdcfg a 198.51.100.2 64501 "$A4" "$A6"  # put it back
innns $T-a birdc -s "$RUNDIR/bird-a.ctl" configure >/dev/null 2>&1
expect_eventually "ISP A carries its own prefix again" 30 elig_is isp-a partial

section "(4) Peer Down: B's session drops while the interface and ARP stay up"
innns $T-b birdc -s "$RUNDIR/bird-b.ctl" disable tera4 >/dev/null 2>&1
for i in $(seq 1 60); do [ "$(vt 'show bgp ipv4 summary' | grep -cE '^198\.51\.100\.[23] ')" -le 1 ] && break; sleep 0.5; done
expect_show "the exchange interface is still up" "$SOCK" "${T}x.*up" -- show interfaces
# On a linux-cp interface the neighbour table is LINUX's, so that is where the
# "the path is still there" fact lives. Asserting it against Teraplane's own
# table would be asserting the wrong router's opinion.
ip neigh show dev "$TAPX" | grep -qE "198\.51\.100\.3 .*(REACHABLE|STALE|DELAY)" \
	&& pass "ISP B's ARP entry is still resolved on the control plane" \
	|| { fail "ISP B's ARP entry is gone; this no longer tests a session-only failure"; ip neigh show dev "$TAPX" | sed 's/^/  /'; }
expect_show "ISP B still reports healthy: nothing measured about it changed" "$SOCK" \
	"isp-b.*enabled.*healthy" -- show forwarding
ok=""; for i in $(seq 1 60); do bmp | grep -qE "198\.51\.100\.3[[:space:]]+down" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "the feed reported peer B down (BMP Peer Down)" || { fail "no Peer Down arrived"; bmp | sed 's/^/  /'; }
expect_eventually "ISP B becomes ineligible everywhere" 30 elig_is isp-b none
caps 6; flows 15000 120 "100.100.0."; endcaps "100.100" 120
info "after Peer Down: A=$NA B=$NB of $TOT"
[ "$NB" -eq 0 ] && pass "no new flow used the member whose session is gone" \
	|| fail "ISP B took $NB flows after its session dropped"
[ "$TOT" -ge 100 ] && pass "no blackhole: everything went to ISP A ($TOT/120)" \
	|| fail "traffic was lost when the session dropped ($TOT/120)"
innns $T-b birdc -s "$RUNDIR/bird-b.ctl" enable tera4 >/dev/null 2>&1
expect_eventually "ISP B recovers when its session comes back" 40 elig_is isp-b partial

section "(5) the FEED dies while every session stays up — forwarding continues from STALE"
relay_cut
expect_eventually "provenance goes stale" 30 prov_is stale
expect_show "the receiver says the feed is gone" "$SOCK" "no feed connected" -- show bmp
# The distinction this whole surface exists for: the sessions are FRR's, and
# they are fine. Only the monitoring channel died.
[ "$(vt 'show bgp ipv4 summary' | grep -cE '^198\.51\.100\.[23] ')" -ge 2 ] \
	&& pass "both BGP sessions are still established while the feed is stale" \
	|| { fail "the sessions dropped too; this no longer tests what it claims"; vt "show bgp summary" | sed 's/^/  /'; }
expect_show "the peers are reported as last-seen, not as plainly up" "$SOCK" "last seen" -- show bmp
expect_ok "ISP A's last known-good eligibility is still enforced" elig_is isp-a partial
caps 7; flows 16000 120 "100.100.0."; endcaps "100.100" 120
info "while stale: A=$NA B=$NB of $TOT"
[ "$TOT" -ge 100 ] && pass "traffic keeps flowing on the last complete table ($TOT/120)" \
	|| fail "a stale feed stopped traffic ($TOT/120)"

section "(6) a reconnect that dies mid-rebuild must NOT replace the table"
BEFORE=$(bmp | grep -oE "connects [0-9]+" | head -1 | awk '{print $2}')
relay_start
# Let FRR connect and start dumping, then cut it well inside the 1s settle
# window. Nothing it sent may reach the table.
sleep 0.5
relay_cut
AFTER=$(bmp | grep -oE "connects [0-9]+" | head -1 | awk '{print $2}')
info "connects: $BEFORE -> $AFTER"
[ "${AFTER:-0}" -gt "${BEFORE:-0}" ] && pass "the sender did reconnect (so the abandoned rebuild was real)" \
	|| info "the sender had not reconnected yet; the assertion below still holds"
expect_ok "provenance is still STALE, not fresh: the partial rebuild was discarded" prov_is stale
expect_ok "the previous table is still the one in force (ISP A)" elig_is isp-a partial
expect_ok "the previous table is still the one in force (ISP B)" elig_is isp-b partial
caps 8; flows 17000 120 "100.100.0."; endcaps "100.100" 120
info "after the abandoned rebuild: A=$NA B=$NB of $TOT"
[ "$TOT" -ge 100 ] && pass "forwarding was not disturbed by the abandoned rebuild ($TOT/120)" \
	|| fail "the abandoned rebuild cost traffic ($TOT/120)"

section "(7) a rebuild that completes swaps the table atomically"
relay_start
expect_eventually "the feed reconnects and provenance becomes fresh again" 60 prov_is fresh
expect_ok "ISP A is eligible on the NEW table" elig_is isp-a partial
expect_ok "ISP B is eligible on the NEW table" elig_is isp-b partial
caps 9; flows 18000 120 "100.100.0."; endcaps "100.100" 120
info "after the successful rebuild: A=$NA B=$NB of $TOT"
[ "$NA" -ge 1 ] && [ "$NB" -ge 1 ] && pass "both members carry traffic again" \
	|| fail "the rebuilt table did not restore both members (A=$NA B=$NB)"

section "(8) repeated failed reconnects do not extend expiry"
# expiry is 12s, measured from the last COMPLETE table — not from the last
# connection attempt. So a sender that reconnects and dies every 2s must still
# expire on schedule; a receiver that reset the clock on each attempt would
# keep enforcing a table nobody is maintaining, for ever.
relay_cut
expect_eventually "provenance goes stale again" 30 prov_is stale
START=$(date +%s)
for i in 1 2 3 4; do
	relay_start; sleep 0.6; relay_cut; sleep 1.4
done
expect_eventually "provenance reaches EXPIRED despite the repeated attempts" 30 prov_is expired
ELAPSED=$(( $(date +%s) - START ))
info "expired ${ELAPSED}s after the feed first went away (expiry is 12s)"
[ "$ELAPSED" -le 25 ] && pass "expiry was measured from the last complete table, not from the last attempt" \
	|| fail "the reconnect attempts pushed expiry out to ${ELAPSED}s"

section "(9a) EXPIRED with the default fallback fib: traffic is routed normally"
expect_eventually "every bound member reports no eligibility" 20 elig_is isp-a none
# FRR's routes are still in the FIB through linux-cp — the feed dying says
# nothing about the routes — so `fallback fib` forwards them the ordinary way.
expect_show "the FRR-learned prefix is still in the routing table" "$SOCK" "100\.100\.0\.0/16" -- show routes
caps 10; flows 19000 120 "100.100.0."; endcaps "100.100" 120
info "expired, fallback fib: A=$NA B=$NB of $TOT"
[ "$TOT" -ge 100 ] && pass "traffic still reaches its destination through the FIB ($TOT/120)" \
	|| fail "fallback fib did not forward expired-eligibility traffic ($TOT/120)"
expect_show "and the fallback is counted" "$SOCK" "fallbacks [1-9]" -- show forwarding

section "(9b) EXPIRED with fallback drop: the traffic is dropped, as configured"
rc "$SOCK" set forwarding group all-isps fallback drop >/dev/null 2>&1
out=$(rc "$SOCK" commit 2>&1) || info "commit said: $out"
expect_show "the group now falls back to drop" "$SOCK" "fallback drop" -- show forwarding
# The commit re-pushed the forwarding config; eligibility must still be expired
# (a commit is not evidence about anyone's routes).
expect_ok "the commit did not resurrect the expired provenance" prov_is expired
caps 11; flows 20000 120 "100.100.0."; endcaps "100.100" 1
info "expired, fallback drop: A=$NA B=$NB of $TOT"
[ "$TOT" -eq 0 ] && pass "every matched flow was dropped, exactly as the operator asked" \
	|| fail "traffic leaked past a fallback drop ($TOT flows)"
expect_show "the drops are counted" "$SOCK" "drops [1-9]" -- show forwarding

section "and it all comes back when the feed does"
relay_start
expect_eventually "provenance returns to fresh" 60 prov_is fresh
expect_eventually "ISP A is eligible again" 30 elig_is isp-a partial
caps 12; flows 21000 120 "100.100.0."; endcaps "100.100" 120
info "recovered: A=$NA B=$NB of $TOT"
[ "$TOT" -ge 100 ] && pass "traffic flows again once the feed is back ($TOT/120)" \
	|| fail "traffic did not recover ($TOT/120)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
cleanup_local
finish
