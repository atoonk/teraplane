#!/usr/bin/env bash
# 505 - Teraplane and keepalived share a default gateway.
#
#                 host 192.0.2.10, 2001:db8:1::10
#                   |   default gateway 192.0.2.1 and 2001:db8:1::1
#            ---------------- LAN: VRID 10, VRRP version 3, IPv4 and IPv6
#             |            |
#        Teraplane .2   keepalived .3 (a Linux router in a namespace)
#             |            |
#            ---------------- uplink LAN: VRID 20, version 2, 198.51.100.1
#                   |                     VRID 21, version 3, 2001:db8:2::1
#                 server 198.51.100.10, 2001:db8:2::10
#
# keepalived 2.2.8 runs with its defaults and `use_vmac`, so both routers use
# the RFC's virtual MAC. Four virtual routers, three kinds of advertisement:
# version 3 over IPv4, version 3 over IPv6 and version 2.
#
# What it holds Teraplane to:
#   - what keepalived sends is recorded first, so a keepalived that changes
#     shows up here: for IPv4 version 3 it puts a pseudo-header in the
#     checksum, which RFC 9568 does not;
#   - Teraplane, started beside a keepalived that is Master, takes all three
#     kinds, counts no discard and no mismatch (the address lists agree, the
#     link-local address first for IPv6), and with the higher priority takes
#     over; keepalived takes Teraplane's advertisements and goes to Backup,
#     and stays there. Teraplane answers in the checksum form it heard;
#   - stopped, Teraplane says so and keepalived is Master after its skew time;
#   - Teraplane alone sends the RFC's checksum. keepalived 2.2.8 does not take
#     it ("Invalid VRRPv3 checksum"), so a keepalived that joins then hears
#     nothing, and makes itself Master of that one virtual router when its
#     timer runs out. Teraplane hears its first advertisement, answers at once
#     in keepalived's form, and keepalived is Backup again: two Masters for
#     one advertisement, no ping lost, and Teraplane never left Active;
#   - with keepalived at the higher priority Teraplane is Backup and names
#     keepalived, its address and its priority; keepalived's links fail and
#     Teraplane is Active when its Active Down Interval runs out; the links
#     return and keepalived takes over again; keepalived stops, says so, and
#     Teraplane is Active after its skew time;
#   - through all of it the host reaches the server through whichever router
#     holds the virtual addresses.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
command -v keepalived >/dev/null 2>&1 || { echo "SKIP: keepalived is not installed"; exit $E2E_SKIP; }
T=e505
S1="$RUNDIR/$T-1.sock"
K=$T-k
VIP4=192.0.2.1 VIP6=2001:db8:1::1 VLL6=fe80::200:5eff:fe00:20a
UP4=198.51.100.1 UP6=2001:db8:2::1 ULL6=fe80::200:5eff:fe00:215
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a UMAC4=00:00:5e:00:01:14 UMAC6=00:00:5e:00:02:15
SRV4=198.51.100.10 SRV6=2001:db8:2::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
info "$(keepalived --version 2>&1 | head -1)"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrhost $T-h $T-sw h0 lan0 192.0.2.10/24 $VIP4 2001:db8:1::10/64 $VIP6
vrhost $T-s $T-sw s0 lan1 $SRV4/24 $UP4 $SRV6/64 $UP6
# keepalived's router: a namespace that forwards, a port on each LAN
nsadd $K
innns $K sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
	net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
	net.ipv6.conf.default.dad_transmits=0 net.ipv6.conf.all.dad_transmits=0
kport() { # <switch port> <bridge> <interface> <cidr4> <cidr6>
	ip -n $T-sw link add "$1" type veth peer name "$3" netns $K
	ip -n $T-sw link set "$1" master "$2"
	ip -n $T-sw link set "$1" up
	innns $K ethtool -K "$3" tx off rx off >/dev/null 2>&1
	innns $T-sw ethtool -K "$1" tx off rx off >/dev/null 2>&1
	ip -n $K link set "$3" up
	ip -n $K addr add "$4" dev "$3"
	ip -n $K -6 addr add "$5" dev "$3" nodad
}
kport k0 lan0 eth0 192.0.2.3/24 2001:db8:1::3/64
kport k1 lan1 eth1 198.51.100.3/24 2001:db8:2::3/64
KLL0=$(ip -n $K -6 -o addr show dev eth0 scope link | awk '{sub("/.*", "", $4); print $4}')
KLL1=$(ip -n $K -6 -o addr show dev eth1 scope link | awk '{sub("/.*", "", $4); print $4}')

cat >"$RUNDIR/r1.conf" <<CONF
system {
    hostname r1;
}
interfaces {
    ${T}a0 {
        driver afpacket;
        address 192.0.2.2/24;
        address 2001:db8:1::2/64;
        vrrp 10 { address $VIP4; address $VIP6; priority 200; }
    }
    ${T}a1 {
        driver afpacket;
        address 198.51.100.2/24;
        address 2001:db8:2::2/64;
        vrrp 20 { address $UP4; version 2; priority 200; }
        vrrp 21 { address $UP6; priority 200; }
    }
}
routing {
    table main {
    }
}
CONF
kconf() { # <file> <priority>
	local f="$1" p="$2"
	kinst() { # <name> <interface> <vrid> <version> <extra> <address>...
		local name="$1" ifn="$2" vrid="$3" ver="$4" extra="$5" a; shift 5
		printf 'vrrp_instance %s {\n    state BACKUP\n    interface %s\n    virtual_router_id %s\n    priority %s\n    advert_int 1\n    version %s\n    use_vmac\n' "$name" "$ifn" "$vrid" "$p" "$ver"
		[ -n "$extra" ] && printf '    %s\n' "$extra"
		printf '    virtual_ipaddress {\n'
		for a in "$@"; do printf '        %s\n' "$a"; done
		printf '    }\n}\n'
	}
	{
		printf 'global_defs {\n    router_id %s\n}\n' "$K"
		kinst L4 eth0 10 3 "" $VIP4
		kinst L6 eth0 10 3 native_ipv6 $VLL6 $VIP6
		kinst U4 eth1 20 2 "" $UP4
		kinst U6 eth1 21 3 native_ipv6 $ULL6 $UP6
	} >"$f"
}
KN=0 KPID="" KLOG=""
ka_start() { # <conf>
	KN=$((KN + 1)); KLOG="$RUNDIR/ka.$KN.log"
	ip netns exec $K keepalived -n -l -D -f "$1" -p "$RUNDIR/ka.pid" -r "$RUNDIR/ka-vrrp.pid" --vrrp >"$KLOG" 2>&1 &
	KPID=$!; _PIDS+=("$KPID")
}
ka_stop() {
	[ -n "$KPID" ] || return 0
	kill -TERM "$KPID" 2>/dev/null; wait "$KPID" 2>/dev/null; KPID=""
}
# ka_is <instance> <MASTER|BACKUP|FAULT> : the state keepalived last logged
ka_state() { grep -aE "\($1\) Entering [A-Z]+ STATE" "$KLOG" | tail -1 | sed -E 's/.*Entering ([A-Z]+) STATE.*/\1/'; }
ka_is() { [ "$(ka_state "$1")" = "$2" ]; }
ka_all() { ka_is L4 "$1" && ka_is L6 "$1" && ka_is U4 "$1" && ka_is U6 "$1"; }
ka_says() { echo "L4 $(ka_state L4), L6 $(ka_state L6), U4 $(ka_state U4), U6 $(ka_state U6)"; }
# the four virtual routers on Teraplane: <interface> <vrid> <family>
VRS="${T}a0:10:ipv4 ${T}a0:10:ipv6 ${T}a1:20:ipv4 ${T}a1:21:ipv6"
tp() { local v="$1"; shift; local i=${v%%:*} r=${v#*:}; vr_field "$S1" "$i" "${r%%:*}" "${r#*:}" "$@"; }
tp_all() { local v; for v in $VRS; do [ "$(tp "$v" state)" = "$1" ] || return 1; done; }
tp_says() { rc "$S1" show vrrp 2>&1 | head -6; }
tp_sum() { local v n=0; for v in $VRS; do n=$((n + $(tp "$v" "$1" | grep -E '^[0-9]+$' || echo 0))); done; echo $n; }
tp_discards() { rc "$S1" -json show vrrp 2>/dev/null | python3 -c 'import json, sys; d = json.load(sys.stdin); print(sum(x["packets"] for x in d.get("discards") or []) + d.get("rxDropped", 0))'; }
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
reach() { # <what>
	expect_ping "$1: host -> server through $VIP4" $T-h $SRV4
	expect_ping6 "$1: host -> server through $VIP6" $T-h $SRV6
}
watch() { pingloss $T-h $SRV4 "$1" "$RUNDIR/ping4.$2"; pingloss $T-h $SRV6 "$1" "$RUNDIR/ping6.$2"; W=$2; }
loss() { # <what> <low> <high>
	lost_pings "$RUNDIR/ping4.$W"; between "$1, pings to $SRV4 lost of one every 20 ms" "$LOST" "$2" "$3"
	lost_pings "$RUNDIR/ping6.$W"; between "and to $SRV6" "$LOST" "$2" "$3"
}

section "keepalived alone: what it sends"
capture $T-sw k0 "-Q in $VF" "$RUNDIR/k0a.pcap"; CAP=$_CAP_PID
capture $T-sw k1 "-Q in $VF" "$RUNDIR/k1a.pcap"; CAPB=$_CAP_PID
kconf "$RUNDIR/ka100.conf" 100
ka_start "$RUNDIR/ka100.conf"
wait_for 12 ka_all MASTER && pass "keepalived is Master of all four virtual routers ($WAIT_ELAPSED_MS ms after its start)" || { fail "keepalived: $(ka_says)"; tail -20 "$KLOG"; finish; exit 1; }
sleep 2.5
kill $CAP $CAPB 2>/dev/null; wait $CAP $CAPB 2>/dev/null
{ vdump "$RUNDIR/k0a.pcap"; vdump "$RUNDIR/k1a.pcap"; } >"$RUNDIR/ka.txt"
info "its advertisements:"; grep " advert " "$RUNDIR/ka.txt" | sed -E 's/^[0-9.]+ //' | sort -u | sed 's/^/      /'
kwant4="advert $VMAC4 > 01:00:5e:00:00:12 vlan=- 192.0.2.3 > 224.0.0.18 ttl=255 tos=0xc0 v3 vrid=10 prio=100 int=1.00 addrs=$VIP4 csum=pseudo "
kwant2="advert $UMAC4 > 01:00:5e:00:00:12 vlan=- 198.51.100.3 > 224.0.0.18 ttl=255 tos=0xc0 v2 vrid=20 prio=100 int=1 addrs=$UP4 csum=message auth=0 "
kwant6="advert $VMAC6 > 33:33:00:00:00:12 vlan=- $KLL0 > ff02::12 ttl=255 tos=0xc0 v3 vrid=10 prio=100 int=1.00 addrs=$VLL6,$VIP6 csum=pseudo "
kwantu="advert $UMAC6 > 33:33:00:00:00:12 vlan=- $KLL1 > ff02::12 ttl=255 tos=0xc0 v3 vrid=21 prio=100 int=1.00 addrs=$ULL6,$UP6 csum=pseudo "
grep -qF "$kwant4" "$RUNDIR/ka.txt" && pass "version 3, IPv4: from the virtual MAC, with a pseudo-header in the checksum (RFC 9568 has none there)" || fail "keepalived's IPv4 version 3 advertisement is not: $kwant4"
grep -qF "$kwant2" "$RUNDIR/ka.txt" && pass "version 2: the checksum over the message, no authentication" || fail "keepalived's version 2 advertisement is not: $kwant2"
grep -qF "$kwant6" "$RUNDIR/ka.txt" && grep -qF "$kwantu" "$RUNDIR/ka.txt" && pass "version 3, IPv6: the virtual router's link-local address first" || fail "keepalived's IPv6 advertisements are not: $kwant6"
reach "keepalived Master"
# Linux answers ARP for an address from any interface on the LAN, and
# keepalived has two virtual-MAC interfaces there: the host may have the IPv4
# gateway at the IPv6 virtual MAC. Teraplane's gratuitous ARP puts that right.
info "with keepalived as Master the host has $VIP4 at $(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')"

section "Teraplane joins with the higher priority and takes over"
capture $T-sw a0 "-Q in $VF" "$RUNDIR/a0b.pcap"; CAP=$_CAP_PID
capture $T-sw a1 "-Q in $VF" "$RUNDIR/a1b.pcap"; CAPB=$_CAP_PID
watch 10 b
T0=$(date +%s%N)
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
tp_all backup && pass "Teraplane starts as Backup in all four" || fail "Teraplane at start: $(tp_says)"
wait_for 10 tp_all active
between "Teraplane is Active in all four, milliseconds after its start (Active Down Interval 3.22 s)" "$(ms_since "$T0")" 3000 5500
wait_for 3 ka_all BACKUP && pass "keepalived took its advertisements and is Backup in all four" || fail "keepalived: $(ka_says)"
sleep 5
kill $CAP $CAPB 2>/dev/null; wait $CAP $CAPB 2>/dev/null
ka_all BACKUP && pass "keepalived is still Backup five seconds on: it takes all three kinds from Teraplane" || fail "keepalived: $(ka_says)"
tp_all active && pass "Teraplane is still Active" || fail "Teraplane: $(tp_says)"
[ "$(tp_sum counters.becameActive)" = 4 ] && pass "each of its virtual routers became Active once" || fail "became Active $(tp_sum counters.becameActive) times in all, want 4"
rx=$(tp_sum counters.advertsRx)
[ "$rx" -ge 8 ] && pass "Teraplane took keepalived's advertisements ($rx in all)" || fail "Teraplane counts $rx advertisements received"
n=$(tp_discards)
[ "$n" = 0 ] && pass "it discarded none (checksum, TTL, virtual router)" || { fail "Teraplane discarded $n VRRP packets"; rc "$S1" show vrrp | tail -8; }
for c in versionMismatch intervalMismatch addressMismatch; do
	[ "$(tp_sum counters.$c)" = 0 ] && pass "no $c: the two agree" || fail "$c: $(tp_sum counters.$c)"
done
[ "$(tp ${T}a0:10:ipv4 checksum)" = pseudo-header ] && pass "show vrrp: Teraplane sends the IPv4 version 3 checksum the way it heard it, with the pseudo-header" || fail "checksum form is [$(tp ${T}a0:10:ipv4 checksum)]"
{ vdump "$RUNDIR/a0b.pcap"; vdump "$RUNDIR/a1b.pcap"; } | grep " advert " >"$RUNDIR/tb.txt"
info "Teraplane's advertisements:"; sed -E 's/^[0-9.]+ //' "$RUNDIR/tb.txt" | sort -u | sed 's/^/      /'
n=$(grep -c " v3 vrid=10 prio=200 int=1.00 addrs=$VIP4 csum=pseudo len=60$" "$RUNDIR/tb.txt"); m=$(grep -c " vrid=10 .* addrs=$VIP4 " "$RUNDIR/tb.txt")
[ "$n" -ge 4 ] && [ "$n" = "$m" ] && pass "on the wire: all $n IPv4 version 3 advertisements carry the pseudo-header checksum" || fail "$n of $m IPv4 version 3 advertisements carry the pseudo-header checksum"
n=$(grep -c "advert $UMAC4 > 01:00:5e:00:00:12 vlan=- 198.51.100.2 > 224.0.0.18 ttl=255 tos=0xc0 v2 vrid=20 prio=200 int=1 addrs=$UP4 csum=message auth=0 len=60$" "$RUNDIR/tb.txt")
[ "$n" -ge 4 ] && pass "version 2: $n advertisements, the RFC 3768 form" || fail "$n version 2 advertisements in the expected form"
# keepalived's two virtual-MAC devices both answer ARP for $VIP4, so a host
# may have the address at the wrong one: the announcements put that right
vdump "$RUNDIR/a0b.pcap" | grep -v " advert " >"$RUNDIR/tg.txt"
n=$(grep -cE "^[0-9.]+ arp $VMAC4 > ff:ff:ff:ff:ff:ff vlan=- op=request sender=$VIP4,$VMAC4 target=$VIP4,$VMAC4 gratuitous$" "$RUNDIR/tg.txt")
[ "$n" = 1 ] && pass "on taking over, Teraplane sent one gratuitous ARP for $VIP4" || fail "$n gratuitous ARPs for $VIP4 from Teraplane, want 1"
for a in $VLL6 $VIP6; do
	n=$(grep -cE "^[0-9.]+ na $VMAC6 > 33:33:00:00:00:01 vlan=- $a > ff02::1 hlim=255 target=$a flags=R-O tlla=$VMAC6$" "$RUNDIR/tg.txt")
	[ "$n" = 1 ] && pass "and one unsolicited neighbor advertisement for $a" || fail "$n unsolicited neighbor advertisements for $a, want 1"
done
loss "over the takeover" 0 10
reach "Teraplane Active"
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is at $VMAC4" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"
innns $T-h ip -6 neigh show $VIP6 | grep -q "lladdr $VMAC6" && pass "the host's IPv6 gateway is at $VMAC6" || fail "the host has $VIP6 at [$(innns $T-h ip -6 neigh show $VIP6)]"

section "Teraplane stops and says so: keepalived is Master after its skew time"
watch 6 c
sleep 1
T0=$(date +%s%N)
kill -TERM $P1; wait $P1 2>/dev/null
wait_for 6 ka_all MASTER
between "keepalived is Master of all four, milliseconds after the SIGTERM (its skew time is 609)" "$(ms_since "$T0")" 300 1800
n=$(grep -ac "Backup received priority 0 advertisement" "$KLOG")
[ "$n" = 4 ] && pass "keepalived heard Teraplane say so in all four: version 3 over IPv4 and IPv6, and version 2" || fail "keepalived logged $n priority 0 advertisements, want 4"
loss "over Teraplane leaving" 15 60
reach "keepalived Master again"

section "Teraplane alone sends the RFC's checksum; keepalived joins"
ka_stop
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
wait_for 10 tp_all active && pass "Teraplane, alone, is Active in all four" || fail "Teraplane: $(tp_says)"
[ "$(tp ${T}a0:10:ipv4 checksum)" = rfc ] && pass "show vrrp: its IPv4 version 3 checksum is over the message alone (RFC 9568)" || fail "checksum form is [$(tp ${T}a0:10:ipv4 checksum)]"
# on the host's link both routers' advertisements are in one capture
capture $T-h eth0 "$VF" "$RUNDIR/hd.pcap"; CAP=$_CAP_PID
watch 8 d
sleep 1.5
ka_start "$RUNDIR/ka100.conf"
sleep 7
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/hd.pcap" | grep " advert .* vrid=10 .* addrs=$VIP4 " >"$RUNDIR/hd.txt"
info "VRID 10, IPv4, as the host saw it:"; sed 's/^/      /' "$RUNDIR/hd.txt"
n=$(grep -c " 192.0.2.2 > .* csum=message " "$RUNDIR/hd.txt")
[ "$n" -ge 3 ] && pass "on the wire: Teraplane's advertisements carry the RFC's checksum ($n of them)" || fail "$n advertisements from Teraplane with the checksum over the message"
for i in L6 U4 U6; do
	n=$(grep -ac "($i) Entering MASTER STATE" "$KLOG")
	[ "$n" = 0 ] && pass "keepalived $i took Teraplane's advertisements from the start: never Master" || fail "keepalived $i made itself Master $n times"
done
if grep -aq "(L4) Invalid VRRPv3 checksum" "$KLOG"; then
	pass "keepalived does not take the RFC's IPv4 checksum: it logs \"Invalid VRRPv3 checksum\" ($(grep -ac "(L4) Invalid VRRPv3 checksum" "$KLOG") times)"
	n=$(grep -ac "(L4) Entering MASTER STATE" "$KLOG")
	[ "$n" = 1 ] && pass "hearing nothing it takes, it made itself Master of that virtual router, once" || fail "keepalived L4 made itself Master $n times, want 1"
	n=$(grep -c " 192.0.2.3 > " "$RUNDIR/hd.txt")
	between "advertisements keepalived sent as Master before it stood down" "$n" 1 2
	# from keepalived's first advertisement to Teraplane's answer in its form
	gap=$(awk '/ 192.0.2.3 > / && !k { k = $1 } k && / 192.0.2.2 > / && /csum=pseudo/ { printf "%d\n", ($1 - k) * 1000; exit }' "$RUNDIR/hd.txt")
	between "Teraplane answered in keepalived's checksum form, milliseconds after keepalived's first advertisement" "${gap:--1}" 0 150
	n=$(awk '/ 192.0.2.3 > / { k = 1 } k && / 192.0.2.2 > / && !/csum=pseudo/ { n++ } END { print n + 0 }' "$RUNDIR/hd.txt")
	[ "$n" = 0 ] && pass "and in that form from then on" || fail "$n advertisements from Teraplane in the other form after it heard keepalived"
	[ "$(tp ${T}a0:10:ipv4 checksum)" = pseudo-header ] && pass "show vrrp says so: pseudo-header" || fail "checksum form is [$(tp ${T}a0:10:ipv4 checksum)]"
else
	pass "this keepalived takes the RFC's IPv4 checksum"
	n=$(grep -ac "(L4) Entering MASTER STATE" "$KLOG")
	[ "$n" = 0 ] && pass "keepalived L4 was never Master" || fail "keepalived L4 made itself Master $n times"
fi
ka_all BACKUP && pass "keepalived is Backup in all four" || fail "keepalived: $(ka_says)"
tp_all active && pass "Teraplane is Active in all four" || fail "Teraplane: $(tp_says)"
[ "$(tp_sum counters.becameActive)" = 4 ] && pass "and never left it: each virtual router became Active once" || fail "became Active $(tp_sum counters.becameActive) times in all, want 4"
loss "while keepalived joined" 0 5

section "keepalived with the higher priority"
ka_stop
kconf "$RUNDIR/ka250.conf" 250
watch 9 e
T0=$(date +%s%N)
ka_start "$RUNDIR/ka250.conf"
wait_for 10 ka_all MASTER
between "keepalived preempts: Master of all four, milliseconds after its start" "$(ms_since "$T0")" 2800 6000
wait_for 3 tp_all backup && pass "Teraplane is Backup in all four" || fail "Teraplane: $(tp_says)"
[ "$(tp ${T}a0:10:ipv4 active.address)/$(tp ${T}a0:10:ipv4 active.priority)" = "192.0.2.3/250" ] && pass "it names 192.0.2.3 at priority 250 as the Active Router" || fail "Active Router for VRID 10 IPv4: [$(tp ${T}a0:10:ipv4 active.address)/$(tp ${T}a0:10:ipv4 active.priority)]"
[ "$(tp ${T}a1:20:ipv4 active.address)/$(tp ${T}a1:20:ipv4 active.priority)" = "198.51.100.3/250" ] && pass "and 198.51.100.3 for the version 2 router" || fail "Active Router for VRID 20: [$(tp ${T}a1:20:ipv4 active.address)/$(tp ${T}a1:20:ipv4 active.priority)]"
[ "$(tp ${T}a0:10:ipv6 active.address)" = "$KLL0" ] && pass "and keepalived's link-local address, $KLL0, for IPv6" || fail "Active Router for VRID 10 IPv6: [$(tp ${T}a0:10:ipv6 active.address)], keepalived's is [$KLL0]"
capture $T-sw a0 "-Q in $VF" "$RUNDIR/a0e.pcap"; CAP=$_CAP_PID
sleep 3
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
n=$(vdump "$RUNDIR/a0e.pcap" | grep -cE " (advert|na) | gratuitous$")
[ "$n" = 0 ] && pass "as Backup, Teraplane sends nothing for the virtual router in three seconds" || { fail "$n frames left Teraplane for the virtual router while it was Backup"; vdump "$RUNDIR/a0e.pcap" | head -5; }
loss "over keepalived preempting" 0 10
reach "keepalived Master, Teraplane Backup"

section "keepalived's links fail: Teraplane is Active when its Active Down Interval runs out"
watch 14 f
sleep 1
T0=$(date +%s%N)
ip -n $T-sw link set k0 down; ip -n $T-sw link set k1 down
wait_for 8 tp_all active
between "Teraplane is Active in all four, milliseconds after the links went down" "$(ms_since "$T0")" 2000 4200
reach "keepalived cut off"
T0=$(date +%s%N)
ip -n $T-sw link set k0 up; ip -n $T-sw link set k1 up
wait_for 10 tp_all backup
between "the links return and Teraplane is Backup again, milliseconds after" "$(ms_since "$T0")" 500 6000
wait_for 3 ka_all MASTER && pass "keepalived is Master again" || fail "keepalived: $(ka_says)"
loss "over the failure and the return" 100 190
reach "keepalived Master again"

section "keepalived stops and says so: Teraplane is Active after its skew time"
Z0=$(tp_sum counters.priorityZeroRx)
watch 6 g
sleep 1
T0=$(date +%s%N)
kill -TERM "$KPID"
wait_for 6 tp_all active
between "Teraplane is Active in all four, milliseconds after the SIGTERM (its skew time is 219)" "$(ms_since "$T0")" 50 1500
wait "$KPID" 2>/dev/null; KPID=""
z=$(($(tp_sum counters.priorityZeroRx) - Z0))
[ "$z" = 4 ] && pass "it heard keepalived say so: one advertisement at priority 0 for each virtual router" || fail "priority 0 advertisements heard: $z, want 4"
loss "over keepalived leaving" 0 30
reach "Teraplane Active, keepalived gone"

section "the checksum form configured: keepalived hears Teraplane from the first advertisement"
kill -TERM $P1; wait $P1 2>/dev/null
sed 's/vrrp 10 { /vrrp 10 { checksum pseudo-header; /' "$RUNDIR/r1.conf" >"$RUNDIR/r1p.conf"
grep -q "checksum pseudo-header;" "$RUNDIR/r1p.conf" || fail "the configuration was not changed"
start_teraplane "$RUNDIR/r1p.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
rc "$S1" events -filter vrrp >"$RUNDIR/events.log" 2>&1 & EVPID=$!
_PIDS+=("$EVPID")
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
event() { sed 's/\x1b\[[0-9;]*m//g' "$RUNDIR/events.log" | grep -qE "$1"; }
wait_for 10 tp_all active && pass "Teraplane, alone, is Active in all four" || fail "Teraplane: $(tp_says)"
[ "$(tp ${T}a0:10:ipv4 checksum)/$(tp ${T}a0:10:ipv4 checksumConfigured)" = pseudo-header/true ] && pass "show vrrp: pseudo-header, configured" || fail "checksum form is [$(tp ${T}a0:10:ipv4 checksum)/$(tp ${T}a0:10:ipv4 checksumConfigured)]"
expect_show "and says where the form comes from" "$S1" "${T}a0 vrrp 10 ipv4: checksum pseudo-header, as configured" -- show vrrp
wait_for 3 event "${T}a0 vrrp 10 ipv4: backup -> active \(no other router was heard\)" && pass "events: the change to Active, and why" || { fail "no such event"; sed 's/^/    /' "$RUNDIR/events.log" | tail -8; }
# Protocol 112 that is not for this router is a packet like any other: five
# from the host to the server, which is on the other LAN.
D0=$(rc "$S1" -json show vrrp | python3 -c 'import json, sys; print(sum(x["packets"] for x in json.load(sys.stdin).get("discards") or []))')
capture $T-s eth0 "ip proto 112 and dst host $SRV4" "$RUNDIR/t112.pcap"; CAP=$_CAP_PID
innns $T-h python3 - $SRV4 <<'PY2'
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 112)
for i in range(5):
    s.sendto(bytes([0x31, 10, 100, 1, 0, 100, 0, 0, 192, 0, 2, 1]), (sys.argv[1], 0))
    time.sleep(0.05)
PY2
sleep 0.5
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
D1=$(rc "$S1" -json show vrrp | python3 -c 'import json, sys; print(sum(x["packets"] for x in json.load(sys.stdin).get("discards") or []))')
is "protocol 112 addressed to the server reaches it through the router (of 5), and none is counted as a bad advertisement" "$(tcpdump -r "$RUNDIR/t112.pcap" -n 2>/dev/null | grep -c "192.0.2.10 > $SRV4")/$((D1 - D0))" 5/0
capture $T-h eth0 "$VF" "$RUNDIR/hp.pcap"; CAP=$_CAP_PID
watch 8 p
sleep 1.5
ka_start "$RUNDIR/ka100.conf"
sleep 7
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/hp.pcap" | grep " advert .* vrid=10 .* addrs=$VIP4 " >"$RUNDIR/hp.txt"
n=$(grep -c " 192.0.2.2 > .* csum=pseudo " "$RUNDIR/hp.txt"); m=$(grep -c " 192.0.2.2 > " "$RUNDIR/hp.txt")
[ "$n" -ge 6 ] && [ "$n" = "$m" ] && pass "on the wire: all $n of Teraplane's advertisements have the pseudo-header" || fail "$n of $m advertisements from Teraplane have the pseudo-header"
is "keepalived sent none: it was never Master of that virtual router" "$(grep -c " 192.0.2.3 > " "$RUNDIR/hp.txt")/$(grep -ac "(L4) Entering MASTER STATE" "$KLOG")/$(grep -ac "(L4) Invalid VRRPv3 checksum" "$KLOG")" 0/0/0
ka_all BACKUP && pass "keepalived is Backup in all four" || fail "keepalived: $(ka_says)"
tp_all active && pass "Teraplane is Active in all four" || fail "Teraplane: $(tp_says)"
loss "while keepalived joined" 0 5
ka_stop
# Configured to the RFC's form it stays there, whatever keepalived says: the
# two do not hear each other, and each is Active. That is what the statement
# asks for; it is for a LAN of routers that take only that form.
sed 's/vrrp 10 { /vrrp 10 { checksum rfc; /' "$RUNDIR/r1.conf" >"$RUNDIR/r1r.conf"
rc "$S1" config load "$RUNDIR/r1r.conf" >/dev/null 2>&1 && rc "$S1" commit >"$RUNDIR/commit.r.txt" 2>&1 || { fail "commit of checksum rfc"; cat "$RUNDIR/commit.r.txt"; }
wait_for 3 event "${T}a0 vrrp 10 ipv4: checksum pseudo-header -> rfc \(configured\)" && pass "events: the form changed by a commit, in place" || { fail "no such event"; sed 's/^/    /' "$RUNDIR/events.log" | tail -8; }
[ "$(tp_sum counters.becameActive)" = 4 ] && pass "no virtual router was restarted for it" || fail "became Active $(tp_sum counters.becameActive) times in all, want 4"
ka_start "$RUNDIR/ka100.conf"
sleep 7
is "checksum rfc, with keepalived beside it: the form stays, and keepalived is Master of that one virtual router" "$(tp ${T}a0:10:ipv4 checksum)/$(tp ${T}a0:10:ipv4 state)/$(ka_state L4)/$(ka_state L6)" rfc/active/MASTER/BACKUP
ka_stop
finish
