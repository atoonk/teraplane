#!/usr/bin/env bash
# 506 - Teraplane and FRR's vrrpd share a default gateway.
#
#                 host 192.0.2.10, 2001:db8:1::10
#                   |   default gateway 192.0.2.1 and 2001:db8:1::1
#            ---------------- LAN: VRID 10, VRRP version 3, IPv4 and IPv6
#             |            |
#        Teraplane .2   FRR .3 (zebra and vrrpd in a namespace that routes)
#             |            |
#            ---------------- uplink LAN: VRID 20, version 2, 198.51.100.1
#                   |                     VRID 21, version 3, 2001:db8:2::1
#                 server 198.51.100.10, 2001:db8:2::10
#
# FRR's vrrpd is set up the way its manual says: for every virtual router and
# family a macvlan device with the virtual MAC and the virtual address, which
# vrrpd holds down while it is Backup.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
[ -x /usr/lib/frr/vrrpd ] && [ -x /usr/lib/frr/zebra ] || { echo "SKIP: FRR with vrrpd not installed (apt install frr)"; exit $E2E_SKIP; }
frr_own_instance zebra vrrpd
T=e506
S1="$RUNDIR/$T-1.sock"
K=$T-f
VIP4=192.0.2.1 VIP6=2001:db8:1::1 VLL6=fe80::200:5eff:fe00:20a
UP4=198.51.100.1 UP6=2001:db8:2::1 ULL6=fe80::200:5eff:fe00:215
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a UMAC4=00:00:5e:00:01:14 UMAC6=00:00:5e:00:02:15
SRV4=198.51.100.10 SRV6=2001:db8:2::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"
# FRR drops to its own user: its files live where that user can reach them
FD=/run/frr-$T
frr_pids() { local f; for f in "$FD"/vrrpd.pid "$FD"/zebra.pid; do [ -f "$f" ] && cat "$f"; done; }
gone() { ! kill -0 "$1" 2>/dev/null; }
frr_stop() { # vrrpd first: it hands its devices back through zebra
	local p
	for p in $(frr_pids); do kill -TERM "$p" 2>/dev/null; wait_for 5 gone "$p" || kill -9 "$p" 2>/dev/null; done
	rm -f "${FD:?}"/vrrpd.pid "${FD:?}"/zebra.pid
}
frr_stop; rm -rf "${FD:?}"; mkdir -p "$FD"; chown frr:frr "$FD"

section "Topology"
info "$(/usr/lib/frr/vrrpd --version | head -1)"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrhost $T-h $T-sw h0 lan0 192.0.2.10/24 $VIP4 2001:db8:1::10/64 $VIP6
vrhost $T-s $T-sw s0 lan1 $SRV4/24 $UP4 $SRV6/64 $UP6
# FRR's router. A Linux router with a virtual address on a second device of
# the same LAN needs telling: answer ARP only on the device that has the
# address, and do not route through a device that is held down.
nsadd $K
innns $K sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
	net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
	net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2 \
	net.ipv4.conf.all.ignore_routes_with_linkdown=1 net.ipv4.conf.default.ignore_routes_with_linkdown=1 \
	net.ipv6.conf.all.ignore_routes_with_linkdown=1 net.ipv6.conf.default.ignore_routes_with_linkdown=1 \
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
kport f0 lan0 eth0 192.0.2.3/24 2001:db8:1::3/64
kport f1 lan1 eth1 198.51.100.3/24 2001:db8:2::3/64
mvl() { # <name> <parent> <mac> <cidr> : the device FRR's manual asks for
	ip -n $K link add "$1" link "$2" type macvlan mode bridge
	ip -n $K link set "$1" addrgenmode random
	ip -n $K link set "$1" address "$3"
	case "$4" in *:*) ip -n $K -6 addr add "$4" dev "$1" nodad ;; *) ip -n $K addr add "$4" dev "$1" ;; esac
	ip -n $K link set "$1" up
}
mvl vrrp4-10 eth0 $VMAC4 $VIP4/24
mvl vrrp6-10 eth0 $VMAC6 $VIP6/64
mvl vrrp4-20 eth1 $UMAC4 $UP4/24
mvl vrrp6-21 eth1 $UMAC6 $UP6/64
ll() { ip -n $K -6 -o addr show dev "$1" scope link | awk '{sub("/.*", "", $4); print $4; exit}'; }
has_ll() { [ -n "$(ll "$1")" ]; }
wait_for 3 has_ll vrrp6-10; wait_for 3 has_ll vrrp6-21
FLL0=$(ll vrrp6-10) FLL1=$(ll vrrp6-21)
info "FRR's IPv6 advertisements will come from the macvlan devices' link-local addresses: $FLL0, $FLL1"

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
fconf() { # <priority>
	printf 'log file %s/zebra.log\n' "$FD" >"$FD/zebra.conf"
	cat >"$FD/vrrpd.conf" <<EOF
log file $FD/vrrpd.log
debug vrrp protocol
interface eth0
 vrrp 10 version 3
 vrrp 10 priority $1
 vrrp 10 ip $VIP4
 vrrp 10 ipv6 $VIP6
exit
interface eth1
 vrrp 20 version 2
 vrrp 20 priority $1
 vrrp 20 ip $UP4
 vrrp 21 version 3
 vrrp 21 priority $1
 vrrp 21 ipv6 $UP6
exit
EOF
	chown frr:frr "$FD"/*.conf
}
frr_start() { # -P 0: no TCP vty, the unix socket is enough
	local f
	ip netns exec $K /usr/lib/frr/zebra -d -f "$FD/zebra.conf" -i "$FD/zebra.pid" -z "$FD/zserv.api" --vty_socket "$FD" -P 0 2>"$FD/zebra.err"
	wait_for 5 test -S "$FD/zserv.api"
	ip netns exec $K /usr/lib/frr/vrrpd -d -f "$FD/vrrpd.conf" -i "$FD/vrrpd.pid" -z "$FD/zserv.api" --vty_socket "$FD" -P 0 2>"$FD/vrrpd.err"
	wait_for 5 test -f "$FD/vrrpd.pid"
	# the daemons detach: the harness has to be told about them
	for f in "$FD"/zebra.pid "$FD"/vrrpd.pid; do [ -f "$f" ] && _PIDS+=("$(cat "$f")"); done
	FPID=$(cat "$FD/vrrpd.pid" 2>/dev/null)
}
# fr <vrid> <v4|v6> <field> : one field of one virtual router from `show vrrp json`
fr() {
	vtysh --vty_socket "$FD" -c "show vrrp json" 2>/dev/null | python3 -c '
import json, sys
vrid, fam, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for r in d:
    if r.get("vrid") != vrid:
        continue
    v = r.get(fam) or {}
    for k in path.split("."):
        v = v.get(k) if isinstance(v, dict) else None
    print("" if v is None else v)
' "$1" "$2" "$3"
}
FRS="10:v4 10:v6 20:v4 21:v6"
fr_all() { local v; for v in $FRS; do [ "$(fr "${v%%:*}" "${v#*:}" status)" = "$1" ] || return 1; done; }
fr_says() { local v o=""; for v in $FRS; do o="$o $v $(fr "${v%%:*}" "${v#*:}" status)"; done; echo "$o"; }
fr_sum() { local v n=0; for v in $FRS; do n=$((n + $(fr "${v%%:*}" "${v#*:}" "$1" | grep -E '^[0-9]+$' || echo 0))); done; echo $n; }
VRS="${T}a0:10:ipv4 ${T}a0:10:ipv6 ${T}a1:20:ipv4 ${T}a1:21:ipv6"
tp() { local v="$1"; shift; local i=${v%%:*} r=${v#*:}; vr_field "$S1" "$i" "${r%%:*}" "${r#*:}" "$@"; }
tp_all() { local v; for v in $VRS; do [ "$(tp "$v" state)" = "$1" ] || return 1; done; }
tp_says() { rc "$S1" show vrrp 2>&1 | head -6; }
tpn() { local x; x=$(tp "$@"); echo "${x:-0}"; }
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

section "FRR alone: what it sends"
capture $T-sw f0 "-Q in $VF" "$RUNDIR/f0a.pcap"; CAP=$_CAP_PID
capture $T-sw f1 "-Q in $VF" "$RUNDIR/f1a.pcap"; CAPB=$_CAP_PID
fconf 100
frr_start
wait_for 12 fr_all Master && pass "FRR is Master of all four virtual routers ($WAIT_ELAPSED_MS ms after its start)" || { fail "FRR:$(fr_says)"; vtysh --vty_socket "$FD" -c "show vrrp" 2>&1 | head -40; tail -20 "$FD/vrrpd.log"; finish; exit 1; }
sleep 2.5
kill $CAP $CAPB 2>/dev/null; wait $CAP $CAPB 2>/dev/null
{ vdump "$RUNDIR/f0a.pcap"; vdump "$RUNDIR/f1a.pcap"; } >"$RUNDIR/fa.txt"
info "its advertisements:"; grep " advert " "$RUNDIR/fa.txt" | sed -E 's/^[0-9.]+ //' | sort -u | sed 's/^/      /'
info "and on becoming Master:"; grep -v " advert " "$RUNDIR/fa.txt" | grep -E " gratuitous$| na .* > ff02::1 " | sed -E 's/^[0-9.]+ //' | sort | uniq -c | sed 's/^/      /'
fwant4="advert $VMAC4 > 01:00:5e:00:00:12 vlan=- 192.0.2.3 > 224.0.0.18 ttl=255 tos=0xc0 v3 vrid=10 prio=100 int=1.00 addrs=$VIP4 csum=pseudo "
fwant2="advert $UMAC4 > 01:00:5e:00:00:12 vlan=- 198.51.100.3 > 224.0.0.18 ttl=255 tos=0xc0 v2 vrid=20 prio=100 int=1 addrs=$UP4 csum=message auth=0 "
fwant6="advert $VMAC6 > 33:33:00:00:00:12 vlan=- $FLL0 > ff02::12 ttl=255 tos=0xc0 v3 vrid=10 prio=100 int=1.00 addrs=$VIP6 csum=pseudo "
fwantu="advert $UMAC6 > 33:33:00:00:00:12 vlan=- $FLL1 > ff02::12 ttl=255 tos=0xc0 v3 vrid=21 prio=100 int=1.00 addrs=$UP6 csum=pseudo "
grep -qF "$fwant4" "$RUNDIR/fa.txt" && pass "version 3, IPv4: from the virtual MAC, with a pseudo-header in the checksum (RFC 9568 has none there)" || fail "FRR's IPv4 version 3 advertisement is not: $fwant4"
grep -qF "$fwant2" "$RUNDIR/fa.txt" && pass "version 2: the checksum over the message, no authentication" || fail "FRR's version 2 advertisement is not: $fwant2"
grep -qF "$fwant6" "$RUNDIR/fa.txt" && grep -qF "$fwantu" "$RUNDIR/fa.txt" && pass "version 3, IPv6: the addresses it was given, and no link-local address in front (RFC 9568 asks for one)" || fail "FRR's IPv6 advertisements are not: $fwant6"
reach "FRR Master"
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is at $VMAC4" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"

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
wait_for 3 fr_all Backup && pass "FRR took its advertisements and is Backup in all four" || fail "FRR:$(fr_says)"
sleep 5
kill $CAP $CAPB 2>/dev/null; wait $CAP $CAPB 2>/dev/null
fr_all Backup && pass "FRR is still Backup five seconds on: it takes all three kinds from Teraplane" || fail "FRR:$(fr_says)"
tp_all active && pass "Teraplane is still Active" || fail "Teraplane: $(tp_says)"
[ "$(tp_sum counters.becameActive)" = 4 ] && pass "each of its virtual routers became Active once" || fail "became Active $(tp_sum counters.becameActive) times in all, want 4"
rx=$(tp_sum counters.advertsRx)
[ "$rx" -ge 8 ] && pass "Teraplane took FRR's advertisements ($rx in all)" || fail "Teraplane counts $rx advertisements received"
n=$(tp_discards)
[ "$n" = 0 ] && pass "it discarded none (checksum, TTL, virtual router)" || { fail "Teraplane discarded $n VRRP packets"; rc "$S1" show vrrp | tail -8; }
for c in versionMismatch intervalMismatch; do
	[ "$(tp_sum counters.$c)" = 0 ] && pass "no $c: the two agree" || fail "$c: $(tp_sum counters.$c)"
done
# FRR lists the addresses it was given, with no link-local address in front.
# Teraplane, which sends one, counts the difference and takes the
# advertisement all the same, as the RFC allows.
for v in ${T}a0:10:ipv4 ${T}a1:20:ipv4; do
	[ "$(tpn $v counters.addressMismatch)" = 0 ] && pass "$v: FRR's address list is Teraplane's" || fail "$v: addressMismatch $(tpn $v counters.addressMismatch)"
done
for v in ${T}a0:10:ipv6 ${T}a1:21:ipv6; do
	m=$(tpn $v counters.addressMismatch); rx=$(tpn $v counters.advertsRx)
	[ "$m" -ge 1 ] && [ "$m" = "$rx" ] && pass "$v: FRR's $m advertisements had another address list (no link-local address), and Teraplane took them" || fail "$v: addressMismatch $m of $rx advertisements received"
done
rc "$S1" show vrrp | grep -qE "^${T}a0 vrrp 10 ipv6: [0-9]+ advertisements with another address list" && pass "show vrrp says so in a line of its own" || { fail "show vrrp has no line about the address list"; rc "$S1" show vrrp | tail -6; }
[ "$(tp ${T}a0:10:ipv4 checksum)" = pseudo-header ] && pass "show vrrp: Teraplane sends the IPv4 version 3 checksum the way it heard it, with the pseudo-header" || fail "checksum form is [$(tp ${T}a0:10:ipv4 checksum)]"
{ vdump "$RUNDIR/a0b.pcap"; vdump "$RUNDIR/a1b.pcap"; } | grep " advert " >"$RUNDIR/tb.txt"
info "Teraplane's advertisements:"; sed -E 's/^[0-9.]+ //' "$RUNDIR/tb.txt" | sort -u | sed 's/^/      /'
n=$(grep -c " v3 vrid=10 prio=200 int=1.00 addrs=$VIP4 csum=pseudo len=60$" "$RUNDIR/tb.txt"); m=$(grep -c " vrid=10 .* addrs=$VIP4 " "$RUNDIR/tb.txt")
[ "$n" -ge 4 ] && [ "$n" = "$m" ] && pass "on the wire: all $n IPv4 version 3 advertisements carry the pseudo-header checksum" || fail "$n of $m IPv4 version 3 advertisements carry the pseudo-header checksum"
n=$(grep -c "advert $UMAC4 > 01:00:5e:00:00:12 vlan=- 198.51.100.2 > 224.0.0.18 ttl=255 tos=0xc0 v2 vrid=20 prio=200 int=1 addrs=$UP4 csum=message auth=0 len=60$" "$RUNDIR/tb.txt")
[ "$n" -ge 4 ] && pass "version 2: $n advertisements, the RFC 3768 form" || fail "$n version 2 advertisements in the expected form"
n=$(grep -c " v3 vrid=10 prio=200 int=1.00 addrs=$VLL6,$VIP6 csum=pseudo len=94$" "$RUNDIR/tb.txt"); m=$(grep -c " v3 vrid=21 prio=200 int=1.00 addrs=$ULL6,$UP6 csum=pseudo len=94$" "$RUNDIR/tb.txt")
[ "$n" -ge 4 ] && [ "$m" -ge 4 ] && pass "IPv6: $n and $m advertisements, the virtual link-local address first, and FRR takes the two-address list" || fail "$n and $m IPv6 advertisements in the expected form"
# what FRR saw of all that
for v in $FRS; do
	rx=$(fr "${v%%:*}" "${v#*:}" stats.adverRx); tr=$(fr "${v%%:*}" "${v#*:}" stats.transitions)
	[ "${rx:-0}" -ge 4 ] && [ "$tr" = 3 ] && pass "FRR $v: $rx advertisements received, three changes of state (Backup, Master, Backup)" || fail "FRR $v: $rx advertisements received, $tr changes of state (want 3)"
done
# the announcements: a host that had the gateway elsewhere is put right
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
# vrrpd holds its devices down while it is Backup
n=$(ip -n $K -br link | grep -cE "^vrrp[46]-[0-9]+@eth[01] +(DOWN|LOWERLAYERDOWN) ")
[ "$n" = 4 ] && pass "FRR, as Backup, holds its four virtual-MAC devices down" || { fail "$n of FRR's four virtual-MAC devices are down"; ip -n $K -br link; }

section "Teraplane stops and says so: FRR is Master after its skew time"
watch 6 c
sleep 1
T0=$(date +%s%N)
kill -TERM $P1; wait $P1 2>/dev/null
wait_for 6 fr_all Master
between "FRR is Master of all four, milliseconds after the SIGTERM (its skew time is 609)" "$(ms_since "$T0")" 300 1800
loss "over Teraplane leaving" 15 60
reach "FRR Master again"

section "Teraplane alone sends the RFC's checksum; FRR joins"
frr_stop
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
wait_for 10 tp_all active && pass "Teraplane, alone, is Active in all four" || fail "Teraplane: $(tp_says)"
[ "$(tp ${T}a0:10:ipv4 checksum)" = rfc ] && pass "show vrrp: its IPv4 version 3 checksum is over the message alone (RFC 9568)" || fail "checksum form is [$(tp ${T}a0:10:ipv4 checksum)]"
reach "Teraplane alone, FRR stopped"
capture $T-h eth0 "$VF" "$RUNDIR/hd.pcap"; CAP=$_CAP_PID
watch 8 d
sleep 1.5
frr_start
sleep 7
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/hd.pcap" | grep " advert .* vrid=10 .* addrs=$VIP4 " >"$RUNDIR/hd.txt"
info "VRID 10, IPv4, as the host saw it:"; sed 's/^/      /' "$RUNDIR/hd.txt"
n=$(grep -c " 192.0.2.2 > .* csum=message " "$RUNDIR/hd.txt")
[ "$n" -ge 3 ] && pass "on the wire: Teraplane's advertisements carry the RFC's checksum ($n of them)" || fail "$n advertisements from Teraplane with the checksum over the message"
# a vrrpd that starts and stays Backup has changed state once
for v in 10:v6 20:v4 21:v6; do
	tr=$(fr "${v%%:*}" "${v#*:}" stats.transitions)
	[ "$tr" = 1 ] && pass "FRR $v took Teraplane's advertisements from the start: never Master" || fail "FRR $v changed state $tr times, want 1"
done
tr=$(fr 10 v4 stats.transitions)
case "$tr" in
3)
	pass "FRR does not take the RFC's IPv4 checksum: hearing nothing it takes, it made itself Master of that virtual router, once"
	n=$(grep -c " 192.0.2.3 > " "$RUNDIR/hd.txt")
	between "advertisements FRR sent as Master before it stood down" "$n" 1 2
	# from FRR's first advertisement to Teraplane's answer in its form
	gap=$(awk '/ 192.0.2.3 > / && !k { k = $1 } k && / 192.0.2.2 > / && /csum=pseudo/ { printf "%d\n", ($1 - k) * 1000; exit }' "$RUNDIR/hd.txt")
	between "Teraplane answered in FRR's checksum form, milliseconds after FRR's first advertisement" "${gap:--1}" 0 150
	n=$(awk '/ 192.0.2.3 > / { k = 1 } k && / 192.0.2.2 > / && !/csum=pseudo/ { n++ } END { print n + 0 }' "$RUNDIR/hd.txt")
	[ "$n" = 0 ] && pass "and in that form from then on" || fail "$n advertisements from Teraplane in the other form after it heard FRR"
	[ "$(tp ${T}a0:10:ipv4 checksum)" = pseudo-header ] && pass "show vrrp says so: pseudo-header" || fail "checksum form is [$(tp ${T}a0:10:ipv4 checksum)]"
	;;
1)
	pass "this FRR takes the RFC's IPv4 checksum: never Master"
	;;
*)
	fail "FRR 10:v4 changed state $tr times, want 3 (Master once) or 1 (never)"
	;;
esac
fr_all Backup && pass "FRR is Backup in all four" || fail "FRR:$(fr_says)"
tp_all active && pass "Teraplane is Active in all four" || fail "Teraplane: $(tp_says)"
[ "$(tp_sum counters.becameActive)" = 4 ] && pass "and never left it: each virtual router became Active once" || fail "became Active $(tp_sum counters.becameActive) times in all, want 4"
loss "while FRR joined" 0 5

section "FRR with the higher priority"
frr_stop
fconf 250
watch 9 e
T0=$(date +%s%N)
frr_start
wait_for 10 fr_all Master
between "FRR preempts: Master of all four, milliseconds after its start" "$(ms_since "$T0")" 2800 6000
wait_for 3 tp_all backup && pass "Teraplane is Backup in all four" || fail "Teraplane: $(tp_says)"
[ "$(tp ${T}a0:10:ipv4 active.address)/$(tp ${T}a0:10:ipv4 active.priority)" = "192.0.2.3/250" ] && pass "it names 192.0.2.3 at priority 250 as the Active Router" || fail "Active Router for VRID 10 IPv4: [$(tp ${T}a0:10:ipv4 active.address)/$(tp ${T}a0:10:ipv4 active.priority)]"
[ "$(tp ${T}a1:20:ipv4 active.address)/$(tp ${T}a1:20:ipv4 active.priority)" = "198.51.100.3/250" ] && pass "and 198.51.100.3 for the version 2 router" || fail "Active Router for VRID 20: [$(tp ${T}a1:20:ipv4 active.address)/$(tp ${T}a1:20:ipv4 active.priority)]"
[ "$(tp ${T}a0:10:ipv6 active.address)" = "$FLL0" ] && pass "and the link-local address FRR sends from, $FLL0, for IPv6" || fail "Active Router for VRID 10 IPv6: [$(tp ${T}a0:10:ipv6 active.address)], FRR's is [$FLL0]"
capture $T-sw a0 "-Q in $VF" "$RUNDIR/a0e.pcap"; CAP=$_CAP_PID
sleep 3
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
n=$(vdump "$RUNDIR/a0e.pcap" | grep -cE " (advert|na) | gratuitous$")
[ "$n" = 0 ] && pass "as Backup, Teraplane sends nothing for the virtual router in three seconds" || { fail "$n frames left Teraplane for the virtual router while it was Backup"; vdump "$RUNDIR/a0e.pcap" | head -5; }
loss "over FRR preempting" 0 10
reach "FRR Master, Teraplane Backup"

section "FRR's links fail: Teraplane is Active when its Active Down Interval runs out"
watch 14 f
sleep 1
T0=$(date +%s%N)
ip -n $T-sw link set f0 down; ip -n $T-sw link set f1 down
wait_for 8 tp_all active
between "Teraplane is Active in all four, milliseconds after the links went down" "$(ms_since "$T0")" 2000 4200
reach "FRR cut off"
T0=$(date +%s%N)
ip -n $T-sw link set f0 up; ip -n $T-sw link set f1 up
wait_for 10 tp_all backup
between "the links return and Teraplane is Backup again, milliseconds after" "$(ms_since "$T0")" 0 8000
wait_for 3 fr_all Master && pass "FRR is Master again" || fail "FRR:$(fr_says)"
loss "over the failure and the return" 100 230
reach "FRR Master again"

section "FRR stops and says so: Teraplane is Active after its skew time"
Z0=$(tp_sum counters.priorityZeroRx)
watch 6 g
sleep 1
T0=$(date +%s%N)
kill -TERM "$FPID"
wait_for 6 tp_all active
between "Teraplane is Active in all four, milliseconds after the SIGTERM (its skew time is 219)" "$(ms_since "$T0")" 50 1500
z=$(($(tp_sum counters.priorityZeroRx) - Z0))
[ "$z" = 4 ] && pass "it heard FRR say so: one advertisement at priority 0 for each virtual router" || fail "priority 0 advertisements heard: $z, want 4"
loss "over FRR leaving" 0 60
reach "Teraplane Active, FRR gone"
frr_stop; rm -rf "${FD:?}"
finish
