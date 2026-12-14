#!/usr/bin/env bash
# 520 - VRRP on an IRB whose bridge ports are VLAN-tagged, beside keepalived.
#
#      ha (VLAN 30, .11)        h (VLAN 30, .10)
#       |                        |
#   [a2.30  bridge  a0.30]---- switch (trunk) ---- keepalived eth0.30 .3
#        irb.30 .2                                   |
#        VRID 10: 192.0.2.1, 2001:db8:1::1           |
#       a1 |                                         | eth1
#      ------------- uplink LAN (VRID 20 IPv4, 21 IPv6) -------------
#                              |
#                     server 198.51.100.10
#
# Teraplane bridges VLAN 30 of two ports and routes for it on irb.30.
# keepalived 2.2.8 is the other router of the group, on a VLAN device.
#
# What it holds Teraplane to:
#   - beside a keepalived that is Master, Teraplane hears its tagged
#     advertisements through the bridge and, at the higher priority, takes
#     over; what it sends leaves every bridge port once, tagged 30;
#   - keepalived accepts that and stays Backup;
#   - at a lower priority (a live commit) Teraplane is Backup: keepalived is
#     Master, the virtual MAC is learned on the trunk port, and the host on
#     Teraplane's other bridge port reaches its gateway through the bridge;
#   - keepalived stops and Teraplane is Active again, the virtual MAC on its
#     IRB.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
command -v keepalived >/dev/null 2>&1 || { echo "SKIP: keepalived is not installed"; exit $E2E_SKIP; }
T=e520
S1="$RUNDIR/$T-1.sock"
K=$T-k
VIP4=192.0.2.1 VIP6=2001:db8:1::1 VLL6=fe80::200:5eff:fe00:20a
UP4=198.51.100.1 UP6=2001:db8:2::1 ULL6=fe80::200:5eff:fe00:215
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
SRV4=198.51.100.10 SRV6=2001:db8:2::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"
VFT="($VF) or (vlan and ($VF))"   # the same with or without a tag: an untagged copy must be seen to be counted

section "Topology"
info "$(keepalived --version 2>&1 | head -1)"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrhost $T-s $T-sw s0 lan1 $SRV4/24 $UP4 $SRV6/64 $UP6
# vhost <ns> <host part> : addresses and routes on eth0.30
vhost() {
	ip netns exec "$1" ethtool -K eth0 tx off rx off rxvlan off txvlan off >/dev/null 2>&1
	ip -n "$1" link set eth0 up
	ip -n "$1" link add link eth0 name eth0.30 type vlan id 30
	ip -n "$1" link set eth0.30 up
	ip -n "$1" addr add 192.0.2.$2/24 dev eth0.30
	ip -n "$1" route add default via $VIP4
	ip -n "$1" -6 addr add 2001:db8:1::$2/64 dev eth0.30 nodad
	ip -n "$1" -6 route add default via $VIP6
}
nsadd $T-h
ip -n $T-sw link add h0 type veth peer name eth0 netns $T-h
ip -n $T-sw link set h0 master lan0; ip -n $T-sw link set h0 up
innns $T-sw ethtool -K h0 tx off rx off rxvlan off txvlan off >/dev/null 2>&1
vhost $T-h 10
nsadd $T-ha
vlink ${T}a2 $T-ha eth0
sysctl -qw "net.ipv6.conf.${T}a2.disable_ipv6=1"; ip link set ${T}a2 arp off
vhost $T-ha 11
# keepalived's router
nsadd $K
innns $K sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
	net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
	net.ipv6.conf.default.dad_transmits=0 net.ipv6.conf.all.dad_transmits=0
kport() { # <switch port> <bridge> <interface>
	ip -n $T-sw link add "$1" type veth peer name "$3" netns $K
	ip -n $T-sw link set "$1" master "$2"
	ip -n $T-sw link set "$1" up
	innns $K ethtool -K "$3" tx off rx off rxvlan off txvlan off >/dev/null 2>&1
	innns $T-sw ethtool -K "$1" tx off rx off rxvlan off txvlan off >/dev/null 2>&1
	ip -n $K link set "$3" up
}
kport k0 lan0 eth0
ip -n $K link add link eth0 name eth0.30 type vlan id 30
ip -n $K link set eth0.30 up
ip -n $K addr add 192.0.2.3/24 dev eth0.30
ip -n $K -6 addr add 2001:db8:1::3/64 dev eth0.30 nodad
kport k1 lan1 eth1
ip -n $K addr add 198.51.100.3/24 dev eth1
ip -n $K -6 addr add 2001:db8:2::3/64 dev eth1 nodad
KLL0=$(ip -n $K -6 -o addr show dev eth0.30 scope link | awk '{sub("/.*", "", $4); print $4}')

conf() { # <file> <priority>
	cat >"$1" <<CONF
system {
    hostname r1;
}
interfaces {
    ${T}a0 { driver afpacket; vlan 30 { bridge-domain bd30; } }
    ${T}a2 { driver afpacket; vlan 30 { bridge-domain bd30; } }
    ${T}a1 {
        driver afpacket;
        address 198.51.100.2/24;
        address 2001:db8:2::2/64;
        vrrp 20 { address $UP4; priority $2; }
        vrrp 21 { address $UP6; priority $2; }
    }
    irb {
        unit 30 {
            address 192.0.2.2/24;
            address 2001:db8:1::2/64;
            vrrp 10 { address $VIP4; address $VIP6; priority $2; }
        }
    }
}
bridge-domains {
    bd30 { l3-interface irb.30; mac 02:00:00:05:20:02; }
}
routing {
    table main {
    }
}
CONF
}
conf "$RUNDIR/r1.conf" 200
conf "$RUNDIR/r1-low.conf" 50
{
	kinst() { # <name> <interface> <vrid> <extra> <address>...
		local name="$1" ifn="$2" vrid="$3" extra="$4" a; shift 4
		printf 'vrrp_instance %s {\n    state BACKUP\n    interface %s\n    virtual_router_id %s\n    priority 100\n    advert_int 1\n    version 3\n    use_vmac\n' "$name" "$ifn" "$vrid"
		[ -n "$extra" ] && printf '    %s\n' "$extra"
		printf '    virtual_ipaddress {\n'
		for a in "$@"; do printf '        %s\n' "$a"; done
		printf '    }\n}\n'
	}
	printf 'global_defs {\n    router_id %s\n}\n' "$K"
	kinst L4 eth0.30 10 "" $VIP4
	kinst L6 eth0.30 10 native_ipv6 $VLL6 $VIP6
	kinst U4 eth1 20 "" $UP4
	kinst U6 eth1 21 native_ipv6 $ULL6 $UP6
} >"$RUNDIR/ka.conf"
KN=0 KPID="" KLOG=""
ka_start() {
	KN=$((KN + 1)); KLOG="$RUNDIR/ka.$KN.log"
	ip netns exec $K keepalived -n -l -D -f "$RUNDIR/ka.conf" -p "$RUNDIR/ka.pid" -r "$RUNDIR/ka-vrrp.pid" --vrrp >"$KLOG" 2>&1 &
	KPID=$!; _PIDS+=("$KPID")
}
ka_stop() {
	[ -n "$KPID" ] || return 0
	kill -TERM "$KPID" 2>/dev/null; wait "$KPID" 2>/dev/null; KPID=""
}
ka_state() { grep -aE "\($1\) Entering [A-Z]+ STATE" "$KLOG" | tail -1 | sed -E 's/.*Entering ([A-Z]+) STATE.*/\1/'; }
ka_all() { local i; for i in L4 L6 U4 U6; do [ "$(ka_state $i)" = "$1" ] || return 1; done; }
ka_says() { echo "L4 $(ka_state L4), L6 $(ka_state L6), U4 $(ka_state U4), U6 $(ka_state U6)"; }
VRS="irb.30:10:ipv4 irb.30:10:ipv6 ${T}a1:20:ipv4 ${T}a1:21:ipv6"
tp() { local v="$1"; shift; local i=${v%%:*} r=${v#*:}; vr_field "$S1" "$i" "${r%%:*}" "${r#*:}" "$@"; }
tp_all() { local v; for v in $VRS; do [ "$(tp "$v" state)" = "$1" ] || return 1; done; }
tp_says() { rc "$S1" show vrrp 2>&1 | head -6; }
tp_discards() { rc "$S1" -json show vrrp 2>/dev/null | python3 -c 'import json, sys; d = json.load(sys.stdin); print(sum(x["packets"] for x in d.get("discards") or []) + d.get("rxDropped", 0))'; }
macport() { rc "$S1" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v m="$1" '$1 == m { print $2; exit }'; }
mac_both() { [ "$(macport $VMAC4)/$(macport $VMAC6)" = "$1/$1" ]; }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
reach() { # <what>
	local h
	for h in h ha; do
		expect_ping "$1: $h -> server through $VIP4" $T-$h $SRV4
		expect_ping6 "$1: $h -> server through $VIP6" $T-$h $SRV6
		expect_ping "$1: $h -> $VIP4 itself" $T-$h $VIP4
		[ "$(innns $T-$h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "$1: $h has its gateway at $VMAC4" || fail "$1: $h has $VIP4 at [$(innns $T-$h ip -4 neigh show $VIP4)]"
	done
}

section "keepalived alone is Master; a host behind the switch uses it"
ka_start
expect_eventually "keepalived is Master of all four" 10 ka_all MASTER
expect_ping "h -> server through keepalived" $T-h $SRV4

section "Teraplane starts at priority 200: it hears keepalived through the bridge, and takes over"
capture $T-ha eth0 "$VFT" "$RUNDIR/ha.pcap"; CA=$_CAP_PID
capture $T-h eth0 "$VFT" "$RUNDIR/h.pcap"; CH=$_CAP_PID
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
tp_all backup && pass "Teraplane starts as Backup in all four" || fail "at start: $(tp_says)"
heard() { [ "$(tp irb.30:10:ipv4 counters.advertsRx)" -ge 1 ] && [ "$(tp irb.30:10:ipv6 counters.advertsRx)" -ge 1 ]; }
expect_eventually "on irb.30 it counts keepalived's advertisements, heard through the bridge, in both families" 3 heard
expect_eventually "Teraplane is Active in all four" 10 tp_all active
expect_eventually "keepalived is Backup in all four" 5 ka_all BACKUP
sleep 5
kill $CA $CH 2>/dev/null; wait $CA $CH 2>/dev/null
tp_all active && ka_all BACKUP && pass "five seconds on: the same, keepalived takes Teraplane's advertisements" || fail "Teraplane: $(tp_says); keepalived: $(ka_says)"
[ "$(tp_discards)" = 0 ] && pass "Teraplane discarded nothing it heard" || { fail "Teraplane discarded $(tp_discards)"; rc "$S1" show vrrp 2>&1 | tail -8; }
[ "$(tp irb.30:10:ipv4 counters.becameActive)" = 1 ] && pass "it became Active once" || fail "it became Active $(tp irb.30:10:ipv4 counters.becameActive) times"
for who in "ha:Teraplane's other bridge port" "h:the switch"; do
	f="$RUNDIR/${who%%:*}.pcap"; vdump "$f" | grep " advert .* 192.0.2.2 > " >"$f.txt"
	info "$(tail -1 "$f.txt")"
	n=$(grep -cE " advert $VMAC4 > 01:00:5e:00:00:12 vlan=30 192.0.2.2 > 224.0.0.18 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VIP4 " "$f.txt"); nall=$(wc -l <"$f.txt")
	between "host on ${who#*:}: Teraplane's IPv4 advertisements in about 5 s, tagged 30" "$n" 5 8
	[ "$nall" = "$n" ] && pass "  and none in another form or without the tag" || { fail "  $((nall - n)) in another form"; grep -v "vlan=30" "$f.txt" | head -3; }
	gaps=$(awk 'NR > 1 { g = $1 - last; if (g < 0.9 || g > 1.1) bad++ } { last = $1 } END { print bad + 0 }' "$f.txt")
	[ "$gaps" -le 1 ] && pass "  one a second" || fail "  $gaps gaps outside 0.9 to 1.1 s"
	dup=$(awk 'NR > 1 && $1 - last < 0.5 { n++ } { last = $1 } END { print n + 0 }' "$f.txt")
	[ "$dup" = 0 ] && pass "  each once: no two within half a second" || fail "  $dup IPv4 advertisements arrived twice"
	vdump "$f" | grep " advert .* prio=200 .*addrs=$VLL6,$VIP6 " >"$f.6.txt"
	n=$(grep -cE " advert $VMAC6 > 33:33:00:00:00:12 vlan=30 .* > ff02::12 .* prio=200 .*addrs=$VLL6,$VIP6 " "$f.6.txt"); nall=$(wc -l <"$f.6.txt")
	between "  and its IPv6 advertisements, tagged 30" "$n" 5 8
	[ "$nall" = "$n" ] && pass "  none of them in another form or without the tag" || { fail "  $((nall - n)) IPv6 advertisements in another form"; grep -v "vlan=30" "$f.6.txt" | head -3; }
	dup=$(awk 'NR > 1 && $1 - last < 0.5 { n++ } { last = $1 } END { print n + 0 }' "$f.6.txt")
	[ "$dup" = 0 ] && pass "  each once" || fail "  $dup IPv6 advertisements arrived twice"
	# a count and a minimum spacing pass with one of them lost in the middle
	for fam in "IPv4:$f.txt" "IPv6:$f.6.txt"; do
		late=$(awk 'NR > 1 && $1 - last > 1.5 { n++ } { last = $1 } END { print n + 0 }' "${fam#*:}")
		[ "$late" = 0 ] && pass "  none missing: no ${fam%%:*} gap over 1.5 s" || fail "  $late ${fam%%:*} gaps over 1.5 s: an advertisement did not arrive"
	done
done
mac_both irb.30 && pass "both virtual MACs are on irb.30 in the MAC table" || fail "the virtual MACs are on [$(macport $VMAC4)/$(macport $VMAC6)]"
reach "Teraplane Active"

section "a live commit to priority 50: Teraplane is Backup, the bridge switches to keepalived"
expect_ok "Teraplane loads the configuration with priority 50" rc "$S1" config load "$RUNDIR/r1-low.conf"
expect_ok "commit" rc "$S1" commit
expect_eventually "keepalived is Master of all four" 10 ka_all MASTER
expect_eventually "Teraplane is Backup in all four" 5 tp_all backup
expect_eventually "the virtual MACs are learned on the trunk port, ${T}a0.30" 5 mac_both ${T}a0.30
rc "$S1" show bridge-domains 2>/dev/null | sed 's/^/      /'
capture $T-sw a1 "-Q in icmp or icmp6" "$RUNDIR/a1in.pcap"; CA=$_CAP_PID
D0=$(vr_drops "$S1")
reach "keepalived Master"
innns $T-s ping -c1 -W1 198.51.100.2 >/dev/null 2>&1   # Teraplane's own answer on its uplink: the capture is not an empty one
sleep 0.3; kill $CA 2>/dev/null; wait $CA 2>/dev/null
n=$(tcpdump -n -r "$RUNDIR/a1in.pcap" "net 192.0.2.0/24 or net 2001:db8:1::/64" 2>/dev/null | wc -l)
c=$(tcpdump -n -r "$RUNDIR/a1in.pcap" "src host 198.51.100.2" 2>/dev/null | wc -l)
[ "$c" -ge 1 ] && pass "the capture of Teraplane's uplink holds its own answer to the server ($c)" || fail "the capture of Teraplane's uplink is empty: the next check says nothing"
rc "$S1" show counters >/dev/null 2>&1 || fail "show counters failed: the drop check says nothing"
[ "$n" = 0 ] && pass "Teraplane routed none of the LAN's packets while Backup: ha went through its bridge to keepalived" || fail "Teraplane routed $n packets of the LAN while Backup"
[ "$(($(vr_drops "$S1") - D0))" = 0 ] && pass "and dropped none addressed to the virtual MAC" || fail "it dropped $(($(vr_drops "$S1") - D0)) frames addressed to the virtual MAC"

section "keepalived stops: Teraplane is Active again"
pingloss $T-ha $SRV4 5 "$RUNDIR/ping.stop"
sleep 1
ka_stop
expect_eventually "Teraplane is Active in all four" 6 tp_all active
lost_pings "$RUNDIR/ping.stop"
# keepalived goes on forwarding while it shuts down, which takes it about as
# long as Teraplane's skew time: little or nothing is lost
between "ha: pings lost of one every 20 ms" "$LOST" 0 60
mac_both irb.30 && pass "both virtual MACs are on irb.30 again" || fail "the virtual MACs are on [$(macport $VMAC4)/$(macport $VMAC6)]"
reach "Teraplane Active again"

if rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
