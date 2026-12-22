#!/usr/bin/env bash
# Helpers for the DHCP client labs (534 to 537). Source after common.sh.
#
# The server in these labs is dnsmasq, in the peer's namespace, with no DNS
# (--port=0) and every file of its own in the lab's run directory. It stays in
# the foreground as a job of the lab, and goes with the namespace at cleanup.
# The lease is two minutes, dnsmasq's shortest, so T1 is one minute in. Before
# it offers an address dnsmasq pings it for up to 3 s: a lease takes that long.

DHCP_LOW=192.0.2.50 DHCP_HIGH=192.0.2.60 DHCP_GW=192.0.2.1
SRV=198.51.100.10   # behind the peer, reached only by the default route
LANH=10.0.1.10      # a host on the router's LAN

# dnsmasq_start <ns> <dev> : dnsmasq serving 192.0.2.50 to .60 on <dev>, with
# 192.0.2.1 as the router. Its log is $DNSMASQ_LOG. DNSMASQ_EXTRA, when a lab
# sets it, is more dnsmasq options (a reservation, say).
DNSMASQ_LOG=""
dnsmasq_start() {
	DNSMASQ_LOG="$RUNDIR/dnsmasq.log"
	: >"$DNSMASQ_LOG"
	ip netns exec "$1" /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --user=root \
		--interface="$2" --bind-interfaces --dhcp-authoritative \
		--dhcp-range=$DHCP_LOW,$DHCP_HIGH,255.255.255.0,2m --dhcp-option=option:router,$DHCP_GW \
		${DNSMASQ_EXTRA:-} --dhcp-leasefile="$RUNDIR/dnsmasq.leases" --pid-file="$RUNDIR/dnsmasq.pid" \
		--log-dhcp --log-facility="$DNSMASQ_LOG" >"$RUNDIR/dnsmasq.out" 2>&1 &
	_PIDS+=("$!")
	wait_for 5 grep -q "DHCP, IP range" "$DNSMASQ_LOG" || { fail "dnsmasq did not start: $(tail -3 "$RUNDIR/dnsmasq.out" "$DNSMASQ_LOG")"; return 1; }
}

# dhcp_field <socket> <interface> <field> : one value of `teractl -json show
# dhcp` (state, address, router, server, leaseSeconds, expiresIn); empty when
# there is no such client.
dhcp_field() {
	rc "$1" -json show dhcp 2>/dev/null | python3 -c '
import json, sys
for l in json.load(sys.stdin).get("leases") or []:
    if l["interface"] == sys.argv[1]:
        print(l.get(sys.argv[2], ""))' "$2" "$3"
}
dhcp_is() { [ "$(dhcp_field "$1" "$2" state)" = "$3" ]; }

# acks : how many DHCPACKs dnsmasq has logged; more_acks <n> : more than n
acks() { grep -c "DHCPACK(" "$DNSMASQ_LOG"; }
more_acks() { [ "$(acks)" -gt "$1" ]; }
# no_default <socket> : the RIB answers, still has the leased network, and
# has no default route
no_default() {
	local o
	o=$(rc "$1" show rib) && grep -q "^192\.0\.2\.0/24 " <<<"$o" && ! grep -q "^0\.0\.0\.0/0 " <<<"$o"
}
# set_commit <socket> set|delete <path...> : one change, committed
set_commit() { rc "$1" "${@:2}" && rc "$1" commit; }

# peer_up <ns> <dev> : the peer's side: 192.0.2.1/24 on <dev>, the server's
# address on a dummy behind it, and forwarding on.
peer_up() {
	ip -n "$1" addr add $DHCP_GW/24 dev "$2"
	ip -n "$1" link add srv type dummy
	ip -n "$1" link set srv up
	ip -n "$1" addr add $SRV/32 dev srv
	ip netns exec "$1" sysctl -qw net.ipv4.ip_forward=1
}

# lan_up <ns> <rootif> : the LAN host, 10.0.1.10/24 behind <rootif>, which
# Teraplane has as 10.0.1.1/24.
lan_up() {
	nsadd "$1"
	vlink "$2" "$1" eth0
	ip -n "$1" addr add $LANH/24 dev eth0
	ip -n "$1" route add default via 10.0.1.1
}

# The checks of a DHCP client lab, in four parts a lab calls in order; they keep the lease in DHCP_ADDR (with the mask),
# DHCP_A (without it) and DHCP_T0 (when it was seen bound).
#   dhcp_lease   <socket> <client> : bound, address, router, server, 120 s, the RIB
#   dhcp_renewal <socket> <client> : the request at T1 and the lease that runs from it
#   dhcp_noroute <socket> <client> <path...> : no-default-route by commit keeps the address
#   dhcp_release <socket> <peer ns> <path...> : delete the client by commit; the release
dhcp_lease() {
	local s="$1" c="$2"
	section "the lease"
	expect_eventually "$c is bound" 30 dhcp_is "$s" "$c" bound
	DHCP_ADDR=$(dhcp_field "$s" "$c" address); DHCP_A=${DHCP_ADDR%/*}
	case "$DHCP_ADDR" in
	192.0.2.5[0-9]/24 | 192.0.2.60/24) pass "its address, $DHCP_ADDR, is in the server's range with the server's mask" ;;
	*) fail "its address is [$DHCP_ADDR], want 192.0.2.50 to .60/24" ;;
	esac
	[ "$(dhcp_field "$s" "$c" router)" = $DHCP_GW ] && pass "its router is $DHCP_GW" || fail "its router is [$(dhcp_field "$s" "$c" router)]"
	[ "$(dhcp_field "$s" "$c" server)" = $DHCP_GW ] && pass "its server is $DHCP_GW" || fail "its server is [$(dhcp_field "$s" "$c" server)]"
	[ "$(dhcp_field "$s" "$c" leaseSeconds)" = 120 ] && pass "the lease is 120 s" || fail "the lease is [$(dhcp_field "$s" "$c" leaseSeconds)] s"
	expect_show "show dhcp says so in words" "$s" "^${c//./\\.} +bound +$DHCP_ADDR +$DHCP_GW +$DHCP_GW +1m[0-9]+s" -- show dhcp
	grep -q "DHCPACK(.*) $DHCP_A " "$DNSMASQ_LOG" && pass "dnsmasq logged the DHCPACK for $DHCP_A" || fail "no DHCPACK for $DHCP_A in the dnsmasq log"
	DHCP_T0=$(date +%s)
	expect_show "show rib has 0.0.0.0/0 from dhcp, via $DHCP_GW" "$s" "^0\.0\.0\.0/0 +dhcp +254 .*$DHCP_GW +${c//./\\.}" -- show rib
	expect_show "show routes has it too" "$s" "^0\.0\.0\.0/0 +$DHCP_GW +dhcp +${c//./\\.}" -- show routes
	expect_show "and the leased network is connected on $c" "$s" "^192\.0\.2\.0/24 +connected .* ${c//./\\.}" -- show rib
}

dhcp_renewal() {
	local s="$1" c="$2" n secs
	section "the renewal at T1 (60 s into a 2 minute lease)"
	n=$(acks)
	# DHCP_CAPDEV, when a lab sets it, is the peer's device the server
	# listens on: the renewal is captured there.
	[ -n "${DHCP_CAPDEV:-}" ] && capture "$p" "$DHCP_CAPDEV" "udp dst port 67" "$RUNDIR/renew.pcap"
	wait_for 80 more_acks "$n"
	secs=$(($(date +%s) - DHCP_T0))
	[ "$(acks)" -gt "$n" ] && pass "dnsmasq acked a second request, $secs s after the first" || fail "no second DHCPACK in 80 s"
	[ "$secs" -ge 50 ] && [ "$secs" -le 70 ] && pass "at T1: $secs s (want 50 to 70)" || fail "the renewal came $secs s after the lease, want 50 to 70"
	grep "DHCPREQUEST(" "$DNSMASQ_LOG" | tail -1 | grep -q " $DHCP_A " && pass "the request renewed $DHCP_A" || fail "the last request was: $(grep "DHCPREQUEST(" "$DNSMASQ_LOG" | tail -1)"
	if [ -n "${DHCP_CAPDEV:-}" ]; then
		sleep 0.5; stop_capture
		local pmac ren
		pmac=$(ip -n "$p" -br link show "$DHCP_CAPDEV" | awk '{print $3}')
		ren=$(tcpdump -e -n -r "$RUNDIR/renew.pcap" "src host $DHCP_A and dst host $DHCP_GW" 2>/dev/null)
		info "the renewal on $DHCP_CAPDEV: $(head -1 <<<"$ren" | sed 's/, ethertype.*: \([0-9.]* > [0-9.]*\).*/ \1/')"
		[ -n "$ren" ] && ! grep -qi "ff:ff:ff:ff:ff:ff" <<<"$ren" && grep -qi "> $pmac" <<<"$ren" \
			&& pass "it went to the server's MAC, $pmac, as a unicast frame" \
			|| fail "the renewal from $DHCP_A to $DHCP_GW was not a unicast frame to $pmac: $(head -2 <<<"$ren")"
	fi
	sleep 0.5
	dhcp_is "$s" "$c" bound && [ "$(dhcp_field "$s" "$c" address)" = "$DHCP_ADDR" ] && pass "$c is still bound to $DHCP_ADDR" || fail "after the renewal: [$(dhcp_field "$s" "$c" state)] [$(dhcp_field "$s" "$c" address)]"
	[ "$(dhcp_field "$s" "$c" expiresIn)" -ge 110 ] && pass "the lease runs from the renewal: expires in $(dhcp_field "$s" "$c" expiresIn) s" || fail "the lease expires in [$(dhcp_field "$s" "$c" expiresIn)] s after the renewal"
}

dhcp_noroute() {
	local s="$1" c="$2"; shift 2
	section "no-default-route, by commit"
	expect_ok "set $* no-default-route; commit" set_commit "$s" set "$@" no-default-route
	expect_eventually "the default route is gone, the leased network stays" 10 no_default "$s"
	dhcp_is "$s" "$c" bound && [ "$(dhcp_field "$s" "$c" address)" = "$DHCP_ADDR" ] && pass "$c still holds $DHCP_ADDR" || fail "after the commit: [$(dhcp_field "$s" "$c" state)] [$(dhcp_field "$s" "$c" address)]"
}

dhcp_release() {
	local s="$1" p="$2"; shift 2
	section "dhcp deleted, by commit: the address is released"
	local n
	n=$(grep -c "DHCPRELEASE(" "$DNSMASQ_LOG")
	expect_ok "delete $*; commit" set_commit "$s" delete "$@"
	expect_eventually "dnsmasq logged a DHCPRELEASE of $DHCP_A" 10 grep -q "DHCPRELEASE(.*) $DHCP_A " "$DNSMASQ_LOG"
	sleep 2 # a second one would be a duplicate: the server logs an unknown lease
	[ "$(grep -c "DHCPRELEASE(" "$DNSMASQ_LOG")" = $((n + 1)) ] && pass "only one DHCPRELEASE" \
		|| fail "$(($(grep -c "DHCPRELEASE(" "$DNSMASQ_LOG") - n)) DHCPRELEASEs: $(grep "DHCPRELEASE(" "$DNSMASQ_LOG" | tail -3)"
	expect_show "show dhcp has no client" "$s" "no dhcp clients configured" -- show dhcp
	expect_noshow "show rib has nothing on 192.0.2.0/24" "$s" "^192\.0\.2\." -- show rib
	expect_noping "the leased address no longer answers" "$p" "$DHCP_A"
	expect_noshow "show config has no dhcp" "$s" "dhcp" -- show config
}

# dhcp_lab <socket> <client> <peer ns> <set path to the client...> : what the
# port labs (534 to 536) hold the client to, with a LAN host ($T-h) that
# reaches the server by the leased default route.
dhcp_lab() {
	local s="$1" c="$2" p="$3"; shift 3
	dhcp_lease "$s" "$c"
	section "traffic through the leased address and the default route"
	ip -n "$p" route replace 10.0.1.0/24 via "$DHCP_A"
	expect_ping "the peer reaches the leased address" "$p" "$DHCP_A"
	expect_ping "the LAN host reaches $SRV, behind the peer, by the default route" $T-h $SRV
	dhcp_renewal "$s" "$c"
	expect_ping "the LAN host still reaches $SRV" $T-h $SRV
	dhcp_noroute "$s" "$c" "$@"
	expect_noping "the LAN host no longer reaches $SRV" $T-h $SRV
	expect_ping "the peer still reaches the leased address" "$p" "$DHCP_A"
	dhcp_release "$s" "$p" "$@"
}
