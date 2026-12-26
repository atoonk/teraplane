#!/usr/bin/env bash
# 582 - A DHCP lease is kept across a restart of the daemon.
#
#   LAN host 10.0.1.10 -- e582l 10.0.1.1/24 [Teraplane, in e582-r] e582w (dhcp) -- eth0 192.0.2.1/24 [peer]
#                                                                                  dnsmasq, 192.0.2.50 to .60, 2 min
#                                                                                  server 198.51.100.10 (a dummy)
#
# Teraplane runs in a namespace of its own, with -state-dir, and is stopped and
# started again around the server. Every start is captured at the peer: what the
# client sends is read off the wire (DHCP-Message, Requested-IP, Server-ID), not
# from what the server logs.
#
# What it holds Teraplane to:
#   - a lease is on disk in <state-dir>/dhcp-leases.json, mode 0600;
#   - stopped with SIGTERM, or killed, and started again: no DHCPRELEASE, no
#     DHCPDISCOVER, one DHCPREQUEST with the address in option 50 and no server
#     identifier (INIT-REBOOT, RFC 2131 3.2), the same address, bound at once,
#     and the LAN host reaches the server behind the peer through it;
#   - a server that refuses it (DHCPNAK, the network moved while the daemon was
#     down): DISCOVER at once, without option 50, and the old address is never
#     used;
#   - a server that does not answer: `show dhcp` says rebooting, then selecting
#     after a few seconds; another restart meanwhile keeps the lease on disk,
#     and the server coming back gives the same address;
#   - with `reuse-lease-if-silent` (off by default) and no server: `show dhcp`
#     says rebooting, then unconfirmed within 20 s; the lease of before is in
#     use (the peer pings it, the LAN host reaches the server behind the peer),
#     with REQUESTs for it and no DISCOVER; the server back about 20 s after the
#     switch, the client is bound in under a minute (it goes on asking, with a
#     wait of at most 64 s: no waiting for T1), the same address, no DISCOVER,
#     no RELEASE; taking the option away from a client that is unconfirmed
#     withdraws the address at once and the client discovers, with no RELEASE;
#   - a lease that ran out while the daemon was down is not asked for again; one
#     the clock puts in the future is;
#   - a file that is damaged, or of a newer version, is a warning and a DISCOVER;
#   - `delete dhcp` by commit: a DHCPRELEASE and no lease on disk, and the
#     next start sends nothing; `dhcp` removed from the file while the daemon is
#     down: nothing is sent, and the entry is not used when it comes back;
#   - a state directory that cannot be written (disk full): one warning, the
#     commit goes through, and the stop gives the lease back as before;
#   - with linux-cp: the twin of the new daemon has the same address and one
#     default route, proto dhcp metric 254; a route of protocol dhcp that
#     belongs to another device stays.
#
# Known limits:
#   - a daemon stopped for good leaves its lease to run out at the server: a
#     stop is not told from a restart; `delete dhcp` or `deactivate` gives it back;
#   - a lease that came from a configuration the daemon no longer has runs out.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-880}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e582
R=$T-r P=$T-p H=$T-h
W=${T}w TW=lcp-${T}w
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"
FILE="$STATE/dhcp-leases.json"
CONF="$RUNDIR/teraplane.conf"
DLOG="$RUNDIR/daemon.log"
: >"$DLOG"

section "Topology"
nsadd $R; nsadd $P; nsadd $H
rlink() {
	ip link add "$1" type veth peer name "$3" netns "$2"
	ip link set "$1" netns $R
	ip -n $R link set "$1" up
	ip -n $2 link set "$3" up
	ip netns exec $R ethtool -K "$1" tx off rx off >/dev/null 2>&1
	ip netns exec "$2" ethtool -K "$3" tx off rx off >/dev/null 2>&1
	ip netns exec $R sysctl -qw "net.ipv4.conf.$1.forwarding=0" "net.ipv4.conf.$1.rp_filter=0" "net.ipv6.conf.$1.disable_ipv6=1"
	ip -n $R link set "$1" arp off
}
rlink ${T}l $H eth0
ip -n $H addr add 10.0.1.10/24 dev eth0
ip -n $H route add default via 10.0.1.1
rlink $W $P eth0
peer_up $P eth0
dnsmasq_start $P eth0 || { finish; exit 1; }
cat >"$CONF" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    $W { driver afpacket; dhcp; }
}
routing {
    table main {
    }
}
CONF

k() { ip netns exec $R "$@"; }
# up [state-dir] : the daemon, as a restart starts it. down [signal] : it ends.
up() {
	rm -f "$SOCK"
	TERAPLANE_AFPACKET_KERNEL_DROP=1 ip netns exec $R "$TERAPLANE" -config "$CONF" -socket "$SOCK" -state-dir "${1:-$STATE}" -log-level info >>"$DLOG" 2>&1 &
	LASTPID=$!; _PIDS+=("$LASTPID")
	T_UP=$(date +%s%N)
	wait_for 10 test -S "$SOCK" || { fail "teraplane did not start"; tail -5 "$DLOG" | sed 's/^/    /'; return 1; }
}
down() {
	kill -"${1:-TERM}" "$LASTPID" 2>/dev/null
	wait_for 10 bash -c "! kill -0 $LASTPID 2>/dev/null" || fail "teraplane did not exit after SIG${1:-TERM}"
}
# mark / since : what the daemon logged from a point on
mark() { MARK=$(wc -l <"$DLOG"); }
since() { tail -n +"$((MARK + 1))" "$DLOG"; }

bound() { dhcp_is "$SOCK" $W bound; }
addr() { dhcp_field "$SOCK" $W address; }
cnt() { grep -c "$1(" "$DNSMASQ_LOG"; }
counts() { N_REL=$(cnt DHCPRELEASE); N_DIS=$(cnt DHCPDISCOVER); N_NAK=$(cnt DHCPNAK); }

# cap_start <name> : capture at the peer; msgs : what the client sent, one line
# a message: "<type> <requested ip or -> <server id or ->".
cap_start() { CAP="$RUNDIR/cap.$1.pcap"; capture $P eth0 "udp port 67 or udp port 68" "$CAP"; }
# cap_stop ends the capture, in the shell that started it: the file is whole
# only when tcpdump has exited, and a subshell cannot wait for it.
cap_stop() { sleep 0.5; stop_capture; }
msgs() {
	tcpdump -nn -vv -r "$CAP" 2>/dev/null | python3 -c '
import re, sys
pk = []
for l in sys.stdin:
    if re.match(r"^\d\d:\d\d:\d\d", l): pk.append([l])
    elif pk: pk[-1].append(l)
for p in pk:
    t = "".join(p)
    if "BOOTP/DHCP, Request" not in t: continue
    m = re.search(r"DHCP-Message.*: (\w+)", t)
    r = re.search(r"Requested-IP.*: ([0-9.]+)", t)
    s = re.search(r"Server-ID.*: ([0-9.]+)", t)
    print(m.group(1) if m else "?", r.group(1) if r else "-", s.group(1) if s else "-")'
}

# lf <python expression over d, the parsed file> : read the lease file
lf() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$FILE" "$1"; }
file_n() { lf 'len(d["leases"])' 2>/dev/null; }
file_has() { [ "$(lf 'd["leases"][0]["address"]' 2>/dev/null)" = "$1" ]; }
# shift_file <days> : the file's instants, moved
shift_file() {
	python3 - "$FILE" "$1" <<'PY'
import json, sys
from datetime import datetime, timedelta
f, days = sys.argv[1], int(sys.argv[2])
d = json.load(open(f))
for l in d["leases"]:
    for k in ("obtained", "renew", "rebind", "expires"):
        if k in l:
            t = datetime.fromisoformat(l[k].replace("Z", "+00:00")) + timedelta(days=days)
            l[k] = t.strftime("%Y-%m-%dT%H:%M:%SZ")
json.dump(d, open(f, "w"), indent=1)
PY
}

# resumed <address> : the checks after a start that asked for the lease again.
# The capture was started before the daemon.
resumed() {
	local a="$1" m
	expect_eventually "$W is bound again" 20 bound
	info "bound $((($(date +%s%N) - T_UP) / 1000000)) ms after the daemon started"
	sleep 1
	[ "$(addr)" = "$a/24" ] && pass "the address is the one it had: $a" || fail "the address was $a, now $(addr)"
	[ "$(cnt DHCPRELEASE)" = "$N_REL" ] && pass "no DHCPRELEASE" || fail "$(($(cnt DHCPRELEASE) - N_REL)) DHCPRELEASE"
	[ "$(cnt DHCPDISCOVER)" = "$N_DIS" ] && pass "no DHCPDISCOVER" || fail "$(($(cnt DHCPDISCOVER) - N_DIS)) DHCPDISCOVER"
	cap_stop; m=$(msgs)
	info "the client sent: $(paste -sd, <<<"$m")"
	[ "$(head -1 <<<"$m")" = "Request $a -" ] && pass "one DHCPREQUEST for $a in option 50, with no server identifier (INIT-REBOOT)" \
		|| fail "the first message was [$(head -1 <<<"$m")], want [Request $a -]"
	grep -q '^Discover' <<<"$m" && fail "the client sent a DISCOVER" || pass "and no DISCOVER"
	expect_ping "the peer pings $a" $P "$a"
	expect_ping "the LAN host reaches $SRV by the default route" $H $SRV
}

section "the lease is on disk"
up || { finish; exit 1; }
expect_eventually "$W is bound" 30 bound
A=$(addr); A=${A%/*}
ip -n $P route replace 10.0.1.0/24 via "$A"
expect_ping "the LAN host reaches $SRV" $H $SRV
expect_eventually "$FILE has $A/24" 20 file_has "$A/24"
[ "$(stat -c %a "$FILE" 2>/dev/null)" = 600 ] && pass "the file is 0600" || fail "mode of $FILE: [$(stat -c %a "$FILE" 2>&1)]"
info "$(tr -d '\n ' <"$FILE" 2>/dev/null | cut -c1-200)"

section "stopped with SIGTERM, started again"
counts
down TERM
sleep 1
[ "$(cnt DHCPRELEASE)" = "$N_REL" ] && pass "no DHCPRELEASE at the stop" || fail "dnsmasq logged a DHCPRELEASE at the stop"
cap_start term; up; resumed "$A"

section "killed, started again"
counts
down KILL
cap_start kill; up; resumed "$A"

section "the server does not answer"
pkill -F "$RUNDIR/dnsmasq.pid"; sleep 0.5
down TERM
cap_start silent; up
expect_eventually "show dhcp says rebooting" 5 dhcp_is "$SOCK" $W rebooting
rc "$SOCK" -json show dhcp | python3 -c 'import json,sys; sys.exit(1 if json.load(sys.stdin)["leases"][0].get("address") else 0)' \
	&& pass "and no address is used" || fail "show dhcp has an address while rebooting"
expect_eventually "then selecting, within 20 s" 20 dhcp_is "$SOCK" $W selecting
cap_stop; m=$(msgs); info "the client sent: $(paste -sd, <<<"$m")"
[ "$(sed -n 1p <<<"$m")" = "Request $A -" ] && [ "$(sed -n 2p <<<"$m")" = "Request $A -" ] && [ "$(sed -n 3p <<<"$m")" = "Discover $A -" ] \
	&& pass "two DHCPREQUESTs, then a DISCOVER that names $A in option 50" || fail "messages [$(paste -sd, <<<"$m")]"
down TERM
file_has "$A/24" && pass "a second restart finds the lease on disk" || fail "the file after the stop: $(cat "$FILE")"
dnsmasq_start $P eth0 || { finish; exit 1; }
counts
cap_start back; up; resumed "$A"

section "the server does not answer, with reuse-lease-if-silent"
counts
expect_ok "set interfaces $W dhcp reuse-lease-if-silent; commit" set_commit "$SOCK" set interfaces $W dhcp reuse-lease-if-silent
sleep 1
[ "$(cnt DHCPRELEASE)" = "$N_REL" ] && [ "$(cnt DHCPDISCOVER)" = "$N_DIS" ] \
	&& pass "the commit kept the lease: no DHCPRELEASE, no DHCPDISCOVER" || fail "the commit gave the lease back or asked again"
expect_show "show config has it" "$SOCK" "reuse-lease-if-silent" -- show config
left() { dhcp_field "$SOCK" $W expiresIn; }
enough() { [ "$(left)" -ge 100 ] 2>/dev/null; }
expect_eventually "a lease with 100 s or more to go (a restart is 20 s)" 70 enough
A=$(addr); A=${A%/*}
down TERM
pkill -F "$RUNDIR/dnsmasq.pid"; sleep 0.5
cap_start reuse; mark; up
expect_eventually "show dhcp says rebooting" 5 dhcp_is "$SOCK" $W rebooting
rc "$SOCK" -json show dhcp | python3 -c 'import json,sys; sys.exit(1 if json.load(sys.stdin)["leases"][0].get("address") else 0)' \
	&& pass "and no address is used yet" || fail "show dhcp has an address while rebooting"
expect_eventually "then unconfirmed, within 20 s" 20 dhcp_is "$SOCK" $W unconfirmed
[ "$(addr)" = "$A/24" ] && pass "the lease of before is in use: $A/24" || fail "the address is [$(addr)], want $A/24"
since | grep -q "is used until a server answers" && pass "the log says so" || fail "no such line: $(since | grep dhcp | tail -3)"
expect_ping "the peer pings $A with no server on the link" $P "$A"
expect_ping "the LAN host reaches $SRV through the default route" $H $SRV
cap_stop; m=$(msgs); info "the client sent: $(paste -sd, <<<"$m")"
n=$(grep -c "^Request $A -$" <<<"$m")
[ "$n" -ge 2 ] && [ "$n" = "$(grep -c . <<<"$m")" ] && pass "$n DHCPREQUESTs for $A, nothing else, no DISCOVER" || fail "messages [$(paste -sd, <<<"$m")]"
sleep 8 # about 20 s after the switch
cap_start renew
dnsmasq_start $P eth0 || { finish; exit 1; }
counts
expect_eventually "the server is back: the lease is bound, without waiting for T1 (the longest wait between two requests is 64 s)" 75 bound
[ "$(addr)" = "$A/24" ] && pass "the same address, $A/24" || fail "the address is [$(addr)]"
sleep 1; cap_stop; m=$(msgs); info "the client sent: $(paste -sd, <<<"$m")"
grep -q '^Discover' <<<"$m" && fail "a DISCOVER" || pass "no DISCOVER"
grep -q "^Request $A -$" <<<"$m" && pass "the request for $A that the server answered" || fail "no request in [$(paste -sd, <<<"$m")]"
[ "$(cnt DHCPRELEASE)" = "$N_REL" ] && pass "no DHCPRELEASE" || fail "a DHCPRELEASE"
expect_ping "the LAN host still reaches $SRV" $H $SRV

section "reuse-lease-if-silent taken away from a client that is unconfirmed"
expect_eventually "a lease with 100 s or more to go" 70 enough
down TERM
pkill -F "$RUNDIR/dnsmasq.pid"; sleep 0.5
cap_start rm; mark; up
expect_eventually "unconfirmed, within 20 s" 20 dhcp_is "$SOCK" $W unconfirmed
[ "$(addr)" = "$A/24" ] && pass "the lease of before is in use: $A/24" || fail "the address is [$(addr)], want $A/24"
counts
expect_ok "delete interfaces $W dhcp reuse-lease-if-silent; commit" set_commit "$SOCK" delete interfaces $W dhcp reuse-lease-if-silent
expect_noshow "and show config does not have it" "$SOCK" "reuse-lease-if-silent" -- show config
expect_eventually "the client discovers: selecting" 5 dhcp_is "$SOCK" $W selecting
[ -z "$(addr)" ] && pass "the address is withdrawn at once" || fail "the address is still [$(addr)]"
since | grep -q "reuse-lease-if-silent was removed" && pass "the log says why" || fail "no such line: $(since | grep dhcp | tail -3)"
[ "$(cnt DHCPRELEASE)" = "$N_REL" ] && pass "no DHCPRELEASE for a lease nobody confirmed" || fail "a DHCPRELEASE"
cap_stop; m=$(msgs); info "the client sent: $(paste -sd, <<<"$m")"
grep -q "^Discover $A -$" <<<"$m" && pass "a DISCOVER that names $A as a preference" || fail "no such DISCOVER in [$(paste -sd, <<<"$m")]"
dnsmasq_start $P eth0 || { finish; exit 1; }
expect_eventually "the server is back: bound" 30 bound

section "the server refuses it: the network moved while the daemon was down"
down TERM
pkill -F "$RUNDIR/dnsmasq.pid"; sleep 0.5
ip -n $P addr flush dev eth0
ip -n $P addr add 198.18.0.1/24 dev eth0
OLD_LOW=$DHCP_LOW OLD_HIGH=$DHCP_HIGH OLD_GW=$DHCP_GW
DHCP_LOW=198.18.0.50 DHCP_HIGH=198.18.0.60 DHCP_GW=198.18.0.1
dnsmasq_start $P eth0 || { finish; exit 1; }
counts
mark; cap_start nak; up
expect_eventually "$W is bound, on the new network" 30 bound
case "$(addr)" in 198.18.0.5[0-9]/24 | 198.18.0.60/24) pass "its address, $(addr), is on the new network" ;; *) fail "its address is [$(addr)]" ;; esac
[ "$(cnt DHCPNAK)" -gt "$N_NAK" ] && pass "the server sent a DHCPNAK" || fail "no DHCPNAK in the server's log"
cap_stop; m=$(msgs); info "the client sent: $(paste -sd, <<<"$m")"
[ "$(sed -n 1p <<<"$m")" = "Request $A -" ] && [ "$(sed -n 2p <<<"$m")" = "Discover - -" ] \
	&& pass "REQUEST for $A, then a DISCOVER at once, with no option 50" || fail "messages [$(paste -sd, <<<"$m")]"
[ "$(cnt DHCPRELEASE)" = "$N_REL" ] && pass "no DHCPRELEASE" || fail "a DHCPRELEASE"
since | grep -E "dhcp.*to=bound.*address=$A" >/dev/null && fail "the old address $A was used" || pass "the old address was never used"
since | grep -q "not confirmed" && pass "the log says the lease was not confirmed" || fail "no such line in the log: $(since | grep dhcp | tail -3)"
since | grep "not confirmed" | grep -q "DHCPNAK" && pass "and says why: the server refused it" || fail "the reason is not in the log: $(since | grep 'not confirmed' | tail -1)"
down TERM
pkill -F "$RUNDIR/dnsmasq.pid"; sleep 0.5
ip -n $P addr flush dev eth0
ip -n $P addr add $OLD_GW/24 dev eth0
DHCP_LOW=$OLD_LOW DHCP_HIGH=$OLD_HIGH DHCP_GW=$OLD_GW
dnsmasq_start $P eth0 || { finish; exit 1; }
up
expect_eventually "$W is bound on the first network again" 40 bound
A=$(addr); A=${A%/*}
case "$A" in 192.0.2.*) pass "$A" ;; *) fail "address $A" ;; esac
ip -n $P route replace 10.0.1.0/24 via "$A"

section "a lease that ran out while the daemon was down, and one the clock puts ahead"
down TERM
shift_file -1
counts
cap_start old; up
expect_eventually "$W is bound" 30 bound
cap_stop; m=$(msgs); info "the client sent: $(paste -sd, <<<"$m")"
[ "$(head -1 <<<"$m")" = "Discover - -" ] && pass "it started with a DISCOVER: an expired lease is not asked for" || fail "the first message was [$(head -1 <<<"$m")]"
grep -q '^Request .* -$' <<<"$m" && grep -q "^Request $A -" <<<"$m" && fail "an INIT-REBOOT for the expired lease" || pass "no INIT-REBOOT before it"
A=$(addr); A=${A%/*}
down TERM
shift_file 1
counts
cap_start future; up; resumed "$A"

section "a file that is damaged, and one of another version"
down TERM
printf '{"version": 1, "leases": [{"interface"' >"$FILE"
mark; up
expect_eventually "$W is bound" 30 bound
since | grep -E "WARN.*dhcp-leases" >/dev/null && pass "a warning names the file: $(since | grep -E 'WARN.*dhcp-leases' | head -1 | cut -c1-160)" || fail "no warning about the file"
down TERM
python3 - "$FILE" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["version"] = 99
json.dump(d, open(sys.argv[1], "w"))
PY
mark; up
expect_eventually "$W is bound" 30 bound
since | grep -E "WARN.*dhcp-leases" >/dev/null && pass "a warning for the newer version" || fail "no warning for version 99"
expect_ok "and the daemon answers" rc "$SOCK" show dhcp

section "dhcp deleted by commit: the lease is given back and forgotten"
A=$(addr); A=${A%/*}
n=$(cnt DHCPRELEASE)
expect_ok "delete interfaces $W dhcp; commit" set_commit "$SOCK" delete interfaces $W dhcp
expect_eventually "dnsmasq logged a DHCPRELEASE of $A" 10 grep -q "DHCPRELEASE(.*) $A " "$DNSMASQ_LOG"
[ "$(cnt DHCPRELEASE)" = "$((n + 1))" ] && pass "one DHCPRELEASE" || fail "$(($(cnt DHCPRELEASE) - n)) DHCPRELEASEs"
expect_eventually "the file has no lease" 25 bash -c "[ \"\$(python3 -c 'import json; print(len(json.load(open(\"$FILE\"))[\"leases\"]))')\" = 0 ]"
down TERM
cap_start gone; up
sleep 4
cap_stop; m=$(msgs); [ -z "$m" ] && pass "the next start sent nothing" || fail "the client sent: $(paste -sd, <<<"$m")"
expect_show "show dhcp has no client" "$SOCK" "no dhcp clients configured" -- show dhcp
expect_ok "set interfaces $W dhcp; commit" set_commit "$SOCK" set interfaces $W dhcp
expect_eventually "$W is bound" 30 bound

section "dhcp removed from the file while the daemon is down"
A=$(addr); A=${A%/*}
down TERM
file_has "$A/24" && pass "the lease was on disk" || fail "the file: $(cat "$FILE")"
sed -i '/^ *dhcp;$/d' "$CONF"
grep -q 'dhcp' "$CONF" && fail "dhcp is still in the configuration" || pass "the configuration has no dhcp"
cap_start nodhcp; mark; up
sleep 4
cap_stop; m=$(msgs); [ -z "$m" ] && pass "the daemon sent nothing" || fail "the client sent: $(paste -sd, <<<"$m")"
since | grep -q "saved lease is not used" && pass "the log says the saved lease is not used" || fail "no such line: $(since | grep dhcp | head -3)"
counts
cap_start again
expect_ok "set interfaces $W dhcp; commit" set_commit "$SOCK" set interfaces $W dhcp
expect_eventually "$W is bound" 30 bound
cap_stop; m=$(msgs); [ "$(head -1 <<<"$m")" = "Discover - -" ] && pass "dhcp put back: a DISCOVER, the old entry was not used" || fail "messages [$(paste -sd, <<<"$m")]"

section "a state directory that cannot be written"
A=$(addr); A=${A%/*}
down TERM
mkdir -p "$RUNDIR/full"
mount -t tmpfs -o size=64k tmpfs "$RUNDIR/full" || fail "cannot mount a tmpfs"
dd if=/dev/zero of="$RUNDIR/full/fill" bs=1k 2>/dev/null
mark; up "$RUNDIR/full"
expect_eventually "$W is bound" 30 bound
sleep 22
n=$(since | grep -c "could not be saved")
[ "$n" = 1 ] && pass "one warning in 22 s" || fail "$n warnings: $(since | grep 'could not be saved' | cut -c1-200)"
expect_ok "a commit goes through (set interfaces $W dhcp no-default-route)" set_commit "$SOCK" set interfaces $W dhcp no-default-route
expect_ok "and so does the next one" set_commit "$SOCK" delete interfaces $W dhcp no-default-route
n=$(cnt DHCPRELEASE)
down TERM
expect_eventually "the stop gave the lease back, as before" 8 bash -c "[ \$(grep -c 'DHCPRELEASE(' '$DNSMASQ_LOG') -gt $n ]"
umount "$RUNDIR/full"
up
expect_eventually "$W is bound with the state directory back" 30 bound

section "with linux-cp: the twin of the new daemon"
expect_ok "set interfaces $W linux-cp on; commit" set_commit "$SOCK" set interfaces $W linux-cp on
twin_addr() { k ip -4 -o addr show dev $TW 2>/dev/null | grep -q "inet $1 "; }
twin_default() { k ip -4 route show table all 2>/dev/null | grep -qE "^default via $1 dev $TW proto (dhcp|16) metric 254"; }
lease_here() { twin_addr "$(addr)" && twin_default $DHCP_GW; }
expect_eventually "the lease is on the twin" 30 lease_here
A=$(addr); A=${A%/*}
k ip route add default via $DHCP_GW dev $TW metric 50
k ip link add d582 type dummy; k ip link set d582 up; k ip addr add 203.0.113.1/24 dev d582
k ip route add default via 203.0.113.2 dev d582 table 99 proto dhcp metric 254
ip -n $P route replace 10.0.1.0/24 via "$A"
counts
down TERM
expect_eventually "the twin is gone with the daemon" 10 bash -c "! ip -n $R link show $TW"
cap_start lcp; up; resumed "$A"
expect_eventually "the new twin has the address and the default route" 30 lease_here
[ "$(k ip -4 route show table all | grep -c "^default via $DHCP_GW dev $TW")" = 1 ] && pass "one default route through $DHCP_GW on the twin" \
	|| fail "default routes: $(k ip -4 route show table all | grep '^default' | tr '\n' ';')"
k ip -4 route show table 99 | grep -q "^default via 203.0.113.2 dev d582 proto dhcp metric 254" && pass "the route of protocol dhcp on another device is intact" \
	|| fail "table 99: $(k ip -4 route show table 99)"
o=$(rc "$SOCK" show rib) && ! grep -qE "^0\.0\.0\.0/0 +lcp" <<<"$o" && grep -qE "^0\.0\.0\.0/0 +dhcp +254 " <<<"$o" \
	&& pass "show rib has 0.0.0.0/0 from dhcp and none from lcp" || fail "show rib: $(grep '^0.0.0.0/0' <<<"$o")"
finish
