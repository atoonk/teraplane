#!/usr/bin/env bash
# 575 - a masquerade that translates behind the address its WAN port learned
# from DHCP: `masquerade lan { from 10.0.1.0/24; to interface e575w; }`.
#
#   LAN host 10.0.1.10 -- e575l 10.0.1.1/24 [Teraplane] e575w (dhcp, nat outside) -- eth0 192.0.2.1/24 [peer]
#                                                                                    dnsmasq, 2 min leases
#                                                                                    UDP echo 198.51.100.10:6000
#
# The peer has no route to 10.0.1.0/24: a reply gets back only through the
# address the NAT put on the datagram. The echo logs the source of each
# datagram, so what the WAN saw is what the rule translated behind.
#
# What it holds Teraplane to:
#   - at boot, with no server: the rule has no external (`show nat` says `none
#     (e575w)`), a datagram from the LAN is dropped and counted in
#     `noExternal`, nothing reaches the echo;
#   - the lease arrives: the EXTERNAL column is the leased address, traffic
#     leaves from it and is answered, and the session is in the store;
#   - the server is restarted with another range: the renewal at T1 is refused,
#     the client takes another address, and nobody commits anything: the rule
#     follows (EXTERNAL, the traffic's source, the daemon says so once), and no
#     session of the old address is left;
#   - the typed JSON has `to-interface`; `show diff` names `to interface e575w
#     -> <address>` when the rule is changed to the leased address, and the
#     mapping port survives the switch both ways (the same store);
#   - refused at commit: the interface losing its dhcp (the rule still names
#     it), a second masquerade behind the same interface in the same table;
#   - a commit that fails (a GeoIP database that is not there): the external,
#     the lease and the session are what they were;
#   - a commit that restarts the ports (a port added) and gives the WAN
#     `linux-cp on` with it: the lease is kept, it is on the twin (lcp-<port>)
#     as well as in the dataplane, and the rule translates behind it after it;
#   - the server goes away and the lease expires: the rule has no external
#     again, the LAN's datagrams are dropped and counted; the server comes
#     back, and the traffic is translated again.
#
# Known limits (written under `Not yet:` in the commit):
#   - an address change ends every PAT session of the box, not only the rule's:
#     the session store is rebuilt when an external address of the box changes;
#   - the same for a port restart, and for a commit that changes the NAT and
#     the WAN's dhcp options together;
#   - `external interface` for a port-forward or a static-nat is not there.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-600}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e575
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p
vlink ${T}w $T-p eth0
peer_up $T-p eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; nat inside; }
    ${T}w { driver afpacket; dhcp; nat outside; }
}
nat { masquerade lan { from 10.0.1.0/24; to interface ${T}w; } }
routing { table main { } }
EOF

# The peer's UDP echo: log "src-ip src-port" per datagram, answer it.
WANLOG="$RUNDIR/wan.log"; : >"$WANLOG"
innns $T-p python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.10", 6000))
while True:
    d, a = s.recvfrom(2048)
    print(a[0], a[1], flush=True)
    s.sendto(d, a)
' >>"$WANLOG" 2>&1 & _PIDS+=("$!")
sleep 0.3
# send <sport> : one datagram from the LAN host to the echo; "echo" if answered.
send() {
	innns $T-h python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.0.1.10", int(sys.argv[1]))); s.settimeout(1.0)
s.sendto(b"x", ("198.51.100.10", 6000))
try:
    s.recvfrom(64); print("echo")
except OSError:
    print("none")
' "${1:-5000}" 2>/dev/null
}
nseen() { wc -l <"$WANLOG"; }
lastseen() { tail -n 1 "$WANLOG"; }
# sendseen : send, and print what the echo saw ("addr port echo"), or "- none".
sendseen() {
	local n r; n=$(nseen); r=$(send "$@")
	if [ "$(nseen)" -gt "$n" ]; then echo "$(lastseen) $r"; else echo "- $r"; fi
}
# ext : the EXTERNAL cell of rule lan in `show nat`.
ext() { rc "$SOCK" show nat 2>/dev/null | awk '$1=="lan"{ $1=$2=$3=$4=""; sub(/^ +/,""); print }'; }
ext_is() { [ "$(ext)" = "$1" ]; }
ext_in() { local e; e=$(ext); [[ "$e" == $1 ]]; }
noext() { rc "$SOCK" -json show nat 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("noExternal",0))'; }
# sess_ext <addr> : sessions whose translated address is <addr>.
sess_ext() {
	api "$SOCK" http://x/v1/state/nat/sessions | python3 -c "
import json,sys
r=json.load(sys.stdin)['result']; ss=r if isinstance(r,list) else (r.get('sessions') or [])
print(sum(1 for x in ss if x.get('external','').startswith(sys.argv[1]+':')))" "$1"
}
jrule() { api "$SOCK" "http://x/v1/config/active?format=json" | python3 -c "
import json,sys
c=json.load(sys.stdin)['result']['config']; r=c['nat']['masquerade']['lan']
print(json.dumps({k:r[k] for k in ('from','to','to-interface') if k in r}, sort_keys=True))"; }
# dnsmasq_range <low> <high> : dnsmasq on the peer, serving that range (the
# lease file starts empty, so the server knows nothing of the old client).
dnsmasq_range() {
	DNSMASQ_LOG="$RUNDIR/dnsmasq.log"; : >"$DNSMASQ_LOG"; rm -f "$RUNDIR/dnsmasq.leases"
	ip netns exec $T-p /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --user=root \
		--interface=eth0 --bind-interfaces --dhcp-authoritative \
		--dhcp-range=$1,$2,255.255.255.0,2m --dhcp-option=option:router,$DHCP_GW \
		--dhcp-leasefile="$RUNDIR/dnsmasq.leases" --pid-file="$RUNDIR/dnsmasq.pid" \
		--log-dhcp --log-facility="$DNSMASQ_LOG" >"$RUNDIR/dnsmasq.out" 2>&1 &
	_PIDS+=("$!")
	wait_for 5 grep -q "DHCP, IP range" "$DNSMASQ_LOG" || { fail "dnsmasq did not start: $(tail -3 "$RUNDIR/dnsmasq.out" "$DNSMASQ_LOG")"; return 1; }
}
dnsmasq_stop() { kill "$(cat "$RUNDIR/dnsmasq.pid" 2>/dev/null)" 2>/dev/null; sleep 0.5; }

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

section "booted with no server: the rule has no external, the LAN's datagrams are dropped and counted"
expect_show "show nat says there is no external" "$SOCK" "^lan .* none \(${T}w\)\$" -- show nat
expect_show "show config prints the rule as it was written" "$SOCK" "to interface ${T}w;" -- show config
r=$(sendseen 5000)
[ "$r" = "- none" ] && pass "a datagram from the LAN is not answered and the echo saw nothing" || fail "no server: $r"
n0=$(noext)
[ "${n0:-0}" -ge 1 ] && pass "noExternal counts it ($n0)" || fail "noExternal is [$n0]"
expect_show "show nat says why in words" "$SOCK" "dropped: a masquerade has no address on its interface" -- show nat
[ "$(jrule)" = '{"from": "10.0.1.0/24", "to-interface": "e575w"}' ] && pass "the typed JSON has to-interface, and no to" || fail "JSON: $(jrule)"

section "the lease arrives: the rule translates behind it"
dnsmasq_range $DHCP_LOW $DHCP_HIGH || { finish; exit 1; }
expect_eventually "${T}w is bound" 40 dhcp_is "$SOCK" ${T}w bound
A=$(dhcp_field "$SOCK" ${T}w address); A=${A%/*}
info "leased $A"
expect_eventually "EXTERNAL is $A (${T}w)" 10 ext_is "$A (${T}w)"
r=$(sendseen 5000)
[[ "$r" == "$A "*" echo" ]] && pass "the datagram left from $A and was answered" || fail "with the lease: $r"
PA=$(awk '{print $2}' <<<"$r")
[ "$(sess_ext "$A")" -ge 1 ] && pass "the session is in the store with external $A" || fail "no session with external $A"

section "the server gives another address: the rule follows, nobody commits"
dnsmasq_stop
dnsmasq_range 192.0.2.70 192.0.2.80 || { finish; exit 1; }
nb=$(grep -c "masquerade follows its interface" "$LASTLOG")
# The renewal at T1 is refused (the old address is out of the new range); the
# client starts again and takes an address of .70 to .80.
b_addr() { local x; x=$(dhcp_field "$SOCK" ${T}w address); [[ "$x" == 192.0.2.7[0-9]/24 || "$x" == 192.0.2.80/24 ]]; }
expect_eventually "${T}w takes an address of the new range" 150 b_addr
B=$(dhcp_field "$SOCK" ${T}w address); B=${B%/*}
info "now $B"
expect_eventually "EXTERNAL is $B (${T}w)" 10 ext_is "$B (${T}w)"
r=$(sendseen 5001)
[[ "$r" == "$B "*" echo" ]] && pass "a new datagram leaves from $B and is answered" || fail "after the change: $r"
[ "$(sess_ext "$A")" = 0 ] && pass "no session is left on the old address" || fail "$(sess_ext "$A") session(s) still have external $A"
[ "$(grep -c "masquerade follows its interface" "$LASTLOG")" -gt "$nb" ] && pass "the daemon logged that the rule moved" || fail "no log line about the move"
# The lease of A went (the renewal was refused), then B came: two moves within
# natFollowEvery, so one line, and the later one is counted in the next.
grep "masquerade follows its interface" "$LASTLOG" | grep -q "rule=lan interface=${T}w from=$A to=" && pass "the line names the old address" || fail "the lines: $(grep 'masquerade follows' "$LASTLOG" | tail -2)"
# The rate limit: lines of one rule are 10 s apart at least (a move inside the
# window is counted in the next line, not logged).
gaps_ok() {
	grep "masquerade follows its interface" "$LASTLOG" | sed -E 's/^([0-9]{4})\/([0-9]{2})\/([0-9]{2}) ([0-9:]+) .*/\1-\2-\3 \4/' |
		while read -r d t; do date -d "$d $t" +%s; done | awk 'NR>1 && $1-p<10 {bad=1} {p=$1} END{exit bad}'
}
info "follow lines: $(grep 'follows its interface' "$LASTLOG" | cut -c1-175 | tr '\n' '|')"
gaps_ok && pass "the log says it at most once per 10 s" || fail "two lines within 10 s: $(grep 'follows its interface' "$LASTLOG" | cut -c1-140 | tr '\n' '|')"
# The same source port as before the change now maps to something new: the old
# mapping went with the old address.
r=$(sendseen 5000)
[[ "$r" == "$B "*" echo" ]] && pass "the datagram that had a mapping on $A is translated behind $B" || fail "5000 after: $r"
PB=$(awk '{print $2}' <<<"$r")

section "to an address, and back to the interface: the typed forms, the plan, the mapping kept"
expect_ok "set nat masquerade lan to $B" rc "$SOCK" set nat masquerade lan to "$B"
rc "$SOCK" show diff >"$RUNDIR/plan-to.out" 2>&1
grep -q "to interface ${T}w -> $B" "$RUNDIR/plan-to.out" && pass "the plan says: to interface ${T}w -> $B" || fail "the plan: $(tr '\n' ' ' <"$RUNDIR/plan-to.out" | head -c 300)"
expect_ok "committed" rc "$SOCK" commit
[ "$(jrule)" = "{\"from\": \"10.0.1.0/24\", \"to\": \"$B\"}" ] && pass "the typed JSON has to, and no to-interface" || fail "JSON: $(jrule)"
expect_show "show config prints to $B" "$SOCK" "to $B;" -- show config
expect_noshow "and no to interface" "$SOCK" "to interface" -- show config
r=$(sendseen 5000)
[ "$r" = "$B $PB echo" ] && pass "the mapping of 5000 kept its external port ($PB) across the switch" || fail "after to $B: $r, had $PB"
expect_ok "set nat masquerade lan to interface ${T}w" rc "$SOCK" set nat masquerade lan to interface ${T}w
rc "$SOCK" show diff >"$RUNDIR/plan-back.out" 2>&1
grep -q "to $B -> interface ${T}w" "$RUNDIR/plan-back.out" && pass "the plan says: to $B -> interface ${T}w" || fail "the plan: $(tr '\n' ' ' <"$RUNDIR/plan-back.out" | head -c 300)"
expect_ok "committed" rc "$SOCK" commit
[ "$(jrule)" = '{"from": "10.0.1.0/24", "to-interface": "e575w"}' ] && pass "the typed JSON is to-interface again" || fail "JSON: $(jrule)"
expect_show "show nat has $B (${T}w) again" "$SOCK" "^lan .* $B \(${T}w\)\$" -- show nat
r=$(sendseen 5000)
[ "$r" = "$B $PB echo" ] && pass "the mapping kept its external port ($PB) across the switch back" || fail "after to interface: $r, had $PB"

section "refused at commit"
rc "$SOCK" delete interfaces ${T}w dhcp >/dev/null 2>&1
OUT=$(rc "$SOCK" commit 2>&1) && fail "a commit that takes dhcp from the interface the rule names was accepted" ||
	{ grep -q "to interface ${T}w has no IPv4 address and no dhcp" <<<"$OUT" && pass "refused: $(head -1 <<<"$OUT" | cut -c1-110)" || fail "refused, but: $OUT"; }
rc "$SOCK" discard >/dev/null 2>&1
rc "$SOCK" set nat masquerade lan2 from 10.9.0.0/24 >/dev/null 2>&1
rc "$SOCK" set nat masquerade lan2 to interface ${T}w >/dev/null 2>&1
OUT=$(rc "$SOCK" commit 2>&1) && fail "a second masquerade behind the same interface and table was accepted" ||
	{ grep -q "already masqueraded by lan in the same table" <<<"$OUT" && pass "refused: $(head -1 <<<"$OUT" | cut -c1-110)" || fail "refused, but: $OUT"; }
rc "$SOCK" discard >/dev/null 2>&1
dhcp_is "$SOCK" ${T}w bound && [ "$(ext)" = "$B (${T}w)" ] && pass "the lease and the external are untouched" || fail "after the refusals: $(dhcp_field "$SOCK" ${T}w state) $(ext)"

section "a commit that fails after the NAT step: the external, the lease and the session stay"
rc "$SOCK" show config | sed -e "/hostname $T;/a geoip { country-database /nonexistent/e575.mmdb; }" \
	-e "s|hostname $T;|hostname ${T}x;|" >"$RUNDIR/bad.conf"
grep -q nonexistent "$RUNDIR/bad.conf" || fail "the bad config was not built"
rc "$SOCK" config load "$RUNDIR/bad.conf" >/dev/null || fail "config load: rejected"
OUT=$(rc "$SOCK" commit 2>&1) && fail "the commit with a missing GeoIP database succeeded" || pass "the commit failed: $(head -1 <<<"$OUT" | cut -c1-90)"
rc "$SOCK" discard >/dev/null 2>&1
sleep 1
dhcp_is "$SOCK" ${T}w bound && [ "$(dhcp_field "$SOCK" ${T}w address)" = "$B/24" ] && pass "${T}w still holds $B" || fail "lease: $(dhcp_field "$SOCK" ${T}w state) $(dhcp_field "$SOCK" ${T}w address)"
expect_eventually "EXTERNAL is $B (${T}w)" 10 ext_is "$B (${T}w)"
r=$(sendseen 5000)
[ "$r" = "$B $PB echo" ] && pass "the mapping of 5000 is still $B:$PB" || fail "after the failed commit: $r, had $PB"

section "a commit that restarts the ports: the lease is kept, the rule translates behind it"
nsadd $T-x
vlink ${T}x $T-x eth0
rc "$SOCK" set interfaces ${T}x driver afpacket >/dev/null 2>&1
rc "$SOCK" set interfaces ${T}w linux-cp on >/dev/null 2>&1
grep -q "port restart" < <(rc "$SOCK" show diff 2>&1) && pass "the plan names a port restart" || fail "the plan names no port restart"
expect_ok "commit" rc "$SOCK" commit
expect_eventually "${T}w is bound to $B again" 30 bash -c "[ \"\$($TERACTL -socket $SOCK -json show dhcp | python3 -c 'import json,sys
for l in json.load(sys.stdin).get(\"leases\") or []:
    if l[\"interface\"]==\"${T}w\": print(l.get(\"address\",\"\"))')\" = $B/24 ]"
expect_eventually "EXTERNAL is $B (${T}w) on the new workers" 20 ext_is "$B (${T}w)"
expect_eventually "the twin lcp-${T}w holds $B too" 20 bash -c "ip -4 -o addr show dev lcp-${T}w 2>/dev/null | grep -q 'inet $B/'"
r=$(sendseen 5002)
[[ "$r" == "$B "*" echo" ]] && pass "traffic leaves from $B and is answered after the restart" || fail "after the port restart: $r"

section "the server goes away: the lease expires and the rule has no external; it comes back"
dnsmasq_stop
n1=$(noext)
expect_eventually "EXTERNAL is none (${T}w) once the lease has expired" 200 ext_is "none (${T}w)"
r=$(sendseen 5003)
[ "$r" = "- none" ] && pass "a datagram is dropped, and not answered" || fail "no lease: $r"
[ "$(noext)" -gt "$n1" ] && pass "noExternal grew ($n1 to $(noext))" || fail "noExternal did not grow: $n1 to $(noext)"
[ "$(sess_ext "$B")" = 0 ] && pass "no session is left on $B" || fail "$(sess_ext "$B") session(s) on $B"
dnsmasq_range 192.0.2.90 192.0.2.99 || { finish; exit 1; }
expect_eventually "${T}w is bound again" 60 dhcp_is "$SOCK" ${T}w bound
C=$(dhcp_field "$SOCK" ${T}w address); C=${C%/*}
expect_eventually "EXTERNAL is $C (${T}w)" 10 ext_is "$C (${T}w)"
r=$(sendseen 5004)
[[ "$r" == "$C "*" echo" ]] && pass "traffic leaves from $C and is answered again" || fail "lease back: $r"

if grep -qE "^panic|^goroutine [0-9]+ " "$LASTLOG"; then fail "the daemon log has a panic or a stack"; else pass "no panic or stack in the daemon log"; fi
finish
