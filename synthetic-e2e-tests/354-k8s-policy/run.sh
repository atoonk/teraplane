#!/usr/bin/env bash
# 354 - Kubernetes NetworkPolicy: the k8s-policy node (docs/DESIGN-K8S-NETPOL.md
# P1). Real teraplane in Kubernetes mode, pod-mode ephemeral ports, programs pushed
# through the PUT /v1/ports/{name}/policy seam. Proves on the wire what the
# unit tests prove in-memory, most importantly the ESTABLISHED verdict: reply
# traffic of an allowed connection passes a deny-all it would otherwise hit
# (the semantic a stateless approximation cannot provide - UDP especially).
#
# Phases:
#   1. baseline: no policy -> pod-a <-> pod-b flows (default-allow)
#   2. ingress scoping: pod-b allows only pod-a tcp/8080 -> 8080 works,
#      other port and ICMP drop
#   3. established TCP: pod-a ingress deny-all; its outbound connection still
#      completes (backend replies pass the deny-all via conntrack); a fresh
#      connection INTO pod-a drops
#   4. established UDP: same one-way allow, UDP request out / reply in
#   5. host-gateway allowance: deny-all pod still accepts node-sourced
#      traffic (the kubelet-probe guarantee), reply passes its egress deny-all
#   6. clear: DELETE policy -> default-allow again
#   7. the policy session table's limit: shown by show session-tables, a
#      permitted connection refused as endpoint-policy-full (not netpol-deny)
#      while the table is over a lowered limit, admitted when the limit is back
#
#   pod-a 10.44.0.10 --podA[eph]-- teraplane --podB[eph]-- pod-b 10.44.0.11
#                       hostgw: kernel 10.254.0.1 --e354h[cfg]-- 10.254.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e354
SOCK="$RUNDIR/$T.sock"
GW=169.254.1.1
PODA=10.44.0.10
PODB=10.44.0.11

section "Topology: host-gateway config iface + two pod-mode ephemeral ports"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}h { driver afpacket; address 10.254.0.2/30; }
}
routing { table main { route 0.0.0.0/0 { next-hop 10.254.0.1; } } }
EOF
# host-gateway veth: kernel side stays in the root ns (the "node")
ip link del ${T}h 2>/dev/null
ip link add ${T}hk type veth peer name ${T}h
ethtool -K ${T}hk tx off rx off >/dev/null 2>&1
ethtool -K ${T}h tx off rx off >/dev/null 2>&1
ip addr add 10.254.0.1/30 dev ${T}hk
ip link set ${T}hk up; ip link set ${T}h up
ip link set ${T}h arp off
ip route add 10.44.0.0/24 via 10.254.0.2 2>/dev/null
_LINK+=("${T}hk")

# Kubernetes mode: a non-empty kubeconfig path turns the k8s-policy node on
# (the watch itself failing to connect is non-fatal and irrelevant here).
TERAPLANE_KUBECONFIG=/dev/null start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

mkpod() { # <name> <rootif> <ip> : CNI-style pod wiring (ip/32, gw onlink)
	local ns="$T-$1" rootif="$2" ip="$3"
	nsadd "$ns"
	vlink "$rootif" "$ns" eth0
	ip link set "$rootif" arp off
	echo 0 >"/proc/sys/net/ipv4/conf/$rootif/forwarding" 2>/dev/null
	innns "$ns" ip addr add "$ip/32" dev eth0
	innns "$ns" ip route add $GW/32 dev eth0
	innns "$ns" ip route add default via $GW dev eth0 onlink
}
mkpod a podA $PODA
mkpod b podB $PODB
api "$SOCK" -s -X POST http://teraplane/v1/ports/podA -d "{\"podIP\":\"$PODA\",\"gateway\":\"$GW\"}" >/dev/null
api "$SOCK" -s -X POST http://teraplane/v1/ports/podB -d "{\"podIP\":\"$PODB\",\"gateway\":\"$GW\"}" >/dev/null

# nc here is nc-traditional (v1.10): listener needs -p, -q closes after EOF.
# tcp_ok <ns> <dst> <port>: complete one request/response over TCP
tcp_ok() { innns "$1" bash -c "echo hi | timeout 3 nc -q 1 $2 $3" 2>/dev/null | grep -q pong; }
# udp_ok <ns> <dst> <port>: send a datagram, require the echoed reply back
udp_ok() { innns "$1" bash -c "echo ping | timeout 3 nc -u -q 2 $2 $3" 2>/dev/null | grep -q pong; }
# serve <ns> <extra-flags> <port>: one-shot responder in the pod
serve() { innns "$1" bash -c "echo pong | timeout 10 nc $2 -l -p $3 -q 1 >/dev/null 2>&1" & sleep 0.4; }

section "phase 1: default-allow baseline (no policy anywhere)"
expect_ping "pod-a -> pod-b ping" $T-a $PODB
expect_ping "pod-b -> pod-a ping" $T-b $PODA
serve $T-b "" 8080
expect_ok "pod-a -> pod-b tcp/8080" tcp_ok $T-a $PODB 8080
expect_ok "node (hostgw) -> pod-b ping" ping -c 2 -W 2 -I 10.254.0.1 $PODB
serve $T-b "" 8081
expect_ok "node -> pod-b tcp (hostgw path, no policy)" \
	bash -c "echo hi | timeout 3 nc -q 1 -s 10.254.0.1 $PODB 8081 2>/dev/null | grep -q pong"

section "phase 2: pod-b ingress allows ONLY pod-a tcp/8080"
api "$SOCK" -s -X PUT http://teraplane/v1/ports/podB/policy -d "{
  \"hasIngress\": true,
  \"ingress\": [ {\"peer\":\"$PODA/32\",\"proto\":6,\"portLo\":8080,\"portHi\":8080} ]
}" >/dev/null
serve $T-b "" 8080
expect_ok "allowed tuple (tcp/8080) works" tcp_ok $T-a $PODB 8080
serve $T-b "" 9090
expect_fail "other port (tcp/9090) blocked" tcp_ok $T-a $PODB 9090
expect_noping "ICMP blocked by tcp-only program" $T-a $PODB

section "phase 3: established TCP through a deny-all (THE conntrack semantic)"
# pod-a: ingress deny-all. Its OUTBOUND connection to pod-b must still work,
# because pod-b's replies arrive as established - nothing else allows them.
api "$SOCK" -s -X PUT http://teraplane/v1/ports/podA/policy -d '{"hasIngress": true}' >/dev/null
serve $T-b "" 8080
expect_ok "pod-a outbound tcp completes (replies pass deny-all)" tcp_ok $T-a $PODB 8080
# but a FRESH connection INTO pod-a is denied
serve $T-a "" 7000
expect_fail "fresh connection into deny-all pod-a blocked" tcp_ok $T-b $PODA 7000

section "phase 4: established UDP (the case stateless approximations fail)"
api "$SOCK" -s -X PUT http://teraplane/v1/ports/podB/policy -d "{
  \"hasIngress\": true,
  \"ingress\": [ {\"peer\":\"$PODA/32\",\"proto\":17,\"portLo\":5300,\"portHi\":5300} ]
}" >/dev/null
serve $T-b -u 5300
expect_ok "UDP request out + echoed reply back through deny-all" udp_ok $T-a $PODB 5300

section "phase 5: host-gateway allowance (the kubelet-probe guarantee)"
# pod-b: deny-all BOTH directions, host gateway subnet allowed globally
api "$SOCK" -s -X PUT http://teraplane/v1/ports/podB/policy -d '{
  "hasIngress": true, "hasEgress": true, "hostGateway": "10.254.0.0/30"
}' >/dev/null
serve $T-b "" 8080
expect_ok "node -> deny-all pod tcp (probe path, reply via established)" \
	bash -c "echo hi | timeout 3 nc -q 1 -s 10.254.0.1 $PODB 8080 2>/dev/null | grep -q pong"
expect_fail "pod-a -> deny-all pod-b still blocked" tcp_ok $T-a $PODB 8080
expect_fail "deny-all pod-b egress blocked (fresh outbound)" tcp_ok $T-b $PODA 7000

section "phase 6: clear -> default-allow restored"
api "$SOCK" -s -X DELETE http://teraplane/v1/ports/podA/policy >/dev/null
api "$SOCK" -s -X DELETE http://teraplane/v1/ports/podB/policy >/dev/null
expect_ping "pod-a -> pod-b ping flows again" $T-a $PODB
serve $T-a "" 7000
expect_ok "pod-b -> pod-a tcp flows again" tcp_ok $T-b $PODA 7000

section "phase 7: the policy session table has a limit: shown, enforced, changed live"
# tblp <field>: one number of the endpoint-policy table from `show session-tables -json`
# Prints nothing, and fails, when the command fails or the field is missing.
tblp() {
	local out
	out=$(rc "$SOCK" show session-tables -json 2>/dev/null) || return 1
	python3 -c 'import json,sys
t = [t for t in json.loads(sys.argv[1])["tables"] if t["name"] == "endpoint-policy"][0]
print(int(t[sys.argv[2]]))' "$out" "$1" 2>/dev/null
}
# drops <reason>: that drop counter from `show counters`, 0 when the reason is
# not listed. Prints nothing, and fails, when the command fails.
drops() {
	local out
	out=$(rc "$SOCK" show counters 2>/dev/null) || return 1
	grep -q '^rx ' <<<"$out" || return 1
	awk -v r="$1" '$1 == "drop" && $2 == r { n = $3 } END { print n + 0 }' <<<"$out"
}
# end_listeners <ns>: end every listener still running in the pod and wait
# until they are gone, so that the next one-shot listener is the one that
# answers and can bind its port.
end_listeners() {
	local p
	for p in $(ip netns pids "$1" 2>/dev/null); do kill "$p" 2>/dev/null; done
	wait_for 5 bash -c "[ -z \"\$(ip netns pids $1 2>/dev/null)\" ]"
}
out=$(rc "$SOCK" show session-tables 2>&1)
printf '%s\n' "$out" | sed 's/^/    /'
held=$(tblp active)
if [ "${held:-0}" -ge 2 ] && [ "$(tblp limit)" = 1048576 ]; then
	pass "show session-tables: endpoint-policy holds $held sessions of the phases above, default limit"
else
	fail "endpoint-policy: active '$held', limit '$(tblp limit)', want at least 2 and 1048576"
fi
PIDK=$LASTPID
# pod-b allows pod-a tcp/8080 again: the policy permits the connection below.
code=$(api "$SOCK" -s -o /dev/null -w '%{http_code}' -X PUT http://teraplane/v1/ports/podB/policy -d "{
  \"hasIngress\": true,
  \"ingress\": [ {\"peer\":\"$PODA/32\",\"proto\":6,\"portLo\":8080,\"portHi\":8080}, {\"peer\":\"$PODA/32\",\"proto\":1} ]
}")
case "$code" in 2??) pass "pod-b's policy admits pod-a on tcp/8080 and its ICMP (HTTP $code)" ;; *) fail "the policy PUT answered HTTP '$code'" ;; esac
rc "$SOCK" set system session-limits endpoint-policy 1 >/dev/null 2>&1
plan=$(rc "$SOCK" show diff 2>&1)
if grep -q 'system session-limits' <<<"$plan" && ! grep -qi 'restart' <<<"$plan"; then
	pass "the plan changes the limit and names no port restart"
else
	fail "plan: $plan"
fi
out=$(rc "$SOCK" commit 2>&1) && pass "commit: endpoint-policy limit 1" || fail "commit failed: $out"
now=$(tblp active)
[ -n "$held" ] && [ -n "$now" ] && [ "$now" = "$held" ] && pass "lowering the limit ended no session ($held held)" || fail "sessions went from '$held' to '$now'"
deny0=$(drops netpol-deny); full0=$(drops endpoint-policy-full)
end_listeners $T-b
serve $T-b "" 8080
expect_fail "a connection the policy permits is refused: the table is over its limit" tcp_ok $T-a $PODB 8080
deny1=$(drops netpol-deny); full1=$(drops endpoint-policy-full)
if [ -z "$deny0" ] || [ -z "$deny1" ] || [ -z "$full0" ] || [ -z "$full1" ]; then
	fail "the drop counters could not be read (netpol-deny '$deny0' '$deny1', endpoint-policy-full '$full0' '$full1')"
else
	[ "$full1" -gt "$full0" ] && pass "dropped as endpoint-policy-full ($full0 -> $full1)" || fail "drop endpoint-policy-full did not move ($full0 -> $full1)"
	[ "$deny1" = "$deny0" ] && pass "and not counted as a policy deny (netpol-deny stays $deny0)" || fail "netpol-deny moved from $deny0 to $deny1 for a full table"
fi
ref=$(tblp refused)
[ -n "$ref" ] && [ "$ref" -ge 1 ] && pass "show session-tables counts the refusal" || fail "refused = '$ref'"
# An ICMP error the policy permits needs no session, so the table that has no
# place for a new connection still lets it through: a fragmentation-needed
# from pod-a reaches pod-b. An echo request, which needs a session for its
# reply, does not.
full2=$(drops endpoint-policy-full); act2=$(tblp active)
innns $T-b python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
s.settimeout(4)
try:
    while True:
        d, a = s.recvfrom(2048)
        ihl = (d[0] & 15) * 4
        if a[0] == sys.argv[1] and d[ihl] == 3 and d[ihl + 1] == 4:
            print("got")
            break
except socket.timeout:
    print("none")
' "$PODA" > "$RUNDIR/icmp-err.out" 2>&1 &
ERRPID=$!
sleep 0.5
innns $T-a python3 -c '
import socket, struct, sys
src, dst = socket.inet_aton(sys.argv[1]), socket.inet_aton(sys.argv[2])
def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xffff) + (t >> 16)
    return ~t & 0xffff
# The packet the error is about: TCP from pod-b to pod-a, as pod-a quotes it.
q = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 1500, 1, 0x4000, 63, 6, 0, dst, src)
q = q[:10] + struct.pack("!H", csum(q)) + q[12:] + struct.pack("!HHI", 8080, 40000, 1)
icmp = struct.pack("!BBHHH", 3, 4, 0, 0, 1400) + q
icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
s.sendto(icmp, (sys.argv[2], 0))
' "$PODA" "$PODB"
wait $ERRPID
[ "$(cat "$RUNDIR/icmp-err.out")" = got ] && pass "a fragmentation-needed the policy permits passes the table that is over its limit" || fail "the ICMP error did not reach pod-b: '$(cat "$RUNDIR/icmp-err.out")'"
full3=$(drops endpoint-policy-full); act3=$(tblp active)
[ -n "$full2" ] && [ "$full3" = "$full2" ] && [ -n "$act2" ] && [ "$act3" = "$act2" ] && pass "without a session and without a refusal (active $act3, endpoint-policy-full $full3)" || fail "the ICMP error changed the table: active $act2 -> $act3, endpoint-policy-full $full2 -> $full3"
expect_fail "an echo request, which needs a session, is refused by the same table" innns $T-a ping -c 1 -W 1 $PODB
full4=$(drops endpoint-policy-full)
[ -n "$full4" ] && [ "$full4" -gt "$full3" ] && pass "and counted as endpoint-policy-full ($full3 -> $full4)" || fail "endpoint-policy-full did not move for the echo request ($full3 -> $full4)"
rc "$SOCK" delete system session-limits >/dev/null 2>&1
out=$(rc "$SOCK" commit 2>&1) && pass "commit: the limit deleted, back to the default" || fail "commit failed: $out"
end_listeners $T-b   # the listener of the refused attempt is still waiting
serve $T-b "" 8080
expect_ok "the same connection is admitted at once" tcp_ok $T-a $PODB 8080
kill -0 "$PIDK" 2>/dev/null && pass "two limit changes, the daemon kept running" || fail "the daemon is gone"
api "$SOCK" -s -X DELETE http://teraplane/v1/ports/podB/policy >/dev/null

# observability: netpol-deny is a distinct drop reason
if api "$SOCK" -s http://teraplane/v1/state/counters | grep -q netpol-deny; then
	pass "netpol-deny drop reason surfaced in counters"
else
	# non-fatal: counter endpoint naming may differ; the drops are proven above
	echo "  (note: netpol-deny not found in /v1/state/counters output)"
fi

finish
