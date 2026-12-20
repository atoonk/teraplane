#!/usr/bin/env bash
# 557 - a masquerade rule with several `from`: every range is translated behind
# the one `to`, a range is added and removed by commit live, and a statement
# given twice is refused at commit but tolerated at boot as it always was.
#
#   A 10.0.0.10 - e557a (nat inside) \
#   B 10.1.0.10 - e557b (nat inside)  teraplane  e557w (nat outside) - WAN 203.0.113.2
#   C 10.2.0.10 - e557c (nat inside) /
#   masquerade lan { from 10.0.0.0/24; from 10.1.0.0/24; to 203.0.113.1; }
#
# The WAN runs a UDP echo on 6000 that logs the source each datagram arrived
# from: the address and port the NAT gave it. Each inside host sends from
# 10.x.0.10:5000, so a mapping is one (inside host, port) and its external
# port is what the WAN logged.
#   - A and B are translated to 203.0.113.1, C (not in the rule) is not.
#   - `set ... from 10.2.0.0/24` and a commit: the plan names the prefix, C is
#     translated from then on, and A's mapping keeps its external port.
#   - A hairpin between the two ranges: A reaches B at B's external mapping.
#   - `delete ... from 10.1.0.0/24` and a commit: B's sessions end with the
#     commit, its packets leave untranslated from then on, and a packet to its
#     old mapping, from the remote it was for or any other, does not reach B.
#   - The same prefixes in another order: no NAT change in the plan.
#   - A candidate with `to` twice is refused (400) and the candidate stays as
#     it was; a config file with it boots, logs the repeat with its line, and
#     uses the last `to`.
#   - The typed JSON has `from` as a string for one prefix, an array for several.
source "$(dirname "$0")/../lib/common.sh"
T=e557
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b; nsadd $T-c; nsadd $T-w
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0; vlink ${T}w $T-w eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.1.0.10/24 dev eth0; innns $T-b ip route add default via 10.1.0.1
innns $T-c ip addr add 10.2.0.10/24 dev eth0; innns $T-c ip route add default via 10.2.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0
# The WAN reaches the inside ranges through the router, so a packet that is
# not translated still gets an answer, and shows up in the log as itself.
for n in 10.0.0.0/24 10.1.0.0/24 10.2.0.0/24; do innns $T-w ip route add $n via 203.0.113.1; done
mkconf() { # <masquerade body>
	cat <<EOC
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}b { driver afpacket; address 10.1.0.1/24; nat inside; }
    ${T}c { driver afpacket; address 10.2.0.1/24; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat { masquerade lan { $1 } }
routing { table main { } }
EOC
}
mkconf "from 10.0.0.0/24; from 10.1.0.0/24; to 203.0.113.1;" >"$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

# The WAN's UDP echo: log "src-ip src-port" per datagram, answer it.
WANLOG="$RUNDIR/wan.log"; : >"$WANLOG"
innns $T-w python3 -u -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("203.0.113.2", 6000))  # REUSEADDR: the late reply below sends from this port too
while True:
    d, a = s.recvfrom(2048)
    print(a[0], a[1], flush=True)
    s.sendto(d, a)
' >>"$WANLOG" 2>&1 & _PIDS+=("$!")
sleep 0.3
# send <ns> <src> : one datagram from <src>:5000 to the WAN echo; prints "echo" if answered.
send() {
	innns "$1" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 5000)); s.settimeout(1.0)
s.sendto(b"x", ("203.0.113.2", 6000))
try:
    s.recvfrom(64); print("echo")
except OSError:
    print("none")
' "$2" 2>/dev/null
}
# lastseen : the source the WAN logged for the last datagram.
lastseen() { tail -n 1 "$WANLOG"; }
# listen_b <log> : B waits 3 s on 10.1.0.10:5000 and logs "got <src> <sport>" or "none".
listen_b() {
	innns $T-b python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.1.0.10", 5000)); s.settimeout(3.0)
try:
    d, a = s.recvfrom(64); print("got", a[0], a[1], flush=True)
except OSError:
    print("none", flush=True)
' >"$1" 2>&1 &
	BL=$!; sleep 0.3
}
# udpto <ns> <src> <sport> <dst> <dport> : one datagram.
udpto() {
	innns "$1" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.sendto(b"x", (sys.argv[3], int(sys.argv[4])))
' "$2" "$3" "$4" "$5" 2>/dev/null
}
# sendseen <ns> <src> : send, and print what the WAN saw.
sendseen() { local r; r=$(send "$1" "$2"); echo "$(lastseen) $r"; }

section "two from: A and B behind 203.0.113.1, C not translated"
a0=$(sendseen $T-a 10.0.0.10); b0=$(sendseen $T-b 10.1.0.10); c0=$(sendseen $T-c 10.2.0.10)
info "WAN saw: A [$a0]  B [$b0]  C [$c0]"
[[ "$a0" == "203.0.113.1 "*" echo" ]] && pass "A (first from) is translated, and answered" || fail "A: $a0"
[[ "$b0" == "203.0.113.1 "*" echo" ]] && pass "B (second from) is translated, and answered" || fail "B: $b0 (the second from must not replace the first)"
[[ "$c0" == "10.2.0.10 5000 echo" ]] && pass "C (not in the rule) leaves as itself" || fail "C: $c0"
pa=$(echo "$a0" | awk '{print $2}'); pb=$(echo "$b0" | awk '{print $2}')

section "set ... from 10.2.0.0/24: the plan names it, C is translated, B keeps its port"
rc "$SOCK" set nat masquerade lan from 10.2.0.0/24 >/dev/null 2>&1
rc "$SOCK" show diff >"$RUNDIR/plan-add.out" 2>&1
grep -q "masquerade lan from +10.2.0.0/24" "$RUNDIR/plan-add.out" && pass "the plan says masquerade lan gains 10.2.0.0/24" ||
	fail "the plan does not name the added prefix: $(tr '\n' ' ' <"$RUNDIR/plan-add.out" | head -c 300)"
expect_ok "committed" rc "$SOCK" commit
# B first: its port ($pb) is not its own source port, so only a kept session
# gives it back; a store built afresh would give B the free 5000.
b1=$(sendseen $T-b 10.1.0.10); c1=$(sendseen $T-c 10.2.0.10); a1=$(sendseen $T-a 10.0.0.10)
info "WAN saw: B [$b1]  C [$c1]  A [$a1]"
[ "$pb" != 5000 ] && [ "$b1" = "203.0.113.1 $pb echo" ] && pass "B keeps its external port across the commit ($pb)" || fail "B: $b1, had port $pb"
[[ "$c1" == "203.0.113.1 "*" echo" ]] && pass "C is translated after the commit" || fail "C: $c1"
[ "$a1" = "203.0.113.1 $pa echo" ] && pass "A keeps its external port ($pa)" || fail "A: $a1, had port $pa"

section "a hairpin between the two ranges: A reaches B at B's mapping"
listen_b "$RUNDIR/hairpin.log"
udpto $T-a 10.0.0.10 5000 203.0.113.1 "$pb"
wait $BL 2>/dev/null
if grep -q "^got 203.0.113.1 $pa\$" "$RUNDIR/hairpin.log"; then pass "A (10.0.0.0/24) reached B (10.1.0.0/24) at 203.0.113.1:$pb, seen as A's external 203.0.113.1:$pa"
else fail "hairpin from A to B's mapping: $(cat "$RUNDIR/hairpin.log")"; fi

section "delete ... from 10.1.0.0/24: B's sessions end, B leaves as itself, its old mapping is closed"
bsess() { api "$SOCK" http://x/v1/state/nat/sessions | python3 -c "
import json,sys
r=json.load(sys.stdin)['result']; ss=r if isinstance(r,list) else (r.get('sessions') or [])
print(sum(1 for x in ss if x.get('inside','').startswith('10.1.0.10:')))"; }  # B as the inside host (A's hairpin has B as its remote)
n0=$(bsess)
[ "${n0:-0}" -ge 1 ] && pass "B has $n0 session(s) before the commit" || fail "B has no session to end ($n0)"
expect_ok "removed with delete ... from" rc "$SOCK" delete nat masquerade lan from 10.1.0.0/24
expect_ok "committed" rc "$SOCK" commit
n1=$(bsess)
[ "$n1" = 0 ] && pass "the commit ended B's sessions" || fail "B still has $n1 session(s) after the commit"
# The remote B's session was for, then another: neither reaches B.
for rp in 6000 6001; do
	listen_b "$RUNDIR/b-$rp.log"
	udpto $T-w 203.0.113.2 $rp 203.0.113.1 "$pb"
	wait $BL 2>/dev/null
	if grep -q '^none$' "$RUNDIR/b-$rp.log"; then pass "a packet from 203.0.113.2:$rp to B's old mapping (203.0.113.1:$pb) does not reach B"
	else fail "203.0.113.2:$rp reached B through its removed range's mapping: $(cat "$RUNDIR/b-$rp.log")"; fi
done
b2=$(sendseen $T-b 10.1.0.10)
info "WAN saw: B [$b2]"
[[ "$b2" == "10.1.0.10 5000"* ]] && pass "B's new packets leave as itself once its prefix is removed" || fail "B: $b2"
a2=$(sendseen $T-a 10.0.0.10)
[ "$a2" = "203.0.113.1 $pa echo" ] && pass "A still has its port ($pa)" || fail "A: $a2, had $pa"

section "the same prefixes in another order: no NAT change"
cand() { api "$SOCK" http://x/v1/config/candidate | python3 -c "import json,sys; print(json.load(sys.stdin)['result']['text'])"; }
expect_ok "deleted the rule in the candidate" rc "$SOCK" delete nat masquerade lan
expect_ok "set from 10.2.0.0/24 first" rc "$SOCK" set nat masquerade lan from 10.2.0.0/24
expect_ok "set from 10.0.0.0/24 second" rc "$SOCK" set nat masquerade lan from 10.0.0.0/24
expect_ok "set the to" rc "$SOCK" set nat masquerade lan to 203.0.113.1
cand | grep -q "from 10.2.0.0/24; from 10.0.0.0/24;" && pass "the candidate has the two prefixes in the other order" ||
	fail "the candidate is not reordered: $(cand | grep masquerade)"
if rc "$SOCK" show diff >"$RUNDIR/plan-reorder.out" 2>&1 && [ -s "$RUNDIR/plan-reorder.out" ]; then
	if grep -qiE '(^|[^a-z])nat' "$RUNDIR/plan-reorder.out"; then fail "a reorder shows a NAT change: $(tr '\n' ' ' <"$RUNDIR/plan-reorder.out" | head -c 300)"
	else pass "a reorder of the from list is no NAT change in the plan"; fi
else
	fail "show diff failed or said nothing: $(head -c 200 "$RUNDIR/plan-reorder.out")"
fi
rc "$SOCK" discard >/dev/null 2>&1

section "the typed JSON: from is a string for one prefix, an array for several"
jfrom() { api "$SOCK" "http://x/v1/config/active?format=json" | python3 -c "
import json, sys
print(json.dumps(json.load(sys.stdin)['result']['config']['nat']['masquerade']['lan']['from']))"; }
jf=$(jfrom); info "from now: $jf"
[ "$jf" = '["10.0.0.0/24", "10.2.0.0/24"]' ] && pass "two prefixes: an array" || fail "two prefixes: $jf"
rc "$SOCK" delete nat masquerade lan from 10.2.0.0/24 >/dev/null 2>&1; rc "$SOCK" commit >/dev/null 2>&1
jf=$(jfrom); info "from now: $jf"
[ "$jf" = '"10.0.0.0/24"' ] && pass "one prefix: a string, as before from was a list" || fail "one prefix: $jf"

section "to given twice: refused at commit, tolerated at boot"
# The candidate's last to differs from the one in force, so a last-wins
# acceptance would show; the candidate is compared whole, before and after.
mkconf "from 10.0.0.0/24; to 203.0.113.1; to 203.0.113.9;" >"$RUNDIR/twice-put.conf"
c0=$(cand)
code=$(api "$SOCK" -o "$RUNDIR/put.out" -w '%{http_code}' -X PUT --data-binary @"$RUNDIR/twice-put.conf" "http://x/v1/config/candidate")
[ "$code" = 400 ] && grep -q "to: given twice in masquerade lan (first on line" "$RUNDIR/put.out" &&
	pass "a candidate with to twice is refused (400), naming both lines" || fail "candidate with to twice: $code $(head -c 300 "$RUNDIR/put.out")"
c1=$(cand)
[ -n "$c0" ] && [ "$c0" = "$c1" ] && pass "the candidate is as it was" || fail "the refused PUT changed the candidate"
mkconf "from 10.0.0.0/24; to 203.0.113.9; to 203.0.113.1;" >"$RUNDIR/twice.conf"
# Boot: a second daemon from the file, on its own socket. It must start, say
# which line, and translate behind the last to.
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
SOCK2="$RUNDIR/${T}b.sock"
start_teraplane "$RUNDIR/twice.conf" "$SOCK2" || { fail "a config file with to twice did not boot"; finish; exit 1; }
pass "a config file with to twice boots"
grep -q "given twice" "$LASTLOG" && grep -q "to: given twice in masquerade lan" "$LASTLOG" && pass "the log names the repeat" ||
	fail "the log does not name the repeat: $(grep -i twice "$LASTLOG" | head -2)"
a3=$(sendseen $T-a 10.0.0.10)
[[ "$a3" == "203.0.113.1 "*" echo" ]] && pass "it uses the last to (203.0.113.1), as every release before" || fail "A after boot: $a3"

if grep -qE "^panic|^goroutine [0-9]+ " "$LASTLOG"; then fail "the daemon log has a panic or a stack"; else pass "no panic or stack in the daemon log"; fi
finish
