#!/usr/bin/env bash
# 577 - when a connection is established: after a packet of it, in either
# direction, has passed the forwarding filters.
#
# `system flows`, a forwarding policy or a stateful input filter makes a flow
# record of a packet before anything on the way out has looked at it. The record
# alone does not make a packet established at an output filter: the first packet
# of an unsolicited connection has one and is refused.
#
#   in  192.0.2.10 - e577a  teraplane  e577b - out 203.0.113.10
#
#   1. two-sided output filters: `lan-out` (towards in) established only,
#      `wan-out` (towards out) new and established, `system flows` on
#   2. the same on four workers, with the two directions of one conversation
#      free to arrive on different ones
#   3. a static port forward to `in`, with `lan-out` permitting new
#      connections to the published port only
#   4. `lan-out` permits invalid packets as well, so that connections go on
#      after the table was lost: a bare ACK is let through and opens nothing
#   5. input filters only, the pattern of the documentation
#
# Both hosts are asked what they received; the counters only say why.
source "$(dirname "$0")/../lib/common.sh"
T=e577
IN=192.0.2.10 OUT=203.0.113.10
Q=4

# udpd.py: a UDP host. It binds a range of ports, logs what arrives as
# "port source sport text", and sends "port dst dport text" lines it reads from
# a fifo, from that bound port.
cat >"$RUNDIR/udpd.py" <<'PY'
import os, selectors, socket, sys
ip, lo, hi, fifo, log = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], open(sys.argv[5], "a", buffering=1)
sel, socks = selectors.DefaultSelector(), {}
for p in range(lo, hi + 1):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, p))
    socks[p] = s
    sel.register(s, selectors.EVENT_READ, p)
f = os.open(fifo, os.O_RDWR)
sel.register(f, selectors.EVENT_READ, None)
print("up", file=log)
buf = b""
while True:
    for key, _ in sel.select():
        if key.data is not None:
            data, (src, sport) = key.fileobj.recvfrom(2048)
            print(key.data, src, sport, data.decode(), file=log)
            continue
        buf += os.read(f, 65536)
        *lines, buf = buf.split(b"\n")
        for line in lines:
            port, dst, dport, text = line.decode().split(" ", 3)
            socks[int(port)].sendto(text.encode(), (dst, int(dport)))
PY

# udp_host <ns> <ip> <name>: ports 5000-5063 there; <name>.log is what it got.
udp_host() {
	mkfifo "$RUNDIR/$3.fifo"
	ip netns exec "$1" python3 "$RUNDIR/udpd.py" "$2" 5000 5063 "$RUNDIR/$3.fifo" "$RUNDIR/$3.log" &
	_PIDS+=("$!")
	wait_for 5 test -s "$RUNDIR/$3.log" || fail "the UDP host $3 did not start"
}
# udp <name> <port> <dst> <dport> <text>
udp() { echo "$2 $3 $4 $5" >"$RUNDIR/$1.fifo"; }
got() { grep -cE "$2" "$RUNDIR/$1.log"; }
got_n() { [ "$(got "$1" "$2")" -ge "$3" ]; }
# expect_got <desc> <name> <regex> <n> / expect_not <desc> <name> <regex>
expect_got() {
	wait_for 3 got_n "$2" "$3" "$4"
	local n; n=$(got "$2" "$3")
	[ "$n" = "$4" ] && pass "$1" || fail "$1: received $n, want $4"
}
expect_not() {
	sleep 0.5
	local n; n=$(got "$2" "$3")
	[ "$n" = 0 ] && pass "$1" || fail "$1: received $n, want none"
}
# prime <socket> [<term>...]: one datagram from in to out and its answer, each
# waited for. Then both hosts and teraplane have the addresses of their
# neighbors: a packet that needs one that is not there yet is dropped, which on a
# loaded box is the first ones of a burst. It has ports of its own, 5062 and
# 5063, and expect_hits counts the terms named here from after it.
declare -A BASE
PRIMED=0
answered() { # <from> <port> <dst> <dport> <to>
	udp "$1" "$2" "$3" "$4" "prime$PRIMED"
	wait_for 1 got_n "$5" "prime$PRIMED" 1
}
prime() {
	local sock=$1 term; shift
	PRIMED=$((PRIMED + 1))
	wait_for 15 answered in 5062 $OUT 5063 out && wait_for 15 answered out 5063 $IN 5062 in \
		|| fail "no datagram gets through in both directions before the test"
	for term in "$@"; do BASE[$term]=$(acl_hits "$sock" "$term"); done
}
expect_hits() { # <desc> <socket> <term> <want since prime>
	local n; n=$(acl_hits "$2" "$3"); n=$((n - ${BASE[$3]:-0}))
	[ "$n" = "$4" ] && pass "$1 ($3: $n)" || fail "$1: $3 matched $n packets, want $4"
}

expect_flow() { # <desc> <socket> <regex>
	local flows; flows=$(rc "$2" show flows 2>&1)
	grep -qE "$3" <<<"$flows" && pass "$1" || fail "$1: no line like '$3' in: $flows"
}
validation() { rc "$1" config validate 2>&1 | tr -s '\n ' ' '; } # teractl wraps a long warning
validate_says_nothing() { # <socket>
	local check; check=$(validation "$1")
	grep -q "configuration check succeeds" <<<"$check" && ! grep -qi "warning" <<<"$check" \
		&& pass "config validate has no warning" || fail "config validate says: $check"
}

section "Topology"
nsadd $T-in; nsadd $T-out
mqlink() { # <root-if> <ns>: a veth with Q queues each way
	ip link del "$1" 2>/dev/null
	ip link add "$1" numrxqueues $Q numtxqueues $Q type veth peer name eth0 netns "$2" numrxqueues $Q numtxqueues $Q
	_LINK+=("$1")
	ip link set "$1" up; innns "$2" ip link set eth0 up
	ethtool -K "$1" tx off rx off >/dev/null 2>&1
	innns "$2" ethtool -K eth0 tx off rx off >/dev/null 2>&1
}
mqlink ${T}a $T-in
mqlink ${T}b $T-out
innns $T-in ip addr add $IN/24 dev eth0
innns $T-in ip route add default via 192.0.2.1
innns $T-out ip addr add $OUT/24 dev eth0
innns $T-out ip route add default via 203.0.113.1
udp_host $T-in $IN in
udp_host $T-out $OUT out
http_server $T-in $IN 8080 inside
http_server $T-in $IN 8081 private
http_server $T-out $OUT 8080 outside

# two_sided_conf <name> <driver statement> [<more terms for lan-out>]
two_sided_conf() {
	cat >"$RUNDIR/$1.conf" <<CONF
system { hostname $1; flows { enable; } }
interfaces {
    ${T}a { $2 address 192.0.2.1/24;   egress-acl lan-out; }
    ${T}b { $2 address 203.0.113.1/24; egress-acl wan-out; }
}
acl {
    filter lan-out {
        term lan-est { state established; action permit; }
        ${3:-}
        default-action deny;
    }
    filter wan-out {
        term wan-est { state established; action permit; }
        term wan-new { state new; action permit; }
        default-action deny;
    }
}
routing { table main { } }
CONF
}
stop_teraplane() { kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; }
reset_logs() { : >"$RUNDIR/in.log"; : >"$RUNDIR/out.log"; }

section "1. output filters on both sides: a refused opener stays refused"
two_sided_conf $T-one "driver afpacket;"
S="$RUNDIR/one.sock"
start_teraplane "$RUNDIR/$T-one.conf" "$S" || { fail "teraplane start"; finish; exit 1; }
innns $T-in ping -c1 -W1 192.0.2.1 >/dev/null 2>&1; innns $T-out ping -c1 -W1 203.0.113.1 >/dev/null 2>&1
started=$(grep "configuration note" "$LASTLOG")
grep -q "outputs that permit established connections only: ${T}a (egress-acl lan-out)" <<<"$started" && pass "the log says which output permits established connections only" \
	|| fail "no note about the established-only output filter: $started"
validate_says_nothing "$S"
prime "$S" lan-est
for i in 1 2 3; do udp out 5001 $IN 5002 "unsolicited"; sleep 0.1; done
expect_not "three unsolicited datagrams from outside do not arrive" in "unsolicited"
expect_noping "nor does a ping" $T-out $IN
expect_tcp_refused "nor does a TCP connection" $T-out $IN 8080
expect_hits "nothing was taken as established" "$S" lan-est 0
expect_flow "show flows has the refused datagrams as observed" "$S" "udp +$OUT:5001 +$IN:5002 .* observed "

section "1. a permitted opener and its replies"
prime "$S" lan-est wan-est wan-new
udp in 5003 $OUT 5004 "request"
expect_got "the request arrives outside" out "^5004 $IN 5003 request" 1
expect_hits "it was a new connection at the output" "$S" wan-new 1
expect_flow "show flows has it as admitted" "$S" "udp +$IN:5003 +$OUT:5004 .* admitted "
udp out 5004 $IN 5003 "answer"
expect_got "the answer arrives inside" in "^5003 $OUT 5004 answer" 1
expect_hits "the answer was established" "$S" lan-est 1
udp in 5003 $OUT 5004 "again"
expect_got "so does a second request" out "again" 1
expect_hits "which is established" "$S" wan-est 1
expect_ping "a ping out is answered" $T-in $OUT
expect_http "a TCP connection out works" $T-in "http://$OUT:8080/" outside

section "1. fixed ports on both sides, the outside first"
prime "$S"
udp out 5000 $IN 5000 "early"
expect_not "the outside's datagram does not arrive" in "early"
udp in 5000 $OUT 5000 "mine"
expect_got "the inside opens the same tuple" out "^5000 $IN 5000 mine" 1
udp out 5000 $IN 5000 "genuine"
expect_got "and gets its answer" in "^5000 $OUT 5000 genuine" 1
grep -q panic "$LASTLOG" && fail "panic in the daemon log" || pass "no panics"
stop_teraplane; reset_logs

section "2. the same on $Q workers"
two_sided_conf $T-four "driver afxdp; generic; queues $Q;"
S="$RUNDIR/four.sock"
if start_teraplane "$RUNDIR/$T-four.conf" "$S"; then
	sleep 1
	innns $T-in ping -c2 -W1 192.0.2.1 >/dev/null 2>&1; innns $T-out ping -c2 -W1 203.0.113.1 >/dev/null 2>&1
	# 64 conversations on fixed ports, each opened from outside, then from
	# inside, then answered.
	prime "$S"
	for p in $(seq 5000 5063); do udp out $p $IN $p "early"; done
	expect_not "64 openers from outside: none arrives" in "early"
	prime "$S" wan-new
	for p in $(seq 5000 5063); do udp in $p $OUT $p "mine"; done
	expect_got "64 openers from inside on the same tuples: all arrive" out "mine" 64
	prime "$S" lan-est
	for p in $(seq 5000 5063); do udp out $p $IN $p "genuine"; done
	expect_got "64 answers: all arrive" in "genuine" 64
	expect_hits "each opener was new once" "$S" wan-new 64
	expect_hits "each answer was established" "$S" lan-est 64
	busy=$(rc "$S" -json show workers 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin); w=d if isinstance(d,list) else d.get('workers',[]); print(sum(1 for x in w if x.get('rxPackets',x.get('rx',0))>0))" 2>/dev/null)
	[ "${busy:-0}" -ge 2 ] && pass "the conversations were spread over workers ($busy of $Q)" || fail "one worker saw everything: this proved nothing (${busy:-0} busy)"
	expect_http "a TCP connection out works" $T-in "http://$OUT:8080/" outside
	expect_tcp_refused "a TCP connection in does not" $T-out $IN 8080
	grep -q panic "$LASTLOG" && fail "panic in the daemon log" || pass "no panics"
	stop_teraplane
else
	fail "teraplane start on $Q workers"
fi
reset_logs

section "3. a static forward through a stateful output filter"
cat >"$RUNDIR/nat.conf" <<CONF
system { hostname $T-nat; flows { enable; } }
interfaces {
    ${T}a { driver afpacket; address 192.0.2.1/24;   nat inside;  egress-acl lan-out; }
    ${T}b { driver afpacket; address 203.0.113.1/24; nat outside; egress-acl wan-out; }
}
nat {
    port-forward web     { protocol tcp; external 203.0.113.1 port 80; internal $IN port 8080; }
    port-forward private { protocol tcp; external 203.0.113.1 port 81; internal $IN port 8081; }
}
acl {
    filter lan-out {
        term lan-est { state established; action permit; }
        term lan-web { state new; protocol tcp; destination-port 8080; action permit; }
        default-action deny;
    }
    filter wan-out {
        term wan-est { state established; action permit; }
        default-action deny;
    }
}
routing { table main { } }
CONF
S="$RUNDIR/nat.sock"
start_teraplane "$RUNDIR/nat.conf" "$S" || { fail "teraplane start with NAT"; finish; exit 1; }
check=$(validation "$S")
want="port-forward private translates TCP 203.0.113.1:81 to $IN:8081; egress-acl lan-out on ${T}a has no permit for new TCP connections to $IN:8081"
grep -qF "$want" <<<"$check" && pass "config validate names the forward that the output filter refuses" || fail "config validate says: $check"
grep -qF "port-forward web" <<<"$check" && fail "and the one it permits: $check" || pass "and not the one it permits"
logged=$(grep -cF "$want" "$LASTLOG")
[ "$logged" = 1 ] && pass "so does the log, once" || fail "the log has it $logged times"
expect_http "the published server answers" $T-out "http://203.0.113.1:80/" inside
n=$(acl_hits "$S" lan-web)
[ "$n" -ge 1 ] && pass "its connection was a new one at the inside output ($n)" || fail "lan-web matched nothing: the connection was let in as established"
expect_http "the other server is listening" $T-in "http://$IN:8081/"
expect_tcp_refused "a forward the output filter does not permit is refused" $T-out 203.0.113.1 81
expect_tcp_refused "a connection the inside opens is refused at the established-only outside" $T-in $OUT 8080
stop_teraplane; reset_logs

section "4. a connection that is picked up opens nothing"
two_sided_conf $T-resume "driver afpacket;" "term lan-resume { state invalid; action permit; }"
S="$RUNDIR/resume.sock"
start_teraplane "$RUNDIR/$T-resume.conf" "$S" || { fail "teraplane start with a filter that permits invalid"; finish; exit 1; }
innns $T-in ping -c1 -W1 192.0.2.1 >/dev/null 2>&1; innns $T-out ping -c1 -W1 203.0.113.1 >/dev/null 2>&1
cat >"$RUNDIR/ack.py" <<'PY'
# One TCP segment with an ACK and nothing before it, by a raw socket.
import socket, struct, sys
src, sport, dst, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
tcp = struct.pack("!HHIIBBHHH", sport, dport, 1000, 2000, 5 << 4, 0x10, 1024, 0, 0)
sum_ = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcp)) + tcp
s = sum(struct.unpack("!%dH" % (len(sum_) // 2), sum_))
s = (s >> 16) + (s & 0xffff)
s = ~(s + (s >> 16)) & 0xffff
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
sock.bind((src, 0))
sock.sendto(tcp[:16] + struct.pack("!H", s) + tcp[18:], (dst, 0))
PY
cat >"$RUNDIR/connect.py" <<'PY'
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(3)
s.bind((sys.argv[1], int(sys.argv[2])))
try:
    s.connect((sys.argv[3], int(sys.argv[4])))
except OSError:
    sys.exit(1)
PY
expect_http "the server is listening" $T-in "http://$IN:8080/"
prime "$S" lan-est lan-resume
innns $T-out python3 "$RUNDIR/ack.py" $OUT 6000 $IN 8080
sleep 0.5
expect_hits "a bare ACK from outside is let through" "$S" lan-resume 1
expect_flow "show flows has the connection as picked up" "$S" "tcp +$OUT:6000 +$IN:8080 .* pickup "
expect_fail "a connection from that port to that server is refused" innns $T-out python3 "$RUNDIR/connect.py" $OUT 6000 $IN 8080
expect_hits "its SYN was not taken as established" "$S" lan-est 0
expect_http "a TCP connection out works" $T-in "http://$OUT:8080/" outside
stop_teraplane; reset_logs

section "5. input filters only"
cat >"$RUNDIR/input.conf" <<CONF
system { hostname $T-input; }
interfaces {
    ${T}a { driver afpacket; address 192.0.2.1/24;   ingress-acl lan-in; }
    ${T}b { driver afpacket; address 203.0.113.1/24; ingress-acl wan-in; }
}
acl {
    filter lan-in {
        term in-new { state new; action permit; }
        term in-est { state established; action permit; }
        default-action deny;
    }
    filter wan-in {
        term back-est { state established; action permit; }
        default-action deny;
    }
}
routing { table main { } }
CONF
S="$RUNDIR/input.sock"
start_teraplane "$RUNDIR/input.conf" "$S" || { fail "teraplane start with input filters"; finish; exit 1; }
prime "$S"
expect_ping "a ping out is answered" $T-in $OUT
expect_http "a TCP connection out works" $T-in "http://$OUT:8080/" outside
udp in 5003 $OUT 5004 "request"
expect_got "a datagram arrives outside" out "^5004 $IN 5003 request" 1
udp out 5004 $IN 5003 "answer"
expect_got "its answer arrives inside" in "^5003 $OUT 5004 answer" 1
udp out 5001 $IN 5002 "unsolicited"
expect_not "an unsolicited datagram does not" in "unsolicited"
expect_tcp_refused "nor does a TCP connection" $T-out $IN 8080
validate_says_nothing "$S"
finish
