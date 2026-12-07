#!/usr/bin/env bash
# 420 — application-aware forwarding, on the wire (docs/DESIGN-IBF.md).
#
# The operator's goal, in one sentence and one config statement:
#
#     Netflix goes over the cheap uplink; everything else uses the primary one.
#
#     term netflix { application netflix; forward cheap-transit; }
#
# What makes this hard is that nobody knows a flow is Netflix when its first
# packet arrives. So the decision BINDS LATE: the flow takes the ordinary path
# until nDPI settles the question, then moves ONCE and is pinned there. This lab
# watches that happen to a single TCP connection, on two uplinks, packet by
# packet.
#
#   lan 10.0.0.10 ─ e420l  teraplane  e420p ── ISP primary 198.51.100.2 ─┐
#                                 e420c ── ISP cheap   203.0.113.2 ──┴─ server 100.100.0.10
#
# Both uplinks route on to ONE server, so the destination is the same host on
# either path and the TCP connection survives the move. That is only true
# because this is routed multi-homing with no NAT on either egress — which is
# exactly the scope the feature is validated for, and why a NATed egress under
# an application term is a commit error rather than a footnote.
#
# The traffic is a real TCP connection carrying an HTTP request with
# `Host: netflix.com`. nDPI's own host table maps that name to NetFlix, so this
# exercises the shipped classifier rather than a lab-local override.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-240}"
source "$(dirname "$0")/../lib/common.sh"
# A build without a classifier would assert nothing here, so it SKIPs rather
# than passing hollowly (the house rule from README).
#
# Note the harness rebuilds teraplane before every scenario with a plain `go build`,
# which has no classifier in it — so this lab needs the prebuilt escape hatch:
#
#     make build NDPI=static
#     E2E_PREBUILT=1 make TEST_TIMEOUT=240 420-ibf-application-steering
if ! grep -qa ndpi_finalize_initialization "$TERAPLANE" 2>/dev/null; then
	echo "SKIP: teraplane has no classifier. Run:  make build NDPI=static && E2E_PREBUILT=1 make 420-ibf-application-steering"
	exit $E2E_SKIP
fi
T=e420
SOCK="$RUNDIR/$T.sock"

section "Topology: a LAN, two uplinks, and one server behind both of them"
nsadd $T-l; nsadd $T-p; nsadd $T-c; nsadd $T-s
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0
innns $T-l ip route add default via 10.0.0.1
IMAC=$(cat /sys/class/net/${T}l/address)

vlink ${T}p $T-p eth0
innns $T-p ip addr add 198.51.100.2/24 dev eth0
vlink ${T}c $T-c eth0
innns $T-c ip addr add 203.0.113.2/24 dev eth0

# The server segment: one bridge both uplinks and the server hang off, so the
# server is genuinely reachable through either.
BR=${T}br
ip link del $BR 2>/dev/null
ip link add $BR type bridge; ip link set $BR up
_LINK+=("$BR")
srvport() { # <root-if> <ns> <addr/len>
	ip link add "$1" type veth peer name eth1 netns "$2"
	ip link set "$1" up; ip link set "$1" master $BR
	ethtool -K "$1" tx off rx off >/dev/null 2>&1
	innns "$2" ip link set eth1 up
	innns "$2" ethtool -K eth1 tx off rx off >/dev/null 2>&1
	innns "$2" ip addr add "$3" dev eth1
	_LINK+=("$1")
}
srvport ${T}ps $T-p 100.100.0.1/24
srvport ${T}cs $T-c 100.100.0.2/24
ip link add ${T}ss type veth peer name eth0 netns $T-s
ip link set ${T}ss up; ip link set ${T}ss master $BR
ethtool -K ${T}ss tx off rx off >/dev/null 2>&1
_LINK+=("${T}ss")
innns $T-s ip link set eth0 up
innns $T-s ethtool -K eth0 tx off rx off >/dev/null 2>&1
innns $T-s ip addr add 100.100.0.10/24 dev eth0

# Both uplinks are routers: they forward to the server and back to the LAN.
for u in p c; do
	innns $T-$u sysctl -qw net.ipv4.ip_forward=1
done
innns $T-p ip route add 10.0.0.0/24 via 198.51.100.1
innns $T-c ip route add 10.0.0.0/24 via 203.0.113.1
# The server answers through the primary uplink whichever way traffic arrived.
# Asymmetric return is fine and expected here: a forwarding policy steers the
# FORWARD direction only, which is exactly what makes the reply path stable.
innns $T-s ip route add default via 100.100.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows { enable; }
    dpi { enable; packet-budget 16; classify-timeout 5; }
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; forwarding-policy egress; }
    ${T}p { driver afpacket; address 198.51.100.1/24; }
    ${T}c { driver afpacket; address 203.0.113.1/24; }
}
routing {
    table main {
        # The ordinary route to the server is via the PRIMARY uplink, so
        # "everything else" has somewhere to go without the policy's help.
        route 100.100.0.0/24 { next-hop 198.51.100.2; }
    }
}
forwarding {
    group cheap-transit { member isp-c { next-hop 203.0.113.2; } }
    group primary       { member isp-p { next-hop 198.51.100.2; } }
    policy egress {
        term netflix { application netflix; forward cheap-transit; }
        term rest    { forward primary; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-p ping -c1 -W1 198.51.100.1 >/dev/null 2>&1
innns $T-c ping -c1 -W1 203.0.113.1 >/dev/null 2>&1

fwd() { rc "$SOCK" show forwarding 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
flows() { rc "$SOCK" show flows 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "the classifier knows Netflix, and the policy compiled against it"
expect_show "the running classifier lists NetFlix" "$SOCK" "[Nn]et[Ff]lix" -- show applications -known
expect_show "the application term is in the policy" "$SOCK" "app netflix" -- show forwarding
expect_show "and the group it steers into" "$SOCK" "cheap-transit" -- show forwarding

section "before it is identified, an unidentified flow takes the primary uplink"
# explain answers both halves of the question without sending anything.
out=$(rc "$SOCK" explain forwarding ${T}l 10.0.0.10 100.100.0.10 tcp 80 -sport 40001 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
printf '%s' "$out" | grep -q "term rest matched" \
	&& pass "explain: an unclassified flow matches the default term" \
	|| { fail "explain did not model the pre-classification decision"; printf '%s\n' "$out" | sed 's/^/  /'; }
out=$(rc "$SOCK" explain forwarding ${T}l 10.0.0.10 100.100.0.10 tcp 80 -sport 40001 -application netflix 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
printf '%s' "$out" | grep -q "term netflix matched" \
	&& pass "explain -application netflix: the same flow, once identified, takes the netflix term" \
	|| { fail "explain could not model the post-classification decision"; printf '%s\n' "$out" | sed 's/^/  /'; }

# --- the wire ------------------------------------------------------------------
# A python HTTP-ish server on the server namespace: accept, read, and keep the
# connection open so the client can keep sending after classification.
innns $T-s python3 - >/dev/null 2>&1 <<'EOPY' &
import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("100.100.0.10", 80)); s.listen(8)
s.settimeout(60)
conns = []
end = time.time() + 55
while time.time() < end:
    try:
        c, _ = s.accept()
        c.setblocking(False)
        conns.append(c)
    except Exception:
        pass
    for c in list(conns):
        try:
            c.recv(65536)
        except Exception:
            pass
EOPY
SRVPID=$!; _PIDS+=($SRVPID)
sleep 1

caps() { # <tag>
	CP="$RUNDIR/p$1.pcap"; CC="$RUNDIR/c$1.pcap"
	ip netns exec $T-p tcpdump -ln -i eth0 -w "$CP" "tcp and host 100.100.0.10" >/dev/null 2>&1 & QP=$!
	ip netns exec $T-c tcpdump -ln -i eth0 -w "$CC" "tcp and host 100.100.0.10" >/dev/null 2>&1 & QC=$!
	sleep 0.6
}
endcaps() { # <sport>  -> NP / NC = packets of that flow seen on each uplink
	sleep 0.8; kill $QP $QC 2>/dev/null; wait $QP $QC 2>/dev/null
	f() { tcpdump -nr "$1" 2>/dev/null | grep -c "10\.0\.0\.10\.$2 >"; }
	NP=$(f "$CP" "$2"); NC=$(f "$CC" "$2")
}

section "phase 1: the connection opens and is identified — on the primary uplink"
caps 1
innns $T-l python3 - >/dev/null 2>&1 <<'EOPY' &
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.0.0.10", 40001))
s.connect(("100.100.0.10", 80))
# The request that identifies the flow. It is forwarded by the decision the
# flow ALREADY has, which is the whole point of late binding.
s.sendall(b"GET / HTTP/1.1\r\nHost: netflix.com\r\nUser-Agent: teraplane-e2e\r\n\r\n")
time.sleep(2)
# Everything from here should be leaving by the cheap uplink.
for i in range(120):
    try:
        s.sendall(b"x" * 200)
    except OSError:
        break
    time.sleep(0.2)
s.close()
EOPY
CLIENT=$!; _PIDS+=($CLIENT)
sleep 1.2
endcaps 1 40001
info "opening packets: primary=$NP cheap=$NC"
[ "$NP" -ge 2 ] && pass "the connection opened on the primary uplink, unidentified ($NP packets)" \
	|| fail "the opening packets did not take the default path (primary=$NP cheap=$NC)"
[ "$NC" -eq 0 ] && pass "and nothing went to the cheap uplink before it was identified" \
	|| fail "$NC packets took the application's uplink before the application was known"

section "the classifier names it, and the flow moves"
ok=""; for i in $(seq 1 40); do flows | grep -qi "netflix" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "the flow is identified as netflix" \
	|| { fail "the flow was never classified"; flows | head -5 | sed 's/^/  /'; }
expect_show "show flows names the member it moved to" "$SOCK" \
	"[Nn]et[Ff]lix.*cheap-transit/isp-c" -- show flows

caps 2
sleep 2.5
endcaps 2 40001
info "after identification: primary=$NP cheap=$NC"
[ "$NC" -ge 3 ] && pass "the SAME connection is now leaving by the cheap uplink ($NC packets)" \
	|| fail "the identified flow did not move to the application's uplink (cheap=$NC)"
[ "$NP" -eq 0 ] && pass "and nothing more went to the primary: it moved once, it did not flap" \
	|| fail "$NP packets went back to the primary uplink — the flow is oscillating"

section "it stays there"
caps 3
sleep 2
endcaps 3 40001
info "still later: primary=$NP cheap=$NC"
[ "$NC" -ge 3 ] && pass "the connection is still running on the cheap uplink ($NC packets)" \
	|| fail "the flow stopped; a later window with no traffic proves nothing (cheap=$NC)"
[ "$NP" -eq 0 ] && pass "and still nothing on the primary: pinned, not flapping" \
	|| fail "the flow drifted back to the primary ($NP packets)"

section "a flow that is NOT netflix never leaves the primary uplink"
caps 4
innns $T-l python3 - >/dev/null 2>&1 <<'EOPY' &
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.0.0.10", 40002))
s.connect(("100.100.0.10", 80))
s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: teraplane-e2e\r\n\r\n")
for i in range(40):
    try:
        s.sendall(b"y" * 200)
    except OSError:
        break
    time.sleep(0.15)
s.close()
EOPY
_PIDS+=($!)
sleep 3.5
endcaps 4 40002
info "the other flow: primary=$NP cheap=$NC"
[ "$NP" -ge 5 ] && pass "a flow that is not netflix stays on the primary uplink ($NP packets)" \
	|| fail "the unrelated flow did not use the primary uplink (primary=$NP)"
[ "$NC" -eq 0 ] && pass "and never touches the cheap one" \
	|| fail "$NC packets of an unrelated flow took the application's uplink"

section "the counters say what happened"
out=$(fwd)
printf '%s' "$out" | grep -qE "re-steered by application: [1-9]" \
	&& pass "the move is counted as an application re-steer" \
	|| { fail "the re-steer was not counted"; printf '%s\n' "$out" | tail -6 | sed 's/^/  /'; }
printf '%s' "$out" | grep -qE "flows re-decided: 0" \
	&& pass "and NOT as a re-decision: nothing failed, the policy worked" \
	|| { fail "an application re-steer was counted as a failure"; printf '%s\n' "$out" | tail -6 | sed 's/^/  /'; }
printf '%s' "$out" | grep -qE "netflix.*[[:space:]][1-9]" \
	&& pass "the netflix term reports the flow it decided" \
	|| { fail "the application term shows no flows"; printf '%s\n' "$out" | sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
