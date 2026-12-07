#!/usr/bin/env bash
# 273 - adversarial BGP: try to break the speaker. While a legitimate BIRD peer
# is up, an UNCONFIGURED host hammers the listener (:179 on the host stack) with
# garbage BGP messages (bad marker, bogus length, truncated header, junk type)
# and half-open "never send OPEN" connections. A misconfigured dead neighbor is
# also present. Throughout and after, the daemon must not panic, the mgmt socket
# stays responsive, and the legitimate session keeps working.
#
#   BIRD 10.0.0.10 (valid peer)   --veth-- e273i 10.0.0.1 (teraplane, BGP :179)
#   attacker 10.0.1.50 (uncfg'd)  --veth-- e273j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e273
SOCK="$RUNDIR/$T.sock"

section "Topology: a valid peer + an unconfigured attacker"
nsadd $T-r; nsadd $T-a
vlink ${T}i $T-r eth0
vlink ${T}j $T-a eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip addr add 192.0.2.1/24 dev eth0
innns $T-r ip route add default via 10.0.0.1
innns $T-a ip addr add 10.0.1.50/24 dev eth0
innns $T-a ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }
        neighbor 10.0.0.99 { peer-as 65099; }   # dead: no peer answers
    }
}
EOF
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as 65010;
    neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export filter { if net = 192.0.2.0/24 then accept; reject; }; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1   # warm the path to the listener
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
est()  { for i in $(seq 1 60); do bgp | grep -qE "10\.0\.0\.10.*ESTABLISHED" && return 0; sleep 0.5; done; return 1; }
have() { for i in $(seq 1 40); do rib | grep -qE "^192\.0\.2\.0/24[[:space:]]+bgp" && return 0; sleep 0.25; done; return 1; }

section "the legitimate peer converges"
est && pass "valid peer 10.0.0.10 ESTABLISHED" || { fail "valid peer never up"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail; }
have && pass "192.0.2.0/24 learned" || fail "route not learned"

section "attack the listener: garbage BGP + half-open connections"
# All abuse originates from 10.0.1.50, which is NOT a configured neighbor, so it
# exercises the accept + decode path with hostile input.
innns $T-a python3 - <<'PY'
import socket, time
TGT = ("10.0.0.1", 179)
def hit(payload, linger=0.0):
    try:
        s = socket.create_connection(TGT, timeout=2)
        if payload:
            s.sendall(payload)
        if linger:
            time.sleep(linger)
        s.close()
    except Exception:
        pass
# 1) garbage of many shapes, several rounds
garbage = [
    b"\x00"*19,                                   # all-zero header (bad marker)
    b"\xff"*16 + b"\x00\x13\x01" + b"\x00"*4,     # valid marker, type OPEN, but junk/short body
    b"\xff"*16 + b"\xff\xff\x05" + b"deadbeef",   # absurd length + bogus type 5
    b"\xff"*16 + b"\x00\x00\x00",                 # zero length
    b"not-bgp-at-all-just-some-random-bytes\n",   # totally unstructured
    bytes(range(256)),                            # every byte value
]
for _ in range(8):
    for g in garbage:
        hit(g)
# 2) rapid connect/close storm (accept-path churn)
for _ in range(100):
    hit(b"")
# 3) half-open: complete the handshake, never send OPEN, hold, then drop
for _ in range(5):
    hit(b"", linger=1.0)
print("attack done")
PY
pass "attacker ran garbage + storm + half-open without hanging"

section "the daemon shrugged it off"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after attack"; else pass "panics counter is zero"; fi
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket still responsive" || fail "management socket wedged"

section "the legitimate session is unharmed"
bgp | grep -qE "10\.0\.0\.10.*ESTABLISHED" && pass "valid peer still ESTABLISHED" || { est && pass "valid peer re-ESTABLISHED" || fail "valid peer lost"; }
have && pass "192.0.2.0/24 still learned" || fail "route lost after attack"
expect_ping "data plane through the router still works" $T-r 10.0.0.1

section "the misconfigured dead neighbor never established (and did not wedge anything)"
if bgp | grep -qE "10\.0\.0\.99.*ESTABLISHED"; then fail "dead neighbor somehow ESTABLISHED"; else pass "dead neighbor 10.0.0.99 not ESTABLISHED (as expected)"; fi

finish
