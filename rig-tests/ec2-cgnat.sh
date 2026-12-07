#!/usr/bin/env bash
# Carrier-grade NAT on the EC2 pair, the way the docs describe it
# (configuration/cgnat and configuration/pcp), with the outside leg on a real
# ENA NIC instead of a veth.
#
#   host A (the CGN)                                        host B (the internet)
#   ┌───────────────────────────────────────────┐
#   │ sub1 100.64.0.11 ┐                        │
#   │ sub2 100.64.0.12 ├ veth ─ cgbr ─ cgin     │
#   │ sub3 100.64.0.13 ┘   (afpacket, nat inside)
#   │                    100.64.0.1/24          │
#   │                                           │           ens6 10.0.2.196 (kernel)
#   │ ens7 AF_XDP 10.0.2.62/24  nat outside  ───┼── VPC ──►  udp/tcp responders
#   │ pool cgn { address 10.0.2.62; }           │
#   └───────────────────────────────────────────┘
#
# The pool address is ens7's OWN ENI address, and that is not a shortcut: the
# VPC drops any frame whose source address is not assigned to the sending ENI,
# so a CGN on EC2 can only translate behind an address the ENI owns. It is also
# the honest shape for this box -- one public address, a subscriber population
# sharing its ports.
#
# Usage: SSHPASS=... [A=root@a B=root@b] bash rig-tests/ec2-cgnat.sh [phase...]
#   phases: up basic eim eif quota det pcp perf down   (default: all but perf)
#
# The management ENI carries this ssh session; it is NEVER named here, and the
# wrappers refuse any command that names it.
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
BIN=${BIN:-/root/tp/teraplane}
RC=${RC:-/root/tp/teractl}
PCPC=${PCPC:-/root/tp/pcpc}
SOCK=/root/tp/cgn.sock
CONF=/root/tp/cgn.conf
LOG=/root/tp/cgn.log
ODEV=${ODEV:-ens7}          # A: the outside leg (dataplane, AF_XDP)
BDEV=${BDEV:-ens6}          # B: the internet leg (kernel)
QA=${QA:-4}                 # A: queues on the outside port
NSUB=${NSUB:-3}             # subscribers
MTU=${MTU:-1500}            # <= 3502 or ENA refuses a native XDP program
SECS=${SECS:-10}
PHASES=${*:-up basic eim eif quota det pcp down}
: "${SSHPASS:?export SSHPASS=<password>}"
SSH="sshpass -e ssh -q -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8"
EV=${EV:-/tmp/ec2-cgn-ev}; mkdir -p "$EV"

pass=0; fail=0
ok()   { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad()  { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
info() { echo "  .... $*"; }
note() { echo -e "  \033[1;33mNOTE\033[0m $*"; }
sec()  { echo -e "\n\033[1;36m== $* ==\033[0m"; }
refuse() { case "$*" in *ens5*|*00:05.0*) echo "REFUSED: a command named the management interface: $*" >&2; exit 99;; esac; }
a() { refuse "$*"; $SSH "$A" "$@"; }
b() { refuse "$*"; $SSH "$B" "$@"; }
ash() { local s; s=$(cat); refuse "$s"; printf '%s\n' "$s" | $SSH "$A" bash -s; }
bsh() { local s; s=$(cat); refuse "$s"; printf '%s\n' "$s" | $SSH "$B" bash -s; }
rc()  { a "$RC -socket $SOCK $*"; }
# insub N cmd...: run a command in subscriber N's namespace on A
insub() { local n=$1; shift; a "ip netns exec sub$n $*"; }

AOUT=$(a "ip -br addr show $ODEV | awk '{print \$3}' | cut -d/ -f1" 2>/dev/null)
BNET=$(b "ip -br addr show $BDEV | awk '{print \$3}' | cut -d/ -f1" 2>/dev/null)
is_ip4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
is_ip4 "$AOUT" && is_ip4 "$BNET" || { echo "could not read the ENI addresses (A $ODEV='$AOUT', B $BDEV='$BNET')"; exit 1; }

# ---------------------------------------------------------------- config ----
# $1 = the cgnat rule body lines (so a phase can swap in deterministic mode,
# a quota, or the pcp block without re-deriving the rest).
conf_A() {
cat <<CONF
# EC2 host A: a carrier NAT whose outside leg is a real ENA port. The pool is
# the ENI's own address because the VPC will not carry a frame sourced from
# anything else.
system { hostname ec2-cgn; }
interfaces {
    $ODEV { driver afxdp; queues $QA; mtu $MTU; address $AOUT/24; nat outside; }
    cgin  { driver afpacket; mtu $MTU; address 100.64.0.1/24; nat inside; }
}
nat {
    pool cgn { address $AOUT; port-range 20000-40000; }
$1
    timeouts { udp ${2:-60}; tcp-established 300; }
}
routing { table main { } }
CONF
}

CG_DYN='    cgnat subs {
        from 100.64.0.0/24;
        pool cgn;
        max-sessions-per-subscriber 8192;
        max-ports-per-subscriber 512;
    }'
CG_QUOTA='    cgnat subs {
        from 100.64.0.0/24;
        pool cgn;
        max-ports-per-subscriber 4;
    }'
CG_DET='    cgnat subs {
        from 100.64.0.0/24;
        pool cgn;
        mode deterministic;
        ports-per-subscriber 64;
    }'
CG_PCP='    cgnat subs {
        from 100.64.0.0/24;
        pool cgn;
        max-ports-per-subscriber 512;
    }
    pcp {
        lifetime { minimum 120; maximum 3600; }
        max-mappings-per-subscriber 8;
    }'

# push <body>: write the config and (re)start the daemon with it
push() {
    conf_A "$1" "${2:-60}" | $SSH "$A" "cat > $CONF"
    # A backgrounded remote command has to go through `bash -s` on a pipe: given
    # as an ssh command argument the session never returns, because ssh waits on
    # the channel the daemon inherits.
    ash <<EOS
pkill -x $(basename $BIN) 2>/dev/null || true
sleep 1
cd /root/tp
setsid timeout -k 5 3600 $BIN -config $CONF -socket $SOCK -state-dir '' -log-level info > $LOG 2>&1 < /dev/null &
sleep 4
EOS
    a "test -S $SOCK" || { bad "daemon did not come up; last log:"; a "tail -20 $LOG"; return 1; }
    return 0
}

# ------------------------------------------------------------------- up ----
phase_up() {
    sec "up: subscribers on A, responders on B"
    ash <<EOS
set -e
pkill -x $(basename $BIN) 2>/dev/null || true
sleep 1
ip link del cgin 2>/dev/null || true
ip link del cgbr 2>/dev/null || true
# Deleting a namespace releases its veth asynchronously, so the root-side half
# can still be there when the next `ip link add` runs. Remove them by name and
# wait for the names to go, or the rebuild fails with "File exists".
for i in \$(seq 1 $NSUB); do ip netns del sub\$i 2>/dev/null || true; done
for i in \$(seq 1 $NSUB); do ip link del s\$i-h 2>/dev/null || true; done
for n in \$(seq 1 20); do
    ip -br link | grep -qE '^(cgin|cg-br|cgbr|s[0-9]+-h)' || break
    sleep 0.25
done
ip link add cgbr type bridge
ip link set cgbr type bridge stp_state 0 forward_delay 0
ip link set cgbr up
# the dataplane's inside port: an afpacket veth whose kernel end holds no address
ip link add cgin type veth peer name cg-br
ip link set cg-br master cgbr up
ip link set cgin up mtu $MTU
ethtool -K cgin tx off rx off >/dev/null 2>&1 || true
ethtool -K cg-br tx off rx off >/dev/null 2>&1 || true
for i in \$(seq 1 $NSUB); do
    ip netns add sub\$i
    ip link add s\$i-h type veth peer name eth0 netns sub\$i
    ip link set s\$i-h master cgbr up mtu $MTU
    ethtool -K s\$i-h tx off rx off >/dev/null 2>&1 || true
    ip netns exec sub\$i ip link set lo up
    ip netns exec sub\$i ip link set eth0 up mtu $MTU
    ip netns exec sub\$i ethtool -K eth0 tx off rx off >/dev/null 2>&1 || true
    ip netns exec sub\$i ip addr add 100.64.0.1\$i/24 dev eth0
    ip netns exec sub\$i ip route add default via 100.64.0.1
done
echo "subscribers: \$(ip netns list | tr '\n' ' ')"
EOS
    [ $? = 0 ] && ok "A: bridge, inside port and $NSUB subscriber namespaces" || { bad "A: topology"; return 1; }

    # B is the internet: a UDP responder that reports the source it sees, and a
    # TCP listener. Both on the ENI the VPC wire reaches.
    bsh <<'EOS'
set -e
mkdir -p /root/tp/cgn
cat > /root/tp/cgn/responder.py <<'PY'
# UDP: reply "src=<ip>:<port>" to whoever asked, on every port given.
import socket, sys, threading
def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    while True:
        try:
            data, addr = s.recvfrom(2048)
        except Exception:
            return
        s.sendto(("src=%s:%d port=%d" % (addr[0], addr[1], port)).encode(), addr)
for p in [int(x) for x in sys.argv[1:]]:
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
PY
cat > /root/tp/cgn/send.py <<'PY'
# Send a UDP datagram from a chosen source port to a destination and print any
# reply. Used for the unsolicited-inbound (endpoint-independent filtering) test.
import socket, sys
sport = int(sys.argv[1]); dst = sys.argv[2]; dport = int(sys.argv[3])
msg = (sys.argv[4] if len(sys.argv) > 4 else "hello").encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", sport))
s.settimeout(3)
s.sendto(msg, (dst, dport))
try:
    d, a = s.recvfrom(2048)
    print("reply=%s from=%s:%d" % (d.decode(errors="replace"), a[0], a[1]))
except socket.timeout:
    print("reply=none")
PY
pkill -f 'cgn/responder.py' 2>/dev/null || true
sleep 0.5
setsid python3 /root/tp/cgn/responder.py 9990 9991 9992 >/root/tp/cgn/resp.log 2>&1 < /dev/null &
sleep 1
pgrep -f 'cgn/responder.py' >/dev/null && echo "responder up on 9990 9991 9992"
EOS
    [ $? = 0 ] && ok "B: UDP responders on 9990/9991/9992 (they report the source they see)" || { bad "B: responders"; return 1; }

    push "$CG_DYN" || return 1
    ok "A: daemon up with a dynamic cgnat rule behind $AOUT"
    a "$RC -socket $SOCK show interfaces" | sed 's/^/      /' | head -6
    insub 1 ping -c2 -W2 100.64.0.1 >/dev/null 2>&1 \
        && ok "sub1 reaches its gateway 100.64.0.1 through the inside port" \
        || bad "sub1 cannot reach the gateway"
}

# ---------------------------------------------------------------- basic ----
# Every subscriber egresses, and the remote sees the pool address with a port
# from the pool's range. That is the whole point of the feature, over a real NIC.
phase_basic() {
    sec "basic: three subscribers share one public address"
    local seen=0 ports=""
    for i in $(seq 1 $NSUB); do
        out=$(insub $i python3 - "$BNET" <<'PY' 2>&1
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b"hi", (sys.argv[1], 9990))
try: print(s.recv(2048).decode())
except Exception as e: print("timeout")
PY
)
        case "$out" in
            src=$AOUT:*)
                p=$(echo "$out" | sed -n 's/^src=[0-9.]*:\([0-9]*\).*/\1/p')
                ports="$ports $p"
                if [ "$p" -ge 20000 ] && [ "$p" -le 40000 ]; then seen=$((seen+1)); fi
                info "sub$i seen by the internet as $AOUT:$p" ;;
            *) bad "sub$i: $out" ;;
        esac
    done
    [ "$seen" = "$NSUB" ] && ok "all $NSUB subscribers translated behind $AOUT, ports inside the configured 20000-40000" \
                          || bad "only $seen of $NSUB subscribers translated into the pool range"
    # distinct external ports: the pool keeps them apart
    local uniq; uniq=$(echo $ports | tr ' ' '\n' | sort -u | wc -l)
    [ "$uniq" = "$NSUB" ] && ok "each subscriber got its own external port ($ports )" \
                          || bad "external ports collided:$ports"
    rc show nat subscribers | sed 's/^/      /' | head -8
}

# ------------------------------------------------------------------ eim ----
# RFC 4787 REQ-1: one inside socket keeps ONE external port no matter how many
# remotes it talks to. This is what STUN and peer-to-peer depend on, and it is
# the difference between a CGN and a port-per-flow PAT.
phase_eim() {
    sec "eim: one socket, three remotes, one external port"
    out=$(insub 1 python3 - "$BNET" <<'PY' 2>&1
import socket, sys
d = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.bind(("", 0))
for p in (9990, 9991, 9992):
    s.sendto(b"hi", (d, p))
    try: print(s.recv(2048).decode())
    except Exception: print("timeout")
PY
)
    echo "$out" | sed 's/^/      /'
    local eports; eports=$(echo "$out" | sed -n 's/^src=[0-9.]*:\([0-9]*\).*/\1/p' | sort -u)
    local n; n=$(echo "$eports" | grep -c .)
    local lines; lines=$(echo "$out" | grep -c '^src=')
    if [ "$lines" = 3 ] && [ "$n" = 1 ]; then
        ok "endpoint-independent mapping: three remotes, one external port ($eports)"
    else
        bad "expected 3 replies on 1 external port, got $lines replies on $n ports"
    fi
    # and the mapping is one port against the subscriber's quota, not three
    local pn; pn=$(rc -json show nat subscribers 100.64.0.11 2>/dev/null | python3 -c 'import json,sys
try:
    s=json.load(sys.stdin).get("subscribers") or []
    print(s[0]["ports"] if s else -1)
except Exception: print(-1)')
    info "show nat subscribers 100.64.0.11 reports ports=$pn"
}

# ------------------------------------------------------------------ eif ----
# RFC 4787 REQ-8: with a live mapping, a datagram from a remote the subscriber
# has NEVER talked to is still delivered. The proof has to be the subscriber
# receiving it, not a counter.
phase_eif() {
    sec "eif: unsolicited inbound from a remote the subscriber never contacted"
    # Open a socket on sub1, learn its external port, then leave it listening.
    a "rm -f /root/tp/cgn-eif.out"
    ash <<EOS
cat > /root/tp/cgn-eif.py <<'PY'
import socket, sys, time
d = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", 0)); s.settimeout(4)
s.sendto(b"prime", (d, 9990))          # create the mapping
try: print(s.recv(2048).decode(), flush=True)
except Exception: print("timeout", flush=True)
# now sit on the same socket and report anything unsolicited that arrives
try:
    data, addr = s.recvfrom(2048)
    print("unsolicited=%s from=%s:%d" % (data.decode(errors="replace"), addr[0], addr[1]), flush=True)
except Exception:
    print("unsolicited=none", flush=True)
PY
setsid ip netns exec sub1 python3 /root/tp/cgn-eif.py $BNET >/root/tp/cgn-eif.out 2>&1 < /dev/null &
sleep 2
head -1 /root/tp/cgn-eif.out
EOS
    local ext; ext=$(a "sed -n 's/^src=[0-9.]*:\([0-9]*\).*/\1/p' /root/tp/cgn-eif.out | head -1")
    if [ -z "$ext" ]; then bad "could not learn sub1's external port"; a "cat /root/tp/cgn-eif.out"; return; fi
    info "sub1's socket is published as $AOUT:$ext"
    # B sends from a port that never appeared in the conversation
    b "python3 /root/tp/cgn/send.py 12345 $AOUT $ext knock-knock" >/dev/null 2>&1
    sleep 2
    if a "grep -q 'unsolicited=knock-knock' /root/tp/cgn-eif.out"; then
        ok "the unsolicited datagram from $BNET:12345 reached the subscriber (endpoint-independent filtering)"
        a "grep unsolicited /root/tp/cgn-eif.out" | sed 's/^/      /'
    else
        bad "the unsolicited datagram never arrived"
        a "cat /root/tp/cgn-eif.out" | sed 's/^/      /'
    fi
    a "pkill -f cgn-eif.py 2>/dev/null; true"
}

# ---------------------------------------------------------------- quota ----
# A subscriber that runs away must hit its own limit and nobody else's, and the
# refusal has to be COUNTED, not silently dropped. `show nat errors` is the
# documented place to look.
phase_quota() {
    sec "quota: max-ports-per-subscriber 4, and the neighbour is unharmed"
    push "$CG_QUOTA" || return 1
    info "restarted with max-ports-per-subscriber 4"
    # sub1 opens 12 sockets; only 4 should get a port
    out=$(insub 1 python3 - "$BNET" <<'PY' 2>&1
import socket, sys
d = sys.argv[1]; okc = 0; socks = []
for i in range(12):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 0)); s.settimeout(1.5)
    socks.append(s)
    s.sendto(b"hi", (d, 9990))
for s in socks:
    try:
        s.recv(2048); okc += 1
    except Exception: pass
print("answered=%d of 12" % okc)
PY
)
    info "sub1: $out"
    local got; got=$(echo "$out" | sed -n 's/answered=\([0-9]*\).*/\1/p')
    if [ "${got:-0}" -le 4 ] && [ "${got:-0}" -ge 1 ]; then
        ok "sub1 got $got of 12 sockets through: the 4-port limit bound"
    else
        bad "sub1 got $got of 12 through, expected at most 4"
    fi
    rc show nat errors | sed 's/^/      /' | head -8
    # `-json show nat errors` is a top-level array of {reason, count, note}.
    local lim; lim=$(rc -json show nat errors 2>/dev/null | python3 -c 'import json,sys
try:
    rows = json.load(sys.stdin)
    if isinstance(rows, dict): rows = rows.get("errors") or []
    for r in rows:
        if r.get("reason") == "subscriber-port-limit": print(r.get("count",0)); break
    else: print(0)
except Exception: print(-1)')
    [ "${lim:-0}" -gt 0 ] && ok "show nat errors counts the refusals (subscriber-port-limit=$lim)" \
                          || bad "the refusals were not counted (subscriber-port-limit=$lim)"
    # the neighbour is untouched
    out=$(insub 2 python3 - "$BNET" <<'PY' 2>&1
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b"hi", (sys.argv[1], 9990))
try: print(s.recv(2048).decode())
except Exception: print("timeout")
PY
)
    case "$out" in src=$AOUT:*) ok "sub2 still egresses while sub1 is capped ($out)";;
                   *) bad "sub2 was collateral damage: $out";; esac
}

# ------------------------------------------------------------------ det ----
# Deterministic attribution: the docs claim the answer to "who was behind this
# address and port" is arithmetic, in both directions, with no log pipeline.
# Test the claim against a LIVE flow, not just against the two show commands.
phase_det() {
    sec "det: deterministic attribution, checked against a live flow"
    push "$CG_DET" || return 1
    info "restarted with mode deterministic, ports-per-subscriber 64"
    local fwd; fwd=$(rc show nat forward 100.64.0.11 2>&1)
    echo "$fwd" | sed 's/^/      /'
    local range; range=$(echo "$fwd" | sed -n 's/.*ports \([0-9]*\)-\([0-9]*\).*/\1 \2/p')
    local lo hi; lo=$(echo $range | cut -d' ' -f1); hi=$(echo $range | cut -d' ' -f2)
    if [ -z "$lo" ]; then bad "show nat forward did not report a port block"; return; fi
    ok "sub1 (100.64.0.11) owns $AOUT ports $lo-$hi by arithmetic"
    # a live flow must land inside that block
    out=$(insub 1 python3 - "$BNET" <<'PY' 2>&1
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b"hi", (sys.argv[1], 9990))
try: print(s.recv(2048).decode())
except Exception: print("timeout")
PY
)
    local p; p=$(echo "$out" | sed -n 's/^src=[0-9.]*:\([0-9]*\).*/\1/p')
    if [ -n "$p" ] && [ "$p" -ge "$lo" ] && [ "$p" -le "$hi" ]; then
        ok "the live flow left on $AOUT:$p, inside sub1's block"
    else
        bad "the live flow left on port '$p', outside $lo-$hi"
    fi
    # and the reverse lookup names the subscriber back
    local rev; rev=$(rc show nat reverse "$AOUT:$p" 2>&1)
    echo "$rev" | sed 's/^/      /'
    echo "$rev" | grep -q '100.64.0.11' \
        && ok "show nat reverse $AOUT:$p names 100.64.0.11 with no session lookup" \
        || bad "show nat reverse did not name the subscriber"
    # a port in another subscriber's block must name that subscriber, not this one
    local p2=$((hi + 10))
    local rev2; rev2=$(rc show nat reverse "$AOUT:$p2" 2>&1)
    echo "$rev2" | grep -q '100.64.0.11' \
        && bad "$AOUT:$p2 also reversed to 100.64.0.11: the blocks are not disjoint" \
        || ok "$AOUT:$p2 reverses to a different subscriber ($(echo "$rev2" | sed -n 's/.*subscriber *//p' | head -1))"
}

# ------------------------------------------------------------------ pcp ----
# RFC 6887 on real hardware: a subscriber asks the CGN for an inbound port and
# the internet reaches it. This has only ever run in synthetic labs.
phase_pcp() {
    sec "pcp: a subscriber asks for a port and the internet reaches it"
    # a short udp idle timeout, so the phase can watch a released mapping age out
    push "$CG_PCP" 15 || return 1
    rc show nat pcp | sed 's/^/      /' | head -3

    out=$(insub 1 $PCPC -server 100.64.0.1 -op announce -timeout 3s 2>&1)
    echo "$out" | grep -q 'result=SUCCESS' \
        && { ok "ANNOUNCE answered (epoch $(echo "$out" | sed -n 's/^epoch=//p'))"; } \
        || { bad "ANNOUNCE: $out"; return; }

    # MAP udp 5000 -> an external port we can knock on
    out=$(insub 1 $PCPC -server 100.64.0.1 -op map -proto udp -iport 5000 -eport 31000 -lifetime 600 -timeout 3s 2>&1)
    echo "$out" | sed 's/^/      /'
    echo "$out" | grep -q 'result=SUCCESS' || { bad "MAP was refused: $out"; return; }
    local ext eip eport mapout
    mapout=$out
    ext=$(echo "$out" | sed -n 's/^ext=//p'); eip=${ext%:*}; eport=${ext##*:}
    ok "MAP granted $ext for udp 5000, lifetime $(echo "$out" | sed -n 's/^lifetime=//p')s"
    [ "$eip" = "$AOUT" ] && ok "the external address is the pool address $AOUT" || bad "external address $eip is not the pool address"

    rc show nat pcp | sed 's/^/      /' | head -5

    # the real test: a listener on the subscriber, a knock from the internet
    ash <<EOS
cat > /root/tp/cgn-pcp.py <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 5000)); s.settimeout(8)
try:
    d, a = s.recvfrom(2048)
    print("inbound=%s from=%s:%d" % (d.decode(errors="replace"), a[0], a[1]), flush=True)
except Exception:
    print("inbound=none", flush=True)
PY
rm -f /root/tp/cgn-pcp.out
setsid ip netns exec sub1 python3 /root/tp/cgn-pcp.py >/root/tp/cgn-pcp.out 2>&1 < /dev/null &
sleep 1; true
EOS
    b "python3 /root/tp/cgn/send.py 23456 $AOUT $eport pcp-knock" >/dev/null 2>&1
    sleep 3
    if a "grep -q 'inbound=pcp-knock' /root/tp/cgn-pcp.out"; then
        ok "the internet reached the subscriber's udp 5000 through the PCP mapping"
        a "cat /root/tp/cgn-pcp.out" | sed 's/^/      /'
    else
        bad "the PCP-mapped port did not deliver"
        a "cat /root/tp/cgn-pcp.out" | sed 's/^/      /'
    fi

    # Releasing a lease that carried traffic does NOT shut the port at once, and
    # that is correct: PCP pins an ORDINARY CGNAT mapping, so unpinning leaves
    # the mapping to its idle timeout, where endpoint-independent filtering
    # still admits inbound. Two checks, so neither effect can hide the other.
    #
    # (a) a lease on a port that never carried a packet: nothing else is holding
    #     that mapping open, so the release must shut it immediately.
    out=$(insub 1 $PCPC -server 100.64.0.1 -op map -proto udp -iport 5001 -eport 31001 -lifetime 600 -timeout 3s 2>&1)
    echo "$out" | grep -q 'result=SUCCESS' || { bad "the second MAP was refused: $out"; return; }
    local n2; n2=$(echo "$out" | sed -n 's/^nonce=//p')
    ok "a second mapping, udp 5001 -> $(echo "$out" | sed -n 's/^ext=//p'), which never carries a packet"
    out=$(insub 1 $PCPC -server 100.64.0.1 -op map -proto udp -iport 5001 -eport 31001 -lifetime 0 ${n2:+-nonce $n2} -timeout 3s 2>&1)
    echo "$out" | grep -q 'result=SUCCESS' && ok "lifetime 0 released the never-used mapping" || bad "release: $out"
    ash <<EOS
cat > /root/tp/cgn-pcp2.py <<'PYS'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 5001)); s.settimeout(6)
try:
    d, a = s.recvfrom(2048)
    print("inbound=%s from=%s:%d" % (d.decode(errors="replace"), a[0], a[1]), flush=True)
except Exception:
    print("inbound=none", flush=True)
PYS
rm -f /root/tp/cgn-pcp2.out
setsid ip netns exec sub1 python3 /root/tp/cgn-pcp2.py >/root/tp/cgn-pcp2.out 2>&1 < /dev/null &
sleep 1
EOS
    b "python3 /root/tp/cgn/send.py 23458 $AOUT 31001 after-release" >/dev/null 2>&1
    sleep 4
    if a "grep -q 'inbound=none' /root/tp/cgn-pcp2.out"; then
        ok "the released port stopped admitting inbound at once"
    else
        bad "the released never-used port still delivers: $(a 'cat /root/tp/cgn-pcp2.out')"
    fi

    # (b) the used lease: release it, let the mapping it leaves behind age out of
    #     the session table, and only then is the port shut.
    local nonce; nonce=$(echo "$mapout" | sed -n 's/^nonce=//p')
    out=$(insub 1 $PCPC -server 100.64.0.1 -op map -proto udp -iport 5000 -eport "$eport" -lifetime 0 ${nonce:+-nonce $nonce} -timeout 3s 2>&1)
    echo "$out" | grep -q 'result=SUCCESS' && ok "lifetime 0 released the used mapping too" || bad "release: $out"
    local sess; sess=$(rc show nat sessions 2>/dev/null | grep -c ':5000 ')
    info "$sess session(s) on udp 5000 still hold the mapping open; the udp idle timeout is 15s"
    sleep 25
    sess=$(rc show nat sessions 2>/dev/null | grep -c ':5000 ')
    [ "${sess:-1}" = 0 ] && ok "the mapping aged out of the session table" \
                         || bad "$sess sessions on udp 5000 outlived the idle timeout"
    ash <<EOS
rm -f /root/tp/cgn-pcp3.out
setsid ip netns exec sub1 python3 /root/tp/cgn-pcp.py >/root/tp/cgn-pcp3.out 2>&1 < /dev/null &
sleep 1
EOS
    b "python3 /root/tp/cgn/send.py 23459 $AOUT $eport late-knock" >/dev/null 2>&1
    sleep 4
    if a "grep -q 'inbound=none' /root/tp/cgn-pcp3.out"; then
        ok "with the mapping gone the released port is shut"
    else
        bad "the released port still delivers after the idle timeout: $(a 'cat /root/tp/cgn-pcp3.out')"
    fi
    a "pkill -f cgn-pcp.py 2>/dev/null; true"
    rc show nat pcp statistics | sed 's/^/      /' | head -14
}

# ----------------------------------------------------------------- perf ----
# What the translation does with real traffic on the real NIC. The inside leg is
# a veth and the generator shares A's four vCPUs with the four forwarding
# workers, so this measures the rig as much as the router; the number to read is
# what the daemon's own counters say it translated and put on the wire.
ifctr() { # ifctr <iface> <field>: a counter from `-json show interfaces`
    a "$RC -socket $SOCK -json show interfaces" 2>/dev/null | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    if isinstance(d, dict): d = d.get('interfaces') or []
    for i in d:
        if i.get('name') == '$1': print(i.get('$2', 0)); break
    else: print(0)
except Exception: print(0)"
}
phase_perf() {
    sec "perf: offered load through the translation, on the wire"
    push "$CG_DYN" || return 1
    local cgmac; cgmac=$(a "cat /sys/class/net/cgin/address")
    bsh <<EOS
pkill -f 'traffic sink' 2>/dev/null || true
sleep 1
setsid $RC traffic sink $BDEV -backend afpacket -duration $((SECS+10))s > /root/tp/cgn-sink.txt 2>&1 < /dev/null &
sleep 1
EOS
    local rx0 tx0 rx1 tx1
    rx0=$(ifctr cgin rxPackets); tx0=$(ifctr "$ODEV" txPackets)
    info "offering $SECS s of 64-byte udp from sub1, 64 flows x 64 source ports"
    insub 1 $RC traffic gen eth0 -backend afpacket -pps 0 -size 64 -flows 64 \
        -src-ip 100.64.0.11 -dst-ip "$BNET" -dst-mac "$cgmac" -dport 9990 \
        -sport-scatter 64 -duration ${SECS}s 2>&1 | tail -2 | sed 's/^/      /'
    sleep 2
    rx1=$(ifctr cgin rxPackets); tx1=$(ifctr "$ODEV" txPackets)
    local rx=$(( rx1 - rx0 )) tx=$(( tx1 - tx0 ))
    info "the NAT received $rx packets on the inside port and transmitted $tx on $ODEV"
    [ "$rx" -gt 0 ] && info "$(( rx / SECS )) pps in, $(( tx / SECS )) pps translated and sent"
    if [ "$rx" -gt 0 ] && [ "$tx" -gt $(( rx * 95 / 100 )) ]; then
        ok "the translation kept up: $tx of $rx packets went out the wire"
    else
        bad "the NAT dropped $(( rx - tx )) of $rx packets"
    fi
    b "cat /root/tp/cgn-sink.txt" | tail -2 | sed 's/^/      /'
    rc show nat | sed 's/^/      /' | head -10
    rc show nat errors | grep -E "REASON|pool-exhausted|port-limit|session-table" | sed 's/^/      /'
}

# ----------------------------------------------------------------- down ----
phase_down() {
    sec "down: put both boxes back"
    ash <<EOS
pkill -x $(basename $BIN) 2>/dev/null || true
sleep 1
pkill -f 'cgn-eif.py|cgn-pcp.py' 2>/dev/null || true
for i in \$(seq 1 $NSUB); do ip netns del sub\$i 2>/dev/null || true; done
ip link del cgin 2>/dev/null || true
ip link del cgbr 2>/dev/null || true
ip link set $ODEV xdp off 2>/dev/null || true
ip addr replace $AOUT/24 dev $ODEV 2>/dev/null || true
ip link set $ODEV up
echo "A: xdp=\$(ip -d link show $ODEV | grep -c xdp) addr=\$(ip -br -4 addr show $ODEV | awk '{print \$3}')"
EOS
    bsh <<'EOS'
pkill -f 'cgn/responder.py' 2>/dev/null || true
pkill -f 'traffic sink' 2>/dev/null || true
echo "B: responders stopped"
EOS
    ok "torn down"
}

for p in $PHASES; do
    case $p in
        up) phase_up || exit 1 ;;
        basic) phase_basic ;;
        eim) phase_eim ;;
        eif) phase_eif ;;
        quota) phase_quota ;;
        det) phase_det ;;
        pcp) phase_pcp ;;
        perf) phase_perf ;;
        down) phase_down ;;
        *) echo "unknown phase $p"; exit 2 ;;
    esac
done
echo -e "\n\033[1m$pass passed, $fail failed\033[0m"
[ "$fail" = 0 ]
