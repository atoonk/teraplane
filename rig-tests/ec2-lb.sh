#!/usr/bin/env bash
# The Maglev load balancer from how-to/load-balancing, with the client on the
# far EC2 box and the VIP on a real ENA port.
#
#   host B (the clients)                     host A (the balancer)
#   ens6 10.0.2.196 (kernel)                 ens7 AF_XDP 10.0.2.62/24  <- the VIP
#     lbtester, N flows ────── VPC ────►      lbbe afpacket 10.2.0.1/24
#                                               │ bridge lbbr (10.2.0.2 on the host,
#                                               │ so the health agent can probe)
#                                               ├ be1 10.2.0.11  http "origin-1"
#                                               ├ be2 10.2.0.12  http "origin-2"
#                                               ├ be3 10.2.0.13  http "origin-3"
#                                               ├ be4 10.2.0.14  http "origin-4"
#                                               └ be5 10.2.0.15  http "origin-5" (added live)
#
# The VIP is ens7's own ENI address. On EC2 it has to be: the VPC drops a frame
# whose source is not assigned to the sending ENI, and in DNAT mode the reply to
# the client is sourced from the VIP. Everything else follows the how-to.
#
# Usage: SSHPASS=... [A=root@a B=root@b] bash rig-tests/ec2-lb.sh [phase...]
#   phases: up spread add remove drain health udp down   (default: all but udp)
#
# The management ENI carries this ssh session; it is NEVER named here.
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
BIN=${BIN:-/root/tp/teraplane}
RC=${RC:-/root/tp/teractl}
RCB=${RCB:-/root/tp/teractl}
LBT=${LBT:-/root/tp/lbtester}
HAG=${HAG:-/root/tp/lbhealth}
SOCK=/root/tp/lb.sock
CONF=/root/tp/lb.conf
LOG=/root/tp/lb.log
ODEV=${ODEV:-ens7}          # A: the VIP-facing port (dataplane, AF_XDP)
BDEV=${BDEV:-ens6}          # B: the client leg (kernel)
QA=${QA:-4}
NBE=${NBE:-5}               # backend namespaces (the pool uses 4, then 5)
REQS=${REQS:-400}           # client flows per run
MTU=${MTU:-1500}
PHASES=${*:-up spread add remove drain health down}
: "${SSHPASS:?export SSHPASS=<password>}"
SSH="sshpass -e ssh -q -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8"
EV=${EV:-/tmp/ec2-lb-ev}; mkdir -p "$EV"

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
api() { # api <method> <path> [body]
    local m=$1 p=$2 body=${3:-}
    if [ -n "$body" ]; then
        a "curl -s --unix-socket $SOCK -X $m -d '$body' http://x$p"
    else
        a "curl -s --unix-socket $SOCK -X $m http://x$p"
    fi
}

AOUT=$(a "ip -br addr show $ODEV | awk '{print \$3}' | cut -d/ -f1" 2>/dev/null)
BNET=$(b "ip -br addr show $BDEV | awk '{print \$3}' | cut -d/ -f1" 2>/dev/null)
is_ip4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
is_ip4 "$AOUT" && is_ip4 "$BNET" || { echo "could not read the ENI addresses (A $ODEV='$AOUT', B $BDEV='$BNET')"; exit 1; }
VIP=$AOUT

# backend_set 4 -> the JSON body for a :sync of backends 11..14
backend_set() {
    local n=$1 skip=${2:-0} out="" i
    for i in $(seq 1 "$n"); do
        [ "$i" = "$skip" ] && continue
        [ -n "$out" ] && out="$out,"
        out="$out{\"address\":\"10.2.0.1$i\",\"weight\":1}"
    done
    echo "{\"backends\":[$out]}"
}
sync_backends() { api POST "/v1/lb/agents/rig/vips/web/backends:sync" "$1" >/dev/null; }

conf_A() {
cat <<CONF
# EC2 host A: a Maglev load balancer whose VIP is the ENA port's own address,
# fronting five namespaces on an afpacket segment.
system { hostname ec2-lb; }
interfaces {
    $ODEV { driver afxdp; queues $QA; mtu $MTU; address $AOUT/24; }
    lbbe  { driver afpacket; mtu $MTU; address 10.2.0.1/24; }
}
loadbalancer {
    vip web {
        address $VIP;
        protocol tcp;
        port 80;
        mode dnat;
    }
${1:-}
}
routing { table main { } }
CONF
}

push() {
    conf_A "${1:-}" | $SSH "$A" "cat > $CONF"
    ash <<EOS
pkill -x $(basename $BIN) 2>/dev/null || true
sleep 1
cd /root/tp
setsid timeout -k 5 3600 $BIN -config $CONF -socket $SOCK -state-dir '' -log-level info > $LOG 2>&1 < /dev/null &
sleep 4
EOS
    a "test -S $SOCK" || { bad "daemon did not come up:"; a "tail -20 $LOG"; return 1; }
    return 0
}

# run_flows <label> <outfile> [base]: drive REQS flows from B and keep the
# per-source-port map, so two runs can be compared flow by flow.
run_flows() {
    local label=$1 out=$2 base=${3:-20000}
    b "$LBT -vip $VIP -port 80 -n $REQS -base $base -label '$label' -out /root/tp/$out" 2>&1
}

# moved <fileA> <fileB>: how many source ports changed backend between two runs
moved() {
    b "python3 - /root/tp/$1 /root/tp/$2" <<'PY'
import json, sys
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
common = [k for k in a if k in b and a[k] and b[k]]
mv = [k for k in common if a[k] != b[k]]
print("compared=%d moved=%d pct=%.1f" % (len(common), len(mv), 100.0*len(mv)/max(1,len(common))))
from collections import Counter
for (x, y), n in Counter((a[k], b[k]) for k in mv).most_common(8):
    print("  %s -> %s: %d" % (x, y, n))
PY
}

# ------------------------------------------------------------------- up ----
phase_up() {
    sec "up: five backends on A, the client on B"
    ash <<EOS
set -e
pkill -x $(basename $BIN) 2>/dev/null || true
pkill -f 'http.server' 2>/dev/null || true
pkill -f lbhealth 2>/dev/null || true
sleep 1
ip link del lbbe 2>/dev/null || true
ip link del lbbr 2>/dev/null || true
# A deleted namespace releases its veth asynchronously; remove the root-side
# halves by name and wait, or the rebuild fails with "File exists".
for i in \$(seq 1 $NBE); do ip netns del be\$i 2>/dev/null || true; done
for i in \$(seq 1 $NBE); do ip link del b\$i-br 2>/dev/null || true; done
for n in \$(seq 1 20); do
    ip -br link | grep -qE '^(lbbe|be-br|lbbr|b[0-9]+-br)' || break
    sleep 0.25
done
ip link add lbbr type bridge
ip link set lbbr type bridge stp_state 0 forward_delay 0
ip link set lbbr up
ip link add lbbe type veth peer name be-br
ip link set be-br master lbbr up
ip link set lbbe up mtu $MTU
ethtool -K lbbe tx off rx off >/dev/null 2>&1 || true
ethtool -K be-br tx off rx off >/dev/null 2>&1 || true
# python's http.server calls socket.getfqdn() between bind() and listen(). With
# no reachable resolver in the namespace that blocks for exactly 60 s, during
# which the port is bound but not listening and every probe gets a RST -- which
# looks precisely like a backend that is down. `ip netns exec` bind-mounts
# /etc/netns/<ns>/resolv.conf over /etc/resolv.conf, so an empty one makes the
# lookup fail instantly instead.
for i in \$(seq 1 $NBE); do
    mkdir -p /etc/netns/be\$i
    : > /etc/netns/be\$i/resolv.conf
    ip netns add be\$i
    ip link add b\$i-br type veth peer name eth0 netns be\$i
    ip link set b\$i-br master lbbr up mtu $MTU
    ethtool -K b\$i-br tx off rx off >/dev/null 2>&1 || true
    ip netns exec be\$i ip link set lo up
    ip netns exec be\$i ip link set eth0 up mtu $MTU
    ip netns exec be\$i ethtool -K eth0 tx off rx off >/dev/null 2>&1 || true
    ip netns exec be\$i ip addr add 10.2.0.1\$i/24 dev eth0
    # DNAT mode: the reply has to transit the balancer
    ip netns exec be\$i ip route add default via 10.2.0.1
    mkdir -p /root/tp/lbroot/be\$i
    echo "origin-\$i" > /root/tp/lbroot/be\$i/index.html
    setsid ip netns exec be\$i python3 -m http.server 80 --bind 0.0.0.0 \\
        --directory /root/tp/lbroot/be\$i > /root/tp/lbroot/be\$i.log 2>&1 < /dev/null &
done
# The host keeps an address on the segment so the health agent can probe the
# backends directly, the way an agent sitting beside the balancer would. It goes
# on only now that the bridge has ports: given to an empty bridge, the connected
# route sits link-down while the first probes go out.
ip addr add 10.2.0.2/24 dev lbbr
# Ask each server from inside its own namespace. Probing from the host instead
# conflates "the server is up" with "the host's path to the segment has
# settled", and the second takes up to a minute after a rebuild on this box.
for n in \$(seq 1 30); do
    up=0
    for i in \$(seq 1 $NBE); do
        ip netns exec be\$i curl -s -m 2 http://127.0.0.1/ 2>/dev/null | grep -q "origin-\$i" && up=\$((up+1))
    done
    [ "\$up" = "$NBE" ] && break
    sleep 1
done
# The host's own path to the segment matters for one thing only: the health
# agent probes the backends from here. Give it its own, longer, window.
ip neigh flush dev lbbr 2>/dev/null || true
for n in \$(seq 1 60); do
    curl -s -m 2 http://10.2.0.11/ 2>/dev/null | grep -q origin-1 && break
    sleep 1
done
echo "host reaches the segment: \$(curl -s -m 2 http://10.2.0.11/ 2>/dev/null | tr -d '\n' || echo no)"
echo "backends answering on the segment: \$up of $NBE"
EOS
    a "ip netns exec be1 curl -s -m 3 http://127.0.0.1/ | grep -q origin-1" \
        && ok "A: bridge, $NBE backend namespaces, http servers" || bad "A: backends"
    # every run re-binds the same client source ports, so the client box has to
    # be willing to reuse a socket still in TIME_WAIT
    b "sysctl -qw net.ipv4.tcp_tw_reuse=1" >/dev/null 2>&1

    push || return 1
    ok "A: daemon up, VIP web $VIP:80/tcp mode dnat"
    # the balancer starts with four backends pushed by an agent, as the how-to does
    api PUT "/v1/lb/agents/rig" '{"ttlSeconds":0}' >/dev/null
    sync_backends "$(backend_set 4)"
    sleep 1
    rc show loadbalancer | sed 's/^/      /' | head -10
    local n; n=$(rc -json show loadbalancer 2>/dev/null | python3 -c 'import json,sys
try:
    v=json.load(sys.stdin).get("vips") or []
    print(len(v[0].get("backends") or []))
except Exception: print(-1)')
    [ "$n" = 4 ] && ok "the agent programmed 4 backends over the API" || bad "the VIP has $n backends, expected 4"
    b "curl -s -m 4 http://$VIP/ " | head -1 | grep -q origin- \
        && ok "a request from B across the VPC reaches a backend behind the VIP" \
        || bad "the VIP did not answer from B"
}

# --------------------------------------------------------------- spread ----
phase_spread() {
    sec "spread: $REQS flows over 4 backends"
    run_flows "A: 4 backends" lbA.json | sed 's/^/      /'
    local worst; worst=$(b "python3 - /root/tp/lbA.json" <<'PY'
import json, sys
from collections import Counter
d = json.load(open(sys.argv[1]))
c = Counter(v for v in d.values() if v)
tot = sum(c.values()); n = len(c)
if not n: print("-1"); raise SystemExit
ideal = tot / n
print("%.1f" % max(abs(v - ideal) / ideal * 100 for v in c.values()))
PY
)
    info "worst backend deviates ${worst}% from an equal share"
    # the docs' own demo ranged 22.0-27.5% of 200 over four backends, i.e. 12%
    # off an equal share. Hold the same order of magnitude, not a tighter one.
    python3 -c "import sys; sys.exit(0 if float('$worst') <= 20 else 1)" \
        && ok "the spread is within ${worst}% of equal across 4 backends" \
        || bad "the spread is ${worst}% off an equal share"
}

# ------------------------------------------------------------------ add ----
# The claim: adding a backend moves NO established flow, and new flows use the
# new backend immediately.
phase_add() {
    sec "add: a fifth backend, live"
    sync_backends "$(backend_set 5)"
    sleep 1
    local n; n=$(rc -json show loadbalancer 2>/dev/null | python3 -c 'import json,sys
try: print(len((json.load(sys.stdin).get("vips") or [{}])[0].get("backends") or []))
except Exception: print(-1)')
    [ "$n" = 5 ] && ok "the live set is now 5 backends, with no restart" || bad "backends=$n"
    run_flows "B: same flows, 5 backends" lbB.json | sed 's/^/      /'
    local m; m=$(moved lbA.json lbB.json)
    echo "$m" | sed 's/^/      /'
    local mv; mv=$(echo "$m" | sed -n 's/.*moved=\([0-9]*\).*/\1/p' | head -1)
    [ "${mv:-999}" = 0 ] && ok "not one established flow moved when the backend was added" \
                         || bad "$mv flows moved on an add (the flow cache should pin them)"
    run_flows "C: fresh flows, 5 backends" lbC.json 40000 | sed 's/^/      /'
    local used; used=$(b "python3 -c \"import json;print(len(set(v for v in json.load(open('/root/tp/lbC.json')).values() if v)))\"")
    [ "${used:-0}" = 5 ] && ok "fresh flows immediately use all 5 backends" \
                         || bad "fresh flows used $used backends"
}

# --------------------------------------------------------------- remove ----
# The claim: removing one of N rehashes only that backend's ~1/N, not everything.
phase_remove() {
    sec "remove: drop origin-2 from the live set"
    sync_backends "$(backend_set 5 2)"
    sleep 1
    run_flows "D: original flows, origin-2 gone" lbD.json | sed 's/^/      /'
    local m; m=$(moved lbB.json lbD.json)
    echo "$m" | sed 's/^/      /'
    local mv pct
    mv=$(echo "$m" | sed -n 's/.*moved=\([0-9]*\).*/\1/p' | head -1)
    pct=$(echo "$m" | sed -n 's/.*pct=\([0-9.]*\).*/\1/p' | head -1)
    # origin-2 held about 1/5 of the flows; only those may move.
    python3 -c "import sys; sys.exit(0 if float('$pct') <= 30 else 1)" \
        && ok "only ${pct}% of flows rehashed (ECMP would move nearly all of them)" \
        || bad "${pct}% of flows moved on a single removal"
    local from2; from2=$(echo "$m" | grep -c 'origin-2 ->')
    local other; other=$(echo "$m" | grep -E '^  origin-' | grep -vc 'origin-2 ->')
    [ "${other:-0}" = 0 ] && ok "every moved flow came from origin-2; no other backend was disturbed" \
                          || bad "$other flow groups moved that were not on origin-2"
}

# ---------------------------------------------------------------- drain ----
# weight 0: no NEW flow is sent to it, established ones stay pinned.
phase_drain() {
    sec "drain: weight 0 on origin-3"
    sync_backends '{"backends":[{"address":"10.2.0.11","weight":1},{"address":"10.2.0.12","weight":1},{"address":"10.2.0.13","weight":0},{"address":"10.2.0.14","weight":1},{"address":"10.2.0.15","weight":1}]}'
    sleep 1
    rc show loadbalancer | sed 's/^/      /' | head -10
    run_flows "E: fresh flows with origin-3 drained" lbE.json 60000 | sed 's/^/      /'
    local hit; hit=$(b "python3 -c \"import json;print(sum(1 for v in json.load(open('/root/tp/lbE.json')).values() if v=='origin-3'))\"")
    [ "${hit:-1}" = 0 ] && ok "no new flow landed on the drained backend" \
                        || bad "$hit new flows still went to origin-3"
}

# --------------------------------------------------------------- health ----
# The bundled agent probes the backends and syncs only the healthy ones. Kill a
# backend's server and the pool must shrink on its own.
phase_health() {
    sec "health: the agent withdraws a backend that stops answering"
    # Retire the hand-driven agent first. Two agents claiming one VIP is a
    # different question from the one this phase is asking.
    api DELETE "/v1/lb/agents/rig" >/dev/null
    ash <<EOS
cat > /root/tp/lbhealth.json <<'JS'
{
  "agent": "rig-health",
  "ttlSeconds": 30,
  "interval": "2s",
  "checks": [
    {
      "vip": "web", "type": "http", "port": 80, "path": "/",
      "expectStatus": 200, "rise": 2, "fall": 2, "timeout": "1s",
      "backends": [
        {"address": "10.2.0.11", "weight": 1},
        {"address": "10.2.0.12", "weight": 1},
        {"address": "10.2.0.13", "weight": 1},
        {"address": "10.2.0.14", "weight": 1},
        {"address": "10.2.0.15", "weight": 1}
      ]
    }
  ]
}
JS
pkill -f lbhealth 2>/dev/null || true
sleep 1
setsid $HAG -socket $SOCK -config /root/tp/lbhealth.json > /root/tp/lbhealth.log 2>&1 < /dev/null &
sleep 8
EOS
    rc show loadbalancer agents | sed 's/^/      /' | head -5
    local n; n=$(rc -json show loadbalancer 2>/dev/null | python3 -c 'import json,sys
try: print(len((json.load(sys.stdin).get("vips") or [{}])[0].get("backends") or []))
except Exception: print(-1)')
    [ "$n" = 5 ] && ok "the health agent took over and published all 5 backends" || bad "agent published $n backends"
    # kill origin-4's server
    a "pkill -f 'lbroot/be4' 2>/dev/null; true"
    info "stopped the http server in be4; waiting for the agent to notice"
    local i alive=5
    for i in $(seq 1 12); do
        sleep 2
        alive=$(rc -json show loadbalancer 2>/dev/null | python3 -c 'import json,sys
try: print(len((json.load(sys.stdin).get("vips") or [{}])[0].get("backends") or []))
except Exception: print(-1)')
        [ "$alive" = 4 ] && break
    done
    [ "$alive" = 4 ] && ok "the agent withdrew the dead backend (pool is $alive) in about $((i*2))s" \
                     || bad "the pool still has $alive backends after $((i*2))s"
    # Client source ports, so the base plus REQS has to stay under 65536.
    run_flows "F: origin-4 dead, agent-managed" lbF.json 50000 | sed 's/^/      /'
    local hit; hit=$(b "python3 -c \"import json;print(sum(1 for v in json.load(open('/root/tp/lbF.json')).values() if v=='origin-4'))\"")
    [ "${hit:-1}" = 0 ] && ok "no flow was sent to the dead backend" || bad "$hit flows still went to origin-4"
    # lbtester omits a failed request from the map, so the count of entries is
    # the count that succeeded.
    local served; served=$(b "python3 -c \"import json;print(len(json.load(open('/root/tp/lbF.json'))))\"")
    [ "${served:-0}" = "$REQS" ] && ok "every one of $REQS client requests still succeeded" \
                                 || bad "$served of $REQS requests were served"
    # bring it back
    ash <<EOS
setsid ip netns exec be4 python3 -m http.server 80 --bind 0.0.0.0 \\
    --directory /root/tp/lbroot/be4 > /root/tp/lbroot/be4.log 2>&1 < /dev/null &
sleep 2
EOS
    # Readmission needs the server up AND the agent's own path to it working
    # again, which on this box can lag the server by a good while. Poll.
    for i in $(seq 1 30); do
        sleep 2
        alive=$(rc -json show loadbalancer 2>/dev/null | python3 -c 'import json,sys
try: print(len((json.load(sys.stdin).get("vips") or [{}])[0].get("backends") or []))
except Exception: print(-1)')
        [ "$alive" = 5 ] && break
    done
    [ "$alive" = 5 ] && ok "the recovered backend was readmitted (pool is 5 again) after about $((i*2))s" \
                     || bad "pool is $alive after recovery"
}

# ------------------------------------------------------------------ udp ----
# Distribution at packet rate rather than at request rate: thousands of flows
# through the balancer on the real NIC, counted by the data path itself.
phase_udp() {
    sec "udp: distribution at packet rate, counted by the data path"
    push '    vip bulk {
        address '"$VIP"';
        protocol udp;
        port 9000;
        mode dnat;
        backend 10.2.0.11;
        backend 10.2.0.12;
        backend 10.2.0.13;
        backend 10.2.0.14;
    }' || return 1
    ash <<'EOS'
for i in 1 2 3 4; do
  setsid ip netns exec be$i python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',9000))
while True:
    try: s.recvfrom(2048)
    except Exception: break
" > /dev/null 2>&1 < /dev/null &
done
sleep 1
EOS
    local amac; amac=$(a "cat /sys/class/net/$ODEV/address")
    info "offering 200 kpps of 64-byte udp over 2048 flows at $VIP:9000"
    b "$RCB traffic gen $BDEV -backend afpacket -pps 200k -size 64 -flows 512 -sport-scatter 4 \
        -src-ip $BNET -dst-ip $VIP -dst-mac $amac -dport 9000 -duration 10" 2>&1 | tail -3 | sed 's/^/      /'
    sleep 1
    rc show loadbalancer | sed 's/^/      /' | head -12
    local spread; spread=$(rc -json show loadbalancer 2>/dev/null | python3 -c 'import json,sys
try:
    for v in json.load(sys.stdin).get("vips") or []:
        if v.get("name") != "bulk": continue
        c = [b.get("packets",0) for b in v.get("backends") or []]
        tot = sum(c)
        if not tot: print("-1 0"); break
        ideal = tot/len(c)
        print("%.1f %d" % (max(abs(x-ideal)/ideal*100 for x in c), tot))
        break
    else: print("-1 0")
except Exception: print("-1 0")')
    local dev tot; dev=${spread% *}; tot=${spread#* }
    info "the balancer counted $tot packets, worst backend ${dev}% off an equal share"
    python3 -c "import sys; sys.exit(0 if 0 <= float('$dev') <= 5 else 1)" \
        && ok "at packet rate the Maglev table spreads within ${dev}% of equal" \
        || bad "spread was ${dev}% off equal over $tot packets"
}

# ----------------------------------------------------------------- down ----
phase_down() {
    sec "down: put both boxes back"
    ash <<EOS
pkill -x $(basename $BIN) 2>/dev/null || true
pkill -f lbhealth 2>/dev/null || true
pkill -f 'http.server' 2>/dev/null || true
sleep 1
for i in \$(seq 1 $NBE); do ip netns del be\$i 2>/dev/null || true; done
ip link del lbbe 2>/dev/null || true
ip link del lbbr 2>/dev/null || true
ip link set $ODEV xdp off 2>/dev/null || true
ip addr replace $AOUT/24 dev $ODEV 2>/dev/null || true
ip link set $ODEV up
echo "A: xdp=\$(ip -d link show $ODEV | grep -c xdp) addr=\$(ip -br -4 addr show $ODEV | awk '{print \$3}')"
EOS
    ok "torn down"
}

for p in $PHASES; do
    case $p in
        up) phase_up || exit 1 ;;
        spread) phase_spread ;;
        add) phase_add ;;
        remove) phase_remove ;;
        drain) phase_drain ;;
        health) phase_health ;;
        udp) phase_udp ;;
        down) phase_down ;;
        *) echo "unknown phase $p"; exit 2 ;;
    esac
done
echo -e "\n\033[1m$pass passed, $fail failed\033[0m"
[ "$fail" = 0 ]
