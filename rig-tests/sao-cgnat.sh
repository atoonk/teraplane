#!/usr/bin/env bash
# CGNAT on a 100G NIC: subscribers in a netns on the DUT, the internet side on
# the real wire to sao-2.
#
# Why this exists: every CGNAT lab (366-372, 427, 430) is netns and afpacket on
# both sides. Nothing has ever run carrier NAT with a Direct Verbs / DPDK /
# AF_XDP port as the OUTSIDE interface -- which is where translation, return
# steering and RSS actually interact with a driver. The user's words: "we have
# seen some challenges with that one, so really make sure that the NATting
# works correctly."
#
#   netns cgn-s ── cgnip|cgni (afpacket, nat inside) ── teraplane ── eno2.2043
#     100.64.0.10-.19  100.64.0.1/24                   (nat outside)  ==100G== sao-2
#     100.64.1.11      100.64.1.1/24                    192.168.43.1/24  192.168.43.2
#   pool 198.51.100.64/29, routed on sao-2 back to 192.168.43.1
#
# Usage: DUT=user@host PEER=user@host SSH="sshpass -e ssh -o ..." \
#        BIN=/tmp/m6/teraplane.qa RC=/tmp/m6/teractl.qa [DRIVER=mlx5|dpdk|afxdp] \
#        [EV=/path] bash rig-tests/sao-cgnat.sh [eim|blocks|exhaust|load|all]
#
# NEVER touches eno1: it is management on both boxes and the only way back in.
set -u
DUT=${DUT:?set DUT=user@host}; PEER=${PEER:?set PEER=user@host}
SSH=${SSH:-ssh}; BIN=${BIN:-/tmp/m6/teraplane.qa}; RC=${RC:-/tmp/m6/teractl.qa}
DRIVER=${DRIVER:-mlx5}; PHASE=${1:-all}
VLAN=${VLAN:-2043}; DIP=${DIP:-192.168.43.1}; PIP=${PIP:-192.168.43.2}
POOL=${POOL:-198.51.100.64/29}
EV=${EV:-/tmp/qa-cgnat-$DRIVER}
SOCK=/tmp/cg.sock; CONF=/tmp/cg.conf; LOG=/tmp/cg.log
pass=0; fail=0
ok()   { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad()  { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec()  { echo -e "\n\033[1;36m== $* ==\033[0m"; }
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }
ns()   { dut "sudo ip netns exec cgn-s $*"; }
rc()   { dut "sudo $RC -socket $SOCK $*"; }
mkdir -p "$EV"
refuse() { case "$*" in *eno1*) echo "REFUSED (names the management interface): $*" >&2; exit 2;; esac; }

PMAC=$(peer "cat /sys/class/net/eno2/address" | tr -d '\r\n')
[ -n "$PMAC" ] || { echo "cannot read the peer's eno2 MAC"; exit 1; }

# ---- topology on the DUT: the subscriber side is a netns over a veth --------
topo_up() {
    dut "sudo ip netns add cgn-s 2>/dev/null
         sudo ip link del cgni 2>/dev/null
         sudo ip link add cgni type veth peer name cgnip
         sudo ip link set cgnip netns cgn-s
         sudo ip link set cgni up
         sudo ethtool -K cgni tx off rx off >/dev/null 2>&1
         sudo ip netns exec cgn-s ip link set lo up
         sudo ip netns exec cgn-s ip link set cgnip up
         sudo ip netns exec cgn-s ethtool -K cgnip tx off rx off >/dev/null 2>&1
         for i in \$(seq 10 19); do sudo ip netns exec cgn-s ip addr add 100.64.0.\$i/24 dev cgnip; done
         sudo ip netns exec cgn-s ip addr add 100.64.1.11/24 dev cgnip
         sudo ip netns exec cgn-s ip route add default via 100.64.0.1
         true" >/dev/null 2>&1
}
topo_down() {
    dut "sudo ip netns del cgn-s 2>/dev/null; sudo ip link del cgni 2>/dev/null; true" >/dev/null 2>&1
}

# ---- the responder side, on the peer ---------------------------------------
peer_up() {
    peer "sudo ip route replace ${POOL} via $DIP dev eno2.$VLAN
          sudo pkill -f 'udpecho|tcpecho' 2>/dev/null; true" >/dev/null 2>&1
    peer "cat > /tmp/udpecho.py" <<'PYE' >/dev/null 2>&1
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(2048)
    s.sendto(d, a)
PYE
    peer "sudo setsid nohup python3 /tmp/udpecho.py 9999 >/dev/null 2>&1 </dev/null &
          sudo setsid nohup python3 /tmp/udpecho.py 9998 >/dev/null 2>&1 </dev/null &
          true" >/dev/null 2>&1
}
peer_down() {
    peer "sudo ip route del ${POOL} 2>/dev/null; sudo pkill -f udpecho 2>/dev/null; true" >/dev/null 2>&1
}

# ---- the daemon -------------------------------------------------------------
# start_dut <nat-stanza>
start_dut() {
    local conf
    conf=$(cat <<CONF
system { hostname cgndut; }
interfaces {
    cgni { driver afpacket; address 100.64.0.1/24; address 100.64.1.1/24; nat inside; }
    eno2 { driver $DRIVER; queues ${QUEUES:-4};
        vlan $VLAN { address $DIP/24; nat outside; }
    }
}
routing {
    table main { route 0.0.0.0/0 { next-hop $PIP; } }
    neighbor $PIP $PMAC;
}
$1
CONF
)
    refuse "$conf"
    dut "sudo pkill -9 -f 'teraplane[.a-z]* -config /tmp/cg[.]conf' 2>/dev/null
         for i in \$(seq 1 40); do pgrep -f 'teraplane[.a-z]* -config /tmp/cg[.]conf' >/dev/null || break; sleep 0.5; done
         sudo rm -f $SOCK $CONF; sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
    printf '%s\n' "$conf" | dut "sudo tee $CONF >/dev/null" || { echo CONFIG-COPY-FAILED; return 1; }
    printf '%s\n' "$conf" > "$EV/config-$(date +%s).conf"
    # The log must be created by root, or a plain redirect as the login user
    # fails and the daemon never starts -- silently, with an empty error.
    dut "sudo sh -c 'setsid $BIN -config $CONF -socket $SOCK -state-dir /tmp/m6/cgstate -log-level info > $LOG 2>&1 < /dev/null &'" >/dev/null 2>&1
    dut "for i in \$(seq 1 120); do [ -S $SOCK ] && break; sleep 0.5; done
         if [ ! -S $SOCK ] || ! pgrep -f 'teraplane[.a-z]* -config /tmp/cg[.]conf' >/dev/null; then
             echo \"DAEMON-FAILED: \$(sudo tail -3 $LOG | tr '\\n' ' ')\"; exit 1
         fi
         sleep 2; echo DAEMON-UP"
}

# udp_from <src-ip> <src-port> <dst-ip> <dst-port> <count> : one socket, held open
udp_from() {
    ns "python3 -c \"
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('$1',$2)); s.settimeout(1.0)
got=0
for i in range($5):
    try:
        s.sendto(b'probe',('$3',$4)); s.recvfrom(2048); got+=1
    except Exception: pass
    time.sleep(0.2)
print(got)
\"" 2>/dev/null | tr -d '\r'
}

nat_json() { rc "-json show nat" 2>/dev/null; }

# ============================ phases ========================================
phase_eim() {
    sec "CGNAT correctness on a $DRIVER outside interface (RFC 4787)"
    out=$(start_dut "nat {
    pool public { prefix $POOL; }
    cgnat subs { from 100.64.0.0/10; pool public; }
    timeouts { udp 300; icmp 60; tcp-established 7440; }
}")
    case "$out" in *DAEMON-UP*) ok "teraplane up with CGNAT, outside on $DRIVER";;
        *) bad "daemon did not start: $out"; return;; esac

    # 1. a subscriber reaches the internet side at all
    got=$(udp_from 100.64.0.10 5000 "$PIP" 9999 6)
    [ "${got:-0}" -ge 3 ] && ok "subscriber .10 echoed $got/6 UDP datagrams through the NAT onto the wire" \
        || bad "subscriber .10 got ${got:-0}/6 echoes back"

    # 2. endpoint-independent mapping: same inside socket, two remote ports,
    #    one external port (RFC 4787 REQ-1)
    ns "python3 -c \"
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('100.64.0.11',5100)); s.settimeout(1.0)
for dst in (9999,9998):
    for i in range(3):
        try:
            s.sendto(b'x',('$PIP',dst)); s.recvfrom(2048)
        except Exception: pass
        time.sleep(0.2)
\"" >/dev/null 2>&1
    sess=$(rc "-json show nat sessions -inside 100.64.0.11" 2>/dev/null)
    echo "$sess" > "$EV/eim-sessions.json"
    exts=$(echo "$sess" | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: print(""); raise SystemExit
rows=d if isinstance(d,list) else d.get("sessions",[])
print(" ".join(sorted({str(r.get("external","")) for r in rows if r.get("external")})))' 2>/dev/null)
    nports=$(echo "$exts" | tr ' ' '\n' | sed 's/.*://' | sort -u | grep -c .)
    if [ "${nports:-0}" -eq 1 ]; then
        ok "endpoint-independent mapping: two remotes, one external port ($exts)"
    else
        bad "endpoint independence broken: $nports external ports for one inside socket [$exts]"
    fi

    # 3. paired pooling (REQ-2): one subscriber, many remotes, ONE external address
    for p in 5201 5202 5203 5204 5205 5206 5207 5208; do
        ns "python3 -c \"
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('100.64.0.12',$p)); s.settimeout(0.5)
s.sendto(b'x',('$PIP',9999))
try: s.recvfrom(2048)
except Exception: pass
\"" >/dev/null 2>&1
    done
    subs=$(rc "show nat subscribers 100.64.0.12" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
    echo "$subs" > "$EV/subscribers.txt"
    naddr=$(echo "$subs" | grep -oE '198\.51\.100\.[0-9]+' | sort -u | grep -c .)
    [ "${naddr:-0}" -eq 1 ] && ok "paired pooling: subscriber .12 has exactly one external address" \
        || bad "subscriber .12 spans ${naddr:-0} external addresses (RFC 4787 REQ-2)"

    # 4. ICMP through the NAT, and id demux between two subscribers
    r1=$(ns "ping -c3 -W1 -I 100.64.0.13 $PIP" 2>/dev/null | grep -c "bytes from")
    r2=$(ns "ping -c3 -W1 -I 100.64.0.14 $PIP" 2>/dev/null | grep -c "bytes from")
    [ "${r1:-0}" -ge 2 ] && [ "${r2:-0}" -ge 2 ] && ok "ICMP translated for two subscribers ($r1 and $r2 replies)" \
        || bad "ICMP through the NAT: .13 got ${r1:-0}, .14 got ${r2:-0}"
    icmp=$(rc "-json show nat sessions -proto icmp" 2>/dev/null)
    echo "$icmp" > "$EV/icmp-sessions.json"
    nicmp=$(echo "$icmp" | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: print(0); raise SystemExit
rows=d if isinstance(d,list) else d.get("sessions",[])
print(len({str(r.get("external","")) for r in rows if r.get("external")}))' 2>/dev/null)
    [ "${nicmp:-0}" -ge 2 ] && ok "ICMP identifier demux: $nicmp distinct external identities" \
        || bad "ICMP demux: only ${nicmp:-0} distinct externals for two subscribers"

    # 5. hairpin (RFC 4787 REQ-9): a subscriber in the second inside prefix
    #    reaches another subscriber BY ITS EXTERNAL ADDRESS. Two steps, because
    #    the target's mapping has to exist and be READ BACK before anyone can
    #    aim at it: .16 speaks outward to create it, we learn the external from
    #    show nat, then .11 (100.64.1.11) sends to that external and .16's own
    #    socket must receive it.
    udp_from 100.64.0.16 7000 "$PIP" 9999 3 >/dev/null
    hpext=$(rc "-json show nat sessions -inside 100.64.0.16" 2>/dev/null | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: raise SystemExit
rows=d if isinstance(d,list) else d.get("sessions",[])
print(rows[0].get("external","") if rows else "")' 2>/dev/null | tr -d '\r')
    hpa=${hpext%%:*}; hpp=${hpext##*:}
    if [ -z "$hpext" ] || [ -z "$hpp" ]; then
        bad "no external mapping for .16 to hairpin toward"
    else
        hp=$(ns "python3 -c \"
import socket, threading, time
srv=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); srv.bind(('100.64.0.16',7000)); srv.settimeout(6.0)
res={}
def wait():
    try:
        d,a=srv.recvfrom(2048); res['from']=a[0]; res['data']=d.decode()
    except Exception as e: res['err']=type(e).__name__
t=threading.Thread(target=wait); t.start(); time.sleep(0.3)
cli=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); cli.bind(('100.64.1.11',7100))
for i in range(8):
    cli.sendto(b'hairpin',('$hpa',$hpp)); time.sleep(0.3)
t.join(7)
print(res.get('from','none'), res.get('data',res.get('err','none')))
\"" 2>/dev/null | tr -d '\r')
        echo "target=$hpext result=$hp" > "$EV/hairpin.txt"
        case "$hp" in
            *hairpin*) ok "hairpin: .11 reached .16 through its external $hpext, source seen as ${hp%% *}";;
            *) bad "hairpin failed: aimed at $hpext, listener saw [$hp]";;
        esac
    fi

    # 6. the operator surface agrees with the wire
    rc "show nat" > "$EV/show-nat.txt" 2>&1
    rc "show nat consistency" > "$EV/consistency.txt" 2>&1
    grep -qiE "0 violations|violations: *\[\]|no violations|agrees with itself" "$EV/consistency.txt" \
        && ok "show nat consistency reports a clean session store" \
        || bad "show nat consistency is not clean: $(head -3 "$EV/consistency.txt" | tr '\n' ' ')"
    lk=$(rc "show nat lookup udp 100.64.0.11:5100 $PIP:9999" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
    echo "$lk" > "$EV/lookup.txt"
    echo "$lk" | grep -qE '198\.51\.100\.' && ok "show nat lookup explains the live mapping" \
        || bad "show nat lookup did not name an external: $(echo "$lk" | head -2 | tr '\n' ' ')"

    # 7. sessions survive an unrelated commit
    before=$(nat_json | python3 -c 'import json,sys
d=json.load(sys.stdin); print(d.get("sessActive", d.get("sessions",{}).get("active",0)))' 2>/dev/null)
    rc "set system hostname cgndut-qa" >/dev/null 2>&1
    cm=$(rc "commit -comment qa-unrelated" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | head -2)
    after=$(nat_json | python3 -c 'import json,sys
d=json.load(sys.stdin); print(d.get("sessActive", d.get("sessions",{}).get("active",0)))' 2>/dev/null)
    echo "before=$before after=$after commit=$cm" > "$EV/commit-persist.txt"
    if [ "${after:-0}" -ge "${before:-1}" ] && [ "${before:-0}" -gt 0 ]; then
        ok "an unrelated commit did not flush sessions ($before -> $after)"
    else
        bad "sessions changed across an unrelated commit ($before -> $after)"
    fi
}

phase_exhaust() {
    sec "refusals under live traffic, on a $DRIVER outside interface"
    # A pool with exactly 100 ports, so exhaustion is reachable in seconds.
    # Two rules, two pools. The control subscriber must sit on a DIFFERENT pool:
    # a subscriber sharing the exhausted pool is *supposed* to be refused (that
    # is what exhaustion means), so testing it there asserts nothing. What must
    # hold is that one pool running dry does not touch traffic on another.
    out=$(start_dut "nat {
    pool tiny  { address 198.51.100.65; port-range 20000-20099; }
    pool other { address 198.51.100.66; }
    cgnat subs  { from 100.64.0.0/24; pool tiny; }
    cgnat subs2 { from 100.64.1.0/24; pool other; }
    timeouts { udp 300; icmp 60; }
}")
    case "$out" in *DAEMON-UP*) ok "teraplane up with a 100-port pool";;
        *) bad "daemon did not start: $out"; return;; esac
    # 500 distinct source ports from one subscriber: 100 can map, the rest cannot.
    ns "python3 -c \"
import socket,time
socks=[]
for p in range(30000,30500):
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('100.64.0.10',p)); s.settimeout(0.05)
        s.sendto(b'x',('$PIP',9999)); socks.append(s)
    except Exception: pass
time.sleep(2)
\"" >/dev/null 2>&1
    err=$(rc "show nat errors" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'); echo "$err" > "$EV/nat-errors.txt"
    echo "$err" | grep -qi "pool-exhausted" && ok "show nat errors names pool-exhausted" \
        || bad "no pool-exhausted row in show nat errors"
    n=$(echo "$err" | grep -i "pool-exhausted" | grep -oE '[0-9]+' | head -1)
    [ "${n:-0}" -gt 0 ] && ok "the pool-exhausted counter moved ($n refusals)" \
        || bad "pool-exhausted counted ${n:-0} while 500 sockets fought over 100 ports"
    # The control: an exhausted pool must not disturb a subscriber on another one.
    r=$(ns "ping -c5 -W1 -I 100.64.1.11 $PIP" 2>/dev/null | grep -c "bytes from")
    [ "${r:-0}" -ge 3 ] && ok "a subscriber on a different pool is unaffected ($r/5 replies)" \
        || bad "exhausting one pool broke a subscriber on another: ${r:-0}/5"
    # And a subscriber on the exhausted pool is refused, not silently dropped:
    # the count above already moved, so record what an operator would see.
    rc "show nat subscribers 100.64.0.10" > "$EV/exhaust-subscriber.txt" 2>&1
    r2=$(ns "ping -c3 -W1 -I 100.64.0.19 $PIP" 2>/dev/null | grep -c "bytes from")
    echo "same-pool subscriber replies: $r2/3 (0 is correct while the pool is dry)" >> "$EV/exhaust-subscriber.txt"
    rc "show nat" > "$EV/show-nat-exhaust.txt" 2>&1
    rc "show nat consistency" > "$EV/consistency-exhaust.txt" 2>&1
    grep -qiE "0 violations|violations: *\[\]|no violations|agrees with itself" "$EV/consistency-exhaust.txt" \
        && ok "the store is consistent after exhaustion" || bad "store inconsistent after exhaustion"
}

phase_blocks() {
    sec "port blocks and deterministic attribution, on a $DRIVER outside interface"
    out=$(start_dut "nat {
    pool public { prefix $POOL; port-range 2048-63487; }
    cgnat subs { from 100.64.0.0/24; pool public; mode deterministic; ports-per-subscriber 1024; }
    timeouts { udp 300; icmp 60; }
}")
    case "$out" in *DAEMON-UP*) ok "teraplane up in deterministic mode";;
        *) bad "daemon did not start: $out"; return;; esac
    sn=$(rc "show nat" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'); echo "$sn" > "$EV/show-nat-det.txt"
    echo "$sn" | grep -qi "deterministic" && ok "show nat prints the deterministic plan" \
        || bad "show nat does not mention the deterministic plan"
    # forward/reverse must invert each other for several subscribers
    okc=0; badc=0
    for i in 10 11 12 13 14; do
        f=$(rc "show nat forward 100.64.0.$i" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
        addr=$(echo "$f" | grep -oE '198\.51\.100\.[0-9]+' | head -1)
        lo=$(echo "$f" | grep -oE '[0-9]+-[0-9]+' | head -1 | cut -d- -f1)
        if [ -n "$addr" ] && [ -n "$lo" ]; then
            r=$(rc "show nat reverse $addr:$lo" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
            echo "$f" >> "$EV/det-forward.txt"; echo "$r" >> "$EV/det-reverse.txt"
            echo "$r" | grep -q "100.64.0.$i" && okc=$((okc+1)) || badc=$((badc+1))
        else
            badc=$((badc+1))
        fi
    done
    [ "$okc" -ge 5 ] && ok "show nat forward/reverse invert each other for $okc subscribers" \
        || bad "deterministic arithmetic disagreed for $badc of 5 subscribers"
    # and the wire agrees with the arithmetic
    f=$(rc "show nat forward 100.64.0.15" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
    addr=$(echo "$f" | grep -oE '198\.51\.100\.[0-9]+' | head -1)
    rng=$(echo "$f" | grep -oE '[0-9]+-[0-9]+' | head -1)
    udp_from 100.64.0.15 6000 "$PIP" 9999 4 >/dev/null
    live=$(rc "-json show nat sessions -inside 100.64.0.15" 2>/dev/null | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: print(""); raise SystemExit
rows=d if isinstance(d,list) else d.get("sessions",[])
print(rows[0].get("external","") if rows else "")' 2>/dev/null | tr -d '\r')
    echo "promised=$addr:$rng live=$live" > "$EV/det-wire.txt"
    lp=$(echo "$live" | sed 's/.*://'); la=$(echo "$live" | sed 's/:.*//')
    lo=${rng%-*}; hi=${rng#*-}
    if [ -n "$live" ] && [ "$la" = "$addr" ] && [ "${lp:-0}" -ge "${lo:-1}" ] && [ "${lp:-0}" -le "${hi:-0}" ]; then
        ok "the live mapping $live falls inside the promised block $addr:$rng"
    else
        bad "the wire disagrees with the arithmetic: live=$live promised=$addr:$rng"
    fi
}

phase_load() {
    sec "CGNAT under RSS on $DRIVER (many queues, real traffic)"
    QUEUES=16
    out=$(start_dut "nat {
    max-sessions 4000000;
    pool public { prefix $POOL; }
    cgnat subs { from 100.64.0.0/10; pool public; max-sessions-per-subscriber 200000; max-ports-per-subscriber 200000; }
    timeouts { udp 300; icmp 60; }
}")
    case "$out" in *DAEMON-UP*) ok "teraplane up with 16 queues on $DRIVER";;
        *) bad "daemon did not start: $out"; return;; esac
    # Sustained traffic from the netns through the NAT and out the 100G port.
    dut "sudo setsid nohup sudo ip netns exec cgn-s /tmp/m6/teractl.qa traffic gen cgnip \
         -backend afpacket -workers 2 -dst-ip $PIP -dst-mac \$(cat /sys/class/net/cgni/address) \
         -src-ip 100.64.0.10 -flows 64 -sport-scatter 64 -size 64 -pps 400k -duration 30s \
         >/tmp/cgload.log 2>&1 </dev/null &" >/dev/null 2>&1
    sleep 12
    rc "-json show nat" > "$EV/load-nat.json" 2>/dev/null
    act=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(d.get("sessActive", d.get("sessions",{}).get("active",0)))' "$EV/load-nat.json" 2>/dev/null)
    [ "${act:-0}" -ge 1000 ] && ok "the session table filled under load ($act active)" \
        || bad "only ${act:-0} sessions active under a 400 kpps offer"
    rc "show workers" > "$EV/load-workers.txt" 2>&1
    rc "show nat consistency" > "$EV/load-consistency.txt" 2>&1
    grep -qiE "0 violations|violations: *\[\]|no violations|agrees with itself|indexes are sound" "$EV/load-consistency.txt" \
        && ok "the store is consistent under load" || bad "store inconsistent under load"
    # clear under load
    t0=$(date +%s); rc "clear nat sessions -all" >/dev/null 2>&1; t1=$(date +%s)
    [ $((t1-t0)) -le 5 ] && ok "clear nat sessions -all returned in $((t1-t0))s under load" \
        || bad "clear nat sessions -all took $((t1-t0))s"
    sleep 5
    rc "show nat consistency" > "$EV/load-consistency2.txt" 2>&1
    grep -qiE "0 violations|violations: *\[\]|no violations|agrees with itself|indexes are sound" "$EV/load-consistency2.txt" \
        && ok "the store is still consistent after a clear under load" || bad "store inconsistent after clear"
    dut "sudo pkill -f 'traffic gen' 2>/dev/null; true" >/dev/null 2>&1
    rc "show counters" > "$EV/load-counters.txt" 2>&1
    grep -i panic "$EV/load-counters.txt" | grep -qE "[1-9]" && bad "the panic counter moved under load" \
        || ok "no panics under load"
}

phase_compose() {
    sec "pool isolation between two cgnat rules, on a $DRIVER outside interface"
    # Two rules, two pools, no exhaustion anywhere. A subscriber matched by
    # ruleA must be translated to an address of ruleA's pool. Anything else is
    # an attribution failure: an operator who separates subscriber classes into
    # separate address blocks (for logging, for abuse desks, for reputation)
    # would find class A leaving from class B's addresses.
    out=$(start_dut "nat {
    pool poolA { address 198.51.100.65; }
    pool poolB { address 198.51.100.66; }
    cgnat ruleA { from 100.64.0.0/24; pool poolA; }
    cgnat ruleB { from 100.64.1.0/24; pool poolB; }
}")
    case "$out" in *DAEMON-UP*) ok "teraplane up with two pools and two cgnat rules";;
        *) bad "daemon did not start: $out"; return;; esac

    udp_from 100.64.0.10 6001 "$PIP" 9999 3 >/dev/null
    udp_from 100.64.1.11 6002 "$PIP" 9999 3 >/dev/null
    rc "show nat" > "$EV/compose-show-nat.txt" 2>&1
    rc "show nat subscribers" > "$EV/compose-subscribers.txt" 2>&1
    exta=$(rc "-json show nat sessions -inside 100.64.0.10" 2>/dev/null | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: raise SystemExit
rows=d if isinstance(d,list) else d.get("sessions",[])
print(rows[0].get("external","") if rows else "")' 2>/dev/null | tr -d '\r')
    extb=$(rc "-json show nat sessions -inside 100.64.1.11" 2>/dev/null | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: raise SystemExit
rows=d if isinstance(d,list) else d.get("sessions",[])
print(rows[0].get("external","") if rows else "")' 2>/dev/null | tr -d '\r')
    echo "ruleA subscriber -> $exta (want 198.51.100.65)" >  "$EV/compose-verdict.txt"
    echo "ruleB subscriber -> $extb (want 198.51.100.66)" >> "$EV/compose-verdict.txt"
    case "$exta" in 198.51.100.65:*) ok "ruleA's subscriber uses ruleA's pool ($exta)";;
        "") bad "ruleA's subscriber has no session at all";;
        *) bad "ruleA's subscriber was translated to $exta, which is NOT in its rule's pool (198.51.100.65)";; esac
    case "$extb" in 198.51.100.66:*) ok "ruleB's subscriber uses ruleB's pool ($extb)";;
        "") bad "ruleB's subscriber has no session at all";;
        *) bad "ruleB's subscriber was translated to $extb, which is NOT in its rule's pool (198.51.100.66)";; esac
}

# ============================ run ===========================================
topo_up; peer_up
case "$PHASE" in
    eim)      phase_eim;;
    compose)  phase_compose;;
    exhaust)  phase_exhaust;;
    blocks)   phase_blocks;;
    load)     phase_load;;
    all)      phase_eim; phase_compose; phase_blocks; phase_exhaust; phase_load;;
    *) echo "unknown phase $PHASE"; exit 2;;
esac

sec "teardown"
dut "sudo pkill -9 -f 'teraplane[.a-z]* -config /tmp/cg[.]conf' 2>/dev/null; sudo rm -f $SOCK; sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
topo_down; peer_down
dut "ip netns list | grep -c cgn-s" | grep -q "^0" && ok "the subscriber netns is gone" || bad "cgn-s netns left behind"

echo -e "\n\033[1;36m== result ==\033[0m  \033[1;32m$pass\033[0m passed, \033[1;31m$fail\033[0m failed  (driver $DRIVER, phase $PHASE, evidence in $EV)"
[ "$fail" -eq 0 ]
