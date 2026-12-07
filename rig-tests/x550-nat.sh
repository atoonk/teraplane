#!/usr/bin/env bash
# NAT and carrier-grade NAT on the Ashburn X550 trio, real NICs only, walked
# against the published documentation (configuration/nat, configuration/cgnat,
# configuration/pcp, configuration/flow-export, the NAT tab of
# operations/observability). No network namespaces anywhere: each role is its
# own physical machine and every packet crosses the X550 ports and the switch.
#
#   ash-2 subscribers        ash-1 Teraplane (this box)              ash-3 the internet
#   vlan.2154                eno2.2154 100.64.0.1/24 nat inside      vlan.2131 198.18.131.3 .4 .5
#   100.64.0.10 .11 .12 --VLAN 2154-- | --VLAN 2131-- 198.18.131.1/24 nat outside
#                                                                   routes the pool and the
#                                                                   static externals back to ash-1
#
# Three phases per driver, each a config the docs show:
#   regular  masquerade + port-forward + static-nat, live `set`, timeouts, lookup
#   cgnat    a pool built from prefix/range/address/exclude/port-range, paired
#            pooling, EIM/EIF, hairpin, fairness, port-block logging to syslog
#            and IPFIX collectors behind the dataplane port AND one on the
#            management network, hold-down and interim re-logging, PCP,
#            flow export, Prometheus metrics
#   det      deterministic attribution: the refused commit, forward/reverse,
#            the block on the wire
#
# Only eno2 is touched, on every box. eno1 is management and is never named
# except to prove it is a different PCI function; the one thing that crosses
# it is a syslog collector on ash-3's management address, which is the
# documented "collector on the management network" case.
#
# Usage: ASH2=root@host ASH3=root@host BIN=dir bash rig-tests/x550-nat.sh [afxdp|dpdk|all]
#   BIN holds teraplane, teractl (built with DPDK=1) and pcpc (go build ./test/pcp/pcpc).
set -u
ASH2=${ASH2:?}; ASH3=${ASH3:?}; BIN=${BIN:?}; MODE=${1:-all}
SSH="ssh -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR"
SCP="scp -q -o BatchMode=yes -o LogLevel=ERROR"
IF=eno2; MGMT=eno1
D=/root/tpd/x550nat; SOCK=$D/api.sock; CONF=$D/nat.conf
TP=$BIN/teraplane; TC="$BIN/teractl -socket $SOCK"
COLL=$(dirname "$0")/../synthetic-e2e-tests/369-cgnat-logging/collector.py
IN_GW=100.64.0.1; OUT_GW=198.18.131.1
S10=100.64.0.10; S11=100.64.0.11; S12=100.64.0.12
R3=198.18.131.3; R4=198.18.131.4; R5=198.18.131.5
MGMT3=${ASH3#*@}
METRICS=127.0.0.1:9134
pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }
a2()  { timeout 120 $SSH "$ASH2" "$@"; }
a3()  { timeout 120 $SSH "$ASH3" "$@"; }
# pyj <expr>: evaluate a python expression over the JSON on stdin (as d).
pyj() { python3 -c "import json,sys
try:
    d=json.load(sys.stdin)
except Exception as e:
    print('NOJSON'); sys.exit()
try:
    print($1)
except Exception as e:
    print('ERR', e)"; }
# jfind <obj> <key>: first value of a key anywhere in the JSON, case-insensitive.
jget() { pyj "next((v for k,v in (d.items() if isinstance(d,dict) else []) if k.lower()=='$1'.lower()), 'MISSING')"; }

sec "0. safety"
BDF=$(basename "$(readlink -f /sys/class/net/$IF/device)"); MBDF=$(basename "$(readlink -f /sys/class/net/$MGMT/device)")
[ -n "$BDF" ] && [ "$BDF" != "$MBDF" ] || { echo "REFUSING: eno2=$BDF eno1=$MBDF"; exit 1; }
ok "ash-1 eno2 is $BDF, management eno1 is $MBDF"
[ "$(hostname)" = m4-metal-small-ash-1 ] || { echo "REFUSING: run this on ash-1 (got $(hostname))"; exit 1; }
pgrep -af 'tera[p]lane -config' >/dev/null && { echo "REFUSING: a teraplane daemon is already running here"; exit 1; }
for b in teraplane teractl pcpc; do [ -x "$BIN/$b" ] || { echo "REFUSING: $BIN/$b missing"; exit 1; }; done
SNAP_2131=$(ip -4 -br addr show vlan.2131 2>/dev/null | awk '{for(i=3;i<=NF;i++) print $i}' | tr '\n' ' ')
SNAP_2154=$(ip -4 -br addr show vlan.2154 2>/dev/null | awk '{for(i=3;i<=NF;i++) print $i}' | tr '\n' ' ')
SNAP_RT=$(ip route show dev vlan.2154 2>/dev/null | grep ' via ')
A2_HAD_2154=$(a2 "ip link show vlan.2154 >/dev/null 2>&1 && echo yes || echo no")
echo "    snapshot ash-1: vlan.2131=$SNAP_2131 vlan.2154=$SNAP_2154 routes=[$SNAP_RT]; ash-2 had vlan.2154: $A2_HAD_2154"

sec "1. stage the hosts"
mkdir -p $D; rm -f $SOCK
a2 "mkdir -p $D/www; echo hello-from-ash2 > $D/www/index.html"; a3 "mkdir -p $D/www; echo hello-from-ash3 > $D/www/index.html"
$SCP "$BIN/pcpc" "$ASH2:$D/pcpc"
sed 's/select.select(\[ss, si\], \[\], \[\], 60)/select.select([ss, si], [], [], 900)/' "$COLL" > $D/collector.py; $SCP $D/collector.py "$ASH3:$D/collector.py"
# udprecv.py <bind-ip> <port> <seconds> <out> [poke-ip:port]...: pokes each destination
# once from the socket (creating the NAT mapping), then logs every datagram as "FROM ip:port payload"
cat > $D/udprecv.py <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2])))
for d in sys.argv[5:]:
    ip, p = d.rsplit(":", 1); s.sendto(b"poke", (ip, int(p)))
s.settimeout(1.0); end = time.time() + float(sys.argv[3]); out = open(sys.argv[4], "a", buffering=1)
while time.time() < end:
    try:
        b, a = s.recvfrom(2000); out.write("FROM %s:%d %s\n" % (a[0], a[1], b.decode(errors="replace")))
    except socket.timeout:
        pass
PY
# udpsend.py <src-ip> <src-port> <payload> <dst-ip:port>...: one socket, several destinations (EIM)
cat > $D/udpsend.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2])))
for d in sys.argv[4:]:
    ip, p = d.rsplit(":", 1); s.sendto(sys.argv[3].encode(), (ip, int(p)))
PY
# nfcount.py <bind-ip> <out> <port>...: count flow-export datagrams per port
cat > $D/nfcount.py <<'PY'
import socket, sys, select
socks = []
for p in sys.argv[3:]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(p))); socks.append(s)
f = open(sys.argv[2], "a", buffering=1)
while True:
    r, _, _ = select.select(socks, [], [], 120)
    if not r: break
    for s in r:
        b, a = s.recvfrom(65535); f.write("NF port=%d from=%s ver=%d\n" % (s.getsockname()[1], a[0], int.from_bytes(b[0:2], "big")))
PY
for f in udprecv.py udpsend.py nfcount.py; do $SCP $D/$f "$ASH2:$D/$f"; $SCP $D/$f "$ASH3:$D/$f"; done

# ash-2: three subscribers on its real vlan.2154; the public ranges route via Teraplane.
a2 "ip link show vlan.2154 >/dev/null 2>&1 || ip link add link $IF name vlan.2154 type vlan id 2154
    ip link set vlan.2154 up; sleep 1
    for a in $S10 $S11 $S12; do ip addr replace \$a/24 dev vlan.2154; done
    for p in 198.18.131.0/24 198.51.100.0/24 203.0.113.0/24; do ip route replace \$p via $IN_GW dev vlan.2154; done; true"
a2 "ip -4 -br addr show vlan.2154" | grep -q "$S10/24" && ok "ash-2: subscribers $S10 $S11 $S12 on vlan.2154, public ranges via $IN_GW" || bad "ash-2 setup: $(a2 'ip -4 -br addr show vlan.2154')"
# ash-3: the internet, on its real vlan.2131; the pool and the static externals are ROUTED to ash-1.
a3 "for a in $R3 $R4 $R5; do ip addr replace \$a/24 dev vlan.2131; done
    for p in 198.51.100.0/24 203.0.113.0/24; do ip route replace \$p via $OUT_GW dev vlan.2131; done; true"
a3 "ip -4 -br addr show vlan.2131" | grep -q "$R3/24" && ok "ash-3: $R3 $R4 $R5 on vlan.2131, pool + static externals routed via $OUT_GW" || bad "ash-3 setup"

# long-lived helpers on the far hosts: kill in one ssh call, launch in another
# (a pkill whose pattern is spelled by a later line of the same shell kills that shell).
a2 "pkill -f 'http[.]server 8080' 2>/dev/null; true"
a2 "cd $D/www; setsid python3 -m http.server 8080 --bind $S10 >/dev/null 2>&1 < /dev/null & setsid python3 -m http.server 8080 --bind $S12 >/dev/null 2>&1 < /dev/null & sleep 1; true"
a3 "pkill -f 'http[.]server 8000' 2>/dev/null; pkill -f 'iperf3 -s -B 198[.]18' 2>/dev/null; pkill -f '[c]ollector.py' 2>/dev/null; pkill -f '[n]fcount.py' 2>/dev/null; true"
a3 "cd $D/www; setsid python3 -m http.server 8000 --bind $R3 >/dev/null 2>&1 < /dev/null & setsid nohup iperf3 -s -B $R3 -p 5311 >/dev/null 2>&1 < /dev/null & sleep 1; true"

write_conf() { # <driver block> <phase>
    local drv=$1 phase=$2 natblock sysextra="" PCPBLK=""
    # PCP="" means the documented pcp block; PCP=none leaves it out.
    [ "${PCP:-}" = none ] || PCPBLK="pcp {
        lifetime { minimum 120; maximum 86400; }
        max-mappings-per-subscriber 32;
        rate-limit 4;
    }"
    case $phase in
    regular) natblock="nat {
    masquerade lan-out { from 100.64.0.0/24; to $OUT_GW; }
    port-forward web { protocol tcp; external $OUT_GW port 8080; internal $S10 port 8080; }
    static-nat host12 { internal $S12; external 203.0.113.12; }
}" ;;
    cgnat) natblock="nat {
    pool public {
        prefix  198.51.100.0/29;
        range   198.51.100.16-198.51.100.19;
        address 198.51.100.32;
        exclude 198.51.100.0/32;
        port-range 2048-63487;
    }
    cgnat subscribers {
        from 100.64.0.0/24;
        pool public;
        max-sessions-per-subscriber 8192;
        max-ports-per-subscriber ${PORTS_PER_SUB:-512};
        port-block-size 128;
        block-idle-timeout 30;
        ${FILTERING:-}
    }
    timeouts { udp 10; icmp 10; }
    logging {
        collector $R3 { format syslog; port 5514; }
        collector $R3 { format ipfix;  port 4739; }
        collector $MGMT3 { format syslog; port 5515; }
        interim-interval 60;
    }
    $PCPBLK
}"
    sysextra="flows { export { collector $R3 { port 2055; format netflow-v9; } collector $R3 { port 4740; format ipfix; } active-timeout 10; } }" ;;
    det) natblock="nat {
    pool public { prefix 198.51.100.0/29; }
    cgnat subscribers {
        from ${DET_FROM:-100.64.0.0/24};
        pool public;
        mode deterministic;
        ports-per-subscriber 2048;
    }
}" ;;
    esac
    cat > $CONF <<CONF
system { hostname x550-nat; metrics { listen 127.0.0.1; port 9134; } $sysextra }
interfaces {
    $IF {
        $drv
        vlan 2154 { address $IN_GW/24;  nat inside;  }
        vlan 2131 { address $OUT_GW/24; nat outside; }
    }
}
$natblock
CONF
}
stop_daemon() { pkill -f 'tera[p]lane -config' 2>/dev/null; sleep 2; }
reload() { # load + commit the current $CONF; prints the daemon's answer
    local out; out=$($TC config load $CONF 2>&1 && $TC commit 2>&1); echo "$out"
    # A "(port restart)" plan rebinds AF_XDP, and ixgbe answers that with a full
    # adapter reset: the 10G link is down for 4-6 s. Wait for it before testing.
    echo "$out" | grep -q '(port restart)' && wait_link >&2
}
wait_link() {
    local i; for i in $(seq 1 30); do
        a2 "ping -c1 -W1 -I $S10 $IN_GW >/dev/null 2>&1" && a3 "ping -c1 -W1 -I $R3 $OUT_GW >/dev/null 2>&1" && { echo "    (port restart: both sides answer again after ~${i}s)"; return 0; }
    done; echo "    (port restart: link did not come back in 30 s)"; return 1
}
cap3() { # cap3 <filter> <count>: capture on ash-3's vlan.2131 in the background
    a3 "rm -f $D/cap.txt; setsid timeout 6 tcpdump -lnni vlan.2131 -c $2 '$1' > $D/cap.txt 2>/dev/null < /dev/null & sleep 1"
}
capget() { sleep 2; a3 "cat $D/cap.txt"; }
listen10() { # listen10 <poke-dst>...: a fresh S10:40000 socket on ash-2 that pokes the remotes, then listens 120 s
    a2 "pkill -f '[u]dprecv.py' 2>/dev/null; true"
    a2 ": > $D/rx.txt; setsid python3 $D/udprecv.py $S10 40000 120 $D/rx.txt $* >/dev/null 2>&1 < /dev/null & sleep 1"
}
sess_ext() { # sess_ext <inside-ip> [proto]: EXTERNAL column(s) of that subscriber's sessions
    $TC -json show nat sessions -inside $1 | pyj "'\n'.join(s.get('external','') for s in (d.get('sessions') or []) if not '$2' or s.get('proto','')=='$2')"
}
dut_txdrops() { $TC -json show interfaces 2>/dev/null | pyj "sum(i.get('txDrops',0) for i in (d.get('interfaces',d) if isinstance(d,dict) else d) if i.get('name','').startswith('$IF'))"; }
nic_drops() { $1 "ethtool -S $IF | awk '/rx_no_dma_resources|rx_missed_errors/{gsub(\":\",\"\"); s+=\$2} END{print s+0}'"; }
iperf_pair() { # iperf_pair <label>: ash-2 S10 <-> ash-3 R3 through the NAT, both directions
    for dir in "" "-R"; do
        local BD=$(dut_txdrops) B3=$(nic_drops a3) B2=$(nic_drops a2)
        J=$(a2 "iperf3 -c $R3 -B $S10 -p 5311 -t 6 -P 4 $dir -J 2>&1")
        local AD=$(dut_txdrops) A3=$(nic_drops a3) A2=$(nic_drops a2)
        G=$(echo "$J" | pyj "('ERR '+d['error']) if 'error' in d else '%.2f Gbit/s, %d retransmits' % (d['end']['sum_received']['bits_per_second']/1e9, d['end']['sum_sent'].get('retransmits',0))")
        case "$G" in ERR*|NOJSON*) bad "$1 iperf3 ${dir:-forward}: $G";; *) ok "$1 iperf3 ${dir:-forward} (4 streams): $G  [Teraplane tx-drops +$((AD-BD)), NIC ring drops ash-3 +$((A3-B3)) ash-2 +$((A2-B2))]";; esac
    done
}

# ---------------------------------------------------------------- regular NAT
regular_tests() {
    local L=$1
    sec "$L regular: masquerade $S10 -> $R3 (ping, and what the wire shows)"
    cap3 "icmp and host $R3" 20
    R=$(a2 "ping -c10 -i0.1 -W1 -I $S10 $R3 | tail -2 | head -1")
    echo "$R" | grep -q ' 0% packet loss' && ok "$L: $S10 -> $R3: $R" || bad "$L: $S10 -> $R3: $R"
    CAP=$(capget); NM=$(echo "$CAP" | grep -c "IP $OUT_GW > $R3: ICMP echo request"); NP=$(echo "$CAP" | grep -c '100\.64\.')
    [ "$NM" -ge 5 ] && [ "$NP" -eq 0 ] && ok "$L: on the wire the requests come from $OUT_GW ($NM seen), the private address never appears" \
        || bad "$L: wire: masqueraded=$NM private=$NP; $(echo "$CAP" | head -3)"
    SR=$($TC -json show nat sessions -inside $S10 | pyj "[(s.get('proto'),s.get('external'),s.get('rule')) for s in d.get('sessions') or []]")
    echo "$SR" | grep -q "'icmp', '$OUT_GW:.*'lan-out'" && ok "$L: show nat sessions: icmp session for $S10 behind $OUT_GW, rule lan-out" || bad "$L: sessions: $SR"

    sec "$L regular: TCP through the masquerade keeps its source port when free"
    R=$(a2 "curl -s --max-time 4 --interface $S10 --local-port 43210 http://$R3:8000/")
    SR=$($TC -json show nat sessions -inside $S10 | pyj "[(s.get('inside'),s.get('external')) for s in d.get('sessions') or [] if s.get('proto')=='tcp']")
    [ "$R" = hello-from-ash3 ] && ok "$L: curl $S10 -> http://$R3:8000/ answered" || bad "$L: curl answered '$R'"
    echo "$SR" | grep -q "'$S10:43210', '$OUT_GW:43210'" && ok "$L: inside $S10:43210 left as $OUT_GW:43210 (port preserved)" || bad "$L: tcp sessions: $SR"

    sec "$L regular: port-forward $OUT_GW:8080 -> $S10:8080 (curl from ash-3)"
    R=$(a3 "curl -s --max-time 4 --interface $R3 http://$OUT_GW:8080/")
    [ "$R" = hello-from-ash2 ] && ok "$L: curl $R3 -> http://$OUT_GW:8080/ reached the inside server" || bad "$L: port-forward curl: '$R'"
    H=$($TC -json show nat | pyj "[(r.get('name'),r.get('kind'),r.get('hits')) for r in (d.get('rules') or [])]")
    echo "$H" | grep -q "'web', 'port-forward', [1-9]" && ok "$L: show nat counts hits on rule web" || bad "$L: rules: $H"

    sec "$L regular: static-nat $S12 <-> 203.0.113.12, both ways, any protocol"
    R=$(a3 "ping -c5 -i0.2 -W1 -I $R3 203.0.113.12 | tail -2 | head -1")
    echo "$R" | grep -q ' 0% packet loss' && ok "$L: ash-3 ping 203.0.113.12 lands on $S12: $R" || bad "$L: inbound static-nat ping: $R"
    R=$(a3 "curl -s --max-time 4 --interface $R3 http://203.0.113.12:8080/")
    [ "$R" = hello-from-ash2 ] && ok "$L: TCP to 203.0.113.12:8080 reaches $S12 (no port-forward needed)" || bad "$L: static-nat tcp: '$R'"
    cap3 "icmp and host $R3" 20
    a2 "ping -c5 -i0.2 -W1 -I $S12 $R3 >/dev/null; true"
    CAP=$(capget); NS=$(echo "$CAP" | grep -c "IP 203.0.113.12 > $R3: ICMP echo request"); NW=$(echo "$CAP" | grep -c "IP $OUT_GW > $R3: ICMP echo request")
    [ "$NS" -ge 3 ] && [ "$NW" -eq 0 ] && ok "$L: $S12's outbound leaves as 203.0.113.12 ($NS), not via the masquerade ($NW)" || bad "$L: static outbound: static=$NS masq=$NW"

    sec "$L regular: the 3am commands"
    R=$($TC show nat lookup udp 100.64.0.77:51344 8.8.8.8:53 2>&1)
    echo "$R" | grep -q "never been seen" && ok "$L: show nat lookup on an unseen host: '$(echo "$R" | grep note | sed 's/  */ /g')'" || bad "$L: lookup: $R"
    R=$($TC show nat errors 2>&1)
    echo "$R" | grep -q "^REASON" && echo "$R" | grep -q "subscriber-port-limit" && ok "$L: show nat errors lists reasons with meanings ($(echo "$R" | grep -c -v '^REASON') rows)" || bad "$L: show nat errors: $R"
    R=$($TC show nat 2>&1)
    echo "$R" | grep -q "^POOL $OUT_GW:" && echo "$R" | grep -q "^RULE" && ok "$L: show nat prints one POOL line for $OUT_GW and the RULE table" || bad "$L: show nat: $(echo "$R" | head -5)"
    echo "$R" | sed 's/^/    /' | head -12

    sec "$L regular: live edits with set (the docs' static-nat one-liner)"
    R1=$($TC set nat static-nat host11 internal $S11 2>&1); R2=$($TC set nat static-nat host11 external 203.0.113.11 2>&1)
    echo "$R1" | grep -q "internal and external must be IPv4" && ok "$L: the first set prints the documented 'internal and external must be IPv4'" || bad "$L: first set printed '$R1'"
    [ -z "$(echo "$R2" | grep -i error)" ] && ok "$L: the second set completes the rule quietly" || bad "$L: second set: $R2"
    R=$(a3 "ping -c3 -i0.2 -W1 -I $R3 203.0.113.11 | tail -2 | head -1")
    echo "$R" | grep -q '100% packet loss' && ok "$L: before commit the rule is only in the candidate: ping 203.0.113.11 gets nothing (the CLI page says 'Nothing is applied until commit')" \
        || bad "$L: set took effect without a commit? $R"
    $TC set nat timeouts udp 120 >/dev/null 2>&1
    R=$($TC commit 2>&1); echo "    commit: $(echo "$R" | tail -1)"
    R=$(a3 "ping -c5 -i0.2 -W1 -I $R3 203.0.113.11 | tail -2 | head -1")
    echo "$R" | grep -q ' 0% packet loss' && ok "$L: after commit the set-added static-nat forwards: ping 203.0.113.11 -> $S11: $R" || bad "$L: set-added static-nat: $R"
    $TC show nat | grep -q "udp 120s" && ok "$L: set nat timeouts udp 120 + commit is live (show nat says udp 120s)" || bad "$L: timeouts: $($TC show nat | grep timeouts)"

    sec "$L regular: throughput through the masquerade (iperf3, 4 streams)"
    iperf_pair "$L regular:"
    M=$(curl -s --max-time 3 http://$METRICS/metrics | grep -c '^teraplane_nat')
    [ "${M:-0}" -gt 0 ] && ok "$L: /metrics exports $M teraplane_nat* samples" || bad "$L: no teraplane_nat metrics"
}

# ---------------------------------------------------------------- CGNAT
cgnat_tests() {
    local L=$1
    sec "$L cgnat: collectors on ash-3 (behind the dataplane port, and one on management)"
    a3 "rm -f $D/coll.txt $D/mgmt.txt $D/nf.txt; cd $D
        setsid python3 -u collector.py 5514 4739 $D/coll.txt $R3 >/dev/null 2>&1 < /dev/null &
        setsid python3 -u collector.py 5515 4741 $D/mgmt.txt $MGMT3 >/dev/null 2>&1 < /dev/null &
        setsid python3 -u nfcount.py $R3 $D/nf.txt 2055 4740 >/dev/null 2>&1 < /dev/null & sleep 1; true"
    PORTS_PER_SUB=512 FILTERING="" PCP="" write_conf "$DRV" cgnat
    R=$(reload); echo "$R" | grep -qi "error\|refused\|invalid" && bad "$L: cgnat config refused: $R" || ok "$L: masquerade -> cgnat with logging, pcp and flow export: live commit ($(echo "$R" | tail -1))"
    sleep 6
    $TC show nat logging | sed 's/^/    /'

    sec "$L cgnat: the pool grammar (prefix, range, address, exclude, port-range)"
    P=$($TC show nat | grep -c '^POOL 198.51.100'); Z=$($TC show nat | grep -c '^POOL 198.51.100.0:')
    [ "$P" = 12 ] && [ "$Z" = 0 ] && ok "$L: 12 pool addresses (8 + 4 + 1 - 1 excluded), 198.51.100.0 excluded" || bad "$L: POOL lines=$P excluded-present=$Z"

    sec "$L cgnat: three subscribers, three stable identities (paired pooling)"
    for s in $S10 $S11 $S12; do a2 "ping -c3 -i0.2 -W1 -I $s $R3 >/dev/null; ping -c3 -i0.2 -W1 -I $s $R4 >/dev/null; true"; done
    SUBS=$($TC -json show nat subscribers | pyj "[(s.get('address'),s.get('external')) for s in (d.get('subscribers') or [])]")
    echo "    $SUBS"
    N=$(echo "$SUBS" | grep -o "'100\.64\.0\.1[012]', '198\.51\.100\.[0-9]*'" | wc -l)
    [ "$N" = 3 ] && ok "$L: show nat subscribers: each of the three has exactly one pool address" || bad "$L: subscribers: $SUBS"
    E10=$(sess_ext $S10 icmp | cut -d: -f1 | sort -u)
    [ "$(echo "$E10" | wc -l)" = 1 ] && ok "$L: $S10 talked to two remotes and left from one address ($E10)" || bad "$L: $S10 externals: $E10"
    [ "$E10" != 198.51.100.0 ] && ok "$L: the excluded 198.51.100.0 was never handed out" || bad "$L: excluded address in use"
    $TC show nat subscribers | sed 's/^/    /'

    sec "$L cgnat: endpoint-independent mapping, then endpoint-independent filtering"
    listen10 $R3:9000 $R4:9000
    E=$(sess_ext $S10 udp | sort -u); PORT=${E#*:}
    [ "$(echo "$E" | wc -l)" = 1 ] && [ "$PORT" -ge 2048 ] && [ "$PORT" -le 63487 ] && ok "$L: one inside socket, two remotes, one external $E (port inside the pool's 2048-63487)" || bad "$L: EIM externals: $E"
    a3 "python3 $D/udpsend.py $R5 9999 unsolicited $E"; sleep 1
    a2 "grep -q 'FROM $R5:9999 unsolicited' $D/rx.txt" && ok "$L: a remote never contacted ($R5) reaches $S10 through the mapping (EIF, the STUN property)" || bad "$L: EIF: $(a2 "cat $D/rx.txt")"

    sec "$L cgnat: hairpin, $S11 reaches $S10 by its public address"
    a2 "python3 $D/udpsend.py $S11 40001 hairpin $E"; sleep 1
    HP=$(a2 "grep 'hairpin' $D/rx.txt | head -1")
    E11=$(sess_ext $S11 udp | head -1)
    echo "$HP" | grep -q "FROM 198.51.100" && ok "$L: delivered, and $S10 sees the sender as its PUBLIC address: $HP (session $E11)" || bad "$L: hairpin: '$HP'"
    HC=$($TC -json show nat | jget hairpin); [ "${HC:-0}" != MISSING ] && [ "${HC:-0}" -ge 1 ] && ok "$L: show nat counts $HC hairpinned" || bad "$L: hairpin counter: $HC"

    sec "$L cgnat: filtering address-dependent (refused with pcp, then applied)"
    PORTS_PER_SUB=512 FILTERING="filtering address-dependent;" PCP="" write_conf "$DRV" cgnat
    R=$($TC config load $CONF 2>&1; $TC commit 2>&1)
    echo "$R" | grep -qi "address-dependent" && ok "$L: refused while pcp is configured: $(echo "$R" | grep -i address-dependent | head -1 | cut -c1-120)" || bad "$L: address-dependent + pcp was accepted: $R"
    PORTS_PER_SUB=512 FILTERING="filtering address-dependent;" PCP=none write_conf "$DRV" cgnat
    R=$(reload); echo "$R" | grep -qi "error\|refused" && bad "$L: address-dependent without pcp refused: $R" || ok "$L: address-dependent without pcp: committed"
    $TC clear nat sessions -all >/dev/null 2>&1   # only the fresh outbound to R3 should make R3 a known remote
    listen10 $R3:9000; E=$(sess_ext $S10 udp | sort -u | head -1)
    a3 "python3 $D/udpsend.py $R5 9999 strict-unsolicited $E; python3 $D/udpsend.py $R3 9000 strict-known $E"; sleep 1
    RX=$(a2 "cat $D/rx.txt")
    echo "$RX" | grep -q "FROM $R3:9000 strict-known" && ! echo "$RX" | grep -q "strict-unsolicited" && ok "$L: the known remote is delivered, the stranger is dropped" || bad "$L: address-dependent: $RX"
    PORTS_PER_SUB=512 FILTERING="" PCP="" write_conf "$DRV" cgnat; reload >/dev/null 2>&1
    listen10 $R3:9000; E=$(sess_ext $S10 udp | sort -u | head -1)

    sec "$L cgnat: attribution records at the collectors"
    # The dataplane logging path needs ARP to the collector; at boot the first
    # sends land in the 5s redial hold-down (see natlog-dataplane-egress). Wait
    # for it to go green, then clear and drive a fresh block so the record is
    # cut after the path is warm rather than during the hold-down.
    for i in $(seq 1 12); do
        VS=$($TC -json show nat logging | pyj "[c.get('sent') for c in d.get('collectors') or [] if c.get('address')=='$R3' and c.get('format')=='ipfix'][0]")
        [ "${VS:-0}" -ge 2 ] && break; sleep 3
    done
    a3 ": > $D/coll.txt"; $TC clear nat sessions -all >/dev/null 2>&1; sleep 1
    for s in $S10 $S11 $S12; do a2 "ping -c3 -i0.2 -W1 -I $s $R3 >/dev/null; true"; done
    sleep 6
    C=$(a3 "cat $D/coll.txt"); MG=$(a3 "cat $D/mgmt.txt")
    PB=$(echo "$C" | grep "^SYSLOG PBADD $S10 " | head -1)
    LO=$(echo "$PB" | awk '{print $5}'); HI=$(echo "$PB" | awk '{print $6}')
    [ -n "$PB" ] && [ "$((HI-LO+1))" = 128 ] && [ "$LO" -ge 2048 ] && ok "$L: syslog PBADD for $S10: block $LO-$HI (128 ports, inside the port-range)" || bad "$L: PBADD: '$PB'"
    IX=$(echo "$C" | grep -c "^IPFIX 16 $S10 "); OR=$(echo "$C" | grep -c "^IPFIX-ORPHAN")
    echo "    collector datagrams: $(echo "$C" | grep -c '^DGRAM syslog') syslog, $(echo "$C" | grep -c '^DGRAM ipfix') ipfix; records: $(echo "$C" | grep -c '^SYSLOG') syslog, $(echo "$C" | grep -c '^IPFIX ') ipfix"
    [ "$IX" -ge 1 ] && [ "$OR" = 0 ] && ok "$L: IPFIX natEvent 16 for $S10 decoded against the templates ($IX records, 0 orphans; templates learned earlier in the stream)" || bad "$L: ipfix: records=$IX orphans=$OR"
    SRC=$(echo "$C" | grep -m1 '^DGRAM' | awk '{print $3}')
    echo "$SRC" | grep -q "^$OUT_GW:" && ok "$L: datagrams arrive from the outside interface's address ($SRC)" || bad "$L: datagram source '$SRC'"
    echo "$MG" | grep -q "^SYSLOG PBADD $S10 " && ok "$L: the management-network collector ($MGMT3:5515) got the same PBADD over the kernel socket" || bad "$L: mgmt collector: $(echo "$MG" | head -3)"
    NL=$($TC -json show nat logging)
    V3=$(echo "$NL" | pyj "[c.get('transport') for c in d.get('collectors') or [] if c.get('address')=='$R3' and c.get('port')==5514][0]")
    VM=$(echo "$NL" | pyj "[c.get('transport') for c in d.get('collectors') or [] if c.get('address')=='$MGMT3'][0]")
    echo "$V3" | grep -q "^dataplane via $IF.2131" && [ "$VM" = kernel ] && ok "$L: VIA: $R3 '$V3', $MGMT3 '$VM'" || bad "$L: VIA: $R3 '$V3' mgmt '$VM'"
    DR=$(echo "$NL" | jget dropped); [ "$DR" = 0 ] && ok "$L: show nat logging: 0 DROPPED" || bad "$L: dropped=$DR"
    S0=$(echo "$NL" | pyj "[c.get('sent') for c in d.get('collectors') or [] if c.get('address')=='$R3' and c.get('port')==5514][0]")
    $TC test nat logging >/dev/null 2>&1; sleep 1
    S1=$($TC -json show nat logging | pyj "[c.get('sent') for c in d.get('collectors') or [] if c.get('address')=='$R3' and c.get('port')==5514][0]")
    [ "$S1" -gt "$S0" ] && a3 "grep -q 'SYSLOG PBADD' $D/coll.txt" && ok "$L: test nat logging pushed a synthetic record through the real exporter (sent $S0 -> $S1)" || bad "$L: test nat logging: $S0 -> $S1"
    $TC show nat logging | sed 's/^/    /'

    sec "$L cgnat: PCP from $S10 (announce, map, the mapping on the wire, the log record)"
    listen10 $R3:9000; E=$(sess_ext $S10 udp | sort -u | head -1)   # a live outbound mapping on S10:40000 for MAP to adopt
    R=$(a2 "$D/pcpc -server $IN_GW -timeout 2s -op announce 2>&1"); echo "$R" | grep -q "result=SUCCESS" && ok "$L: ANNOUNCE: $(echo "$R" | grep epoch)" || bad "$L: announce: $R"
    R=$(a2 "$D/pcpc -server $IN_GW -timeout 2s -op map -proto udp -iport 40000 -lifetime 300 2>&1"); PEXT=$(echo "$R" | grep '^ext=' | cut -d= -f2)
    echo "$R" | grep -q "result=SUCCESS" && ok "$L: MAP udp 40000: ext=$PEXT lifetime=$(echo "$R" | grep lifetime= | cut -d= -f2)" || bad "$L: map: $R"
    [ "$PEXT" = "$E" ] && ok "$L: the MAP pinned the mapping outbound traffic already held ($E), external port unchanged" || bad "$L: pcp ext $PEXT vs session $E"
    a2 ": > $D/rx.txt"; a3 "python3 $D/udpsend.py $R5 9998 via-pcp $PEXT"; sleep 1
    a2 "grep -q 'FROM $R5:9998 via-pcp' $D/rx.txt" && ok "$L: inbound through the PCP mapping reaches $S10:40000" || bad "$L: pcp inbound: $(a2 "cat $D/rx.txt")"
    $TC show nat pcp | grep -q "$S10:40000" && ok "$L: show nat pcp lists the lease: $($TC show nat pcp | grep "$S10:40000" | sed 's/  */ /g')" || bad "$L: show nat pcp: $($TC show nat pcp)"
    $TC show nat pcp statistics | grep -q "adopted *1" && ok "$L: statistics count the lease as adopted" || bad "$L: pcp statistics: $($TC show nat pcp statistics | grep -E 'adopted|created')"
    sleep 2; a3 "grep -q '^SYSLOG PCPADD $S10 ' $D/coll.txt" && ok "$L: the attribution log carries a PCPADD record for the pinned port" || bad "$L: no PCPADD in the syslog feed: $(a3 "grep SYSLOG $D/coll.txt | tail -3")"
    R=$($TC clear nat pcp -all 2>&1); echo "$R" | sed 's/^/    /'
    sleep 2; a3 "grep -q '^SYSLOG PCPDEL $S10 ' $D/coll.txt" && ok "$L: clear nat pcp -all logged PCPDEL" || bad "$L: no PCPDEL: $(a3 "grep SYSLOG $D/coll.txt | tail -3")"
    M=$(curl -s --max-time 3 http://$METRICS/metrics | grep -c '^teraplane_nat_pcp'); [ "$M" -gt 0 ] && ok "$L: $M teraplane_nat_pcp* metric samples" || bad "$L: no pcp metrics"

    sec "$L cgnat: per-subscriber fairness (max-ports-per-subscriber 2, the docs' step 5)"
    PORTS_PER_SUB=2 FILTERING="" PCP="" write_conf "$DRV" cgnat; reload >/dev/null 2>&1
    R=$($TC clear nat sessions -all 2>&1); echo "$R" | grep -qiE "[0-9]+ session|reclaim|cleared" && ok "$L: clear nat sessions -all: $R" || bad "$L: clear -all: $R"
    E0=$($TC -json show nat errors | pyj "[e.get('count') for e in d if e.get('reason')=='subscriber-port-limit'][0]")
    a2 "for i in 1 2 3 4 5 6; do ping -c1 -W1 -I $S10 $R3 >/dev/null 2>&1 & done; wait; true"
    PT=$($TC -json show nat subscribers $S10 | pyj "(d.get('subscribers') or [{}])[0].get('ports')")
    E1=$($TC -json show nat errors | pyj "[e.get('count') for e in d if e.get('reason')=='subscriber-port-limit'][0]")
    [ "$PT" = 2 ] && [ "$((E1-E0))" -ge 4 ] && ok "$L: held to 2 ports; $((E1-E0)) refusals counted as subscriber-port-limit" || bad "$L: ports=$PT refusals=+$((E1-E0))"
    $TC show nat subscribers $S10 | sed 's/^/    /'
    PORTS_PER_SUB=512 FILTERING="" PCP="" write_conf "$DRV" cgnat; reload >/dev/null 2>&1
    R=$($TC clear nat sessions -inside $S11 2>&1); echo "$R" | grep -qE "[0-9]+" && ok "$L: clear nat sessions -inside $S11: $R" || bad "$L: clear -inside: $R"

    sec "$L cgnat: flow export and metrics"
    $TC test flows export >/dev/null 2>&1; sleep 2
    NF=$(a3 "cat $D/nf.txt"); N9=$(echo "$NF" | grep -c "port=2055 .*ver=9"); N10=$(echo "$NF" | grep -c "port=4740 .*ver=10")
    [ "$N9" -ge 1 ] && [ "$N10" -ge 1 ] && ok "$L: flow export reached $R3: $N9 NetFlow v9 and $N10 IPFIX datagrams" || bad "$L: flow export: v9=$N9 ipfix=$N10"
    FX=$($TC show flows | grep "$R3:2055"); echo "$FX" | grep -q "dataplane via" && ok "$L: show flows names the path: $(echo "$FX" | grep -o '(dataplane via [^)]*)')" || bad "$L: show flows: $FX"
    MET=$(curl -s --max-time 3 http://$METRICS/metrics)
    for m in teraplane_nat_log_dropped_total teraplane_nat_block_utilization teraplane_flow_export_records_total teraplane_nat_pcp_epoch_seconds; do
        echo "$MET" | grep -q "^$m" && ok "$L: /metrics has $m = $(echo "$MET" | grep "^$m" | head -1 | awk '{print $NF}')" || bad "$L: /metrics lacks $m"
    done
    $TC show nat errors | grep -q "^block-grid-full" && ok "$L: show nat errors has the block-grid-full row (port blocks configured)" || bad "$L: no block-grid-full row"

    sec "$L cgnat: throughput through the pool (iperf3, 4 streams)"
    iperf_pair "$L cgnat:"

    sec "$L cgnat: hold-down release (PBDEL) and interim re-logging (PBACT), 80 s"
    # S11 stays busy for the whole window: its block must be re-logged (interim 60 s).
    # S10 goes quiet: its block must be released after the 30 s hold-down.
    $TC clear nat sessions -all >/dev/null 2>&1
    a3 ": > $D/coll.txt"
    a2 "setsid ping -i0.5 -W1 -I $S11 $R3 >/dev/null 2>&1 < /dev/null & sleep 0.1; ping -c2 -i0.2 -W1 -I $S10 $R3 >/dev/null; true"
    sleep 80; a2 "pkill -f 'ping -i0[.]5 -W1 -I $S11' 2>/dev/null; true"
    C=$(a3 "cat $D/coll.txt")
    echo "$C" | grep -q "^SYSLOG PBDEL $S10 " && ok "$L: $S10's block was released after its sessions aged out plus the 30 s hold-down (PBDEL)" || bad "$L: no PBDEL for $S10: $(echo "$C" | grep SYSLOG | cut -c1-60 | sort | uniq -c | head -6)"
    echo "$C" | grep -q "^SYSLOG PBACT $S11 " && ok "$L: $S11's live block was re-logged (PBACT) within the 60 s interim" || bad "$L: no PBACT for $S11: $(echo "$C" | grep SYSLOG | cut -c1-60 | sort | uniq -c | head -6)"
    echo "$C" | grep -q "^IPFIX 17 $S10 " && ok "$L: and the IPFIX feed carries the release as natEvent 17" || bad "$L: no IPFIX 17 for $S10"
    $TC show nat subscribers | sed 's/^/    /'
}

# ---------------------------------------------------------------- deterministic
det_tests() {
    local L=$1
    sec "$L det: deterministic mode, the refused commit first (the docs' step 6)"
    DET_FROM=100.64.0.0/24 write_conf "$DRV" det
    R=$($TC config load $CONF 2>&1; $TC commit 2>&1)
    echo "$R" | grep -q "deterministic mode seats 248 subscribers (8 addresses x 31" && echo "$R" | grep -q "covers 256" \
        && ok "$L: refused as documented: $(echo "$R" | grep -o 'seats 248[^.]*' | head -1)" || bad "$L: expected the seats-248 refusal, got: $R"
    DET_FROM=100.64.0.0/25 write_conf "$DRV" det
    R=$(reload); echo "$R" | grep -qi "error\|refused" && bad "$L: /25 refused: $R" || ok "$L: from /25 (128 subscribers) committed"
    FW=$($TC show nat forward $S10 2>&1); RV=$($TC show nat reverse 198.51.100.1:1234 2>&1)
    echo "$FW" | sed 's/^/    /'; echo "$RV" | sed 's/^/    /'
    FA=$(echo "$FW" | awk '/^external/{print $2}'); FL=$(echo "$FW" | awk '/^external/{print $4}' | cut -d- -f1); FH=$(echo "$FW" | awk '/^external/{print $4}' | cut -d- -f2)
    [ -n "$FA" ] && [ "$((FH-FL+1))" = 2048 ] && ok "$L: show nat forward $S10: $FA ports $FL-$FH (2048)" || bad "$L: forward: $FW"
    RS=$(echo "$RV" | awk '/^subscriber/{print $2}'); RB=$($TC show nat forward $RS 2>&1 | awk '/^external/{print $2, $4}')
    echo "$RB" | grep -q "^198.51.100.1 " && ok "$L: show nat reverse 198.51.100.1:1234 -> $RS, and forward($RS) is $RB (consistent both ways)" || bad "$L: reverse: $RV / forward($RS): $RB"
    # Ping from the subscriber that owns the clean host address 198.51.100.1 (reverse named
    # 100.64.0.31). $S10 itself maps to 198.51.100.0, the pool's network address, which ash-3
    # declines to answer: a quirk of pinging a .0 host, not of the translation.
    # Drive one-way UDP (as the deterministic lab does): the block is a PORT range
    # and the allocator rewrites the source port into it. Use 100.64.0.10, already
    # stably on ash-2 (adding a fresh address here hits the networkd drop trap).
    # One-way, so its external being the pool's .0 network address does not matter.
    DS=$S10
    DF=$($TC show nat forward $DS | awk '/^external/{print $2}'); DL=$($TC show nat forward $DS | awk '/^external/{print $4}' | cut -d- -f1); DH=$($TC show nat forward $DS | awk '/^external/{print $4}' | cut -d- -f2)
    a3 ": > $D/detrx.txt; setsid python3 $D/udprecv.py $R3 9999 8 $D/detrx.txt >/dev/null 2>&1 < /dev/null & sleep 1"
    cap3 "udp and host $R3 and port 9999" 20
    a2 "rm -f $D/cap2.txt; setsid timeout 6 tcpdump -lnni vlan.2154 -c 20 'udp port 9999 or arp' > $D/cap2.txt 2>/dev/null < /dev/null & sleep 1"
    $TC trace 40 >/dev/null 2>&1
    a2 "python3 $D/udpsend.py $DS 50000 dethello $R3:9999; python3 $D/udpsend.py $DS 50001 dethello2 $R3:9999; true"
    CAP=$(capget)
    SRCP=$(echo "$CAP" | grep -oE "$DF\.[0-9]+ > $R3\.9999" | head -1 | sed -nE "s/.*\.([0-9]+) > .*/\1/p")
    a3 "grep -q 'dethello' $D/detrx.txt" && ok "$L: $DS -> $R3:9999 (UDP) arrived, translated to $DF" || { bad "$L: det udp did not arrive"; $TC show nat errors | awk '$2+0>0' | sed 's/^/    /'
        echo "    ash-2 vlan.2154:"; a2 "cat $D/cap2.txt" | sed 's/^/      /'; echo "    trace:"; $TC show trace 2>&1 | head -12 | sed 's/^/      /'
        $TC show nat sessions -inside $DS | sed 's/^/    /'; $TC show counters | grep -i drop | sed 's/^/    /'; }
    [ -n "$SRCP" ] && [ "$SRCP" -ge "$DL" ] && [ "$SRCP" -le "$DH" ] && ok "$L: on the wire $DS is $DF source port $SRCP, inside its assigned block $DL-$DH" || bad "$L: det wire: srcport=$SRCP block=$DL-$DH cap=$(echo "$CAP" | head -3)"
    WHO=$($TC show nat reverse $DF:$SRCP 2>/dev/null | awk '/^subscriber/{print $2}')
    [ "$WHO" = "$DS" ] && ok "$L: reverse of the live flow $DF:$SRCP names $DS, the abuse-desk answer with no logs" || bad "$L: reverse of live flow named '$WHO'"
}

run_arm() { # run_arm <label> <driver block> <wait>
    local L=$1 wait=$3; DRV=$2
    sec "$L: start Teraplane on ash-1 eno2 (regular NAT config)"
    write_conf "$DRV" regular
    stop_daemon; rm -rf $D/state; mkdir -p $D/state; rm -f $SOCK
    setsid $TP -config $CONF -socket $SOCK -state-dir $D/state > $D/$L.log 2>&1 < /dev/null &
    sleep "$wait"
    if ! $TC status >/dev/null 2>&1; then bad "$L: daemon did not come up"; tail -8 $D/$L.log | sed 's/^/    /'; stop_daemon; return; fi
    ok "$L: $($TC status | head -1)"
    a2 "for i in 1 2 3 4 5; do ping -c2 -W1 -I $S10 $IN_GW >/dev/null 2>&1 && break; sleep 1; done; ping -c2 -W1 -I $S10 $IN_GW >/dev/null" && ok "$L: ash-2 reaches the inside gateway $IN_GW" || bad "$L: ash-2 cannot reach $IN_GW"
    a3 "for i in 1 2 3 4 5; do ping -c2 -W1 -I $R3 $OUT_GW >/dev/null 2>&1 && break; sleep 1; done; ping -c2 -W1 -I $R3 $OUT_GW >/dev/null" && ok "$L: ash-3 reaches the outside address $OUT_GW" || bad "$L: ash-3 cannot reach $OUT_GW"
    for ph in ${PHASES:-regular cgnat det}; do ${ph}_tests "$L"; done
    grep -ci "panic" $D/$L.log | grep -q '^0$' && ok "$L: no panic in the daemon log" || bad "$L: panics in $D/$L.log"
    stop_daemon
    a3 "pkill -f '[c]ollector.py' 2>/dev/null; pkill -f '[n]fcount.py' 2>/dev/null; true"
}

if [ "$MODE" = afxdp ] || [ "$MODE" = all ]; then
    run_arm afxdp "driver afxdp; queues 4; zerocopy;" 8
fi
if [ "$MODE" = dpdk ] || [ "$MODE" = all ]; then
    sec "dpdk: bind eno2 to vfio-pci (ash-1)"
    modprobe vfio-pci; ip link set $IF down 2>/dev/null; dpdk-devbind.py --bind=vfio-pci $BDF
    [ -e /sys/class/net/$IF ] && bad "eno2 still has a netdev" || ok "eno2 on vfio-pci: no kernel netdev"
    run_arm dpdk "driver dpdk; queues 4; dpdk { device $BDF; }" 16
    dpdk-devbind.py --bind=ixgbe $BDF; sleep 3
    [ -e /sys/class/net/$IF ] && ok "eno2 back on ixgbe" || bad "eno2 did not come back on ixgbe"
fi

sec "cleanup"
stop_daemon
ip link set $IF up 2>/dev/null; ethtool -L $IF combined 12 2>/dev/null
ip link show vlan.2131 >/dev/null 2>&1 || ip link add link $IF name vlan.2131 type vlan id 2131
ip link show vlan.2154 >/dev/null 2>&1 || ip link add link $IF name vlan.2154 type vlan id 2154
ip link set vlan.2131 up; ip link set vlan.2154 up; sleep 3
for a in $SNAP_2131; do ip addr replace $a dev vlan.2131; done
for a in $SNAP_2154; do ip addr replace $a dev vlan.2154; done
echo "$SNAP_RT" | while read -r r; do [ -n "$r" ] && ip route replace $r dev vlan.2154 2>/dev/null; done
a3 "pkill -f 'http[.]server 8000' 2>/dev/null; pkill -f 'iperf3 -s -B 198[.]18' 2>/dev/null; pkill -f '[c]ollector.py' 2>/dev/null; pkill -f '[n]fcount.py' 2>/dev/null
    for p in 198.51.100.0/24 203.0.113.0/24; do ip route del \$p 2>/dev/null; done
    for a in $R3 $R4 $R5; do ip addr del \$a/24 dev vlan.2131 2>/dev/null; done; rm -rf $D; true"
a2 "pkill -f 'http[.]server 8080' 2>/dev/null; pkill -f 'ping -i0[.]5 -W1' 2>/dev/null; pkill -f '[u]dprecv.py' 2>/dev/null
    for p in 198.18.131.0/24 198.51.100.0/24 203.0.113.0/24; do ip route del \$p 2>/dev/null; done
    [ $A2_HAD_2154 = yes ] && { for a in $S10 $S11 $S12; do ip addr del \$a/24 dev vlan.2154 2>/dev/null; done; } || ip link del vlan.2154 2>/dev/null; rm -rf $D; true"
echo "    ash-1: $(ip -4 -br addr show vlan.2131 | awk '{$2=""; print}') | $(ip -4 -br addr show vlan.2154 | awk '{$2=""; print}') | routes: $(ip route show dev vlan.2154 | grep -c via) | daemon: $(pgrep -f 'tera[p]lane -config' >/dev/null && echo RUNNING || echo none)"
echo "    ash-2: $(a2 "ip -4 -br addr show vlan.2131; ip -br link show vlan.2154 2>&1 | head -1; wg show wg0 latest-handshakes | awk '{print \"wg0 handshake age\", systime()-\$2, \"s\"}'")"
echo "    ash-3: $(a3 "ip -4 -br addr show vlan.2131")"
echo; echo "PASS $pass  FAIL $fail"; [ $fail -eq 0 ]
