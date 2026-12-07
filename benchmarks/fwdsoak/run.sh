#!/usr/bin/env bash
# Sustained BIDIRECTIONAL forwarding soak on the 100 GbE rig, with ACLs.
#
# Every forwarding number we have for this router came from a run measured in
# seconds: 141.1 Mpps at 64 B with 16 cores, which is line rate. The question
# this answers is different. Does it hold that for twenty minutes, both
# directions at once, with a real filter chain in the path, while memory stays
# flat and ordinary traffic keeps working?
#
# Deliberately the simplest shape there is: generator, router, receiver, and
# packets. No NAT. If something breaks here it breaks everywhere.
#
#   gen  vlan.2043 ---> [ router: 10 ACL terms, both directions ] ---> vlan.2049  sink
#   gen  vlan.2043 <---                                          <--- vlan.2049  sink
#
# WHY THERE ARE NO SINK PROCESSES. `teractl traffic gen` and `traffic sink` both
# take -queues with no offset flag, so two AF_XDP sockets on one host contend
# for the same NIC queues. Arrival is counted from HARDWARE counters instead,
# which needs no extra process and cannot itself be the bottleneck.
#
# WHY PING AND IPERF MIGHT NOT WORK. AF_XDP takes traffic before the kernel sees
# it: that is why the rig has to pin next hops statically, because an AF_XDP
# endpoint never answers ARP. So kernel traffic on the same NIC is eaten by
# whichever queues the generator owns. This tries to steer ICMP and the iperf
# port to a queue the generator does not bind, and if that does not work it says
# so and falls back to the counter evidence rather than reporting a canary that
# was never able to fly.
set -uo pipefail

command_not_found_handle() {
    printf '\nHARNESS FAIL: no such command or function: %s\n' "$1" >&2
    exit 97
}

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
. "$REPO/benchmarks/cgnat/lib.sh" || { echo "cannot source lib.sh" >&2; exit 97; }

DURATION=${DURATION:-60}
PPS=${PPS:-40m}              # per direction
PKTSIZE=${PKTSIZE:-64}
FLOWS=${FLOWS:-10000}        # per direction
GENQ=${GENQ:-32}             # AF_XDP queues the generators bind, of 48
KERNQ=${KERNQ:-40}           # a queue they do NOT bind, for ping and iperf
SAMPLE=${SAMPLE:-10}
ACL=${ACL:-1}                # ACL=0 runs without the filter, for an A/B

GEN_V4=10.43.0.2
SINK_V4=10.49.0.2
R_IN=10.43.0.1/24
R_OUT=10.49.0.1/24
SOCK=/tmp/fwdsoak.sock

RUN=${RUN:-/tmp/fwdsoak-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$RUN"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; }
note(){ printf '  .... %s\n' "$1"; }
hf()  { printf '\n\033[31mHARNESS FAIL\033[0m %s\n' "$1" >&2; exit 97; }
rc()  { router "sudo /tmp/teractl -socket $SOCK $*"; }

# Hardware counters, not /sys: an XDP program can change what the stack counts,
# and the NIC's own numbers cannot be argued with.
hwc() { # <host> <rx|tx>
    rsh "$1" "ethtool -S $RIG_NIC 2>/dev/null | awk -F: '/^ *${2}_packets_phy:/{gsub(/ /,\"\",\$2);print \$2;exit}'" \
        2>/dev/null | tr -d ' \r\n'
}
# Fall back to the driver counters if the NIC has no _phy family.
hwc_any() { # <host> <rx|tx>
    local v; v=$(hwc "$1" "$2")
    if [ -z "$v" ]; then
        v=$(rsh "$1" "cat /sys/class/net/$RIG_NIC/statistics/${2}_packets" 2>/dev/null | tr -d ' \r\n')
    fi
    printf '%s' "${v:-0}"
}

for fn in rsh rcp router gen sink mac_of nic_prep build_and_push start_remote push_script; do
    declare -F "$fn" >/dev/null || hf "lib.sh did not provide $fn"
done

# ---------------------------------------------------------------- preflight
say "forwarding soak: ${DURATION}s, ${PPS} per direction, ${PKTSIZE}B, ACL=${ACL}"
COMMIT=$(cd "$REPO" && git rev-parse --short HEAD)
{ printf 'commit    %s\n' "$COMMIT"
  printf 'started   %s\n' "$(date -Is)"
  printf 'duration  %ss   pps %s/dir   size %sB   flows %s/dir\n' "$DURATION" "$PPS" "$PKTSIZE" "$FLOWS"
  printf 'queues    generators bind %s, kernel canary steered to %s\n' "$GENQ" "$KERNQ"
  printf 'acl       %s\n' "$([ "$ACL" = 1 ] && echo '10 terms, both directions' || echo 'disabled (A/B arm)')"
} | tee "$RUN/run.txt"
note "artifacts in $RUN"

build_and_push || hf "build/push failed"

# ---------------------------------------------------------------- the router
ACL_BLOCK=""
if [ "$ACL" = 1 ]; then
# Ten terms that are EVALUATED and never match: the traffic is UDP between
# 10.43/10.49 at 64 B, so every term below is walked for every packet and none
# of them fires. A filter that matches on term one measures nothing.
ACL_BLOCK='
acl {
    filter guard {
        term t01-frag       { fragment yes; action deny; }
        # 9000+, NOT 1400+. The original matched every full-size TCP segment,
        # so the ACL silently dropped all bulk iperf data while letting the
        # 64-byte flood, ping and the TCP handshake through. Three runs
        # reported that iperf carried nothing, and the router was doing exactly
        # what it had been told. A term meant never to match has to be checked
        # against EVERY kind of traffic in the test, not just the flood.
        term t02-jumbo      { packet-length 9000-65535; action deny; }
        term t03-telnet     { protocol tcp; destination-port 23; action deny; }
        term t04-8080       { protocol tcp; destination-port 8080; action reject; }
        term t05-synflood   { protocol tcp; destination-port 7777; tcp-flags syn,!ack; action deny; }
        term t06-bogon-a    { source 192.0.2.0/24; action deny; }
        term t07-bogon-b    { source 198.18.0.0/15; action deny; }
        term t08-mcast      { destination 224.0.0.0/4; action deny; }
        term t09-hi-udp     { protocol udp; destination-port 65000-65535; action deny; }
        term t10-lo-tcp     { protocol tcp; destination-port 1-19; action deny; }
        default-action permit;
    }
}'
fi

ACL_ATTACH=""
[ "$ACL" = 1 ] && ACL_ATTACH="ingress-acl guard;"

push_script "$RIG_ROUTER" /tmp/fwdsoak.conf <<CONF
system { hostname fwd-dut; }
interfaces {
    $RIG_NIC {
        driver afxdp;
        queues $RIG_QUEUES;
        vlan $RIG_VLAN_IN  { address $R_IN;  $ACL_ATTACH }
        vlan $RIG_VLAN_OUT { address $R_OUT; $ACL_ATTACH }
    }
}
$ACL_BLOCK
routing {
    table main { }
    neighbor $GEN_V4 GENMAC;
    neighbor $SINK_V4 SINKMAC;
}
CONF

# ---------------------------------------------------------------- rig bring-up
say "preparing the rig"
gen  "sudo ip link set $RIG_NIC up"
sink "sudo ip link set $RIG_NIC up"
router "sudo ip link set $RIG_NIC up"
nic_prep

vlan_up "$RIG_GEN"  "$RIG_VLAN_IN"  "$GEN_V4/24"
vlan_up "$RIG_SINK" "$RIG_VLAN_OUT" "$SINK_V4/24"
GEN_MAC=$(mac_of "$RIG_GEN"  "vlan.$RIG_VLAN_IN")
SINK_MAC=$(mac_of "$RIG_SINK" "vlan.$RIG_VLAN_OUT")
R_MAC=$(mac_of "$RIG_ROUTER" "$RIG_NIC")
[ -n "$GEN_MAC" ] && [ -n "$SINK_MAC" ] && [ -n "$R_MAC" ] || hf "could not read the rig MACs"
router "sudo sed -i 's/GENMAC/$GEN_MAC/; s/SINKMAC/$SINK_MAC/' /tmp/fwdsoak.conf"
note "router $R_MAC, gen $GEN_MAC, sink $SINK_MAC"

# Routes for the canary, and ARP pinned both ways: the far end runs AF_XDP and
# will never answer for itself.
gen  "sudo ip route replace 10.49.0.0/24 via 10.43.0.1 dev vlan.$RIG_VLAN_IN 2>/dev/null;
      sudo ip neigh replace 10.43.0.1 lladdr $R_MAC dev vlan.$RIG_VLAN_IN 2>/dev/null; true"
sink "sudo ip route replace 10.43.0.0/24 via 10.49.0.1 dev vlan.$RIG_VLAN_OUT 2>/dev/null;
      sudo ip neigh replace 10.49.0.1 lladdr $R_MAC dev vlan.$RIG_VLAN_OUT 2>/dev/null; true"

# Steer the canary away from the generator's queues. Best effort, and reported.
STEER_OK=1
for h in "$RIG_GEN" "$RIG_SINK"; do
    # NARROW. The first version steered all of IPv4 to the kernel queue, which
    # handed the receiving host's kernel the entire 40 Mpps flood on ONE queue.
    # The canary then drowned in it: 100% ping loss, and very likely the 2.68%
    # "forwarding loss" too, since a host whose kernel is being buried drops at
    # the NIC. Steer only ICMP and the iperf port; the flood stays on RSS.
    rsh "$h" "sudo ethtool -K $RIG_NIC ntuple on >/dev/null 2>&1
              for id in \$(sudo ethtool -n $RIG_NIC 2>/dev/null | grep -oE 'Filter: [0-9]+' | grep -oE '[0-9]+'); do
                  sudo ethtool -N $RIG_NIC delete \$id 2>/dev/null
              done
              sudo ethtool -N $RIG_NIC flow-type tcp4 dst-port 5201 action $KERNQ 2>&1 | head -1
              # BOTH directions. Steering only dst-port 5201 catches
              # client->server and leaves the server's ACKs to land on an RSS
              # queue the generator owns, where they are eaten. TCP then stalls
              # after one window: a 20-minute run reported 0 bits received with
              # 15 retransmits and a full 1200 s duration, which is exactly what
              # a connection that opens and never gets an ACK looks like.
              sudo ethtool -N $RIG_NIC flow-type tcp4 src-port 5201 action $KERNQ 2>&1 | head -1
              sudo ethtool -N $RIG_NIC flow-type ip4 l4proto 1 action $KERNQ 2>&1 | head -1" \
        >>"$RUN/steer.txt" 2>&1
done
grep -qiE "rule added|Added rule" "$RUN/steer.txt" || STEER_OK=0
if [ "$STEER_OK" = 1 ]; then
    note "canary steered to queue $KERNQ, outside the generators' $GENQ"
else
    note "flow steering unavailable; the canary shares the generators' queues and may show loss that is NOT the router's"
fi

say "starting the router"
push_script "$RIG_ROUTER" /tmp/fwdsoak-start.sh <<EOS
sudo pkill -f "^/tmp/teraplane " 2>/dev/null; sleep 1; sudo rm -f $SOCK
sudo setsid /tmp/teraplane -config /tmp/fwdsoak.conf -socket $SOCK -state-dir "" \
     -debug-addr 127.0.0.1:6060 -log-level warn >/tmp/fwdsoak-teraplane.log 2>&1 </dev/null &
for i in \$(seq 1 80); do [ -S $SOCK ] && break; sleep 0.25; done
[ -S $SOCK ] && echo up || { echo DOWN; tail -20 /tmp/fwdsoak-teraplane.log; }
EOS
router "sudo bash /tmp/fwdsoak-start.sh" > "$RUN/start.out" 2>&1
grep -q '^up' "$RUN/start.out" || { cat "$RUN/start.out"; hf "the router did not start"; }
ok "router up with $([ "$ACL" = 1 ] && echo '10 ACL terms' || echo 'no ACL')"
rc show interfaces > "$RUN/interfaces-before.txt" 2>&1
router "cat /tmp/fwdsoak.conf" > "$RUN/router.conf" 2>&1

# ---------------------------------------------------------------- the load
say "load: ${PPS} per direction for ${DURATION}s, plus iperf3 and a ping canary"
T0=$(date +%s)

start_remote "$RIG_GEN" genfwd \
    "/tmp/teractl traffic gen $RIG_NIC -backend afxdp -queues $GENQ" \
    "-vlan $RIG_VLAN_IN -dst-mac $R_MAC -src-ip $GEN_V4 -dst-ip $SINK_V4" \
    "-flows $FLOWS -size $PKTSIZE -proto udp -pps $PPS" \
    "-duration ${DURATION}s -json" >/dev/null || hf "generator (gen side) did not start"
start_remote "$RIG_SINK" genrev \
    "/tmp/teractl traffic gen $RIG_NIC -backend afxdp -queues $GENQ" \
    "-vlan $RIG_VLAN_OUT -dst-mac $R_MAC -src-ip $SINK_V4 -dst-ip $GEN_V4" \
    "-flows $FLOWS -size $PKTSIZE -proto udp -pps $PPS" \
    "-duration ${DURATION}s -json" >/dev/null || hf "generator (sink side) did not start"

sink "nohup iperf3 -s -p 5201 >/dev/null 2>&1 & sleep 0.3" >/dev/null 2>&1
rsh "$RIG_GEN" "nohup iperf3 -c $SINK_V4 -p 5201 -t $DURATION -J > /tmp/fwdsoak-iperf.json 2>&1 &" >/dev/null 2>&1
rsh "$RIG_GEN" "nohup ping -i 1 -w $DURATION $SINK_V4 > /tmp/fwdsoak-ping.txt 2>&1 &" >/dev/null 2>&1

# Counters are read INSIDE the run, not around it. Reading before the
# generators have ramped and after they have stopped measures two different
# windows: the first smoke had gen->sink "receive" 32 million more packets than
# it sent, which is impossible and was purely that skew. Both ends are sampled
# at the same two instants, well inside steady state.
sleep 8
G_TX0=$(hwc_any "$RIG_GEN" tx);  G_RX0=$(hwc_any "$RIG_GEN" rx)
S_TX0=$(hwc_any "$RIG_SINK" tx); S_RX0=$(hwc_any "$RIG_SINK" rx)
W0=$(date +%s)
rc show interfaces > "$RUN/interfaces-w0.txt" 2>&1

# ---------------------------------------------------------------- sampling
printf 't,rss_mb,cpu_pct,goroutines,heap_mb,gc\n' > "$RUN/dut.csv"
while :; do
    now=$(date +%s); t=$(( now - T0 ))
    [ "$t" -ge $(( DURATION - 5 )) ] && break
    line=$(router "curl -s --max-time 3 http://127.0.0.1:6060/debug/pprof/heap?debug=1 2>/dev/null | head -5;
                   ps -o rss=,pcpu= -C teraplane 2>/dev/null | head -1;
                   curl -s --max-time 3 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=1' 2>/dev/null | head -1" 2>/dev/null)
    rss=$(printf '%s' "$line" | grep -oE '^[[:space:]]*[0-9]+[[:space:]]+[0-9.]+$' | awk '{printf "%d", $1/1024}')
    cpu=$(printf '%s' "$line" | grep -oE '^[[:space:]]*[0-9]+[[:space:]]+[0-9.]+$' | awk '{print $2}')
    gor=$(printf '%s' "$line" | grep -oE 'goroutine profile: total [0-9]+' | grep -oE '[0-9]+$')
    printf '%d,%s,%s,%s,,\n' "$t" "${rss:-}" "${cpu:-}" "${gor:-}" >> "$RUN/dut.csv"
    printf '\r  T+%-4ds rss %-7s MB  cpu %-7s  goroutines %-6s' "$t" "${rss:-?}" "${cpu:-?}" "${gor:-?}"
    sleep "$SAMPLE"
done
printf '\n'

# ---------------------------------------------------------------- results
# Closing snapshot while the load is STILL RUNNING, so the window is bounded by
# two steady-state instants rather than by the ramp at either end.
G_TX1=$(hwc_any "$RIG_GEN" tx);  G_RX1=$(hwc_any "$RIG_GEN" rx)
S_TX1=$(hwc_any "$RIG_SINK" tx); S_RX1=$(hwc_any "$RIG_SINK" rx)
W1=$(date +%s); WIN=$(( W1 - W0 )); [ "$WIN" -lt 1 ] && WIN=1
rc show interfaces > "$RUN/interfaces-w1.txt" 2>&1
say "collecting"
sleep 3
# Wait for iperf3 to finish before reading its JSON. The counter window closed
# at DURATION-5 deliberately, but iperf runs the full DURATION, so reading here
# without waiting catches a file with no `end` block and scores a live transfer
# as zero.
for _i in $(seq 1 40); do
    rsh "$RIG_GEN" 'pgrep -c iperf3 || true' 2>/dev/null | tr -d " \r\n" | grep -q '^0$' && break
    sleep 2
done
rsh "$RIG_GEN"  "cat /tmp/fwdsoak-iperf.json" > "$RUN/iperf.json" 2>/dev/null
rsh "$RIG_GEN"  "cat /tmp/fwdsoak-ping.txt"   > "$RUN/ping.txt"   2>/dev/null
rc show interfaces > "$RUN/interfaces-after.txt" 2>&1

ROUTER_LOSS_PY=$(cat <<'PYEOF'
import sys
def rd(p):
    d={}
    for line in open(p):
        f=line.split()
        if len(f)>8 and f[0].startswith("eno"):
            n=[x for x in f if x.isdigit()]
            if len(n)>=4: d[f[0]]=(int(n[-4]),int(n[-2]))
    return d
try:
    a=rd(sys.argv[1]); b=rd(sys.argv[2])
except Exception:
    print("router-loss: could not read the interface dumps"); raise SystemExit
vin, vout = sys.argv[3], sys.argv[4]
ain = next((k for k in a if k.endswith("."+vin)), None)
aout= next((k for k in a if k.endswith("."+vout)), None)
if not ain or not aout:
    print("router-loss: no vlan subinterfaces in the dump"); raise SystemExit
for name, rxif, txif in (("gen->sink", ain, aout), ("sink->gen", aout, ain)):
    got = b[rxif][0]-a[rxif][0]
    sent= b[txif][1]-a[txif][1]
    lost= got-sent
    pct = 100.0*lost/got if got else 0.0
    print("  .... %-10s router received %d, forwarded %d, dropped %d pct=%.6f"
          % (name, got, sent, lost, pct))
PYEOF
)

fwd_report() { # <label> <tx0> <tx1> <rx0> <rx1>
    local sent=$(( $3 - $2 )) got=$(( $5 - $4 ))
    local lost=$(( sent - got )) pct=0
    [ "$sent" -gt 0 ] && pct=$(python3 -c "print('%.4f' % (100.0*max(0,$lost)/$sent))" 2>/dev/null)
    local mpps; mpps=$(python3 -c "print('%.2f' % ($sent/1e6/$WIN))" 2>/dev/null)
    note "$1: offered $sent pkts (${mpps} Mpps), received $got, lost $lost (${pct}%)"
    printf '%s sent=%s recv=%s lost=%s pct=%s mpps=%s\n' "$1" "$sent" "$got" "$lost" "$pct" "$mpps" >> "$RUN/counters.txt"
    LAST_PCT=$pct; LAST_MPPS=$mpps
}
# THE AUTHORITATIVE MEASUREMENT IS THE ROUTER'S OWN COUNTERS.
#
# Host-side counters cannot answer this question. The receiving host has no
# process draining its NIC (see the header: gen and sink contend for queues), so
# 40 Mpps lands on its kernel, which cannot absorb it, and the NIC drops for lack
# of buffers. rx_packets_phy then undercounts and the run reports "loss" that
# happened entirely on the receiver. The first 10-minute run called it 0.14% and
# 16.6%; the router's own counters for the same window said 0.000010% and
# 0.000145%. The router had forwarded 24.99 billion packets and dropped 4,494.
#
# So: what the router received on one VLAN against what it transmitted on the
# other. It depends on nothing the endpoints do.
say "forwarding, measured at the router"
printf '%s' "$ROUTER_LOSS_PY" | python3 - "$RUN/interfaces-w0.txt" "$RUN/interfaces-w1.txt" \
    "$RIG_VLAN_IN" "$RIG_VLAN_OUT" | tee "$RUN/router-loss.txt"
ROUTER_WORST=$(grep -oE "pct=[0-9.]+" "$RUN/router-loss.txt" 2>/dev/null | cut -d= -f2 | sort -g | tail -1)
if [ -n "$ROUTER_WORST" ] && python3 -c "import sys;sys.exit(0 if float('$ROUTER_WORST')<=0.01 else 1)" 2>/dev/null; then
    ok "router forwarding loss ${ROUTER_WORST}% is within 0.01%, both directions"
else
    bad "router forwarding loss ${ROUTER_WORST:-unmeasured}% exceeds 0.01%"
fi

say "host counters (context only, NOT a router result)"
: > "$RUN/counters.txt"
fwd_report "gen->sink" "$G_TX0" "$G_TX1" "$S_RX0" "$S_RX1"; A_PCT=$LAST_PCT; A_MPPS=$LAST_MPPS
fwd_report "sink->gen" "$S_TX0" "$S_TX1" "$G_RX0" "$G_RX1"; B_PCT=$LAST_PCT; B_MPPS=$LAST_MPPS

for d in "gen->sink:$A_PCT" "sink->gen:$B_PCT"; do
    n=${d%%:*}; p=${d##*:}
    note "$n host-counter loss ${p}% (the receiver's ability to absorb, not the router's to forward)"
done

say "did ordinary traffic keep working?"
loss=$(grep -oE "[0-9]+(\.[0-9]+)?% packet loss" "$RUN/ping.txt" 2>/dev/null | grep -oE "^[0-9.]+" | tail -1)
rtt=$(grep -oE "rtt min/avg/max/mdev = [^ ]+" "$RUN/ping.txt" 2>/dev/null | tail -1)
note "ping: ${loss:-no result}% loss, ${rtt:-no rtt}"
if [ -z "$loss" ]; then
    if [ "$STEER_OK" = 1 ]; then bad "the ping canary produced no result at all"
    else note "ping unmeasurable: flow steering was unavailable, so the generator owns the canary's queues. NOT a router result"; fi
elif python3 -c "import sys;sys.exit(0 if float('$loss')==0 else 1)" 2>/dev/null; then ok "ping canary lost nothing across ${DURATION}s"
elif [ "$STEER_OK" != 1 ]; then note "ping lost ${loss}%, but steering was unavailable so this is the generator eating it, not the router"
else bad "ping canary lost ${loss}% with steering in place"; fi

bps=$(python3 -c "
import json
try:
    d=json.load(open('$RUN/iperf.json')); e=d['end']
    print('%.1f %d' % (e['sum_received']['bits_per_second']/1e6, e.get('sum_sent',{}).get('retransmits',0)))
except Exception: print('0 0')" 2>/dev/null)
note "iperf3: $(echo "$bps" | cut -d' ' -f1) Mbit/s, $(echo "$bps" | cut -d' ' -f2) retransmits"
if python3 -c "import sys;sys.exit(0 if float('$(echo "$bps" | cut -d' ' -f1)')>0 else 1)" 2>/dev/null; then ok "iperf3 carried real TCP through the router for ${DURATION}s"
elif [ "$STEER_OK" != 1 ]; then note "iperf3 unmeasurable for the same reason as ping"
else bad "iperf3 carried nothing"; fi

say "router health"
python3 - "$RUN/dut.csv" <<'PY' | tee -a "$RUN/health.txt"
import sys, csv
rows=[r for r in csv.DictReader(open(sys.argv[1])) if r.get('rss_mb')]
if len(rows) < 4:
    print("  .... too few samples to judge memory"); raise SystemExit
rss=[int(r['rss_mb']) for r in rows if r['rss_mb'].isdigit()]
gor=[int(r['goroutines']) for r in rows if r.get('goroutines','').isdigit()]
q=max(1,len(rss)//4)
a=sum(rss[:q])/q; b=sum(rss[-q:])/q
drift=100.0*(b-a)/a if a else 0
print("  .... RSS first quarter %.0f MB, last quarter %.0f MB, drift %+.1f%%" % (a,b,drift))
print("  .... RSS min %d max %d MB" % (min(rss), max(rss)))
if gor: print("  .... goroutines min %d max %d" % (min(gor), max(gor)))
print("VERDICT_RSS_DRIFT %.2f" % drift)
PY
drift=$(grep -oE "VERDICT_RSS_DRIFT [-0-9.]+" "$RUN/health.txt" | awk '{print $2}' | tail -1)
if [ -n "$drift" ] && python3 -c "import sys;sys.exit(0 if abs(float('$drift'))<=5 else 1)" 2>/dev/null; then
    ok "no memory growth: RSS drift ${drift}% across the run"
elif [ -n "$drift" ]; then bad "RSS drifted ${drift}% across the run"
else bad "could not measure RSS drift"; fi

if rc show interfaces >/dev/null 2>&1; then ok "the router still answers management after the run"
else bad "the router does not answer management after the run"; fi

say "teardown"
rsh "$RIG_GEN" 'sudo pkill -x teractl; sudo pkill iperf3; sudo pkill ping' >/dev/null 2>&1
rsh "$RIG_SINK" 'sudo pkill -x teractl; sudo pkill iperf3' >/dev/null 2>&1
router "sudo pkill -f '^/tmp/teraplane '" >/dev/null 2>&1

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
printf 'rate: gen->sink %s Mpps, sink->gen %s Mpps\n' "${A_MPPS:-?}" "${B_MPPS:-?}"
printf 'artifacts: %s\n' "$RUN"
[ "$FAIL" -eq 0 ]
