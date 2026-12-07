#!/usr/bin/env bash
# A mixed-reality CGNAT test: synthetic flood plus real applications, together.
#
# Every load test here so far has been ONE kind of traffic. The soak is a packet
# generator, the pressure cases are a packet generator, and both ran UDP. That
# is how a session-lifetime bug survived a 60-minute certification: `expedite`
# is reachable only from a TCP RST or the second FIN, so nothing on either path
# could call it. It surfaced from a `curl` typed by hand.
#
# So this runs the mix a real box carries, all at once:
#
#   blast    the built-in generator, 10,000 concurrent flows, filling the table
#   iperf3   five long-lived TCP sessions that must sustain throughput
#   curl     short connections opened and closed in a loop, which is the ONLY
#            thing here that exercises the TCP close path at any rate
#   ping     a canary: ordinary traffic must keep working throughout
#
# Then `clear nat sessions -all` lands in the middle of it, because the clear
# plus live TCP churn is the interaction that broke.
#
# The question it answers is not "how fast" but "does state stay correct while
# all of this happens at once, and does the box still serve ordinary traffic".
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)

command_not_found_handle() {
    printf '\nHARNESS FAIL: no such command or function: %s\n' "$1" >&2
    exit 97
}

SUBS=${SUBS:-4}                 # subscriber namespaces
FLOWS=${FLOWS:-10000}           # synthetic concurrent flows
DURATION=${DURATION:-120}       # seconds of mixed load
IPERF_N=${IPERF_N:-5}
TERAPLANE=${TERAPLANE:-/tmp/tp-lab-teraplane}
TERACTL=${TERACTL:-/tmp/tp-lab-teractl}
SOCK=/tmp/mixed.sock
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; }
note(){ printf '  .... %s\n' "$1"; }
sect(){ printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }
rc()  { sudo "$TERACTL" -socket "$SOCK" "$@"; }
natf(){ rc -json show nat 2>/dev/null | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: print(''); raise SystemExit
k='$1'
if k in ('tcp','udp','icmp','other'):
    print((d.get('sessions') or {}).get(k,0))
else:
    print(d.get(k,0))" 2>/dev/null; }

# --- topology -------------------------------------------------------------
sect "building the lab: $SUBS subscribers, one internet"
for i in $(seq 1 "$SUBS"); do sudo ip netns del mx-s$i 2>/dev/null; done
sudo ip netns del mx-wan 2>/dev/null
sudo ip link del mx-br 2>/dev/null; sudo ip link del mx-in 2>/dev/null; sudo ip link del mx-out 2>/dev/null
sudo pkill -f "$TERAPLANE" 2>/dev/null; sleep 1

sudo ip link add mx-br type bridge && sudo ip link set mx-br up
for i in $(seq 1 "$SUBS"); do
    sudo ip netns add mx-s$i
    sudo ip link add s$i type veth peer name s$i-br
    sudo ip link set s$i netns mx-s$i
    sudo ip link set s$i-br master mx-br up
    sudo ip netns exec mx-s$i ip link set lo up
    sudo ip netns exec mx-s$i ip link set s$i up
    sudo ip netns exec mx-s$i ip addr add 100.64.0.1$i/24 dev s$i
    sudo ip netns exec mx-s$i ip route add default via 100.64.0.1
    sudo ip netns exec mx-s$i ethtool -K s$i tx off rx off >/dev/null 2>&1
done
sudo ip link add mx-in type veth peer name mx-in-br
sudo ip link set mx-in-br master mx-br up
sudo ip link set mx-in up; sudo ip link set mx-in-br up
sudo ethtool -K mx-in tx off rx off >/dev/null 2>&1
sudo ip link add mx-out type veth peer name w0
sudo ip link set w0 netns mx-wan 2>/dev/null || { sudo ip netns add mx-wan; sudo ip link set w0 netns mx-wan; }
sudo ip link set mx-out up
sudo ethtool -K mx-out tx off rx off >/dev/null 2>&1
sudo ip netns exec mx-wan ip link set lo up
sudo ip netns exec mx-wan ip link set w0 up
sudo ip netns exec mx-wan ip addr add 203.0.113.2/30 dev w0
sudo ip netns exec mx-wan ip route add default via 203.0.113.1
sudo ip netns exec mx-wan ip route add 198.51.100.0/24 via 203.0.113.1
sudo ip netns exec mx-wan ethtool -K w0 tx off rx off >/dev/null 2>&1
note "subscribers 100.64.0.11..1$SUBS, internet 203.0.113.2, pool 198.51.100.0/24"

# --- the router -----------------------------------------------------------
cat > /tmp/mixed.conf <<'EOF'
system { hostname cgnat-mixed; }
interfaces {
    mx-in  { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    mx-out { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    max-sessions 2000000;
    pool public { prefix 198.51.100.0/24; }
    cgnat subs {
        from 100.64.0.0/10;
        pool public;
        max-sessions-per-subscriber 200000;
        max-ports-per-subscriber 1024;   # 8 blocks x 128, the per-subscriber ceiling
        port-block-size 128;
        block-idle-timeout 30;
    }
    timeouts { tcp-established 7440; tcp-transitory 30; tcp-closed 10; udp 30; icmp 30; }
}
routing { table main { route 0.0.0.0/0 { next-hop 203.0.113.2; } } }
EOF
cat > /tmp/mixed-start.sh <<EOS
pkill -f "$TERAPLANE" 2>/dev/null; sleep 0.5; rm -f $SOCK
setsid $TERAPLANE -config /tmp/mixed.conf -socket $SOCK -state-dir "" >/tmp/mixed.log 2>&1 </dev/null &
for i in \$(seq 1 80); do [ -S $SOCK ] && break; sleep 0.25; done
[ -S $SOCK ] && echo up || { echo DOWN; tail -20 /tmp/mixed.log; }
EOS
sudo bash /tmp/mixed-start.sh >/tmp/mixed-start.out 2>&1
if ! grep -q '^up' /tmp/mixed-start.out; then bad "the router did not start"; cat /tmp/mixed-start.out; exit 1; fi
ok "router up"
DUT_MAC=$(cat /sys/class/net/mx-in/address)

# --- services on the internet side ---------------------------------------
sect "starting services"
for p in $(seq 5201 $((5200 + IPERF_N))); do
    sudo ip netns exec mx-wan nohup iperf3 -s -p $p >/dev/null 2>&1 &
done
sudo ip netns exec mx-wan nohup python3 -m http.server 80 --bind 203.0.113.2 >/tmp/mixed-http.log 2>&1 &
sleep 2
ok "$IPERF_N iperf3 servers and one HTTP server on 203.0.113.2"

# --- baseline: does ordinary traffic work at all? -------------------------
if sudo ip netns exec mx-s1 ping -c 2 -W 2 203.0.113.2 >/dev/null 2>&1; then
    ok "baseline ping works before load"
else
    bad "baseline ping fails; nothing below would mean anything"; exit 1
fi

# --- the mix --------------------------------------------------------------
sect "mixed load for ${DURATION}s: ${FLOWS}-flow blast + ${IPERF_N} iperf3 + curl churn + ping canary"
RESULTS=$(mktemp -d)

# 1. the synthetic blast, from subscriber 1's namespace, spoofing many sources.
sudo ip netns exec mx-s1 nohup "$TERACTL" traffic gen s1 -backend afpacket \
    -dst-mac "$DUT_MAC" -src-ip 100.64.1.1 -dst-ip 203.0.113.2 \
    -flows "$FLOWS" -sport-scatter 4 -proto udp -size 64 -pps 300000 \
    -duration ${DURATION}s -json >"$RESULTS/blast.json" 2>&1 &

# 2. five long-lived TCP sessions, one per port, real kernel stack.
for n in $(seq 1 "$IPERF_N"); do
    ns=mx-s$(( (n % SUBS) + 1 ))
    sudo ip netns exec $ns nohup iperf3 -c 203.0.113.2 -p $((5200 + n)) \
        -t "$DURATION" -J >"$RESULTS/iperf$n.json" 2>&1 &
done

# 3. curl churn: the ONLY thing here that opens and closes TCP repeatedly,
#    which is the path a UDP-only test can never reach.
( end=$((SECONDS + DURATION)); okc=0; failc=0
  while [ $SECONDS -lt $end ]; do
      for i in $(seq 1 "$SUBS"); do
          if sudo ip netns exec mx-s$i curl -s -o /dev/null --max-time 5 http://203.0.113.2/ 2>/dev/null; then
              okc=$((okc+1)); else failc=$((failc+1)); fi
      done
  done
  echo "$okc $failc" > "$RESULTS/curl.txt" ) &

# 4. the canary.
( sudo ip netns exec mx-s2 ping -i 0.5 -w "$DURATION" 203.0.113.2 > "$RESULTS/ping.txt" 2>&1 ) &

# --- the clear, mid-flight ------------------------------------------------
sleep $((DURATION / 2))
sect "clear nat sessions -all, with everything still running"
before=$(natf sessActive)
cout=$(rc clear nat sessions -all 2>&1); crc=$?
ncl=$(printf '%s' "$cout" | sed -n 's/^cleared \([0-9][0-9]*\) NAT.*/\1/p')
if [ "$crc" -ne 0 ]; then bad "clear failed: $(printf '%s' "$cout" | head -1)"
elif [ "${ncl:-0}" -gt 0 ] 2>/dev/null; then ok "clear reclaimed ${ncl} sessions (table held ${before})"
else bad "clear reported nothing cleared"; fi

# sanity DURING load: the counter must stay believable while traffic runs.
sleep 5
act=$(natf sessActive); cre=$(natf sessCreated)
if [ "${act:-0}" -ge 0 ] 2>/dev/null && [ "${act:-0}" -le "${cre:-0}" ] 2>/dev/null; then
    ok "sessActive stays sane under load after the clear (${act} active, ${cre} created)"
else
    bad "sessActive is ${act} against ${cre} created: the counter has drifted or wrapped"
fi
oth=$(natf other)
if [ "${oth:-0}" -ge 0 ] 2>/dev/null; then ok "other-protocol count is not negative (${oth})"
else bad "other-protocol count went negative (${oth}): a zeroed session was reclaimed"; fi

wait 2>/dev/null

# --- did the real work survive? ------------------------------------------
sect "results"
loss=$(grep -oE "[0-9]+% packet loss" "$RESULTS/ping.txt" 2>/dev/null | grep -oE "^[0-9]+")
note "ping canary: ${loss:-?}% loss over ${DURATION}s"
if [ "${loss:-100}" -le 5 ] 2>/dev/null; then ok "ordinary traffic kept working throughout (${loss}% loss)"
else bad "ping canary lost ${loss:-?}% : ordinary traffic suffered under load"; fi

good=0
for n in $(seq 1 "$IPERF_N"); do
    bps=$(python3 -c "
import json,sys
try:
    d=json.load(open('$RESULTS/iperf$n.json'))
    print(int(d['end']['sum_received']['bits_per_second']))
except Exception: print(0)" 2>/dev/null)
    [ "${bps:-0}" -gt 0 ] 2>/dev/null && good=$((good+1))
    note "iperf3 #$n: $(python3 -c "print(round(${bps:-0}/1e6,1))") Mbit/s"
done
if [ "$good" -eq "$IPERF_N" ]; then ok "all $IPERF_N iperf3 sessions carried traffic"
else bad "only $good of $IPERF_N iperf3 sessions carried traffic"; fi

read -r cok cfail < "$RESULTS/curl.txt" 2>/dev/null || { cok=0; cfail=0; }
note "curl: ${cok} succeeded, ${cfail} failed"
if [ "${cok:-0}" -gt 0 ] && [ "${cfail:-1}" -eq 0 ]; then ok "every curl completed (${cok} connections opened and closed)"
elif [ "${cok:-0}" -gt "${cfail:-0}" ]; then bad "${cfail} curl connections failed out of $((cok+cfail))"
else bad "curl mostly failed: ${cok} ok, ${cfail} failed"; fi

blast=$(python3 -c "
import json
try:
    d=json.load(open('$RESULTS/blast.json')); print(int(d.get('packets',0)))
except Exception: print(0)" 2>/dev/null)
note "synthetic blast: ${blast} packets across ${FLOWS} flows"

for r in pool-exhausted block-grid-full subscriber-session-limit subscriber-port-limit; do
    c=$(rc -json show nat errors 2>/dev/null | python3 -c "
import json,sys
try:
    for e in json.load(sys.stdin):
        if e.get('reason')=='$r': print(e.get('count',0)); break
    else: print(0)
except Exception: print(0)" 2>/dev/null)
    [ "${c:-0}" -gt 0 ] 2>/dev/null && note "refusals ${r}: ${c}"
done

# --- drain ----------------------------------------------------------------
sect "drain"
sudo pkill -f "iperf3" 2>/dev/null; sudo pkill -f "traffic gen" 2>/dev/null
for i in $(seq 1 40); do
    s=$(natf sessActive); m=$(natf mappings); sub=$(natf subscribers)
    if [ "${s:-1}" = 0 ] && [ "${m:-1}" = 0 ] && [ "${sub:-1}" = 0 ]; then
        ok "drained fully after $((i*5))s: sessions, mappings and subscribers all zero"
        break
    fi
    sleep 5
done
[ "${s:-1}" = 0 ] || bad "did not drain: sessions=${s} mappings=${m} subscribers=${sub}"

sect "teardown"
sudo pkill -f "$TERAPLANE" 2>/dev/null
sudo pkill -f "http.server" 2>/dev/null
for i in $(seq 1 "$SUBS"); do sudo ip netns del mx-s$i 2>/dev/null; done
sudo ip netns del mx-wan 2>/dev/null
sudo ip link del mx-br 2>/dev/null; sudo ip link del mx-in 2>/dev/null; sudo ip link del mx-out 2>/dev/null
rm -rf "$RESULTS"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
