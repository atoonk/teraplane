#!/usr/bin/env bash
# Ten minutes of real-life CGNAT load: 10,000 sustained flows at 100k pps,
# with genuine user traffic running through the same box at the same time.
#
# The certification soak proved the box survives a packet generator. What it
# never proved is the thing an operator actually cares about: that ordinary
# customer traffic keeps working while the box carries a real flow load. So
# this runs both at once and judges the customer traffic, not the throughput.
#
#   blast    WireBlast replaying a generated capture: 100 subscribers x 100
#            source ports = 10,000 distinct 5-tuples, looped at 100k pps
#   iperf3   five long-lived TCP transfers, three out and two reversed, so the
#            reverse translation path carries real bulk TCP
#   curl     one connection per second, opened and closed, for the whole run:
#            the only thing here that exercises the TCP close path repeatedly
#   ping     a canary that must not lose a packet
#
# WireBlast varies the source PORT per flow and takes a single `--src-ip`, so
# one instance is one subscriber and one subscriber cannot hold 10,000 ports.
# The capture is how we get past that: pcap replay copies frames out verbatim,
# so the file carries whatever tuples we put in it. mkflows.py writes it.
#
# Every gate here exists because something once passed without measuring. The
# liveness gate refuses to believe a generator that attached but is sending
# into nothing. The span gate refuses a sample series that ends early, which is
# how a 60-minute certification once sampled 44 minutes with every other gate
# green. And the artifacts are NOT deleted at the end: a previous run of the
# mixed test was torn down before its results printed, and the evidence went
# with it.
set -uo pipefail

command_not_found_handle() {
    printf '\nHARNESS FAIL: no such command or function: %s\n' "$1" >&2
    exit 97
}

HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/consistency.sh"
REPO=$(cd "$HERE/../.." && pwd)

DURATION=${DURATION:-600}        # seconds of load
SAMPLE=${SAMPLE:-10}             # seconds between samples
PPS=${PPS:-100k}
BLAST_SUBS=${BLAST_SUBS:-100}    # synthetic subscriber addresses
BLAST_PORTS=${BLAST_PORTS:-100}  # source ports per synthetic subscriber
SUBS=${SUBS:-7}                  # real subscriber namespaces: 5 iperf, 1 curl, 1 ping
IPERF_N=${IPERF_N:-5}
TERAPLANE=${TERAPLANE:-/tmp/tp-lab-teraplane}
TERACTL=${TERACTL:-/tmp/tp-lab-teractl}
REBUILD=${REBUILD:-1}
DO_CLEAR=${CLEAR:-1}        # CLEAR=0 skips the mid-run clear, for the A/B
VERIFY_EVERY=${VERIFY_EVERY:-6}  # run the invariant walk every Nth sample; 0 disables
SOCK=/tmp/loadtest.sock
PCAP=/tmp/cgnat-flows.pcap
FLOWS=$(( BLAST_SUBS * BLAST_PORTS ))

# One run at a time, enforced rather than assumed. Two of these overlapping is
# not a slow test, it is a WRONG one: the second run's teardown kills the
# first's traffic, and the first's teardown then deletes the second's lab
# mid-flight. That happened, and it produced a result file in which every iperf3
# read "Network is unreachable" while the accounting section passed cleanly.
exec 9>/tmp/cgnat-loadtest.lock
if ! flock -n 9; then
    printf 'HARNESS FAIL: another loadtest.sh holds /tmp/cgnat-loadtest.lock\n' >&2
    exit 97
fi

RUN=${RUN:-/tmp/cgnat-loadtest-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$RUN"
CSV="$RUN/samples.csv"
VIOL="$RUN/violations.txt"
: > "$VIOL"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; }
hf()  { printf '\n\033[31mHARNESS FAIL\033[0m %s\n' "$1" >&2; teardown; exit 97; }
note(){ printf '  .... %s\n' "$1"; }
sect(){ printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }
rc()  { sudo "$TERACTL" -socket "$SOCK" "$@"; }

# One teractl round trip per sample. Anything that needs several reads to build
# one row invites the reads to disagree with each other.
NATPY='
import json,sys
try:
    d=json.load(sys.stdin)
except Exception:
    print("INVALID"); raise SystemExit
s=d.get("sessions") or {}
f=d.get("failures") or []
if isinstance(f,dict): f=[{"reason":k,"count":v} for k,v in f.items()]
by={e.get("reason"):int(e.get("count",0)) for e in f if isinstance(e,dict)}
pools=(s.get("pools") or [])
bu=sum(int(p.get("blocksUsed",0)) for p in pools)
bc=sum(int(p.get("blocksCap",0)) for p in pools)
# `enabled` is not omitempty: present means the document parsed and is the right
# one, so an omitted counter genuinely is zero rather than merely absent.
if "enabled" not in d:
    print("INVALID"); raise SystemExit
# A router that does not say whether it had this fault has not said that it had none.
if "session-key-taken" not in by:
    print("INVALID"); raise SystemExit
cols=[d.get("sessActive",0),d.get("sessCreated",0),d.get("sessExpired",0),
      s.get("tcp",0),s.get("udp",0),s.get("icmp",0),s.get("other",0),
      d.get("mappings",0),d.get("subscribers",0),bu,bc]
for r in ("pool-exhausted","block-grid-full","subscriber-session-limit",
          "subscriber-port-limit","session-table-full","portless-collision","session-key-taken",
          "deterministic-ground","transient"):
    cols.append(by.get(r,0))
print(",".join(str(int(c)) for c in cols))
'
natrow() { rc -json show nat 2>/dev/null | python3 -c "$NATPY" 2>/dev/null; }
# The port blocks in use, for the drain. INVALID, and so not 0, if there is no answer.
natblocks() { natrow | cut -d, -f10; }
natf() {
    rc -json show nat 2>/dev/null | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: print(''); raise SystemExit
k='$1'
print((d.get('sessions') or {}).get(k,0) if k in ('tcp','udp','icmp','other') else d.get(k,0))" 2>/dev/null
}

teardown() {
    sudo pkill -f wireblast          2>/dev/null
    sudo pkill -f "iperf3"           2>/dev/null
    sudo pkill -f "http.server"      2>/dev/null
    sudo pkill -f "$TERAPLANE"           2>/dev/null
    for i in $(seq 1 "$SUBS"); do sudo ip netns del mx-s$i 2>/dev/null; done
    sudo ip netns del mx-blast 2>/dev/null
    sudo ip netns del mx-wan   2>/dev/null
    sudo ip link del mx-br  2>/dev/null
    sudo ip link del mx-in  2>/dev/null
    sudo ip link del mx-out 2>/dev/null
    # The run directory is deliberately NOT removed.
}

# ---------------------------------------------------------------- preflight
sect "preflight"
for fn in ok bad hf note sect rc natrow natblocks natf teardown; do
    declare -F "$fn" >/dev/null || { printf 'HARNESS FAIL: %s undefined\n' "$fn" >&2; exit 97; }
done
for c in wireblast iperf3 curl ping python3 ip sudo tcpdump; do
    command -v "$c" >/dev/null || hf "$c is not installed"
done
# s1..s5 run iperf3, s6 runs curl, s7 is the ping canary. Fewer namespaces and
# the canary would be sharing with a bulk transfer, which is not a canary.
[ "$SUBS" -ge 7 ] || hf "SUBS=$SUBS: this test needs at least 7 subscriber namespaces"
[ "$IPERF_N" -le 5 ] || hf "IPERF_N=$IPERF_N: only 5 iperf3 servers are started"

if [ "$REBUILD" = 1 ]; then
    ( cd "$REPO" && go build -o "$TERAPLANE" ./cmd/teraplane && go build -o "$TERACTL" ./cmd/teractl ) \
        || hf "the lab binaries did not build"
fi
[ -x "$TERAPLANE" ]   || hf "$TERAPLANE is missing"
[ -x "$TERACTL" ] || hf "$TERACTL is missing"

WB_VER=$(wireblast --version 2>&1 | head -1)
COMMIT=$(cd "$REPO" && git rev-parse --short HEAD)
DIRTY=$(cd "$REPO" && git status --porcelain | wc -l)
{ printf 'commit      %s%s\n' "$COMMIT" "$([ "$DIRTY" -gt 0 ] && echo ' (tree dirty)')"
  printf 'wireblast   %s\n' "$WB_VER"
  printf 'kernel      %s\n' "$(uname -r)"
  printf 'started     %s\n' "$(date -Is)"
  printf 'duration    %ss, sample every %ss\n' "$DURATION" "$SAMPLE"
  printf 'blast       %d flows (%d subs x %d ports) at %s\n' "$FLOWS" "$BLAST_SUBS" "$BLAST_PORTS" "$PPS"
  printf 'mid-run clear %s\n' "$([ "$DO_CLEAR" = 1 ] && echo yes || echo "NO (A/B control arm)")"
} | tee "$RUN/run.txt"
note "artifacts in $RUN"

python3 "$HERE/mkflows.py" --out "$PCAP" --subs "$BLAST_SUBS" --ports "$BLAST_PORTS" \
    >>"$RUN/run.txt" 2>&1 || hf "the flow capture did not build"
python3 "$HERE/mkflows.py" --check "$PCAP" | tee -a "$RUN/run.txt" | grep -q '^  ok' \
    || hf "the flow capture failed its own check; the DUT would silently drop it"
ok "capture: $FLOWS distinct flows, every checksum verified"

# ---------------------------------------------------------------- topology
sect "building the lab"
teardown; sleep 1

sudo ip link add mx-br type bridge && sudo ip link set mx-br up || hf "no bridge"
for i in $(seq 1 "$SUBS"); do
    sudo ip netns add mx-s$i
    sudo ip link add s$i type veth peer name s$i-br
    sudo ip link set s$i netns mx-s$i
    sudo ip link set s$i-br master mx-br up
    sudo ip netns exec mx-s$i ip link set lo up
    sudo ip netns exec mx-s$i ip link set s$i up
    sudo ip netns exec mx-s$i ip addr add 100.64.0.$((10 + i))/24 dev s$i
    sudo ip netns exec mx-s$i ip route add default via 100.64.0.1
    sudo ip netns exec mx-s$i ethtool -K s$i tx off rx off >/dev/null 2>&1
done

# The blast namespace. Its veth carries a real address so the DUT can resolve it
# as the next hop for the synthetic 100.64.1.0/24 the capture sources from;
# without that the reverse path would blackhole and the ICMP errors coming back
# would never be translated.
sudo ip netns add mx-blast
sudo ip link add blast type veth peer name blast-br
sudo ip link set blast netns mx-blast
sudo ip link set blast-br master mx-br up
sudo ip netns exec mx-blast ip link set lo up
sudo ip netns exec mx-blast ip link set blast up
sudo ip netns exec mx-blast ip addr add 100.64.0.20/24 dev blast
sudo ip netns exec mx-blast ip route add default via 100.64.0.1

sudo ip link add mx-in type veth peer name mx-in-br
sudo ip link set mx-in-br master mx-br up
sudo ip link set mx-in up; sudo ip link set mx-in-br up
sudo ethtool -K mx-in tx off rx off >/dev/null 2>&1

sudo ip netns add mx-wan
sudo ip link add mx-out type veth peer name w0
sudo ip link set w0 netns mx-wan
sudo ip link set mx-out up
sudo ethtool -K mx-out tx off rx off >/dev/null 2>&1
sudo ip netns exec mx-wan ip link set lo up
sudo ip netns exec mx-wan ip link set w0 up
sudo ip netns exec mx-wan ip addr add 203.0.113.2/30 dev w0
sudo ip netns exec mx-wan ip route add default via 203.0.113.1
sudo ip netns exec mx-wan ip route add 198.51.100.0/24 via 203.0.113.1
sudo ip netns exec mx-wan ethtool -K w0 tx off rx off >/dev/null 2>&1
ok "lab: $SUBS subscribers + blast on 100.64.0.20, internet 203.0.113.2, pool 198.51.100.0/24"

# ---------------------------------------------------------------- the router
cat > "$RUN/router.conf" <<'EOF'
system { hostname cgnat-loadtest; }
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
routing {
    table main {
        route 0.0.0.0/0    { next-hop 203.0.113.2; }
        # The synthetic subscribers live above 100.64.0.0/24 and are reached
        # through the blast namespace. A /16, because 20,000 of them span
        # 100.64.1.x to 100.64.79.x; the connected /24 is longer and still wins
        # for the real namespaces and for resolving this next hop.
        route 100.64.0.0/16 { next-hop 100.64.0.20; }
    }
}
EOF
cp "$RUN/router.conf" /tmp/loadtest.conf
cat > /tmp/loadtest-start.sh <<EOS
pkill -f "$TERAPLANE" 2>/dev/null; sleep 0.5; rm -f $SOCK
setsid $TERAPLANE -config /tmp/loadtest.conf -socket $SOCK -state-dir "" >$RUN/teraplane.log 2>&1 </dev/null &
for i in \$(seq 1 80); do [ -S $SOCK ] && break; sleep 0.25; done
[ -S $SOCK ] && echo up || { echo DOWN; tail -20 $RUN/teraplane.log; }
EOS
sudo bash /tmp/loadtest-start.sh > "$RUN/start.out" 2>&1
grep -q '^up' "$RUN/start.out" || { cat "$RUN/start.out"; hf "the router did not start"; }
ok "router up"
DUT_MAC=$(cat /sys/class/net/mx-in/address)

# ---------------------------------------------------------------- services
sect "starting services on the internet side"
for p in $(seq 5201 $((5200 + IPERF_N))); do
    sudo ip netns exec mx-wan nohup iperf3 -s -p "$p" >/dev/null 2>&1 &
done
sudo ip netns exec mx-wan nohup python3 -m http.server 80 --bind 203.0.113.2 \
    >"$RUN/http.log" 2>&1 &
sleep 2
ok "$IPERF_N iperf3 servers and one HTTP server on 203.0.113.2"

# ---------------------------------------------------------------- baselines
sect "baseline, before any load"
sudo ip netns exec mx-s7 ping -c 2 -W 2 203.0.113.2 >/dev/null 2>&1 \
    || hf "baseline ping fails; nothing measured below would mean anything"
sudo ip netns exec mx-s6 curl -s -o /dev/null --max-time 5 http://203.0.113.2/ \
    || hf "baseline curl fails; nothing measured below would mean anything"
ok "ping and curl both work before load"

# ---------------------------------------------------------------- the load
sect "load for ${DURATION}s: ${FLOWS}-flow blast at $PPS, ${IPERF_N} iperf3, curl, ping"
T0=$(date +%s)
# Only the workload goes in here. A bare `wait` also waits on the iperf3
# SERVERS, which run until they are killed, so the run hangs at the collection
# step forever and its teardown lands in whatever is running by then.
JOBS=(); JOBNAME=()

sudo ip netns exec mx-blast nohup wireblast -i blast --no-tui -y \
    --mode pcap --pcap "$PCAP" --pcap-loop --pcap-timing rate \
    --pps "$PPS" --queues 1 --duration "${DURATION}s" --dst-mac "$DUT_MAC" \
    >"$RUN/blast.log" 2>&1 &
BLAST_PID=$!; JOBS+=("$BLAST_PID"); JOBNAME+=("blast")

# Three forward and two reversed, so bulk TCP crosses the reverse translation
# path rather than only the ICMP errors the blast provokes.
for n in $(seq 1 "$IPERF_N"); do
    revflag=""; [ "$n" -ge 4 ] && revflag="-R"
    sudo ip netns exec mx-s$n nohup iperf3 -c 203.0.113.2 -p $((5200 + n)) \
        -t "$DURATION" $revflag -J >"$RUN/iperf$n.json" 2>&1 &
    JOBS+=("$!"); JOBNAME+=("iperf3#$n${revflag:+ -R}")
done

# One connection per second, each one opened and closed, every failure stamped
# with the second it happened so a transient can be lined up against the clear.
( end=$(( $(date +%s) + DURATION ))
  while [ "$(date +%s)" -lt "$end" ]; do
      t=$(( $(date +%s) - T0 ))
      if sudo ip netns exec mx-s6 curl -s -o /dev/null --max-time 5 \
            http://203.0.113.2/ 2>/dev/null; then
          echo "$t ok"
      else
          echo "$t FAIL rc=$?"
      fi
      sleep 1
  done ) > "$RUN/curl.txt" 2>&1 &
JOBS+=("$!"); JOBNAME+=("curl-loop")

( sudo ip netns exec mx-s7 ping -i 1 -w "$DURATION" 203.0.113.2 ) > "$RUN/ping.txt" 2>&1 &
JOBS+=("$!"); JOBNAME+=("ping-canary")

# ---------------------------------------------------------------- the sampler
# Runs in the foreground loop below rather than a background process, so the
# controller cannot walk on while the instrument has quietly died.
printf 't,rx_pkts,rx_pps,sessActive,sessCreated,sessExpired,tcp,udp,icmp,other,mappings,subscribers,blocksUsed,blocksCap,pool-exhausted,block-grid-full,subscriber-session-limit,subscriber-port-limit,session-table-full,portless-collision,session-key-taken,deterministic-ground,transient,valid\n' > "$CSV"

rxpkts() { cat /sys/class/net/mx-in/statistics/rx_packets 2>/dev/null || echo 0; }
PREV_RX=$(rxpkts); PREV_T=$T0
INVALID=0; LIVENESS_DONE=0; CLEAR_DONE=0; RECOVERY_AT=-1
SAMPLE_N=0; VERIFY_OK=0; VERIFY_BAD=0; VERIFY_NOCOUNTS=0; SKEW=0
: > "$RUN/verify.txt"

sample() {
    local now t row rx dpps
    now=$(date +%s); t=$(( now - T0 ))
    rx=$(rxpkts)
    dpps=0
    [ "$now" -gt "$PREV_T" ] && dpps=$(( (rx - PREV_RX) / (now - PREV_T) ))
    PREV_RX=$rx; PREV_T=$now
    row=$(natrow)
    if [ -z "$row" ] || [ "$row" = INVALID ]; then
        INVALID=$(( INVALID + 1 ))
        # Blank, never zero. An absent reading and a reading of zero are
        # different facts and a result file must not conflate them.
        printf '%d,%d,%d%s,0\n' "$t" "$rx" "$dpps" \
            "$(printf ',%.0s' $(seq 1 20))" >> "$CSV"
        printf 'T+%ds INVALID SAMPLE: show nat did not parse, or has no session-key-taken\n' "$t" >> "$VIOL"
        return
    fi
    printf '%d,%d,%d,%s,1\n' "$t" "$rx" "$dpps" "$row" >> "$CSV"

    local act cre oth ref
    act=$(echo "$row" | cut -d, -f1); cre=$(echo "$row" | cut -d, -f2)
    oth=$(echo "$row" | cut -d, -f7)
    # sessActive is slab occupancy (next-freeN); sessCreated is a counter bumped
    # AFTER the index inserts and the wheel insert (nat_cgstore.go:374). An index
    # is therefore occupied for a short window before it is counted as created,
    # so during a creation storm a SINGLE sample can legitimately read active
    # slightly above created. That is a read skew between two counters, not
    # corruption, and Verify() is the authority on the difference.
    #
    # What is NOT legitimate is the skew persisting, or being large. A wrap
    # reads as ~4.29e9 and never comes back, which is what this has to catch.
    if [ "$act" -lt 0 ] 2>/dev/null; then
        printf 'T+%ds sessActive is negative: %s\n' "$t" "$act" >> "$VIOL"
    elif [ "$act" -gt "$cre" ] 2>/dev/null; then
        SKEW=$(( SKEW + 1 ))
        if [ "$SKEW" -ge 2 ] || [ "$act" -gt $(( cre + 1000 )) ] 2>/dev/null; then
            printf 'T+%ds sessActive %s exceeds sessCreated %s (%s consecutive samples): not a read skew\n' \
                "$t" "$act" "$cre" "$SKEW" >> "$VIOL"
        else
            printf 'T+%ds note: sessActive %s momentarily above sessCreated %s during session creation\n' \
                "$t" "$act" "$cre" >> "$RUN/skew.txt"
        fi
    else
        SKEW=0
    fi
    for f in 4 5 6 7; do
        v=$(echo "$row" | cut -d, -f$f)
        [ "$v" -ge 0 ] 2>/dev/null || \
            printf 'T+%ds per-protocol counter (field %d) is negative: %s\n' "$t" "$f" "$v" >> "$VIOL"
    done
    local bu bc
    bu=$(echo "$row" | cut -d, -f10); bc=$(echo "$row" | cut -d, -f11)
    [ "${bu:-0}" -le "${bc:-0}" ] 2>/dev/null || \
        printf 'T+%ds blocksUsed %s exceeds blocksCap %s\n' "$t" "$bu" "$bc" >> "$VIOL"
    # 100 ports per subscriber against a 1024-port cap: this load is nowhere
    # near any wall, so a refusal of ANY kind is a finding, not a wall reached. (It is
    # a session that was refused. The packet can have gone with another worker's.)
    local i=0
    for f in 12 13 14 15 16 17 18 19 20; do
        i=$(( i + 1 ))
        v=$(echo "$row" | cut -d, -f$f)
        [ "${v:-0}" -eq 0 ] 2>/dev/null || \
            printf 'T+%ds refusals (%s): %s, and none are expected at this load\n' \
                "$t" "$(echo pool-exhausted block-grid-full subscriber-session-limit subscriber-port-limit session-table-full portless-collision session-key-taken deterministic-ground transient | cut -d' ' -f$i)" "$v" >> "$VIOL"
    done
    # The invariant walk, DURING traffic. A counter that has not wrapped yet is
    # not evidence of a healthy store; this is. Timed, because it takes every
    # shard lock and an operator needs to know what that costs at their table
    # size before they type it on a live box.
    SAMPLE_N=$(( SAMPLE_N + 1 ))
    if [ "$VERIFY_EVERY" -gt 0 ] && [ $(( SAMPLE_N % VERIFY_EVERY )) -eq 0 ]; then
        local vstart vend vms vout vn
        vstart=$(date +%s%N)
        vout=$(rc -json show nat consistency 2>/dev/null)
        vend=$(date +%s%N)
        vms=$(( (vend - vstart) / 1000000 ))
        vn=$(printf '%s' "$vout" | consistency_verdict)
        printf '%s %s %s\n' "$t" "$vms" "${vn:-READ-FAILED}" >> "$RUN/verify.txt"
        case "$vn" in
            0) VERIFY_OK=$(( VERIFY_OK + 1 )) ;;
            NO-COUNTS|COUNTS-OPEN) VERIFY_OK=$(( VERIFY_OK + 1 )); VERIFY_NOCOUNTS=$(( VERIFY_NOCOUNTS + 1 )) ;;
            "") VERIFY_BAD=$(( VERIFY_BAD + 1 ))
                printf 'T+%ds consistency check could not be read\n' "$t" >> "$VIOL" ;;
            INDEX-NOT-CHECKED)
                VERIFY_BAD=$(( VERIFY_BAD + 1 ))
                printf 'T+%ds a part of the session index was not checked; no violation in the rest\n' "$t" >> "$VIOL" ;;
            NOT-CHECKED|READ-FAILED)
                VERIFY_BAD=$(( VERIFY_BAD + 1 ))
                printf 'T+%ds consistency check did not run (%s)\n' "$t" "$vn" >> "$VIOL" ;;
            *)  VERIFY_BAD=$(( VERIFY_BAD + 1 ))
                printf 'T+%ds STORE INCONSISTENT: %s invariant violations\n' "$t" "$vn" >> "$VIOL"
                printf '%s\n' "$vout" > "$RUN/violations-at-T${t}.json" ;;
        esac
    fi

    printf '\r  T+%-4ds rx %-9s pps %-8s active %-12s created %-12s subs %-6s blocks %-6s' \
        "$t" "$rx" "$dpps" "$act" "$cre" \
        "$(echo "$row" | cut -d, -f9)" "$(echo "$row" | cut -d, -f10)"
}

CLEAR_T=$(( DURATION / 2 ))
while :; do
    now=$(date +%s); t=$(( now - T0 ))
    [ "$t" -ge "$DURATION" ] && break
    sample

    # Liveness, once, at T+30s. A generator that attached but is transmitting
    # into nothing must fail the run as a harness fault, not a dataplane one.
    if [ "$LIVENESS_DONE" = 0 ] && [ "$t" -ge 30 ]; then
        LIVENESS_DONE=1
        printf '\n'
        pps=$(tail -1 "$CSV" | cut -d, -f3)
        act=$(tail -1 "$CSV" | cut -d, -f4)
        kill -0 "$BLAST_PID" 2>/dev/null || hf "wireblast is not running at T+30s: $(tail -3 "$RUN/blast.log")"
        [ "${pps:-0}" -ge 90000 ] 2>/dev/null \
            || hf "the DUT is receiving ${pps:-0} pps at T+30s, not ~100k: the load is not on the wire"
        [ "${act:-0}" -ge $(( FLOWS * 8 / 10 )) ] 2>/dev/null \
            || bad "only ${act:-0} sessions active at T+30s against ${FLOWS} flows offered"
        [ "${act:-0}" -ge $(( FLOWS * 8 / 10 )) ] 2>/dev/null \
            && ok "liveness: ${pps} pps into the DUT, ${act} sessions live against ${FLOWS} offered"
    fi

    # The clear, mid-flight, with everything still running.
    if [ "$DO_CLEAR" != 1 ] && [ "$CLEAR_DONE" = 0 ] && [ "$t" -ge "$CLEAR_T" ]; then
        CLEAR_DONE=1; printf '\n'
        note "CLEAR=0: the mid-run clear is skipped, so this run is the A side of the A/B"
    fi
    if [ "$DO_CLEAR" = 1 ] && [ "$CLEAR_DONE" = 0 ] && [ "$t" -ge "$CLEAR_T" ]; then
        CLEAR_DONE=1; printf '\n'
        sect "T+${t}s: clear nat sessions -all, under full load"
        before=$(natf sessActive)
        cout=$(rc clear nat sessions -all 2>&1); crc=$?
        printf '%s\n' "$cout" > "$RUN/clear.txt"
        ncl=$(printf '%s' "$cout" | sed -n 's/^cleared \([0-9][0-9]*\) NAT.*/\1/p')
        if [ "$crc" -ne 0 ]; then
            bad "clear failed (rc=$crc): $(printf '%s' "$cout" | head -1)"
        elif [ "${ncl:-0}" -gt 0 ] 2>/dev/null; then
            ok "clear reclaimed ${ncl} sessions (table held ${before})"
        else
            bad "clear reported nothing cleared: $(printf '%s' "$cout" | head -1)"
        fi
        RECOVERY_AT=$(( t + 30 ))
    fi

    # Recovery, 30s after the clear: the table must refill and stay believable.
    if [ "$RECOVERY_AT" -ge 0 ] && [ "$t" -ge "$RECOVERY_AT" ]; then
        RECOVERY_AT=-1; printf '\n'
        act=$(natf sessActive); cre=$(natf sessCreated)
        if [ "${act:-0}" -ge $(( FLOWS * 8 / 10 )) ] 2>/dev/null && [ "${act:-0}" -le "${cre:-0}" ] 2>/dev/null; then
            ok "recovered 30s after the clear: ${act} sessions live, still within ${cre} created"
        else
            bad "30s after the clear: ${act} sessions live against ${cre} created (expected ~${FLOWS})"
        fi
    fi

    sleep "$SAMPLE"
done
printf '\n'

# ---------------------------------------------------------------- results
sect "load finished, collecting"
sudo pkill -f wireblast 2>/dev/null
# The workload only: the iperf3 servers are not in the list and are killed in
# teardown instead, because a bare `wait` waits on them too and they never exit.
#
# Bounded, because "time-bounded by its own flags" turned out not to be true.
# An iperf3 client whose connection is wedged sits there long past its -t, and
# the first version of this waited for one for fourteen minutes with the run
# frozen at this line. A job that will not leave is a RESULT, not a reason to
# stop measuring.
STRAGGLERS=()
_deadline=$(( $(date +%s) + 90 ))
for i in "${!JOBS[@]}"; do
    p=${JOBS[$i]}
    while kill -0 "$p" 2>/dev/null && [ "$(date +%s)" -lt "$_deadline" ]; do sleep 1; done
    if kill -0 "$p" 2>/dev/null; then
        STRAGGLERS+=("${JOBNAME[$i]}")
        kill -9 "$p" 2>/dev/null
    else
        wait "$p" 2>/dev/null
    fi
done
if [ "${#STRAGGLERS[@]}" -gt 0 ]; then
    bad "${#STRAGGLERS[@]} workload job(s) did not exit 90s after the load ended: ${STRAGGLERS[*]}"
    note "a wedged transfer is a finding about the dataplane, not about the harness"
fi
LAST_T=$(awk -F, 'NR>1 && $1 ~ /^[0-9]+$/ {e=$1} END{print e+0}' "$CSV")
NSAMP=$(( $(wc -l < "$CSV") - 1 ))

sect "did the instrument measure the run?"
if [ "$LAST_T" -ge $(( DURATION - SAMPLE * 2 )) ]; then
    ok "span: $NSAMP samples covering T+0s..T+${LAST_T}s of ${DURATION}s of load"
else
    bad "SPAN GATE: the series ends at T+${LAST_T}s of ${DURATION}s; $(( (DURATION - LAST_T) / 60 )) minute(s) were never sampled"
fi
if [ "$INVALID" -eq 0 ]; then ok "every sample parsed"
else bad "$INVALID samples did not parse, or had no session-key-taken, and were recorded as invalid, not as zero"; fi

sect "does the store agree with itself?"
if [ "$VERIFY_EVERY" -le 0 ]; then
    bad "the invariant walk was disabled (VERIFY_EVERY=0): this run cannot say the store is consistent"
elif [ "$VERIFY_OK" -eq 0 ]; then
    bad "the invariant walk never produced a clean result in $((VERIFY_OK+VERIFY_BAD)) attempts"
elif [ "$VERIFY_BAD" -gt 0 ]; then
    bad "$VERIFY_BAD of $((VERIFY_OK+VERIFY_BAD)) invariant walks found violations or could not run"
else
    ok "$VERIFY_OK invariant walks during live traffic, every one clean ($VERIFY_NOCOUNTS of them too busy to compare the counts)"
fi
if [ -s "$RUN/verify.txt" ]; then
    note "invariant walk cost: $(awk '{s+=$2; if($2>m)m=$2; n++} END{printf "mean %d ms, max %d ms over %d walks", s/n, m, n}' "$RUN/verify.txt")"
fi

sect "accounting, sampled throughout the run"
NVIOL=$(wc -l < "$VIOL")
if [ "$NVIOL" -eq 0 ]; then
    ok "sessActive stayed within [0, sessCreated], no counter went negative, no refusals, across all $NSAMP samples"
else
    bad "$NVIOL accounting violations during load (first few below, all in $VIOL)"
    head -5 "$VIOL" | sed 's/^/       /'
fi

sect "did the real traffic survive?"
loss=$(grep -oE "[0-9]+% packet loss" "$RUN/ping.txt" 2>/dev/null | grep -oE "^[0-9]+" | tail -1)
rtt=$(grep -oE "rtt min/avg/max/mdev = [^ ]+" "$RUN/ping.txt" 2>/dev/null | tail -1)
note "ping canary: ${loss:-?}% loss, ${rtt:-no rtt line}"
if [ "${loss:-100}" -eq 0 ] 2>/dev/null; then ok "ping canary lost nothing across ${DURATION}s of load"
elif [ "${loss:-100}" -le 2 ] 2>/dev/null; then bad "ping canary lost ${loss}%: ordinary traffic was disturbed"
else bad "ping canary lost ${loss:-?}%: ordinary traffic suffered badly"; fi

good=0
for n in $(seq 1 "$IPERF_N"); do
    read -r bps retr dir < <(python3 -c "
import json
try:
    d=json.load(open('$RUN/iperf$n.json'))
    e=d['end']
    print(int(e['sum_received']['bits_per_second']),
          int(e.get('sum_sent',{}).get('retransmits',0)),
          'reverse' if d['start']['test_start'].get('reverse') else 'forward')
except Exception: print(0,0,'?')" 2>/dev/null)
    [ "${bps:-0}" -gt 0 ] 2>/dev/null && good=$((good+1))
    note "iperf3 #$n ($dir): $(python3 -c "print(round(${bps:-0}/1e6,1))") Mbit/s, ${retr} retransmits"
done
if [ "$good" -eq "$IPERF_N" ]; then ok "all $IPERF_N iperf3 transfers completed and carried traffic"
else bad "only $good of $IPERF_N iperf3 transfers carried traffic"; fi

cok=$(grep -c ' ok$'   "$RUN/curl.txt" 2>/dev/null); cok=${cok:-0}
cfa=$(grep -c ' FAIL'  "$RUN/curl.txt" 2>/dev/null); cfa=${cfa:-0}
note "curl: ${cok} succeeded, ${cfa} failed, over ${DURATION}s"
if [ "$cok" -gt 0 ] && [ "$cfa" -eq 0 ]; then
    ok "every curl completed: ${cok} connections opened and closed under load"
else
    bad "${cfa} curl connections failed out of $(( cok + cfa ))"
    grep ' FAIL' "$RUN/curl.txt" | head -5 | sed 's/^/       T+/'
fi

tx=$(grep -E '^\s+tx:' "$RUN/blast.log" | tail -1 | sed 's/^ *//')
note "blast: ${tx:-see $RUN/blast.log}"
if [ -n "$tx" ]; then ok "the generator reported its own transmit summary"
else bad "the generator wrote no transmit summary; it may have died early"; fi

# ---------------------------------------------------------------- drain
sect "drain, with all traffic stopped"
sudo pkill -f iperf3 2>/dev/null; sudo pkill -f wireblast 2>/dev/null
s=1; m=1; sub=1; b=1; drained=0
for i in $(seq 1 24); do
    s=$(natf sessActive); m=$(natf mappings); sub=$(natf subscribers)
    b=$(natblocks)
    # An unreadable router is not a drained one. Empty fields here once meant
    # teraplane had been killed out from under the run, and the line printed was
    # "did not drain" -- a dataplane verdict on an instrument failure.
    if [ -z "$s" ] || [ -z "$m" ] || [ -z "$sub" ]; then
        bad "DRAIN NOT MEASURED: show nat returned nothing at $((i*5))s; the router is gone, so this is not a drain result"
        drained=-1
        break
    fi
    if [ "$s" = 0 ] && [ "$m" = 0 ] && [ "$sub" = 0 ] && [ "${b:-1}" = 0 ]; then
        ok "drained fully after $((i*5))s: sessions, mappings, subscribers and blocks all zero"
        drained=1
        break
    fi
    sleep 5
done
if [ "$drained" = 0 ]; then
    # What is left, and is it explainable? `tcp-established` is 7440s in this
    # config, so a TCP session whose client was force-killed while its
    # connection was wedged CANNOT expire inside a 120s window. Calling that a
    # leak is wrong, and it would train us to ignore the gate. So the residue is
    # broken out by protocol, and then the clear has to finish the job: expiry
    # and clear are different properties and this measures them separately.
    rtcp=$(natf tcp); rudp=$(natf udp); ricmp=$(natf icmp); roth=$(natf other)
    note "residue after 120s: tcp=${rtcp} udp=${rudp} icmp=${ricmp} other=${roth}"
    if [ "${rudp:-1}" = 0 ] && [ "${ricmp:-1}" = 0 ] && [ "${roth:-1}" = 0 ]; then
        ok "short-timeout protocols drained on their own (udp, icmp and other all zero)"
        note "the ${rtcp} remaining are TCP, which this config holds for 7440s once established"
    else
        bad "did not drain in 120s and the residue is not just long-lived TCP: udp=${rudp} icmp=${ricmp} other=${roth}"
    fi
    cout=$(rc clear nat sessions -all 2>&1)
    for i in $(seq 1 12); do
        s=$(natf sessActive); m=$(natf mappings); sub=$(natf subscribers)
        [ "${s:-1}" = 0 ] && [ "${m:-1}" = 0 ] && [ "${sub:-1}" = 0 ] && break
        sleep 5
    done
    if [ "${s:-1}" = 0 ] && [ "${m:-1}" = 0 ] && [ "${sub:-1}" = 0 ]; then
        ok "clear finished the drain: sessions, mappings and subscribers all zero"
    else
        bad "STILL not drained after a clear: sessions=${s} mappings=${m} subscribers=${sub}"
    fi
fi

# The walks during the load can go without a comparison of the counts every time. This one
# has to make it.
vn=$(consistency_at_rest "$RUN/consistency-final.json" rc -json show nat consistency)
if [ "$vn" = 0 ]; then ok "with the traffic stopped the store agrees with itself, counts included"
else bad "with the traffic stopped the consistency check says $vn, want 0 (consistency-final.json)"; fi

rc -json show nat > "$RUN/nat-final.json" 2>&1
sect "teardown"
teardown

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
printf 'artifacts: %s\n' "$RUN"
{ printf '\nfinished %s: %d passed, %d failed\n' "$(date -Is)" "$PASS" "$FAIL"; } >> "$RUN/run.txt"
[ "$FAIL" -eq 0 ]
