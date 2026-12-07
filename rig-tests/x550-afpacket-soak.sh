#!/usr/bin/env bash
# AF_PACKET low-latency receive, a soak on a real NIC: the Ashburn X550 trio,
# the same topology as x550-afpacket-lowlatency.sh, one daemon for hours.
#
#   ash-2 vlan.2131                ash-1 Teraplane (this box), eno2, driver afpacket     ash-3 vlan.2154
#   198.18.131.2 ----VLAN 2131---- 198.18.131.1 | 198.18.154.1 ----VLAN 2154---- 198.18.154.3
#
# The short rig run answers "is it faster and still correct". This one asks
# what a short run cannot: does the ring stay in step with the socket queue
# over hours of mixed traffic (copy_mismatch stays zero), does the daemon's
# memory hold still, and does every transfer still arrive whole at hour eight.
#
# One cycle, about three minutes, repeated until the time is up:
#   quiet     ping and a request/response loop on an otherwise idle path
#   bulk      four TCP streams one way and one the other, a ping underneath
#   overload  a UDP flood with no rate limit while a TCP stream runs (the ring
#             fills, and super-frames still have to come through the queue)
#   small     64-byte UDP and small-MSS TCP
#   fragments 4000-byte pings each way
#   whole     200 MB each way compared by sha256, and 100 small fetches
#   sample    daemon memory, threads, descriptors, drop counters, the ring mode
#
# Rates are recorded, not judged: they move with the mix. What is judged is
# loss on the quiet path, corruption, counters that must not move, the ring
# mode, the daemon staying up, and at the end what the port counted.
#
# Only eno2 is touched, on every box. eno1 is management and is never named
# except to prove it is a different PCI function.
#
# Usage: ASH2=root@host ASH3=root@host BIN=dir OUT=dir [HOURS=8] [EXTRA_ENV=...] \
#          bash rig-tests/x550-afpacket-soak.sh [lowlat|block]
#        lowlat sets nothing (the low-latency ring is the default and the run
#        proves it on the socket); block sets TERAPLANE_AFPACKET_LOW_LATENCY=0.
#        touch $OUT/STOP ends the run after the current cycle.
set -u
ASH2=${ASH2:?}; ASH3=${ASH3:?}; BIN=${BIN:?}; OUT=${OUT:?}; MODE=${1:-lowlat}; HOURS=${HOURS:-8}
SSH="ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o LogLevel=ERROR"
SCP="scp -q -o BatchMode=yes -o LogLevel=ERROR"
IF=eno2; MGMT=eno1
D=/root/tpd/x550soak; SOCK=$D/api.sock; CONF=$D/soak.conf
TP=$BIN/teraplane; TC="$BIN/teractl -socket $SOCK"
G1=198.18.131.1; G2=198.18.154.1; H2=198.18.131.2; H3=198.18.154.3
N1=198.18.131.0/24; N2=198.18.154.0/24
pass=0; fail=0; herr=0; DPID=; CYC=0
mkdir -p "$OUT"; LOG=$OUT/soak.log; CSV=$OUT/cycles.csv; : >"$LOG"
say() { echo -e "$*" | tee -a "$LOG"; }
ok()  { pass=$((pass+1)); }
bad() { say "  FAIL [cycle $CYC $(date -u +%H:%M:%S)] $*"; fail=$((fail+1)); }
# A harness error is the rig failing to ask (an ssh that timed out), not the
# router failing to answer. Counted apart, and the run says how many.
hbad() { say "  HARNESS [cycle $CYC $(date -u +%H:%M:%S)] $*"; herr=$((herr+1)); }
sec() { say "\n== $* =="; }
a2()  { timeout "${T:-180}" $SSH "$ASH2" "$@"; }
a3()  { timeout "${T:-180}" $SSH "$ASH3" "$@"; }

sec "0. safety"
BDF=$(basename "$(readlink -f /sys/class/net/$IF/device)"); MBDF=$(basename "$(readlink -f /sys/class/net/$MGMT/device)")
[ -n "$BDF" ] && [ "$BDF" != "$MBDF" ] || { say "REFUSING: eno2=$BDF eno1=$MBDF"; exit 1; }
[ "$(hostname)" = m4-metal-small-ash-1 ] || { say "REFUSING: run this on ash-1 (got $(hostname))"; exit 1; }
pgrep -x teraplane >/dev/null && { say "REFUSING: a teraplane daemon is already running here"; exit 1; }
for b in teraplane teractl; do [ -x "$BIN/$b" ] || { say "REFUSING: $BIN/$b missing"; exit 1; }; done
ip route show | grep -q '198\.18\.1[35][14]\.' && { say "REFUSING: ash-1 already has routes in the test prefixes"; exit 1; }
snap1() { ip -o link show $IF | awk '{print $3, "mtu", $5}'; ip -4 -br addr show | grep -E '^vlan\.' ; ip route show | grep -E 'vlan\.|blackhole'; }
snapr() { echo "ip -4 -br addr show | grep -E '^vlan\\.'; ip route show | grep -E '198\\.18\\.1[35][14]\\.'; true"; }
SNAP1=$(snap1); SNAP2=$(a2 "$(snapr)"); SNAP3=$(a3 "$(snapr)")
ethtool -k $IF > "$OUT/eno2-offloads-before.txt"
say "    ash-1 before: $(echo "$SNAP1" | tr '\n' ';')"
say "    ash-2 before: $(echo "$SNAP2" | tr '\n' ';')"
say "    ash-3 before: $(echo "$SNAP3" | tr '\n' ';')"
say "    kernel $(uname -r), eno2 $BDF ($(ethtool -i $IF | awk '/^driver/{print $2}')), management eno1 $MBDF"
say "    binary: $(stat -c '%y' $TP | cut -c1-19) sha256 $(sha256sum $TP | cut -c1-12) $(go version -m $TP 2>/dev/null | awk '/vcs.revision/{print $2, substr($3,1,8)}')"

stop_daemon() {
    [ -n "$DPID" ] || return 0
    if [ "$(cat /proc/$DPID/comm 2>/dev/null)" = teraplane ]; then
        kill "$DPID" 2>/dev/null
        for _ in $(seq 50); do [ -d /proc/$DPID ] || break; sleep 0.2; done
        [ -d /proc/$DPID ] && kill -9 "$DPID" 2>/dev/null
    fi
    DPID=
}
rkill() { echo "for f in $D/*.pid; do [ -f \$f ] && kill \$(cat \$f) 2>/dev/null; done; true"; }
cleanup() {
    sec "cleanup"
    stop_daemon
    cp $D/daemon.log "$OUT/daemon.log" 2>/dev/null
    ip route del blackhole $N1 2>/dev/null; ip route del blackhole $N2 2>/dev/null
    T=60 a2 "$(rkill); ip route del $N2 2>/dev/null; ip addr del $H2/24 dev vlan.2131 2>/dev/null; rm -rf $D; true"
    T=60 a3 "$(rkill); ip route del $N1 2>/dev/null; ip addr del $H3/24 dev vlan.2154 2>/dev/null; rm -rf $D; true"
    [ "$(snap1)" = "$SNAP1" ] && say "  ash-1 is as it was" || { say "  CHANGED ash-1: $(snap1 | tr '\n' ';')"; fail=$((fail+1)); }
    [ "$(a2 "$(snapr)")" = "$SNAP2" ] && say "  ash-2 is as it was" || { say "  CHANGED ash-2: $(a2 "$(snapr)" | tr '\n' ';')"; fail=$((fail+1)); }
    [ "$(a3 "$(snapr)")" = "$SNAP3" ] && say "  ash-3 is as it was" || { say "  CHANGED ash-3: $(a3 "$(snapr)" | tr '\n' ';')"; fail=$((fail+1)); }
    ethtool -k $IF | diff -q - "$OUT/eno2-offloads-before.txt" >/dev/null && say "  eno2 offloads are as they were" || { say "  CHANGED eno2 offloads: $(ethtool -k $IF | diff - "$OUT/eno2-offloads-before.txt" | tr '\n' ';')"; fail=$((fail+1)); }
    for h in a2 a3; do say "    $h: $($h "wg show wg0 latest-handshakes 2>/dev/null | awk '{print \"wg0 handshake age\", systime()-\$2, \"s\"}'" | tr '\n' ' ')"; done
    say "\nRESULT: $CYC cycles, $pass checks passed, $fail failed, $herr harness errors"
    say "SOAK-DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

sec "1. stage the hosts"
mkdir -p $D; rm -f $SOCK
ip route add blackhole $N1; ip route add blackhole $N2
ip route get $H3 2>&1 | grep -q blackhole || ip route get $H3 2>&1 | grep -q 'Invalid argument' \
    || { say "ash-1 would still route $H3: $(ip route get $H3 2>&1)"; exit 1; }
cat > $D/rr.py <<'PY'
import socket, sys, time
if sys.argv[1] == "server":
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[2], int(sys.argv[3]))); s.listen(8)
    while True:
        c, _ = s.accept(); c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                b = c.recv(64)
                if not b: break
                c.sendall(b)
        except OSError:
            pass
        c.close()
else:
    c = socket.socket(); c.bind((sys.argv[2], 0)); c.connect((sys.argv[3], int(sys.argv[4])))
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    end = time.time() + float(sys.argv[5]); lat = []; m = b"x" * 64
    while time.time() < end:
        t = time.perf_counter(); c.sendall(m); n = 0
        while n < 64: n += len(c.recv(64 - n))
        lat.append(time.perf_counter() - t)
    lat.sort(); d = float(sys.argv[5])
    print("%.0f %.3f %.3f" % (len(lat) / d, lat[len(lat) // 2] * 1e3, lat[int(len(lat) * .99)] * 1e3))
PY
# ipj: iperf3's JSON on stdin, "<received Gbit/s> <retransmits or lost %>" out.
cat > $D/ipj.py <<'PY'
import json, sys
try:
    e = json.load(sys.stdin)['end']; s = e.get('sum', {})
    if 'lost_percent' in s:
        r = e.get('sum_received', s)
        print('%.2f %.1f' % (r['bits_per_second'] / 1e9, r.get('lost_percent', s['lost_percent'])))
    else:
        print('%.2f %d' % (e['sum_received']['bits_per_second'] / 1e9, e['sum_sent'].get('retransmits', -1)))
except Exception:
    print('ERR ERR')
PY
# badsum: N UDP datagrams and N TCP segments whose checksum is wrong on purpose.
cat > $D/badsum.py <<'PY'
import socket, struct, sys
src, dst, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
def csum(b):
    if len(b) % 2: b += b"\0"
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16: t = (t & 0xffff) + (t >> 16)
    return ~t & 0xffff
def wrong(proto, seg):
    good = csum(socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, proto, len(seg)) + seg)
    return (good ^ 0x00ff) or 0x0f0f
pay = b"teraplane-soak-bad-checksum"
u = struct.pack("!HHHH", 40000, 9, 8 + len(pay), 0) + pay
u = u[:6] + struct.pack("!H", wrong(17, u)) + u[8:]
t = struct.pack("!HHIIBBHHH", 40000, 9, 1, 0, 5 << 4, 0x02, 1024, 0, 0)
t = t[:16] + struct.pack("!H", wrong(6, t)) + t[18:]
for proto, seg in ((socket.IPPROTO_UDP, u), (socket.IPPROTO_TCP, t)):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto); s.bind((src, 0))
    for _ in range(n): s.sendto(seg, (dst, 0))
PY
T=60 a2 "mkdir -p $D/www"; T=60 a3 "mkdir -p $D/www"
$SCP $D/rr.py $D/ipj.py $D/badsum.py "$ASH2:$D/"; $SCP $D/rr.py $D/ipj.py $D/badsum.py "$ASH3:$D/"
stage() { # stage <host ip> <vlan dev> <far prefix> <gateway>
    echo "ip link show $2 >/dev/null || exit 1
    ip addr add $1/24 dev $2; ip route replace $3 via $4 dev $2
    head -c 200M /dev/urandom > $D/www/blob; sha256sum $D/www/blob | cut -c1-16 > $D/blob.sha
    head -c 3000 /dev/urandom > $D/www/small; sha256sum $D/www/small | cut -c1-16 > $D/small.sha
    cd $D/www; setsid python3 -m http.server 8391 --bind $1 >/dev/null 2>&1 < /dev/null & echo \$! > $D/http.pid
    setsid python3 $D/rr.py server $1 8392 >/dev/null 2>&1 < /dev/null & echo \$! > $D/rr.pid
    for p in 5391 5392 5393; do setsid iperf3 -s -B $1 -p \$p >/dev/null 2>&1 < /dev/null & echo \$! > $D/iperf\$p.pid; done
    sleep 1; true"
}
a2 "$(stage $H2 vlan.2131 $N2 $G1)"; a3 "$(stage $H3 vlan.2154 $N1 $G2)"
a2 "ip -4 -br addr show vlan.2131" | grep -q "$H2/24" || { say "ash-2 setup failed"; exit 1; }
a3 "ip -4 -br addr show vlan.2154" | grep -q "$H3/24" || { say "ash-3 setup failed"; exit 1; }
SHA2=$(a2 "cat $D/blob.sha"); SHA3=$(a3 "cat $D/blob.sha"); SM3=$(a3 "cat $D/small.sha")
[ ${#SHA2} = 16 ] && [ ${#SHA3} = 16 ] && [ ${#SM3} = 16 ] || { say "staging the transfer files failed"; exit 1; }

cat > $CONF <<CONF
system { hostname x550-soak; }
interfaces {
    $IF {
        driver afpacket;
        vlan 2131 { address $G1/24; }
        vlan 2154 { address $G2/24; }
    }
}
CONF

sec "2. start Teraplane ($MODE ring)"
case "$MODE" in lowlat) E="TERAPLANE_NOOP=1 ${EXTRA_ENV:-}" ;; block) E="TERAPLANE_AFPACKET_LOW_LATENCY=0 ${EXTRA_ENV:-}" ;; *) say "unknown arm '$MODE': lowlat or block"; exit 2 ;; esac
rm -rf $D/state; mkdir -p $D/state
env $E setsid $TP -config $CONF -socket $SOCK -state-dir $D/state > $D/daemon.log 2>&1 < /dev/null &
DPID=$!
for _ in $(seq 30); do $TC status >/dev/null 2>&1 && break; sleep 0.5; done
[ "$(cat /proc/$DPID/comm 2>/dev/null)" = teraplane ] && $TC status >/dev/null 2>&1 || { say "daemon did not come up"; tail -8 $D/daemon.log | tee -a "$LOG"; exit 1; }
ringmode() { ss -0 -H -e -i -p 2>/dev/null | awk -v pid="pid=$DPID," '/^p_raw/{keep=($0 ~ ":'$IF' " && index($0, pid))} keep && /ver:/{print $1, $2}' | sort -u | tr '\n' ';'; }
WANT='ver:1 cpy_thresh:1'; [ "$MODE" = lowlat ] || WANT='ver:2'
say "    $($TC status | head -1)"
say "    sockets on $IF: $(ringmode)"
ringmode | grep -q "$WANT" || { say "the receive socket is not on the $MODE ring"; exit 1; }
a2 "for i in 1 2 3 4 5 6 7 8; do ping -c1 -W1 -I $H2 $H3 >/dev/null 2>&1 && break; sleep 1; done; ping -c3 -i0.2 -W1 -I $H2 $H3 >/dev/null" \
    || { say "ash-2 cannot reach ash-3 through Teraplane"; exit 1; }

# A corrupt packet delivered shows in a checksum-error counter before it shows
# in a file's sha256 (TCP resends the segment and the file arrives whole). The
# counter judged is the test NIC's own: every frame arriving on eno2 whose TCP
# or UDP checksum the card found wrong. The hosts' protocol counters are
# printed but not judged: they cover every interface, and on this trio the
# management path adds to them whenever a script is talking to the box.
nicsum() { # "<ash-1> <ash-2> <ash-3>" rx_csum_offload_errors on eno2
    local q="ethtool -S $IF | awk '/rx_csum_offload_errors/{print \$2}'"
    echo "$(ethtool -S $IF | awk '/rx_csum_offload_errors/{print $2}') $(a2 "$q") $(a3 "$q")"
}
csum() { echo "$(a2 "nstat -az TcpInCsumErrors UdpInCsumErrors IpInHdrErrors | awk 'NR>1{printf \"%s=%d \", \$1, \$2}'") | $(a3 "nstat -az TcpInCsumErrors UdpInCsumErrors IpInHdrErrors | awk 'NR>1{printf \"%s=%d \", \$1, \$2}'")"; }
retr() { echo "$(( $(a2 "nstat -az TcpRetransSegs | awk 'NR>1{print \$2}'") + $(a3 "nstat -az TcpRetransSegs | awk 'NR>1{print \$2}'") ))"; }
ipf2() { a2 "iperf3 -c $H3 -B $H2 -J $* | python3 $D/ipj.py"; }
rttl() { awk -F'[/ ]' '/packet loss/{for(i=1;i<=NF;i++) if($i ~ /%$/) l=$i} /^rtt/{a=$8; m=$10} END{print (a==""?"ERR":a), (m==""?"ERR":m), (l==""?"ERR":l)}'; }
# The counter is worth nothing until it has been seen to count: ten frames
# with a wrong checksum each way, through the router, and each card must
# report exactly the ten sent to it (and the router's card all twenty).
read -r n1a n2a n3a <<<"$(nicsum)"
a3 "python3 $D/badsum.py $H3 $H2 5"; a2 "python3 $D/badsum.py $H2 $H3 5"; sleep 1
read -r n1b n2b n3b <<<"$(nicsum)"
say "    bad-checksum control: ash-1 counted $((n1b-n1a)) of 20, ash-2 $((n2b-n2a)) of 10, ash-3 $((n3b-n3a)) of 10"
[ "$((n1b-n1a))" = 20 ] && [ "$((n2b-n2a))" = 10 ] && [ "$((n3b-n3a))" = 10 ] \
    || { say "the checksum-error counter did not count the frames sent to prove it; the soak would be blind to corruption"; exit 1; }
NS0="$n1b $n2b $n3b"; CS0=$(csum); RT0=$(retr)
say "    eno2 checksum errors at the start (ash-1 ash-2 ash-3): $NS0"
say "    host-wide counters, all interfaces, not judged: $CS0;  TCP retransmits on the two hosts: $RT0"
echo "cycle,utc,quiet_rtt_ms,quiet_max_ms,quiet_loss,rr_per_s,rr_p50_ms,rr_p99_ms,bulk4_gbps,bulk4_retr,bulkrev_gbps,bulk_ping_ms,bulk_ping_loss,flood_udp_gbps,flood_tcp_gbps,udp64_gbps,udp64_lost_pct,tcpmss_gbps,frag_loss,blob_ok,small_ok,rss_kb,threads,fds,bad_frames,retr_total" > "$CSV"

END=$(( $(date +%s) + $(awk -v h="$HOURS" 'BEGIN{printf "%d", h*3600}') ))
sec "3. soak for $HOURS h (until $(date -u -d @$END +%H:%M:%S) UTC)"
while [ "$(date +%s)" -lt "$END" ] && [ ! -e "$OUT/STOP" ]; do
    CYC=$((CYC+1)); c0=$(date +%s)
    [ "$(cat /proc/$DPID/comm 2>/dev/null)" = teraplane ] || { bad "the daemon is gone"; tail -30 $D/daemon.log >> "$LOG"; break; }

    # quiet
    read -r q_rtt q_max q_loss <<<"$(a2 "ping -c200 -i0.01 -q -I $H2 $H3" | rttl)"
    case "$q_loss" in 0%) ok;; ERR) hbad "quiet ping did not run";; *) bad "quiet path lost pings: $q_loss";; esac
    read -r rr_n rr_50 rr_99 <<<"$(a2 "python3 $D/rr.py client $H2 $H3 8392 5" 2>/dev/null)"
    [ -n "${rr_n:-}" ] && ok || { hbad "request/response did not run"; rr_n=ERR; rr_50=ERR; rr_99=ERR; }

    # bulk: four streams one way, one the other, a ping underneath
    # (wait names its jobs: a bare wait would also wait for the daemon.)
    a3 "iperf3 -c $H2 -B $H3 -p 5392 -t 20 -J | python3 $D/ipj.py" > $D/rev.txt 2>/dev/null & j1=$!
    a2 "sleep 3; ping -c200 -i0.02 -q -I $H2 $H3" > $D/bp.txt 2>/dev/null & j2=$!
    read -r b4 b4r <<<"$(ipf2 -p 5391 -t 20 -P 4)"
    wait $j1 $j2
    read -r brev _ < $D/rev.txt; read -r bp_rtt _ bp_loss <<<"$(rttl < $D/bp.txt)"
    awk -v a="${b4:-0}" -v b="${brev:-0}" 'BEGIN{exit !(a+0 > 0.5 && b+0 > 0.5)}' && ok || bad "bulk TCP stalled: 4 streams ${b4:-none} Gbit/s, reverse ${brev:-none} Gbit/s"

    # overload: an unlimited UDP flood with a TCP stream beside it
    a2 "iperf3 -c $H3 -B $H2 -p 5393 -t 10 -J | python3 $D/ipj.py" > $D/ft.txt 2>/dev/null & j1=$!
    read -r fu _ <<<"$(ipf2 -p 5391 -u -b 0 -l 1400 -t 10)"
    wait $j1; read -r ft _ < $D/ft.txt
    sleep 2

    # small packets
    read -r u64 u64l <<<"$(ipf2 -p 5391 -u -b 300M -l 64 -t 8)"
    read -r tm _ <<<"$(ipf2 -p 5391 -M 536 -t 8)"
    awk -v a="${tm:-0}" 'BEGIN{exit !(a+0 > 0.05)}' && ok || bad "small-MSS TCP stalled: ${tm:-none} Gbit/s"

    # fragments, each way
    f2=$(a2 "ping -c20 -i0.05 -s 4000 -q -I $H2 $H3" | rttl | awk '{print $3}'); f3=$(a3 "ping -c20 -i0.05 -s 4000 -q -I $H3 $H2" | rttl | awk '{print $3}')
    [ "$f2" = 0% ] && [ "$f3" = 0% ] && ok || bad "fragmented pings lost: ash-2 to ash-3 $f2, ash-3 to ash-2 $f3"

    # whole: 200 MB each way, and 100 small fetches
    g3=$(a2 "curl -s --max-time 120 --interface $H2 http://$H3:8391/blob | sha256sum | cut -c1-16"); g2=$(a3 "curl -s --max-time 120 --interface $H3 http://$H2:8391/blob | sha256sum | cut -c1-16")
    blob=1; [ "$g3" = "$SHA3" ] && [ "$g2" = "$SHA2" ] && ok || { blob=0; bad "200 MB transfer differs: ash-3 to ash-2 got ${g3:-nothing} want $SHA3; ash-2 to ash-3 got ${g2:-nothing} want $SHA2"; }
    sm=$(a2 "n=0; for i in \$(seq 100); do [ \"\$(curl -s --max-time 5 --interface $H2 http://$H3:8391/small | sha256sum | cut -c1-16)\" = $SM3 ] && n=\$((n+1)); done; echo \$n")
    [ "${sm:-0}" = 100 ] && ok || bad "small fetches: ${sm:-0} of 100 arrived whole"

    # sample
    rss=$(awk '/^VmRSS/{print $2}' /proc/$DPID/status 2>/dev/null); thr=$(awk '/^Threads/{print $2}' /proc/$DPID/status 2>/dev/null); fds=$(ls /proc/$DPID/fd 2>/dev/null | wc -l)
    ctr=$($TC show counters 2>&1) || bad "show counters failed: $(echo "$ctr" | head -1)"
    bf=$(echo "$ctr" | grep -E 'gso-bad-frame|gso drop bad-frame' | grep -oE '[0-9]+' | tail -1); bf=${bf:-0}
    [ "$bf" = 0 ] && ok || bad "$bf super-frames dropped as gso-bad-frame"
    pn=$(echo "$ctr" | awk '/panic/{print $NF}' | head -1); [ "${pn:-0}" = 0 ] && ok || bad "panics counter is ${pn}"
    ringmode | grep -q "$WANT" && ok || bad "the receive socket left the $MODE ring: $(ringmode)"
    ns=$(nicsum); read -r m1 m2 m3 <<<"$ns"; read -r o1 o2 o3 <<<"$NS0"
    if [ -z "${m3:-}" ]; then hbad "could not read the checksum-error counters"
    elif [ "$m2" != "$o2" ] || [ "$m3" != "$o3" ]; then bad "frames with a wrong checksum reached a host (eno2 on ash-1 ash-2 ash-3): $NS0 -> $ns"; NS0=$ns
    elif [ "$m1" != "$o1" ]; then hbad "frames reached the router already wrong, so a host or the switch sent them: $NS0 -> $ns"; NS0=$ns
    else ok; fi
    grep -q 'did not match their ring slot' $D/daemon.log && bad "copy_mismatch reported in the daemon log"
    rt=$(retr)
    echo "$CYC,$(date -u +%H:%M:%S),$q_rtt,$q_max,$q_loss,$rr_n,$rr_50,$rr_99,${b4:-ERR},${b4r:-ERR},${brev:-ERR},$bp_rtt,$bp_loss,${fu:-ERR},${ft:-ERR},${u64:-ERR},${u64l:-ERR},${tm:-ERR},$f2/$f3,$blob,${sm:-0},$rss,$thr,$fds,$bf,$rt" >> "$CSV"
    [ $((CYC % 10)) = 1 ] && say "  cycle $CYC $(date -u +%H:%M:%S): quiet ${q_rtt} ms, rr ${rr_n}/s, bulk ${b4}+${brev} Gbit/s, flood ${fu} Gbit/s, rss ${rss} kB, ${fail} failed so far ($(( $(date +%s) - c0 )) s a cycle)"
done

sec "4. what the port counted"
$TC show interfaces 2>&1 | head -8 | tee -a "$LOG"
$TC show counters 2>&1 | grep -iE 'gso|drop|panic' | head -20 | tee -a "$LOG"
stop_daemon
grep -ciE '^panic:|goroutine [0-9]+ \[running\]' $D/daemon.log | grep -q '^0$' && { say "  PASS no panic in the daemon log"; ok; } || bad "panic in the daemon log"
grep -E 'pktio (receive mix|loss)|copy_mismatch' $D/daemon.log | sed -E 's/^.*msg=/    log: /' | cut -c1-400 | tee -a "$LOG"
if grep -q 'did not match their ring slot' $D/daemon.log; then bad "the ring and the socket queue disagreed (copy_mismatch)"; else say "  PASS no ring/socket mismatch over $CYC cycles"; ok; fi
if [ "$MODE" = lowlat ]; then
    sc=$(grep 'pktio receive mix' $D/daemon.log | grep -oE 'socket_copies=[0-9]+' | cut -d= -f2 | sort -n | tail -1)
    [ "${sc:-0}" -gt 0 ] && { say "  PASS $sc packets came through the socket queue"; ok; } || bad "no packet took the socket-queue path (socket_copies=${sc:-absent})"
fi
say "    eno2 checksum errors at the end (ash-1 ash-2 ash-3): $(nicsum)"
say "    host-wide counters, all interfaces, not judged: $(csum);  TCP retransmits over the run: $(( $(retr) - RT0 ))"
python3 - "$CSV" <<'PY' | tee -a "$LOG"
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
def col(k):
    out = []
    for r in rows:
        try: out.append(float(r[k]))
        except ValueError: pass
    return out
def line(label, k, unit):
    v = col(k)
    if not v: return
    n = max(1, len(v) // 10)
    print("    %-34s first tenth %8.3f   last tenth %8.3f   min %8.3f   max %8.3f %s" % (label, sum(v[:n]) / n, sum(v[-n:]) / n, min(v), max(v), unit))
print("    %d cycles" % len(rows))
line("quiet ping avg", "quiet_rtt_ms", "ms"); line("quiet ping max", "quiet_max_ms", "ms")
line("request/response", "rr_per_s", "/s"); line("request/response p99", "rr_p99_ms", "ms")
line("bulk TCP, 4 streams", "bulk4_gbps", "Gbit/s"); line("bulk TCP, reverse", "bulkrev_gbps", "Gbit/s")
line("ping under bulk", "bulk_ping_ms", "ms")
line("UDP flood received", "flood_udp_gbps", "Gbit/s"); line("TCP beside the flood", "flood_tcp_gbps", "Gbit/s")
line("64-byte UDP received", "udp64_gbps", "Gbit/s"); line("64-byte UDP lost", "udp64_lost_pct", "%")
line("small-MSS TCP", "tcpmss_gbps", "Gbit/s")
line("daemon RSS", "rss_kb", "kB"); line("threads", "threads", ""); line("descriptors", "fds", "")
PY
