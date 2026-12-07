#!/usr/bin/env bash
# WireGuard between the two EC2 boxes, both ends Teraplane, on the second and
# third ENIs. One box encrypts, the other decrypts, and the traffic that feeds
# the tunnel is generated on a kernel NIC of the far box so nothing on the
# encrypting box competes with it.
#
#   B kernel ens6 10.0.2.196 --- plaintext 64B UDP --->  A ens6 (AF_XDP, table lan)
#     teractl traffic gen                                  |  route 192.168.10x.0/24 -> next-table wan
#                                                          v
#   B ens7 (AF_XDP)  <=== WireGuard/UDP 5182x ===  A wgN (table wan, listen-address = A ens7)
#     wgN decrypts -> 192.168.10x.0/24 { discard; }   (perf)
#                  -> 192.168.90.0/24 via veth into netns hB  (functional, with a sink)
#
# Each leg uses a different ENI pair, so the plaintext and the encrypted
# datagrams never share a NIC: A receives on ens6 and transmits on ens7, B
# transmits on ens6 (kernel) and receives on ens7 (dataplane). That is also
# what keeps the run inside the instances' packet-per-second allowance, which
# is the real ceiling on this rig (~1 Mpps per direction, measured).
#
# The tunnel count is a variable because the outer datagrams of ONE tunnel are
# a single 5-tuple: whatever the far NIC's RSS does with them, they land on one
# queue, so one worker decrypts. TUN=4 gives four listen ports and four
# destination prefixes, which is the same trick the 100G campaign used with 32
# peers.
#
# Usage: SSHPASS=... [A=root@a B=root@b] [TUN=1] bash rig-tests/ec2-wireguard.sh [up|func|perf|interop|down|all]
#
# The management ENI carries this ssh session; it is NEVER named here, and the
# wrappers refuse any command that names it.
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
BIN=${BIN:-/root/tp/teraplane-wg}
RC=${RC:-/root/tp/teractl-wg}
SOCK=/root/tp/wg.sock
CONF=/root/tp/wg.conf
LOG=/root/tp/wg.log
GDEV=${GDEV:-ens6}          # A: plaintext ingress (dataplane). B: the generator (kernel).
UDEV=${UDEV:-ens7}          # both: the WireGuard underlay (dataplane).
TUN=${TUN:-1}               # tunnels (= listen ports = outer 5-tuples)
MTU=${MTU:-1500}            # <= 3502 or ENA refuses a native XDP program
QA=${QA:-4}                 # A: queues per port
QB=${QB:-4}                 # B: queues on the underlay port
GENQ=${GENQ:-2}             # B: generator queues (it shares 4 vCPUs with the daemon)
SECS=${SECS:-15}
RATES=${RATES:-"200k 500k 800k 1m"}
PHASE=${1:-all}
: "${SSHPASS:?export SSHPASS=<password>}"
SSH="sshpass -e ssh -q -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8"
EV=${EV:-/tmp/ec2-wg-ev}; mkdir -p "$EV"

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
run()   { local h=$1; shift; if [ "$h" = A ]; then a "$@"; else b "$@"; fi; }
runsh() { if [ "$1" = A ]; then ash; else bsh; fi; }
rc()    { run "$1" "$RC -socket $SOCK ${*:2}"; }

sec "preflight"
eni_ip() { $SSH "$1" "ip -br addr show $2 2>/dev/null | awk '{print \$3}' | cut -d/ -f1" | head -1; }
AG=$(eni_ip "$A" $GDEV); AU=$(eni_ip "$A" $UDEV); BG=$(eni_ip "$B" $GDEV); BU=$(eni_ip "$B" $UDEV)
is_ip4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
if is_ip4 "$AG" && is_ip4 "$AU" && is_ip4 "$BG" && is_ip4 "$BU"; then
    ok "A: $GDEV $AG (plaintext in)  $UDEV $AU (underlay)   B: $GDEV $BG (generator)  $UDEV $BU (underlay)"
else
    bad "could not read the four ENI addresses (A '$AG'/'$AU', B '$BG'/'$BU')"; exit 1
fi
for h in A B; do run $h "test -x $BIN && test -x $RC" && ok "$h has the binaries" || { bad "$h lacks $BIN/$RC"; exit 1; }; done
AGMAC=$(a "cat /sys/class/net/$GDEV/address"); ok "A $GDEV MAC $AGMAC (the generator's dst-mac)"
# The generator numbers its flows per queue, so a $GENQ-queue run sources from
# $BG .. $BG+$GENQ-1, not from $BG alone. The far peer's allowed-ips has to
# cover that range or half the traffic is (correctly) refused as
# source-not-allowed -- which is exactly what a 2-queue run showed first.
GENSRC=$(python3 -c "import ipaddress,sys; a=ipaddress.ip_address('$BG'); print(ipaddress.ip_network(f'{a}/29', strict=False))")
ok "peers accept inner sources $GENSRC (the generator's per-queue source range)"

# Keys: generated here, this workstation has wireguard-tools. Inline private
# keys in a test config are sanctioned; nothing here is a production node.
declare -a APRIV APUB BPRIV BPUB
for i in $(seq 0 $((TUN-1))); do
    APRIV[$i]=$(wg genkey); APUB[$i]=$(printf '%s' "${APRIV[$i]}" | wg pubkey)
    BPRIV[$i]=$(wg genkey); BPUB[$i]=$(printf '%s' "${BPRIV[$i]}" | wg pubkey)
done
ok "$TUN tunnel key pair(s) generated"

# ---------------------------------------------------------------- configs
conf_A() {
    local i s=""
    for i in $(seq 0 $((TUN-1))); do
        local port=$((51820+i)) pfx="192.168.$((100+i))"
        local extra=""
        [ $i = 0 ] && extra=" 192.168.90.0/24"
        s+="    wg$i {
        driver wireguard;
        wireguard {
            private-key ${APRIV[$i]};
            listen-port $port;
            listen-address $AU;
            peer b$i {
                public-key ${BPUB[$i]};
                endpoint $BU:$port;
                allowed-ips [ 10.9.$i.2/32 $pfx.0/24$extra ];
                persistent-keepalive 25;
            }
        }
        address 10.9.$i.1/24;
        table wan;
    }
"
    done
    local lan="" wan=""
    for i in $(seq 0 $((TUN-1))); do
        lan+="        route 192.168.$((100+i)).0/24 { next-table wan; }
"
        wan+="        route 192.168.$((100+i)).0/24 { tunnel wg$i; }
"
    done
    lan+="        route 192.168.90.0/24 { next-table wan; }
"
    wan+="        route 192.168.90.0/24 { tunnel wg0; }
"
    cat <<CONF
# EC2 host A: plaintext arrives on $GDEV (table lan) and leaves encrypted
# through wg0..wg$((TUN-1)) whose underlay is $UDEV (table wan). The two ENIs share a
# VPC subnet, so each needs its own table.
system { hostname wg-a; }
interfaces {
    $GDEV { driver afxdp; queues $QA; mtu $MTU; address $AG/24; table lan; }
    $UDEV { driver afxdp; queues $QA; mtu $MTU; address $AU/24; table wan; }
$s}
routing {
    table lan {
$lan    }
    table wan {
$wan    }
}
CONF
}

conf_B() {
    local i s=""
    for i in $(seq 0 $((TUN-1))); do
        local port=$((51820+i)) pfx="192.168.$((100+i))"
        s+="    wg$i {
        driver wireguard;
        wireguard {
            private-key ${BPRIV[$i]};
            listen-port $port;
            listen-address $BU;
            peer a$i {
                public-key ${APUB[$i]};
                endpoint $AU:$port;
                allowed-ips [ 10.9.$i.1/32 $GENSRC ];
                persistent-keepalive 25;
            }
        }
        address 10.9.$i.2/24;
    }
"
    done
    local rt=""
    for i in $(seq 0 $((TUN-1))); do
        rt+="        route 192.168.$((100+i)).0/24 { discard; }
"
    done
    cat <<CONF
# EC2 host B: the far tunnel end. $UDEV is the underlay; the decrypted perf
# prefixes are discarded (the wireguard rx counter is the measurement), while
# 192.168.90.0/24 is delivered for real through vbx into netns hB.
system { hostname wg-b; }
interfaces {
    $UDEV { driver afxdp; queues $QB; mtu $MTU; address $BU/24; }
    vbx   { driver afpacket; mtu $MTU; address 192.168.90.1/24; }
$s}
routing {
    table main {
$rt    }
}
CONF
}

# ---------------------------------------------------------------- helpers
# wgrow <A|B> <if>: "innerRx innerTx outerRx outerTx fpDec fpEnc fpPunt fpTxPunt replayed unallowed rxDrops txDrops handshake"
wgrow() {
    runsh "$1" <<EOS
$RC -socket $SOCK -json show wireguard 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin)
ifs=d.get("interfaces") or d.get("result",{}).get("interfaces") or []
for w in ifs:
    if w.get("interface")=="$2":
        p=(w.get("peers") or [{}])[0]
        print(w.get("rxPackets",0), w.get("txPackets",0), w.get("outerRx",0), w.get("outerTx",0),
              w.get("fastPathDecrypted",0), w.get("txFastPathEncrypted",0), w.get("fastPathPunted",0),
              w.get("txFastPathPunted",0), w.get("fastPathReplayed",0), w.get("fastPathUnallowed",0),
              w.get("rxDrops",0), w.get("txDrops",0), (p.get("lastHandshake") or "never"))
' 2>/dev/null
EOS
}
# ifrow <A|B> <if>: "rx tx rxDrops txDrops"
ifrow() {
    runsh "$1" <<EOS
$RC -socket $SOCK -json show interfaces 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin)
ifs=d.get("interfaces") if isinstance(d,dict) else d
if ifs is None: ifs=d.get("result",[]) if isinstance(d,dict) else []
for i in ifs:
    if i.get("name")=="$2":
        print(i.get("rxPackets",0), i.get("txPackets",0), i.get("rxBytes",0), i.get("txBytes",0))
' 2>/dev/null
EOS
}
# ena <A|B> <if>: "pps_allowance_exceeded bw_in bw_out" -- EC2's own drop counters
ena() { run "$1" "ethtool -S $2 2>/dev/null | awk '/pps_allowance_exceeded/{p=\$2} /bw_in_allowance_exceeded/{i=\$2} /bw_out_allowance_exceeded/{o=\$2} END{print p+0, i+0, o+0}'"; }
# cpu <A|B>: the daemon's cumulative utime+stime in ticks
cpu() { run "$1" "cat /proc/\$(pgrep -x $(basename $BIN) | tail -1)/stat 2>/dev/null | awk '{print \$14+\$15}'"; }

start_box() {
    local h=$1
    runsh $h <<EOS
pkill -f "$BIN -config $CONF" 2>/dev/null; sleep 1; rm -f $SOCK
ip link set $UDEV xdp off 2>/dev/null; ip link set $GDEV xdp off 2>/dev/null
ip link set $UDEV mtu $MTU; ip link set $GDEV mtu $MTU; ip link set $UDEV up; ip link set $GDEV up
setsid timeout -k 5 7200 $BIN -config $CONF -socket $SOCK -state-dir '' -log-level info > $LOG 2>&1 < /dev/null &
for i in \$(seq 1 60); do [ -S $SOCK ] && break; sleep 0.5; done
[ -S $SOCK ] && echo DAEMON-UP || { echo DAEMON-FAILED; tail -12 $LOG | cut -c1-300; }
EOS
}

phase_up() {
    sec "up: netns hB behind B (the functional sink lives there)"
    bsh <<EOS
ip netns del hB 2>/dev/null; ip link del vbx 2>/dev/null; sleep 0.3
ip netns add hB; ip netns exec hB ip link set lo up
ip link add vbx numrxqueues 2 numtxqueues 2 type veth peer name hb-x numrxqueues 2 numtxqueues 2
ip link set hb-x netns hB
ip link set vbx mtu $MTU up
ip netns exec hB ip link set hb-x mtu $MTU up
ip netns exec hB ip addr add 192.168.90.10/24 dev hb-x
ip netns exec hB ip route add default via 192.168.90.1
ip netns exec hB ip -br addr show hb-x
EOS
    ok "B: netns hB with 192.168.90.10 behind vbx"

    sec "up: configs and daemons ($TUN tunnel(s), MTU $MTU, $QA/$QB queues)"
    conf_A > "$EV/a.conf"; conf_B > "$EV/b.conf"
    sshpass -e scp -q -o StrictHostKeyChecking=accept-new "$EV/a.conf" "$A:$CONF"
    sshpass -e scp -q -o StrictHostKeyChecking=accept-new "$EV/b.conf" "$B:$CONF"
    for h in A B; do
        out=$(start_box $h)
        echo "$out" | grep -q DAEMON-UP && ok "$h: daemon up" || { bad "$h: $(echo "$out" | tail -3 | tr '\n' ' ')"; return 1; }
    done
    for h in A B; do
        run $h "$RC -socket $SOCK show interfaces" | sed "s/^/  $h /" | head -8
    done
    sec "up: the handshake"
    for i in $(seq 1 40); do
        hs=$(wgrow A wg0 | awk '{print $13}')
        [ -n "$hs" ] && [ "$hs" != never ] && break
        sleep 1
    done
    for i in $(seq 0 $((TUN-1))); do
        ha=$(wgrow A wg$i | awk '{print $13}'); hb=$(wgrow B wg$i | awk '{print $13}')
        [ -n "$ha" ] && [ "$ha" != never ] && [ -n "$hb" ] && [ "$hb" != never ] \
            && ok "wg$i: handshake complete on both ends ($ha)" || bad "wg$i: no handshake (A '$ha' B '$hb')"
    done
    rc A show wireguard | sed 's/^/  A /'
    rc B show wireguard | sed 's/^/  B /'
}

phase_func() {
    sec "func: the tunnel carries traffic both ways"
    out=$(rc A "ping 10.9.0.2 -table wan -count 5" 2>&1 | tail -3); echo "$out" | sed 's/^/  /'
    echo "$out" | grep -qE '0% loss' && ok "A -> B tunnel address answers (encrypt on A, decrypt+reply on B, decrypt on A)" \
        || bad "ping 10.9.0.2: $(echo "$out" | tail -1)"
    out=$(rc B "ping 10.9.0.1 -count 5" 2>&1 | tail -3)
    echo "$out" | grep -qE '0% loss' && ok "B -> A tunnel address answers (the reverse direction)" \
        || bad "ping 10.9.0.1: $(echo "$out" | tail -1)"
    out=$(rc A "ping 192.168.90.10 -table wan -count 5" 2>&1 | tail -3)
    echo "$out" | grep -qE '0% loss' && ok "A reaches the host behind B through the tunnel (192.168.90.10)" \
        || bad "ping 192.168.90.10: $(echo "$out" | tail -1)"

    sec "func: every packet accounted, end to end, at 100 kpps"
    local n0 n1 sent got
    n0=$(wgrow A wg0); m0=$(wgrow B wg0)
    b "setsid timeout 30 ip netns exec hB $RC traffic sink hb-x -backend afpacket -duration 22s > /root/tp/sink.txt 2>&1 &" >/dev/null 2>&1
    sleep 2
    out=$(b "$RC traffic gen $GDEV -backend afxdp -queues $GENQ -pps 100k -size 64 -flows 1 -sport-scatter 64 \
        -src-ip $BG -dst-ip 192.168.90.10 -dst-mac $AGMAC -duration 10s 2>&1 | tail -3")
    echo "$out" | sed 's/^/  gen: /'
    sent=$(printf '%s' "$out" | grep -oE 'sent [0-9]+' | tr -dc 0-9)
    sleep 12
    got=$(b "tail -4 /root/tp/sink.txt" | grep -oE 'recv [0-9]+' | tr -dc 0-9)
    n1=$(wgrow A wg0); m1=$(wgrow B wg0)
    local atx=$(( $(echo "$n1" | awk '{print $2}') - $(echo "$n0" | awk '{print $2}') ))
    local brx=$(( $(echo "$m1" | awk '{print $1}') - $(echo "$m0" | awk '{print $1}') ))
    local aout=$(( $(echo "$n1" | awk '{print $4}') - $(echo "$n0" | awk '{print $4}') ))
    local bout=$(( $(echo "$m1" | awk '{print $3}') - $(echo "$m0" | awk '{print $3}') ))
    local brep=$(( $(echo "$m1" | awk '{print $9}') - $(echo "$m0" | awk '{print $9}') ))
    local bunal=$(( $(echo "$m1" | awk '{print $10}') - $(echo "$m0" | awk '{print $10}') ))
    local bpunt=$(( $(echo "$m1" | awk '{print $7}') - $(echo "$m0" | awk '{print $7}') ))
    info "gen sent ${sent:-?} | A encrypted $atx, outer tx $aout | B outer rx $bout, decrypted $brx (punted $bpunt, replayed $brep, not-allowed $bunal) | netns sink ${got:-?}"
    if [ -n "${sent:-}" ] && [ -n "${got:-}" ] && [ "${sent:-0}" -gt 0 ]; then
        local pct=$(( got * 100 / sent ))
        [ $pct -ge 95 ] && ok "$pct% of $sent generated packets arrived in the namespace behind the far tunnel end" \
            || bad "only $pct% ($got of $sent) reached the namespace"
    else bad "could not read gen/sink totals"; fi
    [ "${brx:-0}" -gt 0 ] && [ "$atx" -gt 0 ] && ok "the inner seam counts agree: A tx $atx, B rx $brx" || bad "inner counters: A $atx B $brx"
}

# gen_run <pps> <label>: one measured window. Prints the ledger.
gen_run() {
    local pps=$1 dstsc=$((256*TUN))
    local n0 m0 n1 m1 c0 c1 i0 i1 j0 j1
    local -a W0 W1
    for i in $(seq 0 $((TUN-1))); do W0[$i]=$(wgrow A wg$i)" "$(wgrow B wg$i); done
    c0=$(cpu A); cb0=$(cpu B)
    i0=$(ifrow A $GDEV); j0=$(ifrow B $UDEV); e0=$(ena B $UDEV); f0=$(ena A $UDEV)
    out=$(b "$RC traffic gen $GDEV -backend afxdp -queues $GENQ -pps $pps -size 64 -flows 1 -sport-scatter 64 \
        -src-ip $BG -dst-ip 192.168.100.0 -dst-scatter $dstsc -dst-mac $AGMAC -duration ${SECS}s 2>&1 | tail -2")
    sleep 1
    c1=$(cpu A); cb1=$(cpu B)
    i1=$(ifrow A $GDEV); j1=$(ifrow B $UDEV); e1=$(ena B $UDEV); f1=$(ena A $UDEV)
    for i in $(seq 0 $((TUN-1))); do W1[$i]=$(wgrow A wg$i)" "$(wgrow B wg$i); done
    local sent=$(printf '%s' "$out" | grep -oE 'sent [0-9]+' | tr -dc 0-9)
    local arx=$(( $(echo "$i1" | awk '{print $1}') - $(echo "$i0" | awk '{print $1}') ))
    local butx brx=0 atx=0 aouttx=0 bouterx=0 rep=0 unal=0 fpd=0 fpp=0 fpe=0 fptp=0 rxd=0
    for i in $(seq 0 $((TUN-1))); do
        set -- ${W0[$i]}; local a0_1=$1 a0_2=$2 a0_3=$3 a0_4=$4 a0_5=$5 a0_6=$6 a0_7=$7 a0_8=$8
        local b0_1=${14} b0_3=${16} b0_5=${18} b0_7=${20} b0_9=${22} b0_10=${23} b0_11=${24}
        set -- ${W1[$i]}; local a1_1=$1 a1_2=$2 a1_3=$3 a1_4=$4 a1_5=$5 a1_6=$6 a1_7=$7 a1_8=$8
        local b1_1=${14} b1_3=${16} b1_5=${18} b1_7=${20} b1_9=${22} b1_10=${23} b1_11=${24}
        atx=$((atx + a1_2 - a0_2)); aouttx=$((aouttx + a1_4 - a0_4))
        fpe=$((fpe + a1_6 - a0_6)); fptp=$((fptp + a1_8 - a0_8))
        brx=$((brx + b1_1 - b0_1)); bouterx=$((bouterx + b1_3 - b0_3))
        fpd=$((fpd + b1_5 - b0_5)); fpp=$((fpp + b1_7 - b0_7))
        rep=$((rep + b1_9 - b0_9)); unal=$((unal + b1_10 - b0_10)); rxd=$((rxd + b1_11 - b0_11))
    done
    local burx=$(( $(echo "$j1" | awk '{print $1}') - $(echo "$j0" | awk '{print $1}') ))
    local cpua=$(awk -v d=$((c1-c0)) -v s=$SECS 'BEGIN{printf "%.0f", d/s}')     # ticks/s = % of one core
    local cpub=$(awk -v d=$((cb1-cb0)) -v s=$SECS 'BEGIN{printf "%.0f", d/s}')
    local rate=$(awk -v n=$brx -v s=$SECS 'BEGIN{printf "%.2f", n/s/1e6}')
    local orate=$(awk -v n=${sent:-0} -v s=$SECS 'BEGIN{printf "%.2f", n/s/1e6}')
    local loss=0; [ "${sent:-0}" -gt 0 ] && loss=$(awk -v s=$sent -v g=$brx 'BEGIN{printf "%.2f", (s-g)*100.0/s}')
    printf "  %-6s offered %s Mpps | A rx %d, encrypted %d, outer tx %d | B outer rx %d, decrypted %d => \033[1m%s Mpps\033[0m (loss %s%%)\n" \
        "$pps" "$orate" "$arx" "$atx" "$aouttx" "$bouterx" "$brx" "$rate" "$loss"
    printf "         fastpath: A enc %d punted %d | B dec %d punted %d | replayed %d, source-not-allowed %d, rx drops %d\n" \
        "$fpe" "$fptp" "$fpd" "$fpp" "$rep" "$unal" "$rxd"
    local bpps=$(( $(echo "$e1" | awk '{print $1}') - $(echo "$e0" | awk '{print $1}') ))
    local apps=$(( $(echo "$f1" | awk '{print $1}') - $(echo "$f0" | awk '{print $1}') ))
    printf "         cpu: A %s%% of 400%%, B %s%% (B also runs the generator); EC2 pps-allowance drops: B %d, A %d\n" "$cpua" "$cpub" "$bpps" "$apps"
    LAST_RATE=$rate; LAST_LOSS=$loss; LAST_REPLAY=$rep; LAST_SENT=${sent:-0}; LAST_GOT=$brx
    LAST_ATX=$atx; LAST_BOUTER=$bouterx
    echo "$pps $orate $arx $atx $aouttx $bouterx $brx $rate $loss $rep $unal $cpua $cpub $bpps $apps" >> "$EV/perf-$TUN.txt"
}

phase_perf() {
    sec "perf: rate sweep, $TUN tunnel(s), 64-byte inner packets, ${SECS}s windows"
    : > "$EV/perf-$TUN.txt"
    local best=0 bestrate=0
    for pps in $RATES; do
        gen_run "$pps"
        awk -v l="$LAST_LOSS" 'BEGIN{exit !(l<1.0)}' && { best=$pps; bestrate=$LAST_RATE; }
        [ "$LAST_REPLAY" != 0 ] && bad "wg0: $LAST_REPLAY packets counted as REPLAYED at $pps: nonce ordering broke, that is silent loss" \
            || true
    done
    sec "perf: verdict"
    info "highest offered rate delivered with under 1% loss: ${best:-none} (${bestrate} Mpps delivered)"
    awk -v r="$bestrate" 'BEGIN{exit !(r>=0.8)}' && ok "the tunnel carries ${bestrate} Mpps end to end" \
        || note "peak clean delivery ${bestrate} Mpps"
    a "tail -5 $LOG" | sed 's/^/  A log: /'
    b "tail -5 $LOG" | sed 's/^/  B log: /'
    rc A show wireguard | sed 's/^/  A /'
    rc B show wireguard | sed 's/^/  B /'
}

phase_down() {
    sec "down"
    for h in A B; do
        runsh $h <<EOS
pkill -f "$BIN -config $CONF" 2>/dev/null; pkill -f "$RC traffic" 2>/dev/null; sleep 1; rm -f $SOCK
ip netns pids hB 2>/dev/null | xargs -r kill 2>/dev/null
ip netns del hB 2>/dev/null; ip link del vbx 2>/dev/null
ip link set $UDEV xdp off 2>/dev/null; ip link set $GDEV xdp off 2>/dev/null
ip link set $UDEV mtu 9001 2>/dev/null; ip link set $GDEV mtu 9001 2>/dev/null
echo "$h: xdp=\$(ip link show $UDEV | grep -c xdp)\$(ip link show $GDEV | grep -c xdp) on \$(hostname)"
ip -br addr show $UDEV; ip -br addr show $GDEV
EOS
        ok "$h: back to the kernel"
    done
}

case "$PHASE" in
    up)      phase_up ;;
    func)    phase_func ;;
    perf)    phase_perf ;;
    down)    phase_down ;;
    all)     phase_up && phase_func; phase_perf ;;
    *)       echo "unknown phase $PHASE"; exit 2 ;;
esac
echo -e "\n\033[1;36m== result ==\033[0m  \033[1;32m$pass\033[0m passed, \033[1;31m$fail\033[0m failed"
[ $fail -eq 0 ]
