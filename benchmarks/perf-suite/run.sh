#!/usr/bin/env bash
# benchmarks/perf-suite/run.sh — repeatable forwarding-throughput benchmark.
#
# Router-on-a-stick on the 3-box 10G rig: ash-3 generates 64B UDP (AF_XDP,
# ~13.6 Mpps, 4096 flows), the router-under-test forwards it in one VLAN and
# out via a route, ash-2 sinks (AF_XDP, no kernel-stack cap). Throughput is
# read from the router's own NIC MAC counters, so every system is measured
# identically.
#
# Measures three systems — the Linux kernel, VPP (native af_xdp), and our
# teraplane — at 1/2/4/6 RX queues. teraplane additionally runs feature variants
# (SNAT, PAT, ACL) so we track the per-feature cost over time.
#
# Output: one CSV (results/perf-<ts>-<commit>.csv), one row per
# (system, feature, queues, pktsize, rep), plus a printed summary. The CSV is
# stable and easy to diff — see compare.py for a regression check.
#
# Requires root. Stops tailscaled-afxdp (it owns eno2's XDP hook) and leaves
# it down. The benchmark VPP is an isolated instance (prefix vpp-teraplane); the
# system vpp service is never touched.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
cd "$REPO"

# ---- knobs (all env-overridable) -------------------------------------------
# VPP is opt-in (SYSTEMS="kernel vpp teraplane"): its af_xdp is too flaky to
# measure in this automated sweep on this rig — it comes back ~0 (bring-up
# needs a clean NIC reset with no traffic, which a queue-changing sweep can't
# give). VPP's real capability is ~12 Mpps zero-copy (manual, see README);
# kernel + teraplane are the reliable, reproducible comparison.
SYSTEMS=${SYSTEMS:-"kernel teraplane"}
QUEUES=${QUEUES:-"1 2 4 6"}
FEATURES=${FEATURES:-"baseline snat pat acl"}   # teraplane variants
PKTSIZE=${PKTSIZE:-64}
DUR=${DUR:-12}
REPS=${REPS:-2}
BIN=${BIN:-/tmp/teraplane-perf}
TS=$(date -u +%Y%m%dT%H%M%SZ)
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo nogit)
OUT=${OUT:-"$HERE/results/perf-$TS-$COMMIT.csv"}

# CPU layout (6C/12T; SMT pairs 0-6,1-7,2-8,3-9,4-10,5-11).
# Workers on physical 1-4 (+9,10 for 6q); NIC IRQ/NAPI on 5,11,0,6 (+7,8),
# which keeps IRQ cores off the worker cores for the CPU-bound 1/2/4q runs.
WPOOL=(1 2 3 4 9 10)
IPOOL=(5 11 0 6 7 8)

# The two peer hosts of the three-box lab, by management address. With SSHPASS set, ssh
# logs in with that password; without it, with your keys.
: "${ASH2:?set ASH2 to the management address of the second lab host}"
: "${ASH3:?set ASH3 to the management address of the third lab host}"
SSH2="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH2"
SSH3="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH3"
ASH1MAC=$(cat /sys/class/net/eno2/address)
ASH2MAC=$($SSH2 cat /sys/class/net/vlan.2131/address)
ASH3MAC=$($SSH3 cat /sys/class/net/vlan.2131/address)
V="vppctl -s /run/vpp-teraplane/cli.sock"

mkdir -p "$BIN" "$(dirname "$OUT")"
echo "# building teraplane + teractl ..." >&2
go build -o "$BIN/teraplane" ./cmd/teraplane
go build -o "$BIN/teractl" ./cmd/teractl

RPID=""
VPID=""
cleanup() {
    [ -n "$RPID" ] && kill -INT "$RPID" 2>/dev/null || true
    [ -n "$VPID" ] && kill "$VPID" 2>/dev/null || true
    pkill -f "^$BIN/teraplane " 2>/dev/null || true
    systemctl stop vpp-bench 2>/dev/null || true
    kernel_off 2>/dev/null || true
    ip link set eno2 xdp off 2>/dev/null || true
    ethtool -K eno2 gro on 2>/dev/null || true   # restore NIC default
    $SSH3 "systemctl stop tera-sender" 2>/dev/null || true
    $SSH2 "systemctl stop tera-sink" 2>/dev/null || true
}
trap cleanup EXIT

cores_for() { local nq=$1 out="" i; for ((i=0;i<nq;i++)); do out+="${WPOOL[$i]},"; done; echo "${out%,}"; }

set_queues() { # $1 = N rx channels; spread IRQ affinity
    ethtool -K eno2 gro off lro off 2>/dev/null || true  # GRO merges frames → skews small-pkt fwd
    ethtool -X eno2 equal "$1" 2>/dev/null || true
    ethtool -L eno2 combined "$1"
    sleep 8
    local q=0
    for irq in $(awk '/eno2-TxRx-/{sub(":","",$1); print $1}' /proc/interrupts); do
        [ "$q" -lt "$1" ] && printf '%x' $((1 << ${IPOOL[$q]})) > "/proc/irq/$irq/smp_affinity" 2>/dev/null || true
        q=$((q+1))
    done
    for i in $(seq 20); do [ "$(cat /sys/class/net/eno2/carrier 2>/dev/null)" = 1 ] && break; sleep 1; done
    sleep 2
}

sink_on() {
    $SSH2 "systemctl stop tera-sink 2>/dev/null; systemctl reset-failed tera-sink 2>/dev/null; systemd-run --collect --unit=tera-sink -p CPUAffinity='1 2 3 4' /tmp/teraplane-xdpsink -iface eno2 -queues 4 -interval 0 -duration 0" >/dev/null 2>&1
    sleep 12
}
sink_off() { $SSH2 "systemctl stop tera-sink" 2>/dev/null || true; }

sender_on() { # $1 pktsize
    $SSH3 "systemctl stop tera-sender 2>/dev/null; systemctl reset-failed tera-sender 2>/dev/null; systemd-run --collect --unit=tera-sender -p CPUAffinity='2 3' /tmp/tera-sender -iface eno2 -io afxdp -queues 2 -vlan 2131 -duration 30m -routes 1 -flows 4096 -packet-size $1 -dst-mac $ASH1MAC" >/dev/null 2>&1
    sleep 14
}
sender_off() {
    $SSH3 "systemctl stop tera-sender" 2>/dev/null || true
    $SSH3 'for i in $(seq 20); do [ "$(cat /sys/class/net/eno2/carrier)" = 1 ] && exit 0; sleep 1; done' || true
    sleep 2
}

ash1_sample() { ethtool -S eno2 | awk '/^ *rx_pkts_nic:|^ *tx_pkts_nic:|^ *rx_missed_errors:/{printf "%s ", $2}'; }
ash2_sample() { $SSH2 "ethtool -S eno2 | awk '/^ *rx_pkts_nic:|^ *rx_missed_errors:/{printf \"%s \", \$2}'"; }

measure() { # $1 system $2 feature $3 nq $4 pktsize $5 rep
    read -r a2rx0 a2m0 <<< "$(ash2_sample)"
    read -r rx0 tx0 m0 <<< "$(ash1_sample)"
    mpstat -P ALL "$DUR" 1 > "$BIN/mp.tmp" 2>/dev/null &
    local MP=$!
    sleep "$DUR"
    read -r rx1 tx1 m1 <<< "$(ash1_sample)"
    read -r a2rx1 a2m1 <<< "$(ash2_sample)"
    wait $MP 2>/dev/null || true
    local busy hot
    busy=$(awk '/Average/ && $2 ~ /^[0-9]+$/ {b += (100-$NF)/100} END {printf "%.2f", b}' "$BIN/mp.tmp")
    hot=$(awk '/Average/ && $2 ~ /^[0-9]+$/ && (100-$NF)>15 {printf "%s:%.0f ", $2, 100-$NF}' "$BIN/mp.tmp")
    python3 -c "
off=(${rx1}-${rx0})/${DUR}/1e6
rmiss=(${m1}-${m0})/${DUR}/1e6
fwd=(${tx1}-${tx0})/${DUR}/1e6
dl=(${a2rx1}-${a2rx0})/${DUR}/1e6
smiss=(${a2m1}-${a2m0})/${DUR}/1e6
loss=100*(1-fwd/off) if off>0 else 0
b=${busy}
print(f'${TS},${COMMIT},$1,$2,$3,$4,$5,{off:.3f},{rmiss:.3f},{fwd:.3f},{dl:.3f},{smiss:.3f},{loss:.1f},{b},{fwd/b if b>0 else 0:.3f},\"${hot}\"')" >> "$OUT"
}

# ---- teraplane phase ------------------------------------------------------------
teraplane_start() { # $1 nq $2 feature
    local cores; cores=$(cores_for "$1")
    python3 "$HERE/gen-config.py" teraplane "$2" "$1" "$cores" "$ASH2MAC" "$ASH3MAC" "$ASH1MAC" > "$BIN/teraplane-$2-$1q.conf"
    "$BIN/teraplane" -config "$BIN/teraplane-$2-$1q.conf" -socket /run/teraplane/api.sock -log-level warn > "$BIN/teraplane-$2-$1q.log" 2>&1 &
    RPID=$!
    sleep 12
}
teraplane_stop() { kill -INT "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null || true; RPID=""; ip link set eno2 xdp off 2>/dev/null || true; sleep 2; }

# ---- kernel phase ----------------------------------------------------------
kernel_on() {
    ip link set eno2 xdp off 2>/dev/null || true
    iptables -C FORWARD -i vlan.2131 -o vlan.2131 -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i vlan.2131 -o vlan.2131 -j ACCEPT 2>/dev/null || true
    iptables -t raw -C PREROUTING -i vlan.2131 -j NOTRACK 2>/dev/null || iptables -t raw -I PREROUTING 1 -i vlan.2131 -j NOTRACK 2>/dev/null || true
    ip addr replace 10.1.0.1/16 dev vlan.2131 2>/dev/null || true
    ip addr replace 10.2.0.1/16 dev vlan.2131 2>/dev/null || true
    sysctl -qw net.ipv4.ip_forward=1
    sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.vlan/2131.rp_filter=0 2>/dev/null || true
    sysctl -qw net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.vlan/2131.send_redirects=0 2>/dev/null || true
    ip route replace 10.0.0.0/16 dev vlan.2131 2>/dev/null || true
    ip route replace 1.0.0.0/16 via 10.2.0.2
    ip neigh replace 10.2.0.2 lladdr "$ASH2MAC" dev vlan.2131 nud permanent
    ip neigh replace 10.3.0.2 lladdr "$ASH3MAC" dev vlan.2131 nud permanent
}
kernel_off() {
    iptables -D FORWARD -i vlan.2131 -o vlan.2131 -j ACCEPT 2>/dev/null || true
    iptables -t raw -D PREROUTING -i vlan.2131 -j NOTRACK 2>/dev/null || true
    ip route del 1.0.0.0/16 2>/dev/null || true
    ip addr del 10.1.0.1/16 dev vlan.2131 2>/dev/null || true
    ip addr del 10.2.0.1/16 dev vlan.2131 2>/dev/null || true
    sysctl -qw net.ipv4.ip_forward=0 2>/dev/null || true
}

# ---- vpp phase (isolated instance, native af_xdp) --------------------------
# VPP_ZC=1 attempts zero-copy (VPP's real capability, ~12 Mpps) with a health
# check + reset-retry, falling back to copy mode if zero-copy stays broken;
# VPP_ZC=0 (default) uses copy mode directly (reproducible, ~3-4x slower).
# The mode actually used is recorded in the CSV "feature" column (zc|copy).
VPP_ZC=${VPP_ZC:-0}
VPP_MODE=""

_vpp_create() { # $1 nq $2 mode(zc|copy) — launch vpp + build the interface
    local nq=$1 mode=$2 zcflag="no-zero-copy"
    [ "$mode" = zc ] && zcflag=""
    pkill -f "runtime-dir /run/vpp-teraplane" 2>/dev/null || true; sleep 2
    ip link set eno2 xdp off 2>/dev/null || true
    rm -f /dev/shm/vpp-teraplane-* 2>/dev/null || true
    mkdir -p /run/vpp-teraplane
    python3 "$HERE/gen-config.py" vpp "$(cores_for "$nq")" > "$BIN/vpp-${nq}q.conf"
    vpp -c "$BIN/vpp-${nq}q.conf" > "$BIN/vpp-${nq}q-${mode}.log" 2>&1 &
    VPID=$!
    local ok=""
    for i in $(seq 40); do $V show version >/dev/null 2>&1 && { ok=1; break; }; sleep 0.5; done
    [ -z "$ok" ] && { echo "# vpp did not start" >&2; return 1; }
    local created=""
    for try in 1 2; do
        $V create interface af_xdp host-if eno2 name xdp0 num-rx-queues "$nq" rx-queue-size 4096 tx-queue-size 4096 $zcflag >/dev/null 2>&1
        if $V show interface xdp0 >/dev/null 2>&1; then created=1; break; fi
        sleep 2; ip link set eno2 xdp off 2>/dev/null || true
    done
    [ -z "$created" ] && { echo "# vpp af_xdp create failed" >&2; return 1; }
    $V create sub-interfaces xdp0 2131 dot1q 2131 exact-match >/dev/null 2>&1
    $V set interface mac address xdp0 "$ASH1MAC" >/dev/null 2>&1  # else l3 mac mismatch
    $V set interface state xdp0 up >/dev/null 2>&1
    $V set interface state xdp0.2131 up >/dev/null 2>&1
    $V set interface ip address xdp0.2131 10.1.0.1/16 >/dev/null 2>&1
    $V set interface ip address xdp0.2131 10.2.0.1/16 >/dev/null 2>&1
    $V ip route add 1.0.0.0/16 via 10.2.0.2 xdp0.2131 >/dev/null 2>&1
    $V set ip neighbor static xdp0.2131 10.2.0.2 "$ASH2MAC" >/dev/null 2>&1
    $V set ip neighbor static xdp0.2131 10.3.0.2 "$ASH3MAC" >/dev/null 2>&1
    for q in $(seq 0 $((nq-1))); do $V set interface rx-placement xdp0 queue "$q" worker "$q" >/dev/null 2>&1 || true; done
    $V set interface rx-mode xdp0 polling >/dev/null 2>&1
    # the af_xdp attach flaps eno2's link for up to ~10s on this ixgbe; wait
    # for carrier + settle before anyone measures (else a false ~0 reading).
    for i in $(seq 15); do [ "$(cat /sys/class/net/eno2/carrier 2>/dev/null)" = 1 ] && break; sleep 1; done
    sleep 8
}

# vpp_stop tears the instance down.
vpp_stop() { kill "$VPID" 2>/dev/null; wait "$VPID" 2>/dev/null || true; VPID=""; ip link set eno2 xdp off 2>/dev/null || true; sleep 2; }

# vpp_bringup brings VPP up for one queue count and sets VPP_MODE. Requires the
# sender to be running already (so a zero-copy attempt can be health-checked).
# Returns 1 if VPP can't be brought up at all.
#
# VPP_ZC=1 attempts zero-copy first and keeps it only if it actually forwards
# (its fill ring desyncs into empty UMEM chunks after a channel change on this
# ixgbe — see README); otherwise it falls back to copy mode. NOTE: reliably
# recovering zero-copy needs a NIC down/up with NO traffic, which this sweep
# can't do (the sender is blasting), so in practice VPP_ZC almost always ends
# up in copy mode here. Default is copy mode (reproducible).
vpp_bringup() { # $1 nq
    local nq=$1
    if [ "$VPP_ZC" = 1 ]; then
        _vpp_create "$nq" zc || { vpp_stop; _vpp_create "$nq" copy || return 1; VPP_MODE=copy; return 0; }
        local a b fwd
        a=$(ethtool -S eno2 | awk '/tx_pkts_nic:/{print $2}'); sleep 4
        b=$(ethtool -S eno2 | awk '/tx_pkts_nic:/{print $2}')
        fwd=$(( (b - a) / 4 / 1000000 ))   # working zc forwards >=1 Mpps even 1q; empty-chunk failure ~0
        if [ "$fwd" -ge 1 ]; then VPP_MODE=zc; return 0; fi
        echo "# vpp zero-copy unhealthy (${fwd} Mpps) at ${nq}q → copy mode" >&2
        vpp_stop
    fi
    _vpp_create "$nq" copy || return 1
    VPP_MODE=copy
    return 0
}

# ---- run the matrix --------------------------------------------------------
echo "# perf-suite: systems=[$SYSTEMS] queues=[$QUEUES] features=[$FEATURES] pkt=${PKTSIZE}B dur=${DUR}s reps=$REPS" >&2
echo "# commit=$COMMIT -> $OUT" >&2
systemctl stop tailscaled-afxdp 2>/dev/null || true   # owns eno2 XDP; left down
echo "ts,commit,system,feature,queues,pktsize,rep,offered_mpps,router_missed_mpps,forwarded_mpps,delivered_mpps,sink_missed_mpps,loss_pct,busy_cores,mpps_per_busy_core,hot_cores" > "$OUT"

sink_on
for nq in $QUEUES; do
    set_queues "$nq"
    for sys in $SYSTEMS; do
        case $sys in
        teraplane)
            for feat in $FEATURES; do
                teraplane_start "$nq" "$feat" || { echo "# teraplane $feat ${nq}q failed to start" >&2; continue; }
                sender_on "$PKTSIZE"
                for r in $(seq 1 "$REPS"); do measure teraplane "$feat" "$nq" "$PKTSIZE" "$r"; done
                sender_off
                teraplane_stop
            done ;;
        kernel)
            kernel_on
            sender_on "$PKTSIZE"
            for r in $(seq 1 "$REPS"); do measure kernel forward "$nq" "$PKTSIZE" "$r"; done
            sender_off
            kernel_off ;;
        vpp)
            # create the af_xdp interface with NO traffic yet (creating it while
            # the sender blasts corrupts the ixgbe af_xdp state), then send.
            if vpp_bringup "$nq"; then
                sender_on "$PKTSIZE"
                for r in $(seq 1 "$REPS"); do measure vpp "$VPP_MODE" "$nq" "$PKTSIZE" "$r"; done
                sender_off
                vpp_stop
            fi ;;
        esac
    done
done
sink_off
trap - EXIT
cleanup

echo "# done -> $OUT" >&2
python3 "$HERE/summarize.py" "$OUT" >&2
