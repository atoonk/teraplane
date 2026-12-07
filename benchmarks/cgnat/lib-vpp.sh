#!/usr/bin/env bash
# VPP (nat44-ed) device-under-test support for the CGNAT A/B benchmark.
#
# Sourced by lib.sh when ENGINE=vpp. The generator and sink stay Teraplane's
# teractl; only the DUT changes. The DUT NIC's hardware phy counters
# (measure_router in lib.sh) are what both engines are scored on, so nothing
# here reports a rate — VPP's own counters are read only to confirm the session
# table filled and to explain the result, never to score it.
#
# Reproduces the same test shape as the teraplane config (lib.sh router_conf):
# router-on-a-stick on one 100G port, VLAN_IN inside / VLAN_OUT outside, a
# static next hop to the sink, subscribers translated behind one address (masq)
# or a pool (cgnat). nat44-ed is a driver-agnostic feature arc, so the af_xdp
# I/O below is the like-for-like match to teraplane's AF_XDP.

VPP_CLI=/run/vpp-nat/cli.sock
# The packaged vpp_get_stats ignores any socket argument and only ever opens
# /run/vpp/stats.sock, so the stat segment has to live at that path or the
# session counters read as zero (which silently turned a whole VPP sweep into
# "0 sessions" while it was forwarding fine).
VPP_STATS=/run/vpp/stats.sock
: "${VPP_WORKERS:=47}"   # workers on cores 1..47; core 0 is VPP's main thread
: "${VPP_RXQ:=48}"       # af_xdp rx queues (matches the NIC's combined=48)
: "${VPP_SESSIONS_PER_THREAD:=300000}"  # nat44 per-thread session cap (x workers = total)
: "${VPP_FQ_NELTS:=2048}"               # worker-handoff frame-queue depth
: "${VPP_XDP_MODE:=auto}"               # af_xdp: auto (driver picks) | zero-copy | no-zero-copy

vppctl_dut() { router "sudo vppctl -s $VPP_CLI $*"; }

# vpp_write_startup writes the startup.conf. main-heap-size is generous because
# nat44-ed aborts on a multi-million-session table without it; buffers-per-numa
# is sized for 48 af_xdp queues x 4096-deep rings (the DUT hugepages were raised
# to match).
vpp_write_startup() {
    router "cat | sudo tee /tmp/vpp-nat.conf >/dev/null <<'VCONF'
unix { nodaemon cli-listen $VPP_CLI runtime-dir /run/vpp-nat log /tmp/vpp-nat.log full-coredump }
api-segment { prefix vpp-nat }
socksvr { socket-name /run/vpp-nat/api.sock }
statseg { socket-name $VPP_STATS size 512m }
memory { main-heap-size 16G }
cpu { main-core 0 corelist-workers 1-$VPP_WORKERS }
buffers { buffers-per-numa 1048576 }
plugins {
    plugin default { disable }
    plugin nat_plugin.so { enable }
    plugin af_xdp_plugin.so { enable }
    plugin ping_plugin.so { enable }
}
VCONF"
}

# NOTE on ordering: `set nat frame-queue-nelts` only works BEFORE the plugin is
# enabled ("snat_set_frame_queue_nelts failed" afterwards), and a failing line
# aborts the whole exec script — which silently left the pool and the interface
# bindings unapplied, so a full VPP sweep measured plain forwarding in every
# mode and reported a suspiciously flat ~20 Mpps.
#
# vpp_write_cli writes the exec script VPP runs at startup: bring up the af_xdp
# interface and its two dot1q subinterfaces, pin rx queues to workers, add the
# route and static neighbor, then apply the mode's NAT.
vpp_write_cli() { # mode
    local mode=$1
    local rmac; rmac=$(mac_of "$RIG_ROUTER" "$RIG_NIC")
    local nat=""
    case $mode in
    plain) nat="" ;;  # pure forwarding, no nat44
    masq)
        nat="set nat frame-queue-nelts $VPP_FQ_NELTS
nat44 plugin enable sessions $VPP_SESSIONS_PER_THREAD
set nat workers 0-$(( VPP_WORKERS - 1 ))
set nat timeout udp 300 tcp-established 7440 icmp 60
nat44 add address ${NAT_PUBLIC}
set interface nat44 in xdp0.$RIG_VLAN_IN out xdp0.$RIG_VLAN_OUT" ;;
    cgnat)
        # The pool as a first..last range. NAT_POOL is a /24; hand nat44 the
        # usable host range (.1 .. .254), the same 254 addresses teraplane's pool
        # expands to.
        local base; base=${NAT_POOL%.*}   # e.g. 192.168.60
        nat="set nat frame-queue-nelts $VPP_FQ_NELTS
nat44 plugin enable sessions $VPP_SESSIONS_PER_THREAD
set nat workers 0-$(( VPP_WORKERS - 1 ))
set nat timeout udp 300 tcp-established 7440 icmp 60
nat44 add address ${base}.1 - ${base}.254
set interface nat44 in xdp0.$RIG_VLAN_IN out xdp0.$RIG_VLAN_OUT" ;;
    esac

    local rxplace=""
    local q
    for (( q=0; q<VPP_RXQ; q++ )); do
        rxplace+="set interface rx-placement xdp0 queue $q worker $(( q % VPP_WORKERS ))
"
    done

    # zero-copy / no-zero-copy are bare flags in the af_xdp create syntax; an
    # invented "mode X" argument fails the whole CLI line silently.
    local xdpmode=""; [[ "$VPP_XDP_MODE" != auto ]] && xdpmode=" $VPP_XDP_MODE"
    router "cat | sudo tee /tmp/vpp-nat.cli >/dev/null <<VCLI
create interface af_xdp host-if $RIG_NIC name xdp0 num-rx-queues $VPP_RXQ rx-queue-size 4096 tx-queue-size 4096${xdpmode}
set interface mac address xdp0 $rmac
create sub-interfaces xdp0 $RIG_VLAN_IN dot1q $RIG_VLAN_IN exact-match
create sub-interfaces xdp0 $RIG_VLAN_OUT dot1q $RIG_VLAN_OUT exact-match
set interface state xdp0 up
set interface state xdp0.$RIG_VLAN_IN up
set interface state xdp0.$RIG_VLAN_OUT up
set interface ip address xdp0.$RIG_VLAN_IN ${ROUTER_IN}
set interface ip address xdp0.$RIG_VLAN_OUT ${ROUTER_OUT}
set ip neighbor static xdp0.$RIG_VLAN_OUT ${DST_IP} ${SINK_MAC}
ip route add 0.0.0.0/0 via ${DST_IP} xdp0.$RIG_VLAN_OUT
${rxplace}${nat}
VCLI"
}

# vpp_configure writes both files for a mode (called before vpp_start).
vpp_configure() { # mode
    VPP_MODE=$1
    vpp_write_startup
    vpp_write_cli "$1"
}

# vpp_start launches VPP with the startup.conf, waits for the CLI socket, then
# applies the exec script. Prints "up" or "DOWN <tail>".
vpp_start() {
    # The start script is a quoted heredoc (no local expansion); the NIC name is
    # the one value it needs, patched in on the remote side.
    router "sed 's/__NIC__/$RIG_NIC/g' | sudo tee /tmp/vpp-start.sh >/dev/null" <<'EOS'
# Never allow two VPPs to coexist: two instances each pinning 47 polling cores
# and both grabbing the mlx5 NIC hard-locked the box once. Kill hard, then WAIT
# until no vpp process remains before starting a new one.
sudo pkill -9 vpp 2>/dev/null
for i in $(seq 1 40); do pgrep -x vpp_main >/dev/null || pgrep -x vpp >/dev/null || break; sleep 0.25; done
if pgrep -x vpp_main >/dev/null || pgrep -x vpp >/dev/null; then echo "DOWN: a previous vpp will not die"; exit 0; fi
# A killed VPP leaves its XDP redirect program bound to the NIC, pointing at an
# XSK map that no longer has a listener — which silently blackholes every frame
# the NIC receives (phy rx climbs, VPP rx stays 0). Detach it before starting.
sudo ip link set dev __NIC__ xdp off 2>/dev/null
sudo rm -f /run/vpp-nat/*.sock /run/vpp/stats.sock /tmp/vpp-nat.log
# /run/vpp is where the packaged vpp_get_stats looks for the stat segment; VPP
# will not create the directory itself and refuses to boot if it is missing.
sudo mkdir -p /run/vpp-nat /run/vpp
sudo setsid /usr/bin/vpp -c /tmp/vpp-nat.conf >/tmp/vpp-boot.log 2>&1 </dev/null &
for i in $(seq 1 80); do [ -S /run/vpp-nat/cli.sock ] && break; sleep 0.25; done
if [ ! -S /run/vpp-nat/cli.sock ]; then echo DOWN; tail -25 /tmp/vpp-boot.log /tmp/vpp-nat.log 2>/dev/null; exit 0; fi
sleep 1
sudo vppctl -s /run/vpp-nat/cli.sock exec /tmp/vpp-nat.cli >/tmp/vpp-cli.log 2>&1
# vppctl exits 0 even when the exec'd CLI failed, so the up-check has to look
# for the interface in the OUTPUT, not at the exit code.
if sudo vppctl -s /run/vpp-nat/cli.sock show interface 2>/dev/null | grep -q '^xdp0 '; then
    echo up
else
    echo DOWN
    echo "--- vpp-cli.log ---"; tail -25 /tmp/vpp-cli.log
fi
EOS
    router 'bash /tmp/vpp-start.sh'
}

# vpp_assert_nat verifies the mode's NAT actually bound. VPP applies its CLI
# best-effort — one failing line aborts the rest of the exec script and the
# daemon still comes up forwarding happily — so without this check a NAT sweep
# can quietly measure plain forwarding and report it as a NAT number.
vpp_assert_nat() { # mode
    [[ "$1" == plain ]] && return 0
    # vppctl over ssh emits CRLF, so anchor-at-end regexes need the \r stripped
    # first — otherwise this "assertion" fails on correctly-bound interfaces and
    # throws away good runs, which is exactly what it did once.
    local addrs ifs
    addrs=$(vppctl_dut show nat44 addresses 2>/dev/null | tr -d '\r' | grep -cE '^[0-9]+\.')
    ifs=$(vppctl_dut show nat44 interfaces 2>/dev/null | tr -d '\r' | grep -cE '(in|out)$')
    if [[ "${addrs:-0}" -lt 1 || "${ifs:-0}" -lt 2 ]]; then
        warn "VPP NAT did not bind for mode $1 (pool addrs=$addrs, nat interfaces=$ifs) — refusing to report this as a NAT result"
        return 1
    fi
    info "VPP nat44 bound: $addrs pool address(es), $ifs interface bindings"
    return 0
}

vpp_stop() {
    router "sudo pkill -9 vpp 2>/dev/null; sleep 0.5; sudo ip link set dev $RIG_NIC xdp off 2>/dev/null; true" >/dev/null
}

# vpp_session_stats prints: sess_active sess_created out_of_ports ports_used pool_addrs
#
# This build's stat segment has no /nat44-ed/total-sessions gauge (only
# /err/nat44-ed-* error counters), so the session total comes from
# `show nat44 summary`. That command walks every thread's session pool, so it is
# sampled ONCE after the measurement window has closed — never during it.
vpp_session_stats() {
    [[ "${VPP_MODE:-plain}" == plain ]] && { echo "0 0 0 0 0"; return; }
    local active oop
    active=$(vppctl_dut show nat44 summary 2>/dev/null | tr -d '\r' |
             awk '/^total sessions:/{print $3; exit}')
    oop=$(router 'sudo vpp_get_stats dump "/err/nat44-ed-in2out-slowpath/out of ports" 2>/dev/null |
                  awk "{s+=\$2} END{print s+0}"' 2>/dev/null | tr -d '\r')
    # VPP reports no created-count and no port-occupancy gauge; report the
    # session total for both active and created, and leave the port columns 0.
    echo "${active:-0} ${active:-0} ${oop:-0} 0 0"
}

vpp_rss() {
    router "ps -o rss= -C vpp_main 2>/dev/null | awk '{s+=\$1} END {printf \"%.0f\", s/1024}'" ||
        router "ps -o rss= -C vpp 2>/dev/null | awk '{s+=\$1} END {printf \"%.0f\", s/1024}'"
}
