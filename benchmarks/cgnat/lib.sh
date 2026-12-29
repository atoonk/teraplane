#!/usr/bin/env bash
# Shared plumbing for the CGNAT wire benchmarks (docs/DESIGN-CGNAT.md M6).
#
# Rig shape — three boxes on one 100G switch fabric, two VLANs on the same
# physical port so the router is a router-on-a-stick:
#
#   generator ──vlan IN──▶ router (nat inside) ─┐
#                                                │ translate
#   sink      ◀─vlan OUT── router (nat outside) ─┘
#
# The generator sends from a large private source space; the router masquerades
# it behind one public address; the sink counts what arrives. Every distinct
# (source address, source port) the generator produces is one NAT session, so
# session count is `-flows x -sport-scatter`, which is how these runs reach
# millions of sessions from one generator.
#
# Hosts and credentials come from rig.env (gitignored). Nothing here hardcodes
# an address or a password.
set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$HERE/consistency.sh"
REPO=$(cd "$HERE/../.." && pwd)

if [[ -f "$HERE/rig.env" ]]; then
    # shellcheck disable=SC1091
    . "$HERE/rig.env"
fi
: "${RIG_ROUTER:?set RIG_ROUTER in benchmarks/cgnat/rig.env}"
: "${RIG_GEN:?set RIG_GEN in benchmarks/cgnat/rig.env}"
: "${RIG_SINK:?set RIG_SINK in benchmarks/cgnat/rig.env}"
: "${RIG_PASS:?set RIG_PASS in benchmarks/cgnat/rig.env}"
: "${RIG_USER:=ubuntu}"
: "${RIG_NIC:=eno2}"
: "${RIG_QUEUES:=48}"
: "${RIG_VLAN_IN:=2043}"
: "${RIG_VLAN_OUT:=2049}"

# Addressing on the test VLANs. Private/documentation space throughout.
: "${SUB_NET:=100.64.0.0/10}"       # subscriber space (RFC 6598), the NAT inside
: "${GEN_SRC_BASE:=100.64.0.1}"     # generator's first source address
: "${ROUTER_IN:=192.168.43.1/24}"   # router, subscriber side
: "${ROUTER_OUT:=192.168.49.1/24}"  # router, internet side
: "${GEN_ADDR:=192.168.43.2/24}"
: "${SINK_ADDR:=192.168.49.3/24}"
: "${NAT_PUBLIC:=192.168.49.100}"   # single-address masquerade target (mode masq)
# The CGNAT pool. A /24 is 254 usable addresses x 64,512 ports = 16.4M ports,
# which is what a multi-million-session run actually needs: one address caps at
# 64,512 and no amount of CPU changes that.
: "${NAT_POOL:=192.168.60.0/24}"
# Per-subscriber caps for benchmark runs. The generator is a small number of
# source addresses pretending to be a large subscriber population, so the
# default caps would throttle it long before the dataplane is the limit.
: "${MAX_SESSIONS:=12000000}"
: "${SUB_MAX_SESSIONS:=20000000}"
: "${SUB_MAX_PORTS:=20000000}"
# Attribution-logging mode (cgnat_log). The port cap has to be reachable in at
# most 8 blocks, so it cannot be the effectively-unlimited value above; it never
# binds at these session counts either way (see teraplane_nat_section).
: "${LOG_SUB_MAX_PORTS:=512}"
: "${LOG_BLOCK_SIZE:=128}"      # the shipped default
: "${LOG_BLOCK_IDLE:=120}"      # the shipped default
: "${LOG_QUEUE_DEPTH:=4096}"    # the shipped default
: "${LOG_INTERIM:=900}"         # the shipped default
: "${LOG_COLLECTOR_PORT:=4739}" # IANA IPFIX
: "${DST_IP:=192.168.49.3}"         # what the generator aims at (the sink)

# --- the shape of the offered traffic ---------------------------------------
# These live here, next to start_traffic, because they ARE start_traffic's
# arguments. They used to live in soak.sh, which is how pressure.sh came to call
# a start_traffic that did not exist in its shell and measure an idle box for
# fifteen minutes while every assertion failed against zeros. One definition,
# one home; a caller that wants a different shape overrides the variable before
# sourcing this file, or assigns it around its own call.
: "${GEN_QUEUES:=16}"
: "${PKTSIZE:=64}"
: "${PROTO:=udp}"               # udp | tcp | icmp
# Concurrent session target. The generator's flow index is a uint16, so the
# source-address space caps at 65,536 and source-port scatter is the axis that
# multiplies (see split_sessions in run.sh). Sessions offered through a stateful
# device = FLOWS x SCATTER x max(DST_SCATTER,1).
: "${SOAK_FLOWS:=65536}"
: "${SOAK_SCATTER:=16}"
# Distinct destinations per source socket. 0 (fixed) for throughput work; the
# pressure run raises it to make many SESSIONS out of one PORT, which is the
# only way to reach a per-subscriber session cap before its port cap.
: "${DST_SCATTER:=0}"
# New 5-tuples per second from the EXISTING subscriber window. Without it the
# generator emits a fixed, periodic tuple set and the NAT only refreshes
# sessions it created in the first cycle.
: "${CHURN:=100000}"
# New SUBSCRIBERS per second: the source-address window slides at this rate, so
# hosts arrive and, just as importantly, go quiet. This is the axis that makes a
# soak mean anything — port churn alone gives new sessions from hosts that are
# never idle, so subscriber records and port blocks are allocated once and held
# for the whole run, and the reclaim path never executes.
: "${SUB_CHURN:=1000}"

# ENGINE selects the device-under-test dataplane: teraplane (default) or
# vpp (nat44-ed). The generator and sink are always Teraplane's teractl; only
# the DUT changes. The forwarded-rate measurement (measure_router) reads the DUT
# NIC's hardware phy counters, so it is identical for both — the whole point of
# the A/B is one method measuring one thing.
: "${ENGINE:=teraplane}"
if [[ "$ENGINE" == vpp ]]; then
    # shellcheck disable=SC1091
    . "$HERE/lib-vpp.sh"
fi

# Connection multiplexing is load-bearing for the soak, not a nicety. Sampling
# the DUT costs roughly eighteen round trips (measure, rss, pprof, session stats,
# six state reads, log stats, collector, and a disk check per host), and with
# password auth each fresh connection is seconds rather than milliseconds. The
# five-minute dry run managed four samples instead of thirty, so every number was
# smeared across a minute of wall clock.
#
# One master per host, reused by every later call, closed by rig_down.
SSH_MUX_DIR=${SSH_MUX_DIR:-/tmp/cgnat-ssh-mux}
mkdir -p "$SSH_MUX_DIR" 2>/dev/null
SSH_OPTS="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o LogLevel=ERROR -o ControlMaster=auto -o ControlPath=$SSH_MUX_DIR/%r@%h:%p -o ControlPersist=300"
rsh() { local host=$1; shift; sshpass -p "$RIG_PASS" ssh $SSH_OPTS "$RIG_USER@$host" "$@"; }
rcp() { sshpass -p "$RIG_PASS" scp $SSH_OPTS "$1" "$RIG_USER@$2:$3"; }

router() { rsh "$RIG_ROUTER" "$@"; }
gen()    { rsh "$RIG_GEN" "$@"; }
sink()   { rsh "$RIG_SINK" "$@"; }

say()  { printf '\033[1;36m== %s ==\033[0m\n' "$*" >&2; }
info() { printf '  .... %s\n' "$*" >&2; }
warn() { printf '\033[1;33m  WARN %s\033[0m\n' "$*" >&2; }

# build_and_push compiles the daemon and CLI here and copies them to all three
# boxes, so every run measures the tree it was launched from.
build_and_push() {
    say "building and pushing binaries"
    ( cd "$REPO" && go build -o /tmp/cgnat-teraplane ./cmd/teraplane && go build -o /tmp/cgnat-teractl ./cmd/teractl ) || return 1
    local commit
    commit=$(cd "$REPO" && git rev-parse --short HEAD 2>/dev/null || echo nogit)
    info "commit $commit"
    # Stop anything still holding the binaries open: scp onto a running
    # executable fails with ETXTBSY, and the failure reads like a permissions
    # problem rather than "the last run is still going".
    for h in "$RIG_ROUTER" "$RIG_GEN" "$RIG_SINK"; do
        rsh "$h" 'sudo pkill -f "^/tmp/teraplane " 2>/dev/null; sudo pkill -f "/tmp/teractl traffic" 2>/dev/null; true'
    done
    sleep 1
    for h in "$RIG_ROUTER" "$RIG_GEN" "$RIG_SINK"; do
        rsh "$h" 'rm -f /tmp/teractl'
        rcp /tmp/cgnat-teractl "$h" /tmp/teractl >/dev/null || return 1
        rsh "$h" 'chmod +x /tmp/teractl'
    done
    if [[ "$ENGINE" == vpp ]]; then
        info "engine=vpp: DUT runs the installed VPP, not teraplane (not pushed)"
        return 0
    fi
    router 'sudo rm -f /tmp/teraplane'
    rcp /tmp/cgnat-teraplane "$RIG_ROUTER" /tmp/teraplane >/dev/null || return 1
    router 'chmod +x /tmp/teraplane'
}

# --- engine dispatch --------------------------------------------------------
# run.sh calls these; each forwards to the teraplane or vpp implementation. The
# teraplane versions are the existing functions below; the vpp versions live in
# lib-vpp.sh.

dut_configure() { # mode
    if [[ "$ENGINE" == vpp ]]; then vpp_configure "$1"; else router_conf "$(teraplane_nat_section "$1")"; fi
}
dut_start() { # mode (used only to assert the NAT actually bound)
    if [[ "$ENGINE" == vpp ]]; then
        local up; up=$(vpp_start)
        if [[ "$up" == *up* ]] && ! vpp_assert_nat "${1:-plain}" >&2; then
            echo "DOWN: nat not bound"; return 0
        fi
        echo "$up"
    else
        router_start
    fi
}
dut_stop() {
    if [[ "$ENGINE" == vpp ]]; then vpp_stop; else router 'sudo pkill -f "^/tmp/teraplane " 2>/dev/null; true' >/dev/null; fi
}
# dut_session_stats prints: sess_active sess_created out_of_ports ports_used pool_addrs
dut_session_stats() {
    if [[ "$ENGINE" == vpp ]]; then vpp_session_stats; else teraplane_session_stats; fi
}
dut_rss() {
    if [[ "$ENGINE" == vpp ]]; then vpp_rss; else router_rss; fi
}

# vlan_up creates a tagged subinterface with an address, idempotently.
vlan_up() { # host vlan addr
    rsh "$1" "sudo ip link add link $RIG_NIC name vlan.$2 type vlan id $2 2>/dev/null;
              sudo ip link set vlan.$2 up;
              sudo ip addr flush dev vlan.$2 2>/dev/null;
              sudo ip addr add $3 dev vlan.$2 2>/dev/null; true"
}

# push_script writes a file to a remote host and VERIFIES it arrived intact.
#
# Every remote script in this harness used a plain `cat > /tmp/x` as the login
# user. /tmp is sticky and these paths are often root-owned from an earlier run
# under sudo, so the write fails with Permission denied -- and the caller then
# runs the PREVIOUS version of the script. That is how /tmp/cgnat.conf made every
# commit-under-traffic assertion vacuous, and the same pattern controls the DUT's
# start flags and the generator's pps, flow count and churn rate. A stale traffic
# script means the run measures a load nobody chose while reporting the one they
# asked for.
#
# Write through sudo, then compare checksums. A write that did not happen fails
# the caller instead of quietly changing what the test is.
push_script() { # <host> <remote-path>   (content on stdin)
    local host=$1 path=$2 tmp want got
    tmp=$(mktemp) || return 1
    cat > "$tmp"
    want=$(md5sum < "$tmp" | cut -d' ' -f1)
    # scp, not stdin-over-ssh: sshpass -p allocates a pty for the password
    # prompt and stdin does not reach the remote command, so `tee` received
    # nothing and the OLD file survived -- which the checksum below caught.
    rcp "$tmp" "$host" "/tmp/.push.$$" >/dev/null 2>&1
    rsh "$host" "sudo cp /tmp/.push.$$ '$path' && sudo chmod 0644 '$path' && rm -f /tmp/.push.$$" >/dev/null 2>&1
    got=$(rsh "$host" "md5sum < $path 2>/dev/null | cut -d' ' -f1" 2>/dev/null)
    rm -f "$tmp"
    if [ "$want" != "$got" ]; then
        printf 'FATAL %s:%s was not written (want %s, got %s)\n' \
            "$host" "$path" "${want:0:8}" "${got:0:8}" >&2
        return 1
    fi
}

mac_of() { rsh "$1" "cat /sys/class/net/$2/address"; }

# nic_prep applies the DUT NIC settings BOTH engines run under, so the A/B is
# fair — one NIC configuration, measured the same way.
#
#   * rx_striding_rq stays ON (the driver default). The kernel suggests turning
#     it off for AF_XDP ("Expected slowdown with XSK frame size 2304"), but on
#     this mlx5 driver striding-off does not merely slow XSK zero-copy RX — it
#     BREAKS it: the NIC counts every frame received at phy, drops none, and
#     delivers none to any XSK. Both teraplane and VPP received exactly nothing
#     with striding off. Do not "optimize" this again.
#   * A stale XDP program from a killed dataplane blackholes all traffic the
#     same way (phy rx climbs, nothing delivered); detach it.
#   * hugepages: VPP's af_xdp UMEM + buffer pool needs more than the 2 GB the
#     box boots with; 12 GB is ample on a 755 GB box. Inert for teraplane.
#
# A reboot resets these, so this runs every time (idempotent).
nic_prep() {
    say "preparing the DUT NIC (vlan-filter off, striding-rq on, xdp detached, hugepages)"
    # rx-vlan-filter off is LOAD-BEARING. The test traffic is VLAN-tagged and
    # the DUT has no VLAN netdevs (the dataplane binds the raw NIC), so with
    # the filter on the NIC counts every frame at phy and then silently drops
    # it — no discard counter, no queue delivery, nothing for any AF_XDP
    # consumer. A reboot re-enables the filter, which once turned every row of
    # a sweep into "offered 96, forwarded 0.00" with zero errors anywhere.
    # rxvlan (rx-vlan-offload) off is equally load-bearing. With it on, the NIC
    # STRIPS the 802.1Q tag before the dataplane sees the frame, so VLAN-tagged
    # test traffic arrives untagged: VPP counted it on the parent interface and
    # blackholed it (no route), forwarding 0 while burning 99% CPU. Both
    # dataplanes need the tag intact to demux inside/outside.
    router "sudo ethtool -K $RIG_NIC rx-vlan-filter off 2>/dev/null;
            sudo ethtool -K $RIG_NIC rxvlan off 2>/dev/null;
            sudo ethtool --set-priv-flags $RIG_NIC rx_striding_rq on 2>/dev/null;
            sudo ip link set dev $RIG_NIC xdp off 2>/dev/null; true"
    router 'echo 6144 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages >/dev/null 2>&1; true'
    local vf vo sr
    vf=$(router "ethtool -k $RIG_NIC 2>/dev/null | awk '/^rx-vlan-filter/{print \$2}'")
    vo=$(router "ethtool -k $RIG_NIC 2>/dev/null | awk '/^rx-vlan-offload/{print \$2}'")
    sr=$(router "sudo ethtool --show-priv-flags $RIG_NIC 2>/dev/null | awk '/striding/{print \$3}'")
    info "rx-vlan-filter=$vf, rx-vlan-offload=$vo (both must be off), rx_striding_rq=$sr (on)"
}

# rig_up prepares the fabric: VLANs on generator and sink, nothing on the
# router (teraplane binds its NIC directly through AF_XDP).
rig_up() {
    say "preparing the rig"
    gen  "sudo ip link set $RIG_NIC up"
    sink "sudo ip link set $RIG_NIC up"
    router "sudo ip link set $RIG_NIC up"
    nic_prep
    vlan_up "$RIG_GEN" "$RIG_VLAN_IN" "$GEN_ADDR"
    vlan_up "$RIG_SINK" "$RIG_VLAN_OUT" "$SINK_ADDR"
    # The sink runs AF_XDP on the same NIC, which takes those queues' traffic
    # before the kernel sees it — so it never answers ARP, and the router would
    # drop everything as arp-pending. Pin the next hop statically: this is a
    # benchmark, and address resolution is not what it measures.
    SINK_MAC=$(mac_of "$RIG_SINK" "vlan.$RIG_VLAN_OUT")
    export SINK_MAC
    info "next hop $DST_IP pinned to $SINK_MAC"
    # The generator needs a route for the return traffic it will never see, and
    # the sink needs to not answer for the NAT public address (we count frames,
    # we do not terminate them).
    info "generator vlan.$RIG_VLAN_IN, sink vlan.$RIG_VLAN_OUT"
}

# teach_switch makes the sink transmit, so the fabric learns which port its MAC
# is on. This is not cosmetic. The sink receives through AF_XDP and otherwise
# never transmits, so the switch never learns its MAC, floods every frame the
# router forwards back out of every port — including the router's own — and the
# router receives its own output, translates it again, and forwards it again.
# The first run of this harness measured 151 Mpps "forwarded" from a generator
# offering 95: that was the loop, not the dataplane.
teach_switch() {
    sink "ping -c 3 -W 1 -I vlan.$RIG_VLAN_OUT ${ROUTER_OUT%/*} >/dev/null 2>&1;
          arping -c 3 -w 1 -I vlan.$RIG_VLAN_OUT ${ROUTER_OUT%/*} >/dev/null 2>&1; true"
}

# ssh_mux_close drops the multiplexed masters, so a run does not leave sockets
# behind for the next one to inherit in an unknown state.
ssh_mux_close() {
    local h
    for h in "$RIG_ROUTER" "$RIG_GEN" "$RIG_SINK"; do
        sshpass -p "$RIG_PASS" ssh $SSH_OPTS -O exit "$RIG_USER@$h" 2>/dev/null || true
    done
}

rig_down() {
    say "tearing down"
    dut_stop
    gen    'sudo pkill -f "teractl traffic"; true'
    sink   'sudo pkill -f "teractl traffic"; true'
    ssh_mux_close
}

# router_conf writes a teraplane config on the router. $1 is the NAT section.
router_conf() { # nat-section
    local nat="$1"
    push_script "$RIG_ROUTER" /tmp/cgnat.conf <<CONF
system { hostname cgnat-dut; }
interfaces {
    $RIG_NIC {
        driver afxdp;
        queues $RIG_QUEUES;
        vlan $RIG_VLAN_IN  { address $ROUTER_IN;  nat inside;  }
        vlan $RIG_VLAN_OUT { address $ROUTER_OUT; nat outside; }
    }
}
$nat
routing {
    table main {
        route 0.0.0.0/0 { next-hop $DST_IP; }
    }
    neighbor $DST_IP $SINK_MAC;
}
CONF
}

# router_start launches teraplane and waits for its socket.
#
# The daemon is started from a script file rather than an inline ssh command:
# a backgrounded multi-line command sent as an ssh argument does not reliably
# survive the connection closing, and the failure is silent (no process, no
# log). setsid with stdin from /dev/null detaches it properly.
# router_start launches the daemon. DUT_EXTRA_FLAGS is passed through so a soak
# can add -debug-addr (net/http/pprof, the only source of heap/GC/goroutine
# numbers — /metrics carries no Go runtime families) and -log-level warn (which
# silences the one Info line the management API logs per request, and a soak
# polls it every ten seconds for an hour).
router_start() {
    push_script "$RIG_ROUTER" /tmp/start-dut.sh <<EOS || return 1
sudo pkill -f "^/tmp/teraplane " 2>/dev/null
# WAIT for the old daemon to actually be gone, rather than sleeping and hoping.
#
# pkill only delivers SIGTERM. A shutting-down teraplane takes about a second to
# finish — it drains the attribution log, releases every live block, stops 48
# workers and detaches AF_XDP — and its cleanup removes the management socket and
# tears down the NIC queues. Start the replacement inside that window and the new
# daemon binds a socket the old one then deletes, and queues it then releases:
# the socket check passes, the harness reports "up", and the daemon is dead
# moments later with nothing in its log.
#
# That is exactly what happened when a run was launched after a previous one had
# been cut off mid-drain and left its daemon running. Cost of the fix: a poll.
# The \$ is deliberate: this heredoc is unquoted, so an unescaped substitution
# would run HERE and paste seq's newline-separated output into the remote script,
# which is a syntax error rather than a loop. The line below it already does this.
for i in \$(seq 1 100); do
    pgrep -x teraplane >/dev/null 2>&1 || break
    sleep 0.1
done
if pgrep -x teraplane >/dev/null 2>&1; then
    sudo pkill -KILL -f "^/tmp/teraplane " 2>/dev/null
    sleep 0.5
fi
sudo rm -f /tmp/cgnat.sock
sudo setsid /tmp/teraplane -config /tmp/cgnat.conf -socket /tmp/cgnat.sock -state-dir "" \
    ${DUT_EXTRA_FLAGS:-} >/tmp/teraplane.log 2>&1 </dev/null &  # expanded locally
for i in \$(seq 1 80); do [ -S /tmp/cgnat.sock ] && break; sleep 0.25; done
if [ -S /tmp/cgnat.sock ]; then echo up; else echo DOWN; tail -25 /tmp/teraplane.log; fi
EOS
    router 'bash /tmp/start-dut.sh'
}

# start_remote launches a long-running command on a remote box, detached.
# Same reason as router_start: a backgrounded command sent as an ssh argument
# does not survive the connection closing, silently.
start_remote() { # host name command...
    local host=$1 name=$2; shift 2
    push_script "$host" "/tmp/$name.sh" <<EOS || return 1
sudo pkill -f '/tmp/teractl traffic' 2>/dev/null
sleep 0.3
sudo setsid $* >/tmp/$name.json 2>/tmp/$name.err </dev/null &
echo started
EOS
    rsh "$host" "bash /tmp/$name.sh"
}

# start_traffic brings up the sink, then the generator, with the FULL argument
# set. Every caller gets the same wire shape; the second argument is for the
# flags a particular run varies (pacing, per-case churn), appended last so it
# wins over the defaults above.
#
# Returns non-zero if either side failed to launch. The soak's pilot has its own
# ceiling guard; the pressure run checks this directly, because a case that
# silently offered nothing is the exact failure this file was reorganised to
# make impossible.
start_traffic() { # <router-mac> <extra-generator-flags> <duration-seconds>
    local rmac=$1 extra=$2 dur=$3
    start_remote "$RIG_SINK" sink \
        "/tmp/teractl traffic sink $RIG_NIC -backend afxdp -queues $GEN_QUEUES" \
        "-duration ${dur}s -json" >/dev/null || return 1
    sleep 1
    start_remote "$RIG_GEN" gen \
        "/tmp/teractl traffic gen $RIG_NIC -backend afxdp -queues $GEN_QUEUES" \
        "-vlan $RIG_VLAN_IN -dst-mac $rmac -src-ip $GEN_SRC_BASE -dst-ip $DST_IP" \
        "-flows $SOAK_FLOWS -sport-scatter $SOAK_SCATTER -dst-scatter $DST_SCATTER -size $PKTSIZE" \
        "-proto $PROTO -new-flows-per-sec $CHURN -new-subscribers-per-sec $SUB_CHURN $extra" \
        "-duration ${dur}s -json" >/dev/null || return 1
}

# gen_procs counts live generator processes on the generator host. pkill
# returning success says a signal was delivered, not that the process is gone.
# pgrep -f matches full command lines, INCLUDING the shell this very check runs
# in — `bash -c 'pgrep -f "teractl traffic"'` contains the pattern, so it counts
# itself and never reports zero. That is the third time a self-matching pattern
# has cost time here. Match the process name exactly instead.
gen_procs() { gen 'pgrep -x teractl | wc -l' 2>/dev/null | tr -d " \r\n"; }

# stop_traffic stops the load and PROVES it stopped.
#
# The previous drain analysis rested on "traffic stopped" meaning no new sessions
# were entering the DUT, and that was never verified. A generator still cycling
# its tuple set holds a steady-state population that looks exactly like a drain
# that has stalled — flat to the sample, which is what the trace showed. So the
# transition is now observed rather than assumed: PIDs before, signal, PIDs
# after, escalate if any survive, and report what actually happened.
stop_traffic() {
    local before after
    before=$(gen_procs)
    gen  'sudo pkill -f "teractl traffic" 2>/dev/null; true' >/dev/null
    sink 'sudo pkill -f "teractl traffic" 2>/dev/null; true' >/dev/null
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        after=$(gen_procs)
        [ "${after:-1}" = 0 ] && break
        sleep 0.5
    done
    if [ "${after:-1}" != 0 ]; then
        warn "generator survived SIGTERM (${after} left); escalating to SIGKILL"
        gen  'sudo pkill -KILL -f "teractl traffic" 2>/dev/null; true' >/dev/null
        sink 'sudo pkill -KILL -f "teractl traffic" 2>/dev/null; true' >/dev/null
        sleep 1
        after=$(gen_procs)
    fi
    # ev() belongs to the soak; only call it when the caller defined it.
    if declare -F ev >/dev/null; then
        ev "traffic stop: generator processes ${before:-?} -> ${after:-?}"
    else
        info "traffic stop: generator processes ${before:-?} -> ${after:-?}"
    fi
    [ "${after:-1}" = 0 ]
}

rc() { router "sudo /tmp/teractl -socket /tmp/cgnat.sock $*"; }

# nat_json prints the router's NAT state as JSON.
nat_json() { rc -json show nat 2>/dev/null; }

# cpu_busy samples the router's CPU utilization over $1 seconds, as a
# percentage of ALL cores (so 100 means every core saturated).
cpu_busy() { # seconds
    router "S=\$(grep '^cpu ' /proc/stat); sleep $1; E=\$(grep '^cpu ' /proc/stat);
            python3 -c \"
import sys
s='''\$S'''.split()[1:]; e='''\$E'''.split()[1:]
s=[int(x) for x in s]; e=[int(x) for x in e]
dt=sum(e)-sum(s); idle=(e[3]+e[4])-(s[3]+s[4])
print(round(100.0*(dt-idle)/dt,1) if dt else 0.0)\""
}

# router_rss prints the daemon's resident memory in MB.
router_rss() {
    router "ps -o rss= -C teraplane 2>/dev/null | awk '{s+=\$1} END {printf \"%.0f\", s/1024}'"
}

# measure_router samples the device under test over a window, ON the router, so
# the elapsed time is the real one.
#
# This matters more than it sounds. Sampling a counter with one ssh call,
# sleeping locally, and sampling again divides by the nominal sleep while the
# real window also contains two ssh round trips — which inflated the first runs
# of this harness to 151 Mpps from a generator offering 95, and to a "170 Mpps"
# generator on a link whose 64-byte ceiling is 148.8. Numbers that exceed line
# rate are the measurement confessing, and they should never be published
# instead of chased.
#
# The forwarded/received counts come from the DUT NIC's own hardware phy
# counters (`rx_packets_phy`, `tx_packets_phy`), NOT from the dataplane's
# internal accounting. That is deliberate: it is the ONE measurement that is
# identical for Teraplane and VPP, so an A/B between them compares the same
# thing measured the same way. Because the DUT is router-on-a-stick on one
# physical port, rx_packets_phy is what was offered into the box and
# tx_packets_phy is what it forwarded back out. rx_discards_phy + rx_out_of_buffer
# are frames the NIC dropped before the dataplane saw them.
#
# Prints: fwd_mpps rx_mpps missed_mpps cpu_pct elapsed
measure_router() { # seconds
    # QUOTED heredoc: the body goes to the remote host verbatim, so it needs no
    # backslash escaping and cannot be mangled by local expansion. The NIC is
    # passed as an argument rather than interpolated, which is what let the old
    # escaped-inside-a-double-quoted-string form break the moment it moved out of
    # that string.
    push_script "$RIG_ROUTER" /tmp/measure.sh <<'MEOS' || return 1
DUR=$1
NIC=$2
nic() { ethtool -S $NIC 2>/dev/null | awk '
    /rx_packets_phy:/{rx=$2} /tx_packets_phy:/{tx=$2}
    /rx_discards_phy:/{d=$2} /rx_out_of_buffer:/{o=$2}
    END{print rx+0, tx+0, d+0, o+0}'; }
cpu() { awk '/^cpu /{idle=$5+$6; tot=0; for(i=2;i<=NF;i++) tot+=$i; print tot, idle}' /proc/stat; }

T0=$(date +%s.%N); read RX0 TX0 D0 O0 <<<"$(nic)"; read C0 I0 <<<"$(cpu)"
sleep $DUR
T1=$(date +%s.%N); read RX1 TX1 D1 O1 <<<"$(nic)"; read C1 I1 <<<"$(cpu)"

python3 -c "
t=float('$T1')-float('$T0')
fwd=($TX1-$TX0)/t/1e6
rx=($RX1-$RX0)/t/1e6
missed=max(0.0, (($D1-$D0)+($O1-$O0))/t/1e6)
dt=$C1-$C0; di=$I1-$I0
cpu=100.0*(dt-di)/dt if dt else 0.0
print(f'{fwd:.2f} {rx:.2f} {missed:.2f} {cpu:.1f} {t:.2f}')"
MEOS
    router "bash /tmp/measure.sh $1 $RIG_NIC"
}

# router_rss prints the daemon's resident memory in MB.
router_rss() {
    router "ps -o rss= -C teraplane 2>/dev/null | awk '{s+=\$1} END {printf \"%.0f\", s/1024}'"
}

# teraplane_nat_section prints the teraplane `nat { }` config block for a mode.
teraplane_nat_section() { # mode
    case $1 in
    plain) echo "" ;;
    masq)
        printf 'nat {\n    masquerade subs { from %s; to %s; }\n    timeouts { tcp-established 7440; udp 300; icmp 60; }\n}\n' \
            "$SUB_NET" "$NAT_PUBLIC" ;;
    cgnat)
        printf 'nat {\n    max-sessions %d;\n    pool public { prefix %s; }\n    cgnat subs {\n        from %s;\n        pool public;\n        max-sessions-per-subscriber %d;\n        max-ports-per-subscriber %d;\n    }\n    timeouts { tcp-established 7440; udp 300; icmp 60; }\n}\n' \
            "$MAX_SESSIONS" "$NAT_POOL" "$SUB_NET" "$SUB_MAX_SESSIONS" "$SUB_MAX_PORTS" ;;
    cgnat_log)
        # cgnat, plus dynamic port blocks and a live attribution exporter. The
        # A/B against `cgnat` is the forwarding cost of turning logging on.
        #
        # max-ports-per-subscriber is 512 here and effectively unlimited in the
        # `cgnat` mode above, and that difference does not affect the comparison:
        # the generator produces at most `scatter` source ports per source
        # address, which is 77 at the largest run, so neither limit ever binds.
        # It has to be set, because validation requires the cap to be reachable
        # in at most 8 blocks (8 x 128 = 1024).
        #
        # The collector is a real listener on the router's loopback. That keeps
        # the measurement independent of the management network while still
        # paying the full cost under test: encode a record, then a sendto per
        # datagram. Sending into a black hole instead would measure the failure
        # path, which is not the question.
        printf 'nat {\n    max-sessions %d;\n    pool public { prefix %s; }\n    cgnat subs {\n        from %s;\n        pool public;\n        max-sessions-per-subscriber %d;\n        max-ports-per-subscriber %d;\n        port-block-size %d;\n        block-idle-timeout %d;\n    }\n    timeouts { tcp-established 7440; udp 300; icmp 60; }\n    logging {\n        queue-depth %d;\n        interim-interval %d;\n        collector 127.0.0.1 { format ipfix; port %d; }\n    }\n}\n' \
            "$MAX_SESSIONS" "$NAT_POOL" "$SUB_NET" "$SUB_MAX_SESSIONS" \
            "$LOG_SUB_MAX_PORTS" "$LOG_BLOCK_SIZE" "$LOG_BLOCK_IDLE" \
            "$LOG_QUEUE_DEPTH" "$LOG_INTERIM" "$LOG_COLLECTOR_PORT" ;;
    esac
}

# start_collector runs a UDP sink on the router for the attribution export, so
# the exporter's sendto lands somewhere real. It counts what it receives, which
# is the cross-check that the records under measurement were actually produced.
start_collector() {
    router "pkill -f cgnat-collector 2>/dev/null; true"
    push_script "$RIG_ROUTER" /tmp/cgnat-collector.py <<'COL' || return 1
import socket, sys, signal
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
s.bind(('127.0.0.1', int(sys.argv[1])))
n = b = 0
def dump(*_):
    open('/tmp/cgnat-collector.count', 'w').write('%d %d' % (n, b))
    sys.exit(0)
signal.signal(signal.SIGTERM, dump)
while True:
    try:
        d, _ = s.recvfrom(65535)
    except Exception:
        break
    n += 1; b += len(d)
    if n % 500 == 0:
        open('/tmp/cgnat-collector.count', 'w').write('%d %d' % (n, b))
COL
    router "setsid python3 /tmp/cgnat-collector.py $LOG_COLLECTOR_PORT >/dev/null 2>&1 </dev/null & sleep 0.3"
}

stop_collector() {
    router "pkill -TERM -f cgnat-collector 2>/dev/null; sleep 0.3; true"
}

# dut_log_stats prints: emitted dropped sent failed blocks_live grid_used grid_cap
#
# Every one of these is CUMULATIVE, so a measurement window is the difference
# between two samples. Reading one sample and reporting it as the window's rate
# is how a benchmark ends up quoting the whole run's totals as a per-second
# figure.
dut_log_stats() {
    # Through rc, which supplies the sudo and the socket path. Hand-rolling the
    # invocation here silently returned the zero fallback for every field, which
    # is indistinguishable from "logging produced nothing" in the CSV.
    local j; j=$(rc -json show nat logging 2>/dev/null)
    printf '%s' "$j" | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
    cols=d.get('collectors') or []
    print(d.get('emitted',0), d.get('dropped',0),
          sum(c.get('sent',0) for c in cols), sum(c.get('failed',0) for c in cols),
          d.get('blocksLive',0), d.get('gridUsed',0), d.get('gridCap',0))
except Exception:
    print(0,0,0,0,0,0,0)" 2>/dev/null || echo "0 0 0 0 0 0 0"
}

# teraplane_session_stats prints: sess_active sess_created out_of_ports ports_used pool_addrs
teraplane_session_stats() {
    local nat; nat=$(nat_json)
    printf '%s' "$nat" | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
    pools=(d.get('sessions') or {}).get('pools') or []
    print(d.get('sessActive',0), d.get('sessCreated',0), d.get('outOfPorts',0),
          sum(x.get('portsUsed',0) for x in pools), len(pools))
except Exception:
    print(0,0,0,0,0)" 2>/dev/null || echo "0 0 0 0 0"
}

# gen_rate reports what the generator actually put on the wire, from its NIC's
# hardware counter — its own accounting under-reports with many queues.
gen_rate() { # seconds
    gen "A=\$(ethtool -S $RIG_NIC | awk '/tx_packets_phy:/{print \$2}'); T0=\$(date +%s.%N)
         sleep $1
         B=\$(ethtool -S $RIG_NIC | awk '/tx_packets_phy:/{print \$2}'); T1=\$(date +%s.%N)
         python3 -c \"print(round((\$B-\$A)/(float('\$T1')-float('\$T0'))/1e6, 2))\""
}

# verify_gate runs the DUT's own invariant walk and echoes its verdict (see
# consistency.sh).
#
# Several states, never two. A check that did not run must never render as clean:
# that is the same defect class every other gate in this harness exists to
# catch, and it is how a 60-minute certification passed on a store that was
# freeing the same slab index every lap.
verify_gate() {
    # The raw document is stashed from THIS call. The first version re-ran the
    # command to save evidence when it found violations, which means it saved a
    # DIFFERENT read: on the rig it reported 416 violations and then stored a
    # clean re-read, destroying the only copy of what it saw. Never re-read to
    # capture; capture what you read.
    # To a FILE, not a variable. verify_gate is called as vn=$(verify_gate),
    # which runs it in a command-substitution subshell, so a variable set here
    # never reaches the caller. Under `set -u` the caller then dies on an
    # unbound variable, which is what aborted a 30-minute rig soak at T+813s
    # the one time it mattered, taking the evidence with it.
    local out
    out=$(rc -json show nat consistency 2>/dev/null)
    printf '%s' "$out" > "${VERIFY_JSON:-/tmp/cgnat-verify-last.json}"
    printf '%s' "$out" | consistency_verdict
}

# no_key_taken fails if the router has counted a session-key-taken since it started. That is
# a fault of the router and no wall, so unlike the other reasons one is too many.
no_key_taken() { # <label>
    local n
    n=$(rc -json show nat 2>/dev/null | python3 -c '
import json, sys
print(next(f["count"] for f in json.load(sys.stdin)["failures"] if f["reason"] == "session-key-taken"))' 2>/dev/null)
    case "$n" in
        0)  ok "$1: no session-key-taken"; return 0 ;;
        "") bad "$1: session-key-taken COULD NOT BE READ" ;;
        *)  bad "$1: session-key-taken is $n, and has to be 0: that is a fault of the router" ;;
    esac
    return 1
}

# verify_at_rest is verify_gate for a DUT without traffic: its counts have to be compared.
verify_at_rest() {
    consistency_at_rest "${VERIFY_JSON:-/tmp/cgnat-verify-last.json}" rc -json show nat consistency
}

# verify_or_fail runs the walk with the traffic stopped and reports through the caller's
# ok/bad. Returns non-zero when the store is inconsistent, so a caller can stop early.
verify_or_fail() { # <label>
    local n; n=$(verify_at_rest)
    case "$n" in
        0) ok "$1: the session store agrees with itself"; return 0 ;;
        NO-COUNTS|COUNTS-OPEN)
            bad "$1: the traffic has stopped, and the store has not compared its counts ($n)"
            return 1 ;;
        INDEX-NOT-CHECKED)
            bad "$1: no violation found, but a part of the session index was not checked ($n)"
            return 1 ;;
        NOT-CHECKED|READ-FAILED|"")
            bad "$1: CONSISTENCY NOT MEASURED ($n) -- this is not a clean result"
            return 1 ;;
        *)  bad "$1: STORE INCONSISTENT -- $n invariant violations"
            head -c 4000 "${VERIFY_JSON:-/tmp/cgnat-verify-last.json}" >> "${OUT:-/dev/null}"
            return 1 ;;
    esac
}
