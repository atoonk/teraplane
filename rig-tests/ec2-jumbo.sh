#!/usr/bin/env bash
# Jumbo frames on a real NIC: Amazon ENA on the EC2 c6i pair, AF_XDP and DPDK.
#
# The synthetic labs (440-449) prove the forwarding semantics on veth and
# vhost-user; what they cannot prove is that a 9000-byte frame survives a
# physical NIC's RX and TX paths under each driver: AF_XDP multi-buffer
# (native if ENA attaches at mtu 9001, generic if it refuses -- measured, not
# assumed) and DPDK net_ena with 16 KiB mbufs. Both boxes have one data ENI
# (`ens6`, 0000:00:06.0, already mtu 9001) and one management ENI that
# carries this ssh session; the management interface is NEVER named here,
# and the wrappers refuse any command that names it (`refuse` below).
#
# A runs teraplane; B stays on the kernel driver and is the peer: 8972-byte
# `ping -M do` proves in-graph RX+TX of a jumbo, and `teractl traffic gen
# -size 9000` routed through A to a static neighbor proves rx == tx with no
# truncation (tx bytes / tx packets stays at the frame size), against the
# same run at 1500 for pps and Gbps. The VPC drops any source IP that is not
# the sending ENI's, so the generator uses B's own address with one flow.
#
# Usage: SSHPASS=... [A=root@a B=root@b] bash rig-tests/ec2-jumbo.sh [afxdp|dpdk|mixed|all]
#   BIN=/root/tp/teraplane-j BIN_DPDK=/root/tp/teraplane-j-dpdk RC=/root/tp/teractl-j
#   are the binaries already on the boxes (built there from a vendored tree:
#   Amazon Linux's go, `GOFLAGS=-mod=vendor`, `-tags dpdk` for the second).
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
AIP=${AIP:-10.0.2.132}
BIP=${BIP:-10.0.2.196}
DEV=ens6
PCI=0000:00:06.0
BIN=${BIN:-/root/tp/teraplane-j}
BIN_DPDK=${BIN_DPDK:-/root/tp/teraplane-j-dpdk}
RC=${RC:-/root/tp/teractl-j}
SOCK=/root/tp/j.sock
GEN_SECS=${GEN_SECS:-10}
ARM=${1:-all}
: "${SSHPASS:?export SSHPASS=<password>}"
SSH="sshpass -e ssh -q -o StrictHostKeyChecking=no -o ConnectTimeout=8"

pass=0; fail=0
ok()   { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad()  { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
info() { echo "  .... $*"; }
sec()  { echo -e "\n\033[1;36m== $* ==\033[0m"; }
# refuse: the management ENI is never named, in any command, on either box.
refuse() { case "$*" in *ens5*|*00:05.0*|*"00:05"*) echo "REFUSED: a command named the management interface: $*" >&2; exit 99;; esac; }
a() { refuse "$*"; $SSH "$A" "$@"; }
b() { refuse "$*"; $SSH "$B" "$@"; }
ash() { local s; s=$(cat); refuse "$s"; printf '%s\n' "$s" | $SSH "$A" bash -s; }
bsh() { local s; s=$(cat); refuse "$s"; printf '%s\n' "$s" | $SSH "$B" bash -s; }

# The state of every interface that is not the data port, before and after:
# proof the run touched nothing else (compared at the end).
other_ifaces() { $SSH "$1" "ip -br addr | grep -v '^$DEV ' ; ip -br link | grep -v '^$DEV '"; }

sec "preflight"
AMAC=$(a "cat /sys/class/net/$DEV/address"); BMAC=$(b "cat /sys/class/net/$DEV/address")
[ -n "$AMAC" ] && [ -n "$BMAC" ] && ok "A $DEV $AMAC, B $DEV $BMAC" || { bad "cannot read the data ports"; exit 1; }
for h in A B; do
    m=$($( [ $h = A ] && echo a || echo b ) "cat /sys/class/net/$DEV/mtu")
    [ "$m" = 9001 ] && ok "$h $DEV mtu 9001" || bad "$h $DEV mtu $m, want 9001"
done
a "test -x $BIN && test -x $RC" && ok "A has $BIN and $RC" || { bad "A lacks $BIN / $RC"; exit 1; }
b "test -x $RC" && ok "B has $RC" || { bad "B lacks $RC"; exit 1; }
b "ping -c 3 -i 0.2 -W 1 -M do -s 8972 $AIP >/dev/null" && ok "B -> A kernel-to-kernel 9000-byte ping (the VPC carries jumbo)" || bad "kernel-to-kernel jumbo ping fails; nothing below can pass"
OTHER_A_BEFORE=$(other_ifaces "$A"); OTHER_B_BEFORE=$(other_ifaces "$B")

# ---------------------------------------------------------------------------
# stop_teraplane: end the daemon; its close restores the netdev MTU (raise-only,
# so ens6 stays at 9001) and detaches the XDP program.
stop_teraplane() { a "pkill -f 'teraplane-j.* -config /root/tp/j[.]conf' 2>/dev/null; sleep 2; rm -f $SOCK; true" >/dev/null 2>&1; }

# start_teraplane <binary> <driver-stanza> [system-options] [extra-blocks]: writes the config
# on A and starts the daemon detached under a hard timeout (so a lost session
# never leaves it holding the NIC). Prints the open lines from the log.
start_teraplane() {
    local bin="$1" stanza="$2"
    stop_teraplane
    ash <<EOS
cat > /root/tp/j.conf <<CONF
system { hostname ec2jumbo; $3 }
interfaces { $stanza }
${4:-}
routing {
    neighbor 10.0.2.99 02:00:00:00:00:99;
    table main { route 198.51.100.0/24 { next-hop 10.0.2.99; } }
}
CONF
rm -f $SOCK
setsid timeout -k 5 600 $bin -config /root/tp/j.conf -socket $SOCK -state-dir '' -log-level info > /root/tp/j.log 2>&1 < /dev/null &
for i in \$(seq 1 40); do [ -S $SOCK ] && break; sleep 0.5; done
[ -S $SOCK ] && echo DAEMON-UP || { echo DAEMON-FAILED; tail -5 /root/tp/j.log | cut -c1-400; }
EOS
}

# ifstate: the data port's row of `show interfaces -json` as
# "rx tx rxBytes txBytes rxOversize txOversize txDrops rxDrops rxNicDrops".
ifstate() {
    ash <<EOS
$RC -socket $SOCK -json show interfaces 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin); ifs=d.get("result",d) if isinstance(d,dict) else d
for i in ifs:
    if i.get("name") in ("$DEV","dp0"):
        print(i.get("rxPackets",0),i.get("txPackets",0),i.get("rxBytes",0),i.get("txBytes",0),
              i.get("rxOversize",0),i.get("txOversize",0),i.get("txDrops",0),i.get("rxDrops",0),i.get("rxNicDrops",0))
'
EOS
}

# ena_tx_cnt/ena_rx_cnt: ENA's own per-queue counters, summed (the NIC's
# view; independent of anything in this code).
ena_sum() { $SSH "$1" "ethtool -S $DEV 2>/dev/null | awk -v k=$2 '\$1 ~ \"^queue_[0-9]+_\" k \":\" {s+=\$2} END {print s+0}'"; }

# gen_run <label> <size>: traffic from B routed through A to the static
# neighbor; asserts rx == tx on A (within the pings/ARP that also flow),
# tx bytes / tx packets == size (no truncation on either side), no
# oversize/drop counters, and reports pps / Gbps.
gen_run() {
    local label="$1" size="$2"
    local s0 s1 e0 e1 g
    s0=$(ifstate); e0=$(ena_sum "$B" tx_cnt)
    g=$(b "$RC traffic gen $DEV -backend afpacket -workers 2 -dst-mac $AMAC -dst-ip 198.51.100.1 -src-ip $BIP -flows 1 -sport-scatter 64 -size $size -duration ${GEN_SECS}s 2>&1 | tail -3")
    sleep 1
    s1=$(ifstate); e1=$(ena_sum "$B" tx_cnt)
    python3 - "$label" "$size" "$GEN_SECS" "$s0" "$s1" "$e0" "$e1" <<'PY' && ok "[$label] $size-byte frames: rx == tx on A, no truncation, no drops" || bad "[$label] $size-byte run: see the numbers above"
import sys
label,size,secs=sys.argv[1],int(sys.argv[2]),float(sys.argv[3])
s0=list(map(int,sys.argv[4].split())); s1=list(map(int,sys.argv[5].split()))
e0,e1=int(sys.argv[6]),int(sys.argv[7])
d=[b-a for a,b in zip(s0,s1)]
rx,tx,rxb,txb,rxo,txo,txd,rxd,nic=d
sent=e1-e0
avg=txb/tx if tx else 0
print(f"  .... [{label}] B sent {sent} (ENA tx_cnt); A rx {rx} tx {tx} ({rx/secs/1e6:.3f} Mpps, {rxb*8/secs/1e9:.2f} Gbit/s in); tx bytes/pkt {avg:.1f}; "
      f"rx-oversize {rxo} tx-oversize {txo} tx-drops {txd} rx-drops {rxd} nic-drops {nic}")
bad = rx==0 or abs(rx-tx)>64 or abs(avg-size)>1 or rxo or txo or txd or rxd or nic
sys.exit(1 if bad else 0)
PY
    echo "$g" | sed 's/^/  gen: /'
}

# arm_checks <label>: the in-graph tests once a daemon is up.
arm_checks() {
    local label="$1"
    sec "[$label] 9000-byte ping: RX and TX of a jumbo through the graph's echo"
    local p
    p=$(b "ping -c 20 -i 0.2 -W 1 -M do -s 8972 $AIP | tail -2 | head -1")
    info "$p"
    grep -q " 0% packet loss" <<<"$p" && ok "[$label] 20/20 8972-byte echoes (IP 9000) answered by the graph" || bad "[$label] jumbo ping: $p"
    p=$(b "ping -c 20 -i 0.2 -W 1 -M do -s 1472 $AIP | tail -2 | head -1")
    grep -q " 0% packet loss" <<<"$p" && ok "[$label] 20/20 1472-byte echoes answered" || bad "[$label] 1500 ping: $p"
    # Exactly the MTU: 9001 - 20 - 8 = 8973 bytes of ICMP payload is an IP
    # packet of 9001 bytes, the largest the port may carry; one byte more
    # cannot leave B (its own mtu is 9001), so the boundary is probed from
    # below only.
    p=$(b "ping -c 20 -i 0.2 -W 1 -M do -s 8973 $AIP | tail -2 | head -1")
    info "$p"
    grep -q " 0% packet loss" <<<"$p" && ok "[$label] 20/20 echoes at exactly the MTU (IP 9001)" || bad "[$label] exact-MTU ping: $p"
    local st; st=$(ifstate); info "[$label] port counters after the pings: $st"
    [ "$(cut -d' ' -f5-9 <<<"$st")" = "0 0 0 0 0" ] && ok "[$label] no oversize, drop or NIC-drop counters after the jumbo pings" || bad "[$label] counters moved: $st"
    sec "[$label] routed 9000-byte stream from B, against 1500"
    gen_run "$label" 9000
    gen_run "$label" 1500
    st=$(ifstate); info "[$label] port counters at the end: $st"
    a "grep -iE 'panic|oversize|error' /root/tp/j.log | grep -v wgconn | head -3 | cut -c1-200"
}

# ---------------------------------------------------------------------------
if [ "$ARM" = afxdp ] || [ "$ARM" = all ]; then
    sec "AF_XDP arm: native multi-buffer attach at mtu 9001, or generic if ENA refuses"
    r=$(start_teraplane "$BIN" "$DEV { driver afxdp; queues 4; mtu 9001; address $AIP/24; }" "")
    echo "$r" | sed 's/^/  /'
    MODE=""
    if grep -q DAEMON-UP <<<"$r"; then
        MODE=$(a "ip link show $DEV | grep -oE 'xdp[a-z]*' | head -1")
        info "attached as: ${MODE:-none}  ($(a "ethtool -l $DEV | tail -1 | tr -s '\t' ' '"))"
        # ENA declines a native program above its 3502-byte XDP limit and
        # go-afxdp falls back to generic on its own; the kernel says why.
        info "kernel: $(a "dmesg | grep -E '$DEV: Failed to set xdp program' | tail -1 | cut -c1-200")"
        ok "AF_XDP opened at mtu 9001 (kernel program mode: $MODE)"
    else
        info "native open failed: $(a "grep -iE 'error|refused|failed' /root/tp/j.log | grep -v wgconn | head -2 | cut -c1-300")"
        info "retrying with 'generic;' (skb path, multi-buffer via XDP_USE_SG)"
        r=$(start_teraplane "$BIN" "$DEV { driver afxdp; queues 4; mtu 9001; address $AIP/24; generic; }" "")
        echo "$r" | sed 's/^/  /'
        if grep -q DAEMON-UP <<<"$r"; then
            MODE=$(a "ip link show $DEV | grep -oE 'xdp[a-z]*' | head -1")
            ok "AF_XDP opened at mtu 9001 in generic mode (kernel program mode: $MODE)"
        else
            bad "AF_XDP cannot open $DEV at mtu 9001 in either mode"
        fi
    fi
    if [ -n "$MODE" ]; then
        a "grep -E 'in-place|multi-buffer|afxdp' /root/tp/j.log | grep -v wgconn | head -4 | cut -c1-220" | sed 's/^/  log: /'
        arm_checks "afxdp/$MODE"
    fi
    stop_teraplane
    m=$(a "cat /sys/class/net/$DEV/mtu"); x=$(a "ip link show $DEV | grep -c xdp")
    [ "$m" = 9001 ] && [ "$x" = 0 ] && ok "after the AF_XDP arm: $DEV back on the kernel at mtu 9001, no XDP program" || bad "after AF_XDP: mtu $m, xdp lines $x"
fi

if [ "$ARM" = dpdk ] || [ "$ARM" = all ]; then
    sec "DPDK arm: vfio-pci (noiommu, IOVA=PA) with 16 KiB frames at mtu 9001"
    # Bind order matters on this platform (RESULTS-DPDK.md): noiommu after
    # the module loads, before the bind. --force: the device carries a route
    # (it is the box's data ENI), which devbind otherwise declines to take.
    # Hugepages are whatever the box has (the jumbo tier's 16 KiB frames
    # make the mempool four times the 4 KiB tier's; reported, not changed).
    r=$(ash <<EOS
modprobe vfio-pci 2>/dev/null; echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
grep -E "HugePages_(Total|Free)|Hugepagesize|^Hugetlb" /proc/meminfo | tr -s ' ' | paste -sd' '
/usr/local/bin/dpdk-devbind.py --force --bind=vfio-pci $PCI 2>&1 | tail -1
/usr/local/bin/dpdk-devbind.py -s | grep -E "$PCI" | head -1
EOS
)
    echo "$r" | sed 's/^/  /'
    grep -q "drv=vfio-pci" <<<"$r" && ok "$PCI bound to vfio-pci" || bad "bind: $r"
    r=$(start_teraplane "$BIN_DPDK" "dp0 { driver dpdk; queues 4; mtu 9001; address $AIP/24; dpdk { device $PCI; } }" "")
    echo "$r" | sed 's/^/  /'
    if grep -q DAEMON-UP <<<"$r"; then
        line=$(a "grep 'dpdk via packetio' /root/tp/j.log | head -1 | cut -c1-400")
        info "$line"
        grep -q "frame_size=16384" <<<"$line" && ok "net_ena opened with 16 KiB frames" || bad "expected frame_size=16384: $line"
        grep -q "driver=net_ena" <<<"$line" && grep -q "link_up=true" <<<"$line" && ok "net_ena link up" || bad "net_ena not up"
        mtu=$(a "$RC -socket $SOCK -json show interfaces | python3 -c 'import json,sys; d=json.load(sys.stdin); ifs=d.get(\"result\",d) if isinstance(d,dict) else d; print([i.get(\"mtu\") for i in ifs if i.get(\"name\")==\"dp0\"])'")
        info "dp0 mtu: $mtu"
        [ "$mtu" = "[9001]" ] && ok "dp0 runs at mtu 9001 (the PMD took it: no dpdkMTUCap retry in the log)" || bad "dp0 mtu: $mtu"
        # The pool tier's ceiling is 9262; ENA's own maximum is 9001, so the
        # PMD refuses the first configure and the runner reopens at the
        # interface's mtu (the documented "a commit cannot now raise" path).
        # Either outcome is right; what is not is a narrowed interface.
        w=$(a "grep 'would not open at the pool tier' /root/tp/j.log | grep -oE 'mtu=[0-9]+ max_mtu=[0-9]+' | head -1")
        if [ -z "$w" ]; then ok "the PMD took the pool tier's MTU ceiling at open"
        elif [ "${w%% *}" = "mtu=9001" ]; then ok "the PMD refused the tier ceiling and the runner reopened at the interface's mtu 9001 ($w)"
        else bad "the reopen narrowed the interface: $w"; fi
        arm_checks "dpdk"
    else
        bad "DPDK daemon did not start"
        a "grep -iE 'error|dpdk' /root/tp/j.log | grep -v wgconn | head -5 | cut -c1-300" | sed 's/^/  /'
    fi
    stop_teraplane
    sec "restore $DEV to the ena driver"
    r=$(ash <<EOS
/usr/local/bin/dpdk-devbind.py --bind=ena $PCI 2>&1 | tail -1
sleep 2; systemctl restart systemd-networkd; sleep 6
ip link set $DEV mtu 9001 2>/dev/null; ip link set $DEV up
for i in \$(seq 1 20); do ip -br addr show $DEV | grep -q "$AIP" && break; sleep 1; done
ip -br addr show $DEV; cat /sys/class/net/$DEV/mtu
/usr/local/bin/dpdk-devbind.py -s | grep -E "$PCI" | head -1
EOS
)
    echo "$r" | sed 's/^/  /'
    grep -q "drv=ena" <<<"$r" && grep -q "$AIP" <<<"$r" && ok "$DEV back on ena with $AIP" || bad "restore: $r"
    b "ping -c 3 -i 0.2 -W 2 -M do -s 8972 $AIP >/dev/null" && ok "B -> A kernel jumbo ping again after the restore" || bad "kernel jumbo ping after the restore"
fi

# ---------------------------------------------------------------------------
# mixed: ens6 at 9001 (AF_XDP, multi-buffer) next to a 1500-byte veth
# (afpacket) in the same daemon -- the jumbo pool tier hosting a 1500 port,
# and a real NIC's jumbo feeding a narrower egress. The VPC's source/dest
# check refuses a routed veth subnet, so the veth host sits behind source
# NAT on ens6: its flows leave as A's own address, and B's 9000-byte replies
# meet the 1500 egress, so A's Frag Needed has to be translated back through
# the NAT before B can learn the path MTU. Runs after the DPDK restore.
if [ "$ARM" = mixed ] || [ "$ARM" = all ]; then
    sec "mixed arm: $DEV afxdp mtu 9001 + veth vx0 afpacket mtu 1500, veth host NATed behind $AIP"
    VNET=192.168.77.0/24; VGW=192.168.77.1; VHOST=192.168.77.10
    mixed_teardown() {
        a "ip netns del h1 2>/dev/null; ip link del vx0 2>/dev/null; true" >/dev/null 2>&1
        # [.] keeps pkill from matching the shell running this very line
        # (its own argv carries the pattern), which returns 0 and hides a
        # responder that outlived the previous run.
        b "pkill -f 'e2e-udp-responder[.]py' 2>/dev/null; pkill -x iperf3 2>/dev/null; ip route flush cache; true" >/dev/null 2>&1
    }
    mixed_teardown
    ash <<EOS >/dev/null
ip link add vx0 numrxqueues 4 numtxqueues 4 type veth peer name vx1 numrxqueues 4 numtxqueues 4
ip netns add h1; ip link set vx1 netns h1
ip link set vx0 mtu 1500 up
ip netns exec h1 ip link set lo up
ip netns exec h1 ip link set vx1 mtu 1500 up
ip netns exec h1 ip addr add $VHOST/24 dev vx1
ip netns exec h1 ip route add default via $VGW
EOS
    a "ip -br link show vx0 | grep -q UP && ip netns exec h1 ip -br addr show vx1 | grep -q $VHOST" && ok "veth vx0/vx1 at mtu 1500, host $VHOST in netns h1" || bad "veth setup"
    r=$(start_teraplane "$BIN" "$DEV { driver afxdp; queues 4; mtu 9001; address $AIP/24; nat outside; }
    vx0 { driver afpacket; mtu 1500; address $VGW/24; nat inside; }" "" \
        "nat { pool ownip { prefix $AIP/32; } cgnat vhost { from $VNET; pool ownip; } timeouts { udp 120; icmp 60; } }")
    echo "$r" | sed 's/^/  /'
    if grep -q DAEMON-UP <<<"$r"; then
        ok "daemon up with afxdp $DEV (9001) and afpacket vx0 (1500) side by side"
        a "grep -E 'topology|multi-interface|in-place mode declined|xdp' /root/tp/j.log | head -4 | cut -c1-220" | sed 's/^/  /'
        a "$RC -socket $SOCK show interfaces" | grep -E "^ *($DEV|vx0) " | sed 's/^/  /'
        mtus=$(a "$RC -socket $SOCK -json show interfaces | python3 -c 'import json,sys
d=json.load(sys.stdin); ifs=d.get(\"result\",d) if isinstance(d,dict) else d
print(\" \".join(\"%s=%s\"%(i[\"name\"],i.get(\"mtu\")) for i in ifs if i[\"name\"] in (\"$DEV\",\"vx0\")))'")
        grep -q "$DEV=9001" <<<"$mtus" && grep -q "vx0=1500" <<<"$mtus" && ok "mtus as configured ($mtus)" || bad "mtus: $mtus"

        # 1. the veth host reaches B through the NAT, at its own 1500
        pr=$(a "ip netns exec h1 ping -c 20 -i 0.05 -W 1 -M do -s 1472 $BIP 2>&1 | tail -2 | head -1")
        grep -q " 0% packet loss" <<<"$pr" && ok "h1 -> B: 20/20 1500-byte DF pings through NAT and the 9001 uplink" || bad "h1 -> B ping through NAT: $pr"
        ns=$(a "$RC -socket $SOCK show nat sessions 2>/dev/null | grep -c '$BIP'")
        [ "${ns:-0}" != 0 ] && ok "NAT sessions toward B exist ($ns)" || bad "no NAT session toward B"

        # 2. B answers a UDP probe with 9000-byte DF datagrams on a connected
        #    socket. The first leaves B's NIC whole (B's own MTU is 9001), A
        #    gathers it off ens6 in multi-buffer chunks, translates it, and
        #    the 1500 egress refuses it with Frag Needed -- which A has to
        #    translate back so it quotes the tuple B sent to ($AIP and the
        #    mapped port, not the private host). B's kernel then caches
        #    mtu 1500 for that destination, the socket reports IP_MTU 1500
        #    and the next DF send of 8972 fails with EMSGSIZE. (Amazon's
        #    ec2-net-utils gives the ENI a per-source policy table, so the
        #    exception lives under `ip route get $AIP from $BIP`, and an
        #    UNconnected sendto -- looked up without a source -- never sees
        #    it: that is the kernel's policy routing, not PMTUD.)
        b "ip route flush cache; ip route get $AIP from $BIP | grep -q 'mtu ' && echo cached-before || echo clean" | grep -q clean && ok "B has no cached PMTU toward $AIP before the probe" || info "B had a cached PMTU already"
        bsh <<'EOS' >/dev/null 2>&1
cat > /root/tp/e2e-udp-responder.py <<'PYEOF'
import socket, time, errno
IP_MTU_DISCOVER, IP_PMTUDISC_DO, IP_MTU = 10, 2, 14
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
s.bind(("0.0.0.0", 9999))
data, peer = s.recvfrom(65535)
s.connect(peer)
out = open("/root/tp/responder.log", "w")
def send(label, n):
    try:
        s.send(b"J" * n); out.write("%s sent\n" % label)
    except OSError as e:
        out.write("%s err %s%s\n" % (label, e.errno, " EMSGSIZE" if e.errno == errno.EMSGSIZE else ""))
    out.write("IP_MTU=%d\n" % s.getsockopt(socket.IPPROTO_IP, IP_MTU))
send("first-8972", 8972)
time.sleep(1.0)
send("second-8972", 8972)
# A connected socket also gets the ICMP's EMSGSIZE reported once as a hard
# error on a later call, on top of the local refusal of the 8972: the first
# sub-MTU send after it can fail with the same errno. Drain it once.
send("1400", 1400)
send("1400-again", 1400)
# Measured on 6.18 amzn2023: the socket the error was delivered to reports
# IP_MTU 1500 yet refuses a 1472-byte datagram (1471 goes); a fresh socket to
# the same peer sends 1472. The kernel's off-by-one, not the path's: the
# exact-MTU datagram goes from a fresh socket.
s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s2.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
s2.connect(peer)
try:
    s2.send(b"S" * 1472); out.write("fresh-1472 sent\n")
except OSError as e:
    out.write("fresh-1472 err %s\n" % e.errno)
out.close()
PYEOF
rm -f /root/tp/responder.log
setsid python3 /root/tp/e2e-udp-responder.py </dev/null >/dev/null 2>&1 &
EOS
        sleep 1
        got=$(a "ip netns exec h1 python3 -c '
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(6); s.bind((\"$VHOST\",0))
s.sendto(b\"probe\", (\"$BIP\", 9999))
sizes=[]
try:
    while True:
        d,_=s.recvfrom(65535); sizes.append(len(d))
        if len(d)==1472: break
except socket.timeout: pass
print(\" \".join(map(str,sizes)))'")
        rlog=$(b "sleep 1; cat /root/tp/responder.log 2>/dev/null | tr '\n' ';'")
        info "h1 received datagram sizes: [${got:-none}]; B's responder: $rlog"
        grep -qw "1400" <<<"$got" && grep -qw "1472" <<<"$got" && ok "the 1400- and exact-MTU 1472-byte replies reached h1 through the NAT" || bad "h1 got [$got], want 1400 and 1472"
        grep -qE "1400(-again)? sent" <<<"$rlog" && ok "B's socket sends below the learned MTU again" || bad "B's socket stayed refused ($rlog)"
        grep -qw "8972" <<<"$got" && bad "an 8972-byte datagram reached the 1500 veth" || ok "no 9000-byte datagram crossed the 1500 egress"
        grep -q "first-8972 sent;IP_MTU=9001;second-8972 err.*EMSGSIZE;IP_MTU=1500" <<<"$rlog" && ok "B's first 8972 left at 9001, the second was refused with EMSGSIZE and the socket reports IP_MTU 1500: A's Frag Needed was matched to the flow" || bad "B did not learn the path MTU from A's Frag Needed ($rlog)"
        grep -q "fresh-1472 sent" <<<"$rlog" && ok "a fresh socket to the same peer sends the exact-MTU 1472" || bad "the exact-MTU datagram was refused ($rlog)"
        pm=$(b "ip route get $AIP from $BIP | grep -oE 'mtu [0-9]+' | head -1")
        [ "$pm" = "mtu 1500" ] && ok "B's route cache toward $AIP says $pm (the ICMP quoted the outside tuple, so B attributed it to A, not to the private host)" || bad "B's cached PMTU toward $AIP: '${pm:-none}'"
        mtudrop=$(a "$RC -socket $SOCK show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '\$1==\"drop\" && \$2==\"mtu-exceeded\" {print \$3}'")
        [ "${mtudrop:-0}" -ge 1 ] 2>/dev/null && ok "A counted the oversize DF drop (mtu-exceeded=$mtudrop)" || bad "mtu-exceeded drop counter: '${mtudrop:-none}'"

        # 3. bulk TCP both ways across the mix (MSS caps B's segments at
        #    1460, so this is throughput, not PMTUD)
        b "pkill -x iperf3 2>/dev/null; setsid iperf3 -s -D >/dev/null 2>&1 </dev/null; sleep 0.5; true" >/dev/null 2>&1
        for dir in "" "-R"; do
            lbl="h1 -> B"; [ "$dir" = "-R" ] && lbl="B -> h1"
            bw=$(a "ip netns exec h1 iperf3 -c $BIP -t 5 $dir -J 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); e=d[\"end\"]; r=e.get(\"sum_received\",e.get(\"sum\")); print(\"%.2f Gbit/s, retrans %s\" % (r[\"bits_per_second\"]/1e9, e.get(\"sum_sent\",{}).get(\"retransmits\",\"-\")))'")
            [ -n "$bw" ] && ok "TCP $lbl through NAT across afxdp(9001)/afpacket(1500): $bw" || bad "iperf3 $lbl failed"
        done

        # 4. the jumbo side is intact and nothing was truncated or dropped
        pr=$(b "ping -c 20 -i 0.05 -W 1 -M do -s 8972 $AIP 2>&1 | tail -2 | head -1")
        grep -q " 0% packet loss" <<<"$pr" && ok "B -> A 20/20 9000-byte pings answered in the graph while the 1500 port is up" || bad "B -> A jumbo ping: $pr"
        st=$(a "$RC -socket $SOCK -json show interfaces | python3 -c 'import json,sys
d=json.load(sys.stdin); ifs=d.get(\"result\",d) if isinstance(d,dict) else d
bad=[\"%s:%s=%s\"%(i[\"name\"],k,i.get(k)) for i in ifs if i[\"name\"] in (\"$DEV\",\"vx0\") for k in (\"rxOversize\",\"txOversize\",\"txDrops\",\"rxDrops\",\"rxNicDrops\") if i.get(k,0)]
print(\" \".join(bad) or \"clean\")'")
        [ "$st" = clean ] && ok "no oversize/drop counters on either port" || bad "counters: $st"
        a "$RC -socket $SOCK show counters 2>/dev/null | grep -qiE 'panic.*[1-9]'" && bad "panics nonzero" || ok "panics counter is zero"
        a "grep -iE 'panic' /root/tp/j.log | head -3" | grep -q . && bad "panic in the log" || ok "no panic in the daemon log"
    else
        bad "the mixed daemon did not start"
        a "tail -8 /root/tp/j.log | cut -c1-300" | sed 's/^/  /'
    fi
    stop_teraplane
    mixed_teardown
    a "ip link show vx0 >/dev/null 2>&1 || ip netns list | grep -q h1" && bad "veth/netns left behind" || ok "veth and netns removed; B's route cache flushed"
fi

sec "the rest of both boxes is untouched"
[ "$(other_ifaces "$A")" = "$OTHER_A_BEFORE" ] && ok "A: every interface other than $DEV unchanged" || bad "A: another interface changed"
[ "$(other_ifaces "$B")" = "$OTHER_B_BEFORE" ] && ok "B: every interface other than $DEV unchanged" || bad "B: another interface changed"

echo; echo "ec2-jumbo: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
