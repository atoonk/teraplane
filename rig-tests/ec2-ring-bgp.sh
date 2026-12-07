#!/usr/bin/env bash
# The EC2 two-driver ring as a plain routed topology: no NAT, the routes
# between the boxes learned by FRR bgpd over linux-cp, the ring's ports at
# MTU 5000. Same hardware and wiring as ec2-ring.sh (ens6 on DPDK, ens7 on
# AF_XDP, a netns host with two veth legs behind each box):
#
#   netns hA                 host A (teraplane + frr)                     host B (teraplane + frr)             netns hB
#   192.168.71.10 --va-d--> [table dpdk : ens6 DPDK 10.0.2.132] ==BGP==> [ens7 AF_XDP 10.0.2.103 : table afxdp] --vb-x--> 192.168.74.10
#   192.168.72.10 <--va-x-- [table afxdp: ens7 AF_XDP 10.0.2.62] <==BGP== [ens6 DPDK 10.0.2.196 : table dpdk]  <--vb-d-- 192.168.73.10
#
# The VPC's source/destination check is off on these ENIs (measured: a
# private-addressed ping crosses ens6<->ens6), so the netns /24s ride the
# wire as they are. Both ENIs of a box sit in 10.0.2.0/24, so each keeps its
# own teraplane table -- and its own kernel VRF: `linux-cp on` mirrors each ENI
# as a TAP, the TAP is enslaved to a VRF device, and FRR runs one eBGP
# session per VRF (`router bgp ... vrf`). zebra installs the learned route
# into the VRF's kernel table with the TAP as its device; linux-cp imports a
# route into the teraplane table of the TAP it egresses, so each session's routes
# land in the table of the ENI the session runs over. Without the VRFs the
# kernel would resolve both next-hops through whichever TAP holds the first
# connected 10.0.2.0/24 and both routes would land in one table.
#
# MTU: the four ENI ports (the ring) and their TAPs are at 5000; the veth
# access legs stay at 9001 so the netns hosts sit ABOVE the ring MTU and can
# send the oversize DF probes the Frag Needed test needs (a host at the ring
# MTU refuses those itself and nothing reaches the router).
#
# FRR is not packaged for Amazon Linux 2023; it runs from the quay.io
# frrouting/frr image on host networking (docker with no bridge and no
# iptables, so it adds nothing to the boxes' interfaces or filters).
#
# The management ENI carries this ssh session; it is NEVER named here, and
# the wrappers refuse any command that names it (`refuse` below).
#
# Usage: SSHPASS=... [A=root@a B=root@b] bash rig-tests/ec2-ring-bgp.sh [up|test|lcp|down|all]
#   lcp: what the linux-cp punt/inject path itself carries -- iperf3 between
#   the two kernel VRFs, so every packet is one punt on one box and one inject
#   on the other; the A/B for the inject pump (BIN_DPDK=... selects the build).
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
BIN_DPDK=${BIN_DPDK:-/root/tp/teraplane-j-dpdk}
RC=${RC:-/root/tp/teractl-j}
SOCK=/root/tp/ring.sock
CONF=/root/tp/ring.conf
LOG=/root/tp/ring.log
FRRDIR=/root/tp/frr
FRRIMG=${FRRIMG:-quay.io/frrouting/frr:10.4.5}
PCI=0000:00:06.0     # ens6, the DPDK port on both boxes
XDEV=ens7            # the AF_XDP port on both boxes
MTU=5000             # the ring's MTU (ENI ports + TAPs)
AMTU=9001            # the access legs (veths + netns hosts)
SECS=${SECS:-5}
PHASE=${1:-all}
: "${SSHPASS:?export SSHPASS=<password>}"
SSH="sshpass -e ssh -q -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8"

pass=0; fail=0
ok()   { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad()  { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
info() { echo "  .... $*"; }
sec()  { echo -e "\n\033[1;36m== $* ==\033[0m"; }
refuse() { case "$*" in *ens5*|*00:05.0*|*"00:05"*) echo "REFUSED: a command named the management interface: $*" >&2; exit 99;; esac; }
a() { refuse "$*"; $SSH "$A" "$@"; }
b() { refuse "$*"; $SSH "$B" "$@"; }
ash() { local s; s=$(cat); refuse "$s"; printf '%s\n' "$s" | $SSH "$A" bash -s; }
bsh() { local s; s=$(cat); refuse "$s"; printf '%s\n' "$s" | $SSH "$B" bash -s; }
run() { local h=$1; shift; if [ "$h" = A ]; then a "$@"; else b "$@"; fi; }
runsh() { if [ "$1" = A ]; then ash; else bsh; fi; }

eni_ip() { $SSH "$1" "ip -br addr show $2 2>/dev/null | awk '{print \$3}' | cut -d/ -f1; [ -S $SOCK ] && $RC -socket $SOCK show interfaces 2>/dev/null | awk '\$1==\"$2\" {print \$7}' | cut -d/ -f1" | head -1; }
sec "preflight: the four data ENIs"
AD=$(eni_ip "$A" ens6); AX=$(eni_ip "$A" $XDEV); BD=$(eni_ip "$B" ens6); BX=$(eni_ip "$B" $XDEV)
is_ip4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
if is_ip4 "$AD" && is_ip4 "$AX" && is_ip4 "$BD" && is_ip4 "$BX"; then
    ok "A: ens6 $AD (dpdk)  $XDEV $AX (afxdp)   B: ens6 $BD (dpdk)  $XDEV $BX (afxdp)"
else
    bad "could not read the ENI addresses (A ens6='$AD' $XDEV='$AX', B ens6='$BD' $XDEV='$BX'); run '$0 down' first"
    [ "$PHASE" = down ] || exit 1
fi
for h in A B; do
    run $h "test -x $BIN_DPDK && test -x $RC && $BIN_DPDK -drivers 2>/dev/null | grep -q dpdk" && ok "$h has $BIN_DPDK (dpdk-capable) and $RC" || { bad "$h lacks the binaries"; [ "$PHASE" = down ] || exit 1; }
    run $h "systemctl -q is-active docker || systemctl start docker; docker image inspect $FRRIMG >/dev/null 2>&1" && ok "$h: docker up with $FRRIMG" || { bad "$h: docker/$FRRIMG missing"; [ "$PHASE" = down ] || exit 1; }
done
other_ifaces() { $SSH "$1" "ip -br addr | grep -vE '^(ens6|$XDEV)\s|^v[ab]-[dx](@|\s)|^lcp-|^vrf-' ; ip -br link | grep -vE '^(ens6|$XDEV)\s|^v[ab]-[dx](@|\s)|^lcp-|^vrf-'"; }
OTHER_A_BEFORE=$(other_ifaces "$A"); OTHER_B_BEFORE=$(other_ifaces "$B")
info "A: $(echo "$OTHER_A_BEFORE" | wc -l) other interface lines snapshotted, B: $(echo "$OTHER_B_BEFORE" | wc -l)"

vp() { [ "$1" = A ] && echo va || echo vb; }
ns() { [ "$1" = A ] && echo hA || echo hB; }
dnet() { [ "$1" = A ] && echo 192.168.71 || echo 192.168.73; }
xnet() { [ "$1" = A ] && echo 192.168.72 || echo 192.168.74; }
dip() { [ "$1" = A ] && echo "$AD" || echo "$BD"; }
xip() { [ "$1" = A ] && echo "$AX" || echo "$BX"; }
asn() { [ "$1" = A ] && echo 65001 || echo 65002; }
# The d-leg (dpdk) session of one box peers with the x-leg (afxdp) ENI of the other.
dpeer() { [ "$1" = A ] && echo "$BX" || echo "$AX"; }
xpeer() { [ "$1" = A ] && echo "$BD" || echo "$AD"; }
other() { [ "$1" = A ] && echo B || echo A; }

# write_conf <A|B>: the daemon config (no nat block, linux-cp on the ENIs).
write_conf() {
    local h=$1 v=$(vp $1) D=$(dnet $1) X=$(xnet $1) DIP=$(dip $1) XIP=$(xip $1)
    runsh $h <<EOS
cat > $CONF <<CONF
# EC2 host $h: ens6 on DPDK (table dpdk), $XDEV on AF_XDP (table afxdp), each
# mirrored to the kernel by linux-cp for FRR bgpd; no NAT, the netns /24s are
# routed as they are. The ring runs at mtu $MTU, the access legs at $AMTU.
system { hostname ec2-$h; }
interfaces {
    ens6 {                              # DPDK, table dpdk
        driver dpdk;
        dpdk { device $PCI; }
        queues 4;
        mtu $MTU;
        address $DIP/24;
        table dpdk;
        linux-cp on;
    }
    $XDEV {                              # AF_XDP, table afxdp
        driver afxdp;
        queues 4;
        mtu $MTU;
        address $XIP/24;
        table afxdp;
        linux-cp on;
    }
    $v-d {                              # veth to netns $(ns $h), leg d (DPDK side)
        driver afpacket;
        mtu $AMTU;
        address $D.1/24;
        table dpdk;
    }
    $v-x {                              # veth to netns $(ns $h), leg x (AF_XDP side)
        driver afpacket;
        mtu $AMTU;
        address $X.1/24;
        table afxdp;
    }
}
routing {
    table dpdk  { }
    table afxdp { }
}
CONF
EOS
}

# write_frr <A|B>: one eBGP session per VRF. The dpdk VRF (over ens6) peers
# with the other box's afxdp ENI and announces the d-leg /24; the afxdp VRF
# (over ens7) peers with the other box's dpdk ENI and announces the x-leg
# /24. `no bgp network import-check`: the /24s are connected in teraplane, not in
# the kernel VRF. ebgp-requires-policy is off: this is a lab, not the DFZ.
write_frr() {
    local h=$1 D=$(dnet $1) X=$(xnet $1) DIP=$(dip $1) XIP=$(xip $1) AS=$(asn $1) PAS=$(asn $(other $1))
    runsh $h <<EOS
mkdir -p $FRRDIR
cat > $FRRDIR/daemons <<D
zebra=yes
bgpd=yes
vtysh_enable=yes
zebra_options=" -A 127.0.0.1 -s 90000000"
bgpd_options="  -A 127.0.0.1"
D
echo "service integrated-vtysh-config" > $FRRDIR/vtysh.conf
cat > $FRRDIR/frr.conf <<F
frr defaults traditional
hostname ec2-$h
log stdout informational
!
router bgp $AS vrf vrf-dpdk
 bgp router-id $DIP
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor $(dpeer $h) remote-as $PAS
 neighbor $(dpeer $h) timers 3 9
 neighbor $(dpeer $h) timers connect 5
 address-family ipv4 unicast
  network $D.0/24
 exit-address-family
!
router bgp $AS vrf vrf-afxdp
 bgp router-id $XIP
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor $(xpeer $h) remote-as $PAS
 neighbor $(xpeer $h) timers 3 9
 neighbor $(xpeer $h) timers connect 5
 address-family ipv4 unicast
  network $X.0/24
 exit-address-family
!
F
EOS
}

# box_up <A|B>: hugepages, vfio-pci on ens6, the veth pair into the netns
# host, the daemon; then the TAPs into their VRFs and FRR on top.
box_up() {
    local h=$1 v=$(vp $1) n=$(ns $1) D=$(dnet $1) X=$(xnet $1)
    runsh $h <<EOS
docker rm -f tp-frr >/dev/null 2>&1
pkill -f -- "-config $CONF" 2>/dev/null; sleep 1
ip netns del $n 2>/dev/null; ip link del $v-d 2>/dev/null; ip link del $v-x 2>/dev/null
ip link del vrf-dpdk 2>/dev/null; ip link del vrf-afxdp 2>/dev/null
if [ "\$(cat /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages 2>/dev/null || echo 0)" -lt 1 ]; then
    echo 512 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
fi
grep -q hugetlbfs /proc/mounts || mount -t hugetlbfs nodev /dev/hugepages
modprobe vfio-pci 2>/dev/null; echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
modprobe vrf 2>/dev/null
/usr/local/bin/dpdk-devbind.py --force --bind=vfio-pci $PCI 2>&1 | tail -1
/usr/local/bin/dpdk-devbind.py -s | grep -E "$PCI" | head -1
ip netns add $n
ip netns exec $n ip link set lo up
for leg in d x; do
    ip link add $v-\$leg numrxqueues 4 numtxqueues 4 type veth peer name $n-\$leg numrxqueues 4 numtxqueues 4
    ip link set $n-\$leg netns $n
    ip link set $v-\$leg mtu $AMTU up
    ip netns exec $n ip link set $n-\$leg mtu $AMTU up
done
ip netns exec $n ip addr add $D.10/24 dev $n-d
ip netns exec $n ip addr add $X.10/24 dev $n-x
ip netns exec $n ip route add default via $D.1
ip netns exec $n ip rule add from $X.10 lookup 72
ip netns exec $n ip route add default via $X.1 table 72
rm -f $SOCK
setsid timeout -k 5 14400 $BIN_DPDK -config $CONF -socket $SOCK -state-dir '' -log-level info > $LOG 2>&1 < /dev/null &
for i in \$(seq 1 60); do [ -S $SOCK ] && break; sleep 0.5; done
[ -S $SOCK ] && echo DAEMON-UP || { echo DAEMON-FAILED; tail -8 $LOG | cut -c1-400; exit 0; }
for i in \$(seq 1 40); do [ -d /sys/class/net/lcp-ens6 ] && [ -d /sys/class/net/lcp-$XDEV ] && break; sleep 0.5; done
ip -br addr show lcp-ens6; ip -br addr show lcp-$XDEV
echo "tap-mtu \$(cat /sys/class/net/lcp-ens6/mtu) \$(cat /sys/class/net/lcp-$XDEV/mtu) $XDEV-mtu \$(cat /sys/class/net/$XDEV/mtu)"
ip link add vrf-dpdk type vrf table 100 && ip link set vrf-dpdk up
ip link add vrf-afxdp type vrf table 101 && ip link set vrf-afxdp up
ip link set lcp-ens6 master vrf-dpdk
ip link set lcp-$XDEV master vrf-afxdp
echo "vrf-members \$(ip -br link show master vrf-dpdk | awk '{print \$1}') \$(ip -br link show master vrf-afxdp | awk '{print \$1}')"
docker run -d --name tp-frr --network host --privileged -v $FRRDIR:/etc/frr $FRRIMG >/dev/null && echo FRR-UP || echo FRR-FAILED
EOS
}

# box_down <A|B>: FRR and the VRFs away, the daemon stopped, ens6 back on
# ena, both ENIs re-addressed at 9001.
box_down() {
    local h=$1 v=$(vp $1) n=$(ns $1)
    runsh $h <<EOS
docker rm -f tp-frr >/dev/null 2>&1
pkill -f -- "-config $CONF" 2>/dev/null; sleep 2; rm -f $SOCK
ip link del vrf-dpdk 2>/dev/null; ip link del vrf-afxdp 2>/dev/null
ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null
ip netns del $n 2>/dev/null; ip link del $v-d 2>/dev/null; ip link del $v-x 2>/dev/null
/usr/local/bin/dpdk-devbind.py --bind=ena $PCI 2>&1 | tail -1
sleep 2; networkctl reconfigure ens6 2>/dev/null; sleep 3
ip link set ens6 mtu 9001 2>/dev/null; ip link set ens6 up
ip link set $XDEV mtu 9001 2>/dev/null
for i in \$(seq 1 20); do ip -br addr show ens6 | grep -q "10.0.2." && break; sleep 1; done
ip -br addr show ens6; ip -br addr show $XDEV; cat /sys/class/net/ens6/mtu /sys/class/net/$XDEV/mtu | paste -sd' '
ip link show $XDEV | grep -c xdp
ip -br link | grep -cE '^(lcp-|vrf-)'
/usr/local/bin/dpdk-devbind.py -s | grep -E "$PCI" | head -1
systemctl stop docker.socket docker 2>/dev/null; systemctl -q is-active docker || echo DOCKER-STOPPED
EOS
}

# bgp_state <A|B>: "peer state pfxrcd uptime-ms" per session, from the JSON summary.
bgp_state() {
    runsh $1 <<EOS
docker exec tp-frr vtysh -c "show bgp vrf all summary json" 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin)
for vrf in sorted(d):
    for p,v in sorted(d[vrf].get("ipv4Unicast",{}).get("peers",{}).items()):
        print(vrf, p, v.get("state"), v.get("pfxRcd"), v.get("peerUptimeMsec"))
'
EOS
}
# ifrow <A|B> <ifname>: "rx tx rxBytes txBytes rxOversize txOversize txDrops rxDrops"
ifrow() {
    runsh $1 <<EOS
$RC -socket $SOCK -json show interfaces 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin); ifs=d.get("result",d) if isinstance(d,dict) else d
for i in ifs:
    if i.get("name")=="$2":
        print(i.get("rxPackets",0),i.get("txPackets",0),i.get("rxBytes",0),i.get("txBytes",0),
              i.get("rxOversize",0),i.get("txOversize",0),i.get("txDrops",0),i.get("rxDrops",0))
'
EOS
}
ifmtu() { run $1 "$RC -socket $SOCK -json show interfaces 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); ifs=d.get(\"result\",d) if isinstance(d,dict) else d
print([i.get(\"mtu\") for i in ifs if i.get(\"name\")==\"$2\"][0])'"; }
dropcount() { run $1 "$RC -socket $SOCK show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '\$1==\"drop\" && \$2==\"$2\" {print \$3}'" | head -1; }
# routes <A|B> <table>: the table's rows, ANSI stripped.
routes() { run $1 "$RC -socket $SOCK show routes -table $2 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'"; }
# pingcheck <A|B> <label> <src-leg-ip or ""> <dst> <size>
pingcheck() {
    local h=$1 label=$2 src=$3 dst=$4 size=$5 n=$(ns $1) opt=""
    [ -n "$src" ] && opt="-I $src"
    local pr; pr=$(run $h "ip netns exec $n ping -c 20 -i 0.05 -W 1 -M do -s $size $opt $dst 2>&1 | tail -2 | head -1")
    grep -q " 0% packet loss" <<<"$pr" && ok "$label: 20/20 $((size+28))-byte DF pings" || bad "$label ($((size+28))-byte): $pr"
}
# probe <A|B> <ping-args...>: one DF probe from the netns host's d leg with
# tcpdump on it; the PMTU cache is flushed first (see ec2-ring.sh).
probe() {
    local h=$1 n=$(ns $1); shift
    local r; r=$(runsh $h <<EOS
ip netns exec $n sh -c 'ip route flush cache
tcpdump -lni $n-d -c 3 icmp > /root/tp/probe.cap 2>/dev/null & sleep 0.5
ping -c 1 -W 1 -M do $* 2>&1 | grep -iE "frag needed|bytes from|100% packet loss" | head -2
sleep 0.5; pkill -x tcpdump; sleep 0.3; echo CAP; cat /root/tp/probe.cap'
EOS
)
    ICMP_OUT=$(sed '/^CAP$/,$d' <<<"$r"); CAP_OUT=$(sed '1,/^CAP$/d' <<<"$r")
}
iperf_tcp() {
    GBPS=0
    local h=$1 label=$2 bind=$3 dst=$4 extra=${5:-} n=$(ns $1) opt=""
    [ -n "$bind" ] && opt="-B $bind"
    local r; r=$(run $h "ip netns exec $n timeout $((SECS+10)) iperf3 -c $dst $opt $extra -t $SECS -J 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); e=d[\"end\"]
print(\"%.2f %.2f %d\" % (e[\"sum_sent\"][\"bits_per_second\"]/1e9, e[\"sum_received\"][\"bits_per_second\"]/1e9, e[\"sum_sent\"].get(\"retransmits\",-1)))' 2>/dev/null")
    if [ -n "$r" ]; then
        set -- $r
        ok "$label: TCP $2 Gbit/s received (sent $1, retransmits $3)"
        GBPS=$2
    else
        bad "$label: iperf3 TCP produced no result"
    fi
}
iperf_udp() {
    local h=$1 label=$2 bind=$3 dst=$4 rate=$5 len=$6 n=$(ns $1) opt=""
    [ -n "$bind" ] && opt="-B $bind"
    local r; r=$(run $h "ip netns exec $n timeout $((SECS+10)) iperf3 -c $dst $opt -u -b $rate -l $len -w 4M -t $SECS -J 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); s=d[\"end\"][\"sum\"]
print(\"%.2f %d %d %.3f\" % (s[\"bits_per_second\"]/1e9, s[\"packets\"], s[\"lost_packets\"], s[\"lost_percent\"]))' 2>/dev/null")
    if [ -n "$r" ]; then
        set -- $r
        awk "BEGIN{exit !($4 < 1.0)}" && ok "$label: UDP $1 Gbit/s, $2 datagrams of $len, lost $3 ($4%)" || bad "$label: UDP $1 Gbit/s, $2 datagrams, lost $3 ($4%)"
    else
        bad "$label: iperf3 UDP produced no result"
    fi
}

# ---------------------------------------------------------------------------
if [ "$PHASE" = up ] || [ "$PHASE" = all ]; then
    sec "bring-up: both boxes"
    for h in A B; do
        write_conf $h; write_frr $h
        r=$(box_up $h)
        echo "$r" | sed "s/^/  $h: /"
        grep -q "drv=vfio-pci" <<<"$r" && ok "$h: $PCI (ens6) bound to vfio-pci" || bad "$h: bind: $(grep -i vfio <<<"$r" | head -1)"
        grep -q DAEMON-UP <<<"$r" && ok "$h: teraplane up: ens6 dpdk + $XDEV afxdp + two afpacket veths, linux-cp on the ENIs" || { bad "$h: daemon did not start"; run $h "grep -iE 'error|dpdk|afxdp' $LOG | head -8 | cut -c1-300" | sed 's/^/  /'; }
        # The ENA netdev under the AF_XDP port keeps its 9001: the runner only
        # ever RAISES a netdev MTU to the configured one (netdevmtu.go), the
        # port itself enforces 5000 on egress.
        grep -q "tap-mtu $MTU $MTU $XDEV-mtu 9001" <<<"$r" && ok "$h: both TAPs at mtu $MTU, the $XDEV netdev left at 9001 (raise-only)" || bad "$h: mtus: $(grep tap-mtu <<<"$r")"
        grep -q "vrf-members lcp-ens6 lcp-$XDEV" <<<"$r" && ok "$h: lcp-ens6 in vrf-dpdk, lcp-$XDEV in vrf-afxdp" || bad "$h: VRF enslavement: $(grep -E 'vrf-members' <<<"$r")"
        grep -q FRR-UP <<<"$r" && ok "$h: FRR container up (host network, privileged)" || bad "$h: FRR did not start"
    done
    for h in A B; do
        sec "$h: daemon and control plane"
        run $h "grep -E 'topology|dpdk via packetio|in-place|xdp|lcp' $LOG | head -6 | cut -c1-260" | sed 's/^/  /'
        run $h "$RC -socket $SOCK show interfaces" | grep -E "^ *(ens6|$XDEV|v[ab]-[dx]) " | sed 's/^/  /'
        run $h "$RC -socket $SOCK show linux-cp" 2>/dev/null | sed 's/^/  /'
        line=$(run $h "grep 'dpdk via packetio' $LOG | head -1")
        grep -q "driver=net_ena" <<<"$line" && grep -q "link_up=true" <<<"$line" && ok "$h: net_ena on $PCI, link up" || bad "$h: no net_ena open line"
        for i in ens6 $XDEV; do m=$(ifmtu $h $i); [ "$m" = $MTU ] && ok "$h $i at mtu $MTU" || bad "$h $i mtu '$m'"; done
        for i in $(vp $h)-d $(vp $h)-x; do m=$(ifmtu $h $i); [ "$m" = $AMTU ] && ok "$h $i (access) at mtu $AMTU" || bad "$h $i mtu '$m'"; done
    done
    sec "BGP: one eBGP session per VRF, both Established with one prefix each way"
    est=""
    for i in $(seq 1 40); do
        sa=$(bgp_state A); sb=$(bgp_state B)
        [ "$(grep -c ' Established 1 ' <<<"$sa")" = 2 ] && [ "$(grep -c ' Established 1 ' <<<"$sb")" = 2 ] && { est=1; break; }
        sleep 1
    done
    echo "$sa" | sed 's/^/  A: /'; echo "$sb" | sed 's/^/  B: /'
    [ -n "$est" ] && ok "all four sessions Established, 1 prefix received each (after ~${i}s)" || { bad "BGP did not converge"; run A "docker logs tp-frr 2>&1 | tail -12" | sed 's/^/  A frr: /'; }
    UP0_A=$(bgp_state A | awk '{print $5}' | paste -sd' '); UP0_B=$(bgp_state B | awk '{print $5}' | paste -sd' ')
    sec "the learned routes: kernel VRF table -> linux-cp -> the ENI's teraplane table"
    sleep 2
    for h in A B; do
        o=$(other $h)
        kd=$(run $h "ip route show vrf vrf-dpdk proto bgp"); kx=$(run $h "ip route show vrf vrf-afxdp proto bgp")
        info "$h kernel vrf-dpdk: $kd"; info "$h kernel vrf-afxdp: $kx"
        grep -qE "$(xnet $o).0/24 (nhid [0-9]+ )?via $(dpeer $h) dev lcp-ens6" <<<"$kd" && ok "$h vrf-dpdk: $(xnet $o).0/24 via $(dpeer $h) dev lcp-ens6 (bgp)" || bad "$h vrf-dpdk kernel route: $kd"
        grep -qE "$(dnet $o).0/24 (nhid [0-9]+ )?via $(xpeer $h) dev lcp-$XDEV" <<<"$kx" && ok "$h vrf-afxdp: $(dnet $o).0/24 via $(xpeer $h) dev lcp-$XDEV (bgp)" || bad "$h vrf-afxdp kernel route: $kx"
        rd=$(routes $h dpdk); rx=$(routes $h afxdp)
        grep -E "192.168|10.0.2" <<<"$rd" | sed "s/^/  $h table dpdk:  /"; grep -E "192.168|10.0.2" <<<"$rx" | sed "s/^/  $h table afxdp: /"
        grep -qE "$(xnet $o).0/24 .*$(dpeer $h)" <<<"$rd" && ! grep -q "$(dnet $o).0/24" <<<"$rd" && ok "$h table dpdk holds $(xnet $o).0/24 via $(dpeer $h) and NOT the other session's route" || bad "$h table dpdk: wrong routes"
        grep -qE "$(dnet $o).0/24 .*$(xpeer $h)" <<<"$rx" && ! grep -q "$(xnet $o).0/24" <<<"$rx" && ok "$h table afxdp holds $(dnet $o).0/24 via $(xpeer $h) and NOT the other session's route" || bad "$h table afxdp: wrong routes"
        lc=$(run $h "$RC -socket $SOCK show linux-cp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'ens6|$XDEV'")
        info "$h show linux-cp: $(paste -sd'|' <<<"$lc")"
    done
fi

if [ "$PHASE" = test ] || [ "$PHASE" = all ]; then
    # A standalone 'test' has no baseline from the up phase: take one now, so the
    # reset check compares against the sessions as they were before the load.
    [ -n "${UP0_A:-}" ] || UP0_A=$(bgp_state A | awk '{print $5}' | paste -sd' ')
    [ -n "${UP0_B:-}" ] || UP0_B=$(bgp_state B | awk '{print $5}' | paste -sd' ')
    sec "the ring at $MTU: netns host to netns host, plain routing"
    for size in 56 $((MTU-28)); do
        pingcheck A "hA d-leg -> hB x-leg $(xnet B).10  [A dpdk  => B afxdp, back B afxdp => A dpdk]" "" "$(xnet B).10" $size
        pingcheck B "hB d-leg -> hA x-leg $(xnet A).10  [B dpdk  => A afxdp, back A afxdp => B dpdk]" "" "$(xnet A).10" $size
        pingcheck A "hA d-leg -> B.$XDEV $BX (in-graph echo on the far router)" "" "$BX" $size
        pingcheck B "hB d-leg -> A.$XDEV $AX (in-graph echo on the far router)" "" "$AX" $size
        pingcheck A "hA x-leg -> B.ens6 $BD (in-graph echo)" "$(xnet A).10" "$BD" $size
        pingcheck B "hB x-leg -> A.ens6 $AD (in-graph echo)" "$(xnet B).10" "$AD" $size
    done
    for h in A B; do
        n=$(run $h "$RC -socket $SOCK show nat 2>/dev/null | grep -cE 'masquerade|port-forward|sessions'")
        [ "${n:-0}" = 0 ] && ok "$h: no NAT rules (show nat is empty)" || bad "$h: show nat listed $n lines"
    done

    sec "past the ring MTU with DF: Frag Needed naming $MTU from the ingress address"
    MTU0_A=$(dropcount A mtu-exceeded); MTU0_A=${MTU0_A:-0}
    MTU0_B=$(dropcount B mtu-exceeded); MTU0_B=${MTU0_B:-0}
    for sz in $((MTU-27)) 8972; do
        probe A -s $sz "$(xnet B).10"
        grep -q "mtu = $MTU" <<<"$ICMP_OUT" && ok "hA $((sz+28))-byte DF ping: 'Frag needed (mtu = $MTU)': $(head -1 <<<"$ICMP_OUT")" || bad "hA $((sz+28))-byte DF ping: $ICMP_OUT"
        grep -qE "$(dnet A).1 > $(dnet A).10: ICMP $(xnet B).10 unreachable - need to frag \(mtu $MTU\)" <<<"$CAP_OUT" \
            && ok "on the wire: from A's ingress address $(dnet A).1, quoting the host's flow" || bad "wire: $CAP_OUT"
        probe B -s $sz "$(xnet A).10"
        grep -q "mtu = $MTU" <<<"$ICMP_OUT" && ok "hB $((sz+28))-byte DF ping: 'Frag needed (mtu = $MTU)': $(head -1 <<<"$ICMP_OUT")" || bad "hB $((sz+28))-byte DF ping: $ICMP_OUT"
    done
    m=$(a "ip netns exec hA ip route get $(xnet B).10 | grep -o 'mtu [0-9]*'")
    [ "$m" = "mtu $MTU" ] && ok "hA's kernel learned the path MTU: ip route get $(xnet B).10 -> $m" || bad "hA path MTU: '$m'"
    d=$(( $(dropcount A mtu-exceeded) - MTU0_A )); [ "$d" = 2 ] && ok "A mtu-exceeded +2 (one per refused probe)" || bad "A mtu-exceeded +$d, want 2"
    d=$(( $(dropcount B mtu-exceeded) - MTU0_B )); [ "$d" = 2 ] && ok "B mtu-exceeded +2" || bad "B mtu-exceeded +$d, want 2"
    a "ip netns exec hA ip route flush cache" >/dev/null 2>&1; b "ip netns exec hB ip route flush cache" >/dev/null 2>&1

    sec "host to host: iperf3, each flow crosses four ports, the hosts above the ring MTU"
    for h in A B; do run $h "ip netns exec $(ns $h) sh -c 'pkill -x iperf3 2>/dev/null; iperf3 -s -D -p 5201 -B $(dnet $h).10; iperf3 -s -D -p 5201 -B $(xnet $h).10'" >/dev/null 2>&1; done
    sleep 1
    declare -A R0
    for h in A B; do for i in ens6 $XDEV $(vp $h)-d $(vp $h)-x; do R0[$h/$i]=$(ifrow $h $i); done; done
    iperf_tcp A "ring 1: hA d-leg -> hB x-leg $(xnet B).10  [A dpdk  => B afxdp]" "" "$(xnet B).10"
    iperf_tcp A "ring 1 reverse (-R): hB -> hA on the same session  [B afxdp => A dpdk ]" "" "$(xnet B).10" -R
    iperf_tcp B "ring 2: hB d-leg -> hA x-leg $(xnet A).10  [B dpdk  => A afxdp]" "" "$(xnet A).10"
    iperf_tcp B "ring 2 reverse (-R): hA -> hB on the same session  [A afxdp => B dpdk ]" "" "$(xnet A).10" -R
    iperf_udp A "ring 1 UDP $((MTU-100))-byte datagrams at 2 Gbit/s  [A dpdk  => B afxdp]" "" "$(xnet B).10" 2G $((MTU-100))
    iperf_udp B "ring 2 UDP $((MTU-100))-byte datagrams at 2 Gbit/s  [B dpdk  => A afxdp]" "" "$(xnet A).10" 2G $((MTU-100))
    iperf_udp A "ring 1 UDP 1400-byte datagrams at 1 Gbit/s  [A dpdk  => B afxdp]" "" "$(xnet B).10" 1G 1400
    iperf_udp B "ring 2 UDP 1400-byte datagrams at 1 Gbit/s  [B dpdk  => A afxdp]" "" "$(xnet A).10" 1G 1400

    sec "both ring legs at once: all four ENI ports busy, both directions"
    a "ip netns exec hA timeout $((SECS+10)) iperf3 -c $(xnet B).10 -t $SECS -J > /root/tp/ring-1.json 2>/dev/null" &
    p1=$!
    b "ip netns exec hB timeout $((SECS+10)) iperf3 -c $(xnet A).10 -t $SECS -J > /root/tp/ring-2.json 2>/dev/null" &
    p2=$!
    wait $p1 $p2
    for x in "A ring-1 ring 1 [A dpdk => B afxdp]" "B ring-2 ring 2 [B dpdk => A afxdp]"; do
        set -- $x; h=$1; f=$2; shift 2
        g=$(run $h "python3 -c 'import json; d=json.load(open(\"/root/tp/$f.json\")); print(\"%.2f\" % (d[\"end\"][\"sum_received\"][\"bits_per_second\"]/1e9))' 2>/dev/null")
        [ -n "$g" ] && ok "concurrent $*: TCP $g Gbit/s" || bad "concurrent $*: no result"
    done

    sec "counters after the load"
    for h in A B; do
        for i in ens6 $XDEV $(vp $h)-d $(vp $h)-x; do
            r1=$(ifrow $h $i); set -- ${R0[$h/$i]}; b0=("$@"); set -- $r1
            drx=$(( $1 - ${b0[0]} )); dtx=$(( $2 - ${b0[1]} ))
            info "$h $i: rx +$drx tx +$dtx  rxOversize=$5 txOversize=$6 txDrops=$7 rxDrops=$8"
            [ "$5" = 0 ] && [ "$6" = 0 ] && [ "$7" = "${b0[6]}" ] && ok "$h $i: no oversize counters, no new txDrops" || bad "$h $i: rxOversize=$5 txOversize=$6 txDrops=$7 (was ${b0[6]})"
            [ $drx -gt 1000 ] && [ $dtx -gt 1000 ] && ok "$h $i carried traffic both ways (+$drx rx, +$dtx tx)" || bad "$h $i barely moved: +$drx rx, +$dtx tx"
        done
        pn=$(run $h "grep -c -E 'panic|fatal error' $LOG")
        [ "${pn:-0}" = 0 ] && ok "$h: no panics in $LOG" || bad "$h: $pn panic lines in $LOG"
    done
    for h in A B; do run $h "ip netns exec $(ns $h) pkill -x iperf3 2>/dev/null; true" >/dev/null 2>&1; done

    sec "the sessions under the load: still Established, never reset"
    for h in A B; do
        s=$(bgp_state $h); up1=$(awk '{print $5}' <<<"$s" | paste -sd' ')
        [ "$(grep -c ' Established 1 ' <<<"$s")" = 2 ] && ok "$h: both sessions Established with 1 prefix" || bad "$h: $s"
        v0=$([ $h = A ] && echo "$UP0_A" || echo "$UP0_B")
        python3 -c "import sys; a=[int(x) for x in '$v0'.split()]; b=[int(x) for x in '$up1'.split()]; sys.exit(0 if len(a)==2 and len(b)==2 and all(y>=x for x,y in zip(a,b)) else 1)" \
            && ok "$h: session uptimes only grew ($v0 -> $up1 ms)" || bad "$h: a session reset (uptime $v0 -> $up1)"
    done

    sec "withdraw and re-announce: B stops announcing $(xnet B).0/24 on the ring-1 session"
    b "docker exec tp-frr vtysh -c 'conf t' -c 'router bgp $(asn B) vrf vrf-afxdp' -c 'address-family ipv4 unicast' -c 'no network $(xnet B).0/24'" >/dev/null 2>&1
    gone=""; for i in $(seq 1 20); do routes A dpdk | grep -q "$(xnet B).0/24" || { gone=1; break; }; sleep 0.5; done
    [ -n "$gone" ] && ok "A table dpdk lost $(xnet B).0/24 within $((i/2))s of the withdraw" || bad "A table dpdk still has $(xnet B).0/24"
    pr=$(a "ip netns exec hA ping -c 3 -i 0.2 -W 1 $(xnet B).10 2>&1 | tail -2 | head -1")
    grep -q "100% packet loss" <<<"$pr" && ok "hA -> hB x-leg unreachable while withdrawn ($pr)" || bad "hA still reaches hB x-leg: $pr"
    b "docker exec tp-frr vtysh -c 'conf t' -c 'router bgp $(asn B) vrf vrf-afxdp' -c 'address-family ipv4 unicast' -c 'network $(xnet B).0/24'" >/dev/null 2>&1
    back=""; for i in $(seq 1 20); do routes A dpdk | grep -q "$(xnet B).0/24" && { back=1; break; }; sleep 0.5; done
    [ -n "$back" ] && ok "A table dpdk has $(xnet B).0/24 again within $((i/2))s of the re-announce" || bad "A table dpdk never got $(xnet B).0/24 back"
    pingcheck A "hA d-leg -> hB x-leg after the re-announce" "" "$(xnet B).10" $((MTU-28))
fi

if [ "$PHASE" = lcp ] || [ "$PHASE" = all ]; then
    sec "linux-cp punt/inject: iperf3 kernel VRF to kernel VRF through the ring (${SECS}s runs)"
    # Servers on B bound to each ENI address inside its VRF; the client on A
    # binds to its own ENI in the matching VRF. Ring 1: A vrf-dpdk -> lcp-ens6
    # -> inject on A ens6 (dpdk) => B ens7 (afxdp) -> punt -> B vrf-afxdp.
    b "ip vrf exec vrf-afxdp pkill -x iperf3 2>/dev/null; ip vrf exec vrf-dpdk pkill -x iperf3 2>/dev/null; true" >/dev/null 2>&1
    b "ip vrf exec vrf-afxdp setsid iperf3 -s -D -B $BX -p 5301 >/dev/null 2>&1; ip vrf exec vrf-dpdk setsid iperf3 -s -D -B $BD -p 5302 >/dev/null 2>&1; sleep 0.5; ss -Hltn | grep -c ':530[12] '" | grep -q 2 && ok "B: iperf3 servers in vrf-afxdp ($BX:5301) and vrf-dpdk ($BD:5302)" || bad "B: VRF iperf3 servers did not start"
    # Floors a per-frame inject pump (0.4-0.5 Gbit/s, 12.5 kpps at 50-86% loss)
    # cannot clear and the batched one clears with margin (4.9 Gbit/s, <1% loss),
    # so a regression is a FAIL, not a number to notice. Override for a slower rig.
    LCP_MIN_GBPS=${LCP_MIN_GBPS:-2} LCP_MAX_LOSS=${LCP_MAX_LOSS:-5}
    LU0_A=$(bgp_state A | awk '{print $5}' | paste -sd' '); LU0_B=$(bgp_state B | awk '{print $5}' | paste -sd' ')
    lcp_iperf() { # lcp_iperf <label> <vrf> <bind> <dst:port> <extra...>
        local label=$1 vrf=$2 bind=$3 dst=${4%:*} port=${4#*:}; shift 4
        local r; r=$(a "ip vrf exec $vrf timeout $((SECS+10)) iperf3 -c $dst -p $port -B $bind $* -t $SECS -J 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); e=d[\"end\"]
if \"sum\" in e and \"lost_packets\" in e[\"sum\"]:
    s=e[\"sum\"]; print(\"udp %.3f %d %d %.1f %.1f\" % (s[\"bits_per_second\"]/1e9, s[\"packets\"], s[\"lost_packets\"], s[\"lost_percent\"], (s[\"packets\"]-s[\"lost_packets\"])/d[\"end\"][\"sum\"][\"seconds\"]/1e3))
else:
    print(\"tcp %.3f %.3f %d\" % (e[\"sum_sent\"][\"bits_per_second\"]/1e9, e[\"sum_received\"][\"bits_per_second\"]/1e9, e[\"sum_sent\"].get(\"retransmits\",-1)))' 2>/dev/null")
        [ -n "$r" ] || { bad "$label: iperf3 produced no result"; return; }
        # A session that connected but moved nothing (a stuck TAP, a wrong TAP
        # MAC) still yields a well-formed JSON with zeros: that is a failure
        # too. bash cannot compare floats, hence awk.
        local kind sent recv retrans gbps pkts lost lostpct kpps
        read -r kind sent recv retrans <<<"$r"
        case $kind in
            tcp) awk -v g=$recv -v m=$LCP_MIN_GBPS 'BEGIN{exit !(g>=m)}' && ok "$label: TCP $recv Gbit/s received (sent $sent, retransmits $retrans)" || bad "$label: TCP $recv Gbit/s received, below the $LCP_MIN_GBPS Gbit/s floor";;
            udp) read -r kind gbps pkts lost lostpct kpps <<<"$r"
                 awk -v k=$kpps -v l=$lostpct -v m=$LCP_MAX_LOSS 'BEGIN{exit !(k>0 && l<=m)}' && ok "$label: UDP offered $gbps Gbit/s, $pkts datagrams, lost $lost ($lostpct%) -> $kpps kpps delivered" || bad "$label: UDP $kpps kpps delivered, lost $lost of $pkts ($lostpct%, ceiling $LCP_MAX_LOSS%)";;
        esac
    }
    lcp_iperf "ring 1 A vrf-dpdk -> B vrf-afxdp [inject A dpdk, punt B afxdp]" vrf-dpdk $AD $BX:5301
    lcp_iperf "ring 1 reverse (-R) [inject B afxdp, punt A dpdk]" vrf-dpdk $AD $BX:5301 -R
    lcp_iperf "ring 2 A vrf-afxdp -> B vrf-dpdk [inject A afxdp, punt B dpdk]" vrf-afxdp $AX $BD:5302
    lcp_iperf "ring 2 reverse (-R) [inject B dpdk, punt A afxdp]" vrf-afxdp $AX $BD:5302 -R
    lcp_iperf "ring 1 UDP 4900-byte at 1 Gbit/s (25 kpps offered)" vrf-dpdk $AD $BX:5301 -u -b 1G -l 4900 -w 4M
    lcp_iperf "ring 1 UDP 1400-byte at 1 Gbit/s (89 kpps offered)" vrf-dpdk $AD $BX:5301 -u -b 1G -l 1400 -w 4M
    lcp_iperf "ring 2 UDP 1400-byte at 1 Gbit/s (89 kpps offered)" vrf-afxdp $AX $BD:5302 -u -b 1G -l 1400 -w 4M
    lcp_iperf "ring 1 reverse UDP 1400-byte at 1 Gbit/s" vrf-dpdk $AD $BX:5301 -u -b 1G -l 1400 -w 4M -R
    b "ip vrf exec vrf-afxdp pkill -x iperf3 2>/dev/null; ip vrf exec vrf-dpdk pkill -x iperf3 2>/dev/null; true" >/dev/null 2>&1
    # Established alone is one sample: a session that reset and came back
    # during the load (the per-frame pump did that at 85% loss) would pass.
    for h in A B; do
        s=$(bgp_state $h)
        [ "$(grep -c ' Established 1 ' <<<"$s")" = 2 ] && ok "$h: both sessions still Established after the control-plane load" || bad "$h: $s"
        u0=$([ $h = A ] && echo "$LU0_A" || echo "$LU0_B"); u1=$(awk '{print $5}' <<<"$s" | paste -sd' ')
        awk -v a="$u0" -v b="$u1" 'BEGIN{n=split(a,x," "); split(b,y," "); for(i=1;i<=n;i++) if (y[i]+0 < x[i]+0) exit 1}' \
            && ok "$h: session uptimes only grew ($u0 -> $u1 ms)" || bad "$h: a session reset under the load (uptime $u0 -> $u1)"
        grep -qiE "panic|fatal" <(run $h "cat $LOG") && bad "$h: panic in $LOG" || ok "$h: no panics in $LOG"
    done
fi

if [ "$PHASE" = down ] || [ "$PHASE" = all ]; then
    sec "teardown: both boxes back to the kernel"
    for h in A B; do
        r=$(box_down $h)
        echo "$r" | sed "s/^/  $h: /"
        grep -q "drv=ena" <<<"$r" && grep -qE "ens6 +UP +10.0.2." <<<"$r" && ok "$h: ens6 back on ena with its address" || bad "$h: restore: $(tail -3 <<<"$r" | paste -sd' ')"
        grep -q "9001 9001" <<<"$r" && ok "$h: ens6 and $XDEV at mtu 9001" || bad "$h: mtus after restore"
        x=$(sed -n '/^[0-9]*$/p' <<<"$r" | tail -2 | head -1)
        [ "$x" = 0 ] && ok "$h: no XDP program left on $XDEV" || bad "$h: $x xdp lines on $XDEV"
        y=$(sed -n '/^[0-9]*$/p' <<<"$r" | tail -1)
        [ "$y" = 0 ] && ok "$h: no TAP or VRF device left" || bad "$h: $y lcp-/vrf- devices left"
        grep -q DOCKER-STOPPED <<<"$r" && ok "$h: docker stopped" || bad "$h: docker still running"
    done
    b "ping -c 3 -i 0.2 -W 2 -M do -s 8972 $AD >/dev/null" && ok "B -> A kernel jumbo ping on ens6 after the restore" || bad "kernel ping after the restore"
    b "ping -c 3 -i 0.2 -W 2 -M do -s 8972 -I $BX $AX >/dev/null" && ok "B -> A kernel jumbo ping on $XDEV after the restore" || bad "kernel ping on $XDEV after the restore"
    OTHER_A_AFTER=$(other_ifaces "$A"); OTHER_B_AFTER=$(other_ifaces "$B")
    [ "$OTHER_A_BEFORE" = "$OTHER_A_AFTER" ] && ok "A: every other interface untouched" || { bad "A: another interface changed"; diff <(echo "$OTHER_A_BEFORE") <(echo "$OTHER_A_AFTER") | sed 's/^/    /'; }
    [ "$OTHER_B_BEFORE" = "$OTHER_B_AFTER" ] && ok "B: every other interface untouched" || { bad "B: another interface changed"; diff <(echo "$OTHER_B_BEFORE") <(echo "$OTHER_B_AFTER") | sed 's/^/    /'; }
fi

echo
echo "== $pass passed, $fail failed =="
[ $fail = 0 ]
