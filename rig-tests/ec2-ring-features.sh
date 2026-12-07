#!/usr/bin/env bash
# The feature sweep on the EC2 two-NIC pair: the standard features, each run
# across two physically separate NICs per box (ens6 on DPDK, ens7 on AF_XDP)
# instead of VLANs on one port, which is how every rig test before this one
# was wired. Same hardware, addressing and netns hosts as ec2-ring-bgp.sh:
#
#   netns hA                 host A                                     host B                      netns hB
#   192.168.71.10 --va-d--> [table dpdk : ens6 DPDK 10.0.2.132] ==ring 1==> [ens7 AF_XDP 10.0.2.103 : table afxdp] --vb-x--> 192.168.74.10
#   192.168.72.10 <--va-x-- [table afxdp: ens7 AF_XDP 10.0.2.62] <==ring 2== [ens6 DPDK 10.0.2.196 : table dpdk]  <--vb-d-- 192.168.73.10
#
# The phases build on each other, one daemon, live commits between them:
#   up     ports + linux-cp on all four (the two ENIs and the two veths), the
#          TAPs in one kernel VRF per ENI, FRR (zebra + ospfd) in a container
#   ospf   FRR OSPF over linux-cp, one NBMA adjacency per ring -- the VPC
#          carries no multicast, so the hellos are unicast (`neighbor`)
#   bgp    FRR away, linux-cp off the ENIs, the built-in BGP speaker on the
#          host stack: one eBGP session per ring, teraplane to teraplane, redistribute
#          connected; the routes now come from `bgp`, not linux-cp
#   acl    a stateless filter on a DPDK port and a stateful one on an AF_XDP
#          port (plus the veth on the reply side), BGP kept alive through them
#   dpi    application terms on the AF_XDP port (needs a binary built with
#          nDPI: the default BIN_DPDK is one; skipped otherwise)
#   vxlan  ring 2 becomes a stretched L2: the x/d access legs bridged, VXLAN
#          encap out AF_XDP and decap in on DPDK (and the reverse)
#   down   everything back to the kernel
#
# The management ENI carries this ssh session; it is NEVER named here, and
# the wrappers refuse any command that names it (`refuse` below).
#
# Usage: SSHPASS=... [A=root@a B=root@b] [BIN_DPDK=...] bash rig-tests/ec2-ring-features.sh [up|ospf|bgp|acl|dpi|vxlan|down|all]
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
BIN_DPDK=${BIN_DPDK:-/root/tp/teraplane-p-dpdk}
RC=${RC:-/root/tp/teractl-j}
SOCK=/root/tp/feat.sock
CONF=/root/tp/feat.conf
LOG=/root/tp/feat.log
FRRDIR=/root/tp/frr-feat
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
HAVE_DPI=1
for h in A B; do
    run $h "test -x $BIN_DPDK && test -x $RC && $BIN_DPDK -drivers 2>/dev/null | grep -q dpdk" && ok "$h has $BIN_DPDK (dpdk-capable) and $RC" || { bad "$h lacks the binaries"; [ "$PHASE" = down ] || exit 1; }
    run $h "grep -qa ndpi_finalize_initialization $BIN_DPDK" || HAVE_DPI=""
    run $h "systemctl -q is-active docker || systemctl start docker; docker image inspect $FRRIMG >/dev/null 2>&1" && ok "$h: docker up with $FRRIMG" || { bad "$h: docker/$FRRIMG missing"; [ "$PHASE" = down ] || exit 1; }
done
[ -n "$HAVE_DPI" ] && ok "the binary carries the nDPI classifier: the dpi phase runs" || info "the binary has no classifier: the dpi phase is skipped (build with -tags dpdk,ndpi)"

vp() { [ "$1" = A ] && echo va || echo vb; }
ns() { [ "$1" = A ] && echo hA || echo hB; }
dnet() { [ "$1" = A ] && echo 192.168.71 || echo 192.168.73; }
xnet() { [ "$1" = A ] && echo 192.168.72 || echo 192.168.74; }
dip() { [ "$1" = A ] && echo "$AD" || echo "$BD"; }
xip() { [ "$1" = A ] && echo "$AX" || echo "$BX"; }
asn() { [ "$1" = A ] && echo 65001 || echo 65002; }
# The d-leg (dpdk) side of one box peers with the x-leg (afxdp) ENI of the other.
dpeer() { [ "$1" = A ] && echo "$BX" || echo "$AX"; }
xpeer() { [ "$1" = A ] && echo "$BD" || echo "$AD"; }
other() { [ "$1" = A ] && echo B || echo A; }

# ---------------------------------------------------------------------------
# Config variants. Each is the WHOLE file (the daemon loads it at start, the
# later phases `config load` + `commit` it). Selected by the first argument.
#   lcp    linux-cp on all four ports, no bgp block            (up, ospf)
#   bgp    linux-cp off the ENIs, the built-in speaker on      (bgp)
#   acl    bgp + the filters                                   (acl)
#   dpi    acl + system flows/dpi + application terms          (dpi)
#   vxlan  bgp + ring 2 bridged over VXLAN                     (vxlan)
write_conf() {
    local kind=$1 h=$2 v=$(vp $2) D=$(dnet $2) X=$(xnet $2) DIP=$(dip $2) XIP=$(xip $2) AS=$(asn $2) PAS=$(asn $(other $2))
    local lcp="linux-cp on;" sys="" bgp="" acl="" bd="" xleg dleg dacl="" xacl="" vxacl="" enifilt=""
    case $kind in lcp) ;; *) lcp="";; esac
    case $kind in bgp|acl|dpi|vxlan)
        bgp="    bgp {
        local-as $AS; router-id $DIP; redistribute connected;
        filter hosts { permit 192.168.0.0/16 orlonger; }
        neighbor $(dpeer $h) { peer-as $PAS; table dpdk;  import hosts; export hosts; }   # ring via ens6
        neighbor $(xpeer $h) { peer-as $PAS; table afxdp; import hosts; export hosts; }   # ring via $XDEV
    }";;
    esac
    # The filters sit on A only: ring 1's reply direction enters A on ens6
    # (DPDK, stateless), ring 2's forward direction enters A on ens7 (AF_XDP,
    # stateful) and its reply direction on va-x (the veth). B forwards plain.
    if [ "$h" = A ]; then case $kind in acl|dpi)
        dacl="ingress-acl ring1-in;"; xacl="ingress-acl wan-in;"; vxacl="ingress-acl lan-out;"
        local app="" opened="9401 5201"
        if [ "$kind" = dpi ]; then
            opened="9401 5201 6881 8443 8080"
            app="        term block-torrent { application bittorrent; count torrent; action deny; }
        term work-web      { protocol tcp; destination-port 8443; application worksite; count work; action permit; }"
            sys="    flows { enable; }
    dpi { enable; packet-budget 8; classify-timeout 2; protocols-file /root/tp/protos.txt; }"
        fi
        acl="acl {
    filter ring1-in {                        # A ens6 (DPDK): stateless
        term bgp-to-us     { protocol tcp; destination-port 179; action permit; }
        term bgp-from-peer { protocol tcp; source-port 179; action permit; }
        term drop-udp-9999 { protocol udp; destination-port 9999; count udp9999; action deny; }
        term icmp          { protocol icmp; count ring1-icmp; action permit; }
        term ring-hosts    { source $(xnet B).0/24; count ring1; action permit; }
        default-action deny;
    }
    filter wan-in {                          # A $XDEV (AF_XDP): stateful, the client side
        term bgp-to-us     { protocol tcp; destination-port 179; action permit; }
        term bgp-from-peer { protocol tcp; source-port 179; action permit; }
$app
        term open-tcp      { protocol tcp; destination-port [ $opened ]; state new; count opened; action permit; }
        term ping          { protocol icmp; icmp-type 8; state new; action permit; }
        term returns       { state established; count returns; action permit; }
        default-action deny;
    }
    filter lan-out {                         # A va-x (veth): the server side may only reply
        term keep          { state established; count kept; action permit; }
        term ping          { protocol icmp; icmp-type 8; state new; action permit; }
        default-action deny;
    }
}";;
    esac; fi
    # vxlan: the x leg on A and the d leg on B are bridge members of one
    # domain; A's VTEP is its AF_XDP address, B's its DPDK address. The member
    # carries the underlay's table so the encapsulated packet is routed there.
    xleg="address $X.1/24; table afxdp;"; dleg="address $D.1/24; table dpdk;"
    # A bridge member carries no linux-cp (routed interfaces only).
    local xlcp="linux-cp on;" dlcp="linux-cp on;"
    if [ "$kind" = vxlan ]; then
        if [ "$h" = A ]; then xleg="bridge-domain ov; table afxdp;"; xlcp=""; bd="bridge-domains { ov { vxlan { vni 100; local $XIP; remote $(xpeer $h); } } }"
        else dleg="bridge-domain ov; table dpdk;"; dlcp=""; bd="bridge-domains { ov { vxlan { vni 100; local $DIP; remote $(dpeer $h); } } }"; fi
    fi
    runsh $h <<EOS
cat > $CONF <<CONF
# EC2 host $h, feature sweep ($kind): ens6 on DPDK (table dpdk), $XDEV on
# AF_XDP (table afxdp), a veth access leg per table; the ring at mtu $MTU.
system { hostname ec2-$h;
$sys
}
interfaces {
    ens6 { driver dpdk; dpdk { device $PCI; } queues 4; mtu $MTU; address $DIP/24; table dpdk; $lcp $dacl }
    $XDEV { driver afxdp; queues 4; mtu $MTU; address $XIP/24; table afxdp; $lcp $xacl }
    $v-d { driver afpacket; mtu $AMTU; $dleg $dlcp }
    $v-x { driver afpacket; mtu $AMTU; $xleg $xlcp $vxacl }
}
$acl
$bd
routing {
    table dpdk  { }
    table afxdp { }
$bgp
}
CONF
EOS
}

# write_frr <A|B>: zebra + ospfd, one OSPF instance per kernel VRF. The VPC
# forwards no multicast, so the TAP runs NBMA: unicast hellos to the one
# configured neighbor (the other box's ENI on that ring). The veth TAP is
# passive: it carries the netns /24 into the LSDB, nothing peers on it.
write_frr() {
    local h=$1 v=$(vp $1) D=$(dnet $1) X=$(xnet $1) DIP=$(dip $1) XIP=$(xip $1)
    runsh $h <<EOS
mkdir -p $FRRDIR
cat > $FRRDIR/daemons <<D
zebra=yes
ospfd=yes
vtysh_enable=yes
zebra_options=" -A 127.0.0.1 -s 90000000"
ospfd_options=" -A 127.0.0.1"
D
echo "service integrated-vtysh-config" > $FRRDIR/vtysh.conf
cat > $FRRDIR/frr.conf <<F
frr defaults traditional
hostname ec2-$h
log stdout informational
!
interface lcp-ens6 vrf vrf-dpdk
 ip ospf network non-broadcast
 ip ospf hello-interval 2
 ip ospf dead-interval 8
!
interface lcp-$v-d vrf vrf-dpdk
 ip ospf passive
!
interface lcp-$XDEV vrf vrf-afxdp
 ip ospf network non-broadcast
 ip ospf hello-interval 2
 ip ospf dead-interval 8
!
interface lcp-$v-x vrf vrf-afxdp
 ip ospf passive
!
router ospf vrf vrf-dpdk
 ospf router-id $DIP
 network 10.0.2.0/24 area 0
 network $D.0/24 area 0
 neighbor $(dpeer $h) poll-interval 2
!
router ospf vrf vrf-afxdp
 ospf router-id $XIP
 network 10.0.2.0/24 area 0
 network $X.0/24 area 0
 neighbor $(xpeer $h) poll-interval 2
!
F
EOS
}

# box_up <A|B>: hugepages, vfio-pci on ens6, the veth pair into the netns
# host, the daemon; then the four TAPs into their VRFs and FRR on top.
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
for i in \$(seq 1 40); do [ -d /sys/class/net/lcp-ens6 ] && [ -d /sys/class/net/lcp-$XDEV ] && [ -d /sys/class/net/lcp-$v-d ] && [ -d /sys/class/net/lcp-$v-x ] && break; sleep 0.5; done
ip -br addr show | grep '^lcp-'
ip link add vrf-dpdk type vrf table 100 && ip link set vrf-dpdk up
ip link add vrf-afxdp type vrf table 101 && ip link set vrf-afxdp up
ip link set lcp-ens6 master vrf-dpdk; ip link set lcp-$v-d master vrf-dpdk
ip link set lcp-$XDEV master vrf-afxdp; ip link set lcp-$v-x master vrf-afxdp
echo "vrf-members \$(ip -br link show master vrf-dpdk | awk '{print \$1}' | sort | paste -sd' ') / \$(ip -br link show master vrf-afxdp | awk '{print \$1}' | sort | paste -sd' ')"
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

# ---------------------------------------------------------------------------
# readers
routes() { run $1 "$RC -socket $SOCK show routes -table $2 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'"; }
show() { run $1 "$RC -socket $SOCK $2 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'"; }
# commit <A|B>: load the config file the last write_conf wrote and commit it.
# On ENA a change that restarts the ports is refused (net_ena cannot be probed
# twice in one process; the refusal is the fix for the dataplane-down this
# sweep first hit), so that answer is asserted and the daemon restarted with
# the file, which is what an operator on ENA does.
commit() {
    local h=$1 r
    r=$(run $h "$RC -socket $SOCK config load $CONF 2>&1 && $RC -socket $SOCK commit 2>&1; echo rc=\$?" | sed 's/\x1b\[[0-9;]*m//g' | tail -3)
    if grep -q "restarts the ports, and .* net_ena .* cannot be reopened in this process" <<<"$r"; then
        ok "$h: the live commit was refused as a port restart on net_ena (the daemon keeps forwarding); restarting teraplane with the file"
        restart_daemon $h
        return
    fi
    grep -q "^rc=0" <<<"$r" || { bad "$h: commit: $(paste -sd' ' <<<"$r")"; return 1; }
    ok "$h: committed live ($(tail -2 <<<"$r" | head -1))"
}
# restart_daemon <A|B>: stop the daemon (by its config path, never by binary
# name), start it on the current file, put whatever TAPs it builds back in
# their VRFs (the VRF devices outlive the daemon).
restart_daemon() {
    local h=$1 v=$(vp $1) r
    r=$(runsh $h <<EOS
pkill -f -- "-config $CONF" 2>/dev/null
for i in \$(seq 1 40); do pgrep -f -- "-config $CONF" >/dev/null || break; sleep 0.5; done
rm -f $SOCK
setsid timeout -k 5 14400 $BIN_DPDK -config $CONF -socket $SOCK -state-dir '' -log-level info >> $LOG 2>&1 < /dev/null &
for i in \$(seq 1 60); do [ -S $SOCK ] && break; sleep 0.5; done
[ -S $SOCK ] && echo DAEMON-UP || { echo DAEMON-FAILED; tail -5 $LOG | cut -c1-300; }
sleep 1.5
for t in \$(ip -br link | awk '/^lcp-/{print \$1}' | sed 's/@.*//'); do
    case \$t in lcp-ens6|lcp-$v-d) ip link set \$t master vrf-dpdk;; *) ip link set \$t master vrf-afxdp;; esac
done
echo "taps \$(ip -br link | awk '/^lcp-/{print \$1}' | sed 's/@.*//' | sort | paste -sd' ')"
EOS
    )
    grep -q DAEMON-UP <<<"$r" && ok "$h: teraplane restarted on $CONF ($(grep taps <<<"$r"))" || bad "$h: restart: $(paste -sd' ' <<<"$r")"
}
ospf_state() { # "vrf neighbor state" per adjacency
    runsh $1 <<EOS
docker exec tp-frr vtysh -c "show ip ospf vrf all neighbor json" 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin)
for vrf,v in sorted(d.items()):
    if not isinstance(v,dict): continue
    for nb,lst in sorted(v.get("neighbors",{}).items()):
        for e in lst: print(vrf, nb, e.get("nbrState","?").split("/")[0], e.get("converged", e.get("state","")))
'
EOS
}
bgp_native() { show $1 "show bgp"; }
# acl_hits <A|B> <term>
acl_hits() {
    run $1 "$RC -socket $SOCK -json show acl 2>/dev/null | python3 -c \"import json,sys
d=json.load(sys.stdin); fs=d if isinstance(d,list) else d.get('filters',d.get('Filters',[]))
h=0
for f in fs:
    for t in f.get('terms',f.get('Terms',[])):
        if t.get('name',t.get('Name'))=='$2': h=t.get('hits',t.get('Hits',0))
print(h)\"" 2>/dev/null | head -1
}
dpifield() { run $1 "$RC -socket $SOCK -json show dpi 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get(\"$2\",\"\"))'" 2>/dev/null | head -1; }
ifrow() { # "rx tx rxBytes txBytes rxOversize txOversize txDrops rxDrops"
    run $1 "$RC -socket $SOCK -json show interfaces 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin); ifs=d.get(\"result\",d) if isinstance(d,dict) else d
for i in ifs:
    if i.get(\"name\")==\"$2\":
        print(i.get(\"rxPackets\",0),i.get(\"txPackets\",0),i.get(\"rxBytes\",0),i.get(\"txBytes\",0),i.get(\"rxOversize\",0),i.get(\"txOversize\",0),i.get(\"txDrops\",0),i.get(\"rxDrops\",0))'"
}
panics() { for h in A B; do pn=$(run $h "grep -c -E 'panic|fatal error' $LOG"); [ "${pn:-0}" = 0 ] && ok "$h: no panics in $LOG" || bad "$h: $pn panic lines in $LOG"; done; }
# pingcheck <A|B> <label> <src-leg-ip or ""> <dst> <size>
pingcheck() {
    local h=$1 label=$2 src=$3 dst=$4 size=$5 n=$(ns $1) opt=""
    [ -n "$src" ] && opt="-I $src"
    local pr; pr=$(run $h "ip netns exec $n ping -c 20 -i 0.05 -W 1 -M do -s $size $opt $dst 2>&1 | tail -2 | head -1")
    grep -q " 0% packet loss" <<<"$pr" && ok "$label: 20/20 $((size+28))-byte pings" || bad "$label ($((size+28))-byte): $pr"
}
nopingcheck() {
    local h=$1 label=$2 src=$3 dst=$4 n=$(ns $1) opt=""
    [ -n "$src" ] && opt="-I $src"
    local pr; pr=$(run $h "ip netns exec $n ping -c 3 -i 0.2 -W 1 $opt $dst 2>&1 | tail -2 | head -1")
    grep -q "100% packet loss" <<<"$pr" && ok "$label: unreachable as intended ($pr)" || bad "$label: reachable: $pr"
}
# iperf_tcp <A|B> <label> <bind> <dst> [extra] : floor 1 Gbit/s (a stuck
# path yields well-formed zeros).
iperf_tcp() {
    GBPS=0
    local h=$1 label=$2 bind=$3 dst=$4 extra=${5:-} n=$(ns $1) opt=""
    [ -n "$bind" ] && opt="-B $bind"
    local r; r=$(run $h "ip netns exec $n timeout $((SECS+10)) iperf3 -c $dst $opt $extra -t $SECS -J 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); e=d[\"end\"]
print(\"%.2f %.2f %d\" % (e[\"sum_sent\"][\"bits_per_second\"]/1e9, e[\"sum_received\"][\"bits_per_second\"]/1e9, e[\"sum_sent\"].get(\"retransmits\",-1)))' 2>/dev/null")
    if [ -n "$r" ]; then
        set -- $r
        awk -v g=$2 'BEGIN{exit !(g>=1.0)}' && ok "$label: TCP $2 Gbit/s received (sent $1, retransmits $3)" || bad "$label: TCP $2 Gbit/s received, below the 1 Gbit/s floor"
        GBPS=$2
    else
        bad "$label: iperf3 TCP produced no result"
    fi
}
# servers <A|B> <leg-ip>: iperf3 + a raw HTTP responder on 9401 in the netns
# host. The responder is a script file so the pkill does not match the shell
# that starts it (`pkill -f` self-matches a `sh -c` carrying the pattern).
servers() {
    local h=$1 ip=$2 n=$(ns $1) r
    r=$(runsh $h <<EOS
cat > /root/tp/http9401.py <<'PY'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 9401)); s.listen(16)
while True:
    c, _ = s.accept()
    try:
        c.recv(4096); c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK")
    except OSError:
        pass
    c.close()
PY
pkill -f http9401.py 2>/dev/null
ip netns exec $n pkill -x iperf3 2>/dev/null
ip netns exec $n iperf3 -s -D -p 5201 -B $ip
ip netns exec $n setsid python3 /root/tp/http9401.py $ip >/dev/null 2>&1 < /dev/null &
sleep 0.5
ip netns exec $n ss -ltn | grep -cE ':(5201|9401) '
EOS
    )
    [ "$(tail -1 <<<"$r")" = 2 ] || bad "$h: listeners in $n: $r"
}
# curlcheck <A|B> <label> <src-ip> <url> <want: ok|fail>
curlcheck() {
    local h=$1 label=$2 src=$3 url=$4 want=$5 n=$(ns $1) r
    r=$(run $h "ip netns exec $n curl -s -m 3 --interface $src $url 2>&1; echo \" rc=\$?\"")
    case $want in
        ok)   grep -q "^OK rc=0" <<<"$r" && ok "$label: fetched" || bad "$label: '$r'";;
        fail) grep -q "rc=0" <<<"$r" && bad "$label: fetched but must be blocked" || ok "$label: blocked (curl $r)";;
    esac
}

# ---------------------------------------------------------------------------
if [ "$PHASE" = up ] || [ "$PHASE" = all ]; then
    sec "bring-up: both boxes, linux-cp on all four ports, FRR (zebra + ospfd)"
    for h in A B; do
        write_conf lcp $h; write_frr $h
        r=$(box_up $h)
        echo "$r" | sed "s/^/  $h: /"
        grep -q "drv=vfio-pci" <<<"$r" && ok "$h: $PCI (ens6) bound to vfio-pci" || bad "$h: bind: $(grep -i vfio <<<"$r" | head -1)"
        grep -q DAEMON-UP <<<"$r" && ok "$h: teraplane up: ens6 dpdk + $XDEV afxdp + two afpacket veths" || { bad "$h: daemon did not start"; run $h "grep -iE 'error|dpdk|afxdp' $LOG | head -8 | cut -c1-300" | sed 's/^/  /'; }
        [ "$(grep -c '^lcp-' <<<"$r")" = 4 ] && ok "$h: four TAPs (both ENIs, both veths)" || bad "$h: $(grep -c '^lcp-' <<<"$r") TAPs"
        v=$(vp $h)
        grep -q "vrf-members lcp-ens6 lcp-$v-d / lcp-$XDEV lcp-$v-x" <<<"$r" && ok "$h: vrf-dpdk = lcp-ens6 + lcp-$v-d, vrf-afxdp = lcp-$XDEV + lcp-$v-x" || bad "$h: VRF enslavement: $(grep -E 'vrf-members' <<<"$r")"
        grep -q FRR-UP <<<"$r" && ok "$h: FRR container up (host network, privileged)" || bad "$h: FRR did not start"
    done
    for h in A B; do
        line=$(run $h "grep 'dpdk via packetio' $LOG | head -1")
        grep -q "driver=net_ena" <<<"$line" && grep -q "link_up=true" <<<"$line" && ok "$h: net_ena on $PCI, link up" || bad "$h: no net_ena open line"
        show $h "show interfaces" | grep -E "^ *(ens6|$XDEV|v[ab]-[dx]) " | sed "s/^/  $h: /"
        show $h "show linux-cp" | sed "s/^/  $h: /"
    done
fi

if [ "$PHASE" = ospf ] || [ "$PHASE" = all ]; then
    sec "OSPF over linux-cp: one NBMA adjacency per ring (unicast hellos, the VPC has no multicast)"
    full=""
    for i in $(seq 1 60); do
        sa=$(ospf_state A); sb=$(ospf_state B)
        [ "$(grep -c ' Full' <<<"$sa")" = 2 ] && [ "$(grep -c ' Full' <<<"$sb")" = 2 ] && { full=1; break; }
        sleep 1
    done
    echo "$sa" | sed 's/^/  A: /'; echo "$sb" | sed 's/^/  B: /'
    [ -n "$full" ] && ok "both adjacencies Full on both boxes (after ~${i}s)" || { bad "OSPF did not reach Full"; run A "docker logs tp-frr 2>&1 | tail -12" | sed 's/^/  A frr: /'; }
    # SPF runs on its own timer after the exchange; wait for the routes
    # themselves rather than assume a delay.
    for i in $(seq 1 40); do
        n=$(for h in A B; do run $h "ip route show vrf vrf-dpdk proto ospf; ip route show vrf vrf-afxdp proto ospf"; done | grep -c 192.168)
        [ "$n" = 4 ] && break; sleep 1
    done
    [ "$n" = 4 ] && ok "all four OSPF routes in the kernel VRFs (after ~${i}s more)" || bad "$n of 4 OSPF routes in the kernel after 40s"
    sleep 1
    for h in A B; do
        o=$(other $h)
        kd=$(run $h "ip route show vrf vrf-dpdk proto ospf"); kx=$(run $h "ip route show vrf vrf-afxdp proto ospf")
        info "$h kernel vrf-dpdk (ospf): $(paste -sd'|' <<<"$kd")"; info "$h kernel vrf-afxdp (ospf): $(paste -sd'|' <<<"$kx")"
        grep -qE "$(xnet $o).0/24 (nhid [0-9]+ )?via $(dpeer $h) dev lcp-ens6" <<<"$kd" && ok "$h vrf-dpdk: $(xnet $o).0/24 via $(dpeer $h) dev lcp-ens6 (ospf)" || bad "$h vrf-dpdk kernel route: $kd"
        grep -qE "$(dnet $o).0/24 (nhid [0-9]+ )?via $(xpeer $h) dev lcp-$XDEV" <<<"$kx" && ok "$h vrf-afxdp: $(dnet $o).0/24 via $(xpeer $h) dev lcp-$XDEV (ospf)" || bad "$h vrf-afxdp kernel route: $kx"
        rd=$(routes $h dpdk); rx=$(routes $h afxdp)
        grep -E "192.168" <<<"$rd" | sed "s/^/  $h table dpdk:  /"; grep -E "192.168" <<<"$rx" | sed "s/^/  $h table afxdp: /"
        grep -qE "$(xnet $o).0/24 .*$(dpeer $h)" <<<"$rd" && ! grep -q "$(dnet $o).0/24" <<<"$rd" && ok "$h table dpdk holds $(xnet $o).0/24 via $(dpeer $h) only" || bad "$h table dpdk: wrong routes"
        grep -qE "$(dnet $o).0/24 .*$(xpeer $h)" <<<"$rx" && ! grep -q "$(xnet $o).0/24" <<<"$rx" && ok "$h table afxdp holds $(dnet $o).0/24 via $(xpeer $h) only" || bad "$h table afxdp: wrong routes"
    done
    sec "forwarding on the OSPF routes"
    for size in 56 $((MTU-28)); do
        pingcheck A "hA d-leg -> hB x-leg [A dpdk => B afxdp, back B afxdp => A dpdk]" "" "$(xnet B).10" $size
        pingcheck B "hB d-leg -> hA x-leg [B dpdk => A afxdp, back A afxdp => B dpdk]" "" "$(xnet A).10" $size
    done
    servers A "$(xnet A).10"; servers B "$(xnet B).10"; sleep 1
    iperf_tcp A "ring 1: hA -> hB x-leg [A dpdk => B afxdp]" "" "$(xnet B).10"
    iperf_tcp B "ring 2: hB -> hA x-leg [B dpdk => A afxdp]" "" "$(xnet A).10"
    for h in A B; do
        s=$(ospf_state $h); [ "$(grep -c ' Full' <<<"$s")" = 2 ] && ok "$h: both adjacencies still Full after the load" || bad "$h: $s"
    done
    panics
fi

if [ "$PHASE" = bgp ] || [ "$PHASE" = all ]; then
    sec "the built-in BGP speaker: FRR away, linux-cp off the ENIs, one eBGP session per ring on the host stack"
    # docker stop, not rm -f: zebra withdraws its kernel routes on SIGTERM;
    # killed, it leaves them in the kernel and linux-cp rightly keeps them.
    for h in A B; do run $h "docker stop -t 15 tp-frr >/dev/null 2>&1; docker rm -f tp-frr >/dev/null 2>&1; true"; done
    gone=""; for i in $(seq 1 20); do routes A dpdk | grep -q "$(xnet B).0/24" || { gone=1; break; }; sleep 0.5; done
    if [ -n "$gone" ]; then ok "A table dpdk lost the OSPF route within $((i/2))s of FRR stopping (zebra withdrew, linux-cp followed)"
    else
        # The kernel decides: a route zebra left behind stays in teraplane too.
        k=$(a "ip route show vrf vrf-dpdk proto ospf | grep -c $(xnet B).0/24")
        [ "$k" = 1 ] && info "the container left $(xnet B).0/24 in the kernel (zebra did not withdraw on stop); linux-cp keeps what the kernel holds" || bad "A table dpdk holds $(xnet B).0/24 with no kernel route behind it"
        a "ip route del $(xnet B).0/24 vrf vrf-dpdk; ip route del $(dnet B).0/24 vrf vrf-afxdp" >/dev/null 2>&1
        b "ip route del $(xnet A).0/24 vrf vrf-dpdk; ip route del $(dnet A).0/24 vrf vrf-afxdp" >/dev/null 2>&1
        gone=""; for i in $(seq 1 20); do routes A dpdk | grep -q "$(xnet B).0/24" || { gone=1; break; }; sleep 0.5; done
        [ -n "$gone" ] && ok "A table dpdk withdrew $(xnet B).0/24 within $((i/2))s of the kernel route going" || bad "A table dpdk still has $(xnet B).0/24 after the kernel route was deleted"
    fi
    for h in A B; do write_conf bgp $h; commit $h; done
    for h in A B; do
        t=$(run $h "ip -br link | grep -cE '^lcp-(ens6|$XDEV)'"); [ "$t" = 0 ] && ok "$h: the ENI TAPs are gone (linux-cp off), the veth TAPs stay" || bad "$h: $t ENI TAPs remain"
    done
    est=""
    for i in $(seq 1 60); do
        sa=$(bgp_native A); sb=$(bgp_native B)
        [ "$(grep -ci 'ESTABLISHED' <<<"$sa")" = 2 ] && [ "$(grep -ci 'ESTABLISHED' <<<"$sb")" = 2 ] && { est=1; break; }
        sleep 1
    done
    echo "$sa" | sed 's/^/  A: /'; echo "$sb" | sed 's/^/  B: /'
    [ -n "$est" ] && ok "all four sessions ESTABLISHED, teraplane to teraplane over both NICs (after ~${i}s)" || { bad "the built-in speaker did not converge"; run A "grep -iE 'bgp|host stack' $LOG | tail -8 | cut -c1-300" | sed 's/^/  A: /'; }
    sleep 2
    for h in A B; do
        o=$(other $h)
        rd=$(routes $h dpdk); rx=$(routes $h afxdp)
        grep -E "192.168" <<<"$rd" | sed "s/^/  $h table dpdk:  /"; grep -E "192.168" <<<"$rx" | sed "s/^/  $h table afxdp: /"
        grep -qE "$(xnet $o).0/24 .*$(dpeer $h).*bgp" <<<"$rd" && ! grep -q "$(dnet $o).0/24" <<<"$rd" && ok "$h table dpdk: $(xnet $o).0/24 via $(dpeer $h), source bgp, nothing else" || bad "$h table dpdk: wrong routes"
        grep -qE "$(dnet $o).0/24 .*$(xpeer $h).*bgp" <<<"$rx" && ! grep -q "$(xnet $o).0/24" <<<"$rx" && ok "$h table afxdp: $(dnet $o).0/24 via $(xpeer $h), source bgp, nothing else" || bad "$h table afxdp: wrong routes"
        grep -q "10.0.2.0/24" <<<"$(grep bgp <<<"$rd$rx")" && bad "$h: the ENI subnet leaked through the export filter" || ok "$h: the export filter kept 10.0.2.0/24 off the wire"
    done
    sec "forwarding on the BGP routes"
    for size in 56 $((MTU-28)); do
        pingcheck A "hA d-leg -> hB x-leg [A dpdk => B afxdp]" "" "$(xnet B).10" $size
        pingcheck B "hB d-leg -> hA x-leg [B dpdk => A afxdp]" "" "$(xnet A).10" $size
    done
    servers A "$(xnet A).10"; servers B "$(xnet B).10"; sleep 1
    iperf_tcp A "ring 1: hA -> hB x-leg [A dpdk => B afxdp]" "" "$(xnet B).10"
    iperf_tcp B "ring 2: hB -> hA x-leg [B dpdk => A afxdp]" "" "$(xnet A).10"
    for h in A B; do [ "$(bgp_native $h | grep -ci ESTABLISHED)" = 2 ] && ok "$h: both sessions still ESTABLISHED after the load" || bad "$h: $(bgp_native $h)"; done
    panics
fi

if [ "$PHASE" = acl ] || [ "$PHASE" = all ]; then
    sec "ACLs: stateless on A ens6 (DPDK), stateful on A $XDEV (AF_XDP) + va-x; BGP must survive them"
    write_conf acl A; commit A
    sleep 3
    [ "$(bgp_native A | grep -ci ESTABLISHED)" = 2 ] && ok "A: both BGP sessions still ESTABLISHED behind the filters (tcp/179 terms)" || bad "A: BGP after the ACL commit: $(bgp_native A)"
    show A "show acl" | grep -E "filter|term" | head -20 | sed 's/^/  A: /'
    servers A "$(xnet A).10"; servers B "$(xnet B).10"; sleep 1
    sec "stateful, ring 2: hB d-leg is the client, hA x-leg the server"
    o0=$(acl_hits A open-tcp); k0=$(acl_hits A keep); r0=$(acl_hits A returns)
    curlcheck B "hB -> hA x-leg :9401 (state new on $XDEV, reply state established on va-x)" "$(dnet B).10" "http://$(xnet A).10:9401/" ok
    o1=$(acl_hits A open-tcp); k1=$(acl_hits A keep); r1=$(acl_hits A returns)
    [ "$o1" -gt "$o0" ] && ok "open-tcp counted the SYN ($o0 -> $o1)" || bad "open-tcp $o0 -> $o1"
    [ "$k1" -gt "$k0" ] && ok "lan-out/keep counted the server's replies ($k0 -> $k1)" || bad "keep $k0 -> $k1"
    [ "$r1" -gt "$r0" ] && ok "wan-in/returns counted the client's later packets ($r0 -> $r1)" || bad "returns $r0 -> $r1"
    pingcheck B "hB d-leg ping hA x-leg (icmp state new)" "" "$(xnet A).10" 56
    curlcheck A "hA x-leg -> hB d-leg :9401 (no new-flow term on lan-out)" "$(xnet A).10" "http://$(dnet B).10:9401/" fail
    iperf_tcp B "ring 2 under the stateful filters: hB -> hA x-leg" "" "$(xnet A).10"
    iperf_tcp B "ring 2 reverse (-R) on the same session" "" "$(xnet A).10" -R
    fl=$(show A "show flows" | head -3 | paste -sd'|'); info "A show flows: $fl"
    sec "stateless, ring 1: the reply direction enters A on ens6 (DPDK)"
    u0=$(acl_hits A drop-udp-9999); h0=$(acl_hits A ring-hosts)
    a "rm -f /root/tp/udp-got.txt; ip netns exec hA setsid python3 -c '
import socket,select,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((\"$(dnet A).10\",9999))
t=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); t.bind((\"$(dnet A).10\",9998))
got={9999:0,9998:0}; end=time.time()+4
while time.time()<end:
    r,_,_=select.select([s,t],[],[],0.2)
    for x in r:
        x.recv(2048); got[x.getsockname()[1]]+=1
open(\"/root/tp/udp-got.txt\",\"w\").write(\"got9999=%d got9998=%d\" % (got[9999],got[9998]))' >/dev/null 2>&1 < /dev/null &"
    sleep 0.7
    b "ip netns exec hB python3 -c '
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((\"$(xnet B).10\",0))
for i in range(20):
    s.sendto(b\"x\"*100,(\"$(dnet A).10\",9999)); s.sendto(b\"x\"*100,(\"$(dnet A).10\",9998)); time.sleep(0.02)'" >/dev/null 2>&1
    sleep 4
    got=$(a "cat /root/tp/udp-got.txt 2>/dev/null")
    [ "$got" = "got9999=0 got9998=20" ] && ok "hA's listener: $got (9999 dropped on ens6, 9998 delivered)" || bad "hA's listener: '$got' (want got9999=0 got9998=20)"
    u1=$(acl_hits A drop-udp-9999); h1=$(acl_hits A ring-hosts)
    [ $((u1-u0)) = 20 ] && ok "drop-udp-9999 counted exactly the 20 datagrams ($u0 -> $u1)" || bad "drop-udp-9999 $u0 -> $u1 (want +20)"
    [ $((h1-h0)) -ge 20 ] && ok "ring-hosts permitted the 9998 datagrams ($h0 -> $h1)" || bad "ring-hosts $h0 -> $h1 (want >= +20)"
    curlcheck A "hA d-leg -> hB x-leg :9401 (ring 1 forward untouched, reply permitted by ring-hosts)" "$(dnet A).10" "http://$(xnet B).10:9401/" ok
    [ "$(bgp_native A | grep -ci ESTABLISHED)" = 2 ] && ok "A: BGP still ESTABLISHED after the ACL traffic" || bad "A: $(bgp_native A)"
    panics
fi

if [ "$PHASE" = dpi ] || [ "$PHASE" = all ]; then
    if [ -z "$HAVE_DPI" ]; then
        sec "dpi: SKIPPED ($BIN_DPDK has no classifier)"
    else
        sec "DPI: application terms on A $XDEV (AF_XDP); the client is hB d-leg, the servers hA x-leg"
        a "printf 'host:\"work.test\"@WorkSite\n' > /root/tp/protos.txt"
        write_conf dpi A; commit A
        sleep 2
        show A "show dpi" | head -4 | sed 's/^/  A: /'
        show A "show dpi" | grep -qE "engine: *nDPI" && ok "A: show dpi reports the nDPI engine" || bad "A: show dpi: $(show A 'show dpi' | head -2 | paste -sd'|')"
        show A "show acl" | grep -q "app bittorrent" && ok "A: the application terms compiled" || bad "A: show acl lacks the app terms"
        [ "$(bgp_native A | grep -ci ESTABLISHED)" = 2 ] && ok "A: BGP still ESTABLISHED" || bad "A: $(bgp_native A)"
        servers A "$(xnet A).10"; servers B "$(xnet B).10"
        # listeners in hA for the torrent and TLS probes: accept, read, hold
        a "ip netns exec hA setsid python3 -c '
import socket,threading
def srv(port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((\"$(xnet A).10\",port)); s.listen(8)
    while True:
        c,_=s.accept()
        try:
            for i in range(40): 
                if not c.recv(4096): break
        except OSError: pass
        c.close()
for p in (6881,8443): threading.Thread(target=srv,args=(p,),daemon=True).start()
import time; time.sleep(40)' >/dev/null 2>&1 < /dev/null &" ; sleep 1
        iperf_tcp B "ring 2 with DPI on, before any BitTorrent: hB -> hA x-leg" "" "$(xnet A).10"
        sec "BitTorrent is identified across the ring and then denied"
        t0=$(acl_hits A block-torrent)
        b "ip netns exec hB timeout 8 python3 -c '
import socket,time
s=socket.create_connection((\"$(xnet A).10\",6881),timeout=3)
s.sendall(b\"\\x13BitTorrent protocol\"+b\"\\x00\"*8+b\"H\"*20+b\"P\"*20)
time.sleep(0.5)
try:
    for i in range(10): s.sendall(b\"piece-data-\"*10); time.sleep(0.1)
except OSError: pass
s.close()'" >/dev/null 2>&1
        sleep 1
        t1=$(acl_hits A block-torrent)
        [ "${t1:-0}" -gt "${t0:-0}" ] && ok "block-torrent matched the classified flow on $XDEV ($t0 -> $t1 packets denied)" || bad "block-torrent never matched ($t0 -> $t1)"
        den=$(dpifield A appDeniedFlows); leak=$(dpifield A leakedPackets)
        [ -n "$den" ] && [ "$den" -ge 1 ] && ok "show dpi: appDeniedFlows=$den, leakedPackets=$leak (budget 8)" || bad "show dpi: appDeniedFlows='$den' leakedPackets='$leak'"
        sec "TLS by SNI: work.test on 8443 matches the custom application"
        w0=$(acl_hits A work-web)
        b "ip netns exec hB bash -c 'timeout 3 openssl s_client -connect $(xnet A).10:8443 -servername portal.work.test </dev/null' >/dev/null 2>&1; true"
        sleep 1; w1=$(acl_hits A work-web)
        [ "${w1:-0}" -gt "${w0:-0}" ] && ok "work-web matched the WorkSite TLS flow ($w0 -> $w1)" || bad "work-web $w0 -> $w1"
        b "ip netns exec hB bash -c 'timeout 3 openssl s_client -connect $(xnet A).10:8443 -servername other.example </dev/null' >/dev/null 2>&1; true"
        sleep 1; w2=$(acl_hits A work-web)
        [ "$w2" = "$w1" ] && ok "a different SNI on 8443 did not match work-web ($w1 -> $w2)" || bad "wrong app matched work-web ($w1 -> $w2)"
        sec "HTTP is identified; unclassified traffic still flows"
        curlcheck B "hB -> hA x-leg :9401 (HTTP through the app terms)" "$(dnet B).10" "http://$(xnet A).10:9401/" ok
        show A "show applications" | grep -qi "http" && ok "show applications lists HTTP" || bad "show applications: $(show A 'show applications' | head -5 | paste -sd'|')"
        show A "show applications" | sed 's/^/  A: /' | head -8
        # nDPI remembers a BitTorrent host for 5 minutes: a flow between the
        # same two hosts that it cannot name is BitTorrent from the cache.
        # An iperf3 stream is exactly that, so the deny is the expected result
        # (the docs say so); the earlier iperf above is the throughput number.
        t2=$(acl_hits A block-torrent)
        r=$(b "ip netns exec hB timeout 12 iperf3 -c $(xnet A).10 -t 3 2>&1 | grep -E 'receiver|error' | tail -1")
        t3=$(acl_hits A block-torrent)
        [ "${t3:-0}" -gt "${t2:-0}" ] && ok "nDPI's per-host BitTorrent cache: an iperf3 between the same hosts is now denied as BitTorrent ($t2 -> $t3; $(echo $r | cut -c1-60))" || bad "iperf3 after the torrent was not cached as BitTorrent ($t2 -> $t3): $r"
        show A "show flows" | grep -E "5201" | tail -2 | sed 's/^/  A: /'
        c=$(dpifield A classified); info "A show dpi: classified=$c fed=$(dpifield A packetsFed)"
        [ "$(bgp_native A | grep -ci ESTABLISHED)" = 2 ] && ok "A: BGP still ESTABLISHED with DPI on" || bad "A: $(bgp_native A)"
        panics
    fi
fi

if [ "$PHASE" = vxlan ] || [ "$PHASE" = all ]; then
    sec "VXLAN: ring 2 as a stretched L2 (hA x-leg and hB d-leg in 10.100.0.0/24), encap out AF_XDP, decap in on DPDK"
    for h in A B; do write_conf vxlan $h; commit $h; done
    a "ip netns exec hA sh -c 'ip addr flush dev hA-x; ip link set hA-x mtu 1500; ip addr add 10.100.0.10/24 dev hA-x'" >/dev/null 2>&1
    b "ip netns exec hB sh -c 'ip route del default; ip addr flush dev hB-d; ip link set hB-d mtu 1500; ip addr add 10.100.0.20/24 dev hB-d'" >/dev/null 2>&1
    for h in A B; do show $h "show bridge-domains" | sed "s/^/  $h: /" | head -6; done
    show A "show bridge-domains" | grep -q "vni 100" && ok "A: bridge-domain ov with vni 100" || bad "A: no vxlan in show bridge-domains"
    sleep 1
    pr=$(a "ip netns exec hA ping -c 20 -i 0.05 -W 1 10.100.0.20 2>&1 | tail -2 | head -1")
    grep -q " 0% packet loss" <<<"$pr" && ok "hA x-leg -> hB d-leg over VXLAN [encap A afxdp => decap B dpdk; back encap B dpdk => decap A afxdp]: 20/20" || bad "over VXLAN: $pr"
    pr=$(b "ip netns exec hB ping -c 20 -i 0.05 -W 1 10.100.0.10 2>&1 | tail -2 | head -1")
    grep -q " 0% packet loss" <<<"$pr" && ok "hB d-leg -> hA x-leg over VXLAN: 20/20" || bad "over VXLAN: $pr"
    HA=$(a "ip netns exec hA cat /sys/class/net/hA-x/address"); HB=$(b "ip netns exec hB cat /sys/class/net/hB-d/address")
    show A "show bridge-domains" | grep -qi "$HB" && ok "A learned hB's MAC $HB over the VXLAN" || bad "A did not learn $HB: $(show A 'show bridge-domains' | paste -sd'|')"
    show B "show bridge-domains" | grep -qi "$HA" && ok "B learned hA's MAC $HA over the VXLAN" || bad "B did not learn $HA"
    b "ip netns exec hB sh -c 'pkill -x iperf3; iperf3 -s -D -p 5201 -B 10.100.0.20'" >/dev/null 2>&1; sleep 1
    r=$(a "ip netns exec hA timeout $((SECS+10)) iperf3 -c 10.100.0.20 -t $SECS -J 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); e=d[\"end\"]; print(\"%.2f %d\" % (e[\"sum_received\"][\"bits_per_second\"]/1e9, e[\"sum_sent\"].get(\"retransmits\",-1)))' 2>/dev/null")
    set -- ${r:-0 -1}
    awk -v g=$1 'BEGIN{exit !(g>=1.0)}' && ok "iperf3 hA -> hB through the VXLAN: TCP $1 Gbit/s (retransmits $2)" || bad "iperf3 through the VXLAN: '$r'"
    r=$(a "ip netns exec hA timeout $((SECS+10)) iperf3 -c 10.100.0.20 -R -t $SECS -J 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); e=d[\"end\"]; print(\"%.2f %d\" % (e[\"sum_received\"][\"bits_per_second\"]/1e9, e[\"sum_sent\"].get(\"retransmits\",-1)))' 2>/dev/null")
    set -- ${r:-0 -1}
    awk -v g=$1 'BEGIN{exit !(g>=1.0)}' && ok "iperf3 reverse (-R) hB -> hA through the VXLAN: TCP $1 Gbit/s" || bad "iperf3 -R through the VXLAN: '$r'"
    sec "ring 1 stays routed alongside: the withdrawn 192.168.72/73 prefixes, the sessions up"
    for h in A B; do [ "$(bgp_native $h | grep -ci ESTABLISHED)" = 2 ] && ok "$h: both BGP sessions ESTABLISHED (the bridged legs' /24s withdrawn by redistribute connected)" || bad "$h: $(bgp_native $h)"; done
    routes B dpdk | grep -q "$(xnet A).0/24" && bad "B table dpdk still holds $(xnet A).0/24 after va-x became a bridge member" || ok "B table dpdk no longer holds $(xnet A).0/24 (the redistributed connected route went with the address)"
    routes A afxdp | grep -q "$(dnet B).0/24" && bad "A table afxdp still holds $(dnet B).0/24 after vb-d became a bridge member" || ok "A table afxdp no longer holds $(dnet B).0/24"
    pingcheck A "hA d-leg -> hB x-leg (ring 1, routed)" "" "$(xnet B).10" 56
    panics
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
fi

echo; echo "== $PHASE: $pass passed, $fail failed =="
[ $fail = 0 ]
