#!/usr/bin/env bash
# Two drivers in one daemon, on both ends of the wire: the EC2 pair's second
# data ENI (`ens7`) joins the first, so each box runs teraplane with `ens6` on
# DPDK (vfio-pci, noiommu) and `ens7` on AF_XDP -- and the traffic makes a
# ring: what leaves A's DPDK port arrives on B's AF_XDP port, what leaves
# B's DPDK port arrives on A's AF_XDP port (plus the two straight pairs,
# for the full 2x2 driver matrix).
#
#   netns hA                 host A (teraplane)                        host B (teraplane)                 netns hB
#   192.168.71.10 --va-d--> [table dpdk : ens6 DPDK 10.0.2.132] ==> [ens7 AF_XDP 10.0.2.103 : table afxdp] --vb-x--> 192.168.74.10
#   192.168.72.10 <--va-x-- [table afxdp: ens7 AF_XDP 10.0.2.62] <== [ens6 DPDK 10.0.2.196 : table dpdk]  <--vb-d-- 192.168.73.10
#
# Both ENIs of a box sit in the same VPC subnet, so each ENI lives in its
# own routing table (the connected /24 may not be in one table twice), and
# the VPC only carries ENI-addressed packets, so the netns host behind each
# table is masqueraded to that table's ENI address and reached back through
# a port-forward (tcp+udp 5201) on it. Every host<->host flow therefore
# crosses four ports: veth -> ENI(driver 1) == wire == ENI(driver 2) -> veth.
#
# The management ENI carries this ssh session; it is NEVER named here, and
# the wrappers refuse any command that names it (`refuse` below).
#
# Usage: SSHPASS=... [A=root@a B=root@b] bash rig-tests/ec2-ring.sh [up|test|mtu|down|all]
#   BIN_DPDK=/root/tp/teraplane-j-dpdk RC=/root/tp/teractl-j are on both boxes
#   (built on A from a vendored tree with `-tags dpdk`; B has the DPDK 23.11
#   libraries and /usr/local/lib64 in its loader path).
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
BIN_DPDK=${BIN_DPDK:-/root/tp/teraplane-j-dpdk}
RC=${RC:-/root/tp/teractl-j}
SOCK=/root/tp/ring.sock
CONF=/root/tp/ring.conf
LOG=/root/tp/ring.log
PCI=0000:00:06.0     # ens6, the DPDK port on both boxes
XDEV=ens7            # the AF_XDP port on both boxes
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
# run <A|B> <cmd...>: dispatch by box letter
run() { local h=$1; shift; if [ "$h" = A ]; then a "$@"; else b "$@"; fi; }
runsh() { if [ "$1" = A ]; then ash; else bsh; fi; }

# The ENI addresses are read from the boxes, not assumed.
# (ens6 is invisible to the kernel while it is on vfio-pci: then the running
# daemon's interface table is the source.)
eni_ip() { $SSH "$1" "ip -br addr show $2 2>/dev/null | awk '{print \$3}' | cut -d/ -f1; [ -S $SOCK ] && $RC -socket $SOCK show interfaces 2>/dev/null | awk '\$1==\"$2\" {print \$7}' | cut -d/ -f1" | head -1; }
sec "preflight: the four data ENIs"
AD=$(eni_ip "$A" ens6); AX=$(eni_ip "$A" $XDEV); BD=$(eni_ip "$B" ens6); BX=$(eni_ip "$B" $XDEV)
# Each address is spliced into the OTHER box's commands, so it must be an
# address and nothing else — not an error line, not a shell fragment.
is_ip4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
if is_ip4 "$AD" && is_ip4 "$AX" && is_ip4 "$BD" && is_ip4 "$BX"; then
    ok "A: ens6 $AD (dpdk)  $XDEV $AX (afxdp)   B: ens6 $BD (dpdk)  $XDEV $BX (afxdp)"
else
    bad "could not read the ENI addresses (A ens6='$AD' $XDEV='$AX', B ens6='$BD' $XDEV='$BX'); a previous run may have left a port on vfio-pci with no daemon to report it: run '$0 down' first"
    [ "$PHASE" = down ] || exit 1
fi
for h in A B; do
    run $h "test -x $BIN_DPDK && test -x $RC && $BIN_DPDK -drivers 2>/dev/null | grep -q dpdk" && ok "$h has $BIN_DPDK (dpdk-capable) and $RC" || { bad "$h lacks the binaries"; [ "$PHASE" = down ] || exit 1; }
done
# Everything that is not ens6/ens7, before and after: proof nothing else was touched.
# (The pattern used to have an unbalanced paren: grep printed an error and
# nothing else, both snapshots were empty, and the check passed vacuously.)
other_ifaces() { $SSH "$1" "ip -br addr | grep -vE '^(ens6|$XDEV)\s|^v[ab]-[dx](@|\s)' ; ip -br link | grep -vE '^(ens6|$XDEV)\s|^v[ab]-[dx](@|\s)'"; }
OTHER_A_BEFORE=$(other_ifaces "$A"); OTHER_B_BEFORE=$(other_ifaces "$B")

# Per-box parameters: <letter> -> veth prefix, host netns, the two /24s.
# A: va-d/va-x, hA, 192.168.71 (d leg) / 192.168.72 (x leg)
# B: vb-d/vb-x, hB, 192.168.73 (d leg) / 192.168.74 (x leg)
vp() { [ "$1" = A ] && echo va || echo vb; }
ns() { [ "$1" = A ] && echo hA || echo hB; }
dnet() { [ "$1" = A ] && echo 192.168.71 || echo 192.168.73; }
xnet() { [ "$1" = A ] && echo 192.168.72 || echo 192.168.74; }
dip() { [ "$1" = A ] && echo "$AD" || echo "$BD"; }
xip() { [ "$1" = A ] && echo "$AX" || echo "$BX"; }

# write_conf <A|B>: the daemon config for one box (printed by `show config`).
write_conf() {
    local h=$1 v=$(vp $1) D=$(dnet $1) X=$(xnet $1) DIP=$(dip $1) XIP=$(xip $1)
    runsh $h <<EOS
cat > $CONF <<CONF
# EC2 host $h: ens6 on DPDK (table dpdk), $XDEV on AF_XDP (table afxdp).
# Both ENIs sit in 10.0.2.0/24, so each has its own routing table; the VPC
# carries only ENI-addressed packets, so the netns host behind each table is
# masqueraded to that table's ENI address and reached through a port-forward.
system { hostname ec2-$h; }
interfaces {
    ens6 {                              # DPDK, table dpdk
        driver dpdk;
        dpdk { device $PCI; }
        queues 4;
        mtu 9001;
        address $DIP/24;
        table dpdk;
        nat outside;
    }
    $XDEV {                              # AF_XDP, table afxdp
        driver afxdp;
        queues 4;
        mtu 9001;
        address $XIP/24;
        table afxdp;
        nat outside;
    }
    $v-d {                              # veth to netns $(ns $h), leg d (DPDK side)
        driver afpacket;
        mtu 9001;
        address $D.1/24;
        table dpdk;
        nat inside;
    }
    $v-x {                              # veth to netns $(ns $h), leg x (AF_XDP side)
        driver afpacket;
        mtu 9001;
        address $X.1/24;
        table afxdp;
        nat inside;
    }
}
routing {
    table dpdk  { }
    table afxdp { }
}
nat {
    masquerade d-out { from $D.0/24; to $DIP; in-table dpdk; }
    masquerade x-out { from $X.0/24; to $XIP; in-table afxdp; }
    port-forward d-tcp { protocol tcp; external $DIP port 5201; internal $D.10 port 5201; }
    port-forward d-udp { protocol udp; external $DIP port 5201; internal $D.10 port 5201; }
    port-forward x-tcp { protocol tcp; external $XIP port 5201; internal $X.10 port 5201; }
    port-forward x-udp { protocol udp; external $XIP port 5201; internal $X.10 port 5201; }
}
CONF
EOS
}

# box_up <A|B>: hugepages, vfio-pci on ens6, the veth pair into the netns
# host (two legs, source-routed so replies leave by the leg they came in),
# then the daemon. The host's default is the d leg: its outbound flows take
# the DPDK port.
box_up() {
    local h=$1 v=$(vp $1) n=$(ns $1) D=$(dnet $1) X=$(xnet $1)
    runsh $h <<EOS
pkill -f "teraplane-j-dpdk -config $CONF" 2>/dev/null; sleep 1
ip netns del $n 2>/dev/null; ip link del $v-d 2>/dev/null; ip link del $v-x 2>/dev/null
# hugepages: A boots with 1G pages; B gets 2M pages at runtime (1 GiB)
if [ "\$(cat /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages 2>/dev/null || echo 0)" -lt 1 ]; then
    echo 512 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
fi
grep -q hugetlbfs /proc/mounts || mount -t hugetlbfs nodev /dev/hugepages
grep -E "HugePages_(Total|Free)|Hugepagesize" /proc/meminfo | tr -s ' ' | paste -sd' '
modprobe vfio-pci 2>/dev/null; echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
/usr/local/bin/dpdk-devbind.py --force --bind=vfio-pci $PCI 2>&1 | tail -1
/usr/local/bin/dpdk-devbind.py -s | grep -E "$PCI" | head -1
ip netns add $n
ip netns exec $n ip link set lo up
for leg in d x; do
    ip link add $v-\$leg numrxqueues 4 numtxqueues 4 type veth peer name $n-\$leg numrxqueues 4 numtxqueues 4
    ip link set $n-\$leg netns $n
    ip link set $v-\$leg mtu 9001 up
    ip netns exec $n ip link set $n-\$leg mtu 9001 up
done
ip netns exec $n ip addr add $D.10/24 dev $n-d
ip netns exec $n ip addr add $X.10/24 dev $n-x
ip netns exec $n ip route add default via $D.1
ip netns exec $n ip rule add from $X.10 lookup 72
ip netns exec $n ip route add default via $X.1 table 72
ip netns exec $n ip -br addr show | grep -E "$n-[dx]"
rm -f $SOCK
setsid timeout -k 5 3600 $BIN_DPDK -config $CONF -socket $SOCK -state-dir '' -log-level info > $LOG 2>&1 < /dev/null &
for i in \$(seq 1 60); do [ -S $SOCK ] && break; sleep 0.5; done
[ -S $SOCK ] && echo DAEMON-UP || { echo DAEMON-FAILED; tail -8 $LOG | cut -c1-400; }
EOS
}

# box_down <A|B>: stop the daemon, remove the veths/netns, give ens6 back to
# the ena driver and let networkd re-address it.
box_down() {
    local h=$1 v=$(vp $1) n=$(ns $1)
    runsh $h <<EOS
pkill -f "teraplane-j-dpdk -config $CONF" 2>/dev/null; sleep 2; rm -f $SOCK
ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null
ip netns del $n 2>/dev/null; ip link del $v-d 2>/dev/null; ip link del $v-x 2>/dev/null
/usr/local/bin/dpdk-devbind.py --bind=ena $PCI 2>&1 | tail -1
# Re-address only the port that was rebound; a networkd restart would
# reconfigure every link, the management one included.
sleep 2; networkctl reconfigure ens6 2>/dev/null; sleep 3
ip link set ens6 mtu 9001 2>/dev/null; ip link set ens6 up
for i in \$(seq 1 20); do ip -br addr show ens6 | grep -q "10.0.2." && break; sleep 1; done
ip -br addr show ens6; ip -br addr show $XDEV; cat /sys/class/net/ens6/mtu /sys/class/net/$XDEV/mtu | paste -sd' '
ip link show $XDEV | grep -c xdp
/usr/local/bin/dpdk-devbind.py -s | grep -E "$PCI" | head -1
EOS
}

# ifrow <A|B> <ifname>: "rx tx rxBytes txBytes rxOversize txOversize txDrops rxDrops" of one port.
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
# pingcheck <A|B> <label> <src-leg-ip or ""> <dst> <size>
pingcheck() {
    local h=$1 label=$2 src=$3 dst=$4 size=$5 n=$(ns $1) opt=""
    [ -n "$src" ] && opt="-I $src"
    local pr; pr=$(run $h "ip netns exec $n ping -c 20 -i 0.05 -W 1 -M do -s $size $opt $dst 2>&1 | tail -2 | head -1")
    grep -q " 0% packet loss" <<<"$pr" && ok "$label: 20/20 $((size+28))-byte DF pings" || bad "$label ($((size+28))-byte): $pr"
}
# iperf_tcp <A|B> <label> <bind-or-""> <dst> [-R]: 5 s, both throughput numbers.
# Leaves the received Gbit/s in GBPS (not echoed: a $(...) capture would run the
# PASS/FAIL accounting in a subshell and lose it).
iperf_tcp() {
    GBPS=0
    local h=$1 label=$2 bind=$3 dst=$4 extra=${5:-} n=$(ns $1) opt=""
    [ -n "$bind" ] && opt="-B $bind"
    local r; r=$(run $h "ip netns exec $n iperf3 -c $dst $opt $extra -t $SECS -J 2>/dev/null | python3 -c 'import json,sys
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
# iperf_udp <A|B> <label> <bind-or-""> <dst> <rate> <len>: loss and pps.
# -w 4M sizes the server's receive socket: with the 212992-byte default, 8900-
# byte datagrams overflowed it at 2 Gbit/s (UdpRcvbufErrors in the netns
# matched the lost count exactly, every port counter was clean) and the test
# was measuring the host kernel, not the ring.
iperf_udp() {
    local h=$1 label=$2 bind=$3 dst=$4 rate=$5 len=$6 n=$(ns $1) opt=""
    [ -n "$bind" ] && opt="-B $bind"
    local r; r=$(run $h "ip netns exec $n iperf3 -c $dst $opt -u -b $rate -l $len -w 4M -t $SECS -J 2>/dev/null | python3 -c 'import json,sys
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
        write_conf $h
        r=$(box_up $h)
        echo "$r" | sed "s/^/  $h: /"
        grep -q "drv=vfio-pci" <<<"$r" && ok "$h: $PCI (ens6) bound to vfio-pci" || bad "$h: bind: $(grep -i vfio <<<"$r" | head -1)"
        grep -q DAEMON-UP <<<"$r" && ok "$h: teraplane up: ens6 dpdk + $XDEV afxdp + two afpacket veths, four workers" || { bad "$h: daemon did not start"; run $h "grep -iE 'error|dpdk|afxdp' $LOG | head -8 | cut -c1-300" | sed 's/^/  /'; }
    done
    for h in A B; do
        sec "$h: daemon"
        run $h "grep -E 'topology|dpdk via packetio|in-place|xdp' $LOG | head -5 | cut -c1-260" | sed 's/^/  /'
        run $h "$RC -socket $SOCK show interfaces" | grep -E "^ *(ens6|$XDEV|v[ab]-[dx]) " | sed 's/^/  /'
        line=$(run $h "grep 'dpdk via packetio' $LOG | head -1")
        grep -q "driver=net_ena" <<<"$line" && grep -q "link_up=true" <<<"$line" && ok "$h: net_ena on $PCI, link up" || bad "$h: no net_ena open line"
        mtus=$(run $h "$RC -socket $SOCK -json show interfaces | python3 -c 'import json,sys
d=json.load(sys.stdin); ifs=d.get(\"result\",d) if isinstance(d,dict) else d
print(\" \".join(\"%s=%s\"%(i[\"name\"],i.get(\"mtu\")) for i in ifs if i[\"name\"] in (\"ens6\",\"$XDEV\",\"va-d\",\"va-x\",\"vb-d\",\"vb-x\")))'")
        [ "$(grep -o '=9001' <<<"$mtus" | wc -l)" = 4 ] && ok "$h: all four ports at mtu 9001 ($mtus)" || bad "$h: mtus: $mtus"
        run $h "$RC -socket $SOCK show routes -table dpdk; $RC -socket $SOCK show routes -table afxdp" 2>/dev/null | grep -E "10.0.2.0/24|192.168" | sed 's/^/  /'
        ninside=$(run $h "$RC -socket $SOCK show nat 2>/dev/null | grep -cE 'masquerade|port-forward'")
        [ "${ninside:-0}" -ge 6 ] && ok "$h: 2 masquerades + 4 port-forwards installed" || info "$h: show nat listed $ninside rules"
    done
fi

if [ "$PHASE" = test ] || [ "$PHASE" = all ]; then
    sec "the ring, ICMP to the far router (in-graph echo): the 2x2 driver matrix"
    # A's d leg (default route -> ens6 dpdk) to B's afxdp ENI, and so on.
    for size in 56 8972; do
        pingcheck A "hA d-leg -> B.$XDEV  [A dpdk  => B afxdp]" ""                 "$BX" $size
        pingcheck B "hB d-leg -> A.$XDEV  [B dpdk  => A afxdp]" ""                 "$AX" $size
        pingcheck A "hA x-leg -> B.ens6  [A afxdp => B dpdk ]" "$(xnet A).10"      "$BD" $size
        pingcheck B "hB x-leg -> A.ens6  [B afxdp => A dpdk ]" "$(xnet B).10"      "$AD" $size
        pingcheck A "hA d-leg -> B.ens6  [A dpdk  => B dpdk ]" ""                 "$BD" $size
        pingcheck A "hA x-leg -> B.$XDEV  [A afxdp => B afxdp]" "$(xnet A).10"     "$BX" $size
    done
    for h in A B; do
        ns_=$(run $h "$RC -socket $SOCK show nat sessions 2>/dev/null | grep -c '10.0.2.'")
        [ "${ns_:-0}" -ge 1 ] && ok "$h: $ns_ NAT sessions (the hosts leave as the ENI addresses)" || bad "$h: no NAT sessions"
    done

    sec "host to host through the port-forwards: iperf3, each flow crosses four ports"
    # One server per leg, each bound to its leg's address. An unbound server
    # answers a UDP client from whatever source the main table's default
    # route picks (the d leg), so the reply to a client that came in through
    # the x leg leaves through the d leg as 192.168.7x.10 and the client's
    # connected UDP socket, expecting the x address, drops it. TCP never
    # showed it: an accepted connection's local address is fixed.
    for h in A B; do run $h "ip netns exec $(ns $h) sh -c 'pkill -x iperf3 2>/dev/null; iperf3 -s -D -p 5201 -B $(dnet $h).10; iperf3 -s -D -p 5201 -B $(xnet $h).10'" >/dev/null 2>&1; done
    sleep 1
    # before/after rows for every port
    declare -A R0
    for h in A B; do for i in ens6 $XDEV $(vp $h)-d $(vp $h)-x; do R0[$h/$i]=$(ifrow $h $i); done; done
    # the ring legs: hA -> hB over A.dpdk => B.afxdp; hB -> hA over B.dpdk => A.afxdp
    iperf_tcp A "ring 1: hA -> $BX:5201 -> hB x-leg  [A dpdk  => B afxdp]" "" "$BX"; T1=$GBPS
    iperf_tcp A "ring 1 reverse (-R): hB -> hA on the same session  [B afxdp => A dpdk ]" "" "$BX" -R; T1r=$GBPS
    iperf_tcp B "ring 2: hB -> $AX:5201 -> hA x-leg  [B dpdk  => A afxdp]" "" "$AX"; T2=$GBPS
    iperf_tcp B "ring 2 reverse (-R): hA -> hB on the same session  [A afxdp => B dpdk ]" "" "$AX" -R; T2r=$GBPS
    # the straight pairs
    iperf_tcp A "straight: hA x-leg -> $BD:5201 -> hB d-leg  [A afxdp => B dpdk ]" "$(xnet A).10" "$BD"; T3=$GBPS
    iperf_tcp B "straight: hB x-leg -> $AD:5201 -> hA d-leg  [B afxdp => A dpdk ]" "$(xnet B).10" "$AD"; T4=$GBPS
    iperf_udp A "ring 1 UDP 8900-byte datagrams at 2 Gbit/s  [A dpdk  => B afxdp]" "" "$BX" 2G 8900
    iperf_udp B "ring 2 UDP 8900-byte datagrams at 2 Gbit/s  [B dpdk  => A afxdp]" "" "$AX" 2G 8900
    iperf_udp A "ring 1 UDP 1400-byte datagrams at 1 Gbit/s  [A dpdk  => B afxdp]" "" "$BX" 1G 1400
    iperf_udp B "ring 2 UDP 1400-byte datagrams at 1 Gbit/s  [B dpdk  => A afxdp]" "" "$AX" 1G 1400

    sec "both ring legs at once: all four ENI ports busy, both directions"
    a "ip netns exec hA iperf3 -c $BX -t $SECS -J > /root/tp/ring-1.json 2>/dev/null" &
    p1=$!
    b "ip netns exec hB iperf3 -c $AX -t $SECS -J > /root/tp/ring-2.json 2>/dev/null" &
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
            [ "$5" = 0 ] && [ "$6" = 0 ] && [ "$7" = 0 ] && ok "$h $i: no oversize/drop counters" || bad "$h $i: rxOversize=$5 txOversize=$6 txDrops=$7"
            [ $drx -gt 1000 ] && [ $dtx -gt 1000 ] && ok "$h $i carried traffic both ways (+$drx rx, +$dtx tx)" || bad "$h $i barely moved: +$drx rx, +$dtx tx"
        done
        run $h "$RC -socket $SOCK show nat 2>/dev/null | grep -E 'masquerade|port-forward'" | sed "s/^/  $h nat: /"
        pn=$(run $h "grep -c -E 'panic|fatal error' $LOG")
        [ "${pn:-0}" = 0 ] && ok "$h: no panics in $LOG" || bad "$h: $pn panic lines in $LOG"
    done
    # ENA's own view of the AF_XDP port (ens6 is on vfio, the kernel cannot see it)
    for h in A B; do
        run $h "ethtool -S $XDEV 2>/dev/null | awk '\$1 ~ /^queue_[0-9]+_(rx_cnt|tx_cnt|rx_bad_csum|rx_bad_desc_num|tx_doorbells)/ {split(\$1,a,\"_\"); k=a[3]\"_\"a[4]; s[k]+=\$2} END {for (k in s) printf \"%s=%d \", k, s[k]; print \"\"}'" | sed "s/^/  $h $XDEV ethtool -S: /"
    done
    for h in A B; do run $h "ip netns exec $(ns $h) pkill -x iperf3 2>/dev/null; true" >/dev/null 2>&1; done
fi

# ---------------------------------------------------------------------------
# Mixed MTU. One port of the ring, A's DPDK ens6, goes to 1500 with a live
# commit while every other port stays at 9001: 1500-byte traffic must keep
# flowing through it, anything larger with DF must be refused with a Frag
# Needed (v4) or Packet Too Big (v6) that names 1500, delivered to the netns
# host through the NAT, and TCP through the narrowed port must converge on
# the path MTU rather than stall. IPv6 is added for the test only: the VPC
# ENIs carry no v6, so the far end is B's ens7 with static neighbors both
# ways (whether the fabric carries an unassigned v6 frame is measured, not
# assumed; the Packet Too Big is raised at A's egress and needs no fabric).
# The DPDK NIC's own MTU is fixed at open, so the live change narrows what A
# sends on ens6, not what it accepts.
# ifmtu <A|B> <ifname>: the port's mtu from `show interfaces -json`.
ifmtu() {
    runsh $1 <<EOS
$RC -socket $SOCK -json show interfaces 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin); ifs=d.get("result",d) if isinstance(d,dict) else d
print([i.get("mtu") for i in ifs if i.get("name")=="$2"][0])
'
EOS
}
# ifmac <A|B> <ifname>: the port's MAC, for the static v6 neighbors.
ifmac() {
    runsh $1 <<EOS
$RC -socket $SOCK -json show interfaces 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin); ifs=d.get("result",d) if isinstance(d,dict) else d
print([i.get("mac") for i in ifs if i.get("name")=="$2"][0])
'
EOS
}
# dropcount <A|B> <reason>: one drop reason from `show counters`.
dropcount() { run $1 "$RC -socket $SOCK show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '\$1==\"drop\" && \$2==\"$2\" {print \$3}'" | head -1; }
# probe <A|B> <label> <ping-args...>: one DF probe from the netns host with
# tcpdump on its d leg; ICMP_OUT holds ping's own report of the error,
# CAP_OUT the ICMP lines tcpdump saw. The host's PMTU cache is flushed
# first: once the kernel has learned 1500 it refuses a larger DF ping
# itself (EMSGSIZE, "+1 errors") and nothing reaches the router.
probe() {
    local h=$1 label=$2 n=$(ns $1); shift 2
    local r; r=$(runsh $h <<EOS
ip netns exec $n sh -c 'ip route flush cache; ip -6 route flush cache
tcpdump -lni $n-d -c 3 "icmp or icmp6" > /root/tp/probe.cap 2>/dev/null & sleep 0.5
ping -c 1 -W 1 -M do $* 2>&1 | grep -iE "frag needed|too big|bytes from|100% packet loss" | head -2
sleep 0.5; pkill -x tcpdump; sleep 0.3; echo CAP; cat /root/tp/probe.cap'
EOS
)
    ICMP_OUT=$(sed '/^CAP$/,$d' <<<"$r"); CAP_OUT=$(sed '1,/^CAP$/d' <<<"$r")
}

if [ "$PHASE" = mtu ] || [ "$PHASE" = all ]; then
    sec "mixed MTU: A ens6 (dpdk) live to 1500, every other port of the ring at 9001"
    r=$(a "$RC -socket $SOCK set interfaces ens6 mtu 1500 >/dev/null && $RC -socket $SOCK commit 2>&1 | tail -1")
    m=$(ifmtu A ens6)
    [ "$m" = 1500 ] && ok "A ens6 mtu 1500 after a live commit ($r)" || bad "A ens6 mtu is '$m' after the commit: $r"
    m=$(ifmtu A va-d); [ "$m" = 9001 ] && ok "A va-d (the ingress) still at 9001" || bad "A va-d mtu $m"
    MTU0=$(dropcount A mtu-exceeded); MTU0=${MTU0:-0}

    sec "1500-byte packets through the narrowed port, both directions"
    pingcheck A "hA d-leg -> B.$XDEV  [A dpdk(1500) => B afxdp]" ""             "$BX" 1472
    pingcheck B "hB x-leg -> A.ens6  [B afxdp => A dpdk(1500)]" "$(xnet B).10"  "$AD" 1472
    pingcheck A "hA d-leg -> B.ens6  [A dpdk(1500) => B dpdk ]" ""             "$BD" 1472

    sec "IPv4 past the narrowed port with DF: Frag Needed naming 1500, back through the NAT to the host"
    for sz in 1473 8972; do
        probe A "hA -> $BX" -s $sz "$BX"
        grep -q "mtu = 1500" <<<"$ICMP_OUT" && ok "$((sz+28))-byte DF ping: ping saw 'Frag needed (mtu = 1500)': $(head -1 <<<"$ICMP_OUT")" || bad "$((sz+28))-byte DF ping: $ICMP_OUT"
        grep -qE "192.168.71.1 > 192.168.71.10: ICMP $BX unreachable - need to frag \(mtu 1500\)" <<<"$CAP_OUT" \
            && ok "on the wire: from the ingress address 192.168.71.1, quoting the host's own flow" || bad "wire: $CAP_OUT"
    done
    m=$(a "ip netns exec hA ip route get $BX | grep -o 'mtu [0-9]*'")
    [ "$m" = "mtu 1500" ] && ok "hA's kernel learned the path MTU: ip route get $BX -> $m" || bad "hA path MTU: '$m'"
    d=$(( $(dropcount A mtu-exceeded) - MTU0 ))
    [ "$d" = 2 ] && ok "A show counters mtu-exceeded +2 (one per refused probe)" || bad "A mtu-exceeded +$d, want 2"

    sec "TCP through the narrowed port converges on 1500 instead of stalling"
    for h in A B; do run $h "ip netns exec $(ns $h) sh -c 'pkill -x iperf3 2>/dev/null; iperf3 -s -D -p 5201 -B $(dnet $h).10; iperf3 -s -D -p 5201 -B $(xnet $h).10'" >/dev/null 2>&1; done
    sleep 1
    iperf_tcp A "ring 1 with A ens6 at 1500: hA -> $BX:5201 -> hB x-leg" "" "$BX"
    iperf_tcp A "ring 1 reverse (-R), 9001 frames into A's dpdk port" "" "$BX" -R
    a "ip netns exec hA ip route flush cache" >/dev/null 2>&1

    sec "IPv6: hA-d 2001:db8:71::10 -> A va-d 2001:db8:71::1 | ens6 2001:db8:6::1 == fabric == B $XDEV 2001:db8:6::2"
    AMAC=$(ifmac A ens6); BMAC=$(ifmac B $XDEV)
    info "A ens6 $AMAC, B $XDEV $BMAC"
    ash <<EOS >/dev/null
$RC -socket $SOCK set interfaces va-d address 2001:db8:71::1/64
$RC -socket $SOCK set interfaces ens6 address 2001:db8:6::1/64
$RC -socket $SOCK set routing neighbor 2001:db8:6::2 $BMAC
$RC -socket $SOCK commit
ip netns exec hA ip -6 addr add 2001:db8:71::10/64 dev hA-d
ip netns exec hA ip -6 route replace 2001:db8:6::/64 via 2001:db8:71::1
EOS
    bsh <<EOS >/dev/null
$RC -socket $SOCK set interfaces $XDEV address 2001:db8:6::2/64
$RC -socket $SOCK set routing table afxdp route 2001:db8:71::/64 next-hop 2001:db8:6::1
$RC -socket $SOCK set routing neighbor 2001:db8:6::1 $AMAC
$RC -socket $SOCK commit
EOS
    a "ip netns exec hA ping -6 -c 3 -i 0.2 -W 1 -s 1452 2001:db8:71::1 >/dev/null" && ok "hA -> A va-d v6: 1500-byte echo answered by the router" || bad "hA -> A va-d v6 echo"
    if a "ip netns exec hA ping -6 -c 5 -i 0.2 -W 1 -s 1452 2001:db8:6::2 >/dev/null"; then
        ok "hA -> B.$XDEV v6 1500-byte echo through A ens6(1500): the VPC carried the unassigned v6 frames"
    else
        info "hA -> B.$XDEV v6 1500-byte echo: no reply -- the VPC does not carry v6 frames for an ENI with no v6 address (expected); the Packet Too Big below is raised at A's egress and needs none"
    fi
    for sz in 1453 8952; do
        probe A "hA -> 2001:db8:6::2 v6" -6 -s $sz 2001:db8:6::2
        grep -qi "mtu=1500\|mtu = 1500" <<<"$ICMP_OUT" && ok "$((sz+48))-byte v6 ping: ping saw 'Packet too big: mtu=1500': $(head -1 <<<"$ICMP_OUT")" || bad "$((sz+48))-byte v6 ping: $ICMP_OUT"
        grep -qE "2001:db8:71::1 > 2001:db8:71::10: ICMP6, packet too big, mtu 1500" <<<"$CAP_OUT" \
            && ok "on the wire: ICMP6 packet too big mtu 1500 from the ingress address" || bad "wire: $CAP_OUT"
    done
    m=$(a "ip netns exec hA ip -6 route get 2001:db8:6::2 | grep -o 'mtu [0-9]*'")
    [ "$m" = "mtu 1500" ] && ok "hA's kernel learned the v6 path MTU: $m" || bad "hA v6 path MTU: '$m'"
    d=$(( $(dropcount A mtu-exceeded) - MTU0 ))
    [ "$d" = 4 ] && ok "A show counters mtu-exceeded +4 over the phase (2 v4 + 2 v6)" || bad "A mtu-exceeded +$d, want 4"

    sec "restore: A ens6 back to 9001 live, the v6 test addresses removed, jumbo through the ring again"
    ash <<EOS >/dev/null
$RC -socket $SOCK set interfaces ens6 mtu 9001
$RC -socket $SOCK delete routing neighbor 2001:db8:6::2
$RC -socket $SOCK delete interfaces ens6 address 2001:db8:6::1/64
$RC -socket $SOCK delete interfaces va-d address 2001:db8:71::1/64
$RC -socket $SOCK commit
ip netns exec hA ip -6 route flush cache; ip netns exec hA ip route flush cache
ip netns exec hA ip -6 route del 2001:db8:6::/64 2>/dev/null; ip netns exec hA ip -6 addr del 2001:db8:71::10/64 dev hA-d
EOS
    bsh <<EOS >/dev/null
$RC -socket $SOCK delete routing neighbor 2001:db8:6::1
$RC -socket $SOCK delete routing table afxdp route 2001:db8:71::/64
$RC -socket $SOCK delete interfaces $XDEV address 2001:db8:6::2/64
$RC -socket $SOCK commit
EOS
    m=$(ifmtu A ens6); [ "$m" = 9001 ] && ok "A ens6 back at 9001" || bad "A ens6 mtu $m after the restore"
    pingcheck A "hA d-leg -> B.$XDEV jumbo again  [A dpdk => B afxdp]" "" "$BX" 8972
    for h in A B; do run $h "ip netns exec $(ns $h) pkill -x iperf3 2>/dev/null; true" >/dev/null 2>&1; done
    pn=$(a "grep -c -E 'panic|fatal error' $LOG"); [ "${pn:-0}" = 0 ] && ok "A: no panics in $LOG" || bad "A: $pn panic lines"
fi

if [ "$PHASE" = down ] || [ "$PHASE" = all ]; then
    sec "teardown: both boxes back to the kernel"
    for h in A B; do
        r=$(box_down $h)
        echo "$r" | sed "s/^/  $h: /"
        grep -q "drv=ena" <<<"$r" && grep -qE "ens6 +UP +10.0.2." <<<"$r" && ok "$h: ens6 back on ena with its address" || bad "$h: restore: $(tail -3 <<<"$r" | paste -sd' ')"
        grep -q "9001 9001" <<<"$r" && ok "$h: ens6 and $XDEV at mtu 9001" || bad "$h: mtus after restore"
        x=$(sed -n '/^[0-9]*$/p' <<<"$r" | tail -1)
        [ "$x" = 0 ] && ok "$h: no XDP program left on $XDEV" || bad "$h: $x xdp lines on $XDEV"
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
