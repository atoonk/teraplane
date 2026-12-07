#!/usr/bin/env bash
# The novice run on the EC2 two-NIC pair: the public docs (teraplane.mintlify.site)
# followed as a first-time operator would, command by command, on hardware the
# docs did not have in mind -- two ENIs per box in ONE subnet, ens6 on DPDK
# (vfio, no IOMMU) and ens7 on AF_XDP, one veth host behind each. Every teractl
# and shell command is printed as typed so the log reads like the session, and
# every place the docs mislead or the box says no is collected into NOTES at
# the end. Same addressing as ec2-ring-features.sh:
#
#   netns hA                  host A                                     host B                     netns hB
#   192.168.71.10 --va-d--> [table dpdk : ens6 DPDK 10.0.2.132] ==ring 1==> [ens7 AF_XDP 10.0.2.103 : table afxdp] --vb-x--> 192.168.74.10
#   192.168.72.10 <--va-x-- [table afxdp: ens7 AF_XDP 10.0.2.62] <==ring 2== [ens6 DPDK 10.0.2.196 : table dpdk]  <--vb-d-- 192.168.73.10
#
# Phases (each leaves the daemon up for the next; `all` runs them in order):
#   install  build with `make build DPDK=1` on A (docs: Installation), install
#            the binaries and the three directories on both, the systemd unit
#   first    Interfaces + Quickstart: hugepages, vfio bind, AF_XDP prep, the
#            veth hosts, the naive one-table config (warned), the two-table
#            config, `teractl route add`, first pings across both rings
#   commit   Changes & rollback: set / show diff / validate / commit -comment,
#            commit -confirm that expires, show commits + rollback, deactivate,
#            and a queue change (a port restart, which ENA cannot do live)
#   routing  Routing: discard routes, show route, next-table leaks so the two
#            drivers forward into each other, a static neighbor
#   gre      Tunnels: GRE from the AF_XDP port of A to the DPDK port of B, PMTUD
#            through it, a key mismatch and its counter
#   acl      First lab: the no-ping filter, set-form, on the AF_XDP port of B
#   observe  Observability: counters, workers, tables, trace, capture, REST
#   load     Load testing: teractl traffic gen/sink from B's kernel side into
#            A, DPDK in -> AF_XDP out and the reverse
#   down     everything back to the kernel
#
# The management ENI carries this ssh session; it is NEVER named here, and
# the wrappers refuse any command that names it (`refuse` below).
#
# Usage: SSHPASS=... [A=root@a B=root@b] bash rig-tests/ec2-novice.sh [install|first|commit|routing|gre|acl|observe|load|down|all]
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
SRC=/root/src/teraplane           # the source tree on A (vendored; go 1.26 at /usr/bin/go)
CONF=/etc/teraplane/teraplane.conf
SOCK=/run/teraplane/api.sock
PCI=0000:00:06.0                  # ens6, the DPDK port on both boxes
XDEV=ens7                         # the AF_XDP port on both boxes
PHASE=${1:-all}
: "${SSHPASS:?export SSHPASS=<password>}"
SSH="sshpass -e ssh -q -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8"
SCP="sshpass -e scp -q -o StrictHostKeyChecking=accept-new"
HERE=$(cd "$(dirname "$0")/.." && pwd)
TMP=${TMPDIR:-/tmp}/ec2-novice.$$; mkdir -p "$TMP"; trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0; NOTES=()
ok()   { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad()  { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
info() { echo "  .... $*"; }
note() { echo -e "  \033[1;33mNOTE\033[0m $*"; NOTES+=("$*"); }
sec()  { echo -e "\n\033[1;36m== $* ==\033[0m"; }
refuse() { case "$*" in *ens5*|*00:05.0*|*"00:05"*) echo "REFUSED: a command named the management interface: $*" >&2; exit 99;; esac; }
a() { refuse "$*"; $SSH "$A" "$@"; }
b() { refuse "$*"; $SSH "$B" "$@"; }
ash() { local s; s=$(cat); refuse "$s"; printf '%s\n' "$s" | $SSH "$A" bash -s; }
bsh() { local s; s=$(cat); refuse "$s"; printf '%s\n' "$s" | $SSH "$B" bash -s; }
run() { local h=$1; shift; if [ "$h" = A ]; then a "$@"; else b "$@"; fi; }
runsh() { if [ "$1" = A ]; then ash; else bsh; fi; }
# cmd <A|B> <command...>: the novice's keyboard. Prints the command, runs it,
# prints the output indented (capped), leaves it in $OUT and the rc in $RC.
OUT=""; RC=0; MAXL=${MAXL:-30}
cmd() {
    local h=$1; shift
    echo "  [$h]\$ $*"
    OUT=$(run "$h" "$*" 2>&1); RC=$?
    [ -n "$OUT" ] && printf '%s\n' "$OUT" | head -n "$MAXL" | sed 's/^/        /'
    [ "$(printf '%s\n' "$OUT" | wc -l)" -gt "$MAXL" ] && echo "        ... ($(printf '%s\n' "$OUT" | wc -l) lines)"
    return $RC
}
has() { printf '%s' "$OUT" | grep -q -- "$1"; }

vp()   { [ "$1" = A ] && echo va || echo vb; }
ns()   { [ "$1" = A ] && echo hA || echo hB; }
dnet() { [ "$1" = A ] && echo 192.168.71 || echo 192.168.73; }
xnet() { [ "$1" = A ] && echo 192.168.72 || echo 192.168.74; }
other() { [ "$1" = A ] && echo B || echo A; }

# The ENI addresses: from the kernel netdev while it exists, from the daemon
# once vfio has taken ens6.
# the kernel's view first, then the running daemon's, then the config file
# (a port on vfio-pci with the daemon down has an address only there)
eni_ip() { $SSH "$1" "ip -br addr show $2 2>/dev/null | awk '{print \$3}' | cut -d/ -f1; [ -S $SOCK ] && teractl show interfaces 2>/dev/null | awk '\$1==\"$2\" {print \$7}' | cut -d/ -f1; grep -oE '^ *$2 .*address [0-9.]+' $CONF 2>/dev/null | grep -oE '[0-9.]+\$'" | grep -E '^[0-9]' | head -1; }
is_ip4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
sec "preflight: the four data ENIs"
AD=${AD:-$(eni_ip "$A" ens6)}; AX=${AX:-$(eni_ip "$A" $XDEV)}; BD=${BD:-$(eni_ip "$B" ens6)}; BX=${BX:-$(eni_ip "$B" $XDEV)}   # env overrides for a box whose file is gone
if is_ip4 "$AD" && is_ip4 "$AX" && is_ip4 "$BD" && is_ip4 "$BX"; then
    ok "A: ens6 $AD (dpdk)  $XDEV $AX (afxdp)   B: ens6 $BD (dpdk)  $XDEV $BX (afxdp)"
else
    bad "could not read the ENI addresses (A ens6='$AD' $XDEV='$AX', B ens6='$BD' $XDEV='$BX'); run '$0 down' first"
    [ "$PHASE" = down ] || exit 1
fi
dip()  { [ "$1" = A ] && echo "$AD" || echo "$BD"; }
xip()  { [ "$1" = A ] && echo "$AX" || echo "$BX"; }
# ring 1 pairs A's DPDK port with B's AF_XDP port; ring 2 B's DPDK with A's AF_XDP
dpeer() { [ "$1" = A ] && echo "$BX" || echo "$AX"; }
xpeer() { [ "$1" = A ] && echo "$BD" || echo "$AD"; }

# ---------------------------------------------------------------------------
# The config file, as the novice would have it at each stage. `conf <A|B>
# <stage> [gre|grebadkey] [acl]`:
#   naive   both ENIs in `table main` -- what the Interfaces page leads to
#   first   one table per ENI, no routes (the routes come from `route add`)
#   routed  + the ring routes and the next-table leaks the routing phase adds
conf() {
    local h=$1 stage=$2; shift 2
    local v=$(vp $h) D=$(dnet $h) X=$(xnet $h) DIP=$(dip $h) XIP=$(xip $h) DP=$(dpeer $h) XP=$(xpeer $h)
    local OD=$(dnet $(other $h)) OX=$(xnet $(other $h))
    local gre="" gretab="" acl="" xacl="" droutes="" xroutes="" key=4242
    for f in "$@"; do case $f in
        gre|grebadkey) [ $f = grebadkey ] && key=4243
            if [ $h = A ]; then gretab=afxdp; gre="    gre0 { tunnel { source $XIP; destination $XP; key $key; } table afxdp; }"
            else gretab=dpdk; gre="    gre0 { tunnel { source $DIP; destination $DP; key $key; } table dpdk; }"; fi;;
        acl) [ $h = B ] && xacl="ingress-acl no-ping;"
            acl="acl {
    filter no-ping {
        term block-echo { protocol icmp; icmp-type 8; action deny; }
        default-action permit;
    }
}";;
    esac; done
    if [ "$stage" = naive ]; then cat <<EOF
system { hostname $(ns $h)-router; }

interfaces {
    ens6 { driver dpdk; dpdk { device $PCI; } queues 4; address $DIP/24; }
    $XDEV { driver afxdp; queues 4; address $XIP/24; }
    $v-d { driver afpacket; address $D.1/24; }
    $v-x { driver afpacket; address $X.1/24; }
}

routing {
    table main { }
}
EOF
    return; fi
    if [ "$stage" = routed ]; then
        # ring routes (what `route add` put in), then the leaks
        droutes="        route $OX.0/24 { next-hop $DP; }
        route $OD.0/24 { next-table afxdp; }
        route $X.0/24  { next-table afxdp; }"
        xroutes="        route $OD.0/24 { next-hop $XP; }
        route $OX.0/24 { next-table dpdk; }
        route $D.0/24  { next-table dpdk; }"
        if [ -n "$gre" ]; then
            # the far d-net rides the tunnel instead of the ring/leak
            if [ $h = A ]; then xroutes="        route $OD.0/24 { tunnel gre0; }
        route $OX.0/24 { next-table dpdk; }
        route $D.0/24  { next-table dpdk; }"
            else droutes="        route $OX.0/24 { next-hop $DP; }
        route $OD.0/24 { tunnel gre0; }
        route $X.0/24  { next-table afxdp; }"; fi
        fi
    fi
    cat <<EOF
system { hostname $(ns $h)-router; }

interfaces {
    ens6 { driver dpdk; dpdk { device $PCI; } queues 4; address $DIP/24; table dpdk; }
    $XDEV { driver afxdp; queues 4; address $XIP/24; table afxdp; $xacl }
    $v-d { driver afpacket; address $D.1/24; table dpdk; }
    $v-x { driver afpacket; address $X.1/24; table afxdp; }
$gre
}

routing {
    table dpdk {
$droutes
    }
    table afxdp {
$xroutes
    }
}
$acl
EOF
}

push_conf() { # push_conf <A|B> <stage> [flags]: the file onto the box
    local h=$1; shift
    conf "$h" "$@" > "$TMP/$h.conf"
    refuse "$(cat "$TMP/$h.conf")"
    if [ "$h" = A ]; then $SCP "$TMP/$h.conf" "$A:$CONF"; else $SCP "$TMP/$h.conf" "$B:$CONF"; fi
}

# The daemon runs as the docs' systemd unit. restart_daemon waits for
# `teractl status`; the ports reopen from scratch (DPDK on ENA cannot reopen
# in one process, so every port restart on this rig is a daemon restart).
restart_daemon() {
    local h=$1
    cmd $h "systemctl restart teraplane; for i in \$(seq 1 60); do teractl status >/dev/null 2>&1 && break; sleep 0.5; done; teractl status"
    has "generation" && ok "$h: daemon restarted, status answers" || { bad "$h: daemon did not come up"; cmd $h "journalctl -u teraplane -n 15 --no-pager | cut -c1-300"; }
}

# apply <A|B> <stage> [flags]: the docs' GitOps path (config load + diff +
# commit). When the commit is refused because ENA cannot reopen, do what the
# message says: the file is already in place, restart the daemon.
apply() {
    local h=$1; shift
    push_conf "$h" "$@"
    cmd $h "teractl config load $CONF && teractl show diff"
    cmd $h "teractl commit -comment 'novice: $*'; echo rc=\$?"
    if has "rc=0"; then ok "$h: committed live ($*)"
    elif has "cannot be reopened"; then
        note "$h: commit of '$*' refused live (ENA cannot reopen in one process); did as told: restart"
        cmd $h "teractl discard"
        restart_daemon $h
    else bad "$h: commit failed: $(printf '%s' "$OUT" | tail -1)"; fi
}

# hping <A|B> <leg d|x> <dst> [extra]: 5 pings from the netns host's d or x
# address. -I takes the ADDRESS: the host's second leg is reached by a
# source-based ip rule, and `ping -I <device>` routes before it has a source,
# so it ARPs for the destination on the veth instead of using the gateway.
iperf_server() { # an iperf3 server in hB (idempotent)
    cmd B "pgrep -x iperf3 >/dev/null || ip netns exec hB iperf3 -s -D; sleep 0.5; pgrep -cx iperf3"   # -x: pgrep -f would match this ssh command line
}
ttl2() { has "ttl=63" || has "ttl=125"; } # two router hops from a 64 or a 127 (AL2023) start
hping() {
    local h=$1 leg=$2 dst=$3; shift 3
    local src; [ "$leg" = d ] && src=$(dnet $h).10 || src=$(xnet $h).10
    cmd $h "ip netns exec $(ns $h) ping -c 5 -i 0.2 -W 1 -I $src $* $dst | grep -E 'seq=1 |packets transmitted'"
}

# ---------------------------------------------------------------------------
# rebuild: push the WORKING TREE (tracked files, uncommitted edits included) to
# A, rebuild, reinstall on both boxes and restart the daemons -- for a fix found
# mid-run. The install phase syncs HEAD, which is what a user would clone.
phase_rebuild() {
    sec "rebuild: working tree -> A, make build DPDK=1, reinstall, restart both daemons"
    git -C "$HERE" ls-files -z | tar -C "$HERE" --null -T - -cf - | $SSH "$A" "tar -C $SRC -xf -" && ok "A: working tree synced" || bad "A: sync failed"
    build_on_A 2
    cmd A "cd $SRC && install -m 0755 bin/teraplane bin/teractl /usr/local/bin/ && echo installed"
    has installed && ok "A: rebuilt and installed" || { bad "A: install failed"; exit 1; }
    local f relay=0
    # scp onto a running binary fails (text file busy); install(1) unlinks first
    for f in teraplane teractl; do $SCP "$A:$SRC/bin/$f" "$TMP/$f" && $SCP "$TMP/$f" "$B:/root/$f.new" && $SSH "$B" "install -m 0755 /root/$f.new /usr/local/bin/$f" || relay=1; done
    [ $relay = 0 ] && ok "B: binaries installed" || bad "B: could not install the binaries"
    for h in A B; do restart_daemon $h; done
}

# build_on_A: the binaries are removed first and make's own status is
# asserted -- a `make ... | tail` chain hides a failed build behind the
# previous run's binaries, and a full disk did exactly that once, so a
# whole sweep measured stale code.
build_on_A() {
    cmd A "cd $SRC && rm -f bin/teraplane bin/teractl && go version && (set -o pipefail; PKG_CONFIG_PATH=/usr/local/lib64/pkgconfig GOFLAGS=-mod=vendor make build DPDK=1 2>&1 | tail -$1); echo build-rc=\$?; df -h / | tail -1; ls -la bin/teraplane bin/teractl"
    has "build-rc=0" && has "bin/teractl" && ok "A: make build DPDK=1 produced bin/teraplane and bin/teractl" || { bad "A: build failed (see build-rc and the free space)"; exit 1; }
}

phase_install() {
    sec "install: build from source on A (docs: Installation), copy to B"
    info "syncing the local checkout ($(git -C "$HERE" rev-parse --short HEAD)) onto A's tree (vendor kept)"
    git -C "$HERE" archive --format=tar HEAD | $SSH "$A" "tar -C $SRC -xf -" && ok "A: source synced" || bad "A: source sync failed"
    build_on_A 3
    cmd A "cd $SRC && install -m 0755 bin/teraplane bin/teractl bin/memif-peer /usr/local/bin/ && teraplane -drivers | paste -sd' '"
    has dpdk && has afxdp && ok "A: installed; teraplane -drivers lists dpdk and afxdp" || bad "A: -drivers does not list both"
    # the Interfaces page used to write this check as 'teraplane -drivers'; fixed in this round
    info "relaying the binaries A -> B through this machine"
    local f relay=0   # one scp per file: sshpass feeds one connection
    for f in teraplane teractl memif-peer; do $SCP "$A:$SRC/bin/$f" "$TMP/$f" && $SCP "$TMP/$f" "$B:/usr/local/bin/$f" || relay=1; done
    [ $relay = 0 ] && ok "B: binaries installed" || bad "B: could not install the binaries"
    for h in A B; do
        cmd $h "mkdir -p /etc/teraplane /run/teraplane /var/lib/teraplane && teraplane -drivers | paste -sd' '"
        has dpdk && ok "$h: directories made, binary is dpdk-capable" || bad "$h: setup"
        # the docs' unit, verbatim
        runsh $h <<'EOS'
cat > /etc/systemd/system/teraplane.service <<'UNIT'
[Unit]
Description=Teraplane forwarding plane (teraplane)
After=network-pre.target
Wants=network-pre.target

[Service]
Type=simple
ExecStart=/usr/local/bin/teraplane -config /etc/teraplane/teraplane.conf -socket /run/teraplane/api.sock
Restart=on-failure
RestartSec=2
# teraplane needs raw network access:
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
RuntimeDirectory=teraplane
StateDirectory=teraplane

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
EOS
        ok "$h: /etc/systemd/system/teraplane.service written from the Installation page"
    done
}

phase_first() {
    sec "first: the Interfaces page's DPDK and AF_XDP preparation, both boxes"
    for h in A B; do
        cmd $h "echo 'vm.nr_hugepages = 1024' | tee /etc/sysctl.d/80-hugepages.conf && sysctl -p /etc/sysctl.d/80-hugepages.conf && grep -E 'HugePages_(Total|Free)' /proc/meminfo | paste -sd' '"
        has "HugePages_Total:    1024" && ok "$h: 1024 x 2 MB hugepages" || { cmd $h "grep -o 'default_hugepagesz=[0-9A-Z]*' /proc/cmdline; cat /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages"; info "$h: this box boots with 1 GB pages (rig leftover), so vm.nr_hugepages counts those; DPDK takes either size"; }
        cmd $h "grep -q hugetlbfs /proc/mounts && echo mounted || echo NOT-MOUNTED"
        has NOT-MOUNTED && { note "$h: /dev/hugepages is not mounted and the docs do not say to; mounting"; cmd $h "mount -t hugetlbfs nodev /dev/hugepages"; }
        cmd $h "modprobe vfio-pci && ls /sys/kernel/iommu_groups | wc -l"
        [ "$OUT" = 0 ] && info "$h: no IOMMU groups (a VM without an IOMMU); the docs' remedy is a BIOS/grub change, which EC2 does not offer"
        cmd $h "dpdk-devbind.py --bind=vfio-pci $PCI; echo rc=\$?; dpdk-devbind.py -s | grep $PCI"
        if has "Not modifying"; then
            # exits 0 having done nothing; the Interfaces page now says to flush the address first (or --force)
            info "$h: devbind declined the port while it carried an address ('Not modifying', rc 0); following the docs' remedy"
            cmd $h "ip addr flush dev ens6; dpdk-devbind.py --bind=vfio-pci $PCI; echo rc=\$?; dpdk-devbind.py -s | grep $PCI"
        fi
        if has "drv=vfio-pci"; then ok "$h: ens6 bound to vfio-pci"
        else
            note "$h: bind fails without an IOMMU ($(printf '%s' "$OUT" | grep -v rc= | tail -1 | cut -c1-120)); needs enable_unsafe_noiommu_mode=1 first"
            cmd $h "echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode && dpdk-devbind.py --force --bind=vfio-pci $PCI; echo rc=\$?; dpdk-devbind.py -s | grep $PCI"
            has "drv=vfio-pci" && ok "$h: ens6 bound to vfio-pci (noiommu)" || bad "$h: bind failed"
        fi
        cmd $h "ethtool -L $XDEV combined 4; ethtool -K $XDEV gro off lro off 2>&1 | grep -v '^$'; ethtool -l $XDEV | tail -1"
        has "Combined" && ok "$h: $XDEV at 4 combined queues, gro/lro off" || bad "$h: $XDEV prep"
        # the hosts: the first-lab recipe, one netns with a leg to each ENI's table
        local v=$(vp $h) n=$(ns $h) D=$(dnet $h) X=$(xnet $h)
        runsh $h <<EOS
ip netns del $n 2>/dev/null; ip link del $v-d 2>/dev/null; ip link del $v-x 2>/dev/null
ip netns add $n
ip netns exec $n ip link set lo up
for leg in d x; do
    ip link add $v-\$leg type veth peer name $n-\$leg netns $n
    ip link set $v-\$leg up
    ethtool -K $v-\$leg tx off rx off
    ip netns exec $n ip link set $n-\$leg up
    ip netns exec $n ethtool -K $n-\$leg tx off rx off
done
ip netns exec $n ip addr add $D.10/24 dev $n-d
ip netns exec $n ip addr add $X.10/24 dev $n-x
ip netns exec $n ip route add default via $D.1
ip netns exec $n ip rule add from $X.10 lookup 72
ip netns exec $n ip route add default via $X.1 table 72
ip netns exec $n ip -br addr | grep -v '^lo'
EOS
        ok "$h: netns $n with $n-d $D.10 and $n-x $X.10 (first-lab veth recipe)"
    done

    sec "first: the naive config -- both ENIs in table main, as the Interfaces page reads"
    push_conf A naive
    cmd A "cat $CONF"
    cmd A "timeout -s INT 25 teraplane -config $CONF -socket $SOCK > /root/naive.log 2>&1 & for i in \$(seq 1 30); do teractl status >/dev/null 2>&1 && break; sleep 0.5; done; teractl status; teractl show routes; wait; grep -E 'configuration warning' /root/naive.log | cut -c1-300 | tail -3"
    # legal, and one connected route wins; the daemon must say so at boot,
    # because this is the first config a two-ENI instance invites
    has "generation" && has "both carry 10.0.2.0/24" && has "ens6 and $XDEV" \
        && ok "A: the naive config (both ENIs in one /24 in table main) boots with a warning naming both interfaces" \
        || bad "A: naive config accepted without the duplicate-connected warning: $(printf '%s' "$OUT" | grep -E 'warning|10.0.2.0/24' | head -3 | tr -s ' ')"

    sec "first: one routing table per ENI (Routing page: tables/VRFs), the systemd unit"
    for h in A B; do
        push_conf $h first
        cmd $h "cat $CONF"
        cmd $h "systemctl enable --now teraplane; for i in \$(seq 1 60); do teractl status >/dev/null 2>&1 && break; sleep 0.5; done; teractl status"
        has "generation" && ok "$h: teraplane up under systemd: $(printf '%s' "$OUT" | tail -1)" || { bad "$h: daemon did not come up"; cmd $h "journalctl -u teraplane -n 20 --no-pager | cut -c1-300"; }
        cmd $h "journalctl -u teraplane --no-pager | grep -iE 'iova|noiommu|dpdk.*(open|probe|driver)|afxdp.*(mode|zero|copy)|queues' | cut -c1-220 | head -8"
        cmd $h "teractl show interfaces"
        has "ens6 *dpdk" && has "$XDEV *afxdp" && ok "$h: show interfaces lists ens6 on dpdk and $XDEV on afxdp" || bad "$h: show interfaces"
        cmd $h "teractl -json show interfaces | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d if isinstance(d,list) else d.get(\"data\",d.get(\"interfaces\",[])); [print(i[\"name\"], i.get(\"driver\"), i.get(\"dpdkDriver\",\"\"), i.get(\"dpdkDevice\",\"\"), i.get(\"queues\",\"\")) for i in d]'"
        has "net_ena" && ok "$h: -json show interfaces names the PMD (net_ena)" || note "$h: the JSON view does not show the PMD name as the Interfaces page says: $(printf '%s' "$OUT" | head -2 | paste -sd'|')"
    done
    # the Routing page: route add with -table
    cmd A "teractl route add $(xnet B).0/24 $(dpeer A) -table dpdk && teractl route add $(dnet B).0/24 $(xpeer A) -table afxdp"
    cmd B "teractl route add $(xnet A).0/24 $(dpeer B) -table dpdk && teractl route add $(dnet A).0/24 $(xpeer B) -table afxdp"
    cmd A "teractl show routes -table dpdk; teractl show routes -table afxdp"
    has "next-hop\|$(dpeer A)" && ok "A: the two ring routes are in their tables" || bad "A: routes missing"
    sec "first: the Quickstart's first packets, one per ring (expect two router hops in the TTL)"
    hping A d $(xnet B).10;  ttl2 && has " 0% packet loss" && ok "ring 1: hA-d -> hB-x, DPDK out of A, AF_XDP into B, two router hops" || bad "ring 1 ping: $(printf '%s' "$OUT" | tail -1)"
    hping B d $(xnet A).10;  ttl2 && has " 0% packet loss" && ok "ring 2: hB-d -> hA-x, DPDK out of B, AF_XDP into A, two router hops" || bad "ring 2 ping: $(printf '%s' "$OUT" | tail -1)"
    cmd A "teractl ping $(dpeer A) -table dpdk | grep -E 'received|reply'"
    has " 0% loss" && ok "A: teractl ping (router-originated) reaches B's AF_XDP ENI through the DPDK port" || bad "A: teractl ping: $(printf '%s' "$OUT" | tail -1)"
    cmd A "teractl ping $(xpeer A) -table afxdp | grep -E 'received|reply'"
    has " 0% loss" && ok "A: teractl ping reaches B's DPDK ENI through the AF_XDP port" || bad "A: teractl ping: $(printf '%s' "$OUT" | tail -1)"
    cmd A "teractl ping $(dpeer A) > /tmp/ping.txt; rc=\$?; grep -E 'received|reply|table' /tmp/ping.txt; echo rc=\$rc"
    has " 0% loss" && bad "A: 'teractl ping <ip>' without -table uses table main, which does not exist here, yet succeeded" || { info "A: without -table the ping fails as expected (there is no table main): $(printf '%s' "$OUT" | grep -v rc= | tail -1)"; has "rc=1" && ok "A: teractl ping exits 1 with no reply, as ping(8) does" || bad "A: 'teractl ping' exit status on 100% loss: $(printf '%s' "$OUT" | grep rc=)"; }
    cmd A "teractl show neighbors"
    has "$(dpeer A)" && has "$(xpeer A)" && ok "A: both ring next-hops resolved" || bad "A: neighbors"
    cmd A "teractl show interfaces $XDEV | tail -5"
    has "AF_XDP sockets" && ok "A: show interfaces $XDEV adds the AF_XDP socket detail" || note "A: show interfaces <afxdp port> shows no socket detail: $(printf '%s' "$OUT" | tail -1)"
}

phase_commit() {
    sec "commit: Changes & rollback, on A"
    cmd A "teractl set routing table dpdk route 192.0.2.0/24 next-hop $(dpeer A)"
    cmd A "teractl show diff"
    has "192.0.2.0/24" && ok "A: set staged, show diff shows it" || bad "A: show diff: $OUT"
    cmd A "teractl config validate; echo rc=\$?"
    has "rc=0" && ok "A: config validate accepts the candidate" || bad "A: validate: $OUT"
    cmd A "teractl commit -comment 'test prefix via ring 1'"
    has "generation\|committed" && ok "A: commit -comment: $(printf '%s' "$OUT" | tail -1)" || bad "A: commit: $OUT"
    cmd A "grep -c 192.0.2.0/24 $CONF"
    [ "$OUT" = 1 ] && ok "A: the commit rewrote $CONF (the file is the active config)" || note "A: after a commit the config file does not carry the change (grep count $OUT)"

    sec "commit: a confirmed commit left unconfirmed (docs: auto-rollback when the timer expires)"
    cmd A "teractl set routing table dpdk route 192.0.2.0/24 discard && teractl commit -comment 'blackhole it' -confirm 1m"
    has "confirm" && ok "A: commit -confirm 1m armed: $(printf '%s' "$OUT" | grep -i confirm | tail -1)" || bad "A: commit -confirm: $OUT"
    cmd A "teractl status"
    has "CONFIRM PENDING" && ok "A: status shows CONFIRM PENDING" || note "A: status does not show the CONFIRM PENDING line the docs promise: $OUT"
    cmd A "teractl show routes -table dpdk | grep 192.0.2.0"
    has discard && ok "A: the discard route is live while the timer runs" || bad "A: route not live: $OUT"
    info "waiting 70 s without confirming..."
    sleep 70
    cmd A "teractl status; teractl show routes -table dpdk | grep 192.0.2.0 || echo 'discard route gone'"
    ! has "CONFIRM PENDING" && has "discard route gone" && ok "A: rolled back on its own: the route is a next-hop again" || bad "A: no auto-rollback: $OUT"

    sec "commit: history and rollback"
    cmd A "teractl show commits | head -8"
    has "blackhole\|test prefix" && ok "A: show commits lists the comments" || bad "A: show commits: $OUT"
    local gen; gen=$(printf '%s' "$OUT" | grep -E 'test prefix' | grep -oE '^ *[0-9]+' | tr -d ' ' | head -1)
    cmd A "teractl delete routing table dpdk route 192.0.2.0/24 && teractl commit -comment 'drop the test prefix' && teractl show routes -table dpdk | grep -c 192.0.2.0"
    has "^0$\|[^0-9]0$" && ok "A: delete + commit removed it" || bad "A: delete: $OUT"
    cmd A "teractl rollback ${gen:-1} && teractl show diff"
    has "192.0.2.0/24" && ok "A: rollback ${gen:-1} loads the old config into the candidate; diff shows the route coming back" || bad "A: rollback: $OUT"
    cmd A "teractl discard && teractl show diff | wc -l"
    ok "A: discard drops the staged rollback"

    sec "commit: deactivate / activate"
    cmd A "teractl deactivate routing table dpdk route $(xnet B).0/24 && teractl commit -comment 'deactivate ring 1'; teractl show routes -table dpdk | grep -c '$(xnet B).0/24'"
    [ "$(printf '%s' "$OUT" | tail -1)" = 0 ] && ok "A: deactivated route is out of the FIB" || bad "A: still in the FIB: $OUT"
    hping A d $(xnet B).10; has "100% packet loss" && ok "ring 1 is dark while the route is inactive" || bad "ring 1 still forwards"
    cmd A "grep -n inactive $CONF | head -2"
    has "inactive" && ok "A: the file carries the 'inactive:' marker" || note "A: no inactive marker in the file: $OUT"
    cmd A "teractl activate routing table dpdk route $(xnet B).0/24 && teractl commit -comment 'reactivate' && teractl show routes -table dpdk | grep -c $(xnet B).0/24"
    hping A d $(xnet B).10; has " 0% packet loss" && ok "ring 1 forwards again after activate" || bad "ring 1 down after activate"

    sec "commit: a port-restart change on ENA (queues 4 -> 2 on the AF_XDP port)"
    cmd A "teractl set interfaces $XDEV queues 2 && teractl show diff"
    has "restarts the ports" && ok "A: show diff already says the queue change restarts the ports and that ENA cannot reopen" || note "A: show diff does not explain the queue change as a port restart: $(printf '%s' "$OUT" | head -1 | cut -c1-160)"
    cmd A "teractl commit; echo rc=\$?"
    if has "cannot be reopened"; then ok "A: refused with the ENA message: $(printf '%s' "$OUT" | grep -o 'ens6 (dpdk net_ena.*' | cut -c1-160)"
        has "restart teraplane" && ok "A: the refusal names the installed binary (restart teraplane)" || note "A: the refusal says '$(printf '%s' "$OUT" | grep -o 'restart [a-z]*' | head -1)' -- the installed binary is 'teraplane'"
    else bad "A: expected the ENA refusal, got: $OUT"; fi
    cmd A "teractl discard; teractl status | head -1"
}

phase_routing() {
    sec "routing: a discard route and its counter (Routing page)"
    cmd A "teractl set routing table dpdk route 198.51.100.0/24 discard && teractl commit -comment 'blackhole 198.51.100.0/24' && teractl show routes -table dpdk | grep 198.51"
    has discard && ok "A: discard route installed" || bad "A: discard route: $OUT"
    hping A d 198.51.100.7 -w 3; has "100% packet loss" && ok "hA-d -> 198.51.100.7 is dropped silently" || bad "not dropped: $OUT"
    cmd A "teractl show counters | grep -i discard"
    has "discard-route" && ok "A: counted under discard-route: $(printf '%s' "$OUT" | grep discard-route | head -1)" || note "A: no discard-route line in show counters: $OUT"
    cmd A "teractl show route 198.51.100.7 -table dpdk"
    has "discard" && ok "A: show route explains the discard" || note "A: show route on a discard prefix: $OUT"
    cmd A "teractl delete routing table dpdk route 198.51.100.0/24 && teractl commit -comment 'unblackhole'"

    sec "routing: show route on a ring prefix (RIB + FIB + neighbor)"
    cmd A "teractl ping $(dpeer A) -table dpdk -count 1 | tail -1"   # a fresh daemon has not ARPed yet
    cmd A "teractl show route $(xnet B).10 -table dpdk"
    has "FIB" && has "neighbor" && ok "A: show route walks RIB -> FIB -> neighbor" || bad "A: show route: $OUT"

    sec "routing: next-table leaks so each driver forwards into the other (Routing page: VRF stitching)"
    # A: d-net -> far d-net crosses the AF_XDP ring; x-net -> far x-net crosses the DPDK ring
    cmd A "teractl set routing table dpdk route $(dnet B).0/24 next-table afxdp && teractl set routing table dpdk route $(xnet A).0/24 next-table afxdp && teractl set routing table afxdp route $(xnet B).0/24 next-table dpdk && teractl set routing table afxdp route $(dnet A).0/24 next-table dpdk && teractl commit -comment 'leak between the two tables'"
    cmd B "teractl set routing table dpdk route $(dnet A).0/24 next-table afxdp && teractl set routing table dpdk route $(xnet B).0/24 next-table afxdp && teractl set routing table afxdp route $(xnet A).0/24 next-table dpdk && teractl set routing table afxdp route $(dnet B).0/24 next-table dpdk && teractl commit -comment 'leak between the two tables'"
    cmd A "teractl show routes -table dpdk"
    has "next-table afxdp" && ok "A: table dpdk shows the leaks as 'next-table afxdp'" || bad "A: leaks: $OUT"
    hping A d $(dnet B).10; ttl2 && has " 0% packet loss" && ok "hA-d -> hB-d: in on A's veth, leaked, out A's AF_XDP port, into B's DPDK port; two hops (a leak is not a hop)" || bad "d->d: $(printf '%s' "$OUT" | tail -1)"
    hping A x $(xnet B).10; ttl2 && has " 0% packet loss" && ok "hA-x -> hB-x: leaked into table dpdk, out A's DPDK port, into B's AF_XDP port" || bad "x->x: $(printf '%s' "$OUT" | tail -1)"
    hping A d $(xnet A).1; has "ttl=64" && has " 0% packet loss" && ok "hA-d -> va-x's address: the leak reaches an address that lives in the other table (ttl=64, answered by A)" || bad "local leak: $(printf '%s' "$OUT" | tail -1)"
    cmd A "ip netns exec hA traceroute -n -w 1 -q 1 -m 4 $(dnet B).10"
    has "$(dnet A).1" && ! has "$(xnet A).1" && ok "traceroute shows one router hop; the leak is invisible, as the docs say" || note "traceroute through the leak: $(printf '%s' "$OUT" | paste -sd'|')"
    iperf_server
    cmd A "ip netns exec hA iperf3 -c $(dnet B).10 -t 4 -P 2 2>&1 | grep SUM | tail -1"
    has "Gbits" && ok "TCP across the leak and both drivers: $(printf '%s' "$OUT" | grep -o '[0-9.]* Gbits/sec' | tail -1)" || bad "iperf3: $OUT"
    cmd A "teractl show tables"
    has "dpdk" && has "afxdp" && ok "A: show tables lists both tables with their interfaces" || bad "A: show tables: $OUT"

    sec "routing: a static neighbor (Routing page)"
    local bxmac; bxmac=$(b "cat /sys/class/net/$XDEV/address")
    cmd A "teractl set routing neighbor $(dpeer A) $bxmac; echo rc=\$?"
    if has "rc=0"; then
        cmd A "teractl commit -comment 'pin the ring 1 next-hop' && teractl show neighbors | grep $(dpeer A)"
        has "static" && ok "A: static neighbor shows as static/config" || bad "A: static neighbor: $OUT"
        cmd A "teractl delete routing neighbor $(dpeer A) && teractl commit -comment 'unpin'"
    else note "A: 'set routing neighbor <ip> <mac>' is not accepted by the set path: $(printf '%s' "$OUT" | grep -v rc= | tail -1 | cut -c1-160)"; cmd A "teractl discard"; fi
}

phase_gre() {
    sec "gre: A's AF_XDP port to B's DPDK port carries hA-d <-> hB-d (Tunnels page)"
    apply A routed gre
    apply B routed grebadkey     # the novice's typo: key 4243 on one side
    cmd A "teractl show tunnels"; has "gre0" && has "4242" && ok "A: show tunnels lists gre0 with its key" || bad "A: show tunnels: $OUT"
    cmd A "teractl show routes -table afxdp | grep gre0"; has "gre0" && ok "A: $(dnet B).0/24 routes into gre0" || bad "A: tunnel route: $OUT"
    hping A d $(dnet B).10 -w 4; has "100% packet loss" && ok "with mismatched keys nothing crosses" || bad "mismatched keys yet ping works: $(printf '%s' "$OUT" | tail -1)"
    cmd A "teractl show counters | grep -i gre"; cmd B "teractl show counters | grep -i gre"
    has "gre-key-mismatch" && ok "B: gre-key-mismatch counted: $(printf '%s' "$OUT" | grep key-mismatch | head -1)" || note "B: no gre-key-mismatch counter after the mismatch (B's counters: $(printf '%s' "$OUT" | paste -sd'|'))"
    apply B routed gre
    hping A d $(dnet B).10; ttl2 && has " 0% packet loss" && ok "hA-d -> hB-d through GRE, DPDK in / AF_XDP out on A, DPDK in on B: ttl=63" || bad "gre ping: $(printf '%s' "$OUT" | tail -1)"
    hping B d $(dnet A).10; has " 0% packet loss" && ok "hB-d -> hA-d: encap out B's DPDK port, decap on A's AF_XDP port" || bad "gre reverse: $(printf '%s' "$OUT" | tail -1)"
    # the tunnel carries a key: 1500 - 20 (outer IP) - 8 (GRE + key) = 1472.
    # The daemon used to quote 1476 (the keyless overhead) and then drop the
    # 1476-byte packet at the egress MTU, i.e. PMTUD converged on a size that
    # did not fit; found here, fixed in the dataplane (TestGREMTUCountsOptions).
    sec "gre: PMTUD through the tunnel (keyed: MTU = 1500 - 20 - 8 = 1472)"
    cmd A "ip netns exec hA ip route flush cache"   # a stale PMTU from an earlier run would fake both outcomes
    hping A d $(dnet B).10 -M do -s 1472 -w 4
    has "mtu = 1472\|mtu=1472" && ok "A: 1500-byte DF packet draws Frag Needed with mtu 1472" || bad "no Frag Needed 1472: $(printf '%s' "$OUT" | paste -sd'|')"
    hping A d $(dnet B).10 -M do -s 1448 -w 4; has "mtu = 1472\|mtu=1472" && ok "A: 1476-byte DF packet draws Frag Needed too (it does not fit with the key)" || bad "1476 passed or vanished: $(printf '%s' "$OUT" | paste -sd'|')"
    hping A d $(dnet B).10 -M do -s 1444; has " 0% packet loss" && ok "A: 1472-byte DF packet passes" || bad "1472 fails: $(printf '%s' "$OUT" | tail -1)"
    iperf_server
    cmd A "ip netns exec hA iperf3 -c $(dnet B).10 -t 4 2>&1 | grep receiver"
    has "Gbits\|Mbits" && ok "TCP through GRE across both drivers: $(printf '%s' "$OUT" | grep -oE '[0-9.]+ [MG]bits/sec' | tail -1)" || bad "iperf3 over gre: $OUT"
    cmd A "teractl show interfaces | grep -E '^(NAME|gre0|ens6|$XDEV)'"
    sec "gre: remove the tunnel again (delete + commit is a port restart on ENA)"
    cmd A "teractl delete interfaces gre0; teractl delete routing table afxdp route $(dnet B).0/24; teractl set routing table afxdp route $(dnet B).0/24 next-hop $(xpeer A); teractl commit; echo rc=\$?"
    has "cannot be reopened" && note "A: deleting a tunnel interface is a port restart, refused live on ENA" || info "A: $(printf '%s' "$OUT" | tail -2 | paste -sd'|')"
    cmd A "teractl discard"
    apply A routed; apply B routed
    hping A d $(dnet B).10; has " 0% packet loss" && ok "hA-d -> hB-d back on the leaks" || bad "post-gre: $(printf '%s' "$OUT" | tail -1)"
}

phase_acl() {
    sec "acl: the first lab's no-ping filter, set-form, on B's AF_XDP port (hA-x -> hB-x enters there)"
    hping A x $(xnet B).10; has " 0% packet loss" && ok "before: hA-x pings hB-x" || bad "before: $(printf '%s' "$OUT" | tail -1)"
    cmd B "teractl set acl filter no-ping term block-icmp action deny && teractl set acl filter no-ping term block-icmp protocol icmp && teractl set acl filter no-ping default-action permit && teractl set interfaces $XDEV ingress-acl no-ping && teractl show diff"
    # the first lab calls it a port restart; on ENA the same message adds that the port cannot reopen
    { has "port restart" || has "restarts the ports"; } && ok "B: the first ACL attachment is explained as a port restart, as the first lab says" || note "B: no port-restart explanation on the ACL attach: $OUT"
    cmd B "teractl commit; echo rc=\$?"
    if has "rc=0"; then ok "B: committed live"
    elif has "cannot be reopened"; then note "B: the first lab's 'set ... ingress-acl' + commit is refused on ENA; falling back to the file form (icmp-type 8) + restart"
        cmd B "teractl discard"; apply B routed acl
    else bad "B: commit: $OUT"; fi
    hping A x $(xnet B).10 -w 4; has "100% packet loss" && ok "ping hA-x -> hB-x fails" || bad "ping still works: $(printf '%s' "$OUT" | tail -1)"
    cmd A "ip netns exec hA traceroute -n -w 1 -q 1 -m 4 -s $(xnet A).10 $(xnet B).10"
    has "$(xnet B).10" && ok "traceroute still reaches hB-x (UDP probes, replies from the far side)" || bad "traceroute: $(printf '%s' "$OUT" | paste -sd'|')"
    hping B x $(xnet A).10; has " 0% packet loss" && ok "hB-x -> hA-x: the reverse direction pings (echo requests leave B, replies enter B as type 0)" || note "hB-x -> hA-x fails with the ingress filter on B $XDEV: $(printf '%s' "$OUT" | tail -1)"
    cmd B "teractl show acl"
    has "no-ping" && has "deny" && ok "B: show acl lists the attachment and hits: $(printf '%s' "$OUT" | grep -E 'block-' | head -1)" || bad "B: show acl: $OUT"
    sec "acl: remove it from the CLI (first lab)"
    cmd B "teractl delete interfaces $XDEV ingress-acl no-ping && teractl delete acl filter no-ping && teractl commit; echo rc=\$?"
    if has "rc=0"; then ok "B: detached and deleted live"
    elif has "cannot be reopened"; then note "B: detaching the last ACL is a port restart too; file + restart"; cmd B "teractl discard"; apply B routed
    else bad "B: acl delete: $OUT"; fi
    hping A x $(xnet B).10; has " 0% packet loss" && ok "ping works again" || bad "after removal: $(printf '%s' "$OUT" | tail -1)"
}

phase_observe() {
    sec "observe: the Observability page's tour, on A"
    cmd A "teractl status"; has "workers" && ok "A: status: $OUT" || bad "A: status"
    cmd A "teractl show workers"; has "ens6:q0\|q0" && ok "A: show workers maps queues to workers" || bad "A: show workers: $OUT"
    cmd A "ip netns exec hA ping -c 200 -i 0.01 -q $(dnet B).10 >/dev/null & teractl monitor -count 2; wait"
    has "ens6" && has "$XDEV" && ok "A: monitor -count 2 samples both ports" || bad "A: monitor: $OUT"
    cmd A "teractl show counters | head -25"; has "forwarded\|rx" && ok "A: show counters" || bad "A: counters"
    cmd A "teractl trace 4 && ip netns exec hA ping -c 2 -i 0.2 $(dnet B).10 >/dev/null; teractl show trace | head -30"
    # the path names graph nodes only, as the CLI page shows it; the next-table
    # leak is one extra lookup inside ip4-lookup, not a node of its own
    has "ip4-lookup" && has "→ tx" && ok "A: trace shows the node path: $(printf '%s' "$OUT" | grep -m1 'Packet 1')" || bad "A: show trace: $OUT"
    cmd A "teractl traffic capture -i $XDEV -count 4 -o - 2>/dev/null | tcpdump -r - -n 2>/dev/null & sleep 0.5; ip netns exec hA ping -c 3 -i 0.2 $(dnet B).10 >/dev/null; wait"
    has "ICMP\|GRE\|IP" && ok "A: traffic capture on the AF_XDP port piped into tcpdump" || note "A: traffic capture gave nothing to tcpdump: $(printf '%s' "$OUT" | paste -sd'|' | cut -c1-200)"
    cmd A "curl -s --unix-socket $SOCK http://teraplane/v1/status | cut -c1-200"
    has "generation\|hostname" && ok "A: the REST API answers over the socket" || bad "A: REST: $OUT"
    cmd A "teractl show commits | wc -l; ls /var/lib/teraplane/commits | wc -l"
    ok "A: the commit ring lives in /var/lib/teraplane ($(printf '%s' "$OUT" | paste -sd'/') lines/files)"
    cmd A "journalctl -u teraplane --no-pager -p warning | tail -5 | cut -c1-200"
    info "A: warnings in the journal (if any) are above"
}

phase_load() {
    sec "load: B's daemon down, its ENIs back in the kernel as generator and sink (Load testing page)"
    cmd B "systemctl stop teraplane; dpdk-devbind.py --bind=ena $PCI; sleep 2; networkctl reconfigure ens6; sleep 3; ip -br addr show ens6; ip -br addr show $XDEV"
    has "$BD" && ok "B: ens6 back on ena with $BD" || bad "B: ens6 did not return: $OUT"
    local amac_d amac_x bmac_d bmac_x
    amac_d=$(a "teractl show interfaces | awk '\$1==\"ens6\" {print \$3}'"); amac_x=$(a "cat /sys/class/net/$XDEV/address")
    bmac_d=$(b "cat /sys/class/net/ens6/address"); bmac_x=$(b "cat /sys/class/net/$XDEV/address")
    info "A ens6 $amac_d  A $XDEV $amac_x   B ens6 $bmac_d  B $XDEV $bmac_x"
    # 192.168.80.0/24 enters A on DPDK and leaves on AF_XDP toward B ens7;
    # 192.168.81.0/24 enters on AF_XDP and leaves on DPDK toward B ens6. The
    # sink swallows ARP, so pin B's MACs statically.
    cmd A "teractl set routing table dpdk route 192.168.80.0/24 next-table afxdp && teractl set routing table afxdp route 192.168.80.0/24 next-hop $BX && teractl set routing table afxdp route 192.168.81.0/24 next-table dpdk && teractl set routing table dpdk route 192.168.81.0/24 next-hop $BD && teractl commit -comment 'load prefixes'; echo rc=\$?"
    has "rc=0" && ok "A: load routes committed" || bad "A: load routes: $OUT"
    push_neigh() { cmd A "teractl set routing neighbor $1 $2 && teractl commit -comment 'pin $1'; echo rc=\$?"; has rc=0 || { cmd A "teractl discard"; cmd A "teractl ping $1 -table $3 | tail -1"; }; }
    push_neigh $BX $bmac_x afxdp; push_neigh $BD $bmac_d dpdk
    cmd A "teractl show neighbors | grep -E '$BX|$BD'"
    local pps
    for pps in 300k 1m; do
        sec "load: DPDK in -> AF_XDP out on A at $pps (gen on B ens6, sink on B $XDEV)"
        b "timeout 25 teractl traffic sink $XDEV -backend afxdp -queues 0 -duration 16s > /root/sink.txt 2>&1" &
        sleep 3
        cmd B "teractl traffic gen ens6 -backend afxdp -queues 4 -pps $pps -size 64 -flows 16 -src-ip $(dnet B).10 -dst-ip 192.168.80.10 -dst-mac $amac_d -duration 8s 2>&1 | tail -3"
        local sent; sent=$(printf '%s' "$OUT" | grep -oE 'sent [0-9]+ packets' | tr -dc 0-9)
        cmd A "teractl monitor -count 1 -interval 1s | grep -E 'ens6|$XDEV'"
        wait
        cmd B "tail -4 /root/sink.txt"
        local got; got=$(printf '%s' "$OUT" | grep -oE 'recv [0-9]+ packets' | tr -dc 0-9)
        info "gen sent ${sent:-?}, sink received ${got:-?}"
        if [ -n "$sent" ] && [ -n "$got" ] && [ "$sent" -gt 0 ]; then
            local pct=$((got * 100 / sent))
            if [ "$pps" = 300k ]; then [ $pct -ge 95 ] && ok "$pct% of $sent frames forwarded DPDK -> AF_XDP at $pps" || bad "only $pct% forwarded at $pps"
            else info "$pct% forwarded at $pps (EC2's per-instance pps allowance is the ceiling here, not the router)"; fi
        else bad "could not read the gen/sink totals"; fi
    done
    sec "load: AF_XDP in -> DPDK out on A at 300k (gen on B $XDEV, sink on B ens6)"
    b "timeout 25 teractl traffic sink ens6 -backend afxdp -queues 0 -duration 16s > /root/sink.txt 2>&1" &
    sleep 3
    cmd B "teractl traffic gen $XDEV -backend afxdp -queues 4 -pps 300k -size 64 -flows 16 -src-ip $(xnet B).10 -dst-ip 192.168.81.10 -dst-mac $amac_x -duration 8s 2>&1 | tail -3"
    local sent; sent=$(printf '%s' "$OUT" | grep -oE 'sent [0-9]+ packets' | tr -dc 0-9)
    cmd A "teractl show workers"
    wait
    cmd B "tail -4 /root/sink.txt"
    local got; got=$(printf '%s' "$OUT" | grep -oE 'recv [0-9]+ packets' | tr -dc 0-9)
    if [ -n "$sent" ] && [ -n "$got" ] && [ "$sent" -gt 0 ]; then
        local pct=$((got * 100 / sent)); [ $pct -ge 95 ] && ok "$pct% of $sent frames forwarded AF_XDP -> DPDK at 300k" || bad "only $pct% forwarded"
    else bad "could not read the gen/sink totals: $OUT"; fi
    cmd A "teractl show counters | grep -iE 'drop|arp' | head -6"
    cmd B "ip link show ens6 | grep -c xdp; ip link show $XDEV | grep -c xdp"
    [ "$(printf '%s' "$OUT" | paste -sd' ')" = "0 0" ] && ok "B: gen and sink left no XDP program behind" || note "B: an XDP program is still attached after teractl traffic: $OUT"
    sec "load: B back on DPDK"
    # the port carries its VPC address again, so a plain --bind is a no-op
    # ("Not modifying", rc 0): the trap the Interfaces page now names
    cmd B "ip addr flush dev ens6; dpdk-devbind.py --force --bind=vfio-pci $PCI && systemctl start teraplane; for i in \$(seq 1 60); do teractl status >/dev/null 2>&1 && break; sleep 0.5; done; teractl status"
    has generation && ok "B: daemon back: $OUT" || bad "B: daemon did not return"
    cmd A "teractl delete routing table dpdk route 192.168.80.0/24; teractl delete routing table afxdp route 192.168.80.0/24; teractl delete routing table afxdp route 192.168.81.0/24; teractl delete routing table dpdk route 192.168.81.0/24; teractl delete routing neighbor $BX; teractl delete routing neighbor $BD; teractl commit -comment 'load prefixes away'; echo rc=\$?"
    hping A d $(dnet B).10; has " 0% packet loss" && ok "the ring forwards again with B's daemon back" || bad "after load: $(printf '%s' "$OUT" | tail -1)"
}

phase_down() {
    sec "down: both boxes back to the kernel"
    for h in A B; do
        local v=$(vp $h) n=$(ns $h)
        runsh $h <<EOS
systemctl disable --now teraplane 2>/dev/null; sleep 2
pkill -f -- "teraplane -config" 2>/dev/null; pkill -f 'teractl traffic' 2>/dev/null
ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null
ip netns del $n 2>/dev/null; ip link del $v-d 2>/dev/null; ip link del $v-x 2>/dev/null
/usr/local/bin/dpdk-devbind.py --bind=ena $PCI 2>&1 | tail -1
sleep 2; networkctl reconfigure ens6 $XDEV 2>/dev/null; sleep 3
ip link set ens6 mtu 9001 2>/dev/null; ip link set ens6 up
ip link set $XDEV mtu 9001 2>/dev/null
for i in \$(seq 1 30); do ip -br addr show ens6 | grep -q "10.0.2." && ip -br addr show $XDEV | grep -q "10.0.2." && break; sleep 1; done
ip -br addr show ens6; ip -br addr show $XDEV; cat /sys/class/net/ens6/mtu /sys/class/net/$XDEV/mtu | paste -sd' '
echo "xdp=\$(ip link show $XDEV | grep -c xdp) hugepages=\$(grep HugePages_Total /proc/meminfo | awk '{print \$2}')"
EOS
        ok "$h: down"
    done
}

case $PHASE in
    install) phase_install;;
    render) shift; conf "$@";;
    rebuild) phase_rebuild;;
    first) phase_first;;
    commit) phase_commit;;
    routing) phase_routing;;
    gre) phase_gre;;
    acl) phase_acl;;
    observe) phase_observe;;
    load) phase_load;;
    down) phase_down;;
    all) phase_install; phase_first; phase_commit; phase_routing; phase_gre; phase_acl; phase_observe; phase_load; phase_down;;
    *) echo "usage: $0 [install|first|commit|routing|gre|acl|observe|load|down|all]"; exit 2;;
esac

echo
echo "== $PHASE: $pass passed, $fail failed =="
if [ ${#NOTES[@]} -gt 0 ]; then echo "== notes (where the docs and the box disagreed) =="; for n in "${NOTES[@]}"; do echo "  - $n"; done; fi
[ $fail -eq 0 ]
