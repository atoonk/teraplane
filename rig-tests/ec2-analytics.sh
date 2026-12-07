#!/usr/bin/env bash
# Flow export and the status page on the EC2 pair: box A forwards between a
# netns host and box B on its DPDK port and exports every flow, as IPFIX and
# as NetFlow v9, to collectors on box B over its second data ENI; the exported
# byte counts are checked against what iperf3 sent, the interim records
# against the active timeout, and the status page against the unix socket.
#
#   netns hA                    host A                                host B (kernel forwards)     netns hB
#   192.168.71.10 --va-d--> [ens6 DPDK 10.0.2.132] ====VPC====> [ens7 10.0.2.103] --xb0--> 192.168.74.10 iperf3 -s
#                           [ens7 kernel 10.0.2.62] --export--> [ens6 10.0.2.196] collectors :4739 ipfix, :2055 v9
#                           [web 127.0.0.1:8080]
#
# Only A runs the daemon; B is plain Linux, so the collectors sit on a
# kernel interface with nothing in between to explain away a missing record.
# The export leaves A's host stack on ens7 and the forwarded traffic leaves
# A's dataplane on ens6, so ens6's counters are forwarded traffic alone.
# The forwarded traffic is netns-to-netns as in the ring: the pair's
# security group passes 192.168/16 both ways (a CIDR rule) but, measured,
# not an ENI-addressed reply to a 192.168 host -- iperf3 on B's own address
# gets every SYN and no SYN-ACK ever arrives at A.
#
# The management ENI carries this ssh session; it is NEVER named here, and
# the wrappers refuse any command that names it (`refuse` below).
#
# Phases:
#   build  sync the working tree to A, make build DPDK=1 there
#   up     A: ens6 on vfio, the veth and netns, the daemon; B: routes,
#          iperf3 servers, the two collectors (and nfcapd when installed)
#   test   the assertions
#   down   everything back to the kernel
#
# Usage: SSHPASS=... [A=root@a B=root@b] [SHOT=/path/to/shot.js] bash rig-tests/ec2-analytics.sh [build|up|test|down|all]
# SHOT names a playwright screenshot script (URL env, args: out.png wait-ms);
# with it and a local node, the page is captured under load through an ssh
# tunnel into docs/RESULTS-EC2-ANALYTICS.png.
set -u
A=${A:-root@3.89.200.243}
B=${B:-root@54.88.158.140}
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC=/root/src/teraplane          # the source tree on A (vendored; go 1.26 at /usr/bin/go)
BIN=/root/tp/teraplane-analytics
RC=/root/tp/teractl-analytics
SOCK=/root/tp/ana.sock
CONF=/root/tp/ana.conf
LOG=/root/tp/ana.log
COLLDIR=/root/tp/ana-coll
PCI=0000:00:06.0     # ens6, the DPDK port on A
XDEV=ens7            # A's export path (kernel); on B the iperf3 ENI (the ring pairing)
MTU=9001
HB=192.168.74.10     # iperf3's address, in netns hB behind B's kernel
SECS=${SECS:-10}
LONG=${LONG:-35}     # the iperf that must draw interim records (active-timeout 10)
PHASE=${1:-all}
SHOT=${SHOT:-}
: "${SSHPASS:?export SSHPASS=<password>}"
SSH="sshpass -e ssh -q -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8"
SCP="sshpass -e scp -q -o StrictHostKeyChecking=accept-new"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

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
OUT=""; RCODE=0
cmd() { local h=$1; shift; OUT=$(run "$h" "$*" 2>&1); RCODE=$?; return $RCODE; }
has() { printf '%s' "$OUT" | grep -q -- "$1"; }
rc() { a "$RC -socket $SOCK $*"; }   # teractl on A
rcj() { a "$RC -socket $SOCK -json $*"; }

sec "preflight: the data ENIs"
AD=$(a "ip -br addr show ens6 2>/dev/null | awk '{print \$3}' | cut -d/ -f1; [ -S $SOCK ] && $RC -socket $SOCK show interfaces 2>/dev/null | awk '\$1==\"ens6\" {print \$7}' | cut -d/ -f1" | head -1)
AX=$(a "ip -br addr show $XDEV | awk '{print \$3}' | cut -d/ -f1" | head -1)
BD=$(b "ip -br addr show $XDEV | awk '{print \$3}' | cut -d/ -f1" | head -1)   # iperf3, the far end of A's ens6
BX=$(b "ip -br addr show ens6 | awk '{print \$3}' | cut -d/ -f1" | head -1)    # the collectors, the far end of A's ens7
is_ip4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
if is_ip4 "$AD" && is_ip4 "$AX" && is_ip4 "$BD" && is_ip4 "$BX"; then
    ok "A: ens6 $AD (dpdk)  $XDEV $AX (export path)   B: $XDEV $BD (towards hB)  ens6 $BX (collectors)"
else
    bad "could not read the ENI addresses (A ens6='$AD' $XDEV='$AX', B $XDEV='$BD' ens6='$BX'); run '$0 down' first"
    [ "$PHASE" = down ] || exit 1
fi

# ---------------------------------------------------------------------------
phase_build() {
    sec "build: working tree -> A, make build DPDK=1"
    git -C "$HERE" ls-files -z | tar -C "$HERE" --null -T - -cf - | $SSH "$A" "tar -C $SRC -xf -" && ok "A: working tree synced ($(git -C "$HERE" rev-parse --short HEAD))" || { bad "A: sync failed"; exit 1; }
    # The binaries are removed first and make's own status asserted: a
    # `make | tail` chain hides a failed build behind the previous binaries.
    cmd A "cd $SRC && rm -f bin/teraplane bin/teractl && (set -o pipefail; PKG_CONFIG_PATH=/usr/local/lib64/pkgconfig GOFLAGS=-mod=vendor make build DPDK=1 2>&1 | tail -3); echo build-rc=\$?; df -h / | tail -1"
    printf '%s\n' "$OUT" | sed 's/^/        /'
    has "build-rc=0" && a "install -m 0755 $SRC/bin/teraplane $BIN && install -m 0755 $SRC/bin/teractl $RC && $BIN -drivers | paste -sd' '" | grep -q dpdk \
        && ok "A: $BIN is dpdk-capable, $RC installed" || { bad "A: build or install failed"; exit 1; }
}

write_conf() {
    cat >"$TMP/ana.conf" <<EOF
system {
    hostname ana;
    flows {
        enable;
        export {
            collector $BX { port 4739; }                       # IPFIX
            collector $BX { port 2055; format netflow-v9; }
            active-timeout 10;
        }
    }
    web { listen 127.0.0.1; port 8080; }
}
interfaces {
    ens6 {                              # DPDK, towards B
        driver dpdk;
        dpdk { device $PCI; }
        queues 4;
        mtu $MTU;
        address $AD/24;
    }
    va-d {                              # veth to netns hA
        driver afpacket;
        mtu $MTU;
        address 192.168.71.1/24;
    }
}
routing {
    table main {
        route 192.168.74.0/24 { next-hop $BD; }   # hB, behind B's kernel
    }
}
EOF
    refuse "$(cat "$TMP/ana.conf")"
    $SCP "$TMP/ana.conf" "$A:$CONF"
}

# start_daemon <conf>: (re)start the daemon on A on that file; the ENA
# poll-mode driver cannot be reopened in one process, so a port-restarting
# change is always a new process here.
start_daemon() {
    r=$(ash <<EOS
pkill -f -- "-config /root/tp/ana" 2>/dev/null; sleep 2
rm -f $SOCK
setsid timeout -k 5 14400 $BIN -config $1 -socket $SOCK -state-dir '' -log-level info > $LOG 2>&1 < /dev/null &
for i in \$(seq 1 60); do [ -S $SOCK ] && break; sleep 0.5; done
[ -S $SOCK ] && echo DAEMON-UP || { echo DAEMON-FAILED; tail -8 $LOG | cut -c1-400; }
EOS
)
    printf '%s' "$r" | grep -q DAEMON-UP && ok "A: daemon up on $BIN with $(basename $1)" || { printf '%s\n' "$r" | sed 's/^/        /'; bad "A: daemon did not come up"; exit 1; }
}

phase_up() {
    sec "bring-up: B collects, then A forwards"
    write_conf
    # B first: a collector that starts after the exporter has no templates
    # until the next template interval (30 s) and drops what it cannot
    # decode until then -- standard IPFIX, and exactly what happened when
    # this harness started the daemon first.
    $SCP "$HERE/synthetic-e2e-tests/405-flow-export/collector.py" "$B:/root/tp/collector.py"
    r=$(bsh <<EOS
pkill -f /root/tp/collector.py 2>/dev/null; pkill -x nfcapd 2>/dev/null; pkill -x iperf3 2>/dev/null; sleep 0.5
rm -rf $COLLDIR; mkdir -p $COLLDIR/nf
ip netns del hB 2>/dev/null; ip link del xb0 2>/dev/null
ip netns add hB
ip netns exec hB ip link set lo up
# Not vb-*/ve-*/vz-*: systemd-networkd's 80-container-*.network claims those
# names and strips the address off them.
ip link add xb0 type veth peer name hB0
ip link set hB0 netns hB
ip link set xb0 mtu $MTU up; ip addr add 192.168.74.1/24 dev xb0
ip netns exec hB ip link set hB0 mtu $MTU up
ip netns exec hB ip addr add 192.168.74.10/24 dev hB0
ip netns exec hB ip route add default via 192.168.74.1
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.$XDEV.rp_filter=0 net.ipv4.conf.xb0.rp_filter=0
ip route replace 192.168.71.0/24 via $AD dev $XDEV
ip netns exec hB iperf3 -s -D -p 5201
ip netns exec hB iperf3 -s -D -p 5202
setsid python3 /root/tp/collector.py $BX 4739 $COLLDIR/ipfix.jsonl > $COLLDIR/ipfix.log 2>&1 < /dev/null &
setsid python3 /root/tp/collector.py $BX 2055 $COLLDIR/v9.jsonl > $COLLDIR/v9.log 2>&1 < /dev/null &
sleep 0.5
ss -ulnp | grep -cE ':(4739|2055) '
if command -v nfcapd >/dev/null; then
    # nfdump alongside: an independent reading of the same IPFIX stream.
    nfcapd -D -p 4740 -b $BX -w $COLLDIR/nf -t 30 -l $COLLDIR/nf >/dev/null 2>&1 && echo NFCAPD-UP
fi
ip route get 192.168.71.10 | head -1
ip netns exec hB ping -c 1 -W 1 192.168.74.1 >/dev/null && echo HB-UP
EOS
)
    printf '%s\n' "$r" | sed 's/^/        /'
    printf '%s' "$r" | grep -q "^2$" && ok "B: collectors on $BX (4739 ipfix, 2055 v9)" || bad "B: collectors did not start"
    printf '%s' "$r" | grep -q HB-UP && ok "B: netns hB ($HB) behind $BD, iperf3 servers up" || bad "B: netns hB did not come up"
    printf '%s' "$r" | grep -q NFCAPD-UP && { NFCAPD=1; info "B: nfcapd also listening on :4740"; } || NFCAPD=""
    r=$(ash <<EOS
pkill -f -- "-config /root/tp/ana" 2>/dev/null; sleep 1
ip netns del hA 2>/dev/null; ip link del va-d 2>/dev/null
if [ "\$(cat /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages 2>/dev/null || echo 0)" -lt 1 ]; then
    echo 512 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
fi
grep -q hugetlbfs /proc/mounts || mount -t hugetlbfs nodev /dev/hugepages
modprobe vfio-pci 2>/dev/null; echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
/usr/local/bin/dpdk-devbind.py --force --bind=vfio-pci $PCI 2>&1 | tail -1
ip netns add hA
ip netns exec hA ip link set lo up
ip link add va-d numrxqueues 4 numtxqueues 4 type veth peer name hA-d numrxqueues 4 numtxqueues 4
ip link set hA-d netns hA
ip link set va-d mtu $MTU up
ip netns exec hA ip link set hA-d mtu $MTU up
ip netns exec hA ip addr add 192.168.71.10/24 dev hA-d
ip netns exec hA ip route add default via 192.168.71.1
echo A-NET
EOS
)
    printf '%s\n' "$r" | sed 's/^/        /'
    printf '%s' "$r" | grep -q A-NET && ok "A: ens6 on vfio, netns hA behind va-d" || { bad "A: bring-up failed"; exit 1; }
    start_daemon $CONF
    if [ -n "${NFCAPD:-}" ]; then
        rc "set system flows export collector $BX port 4740" >/dev/null && rc "commit" | grep -q -i "committed\|generation" \
            && ok "A: a third collector for nfcapd added live" || bad "A: could not add the nfcapd collector"
    fi
    for i in $(seq 1 20); do
        cmd A "ip netns exec hA ping -c 1 -W 1 $HB" && break; sleep 1
    done
    has "1 received" && ok "hA reaches hB ($HB) through A's dataplane and B's kernel" || { bad "hA cannot reach $HB: $(printf '%s' "$OUT" | tail -1)"; }
}

# recs <file> <python-expr over r> / octets <file> <expr>: count matching
# records on B, or sum their octets. The expression travels base64-encoded:
# it has both kinds of quote and crosses two shells.
q() { b "python3 /root/tp/q.py $COLLDIR/$1 $2 $(printf '%s' "$3" | base64 -w0)" 2>/dev/null | tail -1; }
recs() { q "$1" count "$2"; }
octets() { q "$1" octets "$2"; }
install_q() {
    cat >"$TMP/q.py" <<'EOF2'
import base64, json, sys
path, mode, expr = sys.argv[1], sys.argv[2], base64.b64decode(sys.argv[3]).decode()
n = 0
for l in open(path):
    try:
        r = json.loads(l)
    except Exception:
        continue
    if eval(expr):
        n += r.get("octets", 0) if mode == "octets" else 1
print(n)
EOF2
    $SCP "$TMP/q.py" "$B:/root/tp/q.py"
}
within() { awk -v a="$1" -v b="$2" -v p="$3" 'BEGIN{d=a-b; if(d<0)d=-d; exit !(b>0 && d*100/b <= p)}'; }

phase_test() {
    install_q
    sec "records: one TCP flow, both formats, bytes against iperf3"
    cmd A "ip netns exec hA iperf3 -c $HB -p 5201 -t $SECS -J | python3 -c 'import json,sys
d=json.load(sys.stdin); e=d[\"end\"]
print(\"%d %.2f %d\" % (e[\"sum_sent\"][\"bytes\"], e[\"sum_received\"][\"bits_per_second\"]/1e9, e[\"sum_sent\"].get(\"retransmits\",-1)))'"
    set -- $OUT
    SENT=${1:-0}; GBPS_ON=${2:-0}
    [ "${SENT:-0}" -gt 0 ] && ok "iperf3 TCP hA -> hB $HB: $SENT bytes sent, $GBPS_ON Gbit/s, retransmits ${3:-?}" || { bad "iperf3 produced no result: $OUT"; return; }
    # A record for the flow arrives when it has been up for the active
    # timeout or when it is reclaimed, whichever is first; a final with
    # nothing left to say (an interim carried it all) is not sent. The sum
    # over every record of the flow is the assertion.
    FWD="r.get('proto')==6 and r.get('srcIP4')=='192.168.71.10' and r.get('dstIP4')=='$HB' and r.get('dstPort')==5201"
    REV="r.get('proto')==6 and r.get('dstIP4')=='192.168.71.10' and r.get('srcPort')==5201"
    local got=0 i
    for i in $(seq 1 40); do
        got=$(octets ipfix.jsonl "$FWD"); within "$got" "$SENT" 1 && break; sleep 2
    done
    within "$got" "$SENT" 1 && ok "IPFIX: forward octets $got vs iperf3 $SENT (within 1%; TCP/IP headers are the difference)" \
        || bad "IPFIX: forward octets $got vs iperf3 $SENT"
    got9=$(octets v9.jsonl "$FWD")
    [ "$got9" = "$got" ] && ok "NetFlow v9: the same $got9 forward octets" || bad "NetFlow v9 forward octets $got9 != IPFIX $got"
    r=$(recs ipfix.jsonl "$REV"); [ "${r:-0}" -ge 1 ] && ok "the reverse direction (B's ACKs) has its own records ($r)" || bad "no reverse-direction records"
    r=$(recs ipfix.jsonl "$FWD and r.get('outIf',-1)>=0 and r.get('inIf',-1)>=0"); [ "${r:-0}" -ge 1 ] && ok "records carry ingress and egress interface indexes" || bad "no interface indexes on the records"
    r=$(recs ipfix.jsonl "r.get('template')==326 and r.get('ifName')=='ens6'"); [ "${r:-0}" -ge 1 ] && ok "the options template names ens6 for its index" || bad "no interface-name options record for ens6"
    r=$(recs ipfix.jsonl "$FWD and r.get('nextHop4')=='$BD'"); [ "${r:-0}" -ge 1 ] && ok "next hop on the forward records is $BD (the static route)" || bad "next hop missing on the forward records"
    if [ -n "${NFCAPD:-}" ]; then
        cmd B "sleep 32; nfdump -R $COLLDIR/nf -o csv 'dst port 5201 and src ip 192.168.71.10' 2>/dev/null | tail -n +2 | awk -F, 'NF>10 {b+=\$13} END{print b+0}'"
        within "$OUT" "$SENT" 5 && ok "nfdump reads the same flow: $OUT bytes" || info "nfdump read $OUT bytes (its files rotate every 30 s; informational)"
    fi

    sec "interim records: a $LONG s flow with active-timeout 10"
    a "ip netns exec hA nohup iperf3 -c $HB -p 5202 -t $LONG -J > /root/tp/ana-long.json 2>/dev/null < /dev/null &"
    sleep 5
    # Meanwhile, the page under load.
    sec "the status page, under load"
    cmd A "curl -s -o /dev/null -w '%{http_code} %{content_type}' http://127.0.0.1:8080/"
    has "200 text/html" && ok "GET / is the page (200 text/html)" || bad "GET /: $OUT"
    cmd A "curl -s http://127.0.0.1:8080/api/v1/state/interfaces | python3 -c 'import json,sys; d=json.load(sys.stdin)[\"result\"]; print(\" \".join(sorted(i[\"name\"] for i in d)))'"
    has "ens6 va-d" && ok "/api/v1/state/interfaces lists ens6 and va-d" || bad "/api/v1/state/interfaces: $OUT"
    cmd A "curl -s 'http://127.0.0.1:8080/api/v1/rates?window=10m&interface=ens6' | python3 -c 'import json,sys
r=json.load(sys.stdin)[\"result\"]; s=r[\"interfaces\"][\"ens6\"]
last=[x for x in s if x.get(\"txBps\",0)>0][-1]
print(\"txMbps=%.0f txPps=%d\" % (last[\"txBps\"]/1e6, last[\"txPps\"]))'"
    has "txMbps=" && ! has "txMbps=0 " && ok "/api/v1/rates shows ens6 transmitting: $OUT" || bad "/api/v1/rates: $OUT"
    cmd A "curl -s http://127.0.0.1:8080/api/v1/state/flows | python3 -c 'import json,sys
f=json.load(sys.stdin)[\"result\"]
print(\"active=%d\" % f[\"active\"]); [print(\"%s %s msgs=%d fails=%d failing=%s\" % (c[\"address\"],c[\"format\"],c[\"messages\"],c.get(\"sendFails\",0),c.get(\"failing\",False))) for c in f[\"export\"][\"collectors\"]]'"
    printf '%s\n' "$OUT" | sed 's/^/        /'
    has "$BX:4739 ipfix" && has "$BX:2055 netflow-v9" && ! has "failing=True" && ok "/api/v1/state/flows: both collectors sending, none failing" || bad "/api/v1/state/flows"
    cmd A "curl -s http://127.0.0.1:8080/metrics | grep -c '^teraplane_flow_export_collector_messages_total'"
    [ "${OUT:-0}" -ge 2 ] && ok "/metrics carries a messages series per collector" || bad "/metrics: $OUT collector series"
    cmd A "curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8080/api/v1/config/commit"
    { has "405" || has "404"; } && ok "POST /api/v1/config/commit is not routed ($OUT)" || bad "a write path answered $OUT on the web listener"
    cmd A "curl -s http://127.0.0.1:8080/api/v1/config | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"result\"][\"text\"])' | grep -c 'active-timeout 10'"
    [ "${OUT:-0}" = 1 ] && ok "/api/v1/config is the running configuration" || bad "/api/v1/config: $OUT"
    if [ -n "$SHOT" ] && command -v node >/dev/null; then
        $SSH -N -L 18080:127.0.0.1:8080 "$A" & TUN=$!
        sleep 2
        if (cd "$(dirname "$SHOT")" && URL=http://127.0.0.1:18080/ node "$SHOT" "$HERE/docs/RESULTS-EC2-ANALYTICS.png" 6000 >"$TMP/shot.json" 2>&1); then
            ok "screenshot through the tunnel: docs/RESULTS-EC2-ANALYTICS.png ($(python3 -c "import json;d=json.load(open('$TMP/shot.json'));print(' '.join(d.get('chips',[])[2:4]))" 2>/dev/null))"
        else
            info "screenshot failed: $(tail -2 "$TMP/shot.json")"
        fi
        kill $TUN 2>/dev/null
    else
        info "no SHOT/node: the page is checked by its JSON only"
    fi
    # Back to the long flow: its records.
    local waited=0
    while [ $waited -lt $((LONG+10)) ] && a "pgrep -x iperf3 >/dev/null"; do sleep 2; waited=$((waited+2)); done
    LSENT=$(a "python3 -c 'import json; print(json.load(open(\"/root/tp/ana-long.json\"))[\"end\"][\"sum_sent\"][\"bytes\"])'" 2>/dev/null)
    FWD2="r.get('proto')==6 and r.get('srcIP4')=='192.168.71.10' and r.get('dstPort')==5202"
    for i in $(seq 1 40); do
        got=$(octets ipfix.jsonl "$FWD2"); within "$got" "${LSENT:-0}" 1 && break; sleep 2
    done
    within "$got" "${LSENT:-0}" 1 && ok "the $LONG s flow: octets $got vs iperf3 $LSENT (within 1%, summed over its interim records)" || bad "the $LONG s flow: octets $got vs iperf3 $LSENT"
    r=$(recs ipfix.jsonl "$FWD2 and r.get('endReason')==2"); [ "${r:-0}" -ge 2 ] && ok "$r interim records (endReason 2) for it and its iperf3 control connection: a $LONG s flow at active-timeout 10" || bad "only ${r:-0} interim records for a $LONG s flow"
    r=$(recs ipfix.jsonl "$FWD2 and r.get('octets',0)==0"); [ "${r:-0}" = 0 ] && ok "no empty record: a final with nothing after the last interim is not sent" || bad "$r zero-octet records for the long flow"
    r=$(recs v9.jsonl "$FWD2 and r.get('endReason')==2"); [ "${r:-0}" -ge 2 ] && ok "NetFlow v9 carries the interim records too ($r)" || bad "v9 interim records: ${r:-0}"
    cmd A "$RC -socket $SOCK show flows | grep -i 'export\|collector\|interim'"
    printf '%s\n' "$OUT" | sed 's/^/        /'
    IN=$(rcj "show flows" | python3 -c 'import json,sys; print(json.load(sys.stdin)["export"]["interim"])' 2>/dev/null)
    [ "${IN:-0}" -ge 4 ] && ok "show flows counts $IN interim records" || bad "show flows interim count: ${IN:-?}"

    sec "forwarding rate with export on, then off (recorded, not an A/B: the pair's single-flow ceiling is the limit)"
    info "export on: $GBPS_ON Gbit/s (the first flow above)"
    # Removing the export block detaches the per-flow export sidecar, which
    # is a port restart -- and ENA cannot be reopened in one process, so the
    # commit is refused with that reason. A new process on the trimmed file
    # is the way, as the refusal says.
    cmd A "$RC -socket $SOCK config load $CONF && $RC -socket $SOCK delete system flows export && $RC -socket $SOCK commit"
    has "restarts the ports" && has "cannot be reopened" && ok "delete system flows export is refused live on ENA, naming the restart" || bad "commit without the export block: $OUT"
    a "sed '/export {/,/^        }/d' $CONF > $CONF.noexport"
    start_daemon $CONF.noexport
    for i in $(seq 1 20); do cmd A "ip netns exec hA ping -c 1 -W 1 $HB" && break; sleep 1; done
    cmd A "ip netns exec hA iperf3 -c $HB -p 5201 -t $SECS -J | python3 -c 'import json,sys; print(\"%.2f\" % (json.load(sys.stdin)[\"end\"][\"sum_received\"][\"bits_per_second\"]/1e9))'"
    GBPS_OFF=$OUT
    info "export off: $GBPS_OFF Gbit/s"
    M0=$(rcj "show flows" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["export"].get("collectors") or []))')
    [ "$M0" = 0 ] && ok "no collectors; flow tracking still on ($(rcj 'show flows' | python3 -c 'import json,sys; print(json.load(sys.stdin)["active"])') active)" || bad "collectors without an export block: $M0"
    echo "  summary: TCP hA->hB export on $GBPS_ON Gbit/s, off $GBPS_OFF Gbit/s (single flow, EC2 pair)"
}

phase_down() {
    sec "teardown"
    r=$(ash <<EOS
pkill -f -- "-config /root/tp/ana" 2>/dev/null; sleep 2; rm -f $SOCK
ip netns pids hA 2>/dev/null | xargs -r kill 2>/dev/null
ip netns del hA 2>/dev/null; ip link del va-d 2>/dev/null
/usr/local/bin/dpdk-devbind.py --bind=ena $PCI 2>&1 | tail -1
sleep 2; networkctl reconfigure ens6 2>/dev/null; sleep 3
ip link set ens6 mtu 9001 2>/dev/null; ip link set ens6 up
for i in \$(seq 1 20); do ip -br addr show ens6 | grep -q "10.0.2." && break; sleep 1; done
ip -br addr show ens6
EOS
)
    printf '%s\n' "$r" | sed 's/^/        /'
    printf '%s' "$r" | grep -q "ens6 .*UP.*10.0.2." && ok "A: ens6 back on ena with its address" || bad "A: ens6 did not come back"
    r=$(bsh <<EOS
pkill -f /root/tp/collector.py 2>/dev/null; pkill -x nfcapd 2>/dev/null; pkill -x iperf3 2>/dev/null
ip route del 192.168.71.0/24 2>/dev/null
ip netns del hB 2>/dev/null; ip link del xb0 2>/dev/null
echo B-CLEAN
EOS
)
    printf '%s' "$r" | grep -q B-CLEAN && ok "B: collectors, iperf3 and the route removed" || bad "B: cleanup"
}

case $PHASE in
    build) phase_build;;
    up) phase_up;;
    test) phase_test;;
    down) phase_down;;
    all) phase_build; phase_up; phase_test; phase_down;;
    *) echo "usage: $0 [build|up|test|down|all]"; exit 2;;
esac
echo -e "\n\033[1;36m== result ==\033[0m  \033[1;32m$pass\033[0m passed, \033[1;31m$fail\033[0m failed"
[ $fail = 0 ]
