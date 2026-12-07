#!/usr/bin/env bash
# Exclusive vfio: a NIC taken from the kernel outright, driven by Teraplane.
#
# Everything the bifurcated rig run could not reach. In the guest built by
# dpdk-vfio-guest-host.sh the two data NICs are bound to vfio-pci, so they
# have NO kernel netdev: nothing in /sys/class/net, no ifindex, no MAC to
# read, no sysfs queue count, and no raw socket for the daemon's own traffic
# to leave through. Each of those is a separate path in this code and each is
# asserted here.
#
#   guest dpdklab: dp0 (vfio) -- lab-a 192.0.2.0/24, 2001:db8:a::/64
#                  dp1 (vfio) -- lab-b 198.51.100.0/24, 2001:db8:b::/64
#
# The guest is reached through the host's forwarded port; the neighbours are
# host netns. eno1 and eno2 are never named.
#
# Usage: DUT=user@host [SSH="..."] bash rig-tests/dpdk-vfio-guest.sh
set -u
DUT=${DUT:?set DUT=user@host}
SSH=${SSH:-ssh}
LAB=${LAB:-/var/lib/teraplane-lab}
SSHPORT=${SSHPORT:-2222}
GBIN=${GBIN:-/home/lab/bin/teraplane}
GRC=${GRC:-/home/lab/bin/teractl}
SOCK=/tmp/g.sock

pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }
dut() { $SSH "$DUT" "$@"; }
GSSH="ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i $LAB/id_lab -p $SSHPORT lab@127.0.0.1"
# Two ssh hops, and the guest command comes in on STDIN as a script rather
# than inside two layers of quotes. Nesting it in quotes is what silently
# ran host-side expansions in guest-side files during the build of this lab;
# `bash -s` has no such trap.
vm()  { dut "$GSSH 'bash -s'"; }
rc()  { echo "sudo $GRC -socket $SOCK $*" | vm; }
nsa() { dut "sudo ip netns exec lab-a $*"; }
nsb() { dut "sudo ip netns exec lab-b $*"; }
push() { # push <local-file> <guest-path>
    # Landed beside the target and installed with sudo: the daemon REWRITES
    # its config file canonically and leaves it root-owned, so a second scp
    # straight onto the path fails with "Permission denied" -- and the run
    # carries on with the PREVIOUS config, which looks like a dataplane bug.
    dut "cat > $LAB/.push" < "$1"
    dut "scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $LAB/id_lab -P $SSHPORT $LAB/.push lab@127.0.0.1:/tmp/.push" || return 1
    echo "sudo install -m 644 /tmp/.push $2" | vm
}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

sec "0. the guest, and what it did with its NICs"
echo 'echo alive' | vm | grep -q alive && ok "guest reachable" || { bad "guest unreachable"; exit 1; }
CMDLINE=$(echo 'cat /proc/cmdline' | vm)
echo "$CMDLINE" | grep -q "intel_iommu=on" && ok "the guest booted with an IOMMU" || bad "no intel_iommu=on: $CMDLINE"
HP=$(echo 'grep HugePages_Total /proc/meminfo' | vm | awk '{print $2}')
[ "${HP:-0}" -ge 512 ] && ok "hugepages: $HP x 2MB" || bad "hugepages: '$HP'"
BDFS=$(echo "dpdk-devbind.py -s | awk '/drv=vfio-pci/ {print \$1}'" | vm | tr -d '\r' | tr '\n' ' ')
NB=$(echo $BDFS | wc -w)
[ "$NB" -eq 2 ] && ok "two devices are bound to vfio-pci: $BDFS" || { bad "expected 2 vfio-pci devices, got $NB ($BDFS)"; exit 1; }
BDF0=$(echo $BDFS | cut -d' ' -f1); BDF1=$(echo $BDFS | cut -d' ' -f2)
# The claim the whole file rests on: these devices are not netdevs.
echo 'ls /sys/class/net' | vm | grep -qE "^(dp0|dp1)$" \
    && bad "a data port still has a kernel netdev" || ok "neither data device has a kernel netdev"

# start_guest <config-file>: (re)start the daemon on the guest with that config.
start_guest() {
    push "$1" /tmp/g.conf
    cat <<EOS | vm >/dev/null 2>&1
sudo pkill -9 -f 'teraplane -config /tmp/g[.]conf' 2>/dev/null
for i in \$(seq 1 40); do pgrep -f 'teraplane -config /tmp/g[.]conf' >/dev/null || break; sleep 0.5; done
sudo rm -f $SOCK
sudo TERAPLANE_HOST_STACK_STATS=1 setsid $GBIN -config /tmp/g.conf -socket $SOCK -state-dir '' -log-level info > /tmp/g.log 2>&1 < /dev/null &
sleep 1
true
EOS
    cat <<EOS | vm
for i in \$(seq 1 60); do [ -S $SOCK ] && break; sleep 0.5; done
# BOTH: a stale socket with no daemon behind it reads as healthy.
if [ ! -S $SOCK ] || ! pgrep -f 'teraplane -config /tmp/g[.]conf' >/dev/null; then
    echo "DAEMON-FAILED: \$(tail -3 /tmp/g.log | tr '\\n' ' ')"; exit 1
fi
sleep 2; echo DAEMON-UP
EOS
}

conf() { # conf <file> <dp0-extra> <extra-blocks>
    cat > "$1" <<CONF
system { hostname dpdklab; }
interfaces {
    dp0 { driver dpdk; queues 2; ${2:-} address 192.0.2.1/24; address 2001:db8:a::1/64; dpdk { device $BDF0; } }
    dp1 { driver dpdk; queues 2; address 198.51.100.1/24; address 2001:db8:b::1/64; dpdk { device $BDF1; } }
}
routing {
    table main { }
}
${3:-}
CONF
}

sec "1. the daemon opens two devices the kernel does not have"
conf "$TMP/base.conf"
R=$(start_guest "$TMP/base.conf")
echo "$R" | grep -q DAEMON-UP && ok "teraplane came up on two vfio devices" || { bad "$R"; echo 'tail -20 /tmp/g.log' | vm | sed 's/^/    /'; exit 1; }

OPEN=$(echo 'grep "dpdk via packetio" /tmp/g.log | head -1' | vm)
echo "  $(echo "$OPEN" | cut -c1-200)"
echo "$OPEN" | grep -q "driver=net_virtio" && ok "the PMD is net_virtio" || bad "PMD: $OPEN"
echo "$OPEN" | grep -q "coexists=false" && ok "coexists=false: the kernel has no share of this device" || bad "coexists is not false"
echo "$OPEN" | grep -q "iova=virtual" && ok "the EAL runs in IOVA=VA mode (a real IOMMU, not noiommu)" || bad "IOVA mode is not virtual"
echo "$OPEN" | grep -q "rx_queues=2 tx_queues=2" && ok "both queues opened on a device with no sysfs queue count" || bad "queue count: $OPEN"
echo "$OPEN" | grep -qE "mac=52:54:00" && ok "the MAC came from the PMD" || bad "no PMD MAC in the open line"

J=$(rc "-json show interfaces")
IDENT=$(echo "$J" | python3 -c '
import json,sys
for i in json.load(sys.stdin):
    if i["name"] == "dp0":
        # dpdkCoexists is omitempty, so FALSE is reported by being absent:
        # printing i.get("dpdkCoexists") gives None, which is the answer we
        # want here and must not be read as "not reported".
        print(i.get("dpdkDevice",""), i.get("dpdkDriver",""), bool(i.get("dpdkCoexists", False)), i.get("mac",""))
' 2>/dev/null)
echo "  dp0: $IDENT"
case "$IDENT" in
    "$BDF0 net_virtio False 52:54:00:"*) ok "show interfaces -json reports the device, the PMD, coexists=false and the PMD's MAC" ;;
    *) bad "show interfaces -json identity: '$IDENT'" ;;
esac

sec "2. forwarding between two ports with no netdev"
nsa "ping -c3 -W2 192.0.2.1"      >/dev/null 2>&1 && ok "v4 local delivery (ARP on a vfio port)" || bad "v4 local delivery"
nsa "ping6 -c3 -W2 2001:db8:a::1" >/dev/null 2>&1 && ok "v6 local delivery (ND on a vfio port)"  || bad "v6 local delivery"
nsa "ping -c5 -W2 198.51.100.2"   >/dev/null 2>&1 && ok "v4 routed forwarding, lab-a -> lab-b"   || bad "v4 routed forwarding"
nsa "ping6 -c5 -W2 2001:db8:b::2" >/dev/null 2>&1 && ok "v6 routed forwarding, lab-a -> lab-b"   || bad "v6 routed forwarding"
nsb "ping -c3 -W2 192.0.2.2"      >/dev/null 2>&1 && ok "and back the other way"                 || bad "reverse forwarding"
R0=$(rc "-json show counters" | python3 -c "import json,sys;print(json.load(sys.stdin).get('rxPackets',0))" 2>/dev/null)
nsa "ping -c30 -i0.02 -q 198.51.100.2" >/dev/null 2>&1
R1=$(rc "-json show counters" | python3 -c "import json,sys;print(json.load(sys.stdin).get('rxPackets',0))" 2>/dev/null)
[ "${R1:-0}" -gt "${R0:-0}" ] && ok "the datapath counted the burst (RX $R0 -> $R1)" || bad "RX did not advance ($R0 -> $R1)"
DR=$(echo "$J" | python3 -c 'import json,sys;print([i.get("rxNicDrops",0) for i in json.load(sys.stdin) if i["name"]=="dp0"][0])' 2>/dev/null)
[ "${DR:-x}" = "0" ] && ok "the PMD's own drop counters are read and are zero" || bad "rxNicDrops=$DR"

sec "3. an ACL on a vfio port, and a live commit"
conf "$TMP/acl.conf" "ingress-acl guard;" \
'acl { filter guard { term no-b { destination 198.51.100.0/24; action deny; } default-action permit; } }'
R=$(start_guest "$TMP/acl.conf")
echo "$R" | grep -q DAEMON-UP && ok "restarted with an ingress ACL" || bad "$R"
nsa "ping -c3 -W2 198.51.100.2" >/dev/null 2>&1 && bad "the ACL did not deny" || ok "the ACL denies the forwarded prefix"
# The filter name is part of the path: `delete interfaces dp0 ingress-acl`
# on its own is a usage error, and teractl returns 1 while the commit that
# follows says "No changes" -- which reads exactly like a dataplane that
# would not let go of the ACL.
rc "delete interfaces dp0 ingress-acl guard" >/dev/null 2>&1
rc "commit -comment lift-acl" >/dev/null 2>&1
nsa "ping -c3 -W2 198.51.100.2" >/dev/null 2>&1 && ok "forwarding recovers when the ACL is lifted live" || bad "no recovery after the ACL was lifted"

sec "4. the host stack, which has no socket to send through"
# The daemon's own traffic cannot leave through a raw socket on a port with
# no netdev: it goes back through the graph (injectPorts). Native BGP is the
# honest test -- a real session, in both directions, over that path. (The
# router-originated `ping` below travels a different road: it is generated in
# the dataplane and never touches the host stack, so it proves reachability
# but says nothing about injection.)
cat > "$TMP/bgpd.conf" <<'BGPD'
router bgp 65002
 bgp router-id 192.0.2.2
 no bgp ebgp-requires-policy
 neighbor 192.0.2.1 remote-as 65001
BGPD
dut "cat > /tmp/lab-bgpd.conf" < "$TMP/bgpd.conf"
# frr's bgpd, standalone (-Z: no zebra) inside the neighbour namespace. It has
# to run as the frr user -- as root it refuses at startup because root is not
# in the frrvty group. Nothing is enabled at the system level: frr stays
# masked on this box on purpose.
# The pkill is its own call. `pkill -f` matches whole command lines, and a
# start command in the same shell carries the very text being matched -- run
# together, the kill takes out the shell that was about to start the peer.
dut "sudo pkill -f 'bgpd -f /tmp/lab-bgp[d]' 2>/dev/null; sleep 1; true" >/dev/null 2>&1
dut "sudo ip netns exec lab-a /usr/lib/frr/bgpd -f /tmp/lab-bgpd.conf -Z -d -u frr -g frr \
        --pid_file /tmp/lab-bgpd.pid --socket /tmp/lab-bgpd.vty; sleep 2; true" >/dev/null 2>&1
dut "pgrep -f 'bgpd -f /tmp/lab-bgp[d]' >/dev/null" && ok "a BGP peer is listening in lab-a" || bad "no peer: frr bgpd did not start"

cat > "$TMP/bgp.conf" <<CONF
system { hostname dpdklab; }
interfaces {
    dp0 { driver dpdk; queues 2; address 192.0.2.1/24; dpdk { device $BDF0; } }
    dp1 { driver dpdk; queues 2; address 198.51.100.1/24; dpdk { device $BDF1; } }
}
routing {
    table main { route 203.0.113.0/24 { next-hop 198.51.100.2; } }
    bgp {
        local-as 65001; router-id 192.0.2.1; redistribute static;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 192.0.2.2 { peer-as 65002; import any; export any; }
    }
}
CONF
R=$(start_guest "$TMP/bgp.conf")
echo "$R" | grep -q DAEMON-UP && ok "restarted with native BGP" || bad "$R"
EST=""
for i in $(seq 1 40); do
    rc "show bgp" | sed 's/\x1b\[[0-9;]*m//g' | grep -q ESTABLISHED && { EST=1; break; }
    sleep 2
done
[ -n "$EST" ] && ok "BGP is ESTABLISHED over a port with no kernel netdev" \
    || { bad "the session never came up"; rc "show bgp" | sed 's/^/    /'; }
C=$(rc "show counters" | sed 's/\x1b\[[0-9;]*m//g')
echo "$C" | grep -qE "^host-stack injected[[:space:]]+[1-9]" \
    && ok "its frames left by injection ($(echo "$C" | grep -oE '^host-stack injected[[:space:]]+[0-9]+' | awk '{print $3}') packets)" \
    || { bad "nothing was injected"; echo "$C" | grep host-stack | sed 's/^/    /'; }
echo "$C" | grep -qE "^host-stack sent[[:space:]]+[1-9]" \
    && bad "something went out a kernel socket: which one? these ports have no netdev" \
    || ok "nothing went out a kernel socket"
echo "$C" | grep -qE "^host-stack drop no-kernel-port[[:space:]]+[1-9]" \
    && bad "no-kernel-port drops: the port was not marked for injection" \
    || ok "no no-kernel-port drops"
P=$(rc "ping 192.0.2.2 -count 3" 2>&1)
echo "$P" | grep -qE "3 sent, [1-3] received" && ok "a router-originated ping is answered too" || bad "router ping: $(echo "$P" | tail -1)"
dut "sudo pkill -f 'bgpd -f /tmp/lab-bgp[d]' 2>/dev/null; true" >/dev/null 2>&1

sec "5. traffic gen needs a netdev, and says so"
G=$(rc "traffic gen dp0 -pps 100 -duration 1s" 2>&1)
echo "$G" | grep -q "no kernel netdev" && ok "traffic gen refuses a vfio port and explains why" || bad "traffic gen said: $(echo "$G" | tail -1)"

sec "6. MTU, restart and a second process"
rc "set interfaces dp0 mtu 1400" >/dev/null 2>&1
rc "commit -comment mtu" >/dev/null 2>&1
rc "show interfaces" | grep -qE "dp0 +dpdk .* 1400" && ok "an mtu change commits on a vfio port" || bad "mtu 1400 did not take"
rc "set interfaces dp0 mtu 1500" >/dev/null 2>&1; rc "commit -comment mtu-back" >/dev/null 2>&1
R=$(start_guest "$TMP/base.conf")
echo "$R" | grep -q DAEMON-UP && ok "the devices reopen after a restart (vfio was released cleanly)" || bad "$R"
nsa "ping -c3 -W2 198.51.100.2" >/dev/null 2>&1 && ok "forwarding works again after the restart" || bad "no forwarding after the restart"
echo 'grep -ci panic /tmp/g.log' | vm | grep -qx 0 && ok "no panics in the daemon log" || bad "panic in the daemon log"

echo
echo -e "\033[1m$pass passed, $fail failed\033[0m"
[ "$fail" -eq 0 ]
