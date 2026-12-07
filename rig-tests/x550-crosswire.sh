#!/usr/bin/env bash
# DPDK on an Intel X550 taken from the kernel: the exclusive-vfio path on real
# hardware, over the wire.
#
# The guest suite (dpdk-vfio-guest.sh) proves the netdev-less paths against a
# virtio device; this proves them against a NIC with a real DMA engine, on a
# pair of 10G boxes:
#
#   DUT  ash-2 eno2 = 0000:01:00.0, X550, bound to vfio-pci
#        dp0.2131 192.168.0.2/24   dp0.2154 192.168.4.2/24
#   peer ash-3 eno2 kernel ixgbe, vlan.2131 192.168.0.3/24, vlan.2154 192.168.4.3/24
#
# Only tagged traffic crosses this link (2131 and 2154); untagged is dropped
# upstream, so every check here is tagged.
#
# eno1 (0000:01:00.1) is management on both boxes. It is never named, and the
# script refuses to run unless eno2 is a different device in its own IOMMU
# group -- a vfio bind claims the whole group.
#
# Usage: DUT=root@host PEER=root@host [SSH="ssh -o ..."] bash rig-tests/x550-crosswire.sh
set -u
DUT=${DUT:?set DUT=root@host}; PEER=${PEER:?set PEER=root@host}
SSH=${SSH:-ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10}
BIN=${BIN:-/root/tp/teraplane}; RC=${RC:-/root/tp/teractl}
SOCK=${SOCK:-/root/tp/x.sock}; CONF=${CONF:-/root/tp/x.conf}
IFACE=${IFACE:-eno2}; MGMT=${MGMT:-eno1}

pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }
d()   { timeout 150 $SSH "$DUT" "$@"; }
p()   { timeout 200 $SSH "$PEER" "$@"; }
rc()  { d "$RC -socket $SOCK $*"; }

sec "0. safety, and what the card is"
BDF=$(d "basename \$(readlink -f /sys/class/net/$IFACE/device) 2>/dev/null || cat /root/tp/.bdf" | tr -d '\r\n')
MBDF=$(d "basename \$(readlink -f /sys/class/net/$MGMT/device)" | tr -d '\r\n')
[ -n "$BDF" ] || { echo "cannot resolve $IFACE (already devbound? put its address in /root/tp/.bdf)"; exit 1; }
[ "$BDF" = "$MBDF" ] && { echo "REFUSING: $IFACE and $MGMT are the same device ($BDF)"; exit 1; }
d "echo $BDF > /root/tp/.bdf"
GRP=$(d "ls /sys/bus/pci/devices/$BDF/iommu_group/devices/" | tr -d '\r' | tr '\n' ' ')
[ "$(echo $GRP)" = "$BDF" ] && ok "$IFACE is $BDF, alone in its IOMMU group (management is $MBDF)" \
    || { bad "IOMMU group holds more than $BDF: $GRP"; exit 1; }
d "lspci -s $BDF | sed 's/^/  /'"

sec "1. take it from the kernel"
d "sysctl -w vm.nr_hugepages=1024 >/dev/null; modprobe vfio-pci; ip link del vlan.2131 2>/dev/null; ip link del vlan.2154 2>/dev/null; dpdk-devbind.py --bind=vfio-pci $BDF 2>&1 | sed 's/^/  /'; true"
d "test -e /sys/class/net/$IFACE" && bad "the netdev survived the bind" || ok "the kernel netdev is gone"
d "grep -q vfio-pci <(dpdk-devbind.py -s | grep $BDF)" && ok "bound to vfio-pci" || bad "not on vfio-pci"
d "ip -br addr show $MGMT >/dev/null" && ok "management is untouched and we are still logged in" || bad "management is gone"

sec "2. the daemon on a devbound X550"
d "cat > $CONF" <<CONF
system { hostname x550dut; }
interfaces {
    dp0 { driver dpdk; queues 4;
          dpdk { device $BDF; }
          vlan 2131 { address 192.168.0.2/24; }
          vlan 2154 { address 192.168.4.2/24; } }
}
routing { table main { } }
CONF
# The kill is its OWN call: `pkill -f` matches whole command lines, and the
# launch below carries the very text being matched -- run together it kills
# the shell that was about to start the daemon, silently and with no log.
d "pkill -9 -f 'teraplane -config /root/tp/x[.]conf' 2>/dev/null; sleep 2; rm -f $SOCK; true"
d "setsid $BIN -config $CONF -socket $SOCK -state-dir '' -log-level info > /root/tp/x.log 2>&1 < /dev/null & sleep 12; true"
OPEN=$(d "grep -m1 'dpdk via packetio' /root/tp/x.log")
echo "  $(echo "$OPEN" | cut -c1-200)"
d "test -S $SOCK" && ok "the daemon came up" || { bad "no socket"; d "tail -5 /root/tp/x.log"; exit 1; }
echo "$OPEN" | grep -q "driver=net_ixgbe" && ok "the PMD is net_ixgbe" || bad "PMD: $OPEN"
echo "$OPEN" | grep -q "coexists=false" && ok "coexists=false: the kernel has no share of the card" || bad "coexists is not false"
echo "$OPEN" | grep -q "iova=virtual" && ok "IOVA=VA (a real IOMMU behind vfio)" || bad "IOVA mode is not virtual"
echo "$OPEN" | grep -q "speed_mbps=10000" && ok "the PMD reports the 10G link" || bad "no 10G link at open"

sec "3. both tagged VLANs, over a port with no netdev"
p "ip link show vlan.2154 >/dev/null 2>&1 || { ip link add link $IFACE name vlan.2154 type vlan id 2154; ip addr add 192.168.4.3/24 dev vlan.2154; ip link set vlan.2154 up; }
   ip link show vlan.2131 >/dev/null 2>&1 || { ip link add link $IFACE name vlan.2131 type vlan id 2131; ip addr add 192.168.0.3/24 dev vlan.2131; ip link set vlan.2131 up; }
   ethtool -K $IFACE rxvlan off txvlan off rx-vlan-filter off 2>/dev/null; true" >/dev/null 2>&1
p "ping -c3 -W2 192.168.0.2 >/dev/null 2>&1" && ok "VLAN 2131: ARP and ICMP to the router's own address" || bad "VLAN 2131 local delivery"
p "ping -c3 -W2 192.168.4.2 >/dev/null 2>&1" && ok "VLAN 2154: ARP and ICMP to the router's own address" || bad "VLAN 2154 local delivery"

sec "4. routed forwarding, 2131 in and 2154 out"
DMAC=$(echo "$OPEN" | grep -oE 'mac=[0-9a-f:]+' | cut -d= -f2)
B0=$(p "ip -s link show vlan.2154 | sed -n 4p | awk '{print \$2}'")
p "$RC traffic gen $IFACE -vlan 2131 -dst-mac $DMAC -dst-ip 192.168.4.3 -src-ip 192.168.0.100 \
     -size 64 -flows 1024 -pps 500k -duration 4s >/dev/null 2>&1; true"
B1=$(p "ip -s link show vlan.2154 | sed -n 4p | awk '{print \$2}'")
GOT=$((B1-B0))
[ "$GOT" -gt 1500000 ] && ok "the peer received $GOT frames back out of VLAN 2154 (routed across the port)" \
    || bad "only $GOT frames came back out of 2154"
DROP=$(rc "show counters" | sed 's/\x1b\[[0-9;]*m//g' | grep -cE "drop (no-route|arp-pending)[[:space:]]+[1-9]")
[ "${DROP:-0}" = "0" ] && ok "no no-route or arp-pending drops" || rc "show counters" | grep -i drop | sed 's/^/    /'

sec "5. give the card back"
d "pkill -9 -f 'teraplane -config /root/tp/x[.]conf' 2>/dev/null; sleep 3; true"
d "dpdk-devbind.py --bind=ixgbe $BDF 2>&1 | sed 's/^/  /'; sleep 3; ip link set $IFACE up; true"
d "test -e /sys/class/net/$IFACE" && ok "the netdev is back" || bad "no netdev after rebinding to ixgbe"
MAC=$(d "cat /sys/class/net/$IFACE/address 2>/dev/null" | tr -d '\r\n')
[ "$MAC" = "$DMAC" ] && ok "same MAC as the PMD reported ($MAC)" || bad "MAC is '$MAC', the PMD said '$DMAC'"
d "ip -br addr show $MGMT >/dev/null" && ok "management still fine" || bad "management changed"

echo
echo -e "\033[1m$pass passed, $fail failed\033[0m"
[ "$fail" -eq 0 ]
