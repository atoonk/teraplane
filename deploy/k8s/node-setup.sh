#!/usr/bin/env bash
# STATUS: experimental / dev-grade. This script wires ONE node the way the lab
# rig was built (paths, addresses and unit files match the dev boxes, not a
# packaged install). Productizing means a DaemonSet or packaged unit; see
# "Status and verdict" in docs/DESIGN-K8S-CNI.md.
#
# M1a node bring-up for the Teraplane CNI (docs/DESIGN-K8S-CNI.md). Idempotent.
# Sets up a single K3s node to forward pod traffic through teraplane:
#   - a host-gateway veth pair (kernel <-> dataplane) so kubelet probes and pod
#     egress cross into teraplane, and pod-return traffic crosses back;
#   - kernel forwarding + masquerade so pod egress leaves via the node uplink
#     (the standard "node kernel does the final SNAT" pattern);
#   - installs the teraplane-cni binary + conflist where containerd looks.
#
# Prereqs: K3s installed with
#   --flannel-backend=none --disable-network-policy --disable-kube-proxy
#   --disable=traefik,servicelb,metrics-server --cluster-cidr=10.42.0.0/16
# teraplane running on /run/teraplane/api.sock with deploy/k8s/teraplane-node.conf.
set -euo pipefail

POD_CIDR="${POD_CIDR:-10.42.0.0/24}"           # this node's pod range (Node.Spec.podCIDR)
CLUSTER_CIDR="${CLUSTER_CIDR:-10.42.0.0/16}"   # ALL pods clusterwide (masquerade exemption)
GW_KERNEL="${GW_KERNEL:-10.255.0.1}"           # host-gateway, kernel side
GW_DP="${GW_DP:-10.255.0.2}"                   # host-gateway, dataplane side
GW_MASK="${GW_MASK:-30}"
# PEER_ROUTES: space-separated "remotePodCIDR:vlanNextHop" pairs installed as
# kernel routes over the shared dataplane VLAN (eno2 / vlan.2131). This is the
# M2 cross-node data path: L2-adjacent nodes route each other's podCIDR natively
# (no encap). In M2.4 the embedded BGP replaces these static entries.
#   e.g. PEER_ROUTES="10.42.1.0/24:192.168.0.2"
PEER_ROUTES="${PEER_ROUTES:-}"
VLAN_IF="${VLAN_IF:-vlan.2131}"                # dataplane VLAN carrying inter-node pod traffic
REPO="${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
K3S_BIN="${K3S_BIN:-/var/lib/rancher/k3s/data/current/bin}"

echo "== host-gateway veth (kernel $GW_KERNEL <-> dataplane $GW_DP) =="
ip link del tera-host 2>/dev/null || true
ip link add tera-host type veth peer name tera-hostp
ip addr add "$GW_KERNEL/$GW_MASK" dev tera-host
ip link set tera-host up
ip link set tera-hostp up
# The veth keeps its checksum and segmentation offloads: the daemon carries
# them with each frame, and with them off a transfer between a pod and the
# node, or out of the cluster, ran at a third of the rate. The one exception is a daemon
# started with TERAPLANE_AFPACKET_GSO=0, which forwards a frame as it reads it:
# for that one, turn them off on both ends (ethtool -K <dev> tx off rx off).
ip link set tera-hostp arp off                            # teraplane owns L2 on its end

echo "== kernel routing: podCIDR -> dataplane; forward + masquerade pod egress =="
ip route replace "$POD_CIDR" via "$GW_DP"
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv4.conf.all.forwarding=1
sysctl -qw net.ipv4.conf.tera-host.forwarding=1
# open the FORWARD chain for ALL cluster pod traffic (this node's + cross-node)
iptables -C FORWARD -s "$CLUSTER_CIDR" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -s "$CLUSTER_CIDR" -j ACCEPT
iptables -C FORWARD -d "$CLUSTER_CIDR" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -d "$CLUSTER_CIDR" -j ACCEPT
# node kernel SNATs pod egress leaving the CLUSTER (internet), but NOT pod->pod
# traffic to another node (those must keep the real pod source IP).
iptables -t nat -C POSTROUTING -s "$POD_CIDR" ! -d "$CLUSTER_CIDR" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s "$POD_CIDR" ! -d "$CLUSTER_CIDR" -j MASQUERADE
# drop any stale narrow-exemption rule from an M1a run (masqueraded cross-node pods)
iptables -t nat -D POSTROUTING -s "$POD_CIDR" ! -d "$POD_CIDR" -j MASQUERADE 2>/dev/null || true

echo "== cross-node peer routes over the dataplane VLAN ($VLAN_IF) =="
# remote podCIDRs reach the peer node natively over the shared L2 VLAN (no encap);
# rp_filter loose so pod-sourced frames arriving on the VLAN are not dropped.
sysctl -qw "net.ipv4.conf.$VLAN_IF.rp_filter=2" 2>/dev/null || true
sysctl -qw net.ipv4.conf.all.rp_filter=2
sysctl -qw "net.ipv4.conf.$VLAN_IF.forwarding=1" 2>/dev/null || true
for pr in $PEER_ROUTES; do
  cidr="${pr%%:*}"; nh="${pr##*:}"
  echo "   route $cidr via $nh dev $VLAN_IF"
  ip route replace "$cidr" via "$nh" dev "$VLAN_IF"
done

echo "== install CNI binary + conflist =="
install -m 0755 "$REPO/bin/teraplane-cni" /opt/cni/bin/teraplane
[ -d "$K3S_BIN" ] && install -m 0755 "$REPO/bin/teraplane-cni" "$K3S_BIN/teraplane" || true
for p in host-local loopback; do [ -f "$K3S_BIN/$p" ] && cp -n "$K3S_BIN/$p" /opt/cni/bin/ 2>/dev/null || true; done
mkdir -p /etc/cni/net.d
cat > /etc/cni/net.d/10-teraplane.conflist <<EOF
{
  "cniVersion": "1.0.0",
  "name": "teraplane",
  "plugins": [
    { "type": "teraplane",
      "socket": "/run/teraplane/api.sock",
      "gateway": "169.254.1.1",
      "ipam": { "type": "host-local", "ranges": [[{"subnet": "$POD_CIDR"}]] } }
  ]
}
EOF

echo "== done. node should go Ready once teraplane is up =="
