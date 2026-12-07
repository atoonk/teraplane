#!/usr/bin/env bash
# Milestone 0: one-time rig preparation. Idempotent.
#  - wireguard-tools on all three boxes (kernel-WG arm + wg genkey sanity)
#  - mlx5 NIC prep everywhere an AF_XDP consumer runs
#  - kernel VLAN subinterfaces on the LOAD boxes (ARP answering + counters);
#    never on the DUT while teraplane runs (the dataplane binds the raw NIC)
set -u
. "$(dirname "$0")/lib.sh"

say "installing wireguard-tools (idempotent)"
for h in "$RIG_DUT" "$RIG_PEER" "$RIG_PLAIN"; do
	rsh "$h" 'which wg >/dev/null 2>&1 || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q wireguard-tools >/dev/null 2>&1; which wg' &
done
wait

say "NIC prep (mlx5 traps: vlan-filter/offload off, striding-rq on, xdp detached)"
nic_prep "$RIG_DUT"
nic_prep "$RIG_PEER"
nic_prep "$RIG_PLAIN"

say "kernel VLANs on the load boxes"
vlan_up "$RIG_PEER"  "$RIG_VLAN_ENC"   "$PEER_ENC_IP/24"
vlan_up "$RIG_PLAIN" "$RIG_VLAN_PLAIN" "$PLAIN_BOX_IP/24"
info "peer  $RIG_PEER: vlan.$RIG_VLAN_ENC = $PEER_ENC_IP"
info "plain $RIG_PLAIN: vlan.$RIG_VLAN_PLAIN = $PLAIN_BOX_IP"

say "recording MACs"
{
	echo "DUT_MAC=$(mac_of "$RIG_DUT" "$RIG_NIC")"
	echo "PEER_MAC=$(mac_of "$RIG_PEER" "$RIG_NIC")"
	echo "PLAIN_MAC=$(mac_of "$RIG_PLAIN" "$RIG_NIC")"
} | tee "$WORK/macs.env"

say "prep done"
