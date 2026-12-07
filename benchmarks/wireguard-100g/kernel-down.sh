#!/usr/bin/env bash
# Undo kernel-up.sh: remove wg0 and the kernel VLANs, and put the NIC back
# into the state the AF_XDP arms need (nic_prep). Run this before returning to
# any Teraplane arm -- a leftover kernel VLAN netdev holding the DUT's
# addresses answers ARP for them, so the dataplane and the kernel fight over
# the same IPs and the arm silently measures the wrong thing.
set -u
. "$(dirname "$0")/lib.sh"
say "removing kernel wg0 and VLANs from the DUT"
S_dut "sudo ip link del wg0 2>/dev/null;
       sudo ip link del vlan.$RIG_VLAN_ENC 2>/dev/null;
       sudo ip link del vlan.$RIG_VLAN_PLAIN 2>/dev/null;
       sudo rm -f /tmp/wg0.conf; true"
say "restoring the AF_XDP NIC state"
nic_prep "$RIG_DUT"
info "DUT is ready for the Teraplane arms (run fleet-up.sh)"
