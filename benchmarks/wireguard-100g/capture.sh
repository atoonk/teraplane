#!/usr/bin/env bash
# STRICT single-window capture, forked from tailscale-100g/capture.sh.
# All DUT-side counters (afxdp debug + ethtool phy + /proc/stat + the
# wireguard state JSON) are read in ONE remote shell at instant A, then again
# at instant B, W seconds later. The far side's rx_packets_phy is bracketed by
# the SAME script over the same wall window.
#
# FAR selects where "delivered" is counted:
#   FAR=plain (default) - decrypt direction: inner traffic arrives at RIG_PLAIN
#   FAR=peer            - encrypt direction: ciphertext arrives at RIG_PEER
# Output files use the tailscale-100g names so analyze.py runs unmodified,
# plus s_wg_a/s_wg_b for the wireguard ledger.
set -u
. "$(dirname "$0")/lib.sh"
W=${W:-20}
FAR=${FAR:-plain}
case "$FAR" in
	plain) FAR_HOST=$RIG_PLAIN ;;
	peer)  FAR_HOST=$RIG_PEER ;;
	*) echo "FATAL: FAR must be plain|peer"; exit 2 ;;
esac
ETH_RE='tx[0-9]+_xsk_xmit:|tx[0-9]+_xsk_full:|rx[0-9]+_xsk_buff_alloc_err:|^ *tx_packets_phy:|^ *rx_packets_phy:|^ *rx_out_of_buffer:|^ *rx_discards_phy:|^ *rx_xsk_buff_alloc_err:|^ *rx_xsk_xdp_drop:|^ *rx_xsk_xdp_redirect:'
S_dut "curl -s http://127.0.0.1:6060/debug/afxdp > /tmp/s_afx_a
    ethtool -S $RIG_NIC | grep -E '$ETH_RE' | tr -d ' ' > /tmp/s_eth_a
    awk '/^cpu[0-9]/{print \$1, \$2+\$3+\$4+\$7+\$8+\$9, \$5+\$6}' /proc/stat > /tmp/s_cpu_a
    sudo /tmp/teractl -socket /tmp/teraplane.sock -json show wireguard > /tmp/s_wg_a 2>/dev/null
    date +%s.%N > /tmp/s_t_a
    sleep $W
    curl -s http://127.0.0.1:6060/debug/afxdp > /tmp/s_afx_b
    ethtool -S $RIG_NIC | grep -E '$ETH_RE' | tr -d ' ' > /tmp/s_eth_b
    awk '/^cpu[0-9]/{print \$1, \$2+\$3+\$4+\$7+\$8+\$9, \$5+\$6}' /proc/stat > /tmp/s_cpu_b
    sudo /tmp/teractl -socket /tmp/teraplane.sock -json show wireguard > /tmp/s_wg_b 2>/dev/null
    date +%s.%N > /tmp/s_t_b" &
RPID=$!
# far-side bracket, same wall-clock window (started together, same duration)
rsh "$FAR_HOST" "a=\$(ethtool -S $RIG_NIC | awk -F: '/rx_packets_phy/{gsub(/ /,\"\",\$2);print \$2;exit}')
    sleep $W
    b=\$(ethtool -S $RIG_NIC | awk -F: '/rx_packets_phy/{gsub(/ /,\"\",\$2);print \$2;exit}')
    echo \"client_rx_delta=\$((b-a))\"" > "$WORK/s_clientrx" &
CPID=$!
wait $RPID $CPID
for f in s_afx_a s_afx_b s_eth_a s_eth_b s_cpu_a s_cpu_b s_t_a s_t_b s_wg_a s_wg_b; do
	scp_from "$RIG_DUT" "/tmp/$f" "$WORK/$f"
done
cat "$WORK/s_clientrx"
echo "window: $(python3 -c "print(round(float(open('$WORK/s_t_b').read())-float(open('$WORK/s_t_a').read()),3))")s"
