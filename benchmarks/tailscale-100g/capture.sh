#!/usr/bin/env bash
# STRICT single-window capture. All router-side counters (afxdp debug + ethtool
# per-queue) are read in ONE remote shell at instant A, then again at instant B,
# W seconds later -- no cross-round-trip skew. The client's NIC rx_phy is
# bracketed by the SAME script so the receiver rate covers the same window.
set -u
. "$(dirname "$0")/lib.sh"
W=${W:-20}
ETH_RE='tx[0-9]+_xsk_xmit:|tx[0-9]+_xsk_full:|rx[0-9]+_xsk_buff_alloc_err:|^ *tx_packets_phy:|^ *rx_packets_phy:|^ *rx_out_of_buffer:|^ *rx_discards_phy:|^ *rx_xsk_buff_alloc_err:|^ *rx_xsk_xdp_drop:|^ *rx_xsk_xdp_redirect:'
S_router "curl -s http://127.0.0.1:6060/debug/afxdp > /tmp/s_afx_a
    ethtool -S $RIG_NIC | grep -E '$ETH_RE' | tr -d ' ' > /tmp/s_eth_a
    awk '/^cpu[0-9]/{print \$1, \$2+\$3+\$4+\$7+\$8+\$9, \$5+\$6}' /proc/stat > /tmp/s_cpu_a
    date +%s.%N > /tmp/s_t_a
    sleep $W
    curl -s http://127.0.0.1:6060/debug/afxdp > /tmp/s_afx_b
    ethtool -S $RIG_NIC | grep -E '$ETH_RE' | tr -d ' ' > /tmp/s_eth_b
    awk '/^cpu[0-9]/{print \$1, \$2+\$3+\$4+\$7+\$8+\$9, \$5+\$6}' /proc/stat > /tmp/s_cpu_b
    date +%s.%N > /tmp/s_t_b" &
RPID=$!
# receiver bracket, same wall-clock window (started together, same duration)
S_client "a=\$(ethtool -S $RIG_NIC | awk -F: '/rx_packets_phy/{gsub(/ /,\"\",\$2);print \$2;exit}')
    sleep $W
    b=\$(ethtool -S $RIG_NIC | awk -F: '/rx_packets_phy/{gsub(/ /,\"\",\$2);print \$2;exit}')
    echo \"client_rx_delta=\$((b-a))\"" > "$WORK/s_clientrx" &
CPID=$!
wait $RPID $CPID
for f in s_afx_a s_afx_b s_eth_a s_eth_b s_cpu_a s_cpu_b s_t_a s_t_b; do
	scp_from "$RIG_ROUTER" "/tmp/$f" "$WORK/$f"
done
cat "$WORK/s_clientrx"
echo "window: $(python3 -c "print(round(float(open('$WORK/s_t_b').read())-float(open('$WORK/s_t_a').read()),3))")s"
