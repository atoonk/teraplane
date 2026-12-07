#!/usr/bin/env bash
# Render a DUT config from a template and (re)start teraplane on the DUT with a
# hash-gated binary. Usage: dut-up.sh <template-basename-without-.conf.tmpl>
# e.g. `dut-up.sh router-plain` for arm D. Extra @VAR@ tokens can be provided
# via a rendered-extras file (used by fleet-up.sh for the wg peer blocks).
set -u
. "$(dirname "$0")/lib.sh"
TMPL="${1:?usage: dut-up.sh <template-name>}"
EXTRA="${2:-}" # optional file whose lines are literal config, replacing @PEERS@

CORES=$(seq -s ' ' 0 $((RIG_QUEUES - 1)))
render() {
	sed -e "s|@NIC@|$RIG_NIC|g" \
	    -e "s|@QUEUES@|$RIG_QUEUES|g" \
	    -e "s|@CORES@|$CORES|g" \
	    -e "s|@VLAN_ENC@|$RIG_VLAN_ENC|g" \
	    -e "s|@VLAN_PLAIN@|$RIG_VLAN_PLAIN|g" \
	    -e "s|@DUT_ENC_IP@|$DUT_ENC_IP|g" \
	    -e "s|@DUT_PLAIN_IP@|$DUT_PLAIN_IP|g" \
	    -e "s|@PEER_ENC_IP@|$PEER_ENC_IP|g" \
	    -e "s|@PLAIN_BOX_IP@|$PLAIN_BOX_IP|g" \
	    -e "s|@INNER_SINK_NET@|$INNER_SINK_NET|g" \
	    -e "s|@INNER_PEER_NET@|$INNER_PEER_NET|g" \
	    -e "s|@WG_PORT@|$RIG_WG_PORT|g" \
	    -e "s|@WG_DUT_PRIV@|${WG_DUT_PRIV:-}|g" \
	    "$HERE/$TMPL.conf.tmpl"
}
render > "$WORK/dut.conf"
if [ -n "$EXTRA" ]; then
	# splice the peer blocks (or any extra section) at the @PEERS@ marker
	python3 - "$WORK/dut.conf" "$EXTRA" <<-'EOF'
	import sys
	conf, extra = open(sys.argv[1]).read(), open(sys.argv[2]).read()
	open(sys.argv[1], "w").write(conf.replace("@PEERS@", extra))
	EOF
fi

say "starting teraplane on the DUT ($TMPL)"
S_dut 'sudo pkill -f "^/tmp/teraplane "; sleep 1; sudo rm -f /tmp/teraplane.sock; true'
push_file "$RIG_DUT" "$WORK/dut.conf" /tmp/dut.conf || exit 1
# Environment pinned EXPLICITLY per arm (never depend on ambient defaults):
# WGB_ENV holds e.g. "TERAPLANE_WG_FASTPATH=1 TERAPLANE_WG_TX_FASTPATH=1".
WGB_ENV="${WGB_ENV:-TERAPLANE_WG_FASTPATH=1 TERAPLANE_WG_TX_FASTPATH=1}"
cat > "$WORK/dut-start.sh" <<EOF
#!/bin/bash
cd /tmp
sudo pkill -f "^/tmp/teraplane "; sleep 1
# fs.protected_regular: even root cannot reopen a stale log owned by another
# user in sticky /tmp -- remove instead of truncating.
sudo rm -f /tmp/teraplane.log /tmp/teraplane.sock
sudo env $WGB_ENV nohup /tmp/teraplane -config /tmp/dut.conf -socket /tmp/teraplane.sock \
    -state-dir /tmp/wgb-state -log-level warn -debug-addr 127.0.0.1:6060 \
    > /tmp/teraplane.log 2>&1 &
for i in \$(seq 1 60); do [ -S /tmp/teraplane.sock ] && exit 0; sleep 0.5; done
echo "FATAL: teraplane socket never appeared"; tail -20 /tmp/teraplane.log; exit 1
EOF
push_file "$RIG_DUT" "$WORK/dut-start.sh" /tmp/dut-start.sh || exit 1
S_dut 'sudo bash /tmp/dut-start.sh' || exit 1
sleep 2
S_dut 'sudo /tmp/teractl -socket /tmp/teraplane.sock show workers 2>&1 | head -4'
info "teraplane up with: $WGB_ENV"
