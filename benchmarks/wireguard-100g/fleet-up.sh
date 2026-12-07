#!/usr/bin/env bash
# Arms A/B bring-up: generate the rig's key material, start the DUT with wg0
# and N peers, and stage the fleet's key file on the peer box. Peer i owns
# outer port RIG_PEER_PORT_BASE+i and inner 10.99.i.0/24.
#
#   N=32 [WGB_ENV="TERAPLANE_WG_FASTPATH=0 ..."] ./fleet-up.sh
#
# Keys persist in $WORK/keys.json across invocations (stable identities across
# arms and rungs); KEYS=fresh regenerates.
set -u
. "$(dirname "$0")/lib.sh"
N=${N:-32}

build_and_push || exit 1

if [ ! -s "$WORK/keys.json" ] || [ "${KEYS:-}" = fresh ]; then
	say "generating keys (dut + $N peers)"
	/tmp/wgb-wgswarm keys -n "$N" > "$WORK/keys.json" || exit 1
	chmod 600 "$WORK/keys.json"
fi

say "rendering DUT peer blocks"
python3 - "$WORK/keys.json" "$N" "$PEER_ENC_IP" "$RIG_PEER_PORT_BASE" > "$WORK/peers.conf" <<'EOF'
import json, sys
kf = json.load(open(sys.argv[1]))
n, peer_ip, base = int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
if n > len(kf["peers"]):
    sys.exit(f"keys.json holds {len(kf['peers'])} peers, need {n} (KEYS=fresh)")
for i in range(n):
    pub = kf["peers"][i]["public"]
    print(f"            peer p{i} {{ public-key {pub}; "
          f"endpoint {peer_ip}:{base+i}; allowed-ips [ 10.99.{i}.0/24 ]; }}")
EOF
[ -s "$WORK/peers.conf" ] || exit 1

say "staging keys on the peer box"
push_file "$RIG_PEER" "$WORK/keys.json" /tmp/wgb-keys.json || exit 1
rsh "$RIG_PEER" 'sudo chmod 600 /tmp/wgb-keys.json'

# Decrypt-direction inner traffic targets 10.77.0.10, which is NOT local on
# the plain box: delivered is counted at the MAC (rx_packets_phy), and a
# blackhole route keeps the kernel from burning cycles trying to forward or
# answer 20M unroutable packets per second.
rsh "$RIG_PLAIN" 'sudo ip route replace blackhole 10.77.0.0/16'

WG_DUT_PRIV=$(python3 -c "import json;print(json.load(open('$WORK/keys.json'))['dut']['private'])") \
	"$HERE/dut-up.sh" router-wg "$WORK/peers.conf" || exit 1

mac_refresh_start
info "fleet-up done: DUT has $N peers; keys staged at $RIG_PEER:/tmp/wgb-keys.json"
