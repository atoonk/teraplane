#!/usr/bin/env bash
# fleet-up.sh [n-clients] - bring up the 100G TX-encrypt fleet.
#
#   origin   teractl AF_XDP paced generator (started by validate.sh, not here)
#   router   teraplane, dataplane owns the transport address on the test VLAN
#   clients  tsswarm fleet + localcontrol (control rides the MANAGEMENT net:
#            the router has no kernel path to the test VLAN)
#
# Rig lessons baked in: sessions are established CLIENT-initiated with a light
# upload trickle BEFORE any real load (handshakes fail under load); no router
# restart after the fleet is up (kills every session); the trickle keeps
# sessions and disco warm for the whole run. The trickle sink lives on the
# ORIGIN box (lo) so the advertised subnet actually terminates somewhere.
set -u
. "$(dirname "$0")/lib.sh"
N=${1:-32}
CTRL="http://$RIG_CLIENTS:$RIG_CONTROL_PORT"

echo "0) fresh control server + fresh router registration"
scp_to "$RIG_CLIENTS" "$HERE/startctl.sh" /tmp/startctl.sh
S_client "sudo bash /tmp/startctl.sh $RIG_CLIENTS $RIG_CONTROL_PORT $RIG_ADMIN_PORT | sed 's/^/   /'"

CORES=$(seq -s' ' 0 $((RIG_QUEUES-1)))
ORIGIN_VLAN_IP=${RIG_ORIGIN_VLAN_IP:-192.168.43.2}
sed -e "s|@NIC@|$RIG_NIC|" -e "s|@QUEUES@|$RIG_QUEUES|" -e "s|@CORES@|$CORES|" \
    -e "s|@VLAN@|$RIG_VLAN|" -e "s|@TRANSPORT_IP@|$RIG_TRANSPORT_IP|" \
    -e "s|@CLIENTS@|$RIG_CLIENTS|" -e "s|@CONTROL_PORT@|$RIG_CONTROL_PORT|" \
    -e "s|@SUBNET@|$RIG_SUBNET|" -e "s|@WG_PORT@|$RIG_WG_PORT|" \
    -e "s|@ORIGIN_VLAN_IP@|$ORIGIN_VLAN_IP|" \
    "$HERE/router.conf.tmpl" > "$WORK/router.conf"
scp_to "$RIG_ROUTER" "$WORK/router.conf" /tmp/router.conf
S_router "sudo systemctl stop teraplane-x 2>/dev/null; sleep 2; sudo ip link set $RIG_NIC xdp off 2>/dev/null
     echo tskey-auth-rig-not-real | sudo tee /tmp/authkey >/dev/null; sudo chmod 0600 /tmp/authkey
     sudo rm -rf /tmp/dx-ts; sudo mkdir -p /tmp/dx-ts
     sudo systemd-run --collect --unit=teraplane-x --property=LimitNOFILE=65535 --property=LimitMEMLOCK=infinity \
       --setenv=TSNET_FORCE_LOGIN=1 ${EXTRA_ENV:-} /tmp/teraplane -config /tmp/router.conf -socket /tmp/dx.sock \
       -state-dir /tmp/dx-state -log-level info -debug-addr 127.0.0.1:6060 >/dev/null 2>&1
     for i in \$(seq 1 40); do sudo /tmp/teractl -socket /tmp/dx.sock show tailscale 2>/dev/null|grep -qi '^ts0  online' && break; sleep 2; done
     sudo /tmp/teractl -socket /tmp/dx.sock show tailscale 2>/dev/null | head -1 | sed 's/^/   /'"

echo "1) trickle sink on the origin ($RIG_ORIGIN_SINK_IP on lo + tsswarm serve)"
S_origin "sudo ip addr add $RIG_ORIGIN_SINK_IP/32 dev lo 2>/dev/null
     sudo pkill -x tsswarm 2>/dev/null; sleep 1
     sudo setsid /tmp/tsswarm serve -listen $RIG_ORIGIN_SINK_IP:9001 -readers 2 >/tmp/sink.log 2>&1 </dev/null &
     sleep 2; pgrep -x tsswarm >/dev/null && echo '   sink up' || echo '   SINK FAILED'"
echo "   origin route back to the tailnet (else replies exit the mgmt NIC silently)"
S_origin "sudo ip route replace 100.64.0.0/10 via $RIG_TRANSPORT_IP dev vlan.$RIG_VLAN; ip route show 100.64.0.0/10 | sed 's/^/   /'"

echo "2) client fleet n=$N with a 20pps/client upload trickle (session keep-warm)"
S_client "sudo pkill -9 -x tsswarm 2>/dev/null; sleep 6; sudo ip link set $RIG_NIC xdp off 2>/dev/null; sleep 4; sudo rm -rf /tmp/tsswarm[0-9]* /tmp/r*.log
     sudo ip link set $RIG_NIC xdp off 2>/dev/null
     sudo bash -c 'ulimit -n 65535; ulimit -l unlimited; TSSWARM_DEBUG_ADDR=127.0.0.1:7071 TERAPLANE_DISCO_ADMIT=0 setsid /tmp/tsswarm load -rx-fastpath -control $CTRL -n $N -prefix sao\$RANDOM \
       -inject -afxdp $RIG_NIC -vlan $RIG_VLAN -transport-ip $RIG_CLIENT_TRANSPORT_IP -port-base 41000 -next-hop-mac $RIG_ROUTER_MAC \
       -target $RIG_ORIGIN_SINK_IP:9001 -udp -size 148 -pps 20 -duration 7200s -require-direct 120s \
       >/tmp/r1.log 2>&1 </dev/null &'
     sleep 30; grep -haoE '[0-9]+/[0-9]+ up|[0-9]+/[0-9]+ clients DIRECT' /tmp/r1.log | tail -2 | sed 's/^/   /'"

echo "3) approve the subnet route"
S_client "curl -s 'http://127.0.0.1:$RIG_ADMIN_PORT/approve?hostname=sao-rtr0&routes=$RIG_SUBNET' | sed 's/^/   /'"

echo "4) router view"
sleep 10
S_router "sudo /tmp/teractl -socket /tmp/dx.sock show tailscale 2>/dev/null | sed 's/^/   /'"
