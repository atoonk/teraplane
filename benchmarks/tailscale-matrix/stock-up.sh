#!/usr/bin/env bash
# stock-up.sh: swap the sao-1 router from Teraplane to stock tailscaled v1.103
# (kernel TUN, ip_forward, its own SNAT), same control plane, same advertised
# route, so the client fleet and every matrix row stay identical.
set -eu
# sao-1 and sao-2 by management address. With SSHPASS set, ssh logs in with that
# password; without it, with your keys.
: "${SAO1:?set SAO1 to the management address of sao-1}"
S1="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 ubuntu@$SAO1"

$S1 '
sudo pkill -x teraplane 2>/dev/null || true
# fresh control state so only ONE router advertises 10.77.0.0/24
pkill -x localcontrol 2>/dev/null || true
sleep 2
nohup /tmp/localcontrol -host 192.168.43.5 -port 34100 > /tmp/ps-rig/control.url 2>/tmp/ps-rig/control.err &
sleep 4

sudo pkill -x tailscaled 2>/dev/null || true; sleep 1
sudo rm -f /tmp/stock.state
sudo nohup /tmp/tailscaled --state=/tmp/stock.state --socket=/tmp/stock.sock \
    --tun=tailscale0 > /tmp/stock.log 2>&1 &
sleep 3
sudo /tmp/tailscale --socket=/tmp/stock.sock up \
    --login-server=http://192.168.43.5:34100 --hostname=stock-rtr \
    --advertise-routes=10.77.0.0/24 --accept-dns=false
sudo sysctl -qw net.ipv4.ip_forward=1
sudo ip route replace 10.77.0.0/24 via 192.168.43.2 dev vlan.2043
curl -s "http://127.0.0.1:9911/approve?hostname=stock-rtr&routes=10.77.0.0/24"
sudo /tmp/tailscale --socket=/tmp/stock.sock status | head -3
'
