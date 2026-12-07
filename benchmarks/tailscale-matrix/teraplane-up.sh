#!/usr/bin/env bash
# teraplane-up.sh: (re)start the teraplane gateway on sao-1 against the running
# localcontrol, fresh node state, route re-approved. Mirrors the first bring-up.
set -eu
# sao-1 and sao-2 by management address. With SSHPASS set, ssh logs in with that
# password; without it, with your keys.
: "${SAO1:?set SAO1 to the management address of sao-1}"
S1="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 ubuntu@$SAO1"

$S1 '
# Fresh control state: a downed router is NOT deregistered, and a stale
# registration that still owns the advertised route black-holes every client.
pkill -x localcontrol 2>/dev/null || true; sleep 1
nohup /tmp/localcontrol -host 192.168.43.5 -port 34100 > /tmp/ps-rig/control.url 2>/tmp/ps-rig/control.err &
sleep 4

sudo pkill -x teraplane 2>/dev/null || true; sleep 2
sudo rm -rf /tmp/ps-rig/d0-ts /tmp/ps-rig/d0-state /tmp/ps-rig/d0.sock
sudo nohup /tmp/teraplane -config /tmp/ps-rig/d0.conf -socket /tmp/ps-rig/d0.sock \
    -state-dir /tmp/ps-rig/d0-state -log-level info > /tmp/ps-rig/d0.log 2>&1 &
for i in $(seq 1 40); do [ -S /tmp/ps-rig/d0.sock ] && break; sleep 0.5; done
[ -S /tmp/ps-rig/d0.sock ] || { echo "teraplane did not start"; tail -5 /tmp/ps-rig/d0.log; exit 1; }
for i in $(seq 1 40); do
    sudo /tmp/teractl -socket /tmp/ps-rig/d0.sock show tailscale 2>/dev/null | grep -qi online && break
    sleep 1
done
curl -s "http://127.0.0.1:9911/approve?hostname=sao-rtr0&routes=10.77.0.0/24"
sudo /tmp/teractl -socket /tmp/ps-rig/d0.sock show tailscale | head -2
'
