#!/usr/bin/env bash
# One measured rung against the KERNEL WireGuard DUT, decrypt direction. Same
# offered load, same window discipline and same delivered counter as
# wg-rung.sh, so the two arms differ only in what is doing the decrypting.
#
#   PPS=5m SIZE=1200 N=32 W=20 TAG=c-dec-1200-5m ./kernel-rung.sh
#
# The ledger has to change shape because there is no /debug/afxdp: the
# dataplane counters become the kernel's own. Offered is still the DUT's
# rx_packets_phy (its NIC, its arrivals, whatever the software does next),
# delivered is still the plain box's rx_packets_phy, and between them sit
# wg0's rx/tx and the kernel's drop counters, which is exactly where a kernel
# WireGuard gateway loses packets.
set -u
. "$(dirname "$0")/lib.sh"
PPS=${PPS:-5m}
SIZE=${SIZE:-1200}
N=${N:-32}
W=${W:-20}
TAG=${TAG:-}

S_dut 'ip link show wg0 >/dev/null 2>&1 && echo ok' | grep -q ok || {
	echo "FATAL: no kernel wg0 on the DUT (run kernel-up.sh)"; exit 1; }

PER=$(python3 - "$PPS" "$N" <<'EOF'
import sys
s, n = sys.argv[1], int(sys.argv[2])
mult = 1
if s[-1] in "kK": mult, s = 1e3, s[:-1]
elif s[-1] in "mM": mult, s = 1e6, s[:-1]
print(int(round(float(s) * mult / n)))
EOF
)
DUR=$((W + 25))

say "kernel rung: $PPS aggregate ($PER pps x $N peers), inner ${SIZE}B, window ${W}s"
cat > "$WORK/fleet-run.sh" <<EOF
#!/bin/bash
sudo pkill -f /tmp/wgswarm; sleep 1
sudo rm -f /tmp/swarm.json /tmp/swarm.err
sudo nohup /tmp/wgswarm load -keys /tmp/wgb-keys.json -n $N \\
    -afxdp $RIG_NIC -queues $RIG_QUEUES -zc -vlan $RIG_VLAN_ENC \\
    -transport-ip $PEER_ENC_IP -port-base $RIG_PEER_PORT_BASE \\
    -dut $DUT_ENC_IP:$RIG_WG_PORT -next-hop-mac $RIG_DUT_MAC \\
    -inject -target $INNER_SINK_IP:9001 -size $SIZE -pps $PER \\
    -duration ${DUR}s -json > /tmp/swarm.json 2>/tmp/swarm.err &
echo started
EOF
push_file "$RIG_PEER" "$WORK/fleet-run.sh" /tmp/fleet-run.sh || exit 1
S_peer 'sudo bash /tmp/fleet-run.sh'

RAMPED=""
for i in $(seq 1 40); do
	if S_peer 'grep -q "ramped to" /tmp/swarm.err && echo yes' | grep -q yes; then RAMPED=1; break; fi
	sleep 2
done
[ -z "$RAMPED" ] && { echo "FATAL: fleet never ramped"; S_peer 'tail -5 /tmp/swarm.err'; exit 1; }
info "fleet ramped"
sleep 4

say "capture (W=$W, kernel ledger)"
ETH_RE='^ *tx_packets_phy:|^ *rx_packets_phy:|^ *rx_out_of_buffer:|^ *rx_discards_phy:'
S_dut "grab() {
        ethtool -S $RIG_NIC | grep -E '$ETH_RE' | tr -d ' '
        awk '/^cpu[0-9]/{print \$1, \$2+\$3+\$4+\$7+\$8+\$9, \$5+\$6}' /proc/stat
        ip -s -j link show wg0
        sudo wg show wg0 transfer
        awk '/^Ip:/{n++} n==2{print \"IpInReceives\", \$3; exit}' /proc/net/snmp
        date +%s.%N
      }
      grab > /tmp/k_a; sleep $W; grab > /tmp/k_b" &
KPID=$!
rsh "$RIG_PLAIN" "a=\$(ethtool -S $RIG_NIC | awk -F: '/rx_packets_phy/{gsub(/ /,\"\",\$2);print \$2;exit}')
    sleep $W
    b=\$(ethtool -S $RIG_NIC | awk -F: '/rx_packets_phy/{gsub(/ /,\"\",\$2);print \$2;exit}')
    echo \"client_rx_delta=\$((b-a))\"" > "$WORK/s_clientrx" &
CPID=$!
wait $KPID $CPID
for f in k_a k_b; do scp_from "$RIG_DUT" "/tmp/$f" "$WORK/$f"; done
cat "$WORK/s_clientrx"

say "analyze (kernel arm)"
python3 - "$WORK/k_a" "$WORK/k_b" "$WORK/s_clientrx" <<'EOF' | tee "$WORK/analysis.txt"
import json, re, sys

def parse(path):
    txt = open(path).read()
    d = {"eth": {}, "cpu": {}, "wg": {}}
    for line in txt.splitlines():
        m = re.match(r"(\w+):(\d+)$", line.strip())
        if m and m.group(1).endswith(("_phy", "_buffer", "_discards_phy")) or (m and "phy" in m.group(1)):
            d["eth"][m.group(1)] = int(m.group(2)); continue
        m = re.match(r"cpu(\d+) (\d+) (\d+)$", line.strip())
        if m:
            d["cpu"][int(m.group(1))] = (int(m.group(2)), int(m.group(3))); continue
        m = re.match(r"^\s*IpInReceives (\d+)", line)
        if m:
            d["ipin"] = int(m.group(1)); continue
        m = re.match(r"^(\S{40,}\S*)\s+(\d+)\s+(\d+)$", line.strip())
        if m:
            d["wg"][m.group(1)] = (int(m.group(2)), int(m.group(3))); continue
        m = re.match(r"^(\d+\.\d+)$", line.strip())
        if m:
            d["t"] = float(m.group(1))
    jm = re.search(r"\[\s*\{.*\}\s*\]", txt, re.S)
    if jm:
        try:
            link = json.loads(jm.group(0))[0]
            d["wg0rx"] = link["stats64"]["rx"]["packets"]
            d["wg0tx"] = link["stats64"]["tx"]["packets"]
            d["wg0rxdrop"] = link["stats64"]["rx"].get("dropped", 0)
            d["wg0txdrop"] = link["stats64"]["tx"].get("dropped", 0)
        except Exception:
            pass
    return d

a, b = parse(sys.argv[1]), parse(sys.argv[2])
w = b.get("t", 0) - a.get("t", 0) or 1.0
far = int(re.search(r"client_rx_delta=(\d+)", open(sys.argv[3]).read()).group(1))

def d(k, key="eth"):
    return b[key].get(k, 0) - a[key].get(k, 0)

offered = d("rx_packets_phy")
txphy   = d("tx_packets_phy")
oob     = d("rx_out_of_buffer")
disc    = d("rx_discards_phy")
wg0rx   = b.get("wg0rx", 0) - a.get("wg0rx", 0)
wg0tx   = b.get("wg0tx", 0) - a.get("wg0tx", 0)

print(f"=== WINDOW {w:.3f}s -- KERNEL WIREGUARD DUT ===\n")
print("AGGREGATE rates/sec (the chain):")
print(f"  router RX (offered)   {offered/w:12.0f}")
print(f"  wg0 rx (decrypted)    {wg0rx/w:12.0f}")
print(f"  router tx_phy         {txphy/w:12.0f}")
print(f"  client RX (delivered) {far/w:12.0f}")
print(f"  rx_out_of_buffer      {oob/w:12.0f}   <-- SAME WINDOW")
print(f"  rx_discards_phy       {disc/w:12.0f}")
if offered:
    print(f"  DELIVERED/OFFERED: {100.0*far/offered:.2f}%")
    lost_nic = oob + disc
    print(f"  LOST AT THE NIC (pre-stack): {lost_nic/w:.0f}/s ({100.0*lost_nic/offered:.2f}%)")
    lost_sw = max(0, offered - lost_nic - wg0rx)
    print(f"  LOST IN THE STACK (arrived, never decrypted): {lost_sw/w:.0f}/s ({100.0*lost_sw/offered:.2f}%)")
busy = sum(b["cpu"][c][0] - a["cpu"][c][0] for c in b["cpu"])
idle = sum(b["cpu"][c][1] - a["cpu"][c][1] for c in b["cpu"])
if busy + idle:
    pct = 100.0 * busy / (busy + idle)
    per = [(100.0*(b["cpu"][c][0]-a["cpu"][c][0])/max(1,(b["cpu"][c][0]-a["cpu"][c][0])+(b["cpu"][c][1]-a["cpu"][c][1])), c) for c in b["cpu"]]
    per.sort(reverse=True)
    print(f"CPU: mean {pct:.1f}% busy over {len(b['cpu'])} cores, max core {per[0][0]:.1f}% (cpu{per[0][1]})")
    if offered:
        cores_busy = (busy/(busy+idle))*len(b["cpu"])
        print(f"  Mpps per busy core: {(far/w)/1e6/max(cores_busy,0.001):.3f}")
EOF

S_peer "for i in \$(seq 1 30); do pgrep -f /tmp/wgswarm >/dev/null || break; sleep 1; done; true"
scp_from "$RIG_PEER" /tmp/swarm.json "$WORK/swarm.json"
python3 - "$WORK/swarm.json" "$PER" "$N" <<'EOF'
import json, sys
doc = json.load(open(sys.argv[1])); per, n = int(sys.argv[2]), int(sys.argv[3])
t, secs = doc["total"], doc["seconds"]
asked, ach = per*n, doc["total"]["sent"]/doc["seconds"]
print(f"FLEET: sent {t['sent']} in {secs:.0f}s = {ach/1e6:.3f} M/s inner "
      f"(asked {asked/1e6:.3f} M/s, {100*ach/asked:.1f}%)"
      + ("" if ach >= 0.95*asked else "  <-- GENERATOR-BOUND"))
EOF

if [ -n "$TAG" ]; then
	for f in analysis.txt swarm.json s_clientrx k_a k_b; do
		cp "$WORK/$f" "$HERE/results/$TAG.$f" 2>/dev/null
	done
	info "saved results/$TAG.*"
fi
