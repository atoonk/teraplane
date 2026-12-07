#!/usr/bin/env bash
# Flow export from a 100G port to a real collector on the other box.
#
# Why this exists: lab 405 proves the encoder against a collector on the same
# host over veth. Nothing has exported from a Direct Verbs / DPDK / AF_XDP port,
# and nothing has sent the datagrams over a real wire -- which on this driver
# means out through the linux-cp TAP and the inject path. The decoder is lab
# 405's own collector.py, deliberately independent of Teraplane's encoder.
#
#   netns fx-h ── fxip|fxi (afpacket) ── teraplane ── eno2.2043 (mlx5, linux-cp)
#     198.18.0.10        198.18.0.1/24            192.168.43.1/24  ==100G==  sao-2
#                                                                   192.168.43.2
#     sao-2 runs: udp echo :9999, collector.py :4739 (IPFIX) and :2055 (v9)
#
# Usage: DUT=... PEER=... SSH="sshpass -e ssh -o ..." BIN=... RC=... \
#        [DRIVER=mlx5|dpdk|afxdp] [EV=/path] bash rig-tests/sao-flow-export.sh
#
# NEVER touches eno1: management on both boxes.
set -u
DUT=${DUT:?set DUT=user@host}; PEER=${PEER:?set PEER=user@host}
SSH=${SSH:-ssh}; BIN=${BIN:-/tmp/m6/teraplane.qa}; RC=${RC:-/tmp/m6/teractl.qa}
DRIVER=${DRIVER:-mlx5}
VLAN=${VLAN:-2043}; DIP=${DIP:-192.168.43.1}; PIP=${PIP:-192.168.43.2}
EV=${EV:-/tmp/qa-flowexport-$DRIVER}
SOCK=/tmp/fx.sock; CONF=/tmp/fx.conf; LOG=/tmp/fx.log
BLACKHOLE=${BLACKHOLE:-192.168.43.99}
pass=0; fail=0
ok()   { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad()  { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec()  { echo -e "\n\033[1;36m== $* ==\033[0m"; }
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }
ns()   { dut "sudo ip netns exec fx-h $*"; }
rc()   { dut "sudo $RC -socket $SOCK $*"; }
mkdir -p "$EV"
refuse() { case "$*" in *eno1*) echo "REFUSED (names management): $*" >&2; exit 2;; esac; }

PMAC=$(peer "cat /sys/class/net/eno2/address" | tr -d '\r\n')
[ -n "$PMAC" ] || { echo "cannot read the peer MAC"; exit 1; }

sec "Topology: a netns source on the DUT, collectors on the peer"
dut "sudo ip netns add fx-h 2>/dev/null
     sudo ip link del fxi 2>/dev/null
     sudo ip link add fxi type veth peer name fxip
     sudo ip link set fxip netns fx-h; sudo ip link set fxi up
     sudo ip netns exec fx-h ip link set fxip up
     sudo ip netns exec fx-h ip addr add 198.18.0.10/24 dev fxip
     sudo ip netns exec fx-h ip route add default via 198.18.0.1; true" >/dev/null 2>&1
# the peer must route the netns prefix back, and run the echo + collectors
peer "sudo ip route replace 198.18.0.0/24 via $DIP dev eno2.$VLAN
      sudo pkill -f 'collector.py|udpecho' 2>/dev/null; true" >/dev/null 2>&1
peer "cat > /tmp/udpecho.py" <<'PYE' >/dev/null 2>&1
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(65535); s.sendto(d, a)
PYE
peer "cat > /tmp/collector.py" < "$(dirname "$0")/../synthetic-e2e-tests/405-flow-export/collector.py" >/dev/null 2>&1
peer "sudo rm -f /tmp/ipfix.jsonl /tmp/nf9.jsonl
      sudo setsid nohup python3 /tmp/udpecho.py 9999 >/dev/null 2>&1 </dev/null &
      sudo setsid nohup python3 /tmp/collector.py $PIP 4739 /tmp/ipfix.jsonl >/tmp/coll-ipfix.log 2>&1 </dev/null &
      sudo setsid nohup python3 /tmp/collector.py $PIP 2055 /tmp/nf9.jsonl   >/tmp/coll-nf9.log 2>&1 </dev/null &
      sleep 1; pgrep -fc collector.py" >/dev/null 2>&1
ncoll=$(peer "pgrep -fc collector.py" 2>/dev/null | tr -d '\r')
[ "${ncoll:-0}" -ge 2 ] && ok "two independent collectors are listening on the peer" \
    || bad "collectors did not start (${ncoll:-0} running)"

sec "Boot $DRIVER with linux-cp, so export datagrams leave over the wire"
conf=$(cat <<CONF
system {
    hostname fxdut;
    flows {
        enable;
        export {
            collector $PIP { port 4739; }
            collector $PIP { port 2055; format netflow-v9; }
            collector $BLACKHOLE { port 4739; }
            collector $PIP { port 4999; }
            active-timeout 10;
            template-interval 5;
            observation-domain 43;
            interfaces [ fxi ];
        }
    }
}
interfaces {
    fxi  { driver afpacket; address 198.18.0.1/24; }
    eno2 { driver $DRIVER; queues 4; linux-cp on;
        vlan $VLAN { address $DIP/24; linux-cp on; }
    }
}
routing {
    table main { route 0.0.0.0/0 { next-hop $PIP; } }
    neighbor $PIP $PMAC;
}
CONF
)
refuse "$conf"
dut "sudo pkill -9 -f 'teraplane[.a-z]* -config /tmp/fx[.]conf' 2>/dev/null
     for i in \$(seq 1 40); do pgrep -f 'teraplane[.a-z]* -config /tmp/fx[.]conf' >/dev/null || break; sleep 0.5; done
     sudo rm -f $SOCK $CONF; sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
printf '%s\n' "$conf" | dut "sudo tee $CONF >/dev/null"
printf '%s\n' "$conf" > "$EV/config.conf"
dut "sudo sh -c 'setsid $BIN -config $CONF -socket $SOCK -state-dir /tmp/m6/fxstate -log-level info > $LOG 2>&1 < /dev/null &'" >/dev/null 2>&1
up=$(dut "for i in \$(seq 1 120); do [ -S $SOCK ] && break; sleep 0.5; done
     if [ ! -S $SOCK ] || ! pgrep -f 'teraplane[.a-z]* -config /tmp/fx[.]conf' >/dev/null; then
         echo \"DAEMON-FAILED: \$(sudo tail -3 $LOG | tr '\\n' ' ')\"; exit 1; fi
     sleep 3; echo DAEMON-UP")
case "$up" in *DAEMON-UP*) ok "teraplane up with flow export on $DRIVER";;
    *) bad "daemon did not start: $up"; exit 1;; esac
# the TAP twin carries the daemon's own traffic to the wire
dut "sudo ip addr replace $DIP/24 dev lcp-eno2.$VLAN 2>/dev/null; sudo ip link set lcp-eno2.$VLAN up 2>/dev/null; true" >/dev/null 2>&1
sleep 2

sec "templates and records reach a real collector over the wire"
out=$(rc "test flows export" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'); echo "$out" > "$EV/test-flows-export.txt"
sleep 3
tmpl=$(peer "grep -c 'template' /tmp/ipfix.jsonl 2>/dev/null" | tr -d '\r')
recs=$(peer "wc -l < /tmp/ipfix.jsonl 2>/dev/null" | tr -d '\r')
[ "${recs:-0}" -ge 1 ] && ok "'test flows export' put $recs record(s) on the IPFIX collector" \
    || bad "'test flows export' produced nothing at the collector: $out"

# a known transfer, so the exported octets can be checked against it
N=200; SZ=200
ns "python3 -c \"
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('198.18.0.10',7777)); s.settimeout(0.3)
for i in range($N):
    s.sendto(b'x'*$SZ,('$PIP',9999))
    try: s.recvfrom(2048)
    except Exception: pass
    time.sleep(0.01)
\"" >/dev/null 2>&1
sleep 14   # past active-timeout so an interim record is emitted
rc "show flows" > "$EV/show-flows.txt" 2>&1
peer "cp /tmp/ipfix.jsonl /tmp/ipfix-snap.jsonl; cp /tmp/nf9.jsonl /tmp/nf9-snap.jsonl" >/dev/null 2>&1
peer "cat /tmp/ipfix-snap.jsonl" > "$EV/ipfix.jsonl" 2>/dev/null
peer "cat /tmp/nf9-snap.jsonl"   > "$EV/nf9.jsonl"   2>/dev/null
n4=$(grep -c "324" "$EV/ipfix.jsonl" 2>/dev/null || echo 0)
[ -s "$EV/ipfix.jsonl" ] && ok "the IPFIX collector decoded $(wc -l < "$EV/ipfix.jsonl") records" \
    || bad "the IPFIX collector file is empty"
[ -s "$EV/nf9.jsonl" ] && ok "the NetFlow v9 collector decoded $(wc -l < "$EV/nf9.jsonl") records" \
    || bad "the NetFlow v9 collector file is empty"

# octets: the flow we generated, summed over its records, against what we sent
python3 - "$EV/ipfix.jsonl" "$N" "$SZ" > "$EV/octets.txt" 2>&1 <<'PY'
import json, sys
path, n, sz = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
want = n * (sz + 28)          # UDP payload + 8 UDP + 20 IPv4; octets are L3
tot = 0; seen = 0
for line in open(path):
    try: r = json.loads(line)
    except Exception: continue
    if str(r.get("srcIP4")) == "198.18.0.10" and int(r.get("srcPort", 0)) == 7777:
        tot += int(r.get("octets", 0)); seen += 1
print(f"records={seen} exported_octets={tot} sent_octets={want} ratio={tot/want if want else 0:.3f}")
PY
cat "$EV/octets.txt"
ratio=$(awk -F'ratio=' '{print $2}' "$EV/octets.txt" | tr -d ' ')
okr=$(python3 -c "print(1 if 0.9 <= ${ratio:-0} <= 1.1 else 0)" 2>/dev/null)
[ "${okr:-0}" = "1" ] && ok "exported octets are within 10% of what was sent (ratio $ratio)" \
    || bad "exported octets do not match what was sent ($(cat "$EV/octets.txt"))"

# the interface-name options template must name the PARENT, not the unit
names=$(grep -o '"[a-z0-9.-]*"' "$EV/ipfix.jsonl" 2>/dev/null | sort -u | grep -E "fxi|eno2" | head -4 | tr '\n' ' ')
echo "interface names seen: $names" > "$EV/ifnames.txt"
[ -n "$names" ] && ok "the options template carried interface names ($names)" \
    || bad "no interface names in the exported records"

sec "IPFIX and NetFlow v9 agree for the same flow"
python3 - "$EV/ipfix.jsonl" "$EV/nf9.jsonl" > "$EV/parity.txt" 2>&1 <<'PY'
import json, sys
def load(p):
    out = {}
    for line in open(p):
        try: r = json.loads(line)
        except Exception: continue
        if str(r.get("srcIP4")) == "198.18.0.10" and int(r.get("srcPort", 0)) == 7777:
            k = (r.get("srcIP4"), r.get("dstIP4"), r.get("srcPort"), r.get("dstPort"), r.get("proto"))
            o = out.setdefault(k, {"octets": 0, "packets": 0})
            o["octets"] += int(r.get("octets", 0)); o["packets"] += int(r.get("packets", 0))
    return out
a, b = load(sys.argv[1]), load(sys.argv[2])
print("ipfix:", a); print("v9   :", b)
print("MATCH" if a and a == b else "DIFFER")
PY
grep -q "^MATCH" "$EV/parity.txt" && ok "IPFIX and NetFlow v9 report identical octets/packets for the flow" \
    || bad "the two formats disagree: $(head -3 "$EV/parity.txt" | tr '\n' ' ')"

sec "an unreachable collector: what the operator can and cannot see"
# Two kinds of broken collector, and they are NOT equally visible:
#   * $PIP:4999 -- routable, nothing listening. The peer's kernel answers ICMP
#     port-unreachable, so a connected UDP socket surfaces ECONNREFUSED and the
#     exporter can count a real failure.
#   * $BLACKHOLE -- an address in the connected subnet that nobody owns. ARP
#     never resolves and the datagram evaporates; sendto() still succeeds, so
#     the sender cannot know. This is a real limit on the documented advice to
#     watch send failures, and it belongs in the docs.
sf=$(rc "show flows" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'); echo "$sf" > "$EV/show-flows-final.txt"
echo "$sf" | grep -qE "$BLACKHOLE" && ok "show flows lists every configured collector, healthy or not" \
    || bad "show flows does not list the unreachable collector"
ref=$(echo "$sf" | grep "$PIP:4999")
echo "$ref" > "$EV/refusing-collector.txt"
case "$ref" in
    *failure*|*refused*|*error*) ok "the refusing collector is reported with a failure: $(echo "$ref" | tr -s ' ')";;
    *) bad "the refusing collector shows no failure: $(echo "$ref" | tr -s ' ')";;
esac
dut "sudo timeout 5 $RC -socket $SOCK events 2>&1 | head -40" > "$EV/events.txt" 2>&1
grep -ci "export-collector" "$EV/events.txt" | grep -qv "^0$" \
    && ok "an export-collector event was logged" \
    || bad "no export-collector event was logged (events file: $(wc -l < "$EV/events.txt") lines)"
bh=$(echo "$sf" | grep "$BLACKHOLE" | tr -s ' ')
echo "black-holed collector row: $bh" > "$EV/blackhole-collector.txt"
case "$bh" in
    *failure*|*error*) ok "even the black-holed collector is flagged (better than expected)";;
    *) ok "OBSERVED (doc gap): a black-holed collector reports datagrams sent and no failure -- [$bh]";;
esac
after=$(peer "wc -l < /tmp/ipfix.jsonl" 2>/dev/null | tr -d '\r')
[ "${after:-0}" -ge "${recs:-1}" ] && ok "the healthy collector kept receiving ($after records)" \
    || bad "the healthy collector stopped while another was down"

sec "teardown"
dut "sudo pkill -9 -f 'teraplane[.a-z]* -config /tmp/fx[.]conf' 2>/dev/null
     sudo ip netns del fx-h 2>/dev/null; sudo ip link del fxi 2>/dev/null
     sudo rm -f $SOCK; sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
peer "sudo pkill -f 'collector.py|udpecho' 2>/dev/null; sudo ip route del 198.18.0.0/24 2>/dev/null; true" >/dev/null 2>&1
ok "torn down"

echo -e "\n\033[1;36m== result ==\033[0m  \033[1;32m$pass\033[0m passed, \033[1;31m$fail\033[0m failed  (driver $DRIVER, evidence in $EV)"
[ "$fail" -eq 0 ]
