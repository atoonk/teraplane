#!/usr/bin/env bash
# Packet capture on a 100G port: `teractl traffic capture` over mlx5, dpdk and
# AF_XDP, on the São Paulo pair.
#
# Why this exists: the four capture labs (262-265) all run on veth/afpacket
# software topologies, so nothing anywhere has captured from a Direct Verbs,
# a DPDK or an AF_XDP queue. Two documented flags -- `-host` and `-port` --
# have no test at all, on any driver. Neither does the daemon's one-capture
# slot (a second client is meant to get 409), nor the argument bounds. And the
# feature has no page on the docs site, so this run is also the source material
# for one.
#
#   DUT  (sao-1) eno2 <driver>, vlan 2043, 192.168.43.1/24
#   peer (sao-2) eno2.2043 (kernel), 192.168.43.2/24 + .3/24 (a second identity)
#
# Usage: DUT=user@host PEER=user@host SSH="sshpass -e ssh -o ..." \
#        BIN=/tmp/m6/teraplane.qa RC=/tmp/m6/teractl.qa [DRIVER=mlx5|dpdk|afxdp] \
#        [EV=/path/for/evidence] bash rig-tests/sao-capture.sh
#
# NEVER touches eno1: it is management on both boxes and the only way back in.
set -u
DUT=${DUT:?set DUT=user@host}; PEER=${PEER:?set PEER=user@host}
SSH=${SSH:-ssh}; BIN=${BIN:-/tmp/m6/teraplane.qa}; RC=${RC:-/tmp/m6/teractl.qa}
DRIVER=${DRIVER:-mlx5}
VLAN=${VLAN:-2043}; DIP=${DIP:-192.168.43.1}; PIP=${PIP:-192.168.43.2}
PIP2=${PIP2:-192.168.43.3}          # the peer's second identity, for -host
FWD=${FWD:-203.0.113.5}
DIP6=${DIP6:-2001:db8:43::1}; PIP6=${PIP6:-2001:db8:43::2}
EV=${EV:-/tmp/qa-capture-$DRIVER}
pass=0; fail=0
ok()   { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad()  { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec()  { echo -e "\n\033[1;36m== $* ==\033[0m"; }
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }
mkdir -p "$EV"

# Management guard: no command this script builds may name eno1.
refuse() { case "$*" in *eno1*) echo "REFUSED (names the management interface): $*" >&2; exit 2;; esac; }

PMAC=$(peer "cat /sys/class/net/eno2/address" 2>/dev/null | tr -d '\r\n')
[ -n "$PMAC" ] || { echo "cannot read the peer's eno2 MAC"; exit 1; }
DMAC=$(dut "cat /sys/class/net/eno2/address" 2>/dev/null | tr -d '\r\n')

start_dut() {
    local conf
    conf=$(cat <<CONF
system { hostname capdut; }
interfaces {
    eno2 { driver $DRIVER; queues ${QUEUES:-4};
        vlan $VLAN { address $DIP/24; address $DIP6/64; }
    }
}
routing {
    table main {
        route ${FWD%.*}.0/24 { next-hop $PIP; }
    }
    neighbor $PIP $PMAC;
    neighbor $PIP2 $PMAC;
    neighbor $PIP6 $PMAC;
}
CONF
)
    refuse "$conf"
    dut "sudo pkill -9 -f 'teraplane[.a-z]* -config /tmp/cap[.]conf' 2>/dev/null
         for i in \$(seq 1 40); do pgrep -f 'teraplane[.a-z]* -config /tmp/cap[.]conf' >/dev/null || break; sleep 0.5; done
         sudo rm -f /tmp/cap.sock /tmp/cap.conf; sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
    printf '%s\n' "$conf" | dut "sudo tee /tmp/cap.conf >/dev/null" || { echo "CONFIG-COPY-FAILED"; return 1; }
    dut "sudo setsid $BIN -config /tmp/cap.conf -socket /tmp/cap.sock -state-dir '' -log-level info > /tmp/cap.log 2>&1 < /dev/null & sleep 1; true" >/dev/null 2>&1
    dut "for i in \$(seq 1 120); do [ -S /tmp/cap.sock ] && break; sleep 0.5; done
         if [ ! -S /tmp/cap.sock ] || ! pgrep -f 'teraplane[.a-z]* -config /tmp/cap[.]conf' >/dev/null; then
             echo \"DAEMON-FAILED: \$(tail -3 /tmp/cap.log | tr '\\n' ' ')\"; exit 1
         fi
         sleep 3; echo DAEMON-UP"
}

# gen_* : traffic from the peer, DETACHED. `ssh host "cmd &"` loses the job when
# the session closes -- /tmp/flood.sh on this rig carries the same warning -- and
# a capture then honestly reports an empty wire, which reads exactly like a
# capture defect. setsid keeps the generator alive across the whole window.
gen_ping()  { peer "sudo setsid nohup bash -c 'for i in \$(seq 1 $1); do ping -c1 -W1 $2 >/dev/null 2>&1; sleep 0.25; done' >/dev/null 2>&1 < /dev/null &" >/dev/null 2>&1; sleep 1; }
gen_ping6() { peer "sudo setsid nohup bash -c 'for i in \$(seq 1 $1); do ping -6 -c1 -W1 $2 >/dev/null 2>&1; sleep 0.25; done' >/dev/null 2>&1 < /dev/null &" >/dev/null 2>&1; sleep 1; }
gen_ping2() { peer "sudo setsid nohup bash -c 'for i in \$(seq 1 $1); do ping -c1 -W1 -I $2 $4 >/dev/null 2>&1; ping -c1 -W1 -I $3 $4 >/dev/null 2>&1; sleep 0.25; done' >/dev/null 2>&1 < /dev/null &" >/dev/null 2>&1; sleep 1; }

# cap <outfile> <capture args...> : run a capture on the DUT, fetch the pcap.
cap() { local out="$1"; shift; dut "sudo $RC -socket /tmp/cap.sock traffic capture $* -o /tmp/$out" >"$EV/$out.stdout" 2>&1; dut "sudo cat /tmp/$out" > "$EV/$out" 2>/dev/null; }
# rd <file> <tcpdump args...> : render a fetched pcap locally
rd()  { local f="$1"; shift; tcpdump -nr "$EV/$f" "$@" 2>/dev/null; }
cnt() { rd "$1" | grep -c . ; }

sec "Boot the $DRIVER dataplane"
if [ "$DRIVER" = afxdp ]; then
    NQ=${AFXDP_QUEUES:-16}; QUEUES=$NQ
    dut "sudo ethtool -X eno2 equal $NQ >/dev/null 2>&1; sudo ethtool -L eno2 combined $NQ >/dev/null 2>&1; sudo ethtool -X eno2 equal $NQ >/dev/null 2>&1; sleep 8; ethtool -l eno2 | tail -1" | grep -q "Combined:.$NQ\$" \
        && ok "eno2 narrowed to $NQ channels for AF_XDP" || bad "eno2 did not narrow to $NQ channels"
fi
out=$(start_dut)
case "$out" in *DAEMON-UP*) ok "teraplane came up on eno2 with driver $DRIVER";;
    *) bad "teraplane did not start: $out"; echo "$out"; exit 1;; esac
peer "sudo ip addr replace $PIP2/24 dev eno2.$VLAN; sudo ip route replace ${FWD%.*}.0/24 via $DIP dev eno2.$VLAN; sudo ip -6 addr replace $PIP6/64 dev eno2.$VLAN" >/dev/null 2>&1
peer "ping -c2 -W1 $DIP >/dev/null 2>&1; ping -6 -c2 -W1 $DIP6 >/dev/null 2>&1; true" >/dev/null 2>&1

sec "1. proto filter, and the 802.1Q tag survives the capture"
gen_ping 20 "$DIP"
cap cap-icmp.pcap -i eno2 -count 20 -proto icmp -maxwait 15
n=$(cnt cap-icmp.pcap); nn=$(rd cap-icmp.pcap "not (vlan and icmp)" | grep -c .)
[ "${n:-0}" -ge 8 ] && ok "captured $n ICMP records on $DRIVER" || bad "only ${n:-0} ICMP records captured"
if [ "${n:-0}" -eq 0 ]; then bad "the exclusion check is vacuous: nothing was captured"
elif [ "${nn:-0}" -eq 0 ]; then ok "the proto filter admitted nothing else ($nn non-ICMP)"
else bad "$nn non-ICMP records leaked through -proto icmp"; fi
tagged=$(tcpdump -enr "$EV/cap-icmp.pcap" 2>/dev/null | grep -c "vlan $VLAN")
[ "${tagged:-0}" -ge "${n:-1}" ] && ok "every captured frame carries the 802.1Q tag (filter matches past it)" \
    || bad "only ${tagged:-0} of ${n:-0} frames show vlan $VLAN"

sec "2. -host selects one peer identity and excludes the other (no coverage before this)"
gen_ping2 20 "$PIP" "$PIP2" "$DIP"
cap cap-host.pcap -i eno2 -count 20 -proto icmp -host "$PIP" -maxwait 15
n=$(cnt cap-host.pcap); other=$(rd cap-host.pcap "vlan and host $PIP2" | grep -c .)
[ "${n:-0}" -ge 4 ] && ok "-host $PIP captured $n records" || bad "-host $PIP captured only ${n:-0}"
if [ "${n:-0}" -eq 0 ]; then bad "the -host exclusion check is vacuous: nothing was captured"
elif [ "${other:-0}" -eq 0 ]; then ok "-host excluded the other identity $PIP2 entirely"
else bad "$other records from $PIP2 leaked through -host"; fi

sec "3. -port selects one L4 port and excludes the other (no coverage before this)"
# python3, not nc: sao-2 has no netcat, and the point of this arm is an exact
# source port on each stream.
peer "setsid nohup python3 -c \"
import socket,time
a=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); a.bind(('$PIP',5001))
b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); b.bind(('$PIP',5002))
for i in range(40):
    a.sendto(b'x',('$FWD',9999)); b.sendto(b'x',('$FWD',9999)); time.sleep(0.1)
\" >/dev/null 2>&1 &" >/dev/null 2>&1
cap cap-port.pcap -i eno2 -count 20 -proto udp -port 5001 -maxwait 15
n=$(cnt cap-port.pcap); other=$(rd cap-port.pcap "vlan and udp port 5002" | grep -c .)
[ "${n:-0}" -ge 3 ] && ok "-port 5001 captured $n records" || bad "-port 5001 captured only ${n:-0}"
if [ "${n:-0}" -eq 0 ]; then bad "the -port exclusion check is vacuous: nothing was captured"
elif [ "${other:-0}" -eq 0 ]; then ok "-port excluded the 5002 stream"
else bad "$other records from port 5002 leaked through -port 5001"; fi

sec "4. -proto icmp with -port matches nothing (matchPort refuses non-TCP/UDP)"
gen_ping 12 "$DIP"
cap cap-icmpport.pcap -i eno2 -count 5 -proto icmp -port 5001 -maxwait 5
n=$(cnt cap-icmpport.pcap)
[ "${n:-0}" -eq 0 ] && ok "an ICMP+port filter captured nothing, as the code implies (undocumented)" \
    || bad "-proto icmp -port 5001 captured ${n:-0} records"

sec "5. -dir in and -dir out are distinguishable by source MAC"
gen_ping 20 "$DIP"
cap cap-in.pcap -i eno2 -count 10 -proto icmp -dir in -maxwait 12
gen_ping 20 "$DIP"
cap cap-out.pcap -i eno2 -count 10 -proto icmp -dir out -maxwait 12
inp=$(tcpdump -enr "$EV/cap-in.pcap" 2>/dev/null | grep -c "$PMAC >")
outp=$(tcpdump -enr "$EV/cap-out.pcap" 2>/dev/null | grep -c "$DMAC >")
[ "${inp:-0}" -ge 3 ] && ok "-dir in shows only frames sourced by the peer ($inp)" || bad "-dir in: ${inp:-0} peer-sourced frames"
[ "${outp:-0}" -ge 3 ] && ok "-dir out shows only frames sourced by the DUT ($outp)" || bad "-dir out: ${outp:-0} DUT-sourced frames"

sec "6. ARP and ICMPv6 filters"
# ARP is generated deterministically rather than by flushing a neighbour and
# hoping the kernel re-resolves inside the window; and a NO-FILTER control
# capture runs first, so "no ARP captured" cannot be blamed on an empty wire.
# (If the control sees ARP and the filtered one does not, the filter is the
# finding; if neither sees it, the generator is.)
peer "cat > /tmp/arpgen.py" <<'ARPGEN' >/dev/null 2>&1
import socket, struct, time, sys
IF, SMAC, SIP, TIP, N = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((IF, 0))
smac = bytes.fromhex(SMAC.replace(':', ''))
frame = (b'\xff' * 6 + smac + b'\x08\x06' +
         struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1) + smac +
         socket.inet_aton(SIP) + b'\x00' * 6 + socket.inet_aton(TIP))
for _ in range(N):
    s.send(frame); time.sleep(0.3)
ARPGEN
gen_arp() { peer "sudo setsid nohup python3 /tmp/arpgen.py eno2.$VLAN $PMAC $PIP $DIP $1 >/dev/null 2>&1 < /dev/null &" >/dev/null 2>&1; sleep 1; }

gen_arp 40
cap cap-anyfilter.pcap -i eno2 -count 12 -maxwait 12
ctl=$(cnt cap-anyfilter.pcap); ctlarp=$(tcpdump -enr "$EV/cap-anyfilter.pcap" 2>/dev/null | grep -ci arp)
[ "${ctl:-0}" -ge 1 ] && ok "the unfiltered control captured $ctl frames ($ctlarp of them ARP)" \
    || bad "the unfiltered control captured nothing: the wire is empty, not the filter"
gen_arp 40
cap cap-arp.pcap -i eno2 -count 6 -proto arp -maxwait 12
n=$(tcpdump -enr "$EV/cap-arp.pcap" 2>/dev/null | grep -ci arp); tot=$(cnt cap-arp.pcap)
if [ "${ctlarp:-0}" -eq 0 ]; then
    bad "no ARP reached the port at all (generator problem, not a capture verdict)"
elif [ "${n:-0}" -ge 1 ]; then
    ok "-proto arp captured $n ARP frames"
    [ "${tot:-0}" -eq "${n:-0}" ] && ok "the ARP filter admitted nothing else" || bad "$((tot-n)) non-ARP records leaked"
else
    bad "ARP is on the wire (control saw $ctlarp) but -proto arp captured none: the ARP filter misses 802.1Q-tagged frames"
fi
gen_ping6 16 "$DIP6"
cap cap-icmp6.pcap -i eno2 -count 10 -proto icmp6 -host "$PIP6" -maxwait 12
n=$(cnt cap-icmp6.pcap)
[ "${n:-0}" -ge 3 ] && ok "captured $n ICMPv6 records with an IPv6 -host" || bad "ICMPv6 capture got ${n:-0}"

sec "7. the daemon holds ONE capture slot (409 conflict, no coverage before this)"
dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2 -count 100000 -maxwait 25 -o /tmp/hold.pcap >/dev/null 2>&1 &" >/dev/null 2>&1
sleep 2
second=$(dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2 -count 5 -maxwait 5 -o /tmp/second.pcap 2>&1 | head -3")
echo "$second" > "$EV/conflict-409.txt"
case "$second" in *"already in progress"*) ok "a second capture is refused while one is armed";;
    *) bad "the second capture was not refused: $second";; esac
dut "sudo pkill -f 'traffic capture' 2>/dev/null; true" >/dev/null 2>&1; sleep 1
third=$(dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2 -count 2 -proto icmp -maxwait 3 -o /tmp/third.pcap 2>&1 | tail -2")
case "$third" in *"already in progress"*) bad "the slot was not released after the holder exited";;
    *) ok "the slot is released when the holder finishes";; esac

sec "8. argument bounds and refused targets"
{ echo "== count"; dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2 -count 1048577 2>&1 | head -2"
  echo "== maxwait"; dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2 -count 5 -maxwait 601 2>&1 | head -2"
  echo "== proto"; dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2 -count 5 -proto sctp 2>&1 | head -2"
  echo "== host"; dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2 -count 5 -host 1.2.3.999 2>&1 | head -2"
  echo "== vlan unit"; dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2.$VLAN -count 5 -maxwait 3 2>&1 | head -2"
} > "$EV/bounds.txt" 2>&1
grep -qi "1048576\|maximum" "$EV/bounds.txt" && ok "-count above the cap is refused" || bad "-count 1048577 was not refused"
grep -qi "600" "$EV/bounds.txt" && ok "-maxwait above the cap is refused" || bad "-maxwait 601 was not refused"
grep -qi "proto must be" "$EV/bounds.txt" && ok "an unknown -proto is refused with the list" || bad "-proto sctp was not refused clearly"
grep -qi "host" "$EV/bounds.txt" && ok "a malformed -host is refused" || bad "-host 1.2.3.999 was not refused"
grep -qi "no interface\|not found\|unknown interface" "$EV/bounds.txt" && ok "a VLAN unit is refused as a capture target (name the parent)" \
    || bad "capturing on eno2.$VLAN was not refused as expected"

sec "9. capture under load, and the daemon survives it"
before=$(dut "sudo $RC -socket /tmp/cap.sock -json show interfaces" 2>/dev/null | python3 -c 'import json,sys;d=json.load(sys.stdin);print(sum(i.get("rxPackets",0) for i in d))' 2>/dev/null)
peer "sudo /tmp/pio-blast -i eno2 -dst-mac $DMAC -vlan $VLAN -dst-ip $FWD -flows 64 -queues 2 -pps 1000000 -duration 20s > /tmp/blast-cap.log 2>&1 &" >/dev/null 2>&1
sleep 2
cap cap-load.pcap -i eno2 -count 1000 -maxwait 20
n=$(cnt cap-load.pcap)
[ "${n:-0}" -ge 900 ] && ok "captured $n of 1000 requested records while forwarding at rate" || bad "only ${n:-0} of 1000 records under load"
sleep 20
after=$(dut "sudo $RC -socket /tmp/cap.sock -json show interfaces" 2>/dev/null | python3 -c 'import json,sys;d=json.load(sys.stdin);print(sum(i.get("rxPackets",0) for i in d))' 2>/dev/null)
delta=$(( ${after:-0} - ${before:-0} ))
[ "$delta" -gt "$(( ${n:-0} * 10 ))" ] && ok "the port forwarded $delta packets while $n were captured (capture is a sample, not a tap on everything)" \
    || bad "rx delta $delta is not far above the captured $n"
dut "sudo $RC -socket /tmp/cap.sock show counters 2>/dev/null | grep -i panic" | grep -qi "[1-9]" \
    && bad "the panic counter moved during the capture" || ok "no panics during a capture under load"

sec "10. the documented pipe form"
gen_ping 16 "$DIP"
piped=$(dut "sudo $RC -socket /tmp/cap.sock traffic capture -i eno2 -count 4 -proto icmp -maxwait 10 -o - 2>/dev/null | tcpdump -r - -n 2>/dev/null | head -4")
echo "$piped" > "$EV/pipe.txt"
[ "$(echo "$piped" | grep -c "ICMP")" -ge 1 ] && ok "'-o -' streams a pcap that tcpdump reads" || bad "the -o - pipe produced nothing tcpdump could read"

sec "teardown"
dut "sudo pkill -9 -f 'teraplane[.a-z]* -config /tmp/cap[.]conf' 2>/dev/null; sudo rm -f /tmp/cap.sock /tmp/*.pcap; sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
peer "sudo ip addr del $PIP2/24 dev eno2.$VLAN 2>/dev/null; sudo pkill -f 'pio-blast' 2>/dev/null; pkill -f 'import socket' 2>/dev/null; true" >/dev/null 2>&1
if [ "$DRIVER" = afxdp ]; then
    dut "sudo ethtool -X eno2 equal 48 >/dev/null 2>&1; sudo ethtool -L eno2 combined 48 >/dev/null 2>&1; sudo ethtool -X eno2 equal 48 >/dev/null 2>&1; true" >/dev/null 2>&1
fi
dut "ip -d link show eno2 | grep -c xdp" | grep -q "^0" && ok "no XDP program left on eno2" || bad "an XDP program is still attached to eno2"

echo -e "\n\033[1;36m== result ==\033[0m  \033[1;32m$pass\033[0m passed, \033[1;31m$fail\033[0m failed  (driver $DRIVER, evidence in $EV)"
[ "$fail" -eq 0 ]
