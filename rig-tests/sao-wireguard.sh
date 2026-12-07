#!/usr/bin/env bash
# WireGuard over the 100 GbE wire: Teraplane's dataplane WireGuard on the DUT
# peered with KERNEL WireGuard on the far box. The far side being the reference
# implementation, configured with stock ip/wg tooling, is the whole point --
# a tunnel that only interoperates with itself proves nothing.
#
#   netns wg-lan 10.99.0.5 ─ veth ═ [DUT: 10.99.0.1 | wg0 10.9.0.1 @192.168.43.1:51820]
#        ═ eno2 VLAN 2043 (the 100G wire) ═ [sao-2 kernel wg 10.9.0.2 + 10.77.0.1]
#
# Only VLAN 2043 crosses this link, so the underlay rides it. eno2 is mlx5 with
# ONE queue: the queue planner has to give every ring a single owner, and the
# veth beside it is single-queue, so this is a functional arm and not a
# throughput arm.
#
# Usage: DUT=... PEER=... SSH="sshpass -e ssh -o ..." [BIN=/tmp/m6/teraplane.perf]
#        [RC=/tmp/m6/teractl.qa] [SOAK=150] [EV=/path] bash rig-tests/sao-wireguard.sh
#
# NEVER touches eno1: management on both boxes.
set -u
DUT=${DUT:?set DUT}; PEER=${PEER:?set PEER}
SSH=${SSH:-ssh}; BIN=${BIN:-/tmp/m6/teraplane.perf}; RC=${RC:-/tmp/m6/teractl.qa}
NIC=${NIC:-eno2}; VLAN=${VLAN:-2043}
UNDER_R=192.168.43.1; UNDER_P=192.168.43.2
TUN_R=10.9.0.1; TUN_P=10.9.0.2
LAN_R=10.99.0.1; LAN_H=10.99.0.5; PEER_NET=10.77.0.1
SOAK=${SOAK:-150}          # > 120s so the kernel's REKEY_AFTER_TIME fires mid-transfer
EV=${EV:-/tmp/qa-wg}
SOCK=/tmp/wg.sock; CONF=/tmp/wg.conf; LOG=/tmp/wg.log
case "$NIC" in eno1|*eno1*) echo "REFUSED: names management" >&2; exit 2;; esac
mkdir -p "$EV"
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }
pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }

sec "Keys and staging"
# Generated here: this workstation has wireguard-tools, the rig boxes do not.
R_PRIV=$(wg genkey); R_PUB=$(printf '%s' "$R_PRIV" | wg pubkey)
P_PRIV=$(wg genkey); P_PUB=$(printf '%s' "$P_PRIV" | wg pubkey)
echo "  router pub $R_PUB / peer pub $P_PUB" | tee "$EV/keys.txt" >/dev/null
wgbin=$(peer "command -v wg 2>/dev/null || { [ -x /tmp/m6/wg ] && echo /tmp/m6/wg; }" | tr -d '\r\n')
[ -n "$wgbin" ] || { echo "  the peer has no wg(8): copy one to /tmp/m6/wg first (it needs only libc)"; exit 2; }
ok "keys generated; peer wg(8) at $wgbin"

sec "Peer: kernel WireGuard on the far end of the wire"
peer "sudo ip link del wgk0 2>/dev/null; sudo ip link del $NIC.$VLAN 2>/dev/null
      sudo ip link add link $NIC name $NIC.$VLAN type vlan id $VLAN
      sudo ip addr add $UNDER_P/24 dev $NIC.$VLAN
      sudo ip link set $NIC.$VLAN up
      sudo ip link set $NIC up
      printf '%s\n' '$P_PRIV' | sudo tee /tmp/wgp.key >/dev/null; sudo chmod 600 /tmp/wgp.key
      sudo ip link add wgk0 type wireguard
      sudo $wgbin set wgk0 private-key /tmp/wgp.key listen-port 51821 \
          peer $R_PUB endpoint $UNDER_R:51820 \
          allowed-ips 10.9.0.0/24,10.99.0.0/24 persistent-keepalive 5
      sudo ip addr add $TUN_P/24 dev wgk0
      sudo ip link set wgk0 up
      sudo ip addr add $PEER_NET/32 dev lo 2>/dev/null
      sudo ip route add 10.99.0.0/24 dev wgk0 2>/dev/null
      ip -br addr show wgk0" >"$EV/peer-setup.txt" 2>&1
grep -q "$TUN_P" "$EV/peer-setup.txt" && ok "kernel wireguard up on the peer ($TUN_P)" \
    || { bad "peer setup: $(tail -2 "$EV/peer-setup.txt" | tr '\n' ' ')"; }

sec "DUT: LAN namespace behind the router, then the daemon"
dut "sudo pkill -9 -x $(basename "$BIN") 2>/dev/null; sleep 1
     sudo ip netns del wg-lan 2>/dev/null; sudo ip link del wglan 2>/dev/null
     sudo ip link set dev $NIC xdp off 2>/dev/null
     sudo ip netns add wg-lan
     sudo ip link add wglan type veth peer name wglan-p
     sudo ip link set wglan-p netns wg-lan
     sudo ip link set wglan up
     sudo ip netns exec wg-lan ip addr add $LAN_H/24 dev wglan-p
     sudo ip netns exec wg-lan ip link set wglan-p up
     sudo ip netns exec wg-lan ip link set lo up
     sudo ip netns exec wg-lan ip route add default via $LAN_R
     sudo ethtool -K wglan tx-vlan-offload off rx-vlan-offload off 2>/dev/null; true" >/dev/null 2>&1

conf=$(cat <<CONF
system { hostname wgdut; }
interfaces {
    $NIC { driver mlx5; queues 1;
        vlan $VLAN { address $UNDER_R/24; }
    }
    wglan { driver afpacket; address $LAN_R/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $R_PRIV;
            listen-port 51820;
            listen-address $UNDER_R;
            peer sao-two {
                public-key $P_PUB;
                endpoint $UNDER_P:51821;
                allowed-ips [ $TUN_P/32 10.77.0.0/24 ];
            }
        }
        address $TUN_R/24;
    }
}
routing { table main { route 10.77.0.0/24 { tunnel wg0; } } }
CONF
)
case "$conf" in *eno1*) echo "REFUSED: names management"; exit 2;; esac
printf '%s\n' "$conf" > "$EV/wg.conf"
printf '%s\n' "$conf" | dut "sudo tee $CONF >/dev/null"
dut "sudo sh -c 'setsid $BIN -config $CONF -socket $SOCK -state-dir \"\" -log-level info > $LOG 2>&1 < /dev/null &'" >/dev/null 2>&1
up=$(dut "for i in \$(seq 1 90); do [ -S $SOCK ] && break; sleep 0.5; done
     if [ ! -S $SOCK ]; then echo \"DAEMON-FAILED: \$(sudo tail -4 $LOG | tr '\\n' ' ')\"; exit 1; fi
     sleep 3; echo UP")
case "$up" in *UP*) ok "daemon up with a wireguard interface";;
    *) bad "$up"; echo "$up" > "$EV/daemon-fail.txt"; fail=$((fail)); finish=1;; esac
if [ "${finish:-0}" = 1 ]; then
    echo -e "\n\033[1;31mcannot continue without the daemon\033[0m"; exit 1
fi

sec "Handshake and bidirectional tunnel traffic"
# The peer's persistent-keepalive initiates; give it a moment to complete.
peer "ping -c3 -W2 $TUN_R" >"$EV/peer-ping-tunnel.txt" 2>&1
grep -qE "3 received|2 received" "$EV/peer-ping-tunnel.txt" \
    && ok "peer -> router tunnel address ($TUN_R), kernel initiates" \
    || bad "peer -> router tunnel: $(tail -2 "$EV/peer-ping-tunnel.txt" | tr '\n' ' ')"

dut "sudo $RC -socket $SOCK ping $TUN_P -count 3" >"$EV/dut-ping-tunnel.txt" 2>&1
grep -qE "3 received|2 received|bytes from" "$EV/dut-ping-tunnel.txt" \
    && ok "router -> peer tunnel address ($TUN_P), dataplane originates" \
    || bad "router -> peer tunnel: $(tail -2 "$EV/dut-ping-tunnel.txt" | tr '\n' ' ')"

sec "Routed traffic through the tunnel, both directions"
dut "sudo ip netns exec wg-lan ping -c3 -W2 $PEER_NET" >"$EV/lan-to-peernet.txt" 2>&1
grep -qE "3 received|2 received" "$EV/lan-to-peernet.txt" \
    && ok "LAN host -> peer network ($PEER_NET): the router encrypts" \
    || bad "lan -> peer network: $(tail -2 "$EV/lan-to-peernet.txt" | tr '\n' ' ')"

peer "ping -c3 -W2 -I $PEER_NET $LAN_H" >"$EV/peernet-to-lan.txt" 2>&1
grep -qE "3 received|2 received" "$EV/peernet-to-lan.txt" \
    && ok "peer network -> LAN host ($LAN_H): the router decrypts and routes" \
    || bad "peer network -> lan: $(tail -2 "$EV/peernet-to-lan.txt" | tr '\n' ' ')"

sec "On the wire: only encrypted UDP crosses the underlay"
peer "sudo timeout 12 tcpdump -ni $NIC.$VLAN -c 200 -w /tmp/wg.pcap >/dev/null 2>&1 &
      sleep 1" >/dev/null 2>&1
dut "sudo ip netns exec wg-lan ping -c5 -i0.2 -W1 $PEER_NET" >/dev/null 2>&1
peer "ping -c5 -i0.2 -W1 -I $PEER_NET $LAN_H >/dev/null 2>&1; sleep 2
      sudo pkill -x tcpdump 2>/dev/null; sleep 1
      sudo tcpdump -nr /tmp/wg.pcap 2>/dev/null | head -40" >"$EV/underlay.txt" 2>&1
grep -qE "51820|51821" "$EV/underlay.txt" && ok "underlay carries WireGuard UDP (51820/51821)" \
    || bad "no WireGuard UDP seen on the underlay"
if grep -qE "$LAN_H|$PEER_NET|10\.9\.0\.[12]" "$EV/underlay.txt"; then
    bad "PLAINTEXT inner addresses visible on the wire"
else
    ok "no plaintext inner address on the wire (lan, peer-net, tunnel all absent)"
fi

sec "State: peers, handshake, counters"
dut "sudo $RC -socket $SOCK show wireguard" >"$EV/show-wireguard.txt" 2>&1
sed -i 's/\x1b\[[0-9;]*m//g' "$EV/show-wireguard.txt" 2>/dev/null
grep -q "sao-two" "$EV/show-wireguard.txt" && ok "the peer is listed by name" \
    || bad "peer not in show wireguard: $(head -3 "$EV/show-wireguard.txt" | tr '\n' ' ')"
# `grep -i handshake` matches the column HEADER, which is an assertion that
# cannot fail. Read the peer's own row: PEER ENDPOINT HANDSHAKE(age) RX B TX B.
hs=$(awk '/sao-two/{print $3}' "$EV/show-wireguard.txt" | head -1)
case "$hs" in
    [0-9]*s|[0-9]*m*s|[0-9]*m|[0-9]*h*) ok "a handshake is recorded ($hs ago)" ;;
    *) bad "no handshake age on the peer row (got '${hs:-nothing}')" ;;
esac
# The row is: PEER ENDPOINT <age> ago <rx> B <tx> B ALLOWED-IPS -- the age and
# the byte counts each span two fields, so rx is $5 and tx is $7.
rxb=$(awk '/sao-two/{print $5}' "$EV/show-wireguard.txt" | head -1)
txb=$(awk '/sao-two/{print $7}' "$EV/show-wireguard.txt" | head -1)
[ "${rxb:-0}" -gt 0 ] 2>/dev/null && [ "${txb:-0}" -gt 0 ] 2>/dev/null \
    && ok "per-peer counters moved in both directions (rx ${rxb} B, tx ${txb} B)" \
    || bad "per-peer counters flat (rx '${rxb}' tx '${txb}')"
dut "grep -c wireguard /proc/net/dev 2>/dev/null || true; ip link show type wireguard 2>/dev/null | wc -l" >"$EV/no-kernel-wg.txt" 2>&1
[ "$(tail -1 "$EV/no-kernel-wg.txt" | tr -d ' \r')" = "0" ] \
    && ok "the DUT has no kernel wireguard device: the datapath is the dataplane" \
    || bad "a kernel wireguard device exists on the DUT"

sec "Sustained transfer across a rekey (${SOAK}s > the 120s rekey timer)"
# Age of the last handshake, in seconds, off the peer row.
hs_secs() { # <"1m24s" | "31s" | "1h2m">
    printf '%s' "$1" | awk '{ t=$0; s=0
        if (match(t, /[0-9]+h/)) { s += substr(t, RSTART, RLENGTH-1) * 3600 }
        if (match(t, /[0-9]+m/)) { s += substr(t, RSTART, RLENGTH-1) * 60 }
        if (match(t, /[0-9]+s/)) { s += substr(t, RSTART, RLENGTH-1) }
        print s }'
}
wg_age() { dut "sudo $RC -socket $SOCK show wireguard | sed 's/\x1b\[[0-9;]*m//g' | awk '/sao-two/{print \$3}' | head -1" | tr -d '\r\n'; }
HS0=$(wg_age)
peer "sudo pkill -f 'ping -f' 2>/dev/null; true" >/dev/null 2>&1
dut "sudo sh -c 'setsid ip netns exec wg-lan ping -f -s 1200 -w $SOAK $PEER_NET > /tmp/wgsoak.txt 2>&1 < /dev/null &'" >/dev/null 2>&1
sleep $((SOAK + 8))
dut "sudo pkill -x ping 2>/dev/null; sleep 1; tail -4 /tmp/wgsoak.txt" >"$EV/soak.txt" 2>&1
HS1=$(wg_age)
loss=$(grep -oE "[0-9.]+% packet loss" "$EV/soak.txt" | head -1)
echo "  soak: ${loss:-no loss line}  |  handshake before: ${HS0:-?}  after: ${HS1:-?}"
case "$loss" in
    0%*|0.0*%*) ok "sustained flood through the tunnel with $loss" ;;
    "") bad "no loss line from the soak: $(tail -2 "$EV/soak.txt" | tr '\n' ' ')" ;;
    *) bad "packet loss during the soak: $loss" ;;
esac
# If nothing rehandshook, the age after the soak is the age before it PLUS the
# soak. A younger age is a rekey, and nothing else it could be.
A0=$(hs_secs "$HS0"); A1=$(hs_secs "$HS1"); expect=$((A0 + SOAK))
echo "  handshake age: ${HS0} (${A0}s) -> ${HS1} (${A1}s); without a rekey it would read ~${expect}s"
if [ "${A1:-0}" -gt 0 ] && [ "$A1" -lt "$((expect - 20))" ]; then
    ok "the session rekeyed mid-transfer (age went backwards: ${A0}s + ${SOAK}s soak, but reads ${A1}s)"
else
    bad "no rekey observed: age ${A1}s, expected under $((expect - 20))s if it had rekeyed"
fi
dut "sudo $RC -socket $SOCK show wireguard" >"$EV/show-wireguard-after.txt" 2>&1

sec "The MTU cap is enforced, not silently clamped"
printf '%s\n' "$conf" | sed 's/address 10\.9\.0\.1\/24;/address 10.9.0.1\/24; mtu 1900;/' \
    | dut "sudo tee /tmp/wgbad.conf >/dev/null"
badout=$(dut "sudo pkill -9 -x $(basename "$BIN") 2>/dev/null; sleep 2; sudo rm -f /tmp/wgbad.sock
     sudo timeout 25 $BIN -config /tmp/wgbad.conf -socket /tmp/wgbad.sock -state-dir '' -log-level warn 2>&1 | tail -3")
echo "$badout" > "$EV/mtu-refusal.txt"
case "$badout" in
    *"too large for a wireguard"*) ok "mtu 1900 on a wireguard interface is refused, with the reason" ;;
    *) bad "mtu 1900 was not refused as expected: $(echo "$badout" | tr '\n' ' ' | cut -c1-160)" ;;
esac

sec "Teardown"
dut "sudo pkill -9 -x $(basename "$BIN") 2>/dev/null; sleep 2
     sudo ip netns del wg-lan 2>/dev/null; sudo ip link del wglan 2>/dev/null
     sudo ip link set dev $NIC xdp off 2>/dev/null; sudo rm -f $SOCK /tmp/wgbad.sock
     echo \"DUT daemons=\$(pgrep -c -x $(basename "$BIN")) netns=\$(ip netns list | wc -l) veth=\$(ip -br link show | grep -c wglan) wgdev=\$(ip link show type wireguard 2>/dev/null | wc -l)\"" \
     >"$EV/teardown-dut.txt" 2>&1
peer "sudo ip link del wgk0 2>/dev/null; sudo ip link del $NIC.$VLAN 2>/dev/null
      sudo ip addr del $PEER_NET/32 dev lo 2>/dev/null; sudo rm -f /tmp/wgp.key /tmp/wg.pcap
      echo \"PEER wgdev=\$(ip link show type wireguard 2>/dev/null | wc -l) vlan=\$(ip -br link show | grep -c $NIC\\.$VLAN) lo-extra=\$(ip -br addr show lo | grep -c $PEER_NET)\"" \
      >"$EV/teardown-peer.txt" 2>&1
cat "$EV/teardown-dut.txt" "$EV/teardown-peer.txt" | sed 's/^/  /'
grep -q "daemons=0 netns=0 veth=0 wgdev=0" "$EV/teardown-dut.txt" && ok "DUT clean" || bad "DUT not clean"
grep -q "wgdev=0 vlan=0 lo-extra=0" "$EV/teardown-peer.txt" && ok "peer clean" || bad "peer not clean"

echo -e "\n\033[1;36m== result ==\033[0m  \033[1;32m$pass\033[0m passed, \033[1;31m$fail\033[0m failed  (evidence in $EV)"
[ "$fail" -eq 0 ]
