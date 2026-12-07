#!/usr/bin/env bash
# mlx5 cross-wire functional tests: two 100G boxes, eno2 to eno2.
#
# The synthetic-e2e suite proves behaviour on veth pairs with afpacket/afxdp.
# It says NOTHING about mlx5, because mlx5 needs a physical port and the suite
# has none -- yet mlx5 via packetio is the datapath this product is betting its
# performance on. This closes that gap: the same properties (local delivery,
# routed forwarding, ACLs, linux-cp punt/inject), asserted over the wire on the
# real driver, at a functional rather than a throughput level.
#
#   DUT  (sao-1) eno2 mlx5, vlan 2043, 192.168.43.1/24  -- teraplane built -tags mlx5
#   peer (sao-2) eno2.2043 (kernel), 192.168.43.2/24    -- ping/tcpdump only
#
# Usage: DUT=user@host PEER=user@host [SSH="sshpass -p pw ssh -o ..."] \
#        BIN=/path/to/teraplane-mlx5 RC=/path/to/teractl rig-tests/mlx5-crosswire.sh
#
# DRIVER=dpdk runs the same suite over `driver dpdk` (a binary built with
# -tags dpdk): on this ConnectX card DPDK's mlx5 PMD is bifurcated, so eno2
# keeps its kernel netdev and the linux-cp section applies unchanged. The
# backend assertion then expects packetio's dpdk backend, not its mlx5 one.
#
# NEVER touches eno1: it is management on both boxes and the only way back in.
set -u
DUT=${DUT:?set DUT=user@host}; PEER=${PEER:?set PEER=user@host}
SSH=${SSH:-ssh}; BIN=${BIN:-/tmp/m6/teraplane.xwire}; RC=${RC:-/tmp/m6/teractl.xwire}
DRIVER=${DRIVER:-mlx5}
VLAN=${VLAN:-2043}; DIP=${DIP:-192.168.43.1}; PIP=${PIP:-192.168.43.2}
FWD=${FWD:-203.0.113.5}
DIP6=${DIP6:-2001:db8:43::1}; PIP6=${PIP6:-2001:db8:43::2}; FWD6=${FWD6:-2001:db8:113::5}
pass=0; fail=0
ok()   { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad()  { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec()  { echo -e "\n\033[1;36m== $* ==\033[0m"; }
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }

PMAC=$(peer "cat /sys/class/net/eno2/address" 2>/dev/null | tr -d '\r\n')
[ -n "$PMAC" ] || { echo "cannot read the peer's eno2 MAC"; exit 1; }

# start_dut <parent-attrs> <vlan-attrs> <extra-stanza>
# The config is built HERE and piped over, rather than written by a heredoc
# nested inside the quoted ssh command: that nesting silently produced no file
# at all, and the only symptom was an empty error.
start_dut() {
    local conf
    conf=$(cat <<CONF
system { hostname mlx5dut; }
$3
interfaces {
    eno2 { driver $DRIVER; $1 vlan $VLAN { address $DIP/24; address $DIP6/64; $2 } }
}
routing {
    table main {
        route ${FWD%.*}.0/24 { next-hop $PIP; }
        route ${FWD6%::*}::/64 { next-hop $PIP6; }
    }
    neighbor $PIP $PMAC;
    neighbor $PIP6 $PMAC;
}
CONF
)
    # WAIT for the previous daemon to actually leave, rather than assuming a
    # fixed sleep is enough: it holds the mlx5 device (promiscuous Direct Verbs
    # steering) until it exits, and a successor that starts too early comes up
    # tens of seconds late. `pgrep -f` is given a pattern that cannot match the
    # shell running it -- otherwise it matches itself and reports the daemon
    # alive forever.
    dut "sudo pkill -9 -f 'teraplane[.a-z]* -config /tmp/xw[.]conf' 2>/dev/null
         for i in \$(seq 1 40); do pgrep -f 'teraplane[.a-z]* -config /tmp/xw[.]conf' >/dev/null || break; sleep 0.5; done
         sudo rm -f /tmp/xw.sock /tmp/xw.conf; sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
    # sudo tee, not `cat >`: the daemon REWRITES its config file canonically and
    # it ends up root-owned, so a plain redirect as the login user fails
    # silently and the next run quietly boots the previous run's config -- which
    # once looked exactly like "the ACL is not enforced".
    printf '%s\n' "$conf" | dut "sudo tee /tmp/xw.conf >/dev/null" || { echo "CONFIG-COPY-FAILED"; return 1; }
    dut "sudo setsid $BIN -config /tmp/xw.conf -socket /tmp/xw.sock -state-dir '' -log-level info > /tmp/xw.log 2>&1 < /dev/null & sleep 1; true" >/dev/null 2>&1
    dut "for i in \$(seq 1 120); do [ -S /tmp/xw.sock ] && break; sleep 0.5; done
         # BOTH checks: a stale socket file from a previous run satisfied the
         # socket test on its own, which made a dead daemon look healthy and
         # turned a 100%-loss ping into a bogus 'the ACL worked'.
         if [ ! -S /tmp/xw.sock ] || ! pgrep -f 'teraplane[.a-z]* -config /tmp/xw[.]conf' >/dev/null; then
             echo \"DAEMON-FAILED: \$(tail -2 /tmp/xw.log | tr '\\n' ' ')\"; exit 1
         fi
         sleep 3; echo DAEMON-UP"
}

sec "Boot the $DRIVER dataplane"
if [ "$DRIVER" = afxdp ]; then
    # The daemon binds one AF_XDP socket per worker and narrows the NIC's
    # channel count to match; on the CX6 that SCHANNELS fails (EINVAL) while
    # the RSS indirection table still names a higher queue, which a dpdk or
    # mlx5 run before this one leaves behind. The proven order is -X, -L, -X
    # (ethtool prints the refusal on stderr and exits 0, hence the readback).
    NQ=${AFXDP_QUEUES:-16}
    dut "sudo ethtool -X eno2 equal $NQ >/dev/null 2>&1; sudo ethtool -L eno2 combined $NQ >/dev/null 2>&1; sudo ethtool -X eno2 equal $NQ >/dev/null 2>&1; sleep 8
         ethtool -l eno2 | tail -1" | grep -q "Combined:.$NQ\$" \
        && ok "eno2 narrowed to $NQ channels for AF_XDP" || bad "eno2 did not narrow to $NQ channels: $(dut "ethtool -l eno2 | tail -1")"
fi
out=$(start_dut "" "" "")
case "$out" in *DAEMON-UP*) ok "teraplane came up on eno2 with driver $DRIVER";;
                *) bad "teraplane did not start: $out"; echo "$out"; exit 1;; esac
if [ "$DRIVER" = afxdp ]; then
    # The AF_XDP adapter does not log a backend= line; the kernel is the
    # witness: a bound XSK leaves an xdp program on the netdev.
    dut "ip -d link show eno2" | grep -q 'xdp' \
        && ok "an XDP program is attached to eno2 (AF_XDP sockets are bound)" \
        || bad "no XDP program on eno2 -- the port is not on AF_XDP: $(dut "ip -d link show eno2 | head -3 | tr '\\n' ' '")"
else
    dut "grep -a -o 'backend=$DRIVER' /tmp/xw.log | head -1" | grep -q "$DRIVER" \
        && ok "the port really is the $DRIVER backend (not a fallback)" \
        || bad "backend is not $DRIVER -- the binary may lack -tags $DRIVER"
fi
if [ "$DRIVER" = dpdk ]; then
    # The PMD must be the bifurcated mlx5 one with the netdev still there;
    # anything else and the linux-cp section below is testing a different
    # product.
    dut "grep -a 'dpdk via packetio' /tmp/xw.log | head -1" | grep 'driver=mlx5_pci' | grep -q 'coexists=true' \
        && ok "the PMD is mlx5_pci and the kernel keeps eno2 (bifurcation)" \
        || bad "unexpected PMD/coexistence: $(dut "grep -a 'dpdk via packetio' /tmp/xw.log | head -1 | cut -c1-200")"
fi

sec "A. the dataplane answers for its own address (ARP + ICMP)"
peer "sudo ip neigh flush dev eno2.$VLAN 2>/dev/null; ping -c4 -i0.3 -W2 $DIP" >/dev/null 2>&1 \
    && ok "peer pings the mlx5 interface address" || bad "peer cannot ping $DIP"
peer "ip neigh show $DIP dev eno2.$VLAN" 2>/dev/null | grep -qE "lladdr .* (REACHABLE|STALE|DELAY)" \
    && ok "ARP resolved through the mlx5 datapath" || bad "no ARP entry for $DIP"

sec "B. routed forwarding back out the wire"
# Captured on the PARENT with -Q in: on the VLAN device the kernel showed
# nothing inbound even though the frames were arriving, and a capture without
# -Q in counts the peer's OWN transmissions and reads as a false pass.
peer "sudo ip route replace ${FWD%.*}.0/24 via $DIP dev eno2.$VLAN" >/dev/null 2>&1
peer "sudo timeout 10 tcpdump -i eno2 -n -e -Q in 'host $FWD' > /tmp/xw-fwd.txt 2>&1" &
sleep 2; peer "ping -c4 -i0.3 -W1 $FWD" >/dev/null 2>&1; sleep 8
n=$(peer "grep -c '$FWD' /tmp/xw-fwd.txt" 2>/dev/null | tr -d '\r')
[ "${n:-0}" -ge 3 ] && ok "the DUT forwarded to the static next-hop ($n frames back on the wire)" \
                    || bad "no forwarded frames returned (got ${n:-0})"
peer "grep -q 'vlan $VLAN' /tmp/xw-fwd.txt" 2>/dev/null \
    && ok "the 802.1Q tag survives mlx5 egress" || bad "forwarded frames lost the VLAN tag"

sec "C. IPv6 over the wire: ND, routed forwarding, and link-local scope"
# The same two properties as A and B for the other family, then the scope
# rule: a link-local source or destination, and any multicast destination,
# must not be forwarded even though a route covers it. A host never routes
# fe80:: itself, so those frames are built by hand (send6.py) with the DUT's
# MAC as their destination, exactly as a misbehaving or spoofing host would.
DMAC=$(dut "cat /sys/class/net/eno2/address" 2>/dev/null | tr -d '\r\n')
peer "sudo ip -6 addr replace $PIP6/64 dev eno2.$VLAN nodad; sudo ip -6 route replace ${FWD6%::*}::/64 via $DIP6 dev eno2.$VLAN" >/dev/null 2>&1
peer "sudo ip -6 neigh flush dev eno2.$VLAN 2>/dev/null; ping -6 -c4 -i0.3 -W2 $DIP6" >/dev/null 2>&1 \
    && ok "peer pings the $DRIVER interface's IPv6 address" || bad "peer cannot ping $DIP6"
peer "ip -6 neigh show $DIP6 dev eno2.$VLAN" 2>/dev/null | grep -qE "lladdr .* (REACHABLE|STALE|DELAY)" \
    && ok "ND resolved through the $DRIVER datapath" || bad "no ND entry for $DIP6"
PLL=$(peer "ip -6 addr show dev eno2.$VLAN scope link" 2>/dev/null | sed -n 's/.*inet6 \([^/]*\).*/\1/p' | head -1 | tr -d '\r')
got=$(peer "ping -6 -c6 -i0.3 -W1 -I $PLL%eno2.$VLAN $DIP6 2>&1 | grep -c 'bytes from $DIP6'" 2>/dev/null | tr -d '\r')
[ "${got:-0}" -ge 2 ] && ok "the DUT answers a peer speaking from its link-local $PLL ($got replies)" \
                      || bad "no replies to the link-local source $PLL (${got:-0})"
# The DUT's own link-local: fe80:: + the EUI-64 of eno2's MAC, on the VLAN
# unit (a unit shares its port's MAC and therefore its link-local), listed
# by show interfaces and answered on the wire. The peer's kernel keeps its
# own copy of the same address on eno2 when the driver leaves the netdev
# alive (afpacket, bifurcated mlx5), so replies can arrive twice; count the
# DUT's, not the exit status.
DLL=$(python3 -c "
import ipaddress; m=bytes.fromhex('$DMAC'.replace(':',''))
print(ipaddress.IPv6Address(bytes([0xfe,0x80,0,0,0,0,0,0,m[0]^2,m[1],m[2],0xff,0xfe,m[3],m[4],m[5]])).compressed)")
dut "sudo $RC -socket /tmp/xw.sock -json show interfaces" 2>/dev/null | grep -q "\"$DLL/64\"" \
    && ok "show interfaces lists the DUT's link-local $DLL/64 (from MAC $DMAC)" \
    || bad "show interfaces does not list $DLL/64: $(dut "sudo $RC -socket /tmp/xw.sock -json show interfaces" 2>/dev/null | grep -o '"addresses":\[[^]]*\]' | tr '\n' ' ')"
got=$(peer "sudo ip -6 neigh flush dev eno2.$VLAN 2>/dev/null; ping -6 -c4 -i0.3 -W1 $DLL%eno2.$VLAN 2>&1 | grep -c 'bytes from $DLL'" 2>/dev/null | tr -d '\r')
[ "${got:-0}" -ge 2 ] && ok "the peer pings the DUT's link-local $DLL ($got replies: ND and echo answered for it)" \
                      || bad "no replies from the DUT's link-local $DLL (${got:-0})"
scp_send6() { printf '%s\n' "$SEND6" | peer "cat > /tmp/xw-send6.py"; }
SEND6=$(cat <<'PY'
import socket, struct, sys, ipaddress, fcntl
iface, dstmac, src, dst = sys.argv[1:5]; n = int(sys.argv[5]) if len(sys.argv) > 5 else 3
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0); s.bind((iface, 0))
srcmac = fcntl.ioctl(s.fileno(), 0x8927, struct.pack('256s', iface.encode()))[18:24]
sa, da = ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed
def csum(b):
    if len(b) % 2: b += b'\0'
    t = sum(struct.unpack('!%dH' % (len(b)//2), b))
    while t >> 16: t = (t & 0xffff) + (t >> 16)
    return (~t) & 0xffff
for i in range(n):
    icmp = struct.pack('!BBHHH', 128, 0, 0, 0x4242, i) + b'teraplane-scope'
    ph = sa + da + struct.pack('!IxxxB', len(icmp), 58)
    icmp = icmp[:2] + struct.pack('!H', csum(ph + icmp)) + icmp[4:]
    ip6 = struct.pack('!IHBB', 0x60000000, len(icmp), 58, 64) + sa + da
    s.send(bytes.fromhex(dstmac.replace(':', '')) + srcmac + b'\x86\xdd' + ip6 + icmp)
PY
)
scp_send6
ll0=$(dut "sudo $RC -socket /tmp/xw.sock show counters" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="link-local-scope"{print $3+0}')
mc0=$(dut "sudo $RC -socket /tmp/xw.sock show counters" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="multicast-not-routed"{print $3+0}')
peer "sudo timeout 12 tcpdump -i eno2 -n -e -Q in 'ip6 and (host $FWD6 or host fe80::dead or dst host ff02::1 or src host fe80::beef)' > /tmp/xw-fwd6.txt 2>&1" &
sleep 2
peer "ping -6 -c4 -i0.3 -W1 $FWD6" >/dev/null 2>&1
peer "sudo python3 /tmp/xw-send6.py eno2.$VLAN $DMAC $PIP6 fe80::dead 3; sudo python3 /tmp/xw-send6.py eno2.$VLAN $DMAC fe80::beef $FWD6 3; sudo python3 /tmp/xw-send6.py eno2.$VLAN $DMAC $PIP6 ff02::1 3" >/dev/null 2>&1
sleep 9
n=$(peer "grep -c '> $FWD6' /tmp/xw-fwd6.txt" 2>/dev/null | tr -d '\r')
[ "${n:-0}" -ge 3 ] && ok "the DUT forwarded IPv6 to the static next-hop ($n frames back on the wire)" \
                    || bad "no forwarded IPv6 frames returned (got ${n:-0})"
for pat in "fe80::dead" "fe80::beef" "> ff02::1"; do
    c=$(peer "grep -c -- '$pat' /tmp/xw-fwd6.txt" 2>/dev/null | tr -d '\r')
    [ "${c:-0}" -eq 0 ] && ok "nothing addressed $pat came back out the wire" \
                        || bad "$pat was forwarded ($c frames): link-local/multicast left its link"
done
ll1=$(dut "sudo $RC -socket /tmp/xw.sock show counters" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="link-local-scope"{print $3+0}')
mc1=$(dut "sudo $RC -socket /tmp/xw.sock show counters" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="multicast-not-routed"{print $3+0}')
[ "${ll1:-0}" -ge $((${ll0:-0}+6)) ] && ok "the 6 link-local probes were counted as link-local-scope (${ll0:-0} -> ${ll1:-0})" \
                                     || bad "link-local-scope did not count the probes (${ll0:-0} -> ${ll1:-0})"
[ "${mc1:-0}" -ge $((${mc0:-0}+3)) ] && ok "the 3 ff02::1 probes were counted as multicast-not-routed (${mc0:-0} -> ${mc1:-0})" \
                                     || bad "multicast-not-routed did not count the probes (${mc0:-0} -> ${mc1:-0})"

sec "D. an ingress ACL is enforced on the mlx5 path, and can be lifted live"
out=$(start_dut "" "ingress-acl noping;" \
  "acl { filter noping { term drop-ping { protocol icmp; icmp-type 8; action deny; } term allow { action permit; } } }")
case "$out" in *DAEMON-UP*) : ;; *) bad "daemon with ACL did not start: $out";; esac
peer "ping -c3 -i0.3 -W1 $DIP" >/dev/null 2>&1 && bad "ICMP passed a deny-ICMP ACL" \
                                               || ok "ICMP is denied while the ACL is applied"
# A drop proves nothing on its own (a dead daemon drops everything too): the
# per-term counter is what shows the ACL did it.
dut "sudo $RC -socket /tmp/xw.sock show acl" 2>/dev/null | grep -qE "drop-ping .* deny +[1-9]" \
    && ok "the drop-ping term counted the hits" || bad "no ACL hits recorded -- something else dropped them"
dut "sudo $RC -socket /tmp/xw.sock delete interfaces eno2 vlan $VLAN ingress-acl noping >/dev/null 2>&1
     sudo $RC -socket /tmp/xw.sock commit" 2>/dev/null | grep -q "commit complete" \
    && ok "the ACL is removed by a live commit" || bad "live commit failed"
peer "ping -c3 -i0.3 -W1 $DIP" >/dev/null 2>&1 \
    && ok "forwarding recovers after the ACL is lifted" || bad "still dropping after the ACL was removed"

sec "E. linux-cp punt/inject over mlx5"
# A VLAN's TAP stacks on the parent's TAP, so linux-cp is needed on BOTH.
out=$(start_dut "linux-cp on;" "linux-cp on;" "")
case "$out" in *DAEMON-UP*) : ;; *) bad "daemon with linux-cp did not start: $out";; esac
dut "ip -br addr show lcp-eno2.$VLAN" 2>/dev/null | grep -q "$DIP" \
    && ok "the stacked TAP lcp-eno2.$VLAN carries the mirrored address" \
    || bad "no TAP address mirror"
# The subnet must route out the TAP. A stray root-namespace device owning this
# prefix sends the kernel's REPLY somewhere else: ARP still resolves (it is
# answered per-interface) and the ping fails with every punt counter healthy.
dut "ip route show $DIP/24 2>/dev/null | head -1" 2>/dev/null | grep -q "lcp-eno2" \
    && ok "the root namespace routes the subnet out the TAP" \
    || bad "another device owns this subnet in the root namespace -- check 'ip route get $PIP'"
rx0=$(dut "cat /sys/class/net/lcp-eno2/statistics/rx_packets" 2>/dev/null | tr -d '\r')
tx0=$(dut "cat /sys/class/net/lcp-eno2/statistics/tx_packets" 2>/dev/null | tr -d '\r')
peer "sudo ip neigh flush dev eno2.$VLAN 2>/dev/null; ping -c4 -i0.3 -W2 $DIP" >/dev/null 2>&1 \
    && ok "the peer is answered by the DUT's Linux stack across mlx5" \
    || bad "no reply through the punt/inject path"
rx1=$(dut "cat /sys/class/net/lcp-eno2/statistics/rx_packets" 2>/dev/null | tr -d '\r')
tx1=$(dut "cat /sys/class/net/lcp-eno2/statistics/tx_packets" 2>/dev/null | tr -d '\r')
# Without this the test would pass if the DATAPLANE answered and the TAP were
# dead -- which is the same green tick for a broken linux-cp.
[ "${rx1:-0}" -gt "${rx0:-0}" ] && [ "${tx1:-0}" -gt "${tx0:-0}" ] \
    && ok "frames really crossed the TAP (rx $rx0->$rx1, tx $tx0->$tx1)" \
    || bad "TAP counters did not move (rx $rx0->$rx1, tx $tx0->$tx1): the dataplane answered, not Linux"

sec "Teardown"
dut "sudo pkill -INT -f 'teraplane[.a-z]* -config /tmp/xw.conf' 2>/dev/null; sleep 1
     sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
peer "sudo ip route del ${FWD%.*}.0/24 via $DIP dev eno2.$VLAN 2>/dev/null; sudo ip -6 route del ${FWD6%::*}::/64 via $DIP6 dev eno2.$VLAN 2>/dev/null; sudo ip -6 addr del $PIP6/64 dev eno2.$VLAN 2>/dev/null; rm -f /tmp/xw-send6.py; true" >/dev/null 2>&1
ok "daemon stopped and the peer routes removed"
if [ "$DRIVER" = afxdp ]; then
    NQ0=$(dut "ethtool -l eno2 | sed -n 's/^Combined:[[:space:]]*//p' | head -1")
    dut "sudo ethtool -X eno2 equal $NQ0 >/dev/null 2>&1; sudo ethtool -L eno2 combined $NQ0 >/dev/null 2>&1; sudo ethtool -X eno2 equal $NQ0 >/dev/null 2>&1; true" >/dev/null 2>&1
    ok "eno2 channels restored to the NIC's maximum ($NQ0)"
fi

echo -e "\n\033[1;36m== result ==\033[0m  \033[1;32m$pass passed\033[0m, $( [ $fail -eq 0 ] && echo "0 failed" || echo -e "\033[1;31m$fail failed\033[0m" )"
[ $fail -eq 0 ]
