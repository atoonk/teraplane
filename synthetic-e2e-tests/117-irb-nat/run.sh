#!/usr/bin/env bash
# 117 — NAT on a BVI. The docs put `nat inside` on an IRB unit: a bridged segment's gateway
# can masquerade its hosts to the WAN just like a routed port. This composes L2 bridging +
# IRB routing + stateful PAT on the one logical interface — a common "LAN switch + NAT
# router in one box" setup. A bridged host must reach the WAN, masqueraded, and get a reply.
#
#   h1 10.50.0.10 / h2 10.50.0.11 ─ bridge bd (BVI irb.10 = 10.50.0.1, nat inside) teraplane
#     e117w (nat outside, 203.0.113.1/30) ─ wan 203.0.113.2 ; masquerade 10.50.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e117
SOCK="$RUNDIR/$T.sock"

section "Topology (bridged LAN with a NAT-inside BVI + a WAN port)"
nsadd $T-h1; nsadd $T-h2; nsadd $T-wan
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}bd type veth peer name ${T}bdp; _LINK+=(${T}bd)
ip link set ${T}bdp master ${T}br up; ip link set ${T}bd up
ethtool -K ${T}bd tx off rx off >/dev/null 2>&1; ethtool -K ${T}bdp tx off rx off >/dev/null 2>&1
i=1; for ns in $T-h1 $T-h2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.50.0.1$i/24 dev eth0; innns $ns ip route add default via 10.50.0.1
	i=$((i+1))
done
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}bd { driver afpacket; bridge-domain bd; }
    irb    { unit 10 { address 10.50.0.1/24; nat inside; } }
    ${T}w  { driver afpacket; address 203.0.113.1/30; nat outside; }
}
bridge-domains { bd { l3-interface irb.10; mac 02:00:00:00:50:01; } }
routing { table main { } }
nat { masquerade lan { from 10.50.0.0/24; to 203.0.113.1; } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-wan 203.0.113.2 80 "wan"
innns $T-h1 ping -c1 -W1 10.50.0.1 >/dev/null 2>&1

section "the bridged LAN works (L2 + the BVI gateway)"
expect_ping "h1 -> h2 (bridged)"                   $T-h1 10.50.0.11
expect_ping "h1 -> the BVI gateway 10.50.0.1"      $T-h1 10.50.0.1

section "a bridged host reaches the WAN, MASQUERADED by the BVI's nat-inside"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "icmp" "$CAP"
innns $T-h1 ping -c2 -i0.3 -W2 203.0.113.2 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has  "the wan sees the bridged host as 203.0.113.1 (masqueraded via the BVI)" "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2"
pcap_lacks "the private LAN source never leaked to the wan"                        "$CAP" "10\.50\.0\.10 >"
expect_http "h1 (bridged) -> wan:80 works end to end (masqueraded)" $T-h1 "http://203.0.113.2/"

section "the second bridged host is masqueraded independently"
expect_http "h2 (bridged) -> wan:80 also works" $T-h2 "http://203.0.113.2/"

section "show"
expect_show "show nat has the masquerade"          "$SOCK" "lan|203.0.113.1" -- show nat
expect_show "show bridge-domains has the NAT BVI"  "$SOCK" "irb.10|bd" -- show bridge-domains
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
