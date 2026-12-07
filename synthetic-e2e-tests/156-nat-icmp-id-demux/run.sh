#!/usr/bin/env bash
# 156 — PAT demuxes ICMP by rewriting the echo Identifier. Two inside hosts behind one masquerade
# address ping the same external host using the SAME ICMP id. PAT has no L4 ports to key on for ICMP,
# so it allocates a distinct EXTERNAL id per flow and rewrites the Identifier - the external host
# therefore sees two different ids from the one masquerade address, and each reply is un-NAT'd back
# to the correct inside host by that allocated id. If the id weren't rewritten, the two flows would
# collide and replies would land on the wrong host.
#
#   hA 10.0.0.10 ┐ inside bridge (nat inside) e156i teraplane e156w (nat outside 203.0.113.1) ─ W 203.0.113.2
#   hB 10.0.0.11 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e156
SOCK="$RUNDIR/$T.sock"

section "Topology (two inside hosts, one masquerade address)"
nsadd $T-ha; nsadd $T-hb; nsadd $T-w
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}i type veth peer name ${T}ip; _LINK+=(${T}i)
ip link set ${T}ip master ${T}br up; ip link set ${T}i up
ethtool -K ${T}i tx off rx off >/dev/null 2>&1; ethtool -K ${T}ip tx off rx off >/dev/null 2>&1
i=10; for ns in $T-ha $T-hb; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.0.$i/24 dev eth0; innns $ns ip route add default via 10.0.0.1
	i=$((i+1))
done
vlink ${T}w $T-w eth0
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i {
        driver afpacket;
        address 10.0.0.1/24;
        nat inside;
    }
    ${T}w {
        driver afpacket;
        address 203.0.113.1/30;
        nat outside;
    }
}
nat {
    masquerade lan {
        from 10.0.0.0/24;
        to 203.0.113.1;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-ha ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-hb ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}i/address)

section "both inside hosts send ICMP echo with the SAME id 0x1234; the WAN sees DISTINCT ids"
CAP="$RUNDIR/w.pcap"; capture $T-w eth0 "icmp" "$CAP"
innns $T-ha python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/ICMP(id=0x1234,seq=1)/Raw(b'A'), iface='eth0', count=3, verbose=0)" 2>/dev/null
innns $T-hb python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.11',dst='203.0.113.2')/ICMP(id=0x1234,seq=1)/Raw(b'B'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
nids=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -oE "203\.0\.113\.1 > 203\.0\.113\.2: ICMP echo request, id [0-9]+" | grep -oE "id [0-9]+" | sort -u | wc -l)
info "distinct external ICMP ids seen at the WAN from 203.0.113.1: $nids"
pcap_has "the two flows egress from the single masquerade address 203.0.113.1" "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2: ICMP echo request"
[ "${nids:-0}" -ge 2 ] && pass "PAT rewrote the shared id 0x1234 into 2 DISTINCT external ids" || fail "expected >=2 distinct external ids, saw ${nids:-0}"

section "each reply demuxes back to the right inside host (concurrent same-id round trip)"
innns $T-hb python3 -c "from scapy.all import *
r=srp1(Ether(dst='$IMAC')/IP(src='10.0.0.11',dst='203.0.113.2')/ICMP(id=0x1234,seq=202)/Raw(b'B'),iface='eth0',timeout=4,verbose=0)
open('$RUNDIR/hb.txt','w').write('GOT' if (r and r.haslayer(ICMP) and r[ICMP].type==0 and r[ICMP].seq==202) else 'MISS')" 2>/dev/null &
HB=$!
innns $T-ha python3 -c "from scapy.all import *
r=srp1(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/ICMP(id=0x1234,seq=101)/Raw(b'A'),iface='eth0',timeout=4,verbose=0)
open('$RUNDIR/ha.txt','w').write('GOT' if (r and r.haslayer(ICMP) and r[ICMP].type==0 and r[ICMP].seq==101) else 'MISS')" 2>/dev/null
wait $HB 2>/dev/null
info "hA reply: $(cat "$RUNDIR/ha.txt" 2>/dev/null)  hB reply: $(cat "$RUNDIR/hb.txt" 2>/dev/null)"
[ "$(cat "$RUNDIR/ha.txt" 2>/dev/null)" = "GOT" ] && pass "hA received ITS echo reply (seq 101, demuxed correctly)" || fail "hA did not get its reply"
[ "$(cat "$RUNDIR/hb.txt" 2>/dev/null)" = "GOT" ] && pass "hB received ITS echo reply (seq 202, demuxed correctly)" || fail "hB did not get its reply"

section "show + sanity"
expect_show "show nat sessions has two ICMP flows for the inside hosts" "$SOCK" "10.0.0.10|10.0.0.11" -- show nat sessions
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
