#!/usr/bin/env bash
# 132 — a GRE packet that sets a flag teraplane does not implement (Checksum, Routing, or a non-zero
# Version) must be dropped, not mis-decapsulated. teraplane supports only the plain/keyed GRE shapes
# (RFC 2784 + the 2890 key); the other header variants are rejected with a gre-unsupported drop.
# This matters because a decapsulator that guesses at an unknown header layout can be walked into
# forwarding attacker-chosen inner packets. A plain GRE frame on the same tunnel still decaps fine.
#
#   peer 192.168.60.2 ─(underlay)─ e132u teraplane e132h ─ innerHost 10.5.0.10
#   tunnel gre0: source 192.168.60.1 destination 192.168.60.2 (no key)
source "$(dirname "$0")/../lib/common.sh"
T=e132
SOCK="$RUNDIR/$T.sock"
greun() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="gre-unsupported"{print $3+0}'; }

section "Topology (a GRE decapsulator with an inner host + a crafting peer on the underlay)"
nsadd $T-peer; nsadd $T-h
vlink ${T}u $T-peer eth0; vlink ${T}h $T-h eth0
innns $T-peer ip addr add 192.168.60.2/24 dev eth0
innns $T-h ip addr add 10.5.0.10/24 dev eth0; innns $T-h ip route add default via 10.5.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}u {
        driver afpacket;
        address 192.168.60.1/24;
    }
    ${T}h {
        driver afpacket;
        address 10.5.0.1/24;
    }
    gre0 {
        tunnel {
            source 192.168.60.1;
            destination 192.168.60.2;
        }
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-h ping -c1 -W1 10.5.0.1 >/dev/null 2>&1   # warm ARP for the inner host
PMAC=$(cat /sys/class/net/${T}u/address)
craft() { innns $T-peer python3 -c "from scapy.all import *; sendp(Ether(dst='$PMAC')/IP(src='192.168.60.2',dst='192.168.60.1')/GRE($1proto=0x0800)/IP(src='172.16.0.9',dst='10.5.0.10')/ICMP()/Raw(b'gre'), iface='eth0', count=3, verbose=0)" 2>/dev/null; }

section "baseline: a plain GRE frame is decapsulated and the inner packet reaches the inner host"
CAP="$RUNDIR/plain.pcap"; capture $T-h eth0 "icmp" "$CAP"
craft ""
sleep 0.5; stop_capture
pcap_has "the inner ICMP (172.16.0.9 -> 10.5.0.10) was decapsulated and forwarded" "$CAP" "172\.16\.0\.9 > 10\.5\.0\.10"

for f in "chksum_present=1,:checksum" "routing_present=1,:routing" "version=1,:version-1"; do
	name=${f#*:}; flag=${f%:*}
	section "a GRE frame with the $name flag is dropped (gre-unsupported), not decapsulated"
	CAP2="$RUNDIR/$name.pcap"; capture $T-h eth0 "icmp" "$CAP2"; g0=$(greun)
	craft "$flag"
	sleep 0.5; stop_capture
	pcap_lacks "the $name GRE frame did NOT reach the inner host" "$CAP2" "10\.5\.0\.10"
	[ "$(greun)" -gt "${g0:-0}" ] && pass "the $name GRE frame was counted as a gre-unsupported drop" || fail "gre-unsupported did not increment for $name"
done

section "the plain GRE path still works after the unsupported frames"
CAP3="$RUNDIR/again.pcap"; capture $T-h eth0 "icmp" "$CAP3"
craft ""
sleep 0.5; stop_capture
pcap_has "a plain GRE frame is still decapsulated" "$CAP3" "172\.16\.0\.9 > 10\.5\.0\.10"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
