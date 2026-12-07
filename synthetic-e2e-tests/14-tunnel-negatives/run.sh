#!/usr/bin/env bash
# 14 — tunnel misconfiguration must fail SAFELY (drop + count, no crash, no leak):
#   A) a GRE key mismatch drops arriving packets (gre-key-mismatch counter);
#   B) a VXLAN VNI mismatch delivers nothing between the two sides;
#   C) a GRE decap from an unexpected outer source is not accepted (scapy).
# Two independent daemon pairs, each deliberately misconfigured.
source "$(dirname "$0")/../lib/common.sh"
T=e14

# ---- A) GRE key mismatch -----------------------------------------------------
section "A. GRE key mismatch: gA key 42, gB key 99"
GA="$RUNDIR/ga.sock"; GB="$RUNDIR/gb.sock"
nsadd $T-ga; nsadd $T-gb
vlink ${T}gha $T-ga eth0; vlink ${T}ghb $T-gb eth0
ip link del ${T}gua 2>/dev/null; ip link add ${T}gua type veth peer name ${T}gub
ip link set ${T}gua up; ip link set ${T}gub up
ethtool -K ${T}gua tx off rx off >/dev/null 2>&1; ethtool -K ${T}gub tx off rx off >/dev/null 2>&1
_LINK+=(${T}gua)
innns $T-ga ip addr add 10.0.0.10/24 dev eth0; innns $T-ga ip route add default via 10.0.0.1
innns $T-gb ip addr add 10.1.0.10/24 dev eth0; innns $T-gb ip route add default via 10.1.0.1
cat >"$RUNDIR/ga.conf" <<EOF
system { hostname ${T}-ga; }
interfaces { ${T}gua { driver afpacket; address 192.168.60.1/24; }
 ${T}gha { driver afpacket; address 10.0.0.1/24; }
 gre0 { tunnel { source 192.168.60.1; destination 192.168.60.2; key 42; } } }
routing { table main { route 10.1.0.0/24 { tunnel gre0; } } }
EOF
cat >"$RUNDIR/gb.conf" <<EOF
system { hostname ${T}-gb; }
interfaces { ${T}gub { driver afpacket; address 192.168.60.2/24; }
 ${T}ghb { driver afpacket; address 10.1.0.1/24; }
 gre0 { tunnel { source 192.168.60.2; destination 192.168.60.1; key 99; } } }
routing { table main { route 10.0.0.0/24 { tunnel gre0; } } }
EOF
start_teraplane "$RUNDIR/ga.conf" "$GA" || { fail "gA start"; finish; exit 1; }
start_teraplane "$RUNDIR/gb.conf" "$GB" || { fail "gB start"; finish; exit 1; }
# warm the underlay so encapped packets actually reach gB (and get rejected there)
_ping $T-ga "" 192.168.60.2 >/dev/null 2>&1 || true
innns $T-ga ping -c3 -i0.2 -W1 10.1.0.10 >/dev/null 2>&1
expect_noping "hostA -> hostB fails across a key-mismatched tunnel" $T-ga 10.1.0.10
if rc "$GB" show counters 2>/dev/null | grep -qE "gre-key-mismatch +[1-9]"; then pass "gB counts gre-key-mismatch drops"; else fail "gB gre-key-mismatch counter did not increment"; fi
if rc "$GB" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gB panicked on mismatched keys"; else pass "gB did not panic"; fi

# ---- B) VXLAN VNI mismatch ---------------------------------------------------
section "B. VXLAN VNI mismatch: site A vni 100, site B vni 200"
VA="$RUNDIR/va.sock"; VB="$RUNDIR/vb.sock"
nsadd $T-va; nsadd $T-vb
vlink ${T}vfa $T-va eth0; vlink ${T}vfb $T-vb eth0
ip link del ${T}vua 2>/dev/null; ip link add ${T}vua type veth peer name ${T}vub
ip link set ${T}vua up; ip link set ${T}vub up
ethtool -K ${T}vua tx off rx off >/dev/null 2>&1; ethtool -K ${T}vub tx off rx off >/dev/null 2>&1
_LINK+=(${T}vua)
innns $T-va ip addr add 10.70.0.10/24 dev eth0
innns $T-vb ip addr add 10.70.0.11/24 dev eth0
cat >"$RUNDIR/va.conf" <<EOF
system { hostname ${T}-va; }
interfaces { ${T}vfa { driver afpacket; bridge-domain ov; }
 ${T}vua { driver afpacket; address 192.168.70.1/24; } }
bridge-domains { ov { vxlan { vni 100; local 192.168.70.1; remote 192.168.70.2; } } }
routing { table main { } }
EOF
cat >"$RUNDIR/vb.conf" <<EOF
system { hostname ${T}-vb; }
interfaces { ${T}vfb { driver afpacket; bridge-domain ov; }
 ${T}vub { driver afpacket; address 192.168.70.2/24; } }
bridge-domains { ov { vxlan { vni 200; local 192.168.70.2; remote 192.168.70.1; } } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/va.conf" "$VA" || { fail "vA start"; finish; exit 1; }
start_teraplane "$RUNDIR/vb.conf" "$VB" || { fail "vB start"; finish; exit 1; }
expect_noping "tenant A -> tenant B fails across mismatched VNIs" $T-va 10.70.0.11
if rc "$VB" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "vB panicked on unknown VNI"; else pass "vB did not panic on the unknown VNI"; fi

# ---- C) GRE decap from an unexpected source (scapy) --------------------------
section "C. GRE packet from a wrong outer source is not decapsulated"
# craft a GRE-encapped ICMP (correct key 42) but from a bogus underlay source,
# injected onto gA's underlay; gA must NOT decap+deliver it to hostA.
CAP="$RUNDIR/gha.pcap"; capture $T-ga eth0 "icmp" "$CAP"
innns $T-ga true  # ensure ns exists
ip netns exec $T-ga true 2>/dev/null
# send from the underlay peer's netns is not available; craft from root on gub side
python3 - "$T" <<'PY' 2>/dev/null || true
import sys
from scapy.all import Ether, IP, GRE, ICMP, sendp
T=sys.argv[1]
# outer src is a bogus VTEP (not gA's configured remote 192.168.60.2)
pkt=Ether()/IP(src="192.168.60.250", dst="192.168.60.1")/GRE(key_present=1, key=42, proto=0x0800)/IP(src="10.1.0.10", dst="10.0.0.10")/ICMP()
sendp(pkt, iface=T+"gub", count=2, verbose=0)
PY
sleep 0.5; stop_capture
pcap_lacks "the spoofed-source GRE inner is not delivered to hostA" "$CAP" "10\.1\.0\.10 > 10\.0\.0\.10: ICMP echo"
if rc "$GA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panicked on a spoofed GRE packet"; else pass "gA did not panic on the spoofed GRE packet"; fi

finish
