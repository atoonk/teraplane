#!/usr/bin/env bash
# 390 — BGP over WireGuard: two real teraplane daemons, a static wireguard link
# between them, and Teraplane's native BGP peering ACROSS the tunnel on the
# wg0 addresses. The tunnel is just a routed interface: the BGP session's TCP
# rides the encrypted link (the host stack injects into the graph because the
# neighbor resolves through a tunnel port), each side redistributes its
# connected LAN, and LAN-to-LAN traffic follows the LEARNED routes — no
# static routes for the remote LANs anywhere. This also pins the
# nexthop-via-tunnel adjacency: a BGP next hop on the wg subnet must collapse
# to the tunnel adjacency (there is no ARP on a tunnel to resolve it with).
#
#   hostA 10.99.1.5 ─ A[10.99.1.1 | wg0 10.9.0.1] ═ wg/veth ═ [wg0 10.9.0.2 | 10.99.2.1]B ─ hostB 10.99.2.5
#                        AS 65001  <── eBGP over the tunnel ──>  AS 65002
source "$(dirname "$0")/../lib/common.sh"
T=e390
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools (wg) not installed"; exit "$E2E_SKIP"; }

A_PRIV=$(wg genkey); A_PUB=$(echo "$A_PRIV" | wg pubkey)
B_PRIV=$(wg genkey); B_PUB=$(echo "$B_PRIV" | wg pubkey)

section "Topology: two daemons, shared underlay, one LAN each"
nsadd $T-ha; nsadd $T-hb
vlink ${T}ha $T-ha eth0
vlink ${T}hb $T-hb eth0
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-ha ip addr add 10.99.1.5/24 dev eth0
innns $T-ha ip route add default via 10.99.1.1
innns $T-hb ip addr add 10.99.2.5/24 dev eth0
innns $T-hb ip route add default via 10.99.2.1

mkconf() { # <file> <underIf> <lanIf> <underAddr> <lanAddr> <wgAddr> <priv> <peerPub> <peerEP> <peerWG> <las> <peerAS> <rid>
cat >"$1" <<EOF
system { hostname ${T}; }
interfaces {
    $2 { driver afpacket; address $4/24; }
    $3 { driver afpacket; address $5/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $7;
            listen-port 51820;
            listen-address $4;
            peer other { public-key $8; endpoint $9; allowed-ips [ 0.0.0.0/0 ]; }
        }
        address $6/24;
    }
}
routing {
    table main { }
    bgp {
        local-as ${11};
        router-id ${13};
        redistribute connected;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor ${10} { peer-as ${12}; import accept-all; export accept-all; }
    }
}
EOF
}
mkconf "$RUNDIR/a.conf" ${T}ua ${T}ha 192.0.2.1 10.99.1.1 10.9.0.1 "$A_PRIV" "$B_PUB" 192.0.2.2:51820 10.9.0.2 65001 65002 10.0.0.1
mkconf "$RUNDIR/b.conf" ${T}ub ${T}hb 192.0.2.2 10.99.2.1 10.9.0.2 "$B_PRIV" "$A_PUB" 192.0.2.1:51820 10.9.0.1 65002 65001 10.0.0.2
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "The BGP session establishes ACROSS the encrypted tunnel"
expect_eventually "A sees its neighbor established" 90 \
    sh -c "\"$TERACTL\" -socket \"$SA\" show bgp neighbors 2>/dev/null | grep -qi establish"
expect_eventually "B sees its neighbor established" 30 \
    sh -c "\"$TERACTL\" -socket \"$SB\" show bgp neighbors 2>/dev/null | grep -qi establish"

section "LAN to LAN over BGP-learned routes (no statics for the remote LANs)"
expect_eventually "hostA -> hostB via the learned route" 60 \
    innns $T-ha ping -c1 -W1 10.99.2.5
expect_eventually "hostB -> hostA via the learned route" 30 \
    innns $T-hb ping -c1 -W1 10.99.1.5
expect_show "A's FIB carries B's LAN via a bgp route" "$SA" "10.99.2.0/24" -- show routes
expect_show "A learned it from bgp" "$SA" "bgp" -- show rib

section "The session really rode the tunnel: only encrypted UDP on the underlay"
CAP="$RUNDIR/u.pcap"; capture root ${T}ua "" "$CAP"
innns $T-ha ping -c3 -i 0.2 -W1 10.99.2.5 >/dev/null 2>&1
stop_capture
pcap_has  "underlay carries the wireguard UDP" "$CAP" "51820"
pcap_lacks "no cleartext BGP (tcp/179) on the underlay" "$CAP" "\.179[ :]|179 >"
pcap_lacks "no plaintext LAN addresses on the underlay" "$CAP" "10\.99\.[12]\.5"

if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "A panics nonzero"; else pass "A panics counter is zero"; fi

finish
