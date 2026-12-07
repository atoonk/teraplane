#!/usr/bin/env bash
# 332 - 32-bit (4-octet, RFC 6793) ASN handling, with OUR router itself on a 32-bit
# ASN. It peers with a 16-bit peer, a 32-bit peer, and a 32-bit-PRIVATE customer, and
# checks that every AS number survives the round trip: learned AS-paths carry the
# right (16- or 32-bit) ASNs, our own 32-bit AS is prepended correctly when we
# re-advertise, mixed 16/32-bit paths coexist, and remove-private-as recognizes the
# 32-bit private range (4200000000-4294967294) too.
#
#   us (R1 = teraplane)  AS 200000     (a 32-bit / 4-octet ASN)
#   customer 10.1.0.2 AS 4200000001 (32-bit PRIVATE), eBGP  -- announces 12.12.12.0/24
#   peer16   10.1.1.2 AS 64500      (16-bit),          eBGP  -- announces 16.16.16.0/24
#   peer32   10.1.2.2 AS 200016     (32-bit),          eBGP  -- announces 32.32.32.0/24
#
# We accept everything and re-advertise everything (a simple full-mesh edge), but with
# remove-private-as on the two peers so the customer's 32-bit private AS never leaks.
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e332
SOCK="$RUNDIR/$T.sock"

section "Topology: a 32-bit-ASN router with a 32-bit-private customer, a 16-bit peer, a 32-bit peer"
nsadd $T-cu; vlink ${T}c $T-cu eth0; innns $T-cu ip addr add 10.1.0.2/30 dev eth0; innns $T-cu ip route add default via 10.1.0.1
nsadd $T-a;  vlink ${T}a $T-a  eth0; innns $T-a  ip addr add 10.1.1.2/30 dev eth0; innns $T-a  ip route add default via 10.1.1.1
nsadd $T-b;  vlink ${T}b $T-b  eth0; innns $T-b  ip addr add 10.1.2.2/30 dev eth0; innns $T-b  ip route add default via 10.1.2.1

section "teraplane config (local AS 200000, a 4-octet ASN)"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.1.0.1/30; }
    ${T}a { driver afpacket; address 10.1.1.1/30; }
    ${T}b { driver afpacket; address 10.1.2.1/30; }
}
routing {
    table main { }
    bgp {
        local-as 200000;
        router-id 10.1.0.1;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 10.1.0.2 { peer-as 4200000001; import any; export any; }                       # customer, 32-bit PRIVATE
        neighbor 10.1.1.2 { peer-as 64500;      import any; export any; remove-private-as replace; }  # 16-bit peer
        neighbor 10.1.2.2 { peer-as 200016;     import any; export any; remove-private-as replace; }  # 32-bit peer
    }
}
EOF

ebgp() { # <ns> <router-id> <local-as> <teraplane-ip> <prefix>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route $5 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 200000; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
	innns "$T-$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 & _PIDS+=($!)
}

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-cu ping -c1 -W1 10.1.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.1.1.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.1.2.1 >/dev/null 2>&1
ebgp cu 10.1.0.2 4200000001 10.1.0.1 12.12.12.0/24     # customer with a 32-bit PRIVATE ASN
ebgp a  10.1.1.2 64500      10.1.1.1 16.16.16.0/24     # 16-bit peer
ebgp b  10.1.2.2 200016     10.1.2.1 32.32.32.0/24     # 32-bit peer

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib()  { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
adv()  { rc "$SOCK" show bgp neighbor "$1" advertised 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
recv() { rc "$SOCK" show bgp neighbor "$1" received 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "all three sessions establish (4-octet AS capability negotiated on both sides)"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && break; sleep 0.5; done
n=$(bgp | grep -cE 'ESTABLISHED')
[ "$n" -ge 3 ] && pass "3/3 sessions ESTABLISHED (32-bit local AS with 16- and 32-bit peers)" || { fail "only $n/3 up"; bgp|sed 's/^/  /'; finish; exit 1; }
bgp | grep -qE "local-as 200000" && pass "show bgp reports our 32-bit local-as 200000" || fail "local-as not shown as 200000"

section "learned AS-paths carry the right ASNs (16-bit, 32-bit, and 32-bit private)"
for i in $(seq 1 40); do rib | grep -qE "^12\.12\.12\.0/24" && rib | grep -qE "^16\.16\.16\.0/24" && rib | grep -qE "^32\.32\.32\.0/24" && break; sleep 0.25; done
recv 10.1.0.2 | grep -E "^12\.12\.12\.0/24" | grep -qE "[[:space:]]4200000001([[:space:]]|$)" && pass "customer's 32-bit-private ASN 4200000001 preserved in its adj-rib-in" || { fail "32-bit private ASN lost on import"; recv 10.1.0.2|sed 's/^/  /'; }
recv 10.1.1.2 | grep -E "^16\.16\.16\.0/24" | grep -qE "[[:space:]]64500([[:space:]]|$)" && pass "16-bit peer's ASN 64500 in its adj-rib-in" || { fail "16-bit ASN wrong"; recv 10.1.1.2|sed 's/^/  /'; }
recv 10.1.2.2 | grep -E "^32\.32\.32\.0/24" | grep -qE "[[:space:]]200016([[:space:]]|$)" && pass "32-bit peer's ASN 200016 in its adj-rib-in" || { fail "32-bit ASN wrong"; recv 10.1.2.2|sed 's/^/  /'; }

section "re-advertising to the 16-bit peer: our 32-bit AS prepends correctly, mixed paths coexist"
for i in $(seq 1 40); do adv 10.1.1.2 | grep -qE "^32\.32\.32\.0/24" && break; sleep 0.25; done
a="$(adv 10.1.1.2)"; echo "$a" | sed 's/^/  /'
echo "$a" | grep -qE "^32\.32\.32\.0/24[[:space:]]+10\.1\.1\.1[[:space:]]+200000[[:space:]]+200016([[:space:]]|$)" && pass "peer16 gets 32.32.32.0/24 with path '200000 200016' (our 32-bit AS + the 32-bit peer's)" || fail "mixed 32-bit path to peer16 wrong"
echo "$a" | grep -qE "^12\.12\.12\.0/24[[:space:]]+10\.1\.1\.1[[:space:]]+200000[[:space:]]+200000([[:space:]]|$)" && pass "peer16 gets the customer route with path '200000 200000' (32-bit private replaced by our 32-bit AS)" || { fail "32-bit private replace toward peer16 wrong"; echo "$a"|sed 's/^/  /'; }
if echo "$a" | grep -qE "4200000001"; then fail "customer's 32-bit private AS 4200000001 LEAKED to peer16"; else pass "peer16 never sees the 32-bit private AS 4200000001"; fi

section "re-advertising to the 32-bit peer: 32-bit + 16-bit ASNs mix in one path"
for i in $(seq 1 40); do adv 10.1.2.2 | grep -qE "^16\.16\.16\.0/24" && break; sleep 0.25; done
a="$(adv 10.1.2.2)"; echo "$a" | sed 's/^/  /'
echo "$a" | grep -qE "^16\.16\.16\.0/24[[:space:]]+10\.1\.2\.1[[:space:]]+200000[[:space:]]+64500([[:space:]]|$)" && pass "peer32 gets 16.16.16.0/24 with path '200000 64500' (our 32-bit AS + the 16-bit peer's)" || fail "32/16-bit mixed path to peer32 wrong"
echo "$a" | grep -qE "^12\.12\.12\.0/24[[:space:]]+10\.1\.2\.1[[:space:]]+200000[[:space:]]+200000([[:space:]]|$)" && pass "peer32 gets the customer route with path '200000 200000' (32-bit private replaced)" || { fail "32-bit private replace toward peer32 wrong"; echo "$a"|sed 's/^/  /'; }
if echo "$a" | grep -qE "4200000001"; then fail "customer's 32-bit private AS 4200000001 LEAKED to peer32"; else pass "peer32 never sees the 32-bit private AS 4200000001"; fi

section "on the wire: the 16-bit peer's BIRD imports the customer route with the 32-bit private AS gone"
ok=""; for i in $(seq 1 40); do innns $T-a birdc -s "$RUNDIR/bird-a.ctl" show route 12.12.12.0/24 all 2>/dev/null | grep -qE "BGP.as_path:[[:space:]]*200000 200000[[:space:]]*$" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer16 sees 12.12.12.0/24 via AS-path '200000 200000' on the wire (no private AS)" || { fail "peer16 wire path wrong"; innns $T-a birdc -s "$RUNDIR/bird-a.ctl" show route 12.12.12.0/24 all 2>/dev/null | sed 's/^/  /'; }

section "live change: switch peer16 to remove-private-as ALL (shorten the 32-bit-private path)"
rc "$SOCK" set routing bgp neighbor 10.1.1.2 remove-private-as all >/dev/null 2>&1 && rc "$SOCK" commit >/dev/null 2>&1 && pass "set remove-private-as all + commit accepted" || fail "live change rejected"
ok=""; for i in $(seq 1 40); do adv 10.1.1.2 | grep -qE "^12\.12\.12\.0/24[[:space:]]+10\.1\.1\.1[[:space:]]+200000([[:space:]]|$)" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "customer route to peer16 now has path '200000' (32-bit private AS removed, not replaced)" || { fail "remove-private-as all on a 32-bit private AS did not take effect"; adv 10.1.1.2|sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
