#!/usr/bin/env bash
# 464 — several NAT rules in one config: each translates behind the addresses it names.
#
# Every source-NAT rule on the box shares one session store and one port space. Each rule
# alone is covered elsewhere (03, 366, 58); this lab composes them, because the shared port
# space used to treat every external address in the config as one candidate set:
#
#   - a cgnat rule's subscribers were spread over the OTHER cgnat rule's pool,
#   - over the masquerade rule's address,
#   - and over a port-forward's address that is in no pool at all;
#   - a port-forward on the masquerade address made that address block-managed, so a LAN
#     host behind the masquerade drew its ports from cgnat port blocks and lost its
#     source port.
#
#   lan    10.0.0.10        ─ e464l ┐
#   subs-a 100.64.0.10-29   ─ e464a ├ teraplane ─ e464w 203.0.113.1/30 ─ wan 203.0.113.2
#   subs-b 100.65.0.10-29   ─ e464b ┘
#
#   masquerade lan     10.0.0.0/24   -> 203.0.113.1
#   cgnat subs-a       100.64.0.0/16 -> pool a 198.51.100.64/30
#   cgnat subs-b       100.65.0.0/16 -> pool b 198.51.100.128/30
#   port-forward web   203.0.113.1:8080  -> 10.0.0.10:80   (on the masquerade address)
#   port-forward web2  198.51.100.200:80 -> 10.0.0.10:81   (on an address of its own)
source "$(dirname "$0")/../lib/common.sh"
T=e464
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
N=20   # subscribers per cgnat rule

section "Topology"
nsadd $T-lan; nsadd $T-sa; nsadd $T-sb; nsadd $T-wan
vlink ${T}l $T-lan eth0; vlink ${T}a $T-sa eth0; vlink ${T}b $T-sb eth0; vlink ${T}w $T-wan eth0
innns $T-lan ip addr add 10.0.0.10/24 dev eth0; innns $T-lan ip route add default via 10.0.0.1
for i in $(seq 10 $((9 + N))); do
    innns $T-sa ip addr add 100.64.0.$i/24 dev eth0
    innns $T-sb ip addr add 100.65.0.$i/24 dev eth0
done
innns $T-sa ip route add default via 100.64.0.1
innns $T-sb ip route add default via 100.65.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add 198.51.100.0/24 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24;    nat inside;  }
    ${T}a { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    ${T}b { driver afpacket; address 100.65.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool a { prefix 198.51.100.64/30; }
    pool b { prefix 198.51.100.128/30; }
    cgnat subs-a { from 100.64.0.0/16; pool a; port-block-size 64; }
    cgnat subs-b { from 100.65.0.0/16; pool b; port-block-size 64; }
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    port-forward web  { protocol tcp; external 203.0.113.1 port 8080;  internal 10.0.0.10 port 80; }
    port-forward web2 { protocol tcp; external 198.51.100.200 port 80; internal 10.0.0.10 port 81; }
    timeouts { udp 300; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-lan ping -c1 -W1 10.0.0.1  >/dev/null 2>&1
innns $T-sa  ping -c1 -W1 100.64.0.1 >/dev/null 2>&1
innns $T-sb  ping -c1 -W1 100.65.0.1 >/dev/null 2>&1

# The wan host records the source every datagram arrived from, with the sender's own
# address (the payload) beside it: "<inside address> <external address> <external port>".
cat >"$RUNDIR/sink.py" <<'PY'
import socket, sys
log = open(sys.argv[1], "a", buffering=1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("203.0.113.2", 9999))
while True:
    d, peer = s.recvfrom(256)
    log.write("%s %s %d\n" % (d.decode(errors="replace").strip(), peer[0], peer[1]))
PY
# send.py <source address> <source port> [count]: one datagram per source port, from
# consecutive ports, each carrying the inside address it was sent from.
cat >"$RUNDIR/send.py" <<'PY'
import socket, sys, time
src, port = sys.argv[1], int(sys.argv[2])
n = int(sys.argv[3]) if len(sys.argv) > 3 else 1
for i in range(n):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, port + i))
    s.sendto(src.encode(), ("203.0.113.2", 9999))
    s.close()
    if i % 20 == 19:
        time.sleep(0.02)
PY
innns $T-wan python3 "$RUNDIR/sink.py" "$RUNDIR/seen.log" >/dev/null 2>&1 & _PIDS+=("$!")
http_server $T-lan 10.0.0.10 80 "published"; http_server $T-lan 10.0.0.10 81 "published too"
sleep 0.5

# seen <inside prefix>: the distinct external addresses that prefix's senders arrived from.
seen() { awk -v p="$1" 'index($1, p) == 1 { print $2 }' "$RUNDIR/seen.log" | sort -u | tr '\n' ' '; }
# arrived <inside prefix>: how many distinct inside addresses of that prefix got through.
arrived() { awk -v p="$1" 'index($1, p) == 1 { print $1 }' "$RUNDIR/seen.log" | sort -u | wc -l; }
# outside <inside prefix> <regex of allowed externals>: senders seen from anywhere else.
outside() { awk -v p="$1" -v ok="$2" 'index($1, p) == 1 && $2 !~ ok { print $1 "->" $2 }' "$RUNDIR/seen.log" | sort -u | tr '\n' ' '; }

section "every subscriber and the LAN host send through the box"
for i in $(seq 10 $((9 + N))); do
    innns $T-sa python3 "$RUNDIR/send.py" 100.64.0.$i 4000
    innns $T-sb python3 "$RUNDIR/send.py" 100.65.0.$i 4000
done
innns $T-lan python3 "$RUNDIR/send.py" 10.0.0.10 40001
sleep 0.5
na=$(arrived 100.64.0.); nb=$(arrived 100.65.0.); nl=$(arrived 10.0.0.)
[ "$na" -eq "$N" ] && pass "all $N subscribers of rule subs-a got through" || fail "$na of $N subscribers of rule subs-a got through"
[ "$nb" -eq "$N" ] && pass "all $N subscribers of rule subs-b got through" || fail "$nb of $N subscribers of rule subs-b got through"
[ "$nl" -eq 1 ] && pass "the LAN host got through" || fail "the LAN host did not get through"

section "each rule translates behind its own addresses"
info "subs-a seen from: $(seen 100.64.0.)"
info "subs-b seen from: $(seen 100.65.0.)"
info "lan    seen from: $(seen 10.0.0.)"
POOLA='^198\.51\.100\.6[4-7]$'; POOLB='^198\.51\.100\.1(2[89]|3[01])$'
bad=$(outside 100.64.0. "$POOLA")
[ -z "$bad" ] && [ "$na" -gt 0 ] && pass "rule subs-a's subscribers left from pool a only" \
    || fail "rule subs-a's subscribers left from outside pool a: $bad"
bad=$(outside 100.65.0. "$POOLB")
[ -z "$bad" ] && [ "$nb" -gt 0 ] && pass "rule subs-b's subscribers left from pool b only" \
    || fail "rule subs-b's subscribers left from outside pool b: $bad"
bad=$(outside 10.0.0. '^203\.0\.113\.1$')
[ -z "$bad" ] && [ "$nl" -gt 0 ] && pass "the LAN host left from the masquerade address" \
    || fail "the LAN host left from outside the masquerade address: $bad"
if grep -q ' 198\.51\.100\.200 ' "$RUNDIR/seen.log"; then
    fail "something was translated behind the port-forward's address, which is in no pool"
else
    pass "nothing was translated behind the port-forward's own address"
fi

section "a port-forward on the masquerade address leaves the masquerade as it was"
lp=$(awk '$1 == "10.0.0.10" { print $3 }' "$RUNDIR/seen.log" | head -1)
[ "$lp" = 40001 ] && pass "the LAN host kept its source port (40001)" \
    || fail "the LAN host's source port 40001 left as '${lp:-none}': the masquerade address is handing out cgnat port blocks"
# 400 ports from one LAN host. Drawn from cgnat blocks of 64 they would be renumbered;
# the masquerade keeps every one of them.
before=$(wc -l <"$RUNDIR/seen.log")
innns $T-lan python3 "$RUNDIR/send.py" 10.0.0.10 41000 400
sleep 0.5
kept=$(tail -n +$((before + 1)) "$RUNDIR/seen.log" | awk '$1 == "10.0.0.10" && $2 == "203.0.113.1" && $3 >= 41000 && $3 < 41400' | sort -u | wc -l)
info "LAN host: $kept of 400 consecutive source ports arrived unchanged"
[ "$kept" -eq 400 ] && pass "400 conversations from the LAN host all kept their source port" \
    || fail "only $kept of 400 LAN conversations kept their source port"

section "both port-forwards work"
expect_http "the service on the masquerade address answers (203.0.113.1:8080)" $T-wan "http://203.0.113.1:8080/"
expect_http "the service on its own address answers (198.51.100.200:80)"       $T-wan "http://198.51.100.200/"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
