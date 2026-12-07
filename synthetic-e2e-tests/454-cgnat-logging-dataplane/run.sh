#!/usr/bin/env bash
# 454 — CGNAT attribution logging to a collector behind a DATAPLANE port.
#
# 369 proves the records; its collector sits on the router's loopback, where
# ordinary kernel sockets reach it. A real CGN's collector is as likely to be
# one VLAN hop away behind the outside interface, and a dpdk port on vfio has
# no kernel netdev at all. Before the dataplane export path existed the kernel
# accepted the datagram, routed it out the MANAGEMENT interface (its default
# route), sendto succeeded, `show nat logging` counted it as sent, and the
# collector never saw a byte. Found on an X550 pair, with the collector on the
# far end of the outside VLAN.
#
#   sub 100.64.0.10 ─ e454i (nat inside) teraplane e454w (nat outside) ─ WAN ns
#                        pool 198.51.100.64/29, 128-port blocks        203.0.113.2
#                        syslog -> 203.0.113.2:5514                    the collector
#                        ipfix  -> 203.0.113.2:4739                    lives HERE
#
# The root namespace has no route to 203.0.113.0/29 except whatever default
# it has, so the kernel path is precisely the bug: the router must notice that
# its own FIB reaches the collector through a port the kernel would not use,
# build the datagram itself and inject it into the forwarding graph. The port
# is afpacket over a veth, which the harness can run anywhere, so this lab
# does NOT take the no-netdev branch a vfio port takes: the veth has a kernel
# netdev, and the router injects because a kernel socket connected to the
# collector would leave from a different address than the dataplane's egress
# (or cannot be opened at all when the root namespace has no default route).
# The outcome is the same: the kernel is not the way to this collector.
#
# What it pins:
#   * a record reaches the collector BEHIND the dataplane port, with the
#     source address of the dataplane interface, and both formats decode
#   * the subscriber, public address and block in the record are what the
#     wire uses
#   * `show nat logging` says which path carried it, and its counters agree
#     with what the collector received, datagram for datagram
#   * a collector the dataplane cannot resolve a next hop for is counted
#     FAILED, not sent -- the counter is a delivery claim, not a syscall's
#   * the loopback collector of 369 still works alongside (the kernel path
#     is untouched)
source "$(dirname "$0")/../lib/common.sh"
T=e454
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
COLLECTED="$RUNDIR/collected.txt"; : > "$COLLECTED"
LOCAL="$RUNDIR/local.txt"; : > "$LOCAL"

SYSLOG_PORT=5514
IPFIX_PORT=4739
LOCAL_SYSLOG_PORT=5515
LOCAL_IPFIX_PORT=4740
COLLECTOR="$(dirname "$0")/../369-cgnat-logging/collector.py"

records() { grep -c "^$1" "$COLLECTED" 2>/dev/null | head -1 || true; }
# colstat <address:port> <field> -> the collector's field from show nat logging
colstat() {
    rc "$SOCK" -json show nat logging 2>/dev/null | python3 -c "
import json, sys
try:
    for c in json.load(sys.stdin).get('collectors') or []:
        if '%s:%d' % (c['address'], c['port']) == '$1':
            print(c.get('$2', '')); break
except Exception:
    pass
" 2>/dev/null
}

section "Topology"
nsadd $T-subs; nsadd $T-wan
vlink ${T}i $T-subs eth0
innns $T-subs ip addr add 100.64.0.10/24 dev eth0
innns $T-subs ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/29 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

# The collector in the WAN namespace, bound to its address there: the only way
# to it from the router is through ${T}w. And 369's loopback collector beside
# it, so the kernel path is seen to survive.
innns $T-wan python3 "$COLLECTOR" $SYSLOG_PORT $IPFIX_PORT "$COLLECTED" 203.0.113.2 \
    >"$RUNDIR/collector.log" 2>&1 </dev/null &
_PIDS+=("$!")
python3 "$COLLECTOR" $LOCAL_SYSLOG_PORT $LOCAL_IPFIX_PORT "$LOCAL" \
    >"$RUNDIR/local-collector.log" 2>&1 </dev/null &
_PIDS+=("$!")
sleep 0.5

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/29; nat outside; }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat subs {
        from 100.64.0.0/22;
        pool public;
        port-block-size 128;
        block-idle-timeout 5;
    }
    timeouts { udp 300; icmp 60; }
    logging {
        interim-interval 60;
        collector 203.0.113.2 { format syslog; port $SYSLOG_PORT; }
        collector 203.0.113.2 { format ipfix;  port $IPFIX_PORT; }
        collector 127.0.0.1   { format syslog; port $LOCAL_SYSLOG_PORT; }
        # A dataplane route (the connected /29) but nobody at the address:
        # ARP never answers, and the router must say so rather than count
        # the datagram as sent.
        collector 203.0.113.5 { format syslog; port $SYSLOG_PORT; }
    }
}
routing { table main { } }
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-subs ping -c1 -W1 100.64.0.1 >/dev/null 2>&1
innns $T-wan ping -c1 -W1 203.0.113.1 >/dev/null 2>&1

section "the kernel would send these datagrams the wrong way"
# The premise, checked rather than assumed: the root namespace has no route to
# the collector through the veth (the address is the dataplane's, not the
# kernel's), so a kernel socket would either fail or leave by the default.
if ip route get 203.0.113.2 2>/dev/null | grep -q "dev ${T}w"; then
    fail "the root namespace routes 203.0.113.2 through ${T}w; the scenario does not test the dataplane path"
else
    pass "the root namespace has no route to the collector through the dataplane port"
fi

section "test nat logging reaches the collector behind the dataplane port"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "udp port $SYSLOG_PORT" "$CAP"
rc "$SOCK" test nat logging >/dev/null 2>&1
sleep 1.5
stop_capture
if [ "$(records 'SYSLOG PBACT')" -ge 1 ]; then
    pass "the synthetic syslog record arrived at 203.0.113.2"
else
    fail "test nat logging produced no syslog record at the collector behind the dataplane port"
fi
if grep -q "^IPFIX-TEMPLATE 256" "$COLLECTED"; then
    pass "IPFIX templates arrived at 203.0.113.2 (256 = port block)"
else
    fail "no IPFIX template arrived behind the dataplane port"
fi
if grep -q "^IPFIX-ORPHAN" "$COLLECTED"; then
    fail "a data set arrived before its template"
else
    pass "every IPFIX data set was preceded by its template"
fi
if grep -q "^DGRAM syslog 203.0.113.1:" "$COLLECTED"; then
    pass "the datagram carried the dataplane interface's address, 203.0.113.1, as its source"
else
    fail "the collector saw a source other than 203.0.113.1: $(grep '^DGRAM syslog' "$COLLECTED" | head -1)"
fi
# The kernel deliver-to-socket is itself a checksum check (a bad UDP checksum
# never reaches recvfrom), but say so from the wire as well.
decoded=$(tcpdump -n -v -r "$CAP" 2>/dev/null || true)
if grep -q "bad udp cksum" <<<"$decoded"; then
    fail "the injected datagram has a bad UDP checksum"
elif grep -q "203.0.113.1.[0-9]* > 203.0.113.2.$SYSLOG_PORT" <<<"$decoded"; then
    pass "the wire shows 203.0.113.1 -> 203.0.113.2:$SYSLOG_PORT with a good checksum"
else
    fail "the capture on the collector side shows no datagram from 203.0.113.1"
fi
if [ "$(grep -c '^SYSLOG PBACT' "$LOCAL")" -ge 1 ]; then
    pass "the loopback collector still receives over the kernel path"
else
    fail "the loopback collector received nothing: the kernel path regressed"
fi

section "show nat logging names the path"
expect_show "the dataplane collector reports its transport" "$SOCK" "dataplane via ${T}w" -- show nat logging
[ "$(colstat 127.0.0.1:$LOCAL_SYSLOG_PORT transport)" = "kernel" ] \
    && pass "the loopback collector reports the kernel transport" \
    || fail "the loopback collector reports transport '$(colstat 127.0.0.1:$LOCAL_SYSLOG_PORT transport)'"

section "real traffic allocates a block, and the block is logged behind the dataplane port"
before=$(records "SYSLOG PBADD")
innns $T-subs bash -c 'for p in 5000 5001 5002; do
    echo hi | timeout 2 nc -u -w1 -p $p -s 100.64.0.10 203.0.113.2 9999 >/dev/null 2>&1
done' || true
sleep 2
after=$(records "SYSLOG PBADD")
[ "$after" -gt "$before" ] && pass "a port-block allocation record reached the collector" \
    || fail "traffic allocated a block but no record arrived behind the dataplane port"
blockline=$(grep "^SYSLOG PBADD" "$COLLECTED" | grep " 100.64.0.10 " | head -1)
if [ -z "$blockline" ]; then
    fail "no allocation record names subscriber 100.64.0.10"
    finish; exit 1
fi
set -- $blockline
XSADDR=$4; PBLO=$5; PBHI=$6
info "logged: 100.64.0.10 -> $XSADDR ports $PBLO-$PBHI"
case "$XSADDR" in
    198.51.100.6[4-9]|198.51.100.7[01]) pass "the logged public address is in the pool" ;;
    *) fail "the logged address $XSADDR is not in the pool" ;;
esac
[ $((PBHI - PBLO + 1)) -eq 128 ] && pass "the logged block is the configured 128 ports" \
    || fail "the logged block is $((PBHI - PBLO + 1)) ports, want 128"

CAP2="$RUNDIR/wan2.pcap"; capture $T-wan eth0 "udp port 9999" "$CAP2"
innns $T-subs bash -c 'echo hi | timeout 2 nc -u -w1 -p 5100 -s 100.64.0.10 203.0.113.2 9999' >/dev/null 2>&1 || true
sleep 0.5; stop_capture
wireport=$(tcpdump -n -r "$CAP2" 2>/dev/null | sed -nE "s/.* $XSADDR\.([0-9]+) > 203\.0\.113\.2\.9999:.*/\1/p" | head -1)
if [ -z "$wireport" ]; then
    fail "nothing from $XSADDR reached the receiver"
elif [ "$wireport" -ge "$PBLO" ] && [ "$wireport" -le "$PBHI" ]; then
    pass "the source port on the wire ($wireport) falls inside the logged block"
else
    fail "wire port $wireport is outside the logged block $PBLO-$PBHI"
fi
ipfixline=$(grep "^IPFIX 16 100.64.0.10 " "$COLLECTED" | head -1)
if [ -z "$ipfixline" ]; then
    fail "no IPFIX port-block-allocation record (natEvent 16) arrived behind the dataplane port"
else
    set -- $ipfixline
    [ "$4" = "$XSADDR" ] && [ "$5" = "$PBLO" ] && [ "$6" = "$PBHI" ] \
        && pass "IPFIX and syslog agree: $4 ports $5-$6" \
        || fail "IPFIX says $4 $5-$6, syslog said $XSADDR $PBLO-$PBHI"
fi

section "the counters are delivery claims"
# Datagram for datagram: what the router says it sent to each collector is
# what that collector's socket received. Nothing here is "handed to the
# kernel".
sleep 1
for fmt in syslog ipfix; do
    port=$SYSLOG_PORT; [ $fmt = ipfix ] && port=$IPFIX_PORT
    sent=$(colstat 203.0.113.2:$port sent); failed=$(colstat 203.0.113.2:$port failed)
    got=$(grep -c "^DGRAM $fmt " "$COLLECTED" || true)
    if [ "${sent:-0}" -gt 0 ] && [ "$sent" = "$got" ] && [ "${failed:-0}" = 0 ]; then
        pass "$fmt: sent $sent, the collector received $got datagrams, 0 failed"
    else
        fail "$fmt: router says sent=$sent failed=$failed, the collector received $got datagrams"
    fi
done
# The dead one: a route, no neighbour. A truthful sender fails these.
dsent=$(colstat 203.0.113.5:$SYSLOG_PORT sent); dfailed=$(colstat 203.0.113.5:$SYSLOG_PORT failed)
derr=$(colstat 203.0.113.5:$SYSLOG_PORT lastError)
if [ "${dsent:-0}" = 0 ] && [ "${dfailed:-0}" -gt 0 ]; then
    pass "the unresolvable collector is counted failed ($dfailed), never sent"
else
    fail "the unresolvable collector: sent=$dsent failed=$dfailed; a datagram nobody can receive was counted as sent"
fi
case "$derr" in
    *unresolved*|*"next hop"*) pass "LAST ERROR says why: $derr" ;;
    *) fail "LAST ERROR does not name the unresolved next hop: '$derr'" ;;
esac

section "nothing was dropped"
dropped=$(rc "$SOCK" -json show nat logging 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("dropped",""))' 2>/dev/null)
[ "${dropped:-0}" = "0" ] && pass "zero attribution events dropped" \
    || fail "$dropped attribution events were dropped"

finish
