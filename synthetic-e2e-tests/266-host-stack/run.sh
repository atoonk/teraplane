#!/usr/bin/env bash
# 266 - userspace host TCP/IP stack (gVisor netstack). With -host-stack enabled,
# teraplane terminates TCP addressed to its OWN dataplane IP in userspace - no kernel,
# no TAP. A host in a netns, wired to teraplane's afpacket interface, completes a TCP
# 3-way handshake to the router's dataplane IP and round-trips a payload through
# the debug echo listener. This is the Phase-0 proof that an in-process app (a BGP
# speaker, next) can bind and serve on a dataplane address. Native ICMP-to-router
# must still work unchanged.
#
#   host 10.0.0.10 --veth-- e266i 10.0.0.1 (teraplane, host stack :7777 echo)
source "$(dirname "$0")/../lib/common.sh"
T=e266
SOCK="$RUNDIR/$T.sock"

section "Topology (one router interface a host can reach) + host stack enabled"
nsadd $T-g
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
EOF
export TERAPLANE_HOST_STACK=1          # start_teraplane inherits env -> daemon enables the host stack
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
unset TERAPLANE_HOST_STACK
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1   # warm ARP

section "native ICMP to the router still works (host stack does not regress it)"
expect_ping "host -> router 10.0.0.1 (ICMP answered natively)" $T-g 10.0.0.1

section "userspace TCP: the host completes a handshake to the router's dataplane IP"
# retry a few times: the host stack comes up just after the mgmt socket appears
ECHO=""
for i in $(seq 1 20); do
	ECHO=$(innns $T-g python3 -c '
import socket
s=socket.create_connection(("10.0.0.1",7777),timeout=2)
s.sendall(b"hello-hoststack")
print(s.recv(64).decode(),end="")
s.close()' 2>/dev/null)
	[ -n "$ECHO" ] && break
	sleep 0.3
done
[ -n "$ECHO" ] && pass "TCP handshake to 10.0.0.1:7777 completed (SYN-ACK came from the userspace stack)" || fail "no TCP connection to the dataplane IP"
[ "$ECHO" = "hello-hoststack" ] && pass "the payload round-tripped through the userspace echo listener (got: $ECHO)" || fail "echo mismatch (got: '$ECHO')"

section "a second connection also works (listener is durable)"
E2=$(innns $T-g python3 -c '
import socket
s=socket.create_connection(("10.0.0.1",7777),timeout=2)
s.sendall(b"second")
print(s.recv(64).decode(),end="")
s.close()' 2>/dev/null)
[ "$E2" = "second" ] && pass "second TCP session round-tripped (got: $E2)" || fail "second session failed (got: '$E2')"

section "a port with nothing listening is refused/unreachable (stack is not promiscuous)"
if innns $T-g python3 -c 'import socket; socket.create_connection(("10.0.0.1",9999),timeout=1)' 2>/dev/null; then
	fail "connected to a port with no listener"
else
	pass "connecting to an unbound port fails (only bound services answer)"
fi

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket still healthy alongside the host stack" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
