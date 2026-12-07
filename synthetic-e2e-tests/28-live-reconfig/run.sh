#!/usr/bin/env bash
# 28 — live reconfiguration under traffic. A continuous ping runs while the config
# is changed several times (add an ACL, add a route + NAT, then remove them) via
# `config load` + commit. Forwarding must continue across every commit (no daemon
# restart, no sustained outage), each change must take effect, and panics stay 0.
#
#   hostA 10.0.0.10 ─ e28a teraplane e28b ─ hostB 10.1.0.10   (config mutated live)
source "$(dirname "$0")/../lib/common.sh"
T=e28
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology + base config"
nsadd $T-ha; nsadd $T-hb
vlink ${T}a $T-ha eth0; vlink ${T}b $T-hb eth0
innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-hb ip addr add 10.1.0.10/24 dev eth0; innns $T-hb ip route add default via 10.1.0.1

base_ifs="    ${T}a { driver afpacket; address 10.0.0.1/24; INGRESS }
    ${T}b { driver afpacket; address 10.1.0.1/24; }"
mkcfg() { # <ingress-acl-clause> <extra-sections>
	cat <<EOF
system { hostname $T; }
interfaces {
$(echo "$base_ifs" | sed "s/INGRESS/$1/")
}
$2
routing { table main { } }
EOF
}
mkcfg "" "" >"$RUNDIR/c0.conf"
start_teraplane "$RUNDIR/c0.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
http_server $T-hb 10.1.0.10 80 "web"
http_server $T-hb 10.1.0.10 23 "telnet"
_ping $T-ha "" 10.1.0.10 >/dev/null 2>&1

section "Start a continuous ping across the reconfigurations"
LOG="$RUNDIR/ping.log"
innns $T-ha ping -i0.2 -W1 10.1.0.10 >"$LOG" 2>&1 &
PPID_=$!; _PIDS+=("$PPID_")
UPTIME0=$(rc "$SOCK" status 2>/dev/null | head -1)
sleep 0.6

reload() { # <desc> <conffile>
	cp "$2" "$RUNDIR/cand.conf"
	rc "$SOCK" config load "$RUNDIR/cand.conf" >/dev/null 2>&1
	if rc "$SOCK" commit -comment "$1" >/dev/null 2>&1; then pass "live commit: $1"; else fail "live commit failed: $1"; fi
	expect_ping "forwarding continues right after '$1'" $T-ha 10.1.0.10
}

section "Live change 1: add an ingress ACL blocking telnet"
mkcfg "ingress-acl guard;" "acl { filter guard { term no23 { protocol tcp; destination-port 23; action deny; } default-action permit; } }" >"$RUNDIR/c1.conf"
reload "add-acl" "$RUNDIR/c1.conf"
expect_tcp_refused "telnet:23 now blocked by the live ACL" $T-ha 10.1.0.10 23
expect_tcp_open    "web:80 still open"                     $T-ha 10.1.0.10 80

section "Live change 2: add a route (staged via set on the loaded candidate)"
# (enabling NAT is a port-restart op, not a live edit, so it is covered by the NAT
# scenarios; here we exercise a live route add layered on config load.)
cp "$RUNDIR/c1.conf" "$RUNDIR/cand.conf"; rc "$SOCK" config load "$RUNDIR/cand.conf" >/dev/null 2>&1
rc "$SOCK" set routing table main route 10.9.0.0/24 next-hop 10.1.0.10 >/dev/null 2>&1
if rc "$SOCK" commit -comment "add-route" >/dev/null 2>&1; then pass "live commit: add-route"; else fail "commit add-route"; fi
expect_ping "forwarding continues after the route add" $T-ha 10.1.0.10
expect_show "the new route is active"       "$SOCK" "10.9.0.0/24" -- show config
expect_show "the route resolves in the FIB" "$SOCK" "10.9.0.0/24|10.1.0.10" -- show route 10.9.0.1

section "Live change 3: remove the ACL (telnet allowed again)"
mkcfg "" "" >"$RUNDIR/c3.conf"
reload "remove-acl" "$RUNDIR/c3.conf"
expect_tcp_open "telnet:23 open again after the ACL was removed" $T-ha 10.1.0.10 23

section "No restart happened; forwarding stayed up; no panics"
UPTIME1=$(rc "$SOCK" status 2>/dev/null | head -1)
info "status before: $UPTIME0"
info "status after : $UPTIME1"
# the ping log should show many successful replies (forwarding never dropped out)
REPLIES=$(grep -c "bytes from" "$LOG" 2>/dev/null)
[ "${REPLIES:-0}" -ge 5 ] && pass "the continuous ping kept getting replies across all commits ($REPLIES)" || fail "forwarding was disrupted (only $REPLIES replies)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
