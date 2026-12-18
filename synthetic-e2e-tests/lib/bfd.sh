#!/usr/bin/env bash
# Helpers for the BFD labs (546 to 549). Source after common.sh.
#
# The peer is FRR: zebra and bfdd (and bgpd for 548) in the peer's namespace,
# every file of theirs in a frr-owned directory under /run (the run directory
# is not one frr can traverse), started as in 485. Its timers are FRR's
# defaults, written out: 300 ms each way, multiplier 3, so either end declares
# the session down 900 ms after the last packet it heard.

[ -x /usr/lib/frr/bfdd ] && [ -x /usr/lib/frr/zebra ] || { echo "SKIP: FRR with bfdd not installed (apt install frr)"; exit $E2E_SKIP; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit $E2E_SKIP; }

# FRR timers, for a `peer` block or a `profile`
BFD_TIMERS="  receive-interval 300
  transmit-interval 300
  detect-multiplier 3"

FRRD=""
frr_stop() {
	local f
	[ -n "$FRRD" ] || return 0
	for f in "$FRRD"/*.pid; do [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null; done
	return 0
}
# frr_bfd_start <ns> <dir> <bfdd.conf body> [bgpd.conf body] : zebra and
# bfdd, and bgpd when given a configuration, in <ns>, with their files in <dir>.
frr_bfd_start() {
	local ns=$1 d=$2 bfd=$3 bgp=${4:-} dm f
	frr_own_instance zebra bfdd ${bgp:+bgpd}
	FRRD=$d
	frr_stop; rm -rf "${d:?}"; mkdir -p "$d"; chown frr:frr "$d"
	printf 'log file %s/zebra.log\n' "$d" >"$d/zebra.conf"
	printf 'log file %s/bfdd.log\n%s\n' "$d" "$bfd" >"$d/bfdd.conf"
	[ -n "$bgp" ] && printf 'log file %s/bgpd.log\n%s\n' "$d" "$bgp" >"$d/bgpd.conf"
	chown frr:frr "$d"/*.conf
	# -P 0: no TCP vty, the unix socket is enough
	ip netns exec "$ns" /usr/lib/frr/zebra -d -f "$d/zebra.conf" -i "$d/zebra.pid" -z "$d/zserv.api" --vty_socket "$d" -P 0 2>"$d/zebra.err"
	wait_for 5 test -S "$d/zserv.api"
	for dm in bfdd ${bgp:+bgpd}; do
		ip netns exec "$ns" /usr/lib/frr/$dm -d -f "$d/$dm.conf" -i "$d/$dm.pid" -z "$d/zserv.api" --vty_socket "$d" -P 0 2>"$d/$dm.err"
		wait_for 5 test -f "$d/$dm.pid"
	done
	# The daemons detach: the harness kills them at cleanup only if told.
	for f in "$d"/*.pid; do [ -f "$f" ] && _PIDS+=("$(cat "$f")"); done
	for dm in zebra bfdd ${bgp:+bgpd}; do
		[ -f "$d/$dm.pid" ] || { fail "FRR $dm did not start"; cat "$d"/*.err 2>/dev/null | sed 's/^/  /'; return 1; }
	done
	pass "FRR zebra + bfdd${bgp:+ + bgpd} running in $ns"
}
# vty <vtysh args...> : vtysh against the lab's FRR
vty() { vtysh --vty_socket "$FRRD" "$@" 2>/dev/null; }
# frr_bfd_conf <config lines...> : one configuration change on the FRR side,
# e.g. frr_bfd_conf "bfd" "peer 10.0.0.1 interface eth0" "shutdown"
frr_bfd_conf() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; vty "${a[@]}" >/dev/null; }
# frr_peer <peer> <field> : one field of FRR's `show bfd peers json` for that
# peer (status, remote-diagnostic, ...)
frr_peer() {
	vty -c "show bfd peers json" | python3 -c '
import json, sys
for p in json.load(sys.stdin):
    if p.get("peer") == sys.argv[1]:
        print(p.get(sys.argv[2], ""))' "$1" "$2"
}

# bfd_field <socket> <peer> <field> : one value of `teractl -json show bfd` for
# the session to <peer> (state, remoteState, diag, downs, clients, ...); a list
# prints comma-joined, empty when there is no such session.
bfd_field() {
	rc "$1" -json show bfd 2>/dev/null | python3 -c '
import json, sys
for s in json.load(sys.stdin).get("sessions") or []:
    if s["peer"] == sys.argv[1]:
        v = s.get(sys.argv[2], "")
        print(",".join(v) if isinstance(v, list) else v)' "$2" "$3"
}
bfd_is() { [ "$(bfd_field "$1" "$2" state)" = "$3" ]; }
bfd_count() { rc "$1" -json show bfd 2>/dev/null | python3 -c 'import json, sys; print(len(json.load(sys.stdin).get("sessions") or []))'; }

# cut_ms <ns> <dev> <cond-cmd...> : 100% loss on <dev> in <ns>,
# then how long <cond-cmd...> took to hold, in ms, from the moment tc returned
# (CUT_MS; 99999 when it never held in 3 s). Polled every 20 ms.
CUT_MS=0
cut_ms() {
	local ns=$1 dev=$2 t0 now; shift 2
	innns "$ns" tc qdisc add dev "$dev" root netem loss 100%
	t0=$(date +%s%N)
	while :; do
		now=$(date +%s%N); CUT_MS=$(( (now - t0) / 1000000 ))
		"$@" >/dev/null 2>&1 && return 0
		[ "$CUT_MS" -ge 3000 ] && { CUT_MS=99999; return 1; }
		sleep 0.02
	done
}
uncut() { innns "$1" tc qdisc del dev "$2" root 2>/dev/null; }

# expect_cut "<what>" <ms> : the assertion on CUT_MS, with the value
BFD_BOUND_MS=1000   # 900 ms detection time, and room for the scheduler
expect_cut() {
	if [ "$CUT_MS" -le "$BFD_BOUND_MS" ]; then pass "$1 ${CUT_MS} ms after the cut (bound ${BFD_BOUND_MS} ms)"
	else fail "$1: ${CUT_MS} ms after the cut, bound ${BFD_BOUND_MS} ms"; fi
	echo "BFD-MEASURE $LAB_NAME ${CUT_MS}ms"
}
LAB_NAME=$(basename "$(cd "$(dirname "$0")" && pwd)")

# bfd_dump <socket> : what both sides say, after a failure
bfd_dump() {
	rc "$1" show bfd 2>&1 | sed 's/^/    teraplane: /'
	vty -c "show bfd peers" | sed 's/^/    frr: /'
}
frr_peer_is() { [ "$(frr_peer "$1" status)" = "$2" ]; }
bfd_detect_is() { [ "$(bfd_field "$1" "$2" detectMs)" = "$3" ]; }
