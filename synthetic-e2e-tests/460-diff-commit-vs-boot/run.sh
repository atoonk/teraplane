#!/usr/bin/env bash
# 460 - a live commit must reach the state a fresh boot builds.
#
# Differential harness (tools/diffharness): for each config pair (A, B) that
# differs in ONE knob, it boots B and dumps every observable (all /v1/state/*
# views, the RIB, a FIB lookup per address of interest per table, the BGP
# per-neighbor RIBs, and the Linux side the daemon owns: twin MTU, MAC,
# flags, addresses, routes); then boots A, commits B live, and dumps again.
# Any difference, after normalising counters, clocks, ifindexes and
# generations, is state the commit path did not update. It also runs B->A
# (teardown of boot-built state) and A->B->A (the round trip).
#
# The class it hunts: f352f54 (a tailnet address kept LOCAL), db0e968 (a twin
# kept its boot MTU and addresses), 3f7f5ba (twin routes outlived the twin).
#
#   e9z-p1 10.0.1.10 --- e9za    teraplane    e9zb --- e9z-p2 10.0.2.10 (BIRD AS 65020)
#                                         e9zc --- e9z-p3 10.0.3.10 (BIRD AS 65030)
#                                         e9zd --- e9z-p4 10.0.4.10 (eth0.200 10.0.200.10)
#
# Knobs: DIFF_CASES="regex,regex" picks cases (names in tools/diffharness/cases.py),
# DIFF_REPEAT=N runs each N times, DIFF_TERAPLANE=path runs another daemon binary (a mutant, to prove
# the harness catches what it claims to), DIFF_OUT=dir keeps the dumps (default
# /var/tmp/teraplane-diffharness/<timestamp>). The whole matrix takes close to two hours (127
# cases in 6712 s on 2026-11-16, about 53 s a case), and lab.env gives it three, so
# `make 460-diff-commit-vs-boot` and the sweep both run it whole. A case added to cases.py
# spends that margin: at about 190 cases, raise both numbers.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-10500}"
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 77; }
T=e9z
TOOLS="$COMMON_DIR/../tools/diffharness"
OUT="${DIFF_OUT:-/var/tmp/teraplane-diffharness/$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUT"

section "Topology"
i=1
for s in a b c d; do
	nsadd $T-p$i
	vlink $T$s $T-p$i eth0
	innns $T-p$i ip addr add 10.0.$i.10/24 dev eth0
	innns $T-p$i ip route add default via 10.0.$i.1
	# Quiet peers: no IPv6 chatter, so neighbour state is a function of the
	# config and not of when a router solicitation happened to land.
	innns $T-p$i sysctl -qw net.ipv6.conf.all.disable_ipv6=1
	sysctl -qw net.ipv6.conf.$T$s.disable_ipv6=1
	# Keep the root-ns kernel off the afpacket-owned veths (as 342 does).
	ip link set $T$s arp off
	i=$((i + 1))
done
innns $T-p1 ip link add link eth0 name eth0.100 type vlan id 100
innns $T-p1 ip link set eth0.100 up
innns $T-p1 ip addr add 10.0.100.10/24 dev eth0.100
# p4 has a tagged leg too: the far end of a bond's subinterface (bond0.200).
innns $T-p4 ip link add link eth0 name eth0.200 type vlan id 200
innns $T-p4 ip link set eth0.200 up
innns $T-p4 ip addr add 10.0.200.10/24 dev eth0.200

section "BIRD peers (AS 65020 on p2, AS 65030 on p3)"
bird_peer() { # <ns> <rid> <as> <router-ip> <prefix>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { scan time 1; }
protocol static { ipv4; route $5 blackhole; }
protocol bgp tp {
    local $2 as $3; neighbor $4 as 65001;
    passive on; error wait time 1, 4; error forget time 5;
    ipv4 { import all; export where source = RTS_STATIC; };
}
EOF
	innns "$T-$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 &
	_PIDS+=($!)
}
bird_peer p2 10.0.2.10 65020 10.0.2.1 198.51.100.0/25
bird_peer p3 10.0.3.10 65030 10.0.3.1 198.51.100.128/25
expect_eventually "BIRD control sockets are up" 10 \
	bash -c "[ -S '$RUNDIR/bird-p2.ctl' ] && [ -S '$RUNDIR/bird-p3.ctl' ]"

# A key file for the tailscale cases: fake, so the node starts and never logs
# in (tools/diffharness/cases.py, _ts).
export DIFF_TS_KEY="$RUNDIR/$T.authkey"
echo "tskey-auth-not-a-real-key" >"$DIFF_TS_KEY"; chmod 0600 "$DIFF_TS_KEY"

section "Differential matrix (dumps in $OUT)"
# The harness runs in the background and is tracked, so the lab's cleanup (and
# the watchdog) can stop it and, through its SIGTERM handler, every daemon it
# started. It never touches a daemon it did not start.
python3 -I -B "$TOOLS/diffharness.py" --teraplane "${DIFF_TERAPLANE:-$TERAPLANE}" --workdir "$RUNDIR" --out "$OUT" \
	--cases "$TOOLS/cases.py" --only "${DIFF_CASES:-}" --repeat "${DIFF_REPEAT:-1}" \
	--pidfile "$RUNDIR/daemons.pid" &
HPID=$!
_PIDS+=("$HPID")
wait "$HPID"
rc=$?
# Twins a SIGKILLed daemon could leave behind (lcp-e9z*, e9zh*): ours by name.
for l in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -E '^(lcp-e9z|e9zh)'); do
	ip link del "$l" 2>/dev/null
done
if [ -f "$OUT/summary.json" ]; then
	while read -r line; do
		case "$line" in
		PASS*) pass "${line#PASS }" ;;
		FAIL*) fail "${line#FAIL }" ;;
		esac
	done < <(python3 -I -c 'import json,sys
for c in json.load(open(sys.argv[1])):
    print(("PASS " if c["pass"] else "FAIL ") + c["case"] + ": " + c["knob"] + ("" if c["pass"] else " [" + ", ".join(c["failed"]) + "]"))' "$OUT/summary.json")
else
	fail "the harness produced no summary (rc $rc)"
fi
info "dumps and diffs: $OUT"
finish
