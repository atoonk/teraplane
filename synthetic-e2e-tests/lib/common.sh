#!/usr/bin/env bash
# Shared harness for the synthetic end-to-end QA tests. Each test's run.sh does:
#
#   source "$(dirname "$0")/../lib/common.sh"
#   T=e01                      # short unique tag for this test's netns/veths
#   ... build topology, start_teraplane, assert ...
#   finish
#
# It runs the REAL teraplane daemon over Linux network namespaces and validates
# behaviour with standard tools (ping, curl, nc, traceroute, tcpdump, scapy).
# The harness never uses `set -e`: assertions are expected to fail individually;
# the test's exit status comes from the pass/fail counters via finish().

set -uo pipefail

# --- locations --------------------------------------------------------------
COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$COMMON_DIR/../.." && pwd)"
. "$COMMON_DIR/proc.sh"
BIN="$REPO/bin"
TERAPLANE="$BIN/teraplane"
TERACTL="$BIN/teractl"
RUNDIR="$(mktemp -d /tmp/teraplane-e2e.XXXXXX)"

# RHEL's tcpdump keeps service names for ports under a single -n (port 20000
# prints as "10.0.0.10.dnp"), and every lab reads numbers. There a tcpdump that
# always says -nn goes first on the PATH. A script and not a function: a lab
# that kills $! must kill the capture.
if grep -qsE '^ID(_LIKE)?=.*(rhel|fedora)' /etc/os-release && command -v tcpdump >/dev/null; then
	mkdir -p "$RUNDIR/.path"
	printf '#!/bin/sh\nexec %s -nn "$@"\n' "$(command -v tcpdump)" >"$RUNDIR/.path/tcpdump"
	chmod +x "$RUNDIR/.path/tcpdump"
	PATH="$RUNDIR/.path:$PATH"
fi

# --- state tracked for cleanup ----------------------------------------------
declare -a _NS=() _LINK=() _PIDS=()
PASS=0
FAIL=0

# --- pretty printing --------------------------------------------------------
_grn() { printf '\033[1;32m%s\033[0m' "$1"; }
_red() { printf '\033[1;31m%s\033[0m' "$1"; }
_cyn() { printf '\033[1;36m%s\033[0m' "$1"; }
section() { printf '\n%s\n' "$(_cyn "== $* ==")"; }
pass() { PASS=$((PASS + 1)); printf '  %s %s\n' "$(_grn PASS)" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  %s %s\n' "$(_red FAIL)" "$*"; }
info() { printf '  .... %s\n' "$*"; }

# --- self-timeout watchdog --------------------------------------------------
# A hard backstop so a scenario can never run forever, even when invoked directly (the
# Makefile ALSO wraps each scenario in `timeout`, which fires first at 120s when run via
# `make`; this covers `bash NN/run.sh`). Started BEFORE the wait for the
# lock, so it covers that too. On expiry it SIGTERMs the main
# shell (whose trap runs _cleanup then exits), then SIGKILLs as a last resort.
#
# The limit is SCENARIO_TIMEOUT when the scenario sets one, else the budget its lab.env
# gives the sweep (LAB_TIMEOUT, lib/runlab.sh), else 150s. lab.env only ever raises it:
# a lab.env that raised the sweep's budget past 150s once left the watchdog at 150s, and
# the scenario was killed half way through every sweep (532 did, for weeks).
_watchdog_start() {
	local main=$$ to="${SCENARIO_TIMEOUT:-}"
	if [ -z "$to" ]; then
		to=$(LAB_TIMEOUT=""; f="$(dirname "$0")/lab.env"; [ -f "$f" ] && . "$f"; echo "${LAB_TIMEOUT:-}")
		case "$to" in '' | *[!0-9]*) to=150 ;; esac
		[ "$to" -lt 150 ] && to=150
	fi
	_WDPIDFILE="/tmp/teraplane-e2e-wd.$$"
	# background sleep + record its PID so cleanup can kill the sleep too (killing only the
	# subshell would orphan the sleep). `wait` blocks on the sleep; if it completes, the
	# scenario really overran -> abort it.
	( sleep "$to" & echo "$!" >"$_WDPIDFILE"; wait
	  echo "FATAL: scenario exceeded ${to}s (watchdog) — aborting" >&2
	  kill -TERM "$main" 2>/dev/null; sleep 5; kill -KILL "$main" 2>/dev/null ) &
	_WATCHDOG=$!
	disown "$_WATCHDOG" 2>/dev/null   # don't let bash announce "Killed" when cleanup reaps it
}
_watchdog_stop() {
	# SIGKILL the subshell FIRST (so it can't run its kill-main), then the recorded sleep.
	[ -n "${_WATCHDOG:-}" ] && kill -9 "$_WATCHDOG" 2>/dev/null
	[ -n "${_WDPIDFILE:-}" ] && [ -f "$_WDPIDFILE" ] && { kill -9 "$(cat "$_WDPIDFILE" 2>/dev/null)" 2>/dev/null; rm -f "$_WDPIDFILE"; }
}

# --- preflight --------------------------------------------------------------
#
# A skipped scenario exits 77, NOT 0. Exiting 0 made a skip indistinguishable
# from a pass, and the failure mode is the worst kind: a box missing one tool
# reported "356 PASS, 0 FAIL" having executed no assertions at all. 77 is the
# automake convention for "skipped"; the Makefile counts those separately and
# treats an all-skipped run as a failure.
E2E_SKIP=77

preflight() {
	if [ "$(id -u)" != 0 ]; then
		echo "SKIP: needs root (network namespaces + afpacket)"
		exit $E2E_SKIP
	fi
	# Headless runners (systemd-run, cron) have no $HOME. tsnet inside teraplane
	# derives its state dir from it when a scenario runs ephemeral, and fails
	# bring-up without it -- which cost a 3-box sweep a deterministic trio of
	# tailscale failures that vanished in isolated (ssh, HOME=/root) runs.
	if [ -z "${HOME:-}" ]; then
		export HOME="$RUNDIR/home"
		mkdir -p "$HOME"
	fi
	local missing=""
	for t in ip tcpdump curl nc traceroute python3 ethtool; do
		command -v "$t" >/dev/null 2>&1 || missing="$missing $t"
	done
	if ! python3 -c "import scapy.all" >/dev/null 2>&1; then
		missing="$missing python3-scapy(apt install python3-scapy)"
	fi
	# The scenarios are written against nc-traditional: they use `-p` on the
	# listener and `-q` to close after EOF. netcat-openbsd accepts both flags but
	# does NOT return the datagram for `nc -u -q`, so a UDP request/response test
	# fails while the packet is provably on the wire. That cost a real debugging
	# session chasing a dataplane bug that did not exist, so check the variant
	# rather than the command name.
	if command -v nc >/dev/null 2>&1 && ! nc -h 2>&1 | grep -qi "gnu netcat\|nc.traditional\|-q secs"; then
		missing="$missing nc-traditional(update-alternatives --set nc /bin/nc.traditional)"
	fi
	if [ -n "$missing" ]; then
		echo "SKIP: missing tools:$missing"
		exit $E2E_SKIP
	fi
	_watchdog_start   # arm the self-timeout BEFORE taking the lock
	_lock
}

# _lock makes scenarios take turns, across concurrent runs too (mirrors LockE2E). It
# waits for its turn for 60 s and no longer, so that a stuck holder shows. The lock is
# held by a process of its own, until this shell and the runlab.sh that started it have
# both ended, in whatever way. This shell cannot hold it: bash gives its descriptors to
# every child, and one FRR daemon left behind by a scenario that was killed then kept
# every other lab waiting.
_lock() {
	local got holder; got=$(mktemp)
	env -u E2E_RUN setsid -w flock -o -w 60 /tmp/teraplane-synthetic-e2e.lock \
		bash -c '. "$1"; got=$2; shift 2; up() { local p; for p; do proc_is "$p" && return; done; return 1; }
			up "$@" && sleep 0.1 && echo got >"$got"; while up "$@"; do sleep 0.1; done' \
		_ "$COMMON_DIR/proc.sh" "$got" "$(proc_id $$)" ${E2E_RUNLAB:-} >/dev/null 2>&1 </dev/null &
	holder=$!
	disown "$holder"
	while [ ! -s "$got" ] && kill -0 "$holder" 2>/dev/null; do sleep 0.05; done
	if [ ! -s "$got" ]; then
		rm -f "$got"
		echo "FATAL: could not acquire the e2e lock within 60s (another scenario is running)"
		exit 1
	fi
	rm -f "$got"
}

# build teraplane + teractl, unconditionally. The old exists-check ran the whole
# suite against whatever stale bin/teraplane was lying around (caught when a
# scenario asserted on a daemon feature the binary predated); with a warm Go
# build cache the no-change case costs about a second.
build_binaries() {
	if [ "${E2E_PREBUILT:-}" = 1 ] && [ -x "$TERAPLANE" ] && [ -x "$TERACTL" ]; then
		return   # a box with no Go toolchain runs shipped binaries; check `make provenance`
	fi
	# E2E_TAGS=dpdk (or "dpdk mlx5") builds the cgo backends in; the labs
	# that need one skip (77) when `teraplane -drivers` does not list it.
	local tags=()
	if [ -n "${E2E_TAGS:-}" ]; then tags=(-tags "$E2E_TAGS"); export CGO_ENABLED=1; fi
	( cd "$REPO" && go build -trimpath "${tags[@]}" -o "$TERAPLANE" ./cmd/teraplane && go build -trimpath "${tags[@]}" -o "$TERACTL" ./cmd/teractl ) \
		|| { echo "FATAL: build failed"; exit 2; }
}

# build tsswarm + localcontrol on demand (idempotent). Only the tailscale
# datapath scenarios need these, so they are not part of build_binaries.
build_ts_binaries() {
	# Unconditional: a stale bin/tsswarm fails on flags that postdate it, which
	# reads as a datapath failure. With a warm build cache this is ~a second.
	if [ "${E2E_PREBUILT:-}" = 1 ] && [ -x "$BIN/tsswarm" ] && [ -x "$BIN/localcontrol" ]; then
		return
	fi
	( cd "$REPO" && go build -o "$BIN/tsswarm" ./cmd/tsswarm \
		&& go build -o "$BIN/localcontrol" ./test/tailscale/localcontrol ) \
		|| { echo "FATAL: tsswarm/localcontrol build failed"; exit 2; }
}

# --- topology ---------------------------------------------------------------
# nsadd <ns>            : create a namespace (lo up), tracked for cleanup
nsadd() {
	ip netns del "$1" 2>/dev/null
	ip netns add "$1" && [ -n "${E2E_RUN:-}" ] && # for runlab.sh, should this shell be killed
		echo "$1 $(stat -Lc %i "/run/netns/$1")" >>"$E2E_RUN"
	ip -n "$1" link set lo up
	ip netns exec "$1" sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null
	# An interface takes the namespace's default, and the strictest of the two
	# applies. RHEL's default is strict, which drops the answer on a host a lab
	# gave two ways out (440); the labs were written where it is loose or off.
	[ "$(ip netns exec "$1" sysctl -n net.ipv4.conf.default.rp_filter 2>/dev/null)" = 1 ] &&
		ip netns exec "$1" sysctl -qw net.ipv4.conf.default.rp_filter=0 2>/dev/null
	_NS+=("$1")
}

# vlink <rootif> <ns> <hostif> : veth pair; rootif stays in root netns (teraplane
# binds it via afpacket, no kernel IP), hostif goes into <ns>. Offload OFF on
# both ends (veth offload corrupts afpacket frames).
vlink() {
	local rootif="$1" ns="$2" hostif="$3"
	ip link del "$rootif" 2>/dev/null
	ip link add "$rootif" type veth peer name "$hostif" netns "$ns"
	ip link set "$rootif" up
	ethtool -K "$rootif" tx off rx off >/dev/null 2>&1
	ip -n "$ns" link set "$hostif" up
	ip netns exec "$ns" ethtool -K "$hostif" tx off rx off >/dev/null 2>&1
	_LINK+=("$rootif")
}

# in <ns> <cmd...> : run a command inside a namespace
innns() { ip netns exec "$1" "${@:2}"; }

# ping_df <ns> <ping args...> : a DF ping that only the path can refuse, never
# the sender's own PMTU cache. iputils 20240117 has `-M probe` for that. An
# older ping (Ubuntu 22.04, Debian 12, RHEL 9) gets `-M do` on a flushed route
# cache: the first packet leaves at the device MTU the same way, and its Frag
# Needed is printed in the same words.
ping_df() {
	local ns="$1"; shift
	if ping -M probe -c1 -W1 127.0.0.1 >/dev/null 2>&1; then
		innns "$ns" ping -M probe "$@"
	else
		innns "$ns" ip route flush cache
		innns "$ns" ping -M do "$@"
	fi
}

# frr_own_instance <daemon>... : a lab that starts FRR daemons of its own keeps
# their files in a directory of its own. Ubuntu 26.04 ships AppArmor profiles
# that hold ospfd, bgpd and ldpd to /run/frr and /etc/frr, and a daemon held
# that way exits at its pid file ("Permission denied"). The lab cannot run
# then; skip, and say what would let it.
frr_own_instance() {
	local d held=""
	[ -r /sys/kernel/security/apparmor/profiles ] || return 0
	for d in "$@"; do
		grep -q "^$d (enforce)" /sys/kernel/security/apparmor/profiles && held="$held $d"
	done
	[ -z "$held" ] && return 0
	echo "SKIP: AppArmor holds FRR's${held} to /run/frr and /etc/frr, and this lab runs its own instance elsewhere. Until the next boot:$(printf ' apparmor_parser -R /etc/apparmor.d/%s;' $held)"
	exit $E2E_SKIP
}

# uso_as_told <daemon log> <ns> <dev> : before Linux 6.2 the kernel drops a UDP
# segmentation super-frame on its way to a packet socket. The daemon warns
# about that for a veth port and names the fix. This applies the fix only when
# the warning is there, so a lab that sends UDP_SEGMENT passes on such a
# kernel only if the daemon said what to do. Sets USO_OFF for a lab that
# counts super-frames.
USO_OFF=""
uso_as_told() {
	grep -q "drops a UDP segmentation super-frame" "$1" || return 0
	USO_OFF=1
	info "kernel $(uname -r): the daemon warns that UDP segmentation is dropped on receive; turning it off on $3 in $2, as the warning says"
	innns "$2" ethtool -K "$3" tx-udp-segmentation off
}

# --- daemon -----------------------------------------------------------------
# start_teraplane <conf-file> <socket> : launch a teraplane instance, wait for its
# socket, record the PID and log path. Sets LASTLOG and LASTPID (so a scenario
# that restarts its daemon can stop the previous instance cleanly).
start_teraplane() {
	local conf="$1" sock="$2" statedir="${3:-}"   # empty = no rollback ring (ephemeral)
	LASTLOG="${sock}.log"
	[ -n "${E2E_KEEP_LOGS:-}" ] && [ -s "$LASTLOG" ] && ( RUNDIR=/nonexistent _keep_logs "$LASTLOG" )
	"$TERAPLANE" -config "$conf" -socket "$sock" -state-dir "$statedir" -log-level info >"$LASTLOG" 2>&1 &
	local pid=$!
	_PIDS+=("$pid")
	LASTPID="$pid"
	local i
	for i in $(seq 1 60); do
		[ -S "$sock" ] && break
		if ! kill -0 "$pid" 2>/dev/null; then
			echo "FATAL: teraplane died on startup; log:"; sed 's/^/    /' "$LASTLOG"
			return 1
		fi
		sleep 0.1
	done
	[ -S "$sock" ] || { echo "FATAL: teraplane socket never appeared"; sed 's/^/    /' "$LASTLOG"; return 1; }
	sleep 0.3
}

# rc <socket> <show/set args...> : teractl against a socket
rc() { "$TERACTL" -socket "$@"; }
# api <socket> <curl args...> : hit the REST API over the unix socket
api() { local s="$1"; shift; curl -s --unix-socket "$s" "$@"; }

# --- waiting ----------------------------------------------------------------
# Prefer these over `sleep`. A fixed sleep is a bet that an operation finishes
# within a hardcoded window; the bet loses whenever the box is loaded, and it
# loses SILENTLY, as a confusing assertion failure somewhere further down. These
# poll for the condition instead, so they return as soon as it holds (usually far
# sooner than the sleep they replace) and say so plainly when it never does.
#
# When replacing a sleep, pick a timeout several times the sleep it replaces:
# the timeout is a failure bound, not an expected duration, so being generous
# costs nothing on a healthy run.
WAIT_POLL=${WAIT_POLL:-0.05}   # how often to re-test the condition
WAIT_ELAPSED_MS=0              # set by wait_for; how long the condition took

# wait_for <timeout-seconds> <cmd...> : poll until cmd exits 0. Returns 0 as
# soon as it does, 1 if the timeout passes first. Asserts nothing on its own --
# follow it with a normal expect_* so the failure is attributed properly.
wait_for() {
	local timeout="$1"; shift
	local start now limit
	start=$(date +%s%N)
	limit=$(awk -v t="$timeout" 'BEGIN{printf "%d", t*1000}')
	while :; do
		if "$@" >/dev/null 2>&1; then
			now=$(date +%s%N); WAIT_ELAPSED_MS=$(( (now - start) / 1000000 )); return 0
		fi
		now=$(date +%s%N); WAIT_ELAPSED_MS=$(( (now - start) / 1000000 ))
		[ "$WAIT_ELAPSED_MS" -ge "$limit" ] && return 1
		sleep "$WAIT_POLL"
	done
}

# expect_eventually "<desc>" <timeout-seconds> <cmd...> : the asserting form.
# Reports how long the condition actually took, which is the data that shows
# whether a timeout is comfortable or one slow run away from flaking.
expect_eventually() {
	local d="$1" t="$2"; shift 2
	if wait_for "$t" "$@"; then pass "$d (${WAIT_ELAPSED_MS}ms)"
	else fail "$d (condition never held within ${t}s)"; fi
}

# --- assertions -------------------------------------------------------------
# expect_ok "<desc>" <cmd...>   : PASS iff cmd exits 0
expect_ok() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
# expect_fail "<desc>" <cmd...> : PASS iff cmd exits non-zero
expect_fail() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$d (unexpectedly succeeded)"; else pass "$d"; fi; }

# ping4/ping6 with retry (a cold datapath needs an ARP/ND round-trip)
_ping() { # <ns> <flag6:''|-6> <dst>
	local ns="$1" f="$2" dst="$3" i
	for i in 1 2 3 4 5; do
		if ip netns exec "$ns" ping $f -c2 -i0.2 -W2 "$dst" >/dev/null 2>&1; then return 0; fi
	done
	return 1
}
expect_ping()    { expect_ok   "$1" _ping "$2" ""  "$3"; }   # <desc> <ns> <dst>
expect_ping6()   { expect_ok   "$1" _ping "$2" -6  "$3"; }
expect_noping()  { expect_fail "$1" _ping "$2" ""  "$3"; }
expect_noping6() { expect_fail "$1" _ping "$2" -6  "$3"; }

# tcp_connect <ns> <host> <port> : a TCP connection to host opens within 2 s,
# IPv4 or IPv6. Not nc: netcat-traditional has no IPv6 at all (and no -6), so
# its exit status reads "refused" for every IPv6 address, reachable or not.
tcp_connect() {
	ip netns exec "$1" python3 -c 'import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 2).close()
except OSError:
    sys.exit(1)' "$2" "$3"
}
# expect_tcp_open/refused "<desc>" <ns> <host> <port>
expect_tcp_open()    { local d="$1" ns="$2" h="$3" p="$4"; expect_ok   "$d" tcp_connect "$ns" "$h" "$p"; }
expect_tcp_refused() { local d="$1" ns="$2" h="$3" p="$4"; expect_fail "$d" tcp_connect "$ns" "$h" "$p"; }

# raw-socket HTTP responder in a server ns (python http.server hangs on
# getfqdn in a resolver-less netns; a raw socket avoids that).
http_server() { # <ns> <bindip> <port> [body]   (bindip may be v4 or v6; strip any [])
	local ns="$1" ip="${2//[\[\]]/}" port="$3" body="${4:-OK}"
	local fam=AF_INET; case "$ip" in *:*) fam=AF_INET6;; esac
	local prog="import socket
s=socket.socket(socket.$fam, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('$ip',$port)); s.listen(16)
b=('$body').encode()
while True:
 c,_=s.accept(); c.recv(4096)
 c.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n'%len(b)+b); c.close()"
	ip netns exec "$ns" python3 -c "$prog" >/dev/null 2>&1 &
	_PIDS+=("$!")
	# Until it listens: a lab whose next line is one request (58, 66) used to
	# win this race by the three or four milliseconds the default receive ring
	# added to the pings in between, and lost it on the low-latency ring.
	local i
	for i in $(seq 1 100); do
		[ -n "$(ip netns exec "$ns" ss -Hltn "sport = :$port" 2>/dev/null)" ] && return 0
		sleep 0.05
	done
	return 0
}
# expect_http "<desc>" <client-ns> <url>  (retried so the listener can come up)
expect_http() {
	local d="$1" ns="$2" url="$3" i out
	for i in $(seq 1 25); do
		out=$(ip netns exec "$ns" curl -s -m2 "$url" 2>/dev/null) && [ -n "$out" ] && { pass "$d"; return; }
		sleep 0.2
	done
	fail "$d (no HTTP response)"
}

# capture <ns> <iface> <bpf> <outfile>  : background tcpdump; returns after
# it is ready. Stop with stop_capture.
capture() {
	local ns="$1" iface="$2" bpf="$3" out="$4"
	local pfx
	if [ "$ns" = root ]; then pfx=(); else pfx=(ip netns exec "$ns"); fi
	local err="$out.stderr"; : >"$err"
	"${pfx[@]}" tcpdump -i "$iface" -n -e --immediate-mode -B 8192 ${CAPTURE_OPTS:-} -w "$out" $bpf >/dev/null 2>"$err" &
	_CAP_PID=$!
	_PIDS+=("$_CAP_PID")
	# tcpdump prints "listening on <iface>, link-type ..." on stderr once the
	# capture is actually live. Wait for THAT rather than sleeping a fixed 0.5s.
	# The old sleep was the single biggest source of flakiness in capture-based
	# scenarios: anything sent before tcpdump was listening was never recorded,
	# and a missing packet reads as "the dataplane did not reply" rather than as
	# a test that started measuring too late. Polling also returns as soon as it
	# is ready, which is usually well under 0.5s.
	if ! wait_for 10 grep -q "listening on" "$err"; then
		info "capture on $iface never announced readiness; results may be incomplete"
	fi
}
stop_capture() { kill "$_CAP_PID" 2>/dev/null; wait "$_CAP_PID" 2>/dev/null; }

# Counting a burst. A capture that counts packets sent in one burst (192 UDP
# packets by udp_flows, say) must not lose one of its own, or the count reads as
# the router's loss. Two things lost them:
#   - In immediate mode the 8 MiB buffer is a ring of frames as large as the snap
#     length, and with tcpdump's default of 262144 bytes that is 128 frames. A burst
#     of 192 while tcpdump is not on a CPU overflows it: "128 packets captured,
#     192 packets received by filter, 64 packets dropped by kernel".
#   - Stopping the capture a fixed 0.5 s after the send, read or not.
# capture_burst <ns> <iface> <bpf> <outfile> : capture with a snap length of 256
# bytes (the ring then holds thousands of frames) and written a packet at a time,
# so that the file can be counted while the capture runs. For counting and for
# reading headers, not for payloads.
capture_burst() { CAPTURE_OPTS="-s 256 -U" capture "$@"; }
# capture_count <pcap> : the packets in it so far. -1 if it cannot be read at all:
# a capture that did not run is not one that saw nothing, and a check for "none"
# must not pass on it.
capture_count() {
	local n
	n=$(set +o pipefail; tcpdump -n -r "$1" 2>/dev/null | wc -l)
	[ "$n" -gt 0 ] || tcpdump -n -r "$1" >/dev/null 2>&1 || n=-1
	echo "$n"
}
# capture_settle <want> <pcap>... : wait until each capture is finished: it has
# <want> packets, or nothing new has come for half a second (a capture that is to
# stay empty, or to get a part of the burst). Four seconds at most (CAPTURE_SETTLE).
# It does not decide anything: the caller counts afterwards.
capture_settle() {
	local want="$1"; shift
	local f n i all last=() quiet=() t=0 max=$(( ${CAPTURE_SETTLE:-4} * 10 ))
	for f in "$@"; do last+=(none); quiet+=(0); done
	while [ "$t" -lt "$max" ]; do
		all=1; i=0
		for f in "$@"; do
			n=$(capture_count "$f")
			if [ "$n" = "${last[i]}" ]; then quiet[i]=$((quiet[i] + 1)); else quiet[i]=0; last[i]=$n; fi
			[ "$n" -ge "$want" ] || [ "${quiet[i]}" -ge 5 ] || all=0
			i=$((i + 1))
		done
		[ "$all" = 1 ] && break
		sleep 0.1; t=$((t + 1))
	done
	sleep 0.2 # one packet too many is seen as well
}
# capture_end <pid>... : stop captures with SIGINT and wait until they have
# exited, so that each has written its file and its totals. SIGTERM for one that
# has not gone after two seconds.
capture_end() {
	local p i
	kill -INT "$@" 2>/dev/null
	for p in "$@"; do
		for i in $(seq 1 20); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
		kill -TERM "$p" 2>/dev/null
		wait "$p" 2>/dev/null
	done
	return 0
}
# capture_totals <pcap> : tcpdump's own totals for that capture (captured,
# received by filter, dropped by kernel) on one line. Print it when a count is
# wrong: it tells a packet that never arrived from one the capture lost.
capture_totals() { grep -E "packets? (captured|received by filter|dropped by kernel)" "$1.stderr" 2>/dev/null | tr '\n' ',' | sed 's/,$//'; }
# pcap_has / pcap_lacks "<desc>" <pcap> <tcpdump-filter-or-grep-pattern>
# NOTE: read the whole decode into a variable and grep the herestring — never
# `tcpdump | grep -q` here. Under `set -o pipefail`, grep -q exits on the first
# match, tcpdump's remaining writes die EPIPE, and the pipeline reports FAILURE
# on a big capture with an early match (and pcap_lacks would report a false
# PASS). Same SIGPIPE class expect_show already guards against.
pcap_has() {
	local d="$1" f="$2" pat="$3" out
	out=$(tcpdump -n -r "$f" 2>/dev/null)
	if grep -qE "$pat" <<<"$out"; then pass "$d"; else fail "$d (pattern '$pat' not in capture)"; fi
}
pcap_lacks() {
	local d="$1" f="$2" pat="$3" out
	out=$(tcpdump -n -r "$f" 2>/dev/null)
	if grep -qE "$pat" <<<"$out"; then fail "$d (pattern '$pat' present, should be absent)"; else pass "$d"; fi
}
# L2-aware variant: reads with -e so the ethernet/VLAN header is decoded (the
# plain -r output omits MACs and 802.1Q tags). Use for "vlan N", MAC, ethertype.
pcap_has_l2() {
	local d="$1" f="$2" pat="$3" out
	out=$(tcpdump -e -n -r "$f" 2>/dev/null)
	if grep -qE "$pat" <<<"$out"; then pass "$d"; else fail "$d (pattern '$pat' not in capture)"; fi
}

# expect_show "<desc>" <socket> <pattern> -- <show args...>
# NOTE: capture the show output into a variable and THEN grep it, rather than piping
# `rc ... | grep -q`. `grep -q` closes the pipe on its first match, and on a LARGE output
# (e.g. a >48-term ACL) that SIGPIPE races teractl mid-write and can truncate the
# stream before the match — the pattern is present yet the pipe reports no match.
# Reading the whole output first avoids the early close entirely.
expect_show() {
	local d="$1" sock="$2" pat="$3"; shift 3; [ "$1" = "--" ] && shift
	local i out
	# retry: a show command can momentarily return empty right after a heavy traffic
	# burst (the worker is busy building the snapshot); poll ~4s before giving up.
	for i in $(seq 1 10); do
		out=$(rc "$sock" "$@" 2>/dev/null)
		if printf '%s' "$out" | grep -qE "$pat"; then pass "$d"; return; fi
		sleep 0.4
	done
	fail "$d (pattern '$pat' not in: teractl $*)"
}
expect_noshow() {
	local d="$1" sock="$2" pat="$3"; shift 3; [ "$1" = "--" ] && shift
	local out; out=$(rc "$sock" "$@" 2>/dev/null)
	if printf '%s' "$out" | grep -qE "$pat"; then fail "$d (pattern '$pat' unexpectedly present)"; else pass "$d"; fi
}

# acl_hits <socket> <term-name> : per-term HITS from `show acl -json` (0 if
# absent). Used to assert ACL matches whose criteria (flags/frag/length/icmp)
# the text MATCH column does not render.
acl_hits() {
	rc "$1" -json show acl 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin)
fs=d if isinstance(d,list) else d.get('filters',d.get('Filters',[]))
h=0
for f in fs:
    for t in f.get('terms',f.get('Terms',[])):
        if t.get('name',t.get('Name'))=='$2': h=t.get('hits',t.get('Hits',0))
print(h)" 2>/dev/null || echo 0
}
# expect_acl_hit "<desc>" <socket> <term> <before> : PASS if HITS now exceeds before
expect_acl_hit() {
	local d="$1" sock="$2" term="$3" before="$4" now
	now=$(acl_hits "$sock" "$term")
	if [ "${now:-0}" -gt "${before:-0}" ]; then pass "$d ($before -> $now)"; else fail "$d (HITS $before -> $now, expected increase)"; fi
}

# expect_reject_config "<desc>" <conf-file> <errstr> : teraplane must refuse to
# boot (exit != 0) and print errstr to stderr.
expect_reject_config() {
	local d="$1" conf="$2" errstr="$3" out rc_
	out=$("$TERAPLANE" -config "$conf" -socket "$RUNDIR/reject.sock" -state-dir "" -log-level error 2>&1)
	rc_=$?
	if [ "$rc_" != 0 ] && echo "$out" | grep -qiE "$errstr"; then
		pass "$d"
	else
		fail "$d (rc=$rc_, output missing '$errstr': $(echo "$out" | tail -1))"
	fi
}
expect_accept_config() {
	local d="$1" conf="$2"
	if "$TERAPLANE" -config "$conf" -socket "$RUNDIR/accept.sock" -state-dir "" -log-level error >/dev/null 2>&1 & then
		local pid=$!
		local ok=1 i
		for i in $(seq 1 40); do [ -S "$RUNDIR/accept.sock" ] && { ok=0; break; }; kill -0 $pid 2>/dev/null || { ok=1; break; }; sleep 0.1; done
		kill $pid 2>/dev/null; wait $pid 2>/dev/null
		rm -f "$RUNDIR/accept.sock"
		[ "$ok" = 0 ] && pass "$d" || fail "$d (valid config did not boot)"
	fi
}

# --- lifecycle --------------------------------------------------------------
_cleanup() {
	[ -n "${_CLEANED:-}" ] && return; _CLEANED=1   # idempotent: EXIT + a signal trap both fire
	local p ns l
	_watchdog_stop   # cancel the self-timeout (subshell + its sleep child)
	# FRR's daemons are nobody's children: a scenario that starts them where Teraplane
	# runs has a frr_stop, which it calls itself when it gets to its end.
	declare -F frr_stop >/dev/null && frr_stop
	# kill each tracked PID AND its children: a backgrounded `ip netns exec <cmd>`
	# forks the real worker (ping/tcpdump/...), which would otherwise survive.
	for p in "${_PIDS[@]:-}"; do pkill -9 -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; done
	# Give SIGTERM room, and SAY SO when it was not enough. A fixed 0.2s before
	# SIGKILL was a shade over the measured shutdown (~0.11s for a daemon with a
	# connected memif peer), so a slow or wedged exit was killed and looked
	# identical to a clean one -- which hides exactly the class of bug an e2e
	# suite is here to catch. The poll returns as soon as the process is gone,
	# so a healthy run is no slower than before.
	local waited=0 alive
	while [ "$waited" -lt 50 ]; do
		alive=0
		for p in "${_PIDS[@]:-}"; do kill -0 "$p" 2>/dev/null && alive=1; done
		[ "$alive" -eq 0 ] && break
		sleep 0.1
		waited=$((waited + 1))
	done
	for p in "${_PIDS[@]:-}"; do
		if kill -0 "$p" 2>/dev/null; then
			printf '  %s pid %s ignored SIGTERM for 5s; SIGKILLing it. A daemon that will not stop is a bug, not cleanup noise.\n' \
				"$(_red WARN)" "$p" >&2
			pkill -9 -P "$p" 2>/dev/null
			kill -9 "$p" 2>/dev/null
		fi
	done
	# Belt and braces: a backgrounded `ip netns exec <ns> ping ...` whose parent was
	# killed directly leaves the ping orphaned (re-parented to init) but still INSIDE the
	# netns. Kill everything left in each of this test's namespaces before deleting them,
	# so nothing lingers to hold resources. Then delete the namespaces and links.
	for ns in "${_NS[@]:-}"; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
		ip netns del "$ns" 2>/dev/null
	done
	for l in "${_LINK[@]:-}"; do ip link del "$l" 2>/dev/null; done
	_keep_logs
	rm -rf "$RUNDIR"
}

# E2E_KEEP_LOGS=<dir> keeps what the scenario's daemons logged, under
# <dir>/<scenario>/, instead of deleting it with the run directory. It is for
# a sweep that wants to read every daemon's closing lines afterwards: a
# warning that no scenario asserts on is otherwise gone when the scenario
# ends. A daemon restarted through start_teraplane has its earlier log kept
# too; a scenario that launches the daemon itself keeps only the last one.
_keep_logs() {
	[ -n "${E2E_KEEP_LOGS:-}" ] || return 0
	local keep="$E2E_KEEP_LOGS/$(basename "$(cd "$(dirname "$0")" && pwd)")" f
	mkdir -p "$keep" 2>/dev/null || return 0
	for f in "$@" "$RUNDIR"/*.log; do
		[ -s "$f" ] && cp --backup=numbered "$f" "$keep/" 2>/dev/null
	done
	return 0
}
# On a signal (incl. the watchdog's SIGTERM), clean up THEN exit — a bare trap handler
# would run _cleanup but let the shell keep going. The EXIT trap re-invokes _cleanup, which
# is guarded to run once.
trap '_cleanup; exit 143' INT TERM
trap _cleanup EXIT

finish() {
	printf '\n%s  %s passed, %s failed\n' "$(_cyn "== result ==")" "$(_grn "$PASS")" "$([ "$FAIL" -eq 0 ] && _grn 0 || _red "$FAIL")"
	# A scenario that asserted NOTHING is not a pass. Without this, a setup step
	# that silently no-ops -- a topology that never came up, a helper that
	# returned early, a gate that skipped without saying so -- reports green, and
	# green is the one result nobody reads twice. This is the per-scenario twin
	# of the suite-level NOTHING RAN guard in the Makefile, and the same class of
	# bug as a skip path exiting 0 (356-tailscale-live did exactly that and was
	# counted as a pass).
	if [ "$PASS" -eq 0 ] && [ "$FAIL" -eq 0 ]; then
		printf '  %s scenario asserted nothing; that is a failure, not a pass\n' "$(_red FAIL)"
		return 1
	fi
	[ "$FAIL" -eq 0 ]
}

# run preflight + build immediately on source
preflight
build_binaries
