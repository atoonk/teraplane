#!/usr/bin/env bash
# 423 — the management plane is a trust boundary, and a config path is not a
# licence to delete files.
#
# Four properties. The first three were absent and are reachable by anyone who
# can talk to the socket, without sending a single packet; the fourth is the
# one listener strangers may reach:
#
#   1. A SOCKET PATH IS NOT A DELETE INSTRUCTION. memif and vhost-user cleared
#      their configured socket path with an unconditional os.Remove before
#      binding. The path is a free-form config leaf and it arrives over the
#      management API, so `memif { socket "/etc/shadow"; }` made a root daemon
#      unlink that file. The commit must be refused and the file must survive.
#
#   2. A GEOIP DOWNLOAD LANDS WHERE THE DAEMON OWNS. POST /v1/geoip/download
#      took its destination from the request body and renamed a 0644 file over
#      it, as root. A path outside the state directory must be refused.
#
#   3. DEBUG SURFACES ARE BOUNDED. Trace count is armed on EVERY worker and
#      retained until the next arm, so an unbounded count is one API call away
#      from an out-of-memory kill.
#
#   4. THE STATUS PAGE IS READ-ONLY AND JUDGES THE TCP PEER. `system web` is
#      an HTTP listener meant for a LAN. Its allow-list is decided on the
#      socket's peer address, never on X-Forwarded-For / X-Real-IP /
#      Forwarded (anyone can send those), and nothing that writes -- the
#      candidate, trace, capture, the geoip download -- is routed on it.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-120}"
source "$(dirname "$0")/../lib/common.sh"
T=e423
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/$T-state"
mkdir -p "$STATE"

section "Topology: one interface, and a file that must not be touched"
nsadd $T-l
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0

# The bystander. The guard is about the TYPE of the object at the path, not
# about which path it is, so an ordinary file in the run directory proves it
# exactly as well as /etc/shadow would -- and cannot damage the host if the
# assertion is wrong.
VICTIM="$RUNDIR/$T-precious.conf"
echo "this file must survive the run" >"$VICTIM"

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane did not start"; finish; exit 1; }

section "1. A memif socket pointed at a regular file is refused, and the file survives"
# memif needs a memif-ONLY config: mixing drivers is rejected by an unrelated
# validation rule, and a refusal for the wrong reason would let this assertion
# pass while the guard it is aiming at does nothing. So this is a second daemon,
# whose whole interface set is memif, whose socket path is the bystander file.
cat >"$RUNDIR/memif.conf" <<EOF
system { hostname $T-m; }
interfaces {
    memif0 { driver memif; mac 02:00:00:00:04:23; memif { socket "$VICTIM"; id 0; } address 10.4.23.1/24; }
}
routing { table main { } }
EOF
MSOCK="$RUNDIR/$T-m.sock"
# Bounded: a daemon that ACCEPTS the path starts normally and serves forever,
# so without the timeout this assertion would hang rather than fail. 124 is
# "still running", which is exactly the failure.
timeout 15 "$TERAPLANE" -config "$RUNDIR/memif.conf" -socket "$MSOCK" -log-level info >"$RUNDIR/$T-m.log" 2>&1
MRC=$?
if [ "$MRC" -eq 124 ]; then
	fail "teraplane started and bound over a regular file (it kept running)"
elif [ "$MRC" -ne 0 ]; then
	pass "teraplane refused to start with a memif socket pointed at a regular file (exit $MRC)"
else
	fail "teraplane exited 0 with a memif socket pointed at a regular file"
fi
grep -qi "not a unix socket" "$RUNDIR/$T-m.log" \
	&& pass "the refusal names what it found instead of a socket" \
	|| fail "refusal did not explain itself: $(tail -3 "$RUNDIR/$T-m.log")"
if [ -f "$VICTIM" ] && grep -q "must survive" "$VICTIM"; then
	pass "the file named as a memif socket was not deleted"
else
	fail "THE DAEMON DELETED A FILE NAMED AS A SOCKET PATH (this is the bug)"
fi

# And the original daemon is untouched by any of that.
STATUS=$(api "$SOCK" http://localhost/v1/status)
echo "$STATUS" | grep -q generation \
	&& pass "the running daemon is still serving" \
	|| fail "the running daemon stopped answering: $STATUS"

section "2. A geoip download outside the state directory is refused"
ESCAPE="$RUNDIR/$T-escape.mmdb"
for DEST in /etc/ld.so.preload "$ESCAPE"; do
	OUT=$(api "$SOCK" -X POST -H 'Content-Type: application/json' \
		-d "{\"provider\":\"dbip\",\"dest\":\"$DEST\"}" http://localhost/v1/geoip/download)
	echo "$OUT" | grep -qi 'outside\|absolute\|not a configured' \
		&& pass "geoip download to $DEST refused" \
		|| fail "geoip download to $DEST not refused: $OUT"
done
if [ ! -e "$ESCAPE" ]; then pass "the out-of-tree destination was never created"
else fail "the refused download created $ESCAPE anyway"; fi

section "3. Debug surfaces are bounded"
OUT=$(api "$SOCK" -X POST -H 'Content-Type: application/json' \
	-d '{"count":100000000}' http://localhost/v1/trace)
echo "$OUT" | grep -qi maximum \
	&& pass "an absurd trace count is refused rather than armed on every worker" \
	|| fail "an absurd trace count was accepted: $OUT"
OUT=$(api "$SOCK" -X POST -H 'Content-Type: application/json' -d '{"count":8}' http://localhost/v1/trace)
echo "$OUT" | grep -q armed \
	&& pass "a reasonable trace count is still accepted" \
	|| fail "a reasonable trace count was refused: $OUT"
OUT=$(api "$SOCK" "http://localhost/v1/capture?iface=${T}l&count=1&maxwait=999999999")
echo "$OUT" | grep -qi maximum \
	&& pass "an unbounded capture maxwait is refused (it holds the only capture slot)" \
	|| fail "an unbounded capture maxwait was accepted: $OUT"

section "4. The status page is a read-only listener that judges the TCP peer"
# `system web` is the one HTTP listener strangers may reach. Two properties
# make it safe to put on a LAN: the allow-list is decided on the socket's peer
# address and never on a header anyone can send, and nothing that writes is
# routed on it -- not the candidate, not trace, not the geoip download above.
WP=$((18700 + RANDOM % 200))
rc "$SOCK" set system web listen 127.0.0.1 >/dev/null && rc "$SOCK" set system web port $WP >/dev/null \
    && rc "$SOCK" set system web allow 10.0.0.10/32 >/dev/null && rc "$SOCK" commit >/dev/null 2>&1 \
    && pass "a web listener on 127.0.0.1:$WP allowing only 10.0.0.10 committed live" || fail "web listener commit failed"
wcode() { local u="$1"; shift; curl -s -o /dev/null --max-time 5 -w '%{http_code}' "$@" "http://127.0.0.1:$WP$u"; }
web_up() { [ "$(wcode /api/v1/status)" != 000 ]; }
expect_eventually "the listener is up" 10 web_up
[ "$(wcode /api/v1/status)" = 403 ] && pass "a loopback client outside the allow-list is 403" || fail "loopback client got $(wcode /api/v1/status)"
for h in 'X-Forwarded-For: 10.0.0.10' 'X-Real-IP: 10.0.0.10' 'Forwarded: for=10.0.0.10' 'X-Forwarded-For: 127.0.0.1, 10.0.0.10'; do
    [ "$(wcode /api/v1/status -H "$h")" = 403 ] && pass "'$h' does not make the client 10.0.0.10" || fail "'$h' granted access"
done
rc "$SOCK" set system web allow 127.0.0.1/32 >/dev/null && rc "$SOCK" commit >/dev/null 2>&1
allowed() { [ "$(wcode /api/v1/status)" = 200 ]; }
expect_eventually "with 127.0.0.1/32 added to allow, the same client is served" 10 allowed
[ "$(wcode /api/v1/trace -X POST -H 'Content-Type: application/json' -d '{"count":8}')" != 200 ] \
    && pass "trace cannot be armed from the page" || fail "trace armed from the page"
[ "$(wcode /api/v1/geoip/download -X POST -H 'Content-Type: application/json' -d "{\"path\":\"$VICTIM\"}")" != 200 ] \
    && pass "the geoip download is not routed on the page" || fail "geoip download reachable from the page"
[ "$(wcode /api/v1/config/candidate)" = 404 ] && pass "the candidate is not routed on the page" || fail "candidate served from the page"
[ "$(wcode /api/v1/config -X PUT -d 'system { }')" = 405 ] && pass "PUT on the page's config is 405" || fail "PUT config: $(wcode /api/v1/config -X PUT -d x)"
[ "$(wcode /api/v1/capture?iface=${T}l)" != 200 ] && pass "capture is not routed on the page" || fail "capture served from the page"

section "5. The bystander is still there at the end"
if grep -q "must survive" "$VICTIM" 2>/dev/null; then
	pass "bystander file intact after the whole run"
else fail "the bystander file did not survive the run"; fi

finish
