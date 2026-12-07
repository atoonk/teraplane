#!/usr/bin/env bash
# 475 - what a restart, a failed write and a read-only disk leave behind.
#
# Four contracts of the commit machinery, at the daemon:
#
# 1. A restart on the configuration the last commit left adds nothing to the
#    rollback ring. It used to add a "boot" entry each time, so `rollback 1`
#    after a restart loaded what was already running, and 50 restarts pushed
#    every real commit out of the ring.
# 2. Temp files a killed daemon left next to the config file and in the ring
#    are removed at boot. They are whole configurations.
# 3. A commit that is running and could not be written is written by the next
#    `commit`, which says so. It used to answer "No changes." with the file
#    still behind, and `status` kept the DEGRADED line after a later save.
# 4. A state directory that cannot be written does not keep the router down.
#    The daemon used to exit on the lock file; it starts, forwards, and says
#    in `status` what it is missing. The lock still holds.
#
#   hostA 10.75.0.10 - e475a teraplane e475b - hostB 10.75.9.2 (owns 10.75.2x.10)
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-150}"
source "$(dirname "$0")/../lib/common.sh"
T=e475
SOCK="$RUNDIR/$T.sock"
CFG="$RUNDIR/cfg"; CONF="$CFG/router.conf"
MNT="$RUNDIR/$T-disk"; STATE="$MNT/state"

# The state directory lives on a tmpfs of its own so it can go read-only. A
# run that was SIGKILLed leaves that mount behind; take those away first.
awk -v pat="/$T-disk\$" '$2 ~ /^\/tmp\/teraplane-e2e\./ && $2 ~ pat {print $2}' /proc/mounts | xargs -r -n1 umount -l 2>/dev/null
mkdir -p "$CFG" "$MNT"
mount -t tmpfs -o size=4m tmpfs "$MNT" || { fail "cannot mount a tmpfs for the state dir"; finish; exit 1; }
_unmount() { umount -l "$MNT" 2>/dev/null; }
trap '_unmount; _cleanup; exit 143' INT TERM
trap '_unmount; _cleanup' EXIT
mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.75.0.10/24 dev eth0; innns $T-a ip route add default via 10.75.0.1
innns $T-b ip addr add 10.75.9.2/24 dev eth0;  innns $T-b ip route add default via 10.75.9.1
for n in 20 21 22 23; do innns $T-b ip addr add 10.75.$n.10/24 dev eth0; done
cat >"$CONF" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.75.0.1/24;
    }
    ${T}b {
        driver afpacket;
        address 10.75.9.1/24;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$CONF" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

addroute() { # <n> : stage and commit 10.75.<n>.0/24; prints the commit's output
	rc "$SOCK" set routing table main route 10.75.$1.0/24 next-hop 10.75.9.2 >/dev/null 2>&1
	rc "$SOCK" commit -comment "add-$1" 2>&1
}
ring() { rc "$SOCK" show commits 2>/dev/null | awk 'NR>1 {print $NF}' | tr '\n' ' '; }
restart() { # <signal>
	kill "-$1" "$LASTPID" 2>/dev/null
	local i; for i in $(seq 1 60); do kill -0 "$LASTPID" 2>/dev/null || break; sleep 0.1; done
	rm -f "$SOCK"
	start_teraplane "$CONF" "$SOCK" "$STATE"
}
unsaved_lines() { rc "$SOCK" status 2>/dev/null | grep -c "DEGRADED.*could not be written"; }

section "1. restarts on an unchanged configuration add nothing to the ring"
addroute 20 >/dev/null; addroute 21 >/dev/null
expect_ping "10.75.21.10 reachable before any restart" $T-a 10.75.21.10
BEFORE=$(ring)
[ "$BEFORE" = "add-21 add-20 boot " ] && pass "the ring holds two commits and the first boot" || fail "ring before: '$BEFORE'"
# Stale temp files, as a kill between create and rename leaves them. And two
# files that are nobody's temp file.
echo stale >"$STATE/commits/00000001763000000000000000.json.tmp-1234567"
echo stale >"$CONF.tmp-424242"
echo keep  >"$CFG/router.conf.bak"
echo keep  >"$STATE/commits/notes.txt"
restart KILL || { fail "no restart after kill -9"; finish; exit 1; }
restart TERM || { fail "no restart after SIGTERM"; finish; exit 1; }
restart KILL || { fail "no restart after the second kill -9"; finish; exit 1; }
AFTER=$(ring)
[ "$AFTER" = "$BEFORE" ] && pass "three restarts later the ring is the same three entries" || fail "ring after three restarts: '$AFTER'"
N=$(ls "$STATE/commits" | grep -c '\.json$')
[ "$N" = 3 ] && pass "three record files on disk" || fail "$N record files on disk"
rc "$SOCK" rollback 1 >/dev/null 2>&1
rc "$SOCK" commit -comment rb-undo >/dev/null 2>&1
sleep 0.3
expect_noshow "rollback 1 after a restart removed the last commit's route" "$SOCK" "10.75.21.0/24" -- show config
expect_show   "and kept the one before it" "$SOCK" "10.75.20.0/24" -- show config
expect_noping "10.75.21.10 is unreachable again" $T-a 10.75.21.10

section "2. temp files of a killed daemon are gone, other files are not"
[ -e "$STATE/commits/00000001763000000000000000.json.tmp-1234567" ] && fail "the ring's stale temp file survived the boots" || pass "the ring's stale temp file was removed"
[ -e "$CONF.tmp-424242" ] && fail "the config file's stale temp file survived the boots" || pass "the config file's stale temp file was removed"
[ -e "$CFG/router.conf.bak" ] && [ -e "$STATE/commits/notes.txt" ] && pass "files that are not temp files were left alone" || fail "the boot removed a file that was not its own"

section "3. a commit that could not be written is written by the next commit"
# The config directory becomes a regular file: every write under it fails.
mv "$CFG" "$CFG.away" && : >"$CFG"
OUT=$(addroute 22)
echo "$OUT" | grep -q "NOT saved" && pass "the commit says it is running and not saved" || fail "no warning: $OUT"
expect_ping "the unsaved commit forwards" $T-a 10.75.22.10
[ "$(unsaved_lines)" = 1 ] && pass "status has one DEGRADED line for it" || fail "status: $(rc "$SOCK" status 2>&1 | grep DEGRADED)"
OUT=$(rc "$SOCK" commit 2>&1)
echo "$OUT" | grep -q "NOT saved" && pass "commit again, disk still broken: still reported as not saved" || fail "second commit claims otherwise: $OUT"
[ "$(unsaved_lines)" = 1 ] && pass "and still one DEGRADED line, not two" || fail "DEGRADED lines: $(unsaved_lines)"
rm -f "$CFG" && mv "$CFG.away" "$CFG"
grep -q "10.75.22.0/24" "$CONF" && fail "rig: the file already has the route" || true
OUT=$(rc "$SOCK" commit 2>&1)
echo "$OUT" | grep -q "had not been saved; it is in the config file now" && pass "disk fixed: commit writes it and says so" || fail "commit after the fix: $OUT"
grep -q "10.75.22.0/24" "$CONF" && pass "the config file holds the commit" || fail "the config file is still behind"
[ "$(unsaved_lines)" = 0 ] && pass "the DEGRADED line is gone" || fail "status still says: $(rc "$SOCK" status 2>&1 | grep DEGRADED)"
OUT=$(rc "$SOCK" commit 2>&1)
echo "$OUT" | grep -q "had not been saved" && fail "a further commit reports a save again: $OUT" || pass "a further commit has nothing to save"

section "4. a read-only state directory does not keep the router down"
kill "$LASTPID"; for i in $(seq 1 60); do kill -0 "$LASTPID" 2>/dev/null || break; sleep 0.1; done; rm -f "$SOCK"
mount -o remount,ro "$MNT" || { fail "remount read-only"; finish; exit 1; }
touch "$STATE/probe" 2>/dev/null && fail "rig: the read-only state dir takes writes" || true
if start_teraplane "$CONF" "$SOCK" "$STATE"; then
	pass "the daemon started on a read-only state directory"
	expect_ping "and forwards the configuration it was restarted with" $T-a 10.75.22.10
	expect_show "status says what is missing" "$SOCK" "DEGRADED.*boot: the state directory .* cannot be written" -- status
	OUT=$(timeout 30 "$TERAPLANE" -config "$CONF" -socket "$RUNDIR/second.sock" -state-dir "$STATE" 2>&1); RC=$?
	[ "$RC" != 0 ] && [ "$RC" != 124 ] && echo "$OUT" | grep -q "in use by another daemon" \
		&& pass "a second daemon on the same state directory is still refused" || fail "second daemon rc=$RC: $(echo "$OUT" | tail -2)"
	OUT=$(addroute 23)
	echo "$OUT" | grep -q "not in the rollback ring" && pass "a commit made now warns that it cannot be rolled back to" || fail "no ring warning: $OUT"
	expect_ping "that commit forwards" $T-a 10.75.23.10
	grep -q "10.75.23.0/24" "$CONF" && pass "and is in the config file, which is on a healthy disk" || fail "the commit did not reach the config file"
	kill "$LASTPID"; for i in $(seq 1 60); do kill -0 "$LASTPID" 2>/dev/null || break; sleep 0.1; done; rm -f "$SOCK"
	mount -o remount,rw "$MNT"
	if start_teraplane "$CONF" "$SOCK" "$STATE"; then
		expect_noshow "disk writable again: no DEGRADED line after a restart" "$SOCK" "DEGRADED" -- status
		TOP=$(ring | awk '{print $1}')
		[ "$TOP" = boot ] && pass "the boot is recorded, since it runs a configuration the ring never got" || fail "ring top is '$TOP': $(ring)"
		expect_ping "forwarding after the last restart" $T-a 10.75.23.10
	else
		fail "no restart once the state directory was writable again"
	fi
else
	fail "the daemon did not start on a read-only state directory: $(tail -2 "$LASTLOG")"
	mount -o remount,rw "$MNT"
fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
