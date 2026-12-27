#!/usr/bin/env bash
# runlab.sh <timeout-seconds> <scenario-dir>
#
# Runs one scenario under the hard timeout, in a process group of its own, and
# when it ends (pass, fail or timeout) kills whatever is left IN THAT GROUP.
#
# The Makefile used to clean up after a failed scenario with `pkill -9 teraplane`
# and `pkill -9 tcpdump`: every such process on the box, whoever started it. A
# red lab took down a daemon under test in another terminal, a soak, a capture
# somebody was reading. The group has every daemon, capture and helper that the
# scenario started, except what became a daemon by itself (FRR, BIRD). That is
# found by E2E_RUN in its environment, which only this run has: the name of a file
# of its own. In that file nsadd writes down each namespace it makes, with its inode,
# and the ones still there are deleted here. The scenario's lock (_lock in
# lib/common.sh) is held until this script has ended.
#
# Job control (set -m) is what gives the background job its own group while
# leaving its signal dispositions alone; a plain `&` in a non-interactive shell
# would start the scenario with SIGINT ignored, which python helpers inherit.
#
# A scenario may carry a lab.env beside its run.sh, with either of:
#   LAB_TIMEOUT=<seconds>  its own budget, when the sweep's default cannot hold
#                          it (460 runs its whole matrix, close to two hours).
#                          Only ever raises the budget.
#   LAB_NETNS=1            run it inside a network namespace of its own. For a
#                          scenario that adds kernel routes or addresses where
#                          teraplane runs (346 mirrors 10.77.0.0/24 routes into the
#                          kernel, and fails on a box where something else
#                          already owns that prefix).
#                          And for one that starts FRR where teraplane runs:
#                          every zebra in a namespace numbers its nexthops from
#                          the same range, so a machine that runs FRR itself has
#                          two of them overwrite each other's routes.
# Both exist so a full sweep can end with nothing failed: a scenario known to
# fail in every sweep teaches people to stop reading the failed list.
set -m
. "$(dirname "$0")/proc.sh"
secs="$1" lab="$2"
LAB_TIMEOUT="" LAB_NETNS=""
[ -f "$lab/lab.env" ] && . "$lab/lab.env"
if [ -n "$LAB_TIMEOUT" ] && [ "$LAB_TIMEOUT" -gt "$secs" ] 2>/dev/null; then secs="$LAB_TIMEOUT"; fi
pre=() ns=""
if [ -n "$LAB_NETNS" ]; then
	ns="lab-$$"
	ip netns add "$ns" && ip netns exec "$ns" ip link set lo up || { echo "runlab: cannot create netns $ns"; exit 1; }
	pre=(ip netns exec "$ns")
fi
E2E_RUN=$(mktemp) || exit 1
E2E_RUNLAB=$(proc_id $$) sig=""
export E2E_RUN E2E_RUNLAB
trap 'sig=1; kill "$pid" 2>/dev/null' INT TERM HUP # timeout passes it on; clean up below
timeout -k 5 "$secs" "${pre[@]}" bash "$lab/run.sh" &
pid=$!
wait "$pid"
rc=$?
while [ -n "$sig" ]; do sig=""; wait "$pid"; rc=$?; done # a signal ends a wait early
trap '' INT TERM HUP
kill -9 -- "-$pid" 2>/dev/null
export -n E2E_RUN # not for the programs below
for i in 1 2 3; do # again, for what was just being started
	left=$(grep -lzsxF "E2E_RUN=$E2E_RUN" /proc/[0-9]*/environ | cut -d/ -f3)
	[ -n "$left" ] || break
	for p in $left; do # the mark again, and the same process before and after it
		id=$(proc_id "$p") && grep -qzsxF "E2E_RUN=$E2E_RUN" "/proc/$p/environ" &&
			proc_is "$id" && kill -9 "$p" 2>/dev/null
	done
	sleep 0.1
done
while read -r name inode; do # another one of the same name is not this scenario's
	f="/run/netns/$name"
	# With LAB_NETNS only its file is here, which is no namespace: the mount was the
	# scenario's own.
	if [ -e "$f" ] && { [ "$(stat -Lc %i "$f")" = "$inode" ] || [ "$(stat -fLc %T "$f")" != nsfs ]; }; then
		ip netns del "$name"
	fi
done <"$E2E_RUN" 2>/dev/null
rm -f "$E2E_RUN"
[ -n "$ns" ] && ip netns del "$ns" 2>/dev/null
[ "$rc" -eq 124 ] && printf '\033[1;31m  (%s: timed out after %ss)\033[0m\n' "$lab" "$secs"
exit "$rc"
