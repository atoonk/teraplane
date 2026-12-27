#!/usr/bin/env bash
# runlab.sh <timeout-seconds> <scenario-dir>
#
# Runs one scenario under the hard timeout, in a process group of its own, and
# when it ends (pass, fail or timeout) kills whatever is left IN THAT GROUP.
#
# The Makefile used to clean up after a failed scenario with `pkill -9 teraplane`
# and `pkill -9 tcpdump`: every such process on the box, whoever started it. A
# red lab took down a daemon under test in another terminal, a soak, a capture
# somebody was reading. The group is exactly "what this scenario started":
# nothing in lib/common.sh or the scenarios calls setsid, so every daemon,
# capture and helper inherits it.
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
timeout -k 5 "$secs" "${pre[@]}" bash "$lab/run.sh" &
pid=$!
wait "$pid"
rc=$?
kill -9 -- "-$pid" 2>/dev/null
if [ -n "$ns" ]; then # what became a daemon there (FRR) has left the group
	ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
	ip netns del "$ns" 2>/dev/null
fi
[ "$rc" -eq 124 ] && printf '\033[1;31m  (%s: timed out after %ss)\033[0m\n' "$lab" "$secs"
exit "$rc"
