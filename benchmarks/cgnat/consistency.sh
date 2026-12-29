#!/usr/bin/env bash
# What `teractl -json show nat consistency` says, in one word. Sourced by the scripts that
# need it, on both rigs.

# consistency_verdict reads the JSON from stdin and prints one of:
#   <n>          the store checked itself and found n violations; only 0 is a clean result
#   INDEX-NOT-CHECKED  it found none, but left out a part of the session index
#   NO-COUNTS    it found none, but was too busy to compare its counts
#   COUNTS-OPEN  the same, and what kept it busy did not move during the check
#   NOT-CHECKED  NAT is not configured, so nothing was examined
#   READ-FAILED  that was no answer, or not a whole one
# A check that did not run must never render as clean.
consistency_verdict() {
    python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    n, found = d["count"], d["violations"]
    if type(n) is not int or n != len(found): raise ValueError
    damage = [v for v in found if v["check"] != "index-not-checked"]
    if not d["checked"]: print("NOT-CHECKED")
    elif damage: print(len(damage))
    elif found: print("INDEX-NOT-CHECKED")
    elif d.get("countsOpen"): print("COUNTS-OPEN")
    elif d.get("countsSkipped"): print("NO-COUNTS")
    else: print(0)
except Exception:
    print("READ-FAILED")' 2>/dev/null || printf 'READ-FAILED\n'
}

# consistency_at_rest <file> <command...> is for a router without traffic. It runs the
# command, keeps its answer in the file and prints the verdict. Sessions may still be
# expiring, so it asks again, for half a minute, as long as the answer is NO-COUNTS. After
# that only 0 is a pass: work on a session was begun and is never done.
consistency_at_rest() {
    local file=$1 n i; shift
    for i in 1 2 3 4 5 6 7 8 9 10; do
        "$@" > "$file" 2>/dev/null
        n=$(consistency_verdict < "$file")
        [ "$n" = NO-COUNTS ] || break
        sleep "${CONSISTENCY_WAIT:-3}"
    done
    printf '%s\n' "$n"
}
