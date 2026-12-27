#!/usr/bin/env bash
# Is this still the process it was? A PID alone does not say: it is used again, and
# `kill -0` also succeeds for a zombie that its parent never collects.

# proc_id <pid> : <pid>:<start time> of a running process, and nothing for one that has
# ended. The program's name in the stat line can hold spaces and brackets; the state
# and the rest come after its last bracket.
proc_id() {
	local pid="$1" s
	{ s=$(<"/proc/$pid/stat"); } 2>/dev/null || return 1
	set -- ${s##*) }
	case "${1:-Z}" in Z | X) return 1 ;; esac
	echo "$pid:${20}"
}
# proc_is <pid>:<start time> : that process still runs
proc_is() { [ "$(proc_id "${1%:*}")" = "$1" ]; }
