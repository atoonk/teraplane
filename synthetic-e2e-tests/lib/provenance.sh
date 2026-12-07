#!/usr/bin/env bash
# provenance.sh - state, up front, exactly what this run is about to exercise.
#
# A suite is only worth as much as your confidence in WHAT it ran. A full sweep
# once executed a stale copy of the scenario tree on a remote box and reported
# green; nothing in thousands of lines of output would have revealed it, and it
# was caught only by grepping the remote for a guard string somebody happened to
# remember writing. The tree digest below changes whenever any run.sh or lib file
# changes, so a stale checkout shows up in the first ten lines of the log instead
# of being discovered by accident three runs later.
#
# Everything here is best-effort and never fails the run: the rig boxes have no
# git, and some have no Go toolchain (binaries are shipped prebuilt). A line that
# cannot be determined is simply omitted rather than aborting the suite.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 0
REPO="$(cd .. && pwd)"
BIN="$REPO/bin"

# Build if missing, so the banner is meaningful on a fresh checkout rather than
# reporting MISSING for the binaries the first scenario is about to build anyway.
# Same command as build_binaries() in common.sh; keep the two in step.
if [ ! -x "$BIN/teraplane" ] || [ ! -x "$BIN/teractl" ]; then
	( cd "$REPO" && go build -o "$BIN/teraplane" ./cmd/teraplane && go build -o "$BIN/teractl" ./cmd/teractl ) >/dev/null 2>&1 || true
fi

_sha() { [ -x "$1" ] && sha256sum "$1" | cut -c1-16 || echo "MISSING"; }

printf '\033[1;36m========== provenance ==========\033[0m\n'
printf '  host           %s (%s cores, kernel %s)\n' "$(hostname)" "$(nproc)" "$(uname -r)"
printf '  teraplane          %s\n' "$(_sha "$BIN/teraplane")"
printf '  teractl      %s\n' "$(_sha "$BIN/teractl")"

# The dependency that most often moves underneath us, read from the binary
# itself rather than from go.mod, so it reflects what is actually linked.
if [ -x "$BIN/teraplane" ] && command -v go >/dev/null 2>&1; then
	afxdp=$(go version -m "$BIN/teraplane" 2>/dev/null | awk '$2=="github.com/atoonk/go-afxdp"{print $3; exit}')
	[ -n "${afxdp:-}" ] && printf '  go-afxdp       %s\n' "$afxdp"
fi

# Digest of everything that DEFINES the tests, so a stale tree cannot pass itself
# off as a current one. Sorted explicitly: glob order must not change the digest.
nscen=$(for d in [0-9]*/; do [ -f "$d/run.sh" ] && echo "$d"; done | wc -l)
tree=$( { ls lib/*.sh [0-9]*/run.sh 2>/dev/null | LC_ALL=C sort | xargs cat; } 2>/dev/null | sha256sum | cut -c1-16)
printf '  scenario tree  %s (%s scenarios)\n' "$tree" "$nscen"

if command -v git >/dev/null 2>&1 && git -C "$REPO" rev-parse --git-dir >/dev/null 2>&1; then
	dirty=$([ -n "$(git -C "$REPO" status --porcelain 2>/dev/null)" ] && echo ' (dirty)')
	printf '  commit         %s%s\n' "$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null)" "$dirty"
fi
printf '\n'
exit 0
