#!/usr/bin/env bash
# update-modules.sh [check|rebuild] - keep our dependencies current.
#
# We depend on three DIFFERENT kinds of thing, and they cannot be updated the
# same way:
#
#   1. Published modules we track (go-afxdp). An ordinary `go get @latest`.
#   2. Our forks of tailscale.com and wireguard-go, consumed through `replace`
#      and pinned by pseudo-version. "Latest" here means the head of OUR pushed
#      branch, and moving that pin carries an obligation: third_party/*-patches/
#      must be re-exported to match, or the recorded rebuild instructions
#      reconstruct an OLDER fork. That has already happened once, and the record
#      it produced was missing the fork's replay and nonce security fixes. So
#      this script always re-exports after re-pinning; the two cannot drift.
#   3. Our gobgp fork, also consumed through `replace`. It is a few commits on
#      an upstream tag and keeps no patch series here, so there is nothing to
#      re-export; its pin is moved by hand (third_party/SYNC-FORKS.md).
#
# The two patched forks are read from local clones next to this checkout,
# ../wireguard-go and ../tailscale, or under $FORK_ROOT. Each needs a remote
# named `fork` that points at its GitHub repository.
#
# `check` verifies without changing anything, and answers TWO questions on
# separate lines because they have different remedies:
#   - record:      does the newest recorded patch name the local fork's HEAD?
#                  (this is what the exit status reflects; a missing clone is
#                  UNVERIFIED and fails, never silently "consistent")
#   - portability: does the replace name a published module? A local path is
#                  reported and blocks a release, but it is how a fork is
#                  worked on, so it does not fail the routine check.
# `rebuild` is the strong form of the record check: clone the fork read-only,
# reset to the upstream base, `git am` the series, compare tree hashes.
set -uo pipefail
cd "$(dirname "$0")/.."
GO=${GO:-go}
export GOPRIVATE='github.com/atoonk/*'
export GOFLAGS=-mod=mod
MODE=${1:-update}
# Accept ONLY the three real modes. `update` is mutating -- it re-pins go.mod
# and re-exports the patch series -- so a typo must not fall through to it:
# `chek` used to run the update. Exit 2 is the conventional usage error.
case "$MODE" in
  update|check|rebuild) ;;
  *)
    echo "usage: $(basename "$0") [update|check|rebuild]" >&2
    echo "  update   re-pin each fork to its pushed head and re-export its patches (MUTATES)" >&2
    echo "  check    read-only: patch record vs fork HEAD, and release portability" >&2
    echo "  rebuild  read-only: apply each patch series and compare fork trees" >&2
    exit 2 ;;
esac
rc=0

# fork: <local clone> <module path> <replaced path> <upstream base> <patch dir>
FORK_ROOT=${FORK_ROOT:-$(cd .. && pwd)}
FORKS=(
  "$FORK_ROOT/wireguard-go github.com/atoonk/teraplane-wireguard-go github.com/tailscale/wireguard-go d9d4a79 third_party/wireguard-go-patches"
  "$FORK_ROOT/tailscale    github.com/atoonk/teraplane-tailscale    tailscale.com                     cd34d441b third_party/tailscale-patches"
)

# replace_target: whatever the go.mod replace points at, verbatim.
replace_target() {
  grep -E "^replace $1 =>" go.mod | sed -E 's/^replace [^ ]+ +=> +//'
}
# pinned_sha: the 12-char commit a PUBLISHED pin names, or empty for a
# local-path replace. The old version ran its sed unconditionally, and on a
# local path nothing matched, so the whole directive fell through where a hash
# belonged and DRIFT printed "go.mod pin replace tailscale.com => /path/to/
# tailscale". A local replace is not a drifted pin, it is a different thing:
# report it as one.
pinned_sha() {
  local t; t=$(replace_target "$1")
  case "$t" in
    /*) return 0 ;; # local path: no pinned commit
    *)  printf '%s' "$t" | sed -nE 's/.*-([0-9a-f]{12})$/\1/p' ;;
  esac
}
is_local_replace() { case "$(replace_target "$1")" in /*) return 0 ;; *) return 1 ;; esac; }
recorded_sha() { # the commit the newest patch file was exported from
  local last
  last=$(ls "$1"/[0-9]*.patch 2>/dev/null | sort | tail -1) || return 1
  [ -n "$last" ] && head -1 "$last" | awk '{print substr($2,1,12)}'
}

for f in "${FORKS[@]}"; do
  read -r dir mod replaced base patches <<<"$f"
  name=$(basename "$dir")
  if [ ! -d "$dir/.git" ]; then
    if [ "$MODE" = check ] || [ "$MODE" = rebuild ]; then
      # A record check that cannot see the fork has verified NOTHING, and must
      # not let the summary below say "consistent". Fail, by name.
      echo "UNVERIFIED $name record: no clone at $dir (the check needs the local fork to compare against)"
      rc=1; continue
    fi
    echo "SKIP $name: no clone at $dir"; continue
  fi
  # A dirty fork invalidates EVERY mode, not just update. Under a local-path
  # replace the working tree is what actually builds, so a patch record that
  # matches HEAD says nothing about the source going into the binary -- and
  # `rebuild` would compare against a HEAD the build does not use.
  if [ -n "$(git -C "$dir" status --porcelain)" ]; then
    echo "DIRTY $name: uncommitted changes in $dir -- the build uses this tree, so no record check can vouch for it"
    rc=1; continue
  fi
  branch=$(git -C "$dir" rev-parse --abbrev-ref HEAD)
  head=$(git -C "$dir" rev-parse HEAD)
  # The pushed ref, whatever it is called remotely (master->main here).
  remote=$(git -C "$dir" for-each-ref --format='%(refname:short) %(objectname)' 'refs/remotes/fork/*' | head -1)
  rhead=${remote##* }

  if [ "$MODE" = check ]; then
    # TWO independent questions, reported separately. Conflating them is how a
    # local replace ended up printed as a drifted pin, and how "the record is
    # broken" and "this build is not portable" became one confusing line.
    #
    #   1. RECORD: can the fork be rebuilt from third_party/*-patches? That is
    #      the patch record vs the fork's own HEAD, and nothing else.
    #   2. PORTABILITY: can anyone else build this? That is whether the replace
    #      names a published module. A local path is a release blocker and stays
    #      one -- never hidden to make the check look green.
    r=$(recorded_sha "$patches")
    if [ "${head:0:12}" = "$r" ]; then
      # Precise about what this proves: the NEWEST patch names fork HEAD. That
      # the whole series applies cleanly and reproduces the tree is the
      # stronger claim, and `rebuild` mode is what checks it.
      echo "ok    $name record: newest patch names fork HEAD ${head:0:12} ($(ls "$patches"/[0-9]*.patch | wc -l) patches; 'make check-modules-rebuild' proves the series applies)"
    else
      echo "DRIFT $name record: fork HEAD ${head:0:12}, patch record ${r:-none} -- re-export with 'make update-modules'"
      rc=1
    fi
    if is_local_replace "$replaced"; then
      echo "      $name portability: LOCAL PATH $(replace_target "$replaced") -- builds only on this machine"
      localrep=1
    else
      p=$(pinned_sha "$replaced")
      if [ "${head:0:12}" = "$p" ]; then
        echo "      $name portability: published pin $p matches fork HEAD"
      else
        echo "DRIFT $name portability: published pin ${p:-none} does not match fork HEAD ${head:0:12}"
        rc=1
      fi
    fi
    continue
  fi

  if [ "$MODE" = rebuild ]; then
    # The strong check: clone the fork read-only, reset to the upstream base,
    # apply third_party/*-patches with git am, and compare TREE hashes with the
    # fork's HEAD. Touches nothing outside a temp dir; the fork is only read.
    tmp=$(mktemp -d)
    if git clone -q --no-hardlinks "$dir" "$tmp/f" 2>/dev/null \
       && git -C "$tmp/f" checkout -q "$base" 2>/dev/null \
       && git -C "$tmp/f" am -q "$(pwd)/$patches"/[0-9]*.patch >/dev/null 2>&1; then
      got=$(git -C "$tmp/f" rev-parse 'HEAD^{tree}')
      want=$(git -C "$dir" rev-parse 'HEAD^{tree}')
      if [ "$got" = "$want" ]; then
        echo "ok    $name rebuild: $base + $(ls "$patches"/[0-9]*.patch | wc -l) patches reproduce fork HEAD ${head:0:12} exactly (tree ${want:0:12})"
      else
        echo "DRIFT $name rebuild: series applies but tree ${got:0:12} != fork HEAD tree ${want:0:12}"; rc=1
      fi
    else
      echo "DRIFT $name rebuild: patch series does not apply cleanly to $base"; rc=1
    fi
    rm -rf "$tmp"
    continue
  fi

  if [ "$head" != "$rhead" ]; then
    echo "SKIP $name: $branch ($(echo ${head:0:12})) is not pushed (${remote%% *} at ${rhead:0:12}); push first"; rc=1; continue
  fi

  ver=$($GO list -m -f '{{.Version}}' "$mod@$head" 2>/dev/null)
  if [ -z "$ver" ]; then echo "SKIP $name: could not resolve $mod@${head:0:12}"; rc=1; continue; fi
  echo "==> $name -> $ver"
  $GO mod edit -replace "$replaced=$mod@$ver"
  rm -f "$patches"/[0-9]*.patch
  git -C "$dir" format-patch -q -o "$(pwd)/$patches" "$base..HEAD" >/dev/null
  echo "    re-exported $(ls "$patches"/[0-9]*.patch | wc -l) patches from $base..${head:0:12}"
done

if [ "$MODE" = check ] || [ "$MODE" = rebuild ]; then
  echo
  if [ "$rc" -eq 0 ]; then
    if [ "$MODE" = rebuild ]; then
      echo "patch records: PROVEN (every series applies to its base and reproduces the fork tree)"
    else
      echo "patch records: consistent (newest patch of each series names its fork HEAD)"
    fi
  else
    echo "patch records: NOT VERIFIED -- see the DRIFT/UNVERIFIED lines above"
  fi
  n=$(grep -c '=> /' go.mod || true)
  if [ "${n:-0}" -gt 0 ]; then
    # Deliberately does NOT set rc. The record check is the thing this exit
    # status answers; a local replace is how a fork is worked on
    # (third_party/SYNC-FORKS.md), a state a release must clear, not a
    # regression a routine check should fail on.
    echo "release portability: BLOCKED by $n local-path replace(s) -- see third_party/SYNC-FORKS.md"
    grep -E '^replace .* => /' go.mod | sed 's/^/  /'
  else
    echo "release portability: ok (no local-path replaces)"
  fi
  exit $rc
fi

echo "==> published modules we track"
$GO get github.com/atoonk/go-afxdp@latest
$GO mod tidy
echo "==> build + test"
$GO build ./... && $GO test -count=1 ./internal/afxdp/ ./internal/runner/ ./internal/tsconn/ ./internal/tundev/
echo
grep -E "go-afxdp|^replace" go.mod
echo
echo "The gobgp pin is NOT moved here (no patch series to re-export); see third_party/SYNC-FORKS.md."
echo "A dependency bump can change performance: re-run the rig benchmark before trusting numbers."
exit $rc
