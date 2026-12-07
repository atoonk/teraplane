#!/usr/bin/env bash
# Forwarding-capacity benchmark driver (docs/DESIGN-BENCH-FORWARDING.md).
# One common memif harness (cmd/fwdbench gen/sink) drives BOTH teraplane and VPP
# through an identical N-VRF loopback chain, pinned to the same cores, measured
# the same way. Reports end-to-end Mpps, packet-hops/s, cycles/hop, loss, and the
# per-packet correctness gate (ttlbad==0 proves exactly N forwarding hops).
#
#   sudo benchmarks/fwdbench/run.sh            # teraplane + VPP, 6 hops
#   HOPS=6 CORE=2 GENCORE=4 SINKCORE=5 SYSTEMS="wire teraplane vpp" ... run.sh
#
# NOTE: run without the tool sandbox / as root. The generator/sink are teraplane memif
# slaves; the DUT (teraplane or VPP) is the memif master. VPP runs as a transient
# systemd unit (vppfwd) so it survives cleanly; NEVER `pkill -f vpp-fwd` — the
# pattern matches this script's own args.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$(git -C "$HERE" rev-parse --show-toplevel)"
HOPS="${HOPS:-6}"; FLOWS="${FLOWS:-1024}"; SIZE="${SIZE:-64}"; DUR="${DUR:-5}"; ROUTES="${ROUTES:-0}"
CORE="${CORE:-2}"; MAINCORE="${MAINCORE:-3}"; GENCORE="${GENCORE:-4}"; SINKCORE="${SINKCORE:-5}"
SYSTEMS="${SYSTEMS:-wire teraplane vpp}"
IN=/tmp/fwd-in.sock; OUT=/tmp/fwd-out.sock
BIN=/tmp/fwdbench; go build -o "$BIN" ./cmd/fwdbench || exit 1

measure() { # $1=label ; expects DUT already up + chain configured
  local label="$1"
  taskset -c "$SINKCORE" "$BIN" sink -sock "$OUT" -flows "$FLOWS" -hops "$HOPS" -dur "$DUR" > /tmp/fb-sink.out 2>&1 &
  local sp=$!
  perf stat -e cycles -C "$CORE" -- sleep "$DUR" > /tmp/fb-perf.txt 2>&1 &
  taskset -c "$GENCORE" "$BIN" gen -sock "$IN" -flows "$FLOWS" -hops "$HOPS" -size "$SIZE" -dur "$DUR" > /tmp/fb-gen.out 2>&1 &
  local gp=$!
  wait $gp; wait $sp
  local cyc; cyc=$(grep -aoE '[0-9,]+ +cycles' /tmp/fb-perf.txt | grep -aoE '^[ ]*[0-9,]+' | tr -d ', ')
  CYC="$cyc" LABEL="$label" HOPS="$HOPS" python3 - <<'PY'
import os
d=dict(x.split('=') for x in open('/tmp/fb-sink.out').read().split() if '=' in x)
rx=int(d['rx']); dur=float(d['dur']); h=int(os.environ['HOPS']); cyc=int(os.environ.get('CYC') or 0)
e2e=rx/dur/1e6
cph = cyc/(rx*h) if cyc and rx else 0
print(f"{os.environ['LABEL']:6s} e2e={e2e:6.2f} Mpps  work={e2e*h:6.1f} Mpph/s  cyc/hop={cph:6.1f}  loss={d['loss']} dup={d['dup']} reorder={d['reorder']} corrupt={d['corrupt']} ttlbad={d['ttlbad']}")
PY
}

for sys in $SYSTEMS; do
  rm -f "$IN" "$OUT"
  case "$sys" in
    wire)
      taskset -c "$CORE" "$BIN" wire -in "$IN" -out "$OUT" > /tmp/fb-wire.out 2>&1 &
      WPID=$!; sleep 1; measure "WIRE"; kill $WPID 2>/dev/null; wait $WPID 2>/dev/null ;;
    teraplane)
      taskset -c "$CORE" "$BIN" teraplane -in "$IN" -out "$OUT" -hops "$HOPS" -routes "$ROUTES" > /tmp/fb-teraplane.out 2>&1 &
      GPID=$!; sleep 2; measure "TERAPLANE"; kill $GPID 2>/dev/null; wait $GPID 2>/dev/null ;;
    vpp)
      # NOTE: pass ROUTES so VPP's FIB is actually sized (the chain generator emits
      # `count` bulk routes). For ROUTES beyond ~40k/table the conf needs
      # `memory { main-heap-size 4G }` or VPP aborts building the FIB (see §10).
      systemctl stop vppfwd 2>/dev/null; systemctl reset-failed vppfwd 2>/dev/null; sleep 1
      rm -rf /dev/shm/vpp-fwd-* /run/vpp-fwd  # clear stale shm/runtime (flaky re-init otherwise)
      cp "$HERE/vpp.conf" /tmp/fb-vpp.conf     # repo conf (incl. main-heap-size 4G for large FIBs)
      "$HERE/gen-vpp-chain.py" "$HOPS" "$ROUTES" > /tmp/fb-vpp.cli
      systemd-run --collect --unit=vppfwd -p CPUAffinity="$CORE $MAINCORE" \
        /usr/bin/vpp -c /tmp/fb-vpp.conf >/dev/null 2>&1
      sleep 5
      vppctl -s /run/vpp-fwd/cli.sock exec /tmp/fb-vpp.cli >/dev/null 2>&1
      measure "VPP"
      systemctl stop vppfwd 2>/dev/null ;;
  esac
done
