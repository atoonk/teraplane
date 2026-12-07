#!/usr/bin/env bash
# rio-bench.sh — the real-I/O scalar-vs-vector matrix over the veth lab.
# Requires root and `scripts/veth-lab.sh up`. Builds tools, then for each
# (mode, frame-size) saturates the forwarder for $DUR seconds and reports the
# forwarding rate. Frame size controls both the I/O batch (recvmmsg/sendmmsg
# vlen) and the processing batch, so:
#   scalar frame=1   = fully naive: per-packet syscalls, per-packet pipeline
#   scalar frame=N   = batched I/O, packet-at-a-time processing
#   vector frame=N   = batched I/O + vector graph processing
set -e
cd "$(dirname "$0")/.."

DUR=${DUR:-6}
BIN=${BIN:-/tmp/teraplane-bin}
CPU_FWD=${CPU_FWD:-4}
CPU_SND=${CPU_SND:-2}

mkdir -p "$BIN"
go build -o "$BIN/" ./cmd/forwarder ./examples/sender

echo "mode,frame,mpps"
for mode in scalar vector; do
    for fs in 1 4 16 64 256; do
        taskset -c $CPU_FWD "$BIN/forwarder" -rx-iface sveth0 -tx-iface dveth0 \
            -mode $mode -frame-size $fs -packets 0 -duration ${DUR}s -outputs 1 \
            > /tmp/teraplane-fwd-run.txt 2>&1 &
        FWD=$!
        # two senders so the offered load always exceeds forwarder capacity
        ip netns exec tera-src taskset -c $CPU_SND "$BIN/sender" \
            -iface sveth1 -duration $((DUR+2))s -flows 1024 -routes 64 >/dev/null 2>&1 &
        ip netns exec tera-src taskset -c $((CPU_SND+1)) "$BIN/sender" \
            -iface sveth1 -duration $((DUR+2))s -flows 1024 -routes 64 >/dev/null 2>&1 &
        wait $FWD
        mpps=$(awk '/Throughput/ {print $2}' /tmp/teraplane-fwd-run.txt)
        echo "$mode,$fs,$mpps"
        wait # senders
    done
done
