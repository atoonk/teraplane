#!/usr/bin/env bash
# M0 measurement run (DESIGN-DPI.md §11 M0): replay the nDPI upstream test
# corpus through the internal/ndpi adapter and record accuracy, packets-to-
# identification and classify cost under the three feed models. Results land in
# benchmarks/dpi/results/ with the timestamp+SHA naming convention.
#
#   benchmarks/dpi/run.sh              # curated 80/20 corpus + full corpus
#   ONLY=curated benchmarks/dpi/run.sh # one corpus
#   WORKERS=8 BUDGET=32 ...            # knobs
set -euo pipefail
cd "$(dirname "$0")/../.."

WORKERS=${WORKERS:-8}
BUDGET=${BUDGET:-32}
ONLY=${ONLY:-}
PCAPDIR=third_party/nDPI/tests/pcap
OUT=benchmarks/dpi/results
STAMP=$(date -u +%Y%m%dT%H%M%SZ)-$(git rev-parse --short HEAD)
WORK=$(mktemp -d /tmp/dpi-m0.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"

[ -d "$PCAPDIR" ] || { echo "run third_party/fetch-ndpi.sh first" >&2; exit 1; }
CGO_ENABLED=1 go build -tags ndpi -o "$WORK/ndpibench" ./benchmarks/dpi/ndpibench

# The everyday-traffic corpus: what an office/home edge actually carries.
CURATED="
tls_verylong_certificate.pcap tls-appdata.pcap tls_alert.pcap tls_ech.pcapng
tls_1.3_unidirectional_client.pcapng google_ssl.pcap http.pcapng http2.pcapng
http_ipv6.pcap http_auth.pcap dns.pcap dns2.pcap dns_doh.pcap dns_dot.pcap
quic.pcap quic-29.pcap quic-34.pcap quic_0RTT.pcap youtube_quic.pcap
youtubeupload.pcap netflix.pcap instagram.pcap facebook.pcap dropbox.pcap
reddit.pcap spotify_tcp.pcap telegram.pcap whatsapp.pcap whatsapp_login_chat.pcap
wechat.pcap discord.pcap teams.pcap zoom.pcap skype-conference-call.pcap
ssh.pcap bittorrent.pcap bittorrent_utp.pcap bittorrent_tcp_miss.pcapng
stun.pcap steam.pcapng ftp.pcap rdp.pcap google_meet.pcapng
"

# Convert anything the harness can't read (pcapng) to classic pcap.
prep() { # prep <destdir> <file>...
    local dst=$1; shift
    mkdir -p "$dst"
    local f base
    for f in "$@"; do
        base=$(basename "$f"); base=${base%.pcapng}; base=${base%.pcap}
        if tcpdump -r "$f" -w "$dst/$base.pcap" >/dev/null 2>&1; then :; else
            echo "  (unreadable, skipped: $f)" >&2
        fi
    done
}

run_corpus() { # run_corpus <name> <dir>
    local name=$1 dir=$2
    echo "== corpus $name ($(ls "$dir" | wc -l) files, workers=$WORKERS budget=$BUDGET)"
    "$WORK/ndpibench" -workers "$WORKERS" -budget "$BUDGET" \
        -csv "$OUT/dpi-m0-$name-$STAMP.csv" "$dir"/*.pcap \
        | tee "$OUT/dpi-m0-$name-$STAMP.txt"
}

if [ "$ONLY" != full ]; then
    ( cd "$PCAPDIR" && prep "$WORK/curated" $CURATED )
    run_corpus curated "$WORK/curated"
fi
if [ "$ONLY" != curated ]; then
    prep "$WORK/full" "$PCAPDIR"/*
    run_corpus full "$WORK/full"
fi
echo "results: $OUT/dpi-m0-*-$STAMP.*"
