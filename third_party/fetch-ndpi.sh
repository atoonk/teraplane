#!/usr/bin/env bash
# Fetch and build the pinned nDPI release into third_party/nDPI.
#
# nDPI is LGPLv3 and is deliberately NOT vendored into this repository
# (DESIGN-DPI.md §4.4/§6): this script produces a pristine upstream checkout at
# the pinned tag, and the only Teraplane code that touches it is the
# internal/ndpi adapter, which links the library through its public API.
# There must never be Teraplane patches against this tree; customization goes
# through nDPI's config API and protocols-file.
#
# Usage:
#   third_party/fetch-ndpi.sh          # clone (if absent) + build libndpi.a
#   third_party/fetch-ndpi.sh clean    # remove the checkout entirely
set -euo pipefail

cd "$(dirname "$0")"
PIN_TAG=$(sed -n 's/^tag=//p' NDPI-PIN)
PIN_COMMIT=$(sed -n 's/^commit=//p' NDPI-PIN)
URL=https://github.com/ntop/nDPI.git

if [ "${1:-}" = clean ]; then rm -rf nDPI; exit 0; fi

if [ ! -d nDPI ]; then
    git clone --depth 1 --branch "$PIN_TAG" "$URL" nDPI
fi

HEAD=$(git -C nDPI rev-parse HEAD)
if [ "$HEAD" != "$PIN_COMMIT" ]; then
    echo "fetch-ndpi: checkout is at $HEAD but NDPI-PIN says $PIN_COMMIT ($PIN_TAG)" >&2
    echo "fetch-ndpi: refusing to build an unpinned tree; run '$0 clean' first" >&2
    exit 1
fi
# The LGPL boundary: a patched checkout would silently turn into a fork.
if ! git -C nDPI diff --quiet; then
    echo "fetch-ndpi: checkout has local modifications; nDPI must stay pristine" >&2
    exit 1
fi

if [ ! -f nDPI/src/lib/libndpi.a ]; then
    ( cd nDPI && ./autogen.sh && ./configure --with-only-libndpi --enable-static && make -C src/lib -j"$(nproc)" )
fi
echo "fetch-ndpi: ok — $PIN_TAG ($PIN_COMMIT), $(ls -la nDPI/src/lib/libndpi.a | awk '{print $5}') bytes static lib"
