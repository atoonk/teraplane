#!/bin/bash
# check-build-deps.sh drivers|full
#
# `make build-drivers` and `make build-full` link C libraries and (for nDPI)
# compile one, and all of that comes from packages. Run before the build, this
# names the packages that are missing and the command that installs them, so
# the reader is not left with a compiler error about a header. The package
# names are Ubuntu's. `make ... CHECKDEPS=0` skips it.

want=${1:?usage: check-build-deps.sh drivers|full}
have() { command -v "$1" >/dev/null 2>&1; }

if ! have "${GO:-go}"; then
    echo "Go is not installed. Teraplane needs Go 1.26.5 or newer: https://go.dev/dl/" >&2
    exit 1
fi

miss=()
have cc || miss+=(build-essential)
have pkg-config || miss+=(pkg-config)
[ -f /usr/include/infiniband/mlx5dv.h ] || miss+=(libibverbs-dev)
# The dpdk driver is amd64-only; the Makefile leaves it out elsewhere.
if [ "$(uname -m)" = x86_64 ]; then
    { pkg-config --exists libdpdk 2>/dev/null || [ -d /usr/include/dpdk ]; } || miss+=(dpdk libdpdk-dev)
fi
if [ "$want" = full ]; then
    # nDPI is fetched with git and built with autotools.
    have git || miss+=(git)
    have autoconf || miss+=(autoconf)
    have automake || miss+=(automake)
    have libtoolize || miss+=(libtool)
fi

[ ${#miss[@]} -eq 0 ] && exit 0

{
    echo "make build-$want needs packages that are not installed: ${miss[*]}"
    echo
    echo "    sudo apt install -y ${miss[*]}"
    echo
    echo "Then run make again. To build without them, run 'make build': that is"
    echo "the standard build, with no mlx5 or dpdk driver and no application"
    echo "identification."
} >&2
exit 1
