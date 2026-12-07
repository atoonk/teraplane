#!/usr/bin/env bash
# Compile the TCX forwarder to a BPF object. Uses the distro clang + libbpf
# headers (bpf_helper_defs.h already declares redirect_peer on this box, even
# though the UAPI linux/bpf.h lags).
set -eu
cd "$(dirname "$0")"
# -idirafter the multiarch path so <asm/types.h> resolves (Ubuntu puts the
# asm/ headers under x86_64-linux-gnu); idirafter keeps the bpf target's own
# headers first.
ARCH_INC="$(dirname "$(find /usr/include -name 'asm' -type d 2>/dev/null | grep -m1 linux-gnu)")"
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
	-Wall -Werror \
	${ARCH_INC:+-idirafter "$ARCH_INC"} \
	-c forward.bpf.c -o forward.bpf.o
llvm-strip -g forward.bpf.o 2>/dev/null || true
echo "built forward.bpf.o"
