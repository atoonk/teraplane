//go:build amd64

#include "textflag.h"

// func rdtsc() uint64 — read the timestamp counter (cycle count). Not
// serializing; adequate for accumulating per-node cost over batches where the
// pair overhead is calibrated out. Used only on the gated profiling path.
TEXT ·rdtsc(SB), NOSPLIT, $0-8
	RDTSC
	SHLQ $32, DX
	ORQ  DX, AX
	MOVQ AX, ret+0(FP)
	RET
