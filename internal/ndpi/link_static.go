//go:build ndpi && !ndpi_shared

package ndpi

// Static link mode (`make build NDPI=static`): libndpi.a is folded into the
// binary — single deployable file. LGPLv3 §4(d) then requires that whoever
// receives the binary can relink against a modified nDPI; for this
// source-available repository that obligation is met by the source itself.
// Any binary-only distribution must switch to NDPI=shared or ship relinkable
// link inputs (DESIGN-DPI.md §6, D10).

/*
#cgo CFLAGS: -I${SRCDIR}/../../third_party/nDPI/src/include
#cgo LDFLAGS: ${SRCDIR}/../../third_party/nDPI/src/lib/libndpi.a -lm
*/
import "C"
