//go:build ndpi && ndpi_shared

package ndpi

// Shared link mode (`make build NDPI=shared`): the binary links libndpi.so and
// the user replaces the library by replacing the .so — the LGPL-simple posture
// for distributed artifacts (DESIGN-DPI.md §6, D10). The rpath below is a
// development convenience pointing at the third_party build; a packaged
// deployment installs libndpi.so.5 on the loader path instead.

/*
#cgo CFLAGS: -I${SRCDIR}/../../third_party/nDPI/src/include
#cgo LDFLAGS: -L${SRCDIR}/../../third_party/nDPI/src/lib -lndpi -lm -Wl,-rpath,${SRCDIR}/../../third_party/nDPI/src/lib
*/
import "C"
