//go:build ndpi

// Package ndpi is the nDPI classifier adapter (DESIGN-DPI.md §4.4/§6): the ONLY
// Teraplane code that links or includes nDPI (LGPLv3). Everything above it
// speaks Teraplane-native application names/IDs; nDPI protocol numbers must
// never leak out of this package's callers beyond the opaque values below.
//
// Threading contract (verified against nDPI 5.0): a Detector is NOT thread-safe
// — the module embeds per-call dissection scratch — so the owner is one worker
// goroutine, one Detector per worker. Detector construction itself must be
// serialized process-wide (upstream requirement); NewDetector does that
// internally. A Flow's C memory is owned by the caller and freed exactly once.
package ndpi

/*
#include <stdlib.h>
#include "ndpi_api.h"

// process wraps ndpi_detection_process_packet so the input_info struct can be
// built in C (taking a Go pointer to a C struct per call would allocate).
static ndpi_protocol process(struct ndpi_detection_module_struct *mod,
                             struct ndpi_flow_struct *flow,
                             const unsigned char *pkt, unsigned short len,
                             unsigned long long ts_ms,
                             unsigned char dir, unsigned char begin) {
	struct ndpi_flow_input_info info = {0};
	info.in_pkt_dir = dir;
	info.seen_flow_beginning = begin;
	return ndpi_detection_process_packet(mod, flow, pkt, len, ts_ms, &info);
}
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"
)

// Available reports whether the binary carries a real classifier.
func Available() bool { return true }

// Version returns the linked nDPI release string.
func Version() string { return C.GoString(C.ndpi_revision()) }

// Lifecycle state of a flow's classification, mirroring ndpi_classification_state.
type State uint8

const (
	StateInspecting State = iota // no verdict yet, keep feeding
	StatePartial                 // provisional verdict, may refine, keep feeding
	StateMonitoring              // final verdict; nDPI would keep extracting metadata — we stop
	StateClassified              // final verdict, stop feeding
)

// Confidence mirrors ndpi_confidence_t (how the verdict was reached).
type Confidence uint8

const (
	ConfUnknown Confidence = iota
	ConfMatchByPort
	ConfNBPF
	ConfDPIPartial
	ConfDPIPartialCache
	ConfDPICache
	ConfDPI
	ConfMatchByIP
	ConfDPIAggressive
	ConfCustomRule
)

// Direction of the packet being fed, relative to the flow's initiator.
const (
	DirUnknown uint8 = C.NDPI_IN_PKT_DIR_UNKNOWN
	DirC2S     uint8 = C.NDPI_IN_PKT_DIR_C_TO_S
	DirS2C     uint8 = C.NDPI_IN_PKT_DIR_S_TO_C
)

// Result is one classification step's outcome. Master/App/Category are nDPI
// numeric IDs — opaque outside this package; callers translate them to
// Teraplane AppIDs through the catalog.
type Result struct {
	Master, App uint16
	Category    uint16
	State       State
}

// Unknown reports whether the result carries no application verdict at all.
func (r Result) Unknown() bool { return r.Master == 0 && r.App == 0 }

// Detector wraps one ndpi_detection_module_struct.
type Detector struct {
	mod *C.struct_ndpi_detection_module_struct
}

// initMu serializes module construction: upstream requires that multiple
// ndpi_init_detection_module calls never run in parallel.
var initMu sync.Mutex

// NewDetector builds and finalizes a detection module. protocolsFile, when
// non-empty, is an nDPI custom rules overlay (host:/ip:/port rules) loaded
// before finalization.
func NewDetector(protocolsFile string) (*Detector, error) {
	initMu.Lock()
	defer initMu.Unlock()
	mod := C.ndpi_init_detection_module(nil)
	if mod == nil {
		return nil, fmt.Errorf("ndpi: init_detection_module failed")
	}
	if protocolsFile != "" {
		cpath := C.CString(protocolsFile)
		n := C.ndpi_load_protocols_file(mod, cpath)
		C.free(unsafe.Pointer(cpath))
		if n < 0 {
			C.ndpi_exit_detection_module(mod)
			return nil, fmt.Errorf("ndpi: load_protocols_file(%s) = %d", protocolsFile, int(n))
		}
	}
	if rc := C.ndpi_finalize_initialization(mod); rc != 0 {
		C.ndpi_exit_detection_module(mod)
		return nil, fmt.Errorf("ndpi: finalize_initialization = %d", int(rc))
	}
	return &Detector{mod: mod}, nil
}

// SetConfig tunes a module knob (ndpi_set_config) before Finalize would
// normally be called; exposed for tests and the M0 harness. proto "" targets
// the library-global namespace (e.g. "packets_limit_per_flow").
func (d *Detector) SetConfig(proto, param, value string) error {
	var cproto *C.char
	if proto != "" {
		cproto = C.CString(proto)
		defer C.free(unsafe.Pointer(cproto))
	}
	cparam, cvalue := C.CString(param), C.CString(value)
	defer C.free(unsafe.Pointer(cparam))
	defer C.free(unsafe.Pointer(cvalue))
	if rc := C.ndpi_set_config(d.mod, cproto, cparam, cvalue); rc != C.NDPI_CFG_OK {
		return fmt.Errorf("ndpi: set_config(%q,%q,%q) = %d", proto, param, value, int(rc))
	}
	return nil
}

// Close tears the module down. No Flow fed through this Detector may be used
// afterwards.
func (d *Detector) Close() {
	if d.mod != nil {
		C.ndpi_exit_detection_module(d.mod)
		d.mod = nil
	}
}

// NumProtocols returns the runtime protocol count (bundled + custom).
func (d *Detector) NumProtocols() int { return int(C.ndpi_get_num_protocols(d.mod)) }

// ProtoName translates an nDPI protocol ID to its stable name.
func (d *Detector) ProtoName(id uint16) string {
	return C.GoString(C.ndpi_get_proto_name(d.mod, C.u_int16_t(id)))
}

// ProtoByName resolves a protocol name (case-insensitive upstream); the second
// return is false for names nDPI does not know.
func (d *Detector) ProtoByName(name string) (uint16, bool) {
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	id := uint16(C.ndpi_get_proto_by_name(d.mod, cname))
	return id, id != 0 || name == "Unknown"
}

// CategoryName translates an nDPI category ID.
func (d *Detector) CategoryName(cat uint16) string {
	return C.GoString(C.ndpi_category_get_name(d.mod, C.ndpi_protocol_category_t(cat)))
}

// ConfidenceName names a Confidence value for display.
func ConfidenceName(c Confidence) string {
	return C.GoString(C.ndpi_confidence_get_name(C.ndpi_confidence_t(c)))
}

// Flow is a caller-owned, C-heap ndpi_flow_struct. The zero Flow is invalid.
type Flow struct {
	c *C.struct_ndpi_flow_struct
}

// FlowStructSize is the per-flow C memory cost, for accounting.
var FlowStructSize = int(C.sizeof_struct_ndpi_flow_struct)

// NewFlow allocates a zeroed flow struct on the C heap.
func NewFlow() Flow {
	p := C.ndpi_flow_malloc(C.sizeof_struct_ndpi_flow_struct)
	C.memset(p, 0, C.sizeof_struct_ndpi_flow_struct)
	return Flow{c: (*C.struct_ndpi_flow_struct)(p)}
}

// Valid reports whether the flow holds live C memory.
func (f Flow) Valid() bool { return f.c != nil }

// Ptr exposes the flow's C pointer so a caller can store it in an opaque
// handle (the dataplane keeps one per tracked flow). flowFromPtr reverses it.
// The pointer is C memory, so the Go GC never sees or moves it.
func (f Flow) Ptr() uintptr { return uintptr(unsafe.Pointer(f.c)) }

func flowFromPtr(p uintptr) Flow {
	return Flow{c: (*C.struct_ndpi_flow_struct)(unsafe.Pointer(p))}
}

// Free releases the flow struct and everything nDPI hung off it.
func (f *Flow) Free() {
	if f.c != nil {
		C.ndpi_free_flow(f.c)
		f.c = nil
	}
}

// Process feeds one packet (l3 = the IP header onward) to the classifier.
// dir is Dir*; seenBegin tells nDPI the TCP handshake was observed. l3 is not
// retained by nDPI beyond the call (verified: reassembly buffers are C-heap
// copies), so the Go slice may be reused immediately.
func (d *Detector) Process(f Flow, l3 []byte, tsMillis uint64, dir uint8, seenBegin bool) Result {
	if len(l3) == 0 {
		return Result{}
	}
	begin := C.uchar(C.NDPI_FLOW_BEGINNING_UNKNOWN)
	if seenBegin {
		begin = C.NDPI_FLOW_BEGINNING_SEEN
	}
	r := C.process(d.mod, f.c,
		(*C.uchar)(unsafe.Pointer(&l3[0])), C.ushort(len(l3)),
		C.ulonglong(tsMillis), C.uchar(dir), begin)
	return Result{
		Master:   uint16(r.proto.master_protocol),
		App:      uint16(r.proto.app_protocol),
		Category: uint16(r.category),
		State:    State(r.state),
	}
}

// Giveup ends classification early (budget or deadline hit) and returns nDPI's
// best guess per its guess_on_giveup config (IP/port based).
func (d *Detector) Giveup(f Flow) Result {
	r := C.ndpi_detection_giveup(d.mod, f.c)
	return Result{
		Master:   uint16(r.proto.master_protocol),
		App:      uint16(r.proto.app_protocol),
		Category: uint16(r.category),
		State:    StateClassified,
	}
}

// Host returns the flow's extracted hostname/SNI ("" if none).
func (f Flow) Host() string {
	if f.c == nil {
		return ""
	}
	return C.GoStringN(&f.c.host_server_name[0], C.int(C.strnlen(&f.c.host_server_name[0], 80)))
}

// FlowConfidence returns how the current verdict was reached.
func (f Flow) FlowConfidence() Confidence {
	if f.c == nil {
		return ConfUnknown
	}
	return Confidence(f.c.confidence)
}

// Risk returns the flow's ndpi_risk bitmap.
func (f Flow) Risk() uint64 {
	if f.c == nil {
		return 0
	}
	return uint64(f.c.risk)
}
