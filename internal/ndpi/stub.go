//go:build !ndpi

// Stub for pure-Go builds (no `ndpi` build tag): the binary carries no
// classifier and no cgo. Callers gate on Available(); every other symbol here
// exists only so flow/DPI plumbing compiles identically in both build modes.
package ndpi

import "errors"

// Available reports whether the binary carries a real classifier.
func Available() bool { return false }

// Version returns the linked nDPI release string ("" in pure-Go builds).
func Version() string { return "" }

type State uint8

const (
	StateInspecting State = iota
	StatePartial
	StateMonitoring
	StateClassified
)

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

const (
	DirUnknown uint8 = 0
	DirC2S     uint8 = 1
	DirS2C     uint8 = 2
)

type Result struct {
	Master, App uint16
	Category    uint16
	State       State
}

func (r Result) Unknown() bool { return true }

type Detector struct{}

var errUnavailable = errors.New("ndpi: built without the ndpi tag")

func NewDetector(protocolsFile string) (*Detector, error) { return nil, errUnavailable }

func (d *Detector) SetConfig(proto, param, value string) error { return errUnavailable }
func (d *Detector) Close()                                     {}
func (d *Detector) NumProtocols() int                          { return 0 }
func (d *Detector) ProtoName(id uint16) string                 { return "" }
func (d *Detector) ProtoByName(name string) (uint16, bool)     { return 0, false }
func (d *Detector) CategoryName(cat uint16) string             { return "" }

func ConfidenceName(c Confidence) string { return "" }

type Flow struct{}

var FlowStructSize = 0

func NewFlow() Flow            { return Flow{} }
func (f Flow) Valid() bool     { return false }
func (f Flow) Ptr() uintptr    { return 0 }
func flowFromPtr(uintptr) Flow { return Flow{} }
func (f *Flow) Free()          {}

func (d *Detector) Process(f Flow, l3 []byte, tsMillis uint64, dir uint8, seenBegin bool) Result {
	return Result{}
}
func (d *Detector) Giveup(f Flow) Result  { return Result{} }
func (f Flow) Host() string               { return "" }
func (f Flow) FlowConfidence() Confidence { return ConfUnknown }
func (f Flow) Risk() uint64               { return 0 }
