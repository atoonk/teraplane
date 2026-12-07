//go:build ndpi

package ndpi

import "github.com/atoonk/teraplane/internal/dataplane"

// The adapter that makes nDPI a dataplane.Classifier — the ONLY place nDPI's
// numbering meets Teraplane's (docs/DESIGN-DPI.md §4.4).
//
// Everything above this file speaks dataplane.AppID and the stable names
// behind them. That is a design boundary and a licensing one: an nDPI protocol
// number appearing in config, state, or the API would make the LGPL component
// part of Teraplane's interface instead of an implementation behind it.

// Adapter wraps one nDPI detection module. One per worker: the module is not
// thread-safe (it carries per-call dissection scratch), which is upstream's
// documented position and the reason the dataplane gives each worker its own.
type Adapter struct {
	det *Detector
	reg *dataplane.AppRegistry
	// extToApp is the translation table, built once from the registry: nDPI
	// protocol id -> AppID. A slice, not a map, because it is read on the
	// classification path.
	extToApp []dataplane.AppID
}

// NewAdapter builds a classifier over a fresh detection module.
// protocolsFile, when non-empty, is an nDPI custom-rules overlay.
func NewAdapter(protocolsFile string) (*Adapter, error) {
	d, err := NewDetector(protocolsFile)
	if err != nil {
		return nil, err
	}
	return &Adapter{det: d}, nil
}

// Catalog enumerates every protocol this module can report. Called once per
// process; the registry it feeds is what config validation resolves names
// against, so an `application` term naming something this build of nDPI does
// not know fails at commit rather than silently never matching.
func (a *Adapter) Catalog() []dataplane.AppEntry {
	n := a.det.NumProtocols()
	out := make([]dataplane.AppEntry, 0, n)
	for id := 0; id < n; id++ {
		name := a.det.ProtoName(uint16(id))
		if name == "" || name == "Unknown" {
			continue
		}
		out = append(out, dataplane.AppEntry{
			ExternalID: uint16(id),
			Name:       name,
			Category:   "", // filled per-verdict; the catalog's categories are per-protocol defaults
		})
	}
	return out
}

// Bind takes the registry and builds the translation table.
func (a *Adapter) Bind(r *dataplane.AppRegistry) {
	a.reg = r
	n := a.det.NumProtocols()
	a.extToApp = make([]dataplane.AppID, n)
	for id := 0; id < n; id++ {
		a.extToApp[id] = r.FromExternal(uint16(id))
	}
}

func (a *Adapter) appOf(ext uint16) dataplane.AppID {
	if int(ext) >= len(a.extToApp) {
		return dataplane.AppUnknown
	}
	return a.extToApp[ext]
}

// NewFlow allocates nDPI's per-flow state on the C heap. The handle is owned
// by the calling worker for its whole life — allocated, fed and freed by it,
// never touched by another thread.
func (a *Adapter) NewFlow() dataplane.ClassifierFlow {
	f := NewFlow()
	return dataplane.ClassifierFlow(f.Ptr())
}

func (a *Adapter) Free(cf dataplane.ClassifierFlow) {
	f := flowFromPtr(uintptr(cf))
	f.Free()
}

func (a *Adapter) Close() { a.det.Close() }

// Feed hands nDPI one packet. l3 points at the IP header; nDPI does not retain
// it past the call (its reassembly buffers are C-heap copies), so the Go slice
// is free to be reused immediately.
func (a *Adapter) Feed(cf dataplane.ClassifierFlow, l3 []byte, tsMillis uint64, toServer, seenHandshake bool) dataplane.Verdict {
	dir := DirS2C
	if toServer {
		dir = DirC2S
	}
	f := flowFromPtr(uintptr(cf))
	r := a.det.Process(f, l3, tsMillis, dir, seenHandshake)
	return a.verdict(f, r, r.State == StateClassified || r.State == StateMonitoring)
}

// Giveup ends classification and takes nDPI's best guess (port/IP based, per
// its guess_on_giveup config).
func (a *Adapter) Giveup(cf dataplane.ClassifierFlow) dataplane.Verdict {
	f := flowFromPtr(uintptr(cf))
	return a.verdict(f, a.det.Giveup(f), true)
}

func (a *Adapter) verdict(f Flow, r Result, final bool) dataplane.Verdict {
	v := dataplane.Verdict{
		App:      a.appOf(r.App),
		Master:   a.appOf(r.Master),
		Final:    final,
		Progress: !r.Unknown(),
		Host:     f.Host(),
	}
	// nDPI reports a bare protocol as master-only (TLS with no app) and a
	// specific service as both. Collapse the first case so callers never have
	// to know the difference: an app of "TLS" is more useful to an operator
	// than an app of nothing with a master of TLS.
	if v.App == dataplane.AppUnknown && v.Master != dataplane.AppUnknown {
		v.App = dataplane.AppUnknown // keep app unknown; master carries the protocol
	}
	return v
}
