package runner

import "sort"

// compiledDrivers is every interface driver this binary can open. The
// pure-Go set is fixed; the cgo backends register themselves from their
// tagged files, so the list is the build's own answer and not a guess from
// the config layer (which accepts every driver name on every build).
var compiledDrivers = map[string]bool{
	"afpacket": true, "afpacketmmap": true, "afxdp": true, "memif": true, "vhostuser": true,
}

// CompiledDrivers lists the drivers this binary was built with, sorted.
// `teraplane -drivers` prints it so a lab, or an operator whose config was
// refused at start, can tell a missing build tag from anything else.
func CompiledDrivers() []string {
	out := make([]string, 0, len(compiledDrivers))
	for d := range compiledDrivers {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}
