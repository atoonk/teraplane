package dataplane

import "sort"

// Application identity, Teraplane's own (docs/DESIGN-DPI.md §4.4).
//
// Nothing above the classifier adapter ever sees a classifier's numbering.
// Flow records, ACL terms, the CLI, REST and metrics all speak AppID and the
// stable NAME behind it; the adapter translates its engine's ids into these at
// classification time and nowhere else. That is what keeps nDPI replaceable —
// and it is a licensing boundary as much as a design one: an nDPI protocol
// number leaking into config or the API would make the LGPL component part of
// Teraplane's interface rather than an implementation of it.
//
// Names are the cross-release contract. nDPI's numeric ids are append-only but
// its protocol SET evolves every release, so an operator's `application github`
// must resolve by name at commit time, not by a number frozen in a config file.

// AppID is a Teraplane application identity. 0 is reserved for "unknown".
type AppID uint16

// AppUnknown is the identity of traffic the classifier could not name. It is a
// real value, not an absence: a flow that finished classification without a
// verdict is materially different from one still being classified, and the
// firewall (M4) and the operator both need to tell them apart.
const AppUnknown AppID = 0

// AppEntry is one application the active classifier can report.
type AppEntry struct {
	// ExternalID is the classifier's own protocol number. It exists only so
	// the adapter can build its translation table; nothing else may read it.
	ExternalID uint16
	Name       string // stable, operator-facing: "GitHub", "BitTorrent", "TLS"
	Category   string // the classifier's grouping, for `application-category` later
}

// AppRegistry maps between names and AppIDs. Built once at startup from the
// active classifier's catalog and read-only thereafter, so every worker shares
// one copy with no synchronization.
type AppRegistry struct {
	names      []string // by AppID
	categories []string // by AppID
	byName     map[string]AppID
	extToApp   []AppID // classifier id -> AppID; the adapter's translation table
}

// NewAppRegistry builds a registry from a classifier's catalog. AppIDs are
// assigned in name order so they are stable for a given catalog, which makes
// them reproducible across restarts of the same build — useful when reading a
// packet trace or a metrics dump after the fact.
func NewAppRegistry(catalog []AppEntry) *AppRegistry {
	sorted := make([]AppEntry, len(catalog))
	copy(sorted, catalog)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	r := &AppRegistry{
		names:      []string{"unknown"},
		categories: []string{""},
		byName:     map[string]AppID{"unknown": AppUnknown},
	}
	maxExt := 0
	for _, e := range sorted {
		if int(e.ExternalID) > maxExt {
			maxExt = int(e.ExternalID)
		}
	}
	r.extToApp = make([]AppID, maxExt+1)
	for _, e := range sorted {
		if _, dup := r.byName[e.Name]; dup {
			// A catalog with two entries of one name: keep the first and let
			// the second resolve to it rather than minting a second identity
			// an operator could never distinguish.
			r.extToApp[e.ExternalID] = r.byName[e.Name]
			continue
		}
		id := AppID(len(r.names))
		r.names = append(r.names, e.Name)
		r.categories = append(r.categories, e.Category)
		r.byName[e.Name] = id
		r.extToApp[e.ExternalID] = id
	}
	return r
}

// Len is how many applications the registry knows, including "unknown".
func (r *AppRegistry) Len() int { return len(r.names) }

// Nameable is how many applications a policy term may actually name: Len
// without the "unknown" sentinel, which is the absence of an application
// rather than one of them. This is the number to show an operator, so that
// `show dpi` and `show applications -known` cannot disagree by one.
func (r *AppRegistry) Nameable() int {
	if len(r.names) == 0 {
		return 0
	}
	return len(r.names) - 1
}

// Name returns an AppID's stable name ("unknown" for AppUnknown, "" for an id
// this registry does not know).
func (r *AppRegistry) Name(id AppID) string {
	if int(id) >= len(r.names) {
		return ""
	}
	return r.names[id]
}

// Category returns an AppID's category ("" if none).
func (r *AppRegistry) Category(id AppID) string {
	if int(id) >= len(r.categories) {
		return ""
	}
	return r.categories[id]
}

// Lookup resolves a name to an AppID. Case-insensitive on the first attempt's
// failure, because operators write `github` and nDPI spells it `GitHub`, and
// making the config file carry the engine's capitalization would be leaking
// the engine into the interface.
func (r *AppRegistry) Lookup(name string) (AppID, bool) {
	if id, ok := r.byName[name]; ok {
		return id, true
	}
	for n, id := range r.byName {
		if equalFold(n, name) {
			return id, true
		}
	}
	return AppUnknown, false
}

// FromExternal translates a classifier's protocol number. Adapter-only.
func (r *AppRegistry) FromExternal(ext uint16) AppID {
	if int(ext) >= len(r.extToApp) {
		return AppUnknown
	}
	return r.extToApp[ext]
}

// Names lists every known application in AppID order, for `show applications`
// and for validating a config's application terms.
func (r *AppRegistry) Names() []string { return r.names }

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
