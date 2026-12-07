package dataplane

// Feature arcs: switching a feature on or off without rebuilding the graph.
//
// Every feature a forwarder may ever run is registered as a node when the
// graph is built, in its fixed place on its arc. A feature that is off is
// not on the path: the node before it points past it, so a packet never
// visits it and it costs nothing. Switching a feature is a handful of
// next-pointer writes, done between two vectors on the goroutine that owns
// this Dataplane, the same way a table update is.
//
// This is why adding the first filter, NAT rule or VIP does not need the
// ports reopened: nothing about the graph's shape changes, only which of
// its nodes the arc passes through.

// The four feature arcs of a forwarder.
const (
	arcIP4Input = iota
	arcIP4Output
	arcIP6Input
	arcIP6Output
	numFeatureArcs
)

// featureArc is one arc: the start node's slot leads to the first enabled
// member, each enabled member's NextForward leads to the next enabled
// member, and the last leads to end.
type featureArc struct {
	start   NodeID
	slot    uint8 // the start node's arc index that enters this arc
	end     NodeID
	members []featureMember // in arc order
}

type featureMember struct {
	id NodeID
	on bool
}

// initFeatureArc records an arc's members after Build and links it. A
// feature registered with Off set starts disabled.
func (dp *Dataplane) initFeatureArc(arc int, start NodeID, slot uint8, end string, feats []Feature) {
	a := &dp.featureArcs[arc]
	a.start, a.slot, a.end = start, slot, dp.byName[end]
	a.members = make([]featureMember, 0, len(feats))
	for _, f := range feats {
		a.members = append(a.members, featureMember{id: dp.byName[f.Name], on: !f.Off})
	}
	dp.linkFeatureArc(a)
}

// linkFeatureArc rewrites the arc's next pointers so that exactly the
// enabled members are on the path, in order. A disabled member's own
// NextForward is kept pointing at the node that follows it, so the graph
// stays well formed whichever members are enabled.
func (dp *Dataplane) linkFeatureArc(a *featureArc) {
	next := a.end
	for i := len(a.members) - 1; i >= 0; i-- {
		m := a.members[i]
		dp.Nodes[m.id].next[NextForward] = next
		if m.on {
			next = m.id
		}
	}
	dp.Nodes[a.start].next[a.slot] = next
}

// SetFeature switches a registered feature node on or off. It reports
// whether the name is a feature of this forwarder.
//
// It must run on the goroutine that owns the Dataplane, between vectors:
// a frame already queued for a node is still delivered to it, so a switch
// in the middle of a vector would let some packets of that vector take the
// old path and some the new.
func (dp *Dataplane) SetFeature(name string, on bool) bool {
	id, ok := dp.byName[name]
	if !ok {
		return false
	}
	for i := range dp.featureArcs {
		a := &dp.featureArcs[i]
		for j := range a.members {
			if a.members[j].id != id {
				continue
			}
			if a.members[j].on != on {
				a.members[j].on = on
				dp.linkFeatureArc(a)
			}
			return true
		}
	}
	return false
}

// FeatureEnabled reports whether a feature node is on its arc. ok is false
// when the name is not a feature of this forwarder.
func (dp *Dataplane) FeatureEnabled(name string) (on, ok bool) {
	id, found := dp.byName[name]
	if !found {
		return false, false
	}
	for i := range dp.featureArcs {
		for _, m := range dp.featureArcs[i].members {
			if m.id == id {
				return m.on, true
			}
		}
	}
	return false, false
}

// featureOff reports whether a node is a feature that is currently off its
// arc (GraphStats leaves such a node out until it has run).
func (dp *Dataplane) featureOff(id NodeID) bool {
	for i := range dp.featureArcs {
		for _, m := range dp.featureArcs[i].members {
			if m.id == id {
				return !m.on
			}
		}
	}
	return false
}
