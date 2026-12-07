package dataplane

// Route installs addressed by TABLE, for the RIB delta path.
//
// The interface-addressed installers (AddRouteV4MultiW and friends) put a
// route in whatever table its first egress interface is bound to at that
// instant. The RIB knows which table a route belongs to and says so in every
// op, and the two disagree for the length of a commit that rebinds an
// interface: the engine applies the re-resolved routes before the rebind
// (make-before-break), so a route of table main whose egress was on its way
// back from table red was installed in red. Main kept a hole, red a leaked
// route with no RIB entry behind it, and nothing ever corrected either one.
// A delete was already addressed by table (DeleteRouteV4ByFib); these are the
// adds that match it.

// UpdateRouteV4MultiWIn is UpdateRouteV4MultiW into table id.
func (dp *Dataplane) UpdateRouteV4MultiWIn(id FibID, prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16, weights []uint16) {
	dp.updateRouteV4MultiW(dp.v4Fibs[dp.V4FibIndex(id)], prefix, plen, nexthops, ifIDs, weights)
}

// UpdateRoute6MultiWIn is UpdateRoute6MultiW into table id.
func (dp *Dataplane) UpdateRoute6MultiWIn(id FibID, prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16, weights []uint16) {
	dp.updateRoute6MultiW(dp.v6Fibs[dp.V6FibIndex(id)], prefix, plen, nexthops, ifIDs, weights)
}

// AddRouteV4MultiLabelsIn is AddRouteV4MultiLabels into table id.
func (dp *Dataplane) AddRouteV4MultiLabelsIn(id FibID, prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16, stacks [][]uint32, weights []uint16) {
	dp.addRouteV4MultiLabels(dp.v4Fibs[dp.V4FibIndex(id)], prefix, plen, nexthops, ifIDs, stacks, weights)
}

// AddRoute6MultiLabelsIn is AddRoute6MultiLabels into table id.
func (dp *Dataplane) AddRoute6MultiLabelsIn(id FibID, prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16, stacks [][]uint32, weights []uint16) {
	dp.addRoute6MultiLabels(dp.v6Fibs[dp.V6FibIndex(id)], prefix, plen, nexthops, ifIDs, stacks, weights)
}
