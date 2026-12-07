package dataplane

// The product has no delete by prefix alone: every writer removes its own
// route and nobody else's (fibDeleteOwned4/6, DeleteRouteV4ByFib for the RIB,
// DeleteHostRouteV4 for a pod port). The tests keep one, to take a route out
// from under whatever they are exercising.

// DeleteRouteV4 removes the exact route from the interface's table, whoever
// put it there.
func (dp *Dataplane) DeleteRouteV4(prefix uint32, plen uint8, ifID uint16) {
	dp.fibDelete4(dp.ifFib(ifID), prefix, plen)
}

// DeleteRoute6 is the IPv6 twin.
func (dp *Dataplane) DeleteRoute6(prefix IP6, plen uint8, ifID uint16) {
	dp.fibDelete6(dp.ifFib6(ifID), prefix, plen)
}
