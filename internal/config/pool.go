package config

// Buffer-pool tiers. The dataplane's packet buffers are one fixed stride per
// worker, allocated once at Start; a packet has to fit one buffer (the graph
// chains only GSO super-frames), so the stride is chosen from the largest MTU
// anywhere in the config. Three tiers rather than an exact fit, so an MTU
// change inside a tier stays a live commit and the default configs keep the
// 2048-byte buffers whose cache footprint the fast path was measured with.
//
// A buffer holds Headroom (64, dataplane.Headroom) + the largest L2 header
// (18, 802.1Q) + the MTU, so a tier carries MTUs up to size-82. A frame
// behind two tags carries 4 more, so a config with such a unit sizes its pool
// for MTU+4 and a tier carries MTUs up to size-86.
const (
	PoolBufSizeDefault = 2048 // MTU <= 1966: today's geometry
	PoolBufSizeMid     = 4096 // MTU <= 4014: one page, the largest AF_XDP chunk
	PoolBufSizeJumbo   = 9344 // MTU <= 9216 = MaxMTU, rounded up to a cache line

	// poolBufOverhead is what a buffer holds besides the L3 packet.
	poolBufOverhead = 64 + 18
)

// PoolBufSize is the packet-buffer stride the config needs: the smallest tier
// that carries every configured MTU. An unset MTU is the 1500 default.
func PoolBufSize(c *Config) int {
	mtu := MaxConfiguredMTU(c)
	if c.HasStacked("") {
		mtu += 4 // the second tag
	}
	return PoolBufSizeFor(mtu)
}

// PoolBufSizeFor is the smallest tier that carries an MTU.
func PoolBufSizeFor(mtu int) int {
	switch {
	case mtu+poolBufOverhead <= PoolBufSizeDefault:
		return PoolBufSizeDefault
	case mtu+poolBufOverhead <= PoolBufSizeMid:
		return PoolBufSizeMid
	default:
		return PoolBufSizeJumbo
	}
}

// PoolMTUCeiling is the largest MTU a pool of this stride delivers.
func PoolMTUCeiling(bufSize int) int {
	return bufSize - poolBufOverhead
}

// MaxConfiguredMTU is the largest MTU on any interface or subinterface in the
// config, counting an unset MTU as the 1500 default. Only interface MTUs
// matter: a tunnel's own MTU is smaller than its underlay's by construction.
func MaxConfiguredMTU(c *Config) int {
	m := 1500
	if c == nil {
		return m
	}
	for _, ifc := range c.Interfaces {
		if ifc == nil {
			continue
		}
		if ifc.MTU > m {
			m = ifc.MTU
		}
		for _, sub := range ifc.VLANs {
			if sub != nil && sub.MTU > m {
				m = sub.MTU
			}
		}
	}
	return m
}
