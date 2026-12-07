package config

// Dynamic port-block allocation: the sizing rules, in the config package so
// validation, the dataplane and the docs all read the same numbers. This is the
// same arrangement natdet.go uses for deterministic mode, and for the same
// reason — the arithmetic that decides whether a configuration is viable must
// have exactly one home.
//
// The dataplane's own constants are pinned against these by a test, so the two
// cannot drift apart silently.

const (
	// PortBlockGrain is the allocator's grid. A block is a whole number of
	// grid slots, and a slot is exactly one 64-bit word of the port bitmap,
	// which is what makes "is this block free" a word test.
	PortBlockGrain = 64

	// MaxPortBlockSize bounds one block. Cisco's bulk allocation tops out at
	// 4096 for the same reason: past that a block is a large fraction of an
	// address, and the pool seats too few subscribers to be a pool.
	MaxPortBlockSize = 4096

	// MaxBlocksPerSubscriber bounds how many blocks one subscriber may hold.
	// The cap exists so the per-subscriber block array is a fixed size in a
	// pointer-free slab; the practical effect is that a subscriber wanting many
	// ports must be given bigger blocks rather than more of them, which is the
	// trade an operator should be making anyway — more blocks is more log
	// records for the same ports.
	MaxBlocksPerSubscriber = 8

	// DefaultPortBlockSize is the block a subscriber gets when `port-block-size`
	// is set without a value elsewhere deciding it. Against the default 512-port
	// cap a subscriber grows in four steps, so a mostly-idle household holds an
	// eighth of what one fixed 512-port block would cost the pool.
	DefaultPortBlockSize = 128

	// DefaultBlockIdleTimeout is the hold-down, in seconds, before a drained
	// subscriber's blocks go back to the pool.
	DefaultBlockIdleTimeout = 120

	// DefaultMaxPortsPerSubscriber mirrors the dataplane's per-subscriber port
	// cap, which validation needs in order to check that the cap is reachable
	// in at most MaxBlocksPerSubscriber blocks.
	DefaultMaxPortsPerSubscriber = 512
)

// roundUpBlock rounds a requested block size up to the allocator's grid. Up,
// not down: an operator who asks for 100 ports should get 128, never 64.
func roundUpBlock(n int) int {
	if n <= 0 {
		return 0
	}
	return ((n + PortBlockGrain - 1) / PortBlockGrain) * PortBlockGrain
}

// BlockPlan is what a cgnat rule's block configuration works out to, so `show`
// and the docs can report it without re-deriving the arithmetic.
type BlockPlan struct {
	Size      int // ports per block, after rounding to the grid
	MaxBlocks int // blocks one subscriber may hold, given its port cap
	MaxPorts  int // the port cap those blocks add up to serve
	Idle      int // hold-down, seconds
}

// BlockPlanOfRule reports the effective block plan for a cgnat rule. ok is
// false when the rule does not use dynamic blocks.
func (c *Config) BlockPlanOfRule(name string) (BlockPlan, bool) {
	if c == nil || c.NAT.CGNAT == nil {
		return BlockPlan{}, false
	}
	r := c.NAT.CGNAT[name]
	if r == nil || r.PortBlockSize == 0 || r.Mode == "deterministic" {
		return BlockPlan{}, false
	}
	p := BlockPlan{
		Size:     roundUpBlock(r.PortBlockSize),
		MaxPorts: r.MaxPorts,
		Idle:     r.BlockIdleTimeout,
	}
	if p.MaxPorts == 0 {
		p.MaxPorts = DefaultMaxPortsPerSubscriber
	}
	if p.Idle == 0 {
		p.Idle = DefaultBlockIdleTimeout
	}
	if p.Size > 0 {
		p.MaxBlocks = (p.MaxPorts + p.Size - 1) / p.Size
		if p.MaxBlocks > MaxBlocksPerSubscriber {
			p.MaxBlocks = MaxBlocksPerSubscriber
		}
		if p.MaxBlocks < 1 {
			p.MaxBlocks = 1
		}
	}
	return p, true
}

// BlockGridSlots is how many 64-port grid slots one external address has, and
// it is the capacity that actually binds under dynamic port-block allocation.
//
// The dynamic range is 1024-65535, so 64512 ports, so 1008 slots. A block of
// `Size` ports occupies Size/PortBlockGrain of them, which is why a bigger block
// seats proportionally fewer subscribers on the same address: 128 seats 504, and
// 512 seats 126.
const BlockGridSlots = 1008

// Seats reports how many subscribers a pool of nAddrs addresses can hold under
// this block plan, counting only the FIRST block each subscriber takes.
//
// First block, because that is the number that decides whether a subscriber can
// be served at all. A subscriber that cannot grow past one block is throttled;
// one that cannot get a first block is refused outright, which is the failure
// worth reporting at commit.
//
// It is therefore an UPPER bound, and callers must say so. A busy population
// takes second and third blocks — the log-volume model in docs/LOGGING-CGNAT.md
// works from ~1.5 blocks per subscriber against the default 512-port cap — so
// real seating is nearer Seats()/1.5. Quoting this number as the plan figure
// oversizes a region by a third.
func (p BlockPlan) Seats(nAddrs int) uint64 {
	if p.Size <= 0 || nAddrs <= 0 {
		return 0
	}
	slots := p.Size / PortBlockGrain
	if slots < 1 {
		slots = 1
	}
	return uint64(nAddrs) * uint64(BlockGridSlots/slots)
}
