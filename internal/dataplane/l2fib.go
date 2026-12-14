package dataplane

// The L2 family: bridge domains and the MAC table, third table family in
// the docs/DESIGN-FIB.md model. Same conventions as V4Fib/V6Fib — external
// operator-facing IDs resolved once at configuration time to dense internal
// indexes, per-interface binding read once per packet — but the family
// differs where L2 genuinely differs:
//
//   - The key is (bridge domain, 48-bit MAC), which packs exactly into one
//     uint64. That makes the table a single
//     shared hash rather than a per-instance trie: bridge domains are
//     partitions of the key space, not separate structures.
//   - The result is a logical interface, not an adjacency: bridges don't
//     rewrite packets, they pick an output.
//   - Entries are written by the DATAPATH (source-MAC learning), not by
//     configuration. The table is therefore built for per-packet writes:
//     bounded open-addressing with linear probing (preallocated,
//     no allocation on the datapath),
//     backward-shift deletion, and epoch-based aging so the hot path
//     stamps a uint32 instead of reading a clock.
//
// An interface is either routed (default) or bridged: SetInterfaceL2Bridge
// diverts all its traffic — every EtherType — to the L2 graph.

// BdID is the external, operator-facing bridge-domain id.
type BdID uint32

// BridgeDomain is one L2 broadcast domain: a member set that flooding
// replicates over. MAC entries live in the shared L2Fib, partitioned by
// the domain's dense index.
type BridgeDomain struct {
	ID      BdID
	members []uint16 // logical interface ids
	// bvi is the domain's Bridge Virtual Interface (router port) logical id
	// + 1; 0 = no BVI. It is NOT in members: it is handled specially (frames
	// to its MAC are routed, not switched; broadcasts are punted up to it).
	// See docs/DESIGN-IRB.md.
	bvi uint16
	// bviIdle is a detached BVI's logical id + 1 (DetachBVI): the domain has
	// no gateway, and the id waits for the next AddBVI. Interface ids are
	// never handed to another interface, so a domain that binds and unbinds
	// its gateway all day still uses one.
	bviIdle uint16
}

const (
	l2FibSlots   = 1 << 15 // 32K slots, power of two
	l2FibMaxLoad = l2FibSlots * 3 / 4
	// l2FibOwnLoad is how full the table may get with the router's own
	// entries (insertOwn): 4096 more than stations and EVPN can fill it to.
	l2FibOwnLoad = l2FibSlots * 7 / 8
	l2AgeEpochs  = 2 // swept if not seen for this many BridgeTicks
)

// L2OwnReserve is how many of the router's own MACs the table always has
// room for. The configuration is validated against it (config.MaxGatewayMACs).
const L2OwnReserve = l2FibOwnLoad - l2FibMaxLoad

type l2Entry struct {
	key    uint64 // (bdIdx+1)<<48 | MAC; 0 = empty slot
	ifID   uint16
	static bool
	epoch  uint32 // table epoch when last seen (learning refreshes it)
}

// L2Fib is the shared MAC table. Single instance per Dataplane; bridge
// domains partition it through the key.
type L2Fib struct {
	slots []l2Entry
	count int
	epoch uint32
}

func newL2Fib() *L2Fib { return &L2Fib{slots: make([]l2Entry, l2FibSlots)} }

// l2Key packs (bd internal index, MAC) into the hash key. bd+1 keeps key 0
// meaning "empty slot" even for MAC 00:00:00:00:00:00 in domain 0.
func l2Key(bdIdx uint16, mac uint64) uint64 {
	return uint64(bdIdx+1)<<48 | mac
}

func l2Hash(key uint64) uint32 {
	return uint32(key * 0x9e3779b97f4a7c15 >> 49) // fibonacci -> 15 bits
}

// lookup returns the logical interface a MAC was learned on.
func (t *L2Fib) lookup(key uint64) (uint16, bool) {
	i := l2Hash(key)
	for {
		s := &t.slots[i&(l2FibSlots-1)]
		if s.key == key {
			return s.ifID, true
		}
		if s.key == 0 {
			return 0, false
		}
		i++
	}
}

// learn records key -> ifID, refreshing the epoch. Returns false when the
// table is at max load and the key is new (entry not installed). A hit on
// an existing entry is the common case and costs one probe + two stores.
// Static entries are never overwritten by learning.
func (t *L2Fib) learn(key uint64, ifID uint16) bool {
	i := l2Hash(key)
	for {
		s := &t.slots[i&(l2FibSlots-1)]
		if s.key == key {
			if !s.static {
				s.ifID = ifID // station move follows the source
				s.epoch = t.epoch
			}
			return true
		}
		if s.key == 0 {
			if t.count >= l2FibMaxLoad {
				return false
			}
			*s = l2Entry{key: key, ifID: ifID, epoch: t.epoch}
			t.count++
			return true
		}
		i++
	}
}

// insertStatic installs a permanent entry (configuration path).
func (t *L2Fib) insertStatic(key uint64, ifID uint16) bool {
	return t.insertPermanent(key, ifID, l2FibMaxLoad)
}

// insertOwn installs a permanent entry for one of the router's own MACs: a
// gateway's, or a virtual router's while this router is its Active Router.
// The stations of the LAN cannot crowd these out: they are admitted past the
// load at which learning stops, from a reserve no learned entry can take.
func (t *L2Fib) insertOwn(key uint64, ifID uint16) bool {
	return t.insertPermanent(key, ifID, l2FibOwnLoad)
}

func (t *L2Fib) insertPermanent(key uint64, ifID uint16, load int) bool {
	i := l2Hash(key)
	for {
		s := &t.slots[i&(l2FibSlots-1)]
		if s.key == key {
			s.ifID = ifID
			s.static = true
			return true
		}
		if s.key == 0 {
			if t.count >= load {
				return false
			}
			*s = l2Entry{key: key, ifID: ifID, static: true}
			t.count++
			return true
		}
		i++
	}
}

// deleteAt removes the entry at slot i with backward-shift deletion, which
// keeps probe runs unbroken without tombstones: following entries move back
// into the hole when their home position permits.
func (t *L2Fib) deleteAt(i uint32) {
	t.count--
	j := i
	for {
		t.slots[i&(l2FibSlots-1)] = l2Entry{}
		for {
			j++
			s := &t.slots[j&(l2FibSlots-1)]
			if s.key == 0 {
				return
			}
			// s can move back to i if its home slot is outside (i, j]
			h := l2Hash(s.key)
			if (j-h)&(l2FibSlots-1) >= (j-i)&(l2FibSlots-1) {
				t.slots[i&(l2FibSlots-1)] = *s
				i = j
				break
			}
		}
	}
}

// delete removes key if present.
func (t *L2Fib) delete(key uint64) bool {
	i := l2Hash(key)
	for {
		s := &t.slots[i&(l2FibSlots-1)]
		if s.key == key {
			t.deleteAt(i)
			return true
		}
		if s.key == 0 {
			return false
		}
		i++
	}
}

// sweep advances the epoch and removes dynamic entries not seen for
// l2AgeEpochs ticks. Returns entries removed. Control-plane rate.
func (t *L2Fib) sweep() int {
	t.epoch++
	aged := 0
	for i := uint32(0); i < l2FibSlots; {
		s := &t.slots[i]
		if s.key != 0 && !s.static && t.epoch-s.epoch > l2AgeEpochs {
			t.deleteAt(i)
			aged++
			continue // backward shift may have moved a candidate into slot i
		}
		i++
	}
	return aged
}

// Entries returns the live entry count.
func (t *L2Fib) Entries() int { return t.count }

// L2FibEntry is one MAC-table entry, decoded for display (see L2FibEntries).
type L2FibEntry struct {
	BD     BdID
	MAC    [6]byte
	IfID   uint16
	Static bool
	Age    uint32 // BridgeTick epochs since last seen (0 for static or fresh)
}

// L2FibEntries snapshots the learned/static MAC address table. It walks the
// open-addressed slot array and decodes each occupied slot's key back into
// (bridge-domain id, MAC). Called on the worker goroutine via Runner.L2Fib —
// each worker owns its own table (shared-nothing), so the runner merges them.
func (dp *Dataplane) L2FibEntries() []L2FibEntry {
	if dp.l2fib == nil {
		return nil
	}
	t := dp.l2fib
	out := make([]L2FibEntry, 0, t.count)
	for i := range t.slots {
		s := &t.slots[i]
		if s.key == 0 {
			continue
		}
		bdIdx := uint16(s.key>>48) - 1
		var bd BdID
		if int(bdIdx) < len(dp.bds) && dp.bds[bdIdx] != nil {
			bd = dp.bds[bdIdx].ID
		}
		mac := s.key & 0xffff_ffff_ffff
		e := L2FibEntry{BD: bd, IfID: s.ifID, Static: s.static}
		e.MAC = [6]byte{byte(mac >> 40), byte(mac >> 32), byte(mac >> 24), byte(mac >> 16), byte(mac >> 8), byte(mac)}
		if !s.static && t.epoch >= s.epoch {
			e.Age = t.epoch - s.epoch
		}
		out = append(out, e)
	}
	return out
}

// L2Stats counts bridge datapath events.
type L2Stats struct {
	KnownUnicast uint64 // forwarded by MAC-table hit
	Flooded      uint64 // unknown unicast / broadcast / multicast
	FloodCopies  uint64 // clones produced by flooding
	Hairpin      uint64 // dst learned on the ingress interface: filtered
	NoMembers    uint64 // flood with no other members
	LearnFull    uint64 // learns refused at max table load
	OwnFull      uint64 // a gateway or virtual router MAC that found no room: its frames are flooded, not routed
	CloneFail    uint64 // flood clone dropped: buffer pool empty
	Aged         uint64 // entries removed by BridgeTick
	BviPunt      uint64 // frames redirected L2->L3 for a BVI (to its MAC, or bcast)
	BviInject    uint64 // frames a BVI sourced, bridged back into the domain (L3->L2)
}

// --- configuration (mirrors fib_config.go conventions) ---

// BdIndex returns the dense internal index for a bridge-domain id, creating
// the domain on first use.
func (dp *Dataplane) BdIndex(id BdID) uint16 {
	if dp.bdByID == nil {
		dp.bdByID = map[BdID]uint16{}
	}
	if idx, ok := dp.bdByID[id]; ok {
		return idx
	}
	idx := uint16(len(dp.bds))
	dp.bds = append(dp.bds, &BridgeDomain{ID: id})
	dp.bdByID[id] = idx
	return idx
}

// SetInterfaceL2Bridge puts a logical interface into L2 mode as a member of
// bridge domain id: ALL its traffic now bridges (the interface leaves the
// routed path entirely).
func (dp *Dataplane) SetInterfaceL2Bridge(ifID uint16, id BdID) {
	idx := dp.BdIndex(id)
	bd := dp.bds[idx]
	for _, m := range bd.members {
		if m == ifID {
			return
		}
	}
	// From another domain: it leaves that one, and its stations with it.
	// It used to stay a member there too, and got that domain's floods.
	if at := dp.ifL2Bd[ifID]; at != 0 && at != idx+1 {
		was := dp.bds[at-1]
		for i, m := range was.members {
			if m == ifID {
				was.members = append(was.members[:i], was.members[i+1:]...)
				break
			}
		}
		if dp.l2fib != nil {
			dp.l2fib.purgeByInterface(ifID)
		}
	}
	bd.members = append(bd.members, ifID)
	dp.ifL2Bd[ifID] = idx + 1
	dp.ClearInterfaceLinkLocal6(ifID) // switched, not routed: the derived address goes

	// untagged main interfaces move out of the L3 untagged table so the
	// IPv4 fast path can no longer claim their frames
	e := dp.ifs.entries[ifID]
	if e.bond != nil { // an L2 bond: every member's untagged ingress bridges as the bond
		for _, port := range e.bond.members {
			dp.ifs.ensurePort(port)
			dp.ifs.untaggedIf[port] = 0
			dp.ifs.l2Untagged[port] = ifID + 1
		}
	} else if e.vlan == 0 && e.port != 0xffff { // portless (VXLAN tunnel / BVI) has no untagged table slot
		dp.ifs.untaggedIf[e.port] = 0
		dp.ifs.l2Untagged[e.port] = ifID + 1
	}
}

// SetInterfaceL3 returns a bridged interface to routed mode.
func (dp *Dataplane) SetInterfaceL3(ifID uint16) {
	bdIdx := dp.ifL2Bd[ifID]
	if bdIdx == 0 {
		return
	}
	bd := dp.bds[bdIdx-1]
	for i, m := range bd.members {
		if m == ifID {
			bd.members = append(bd.members[:i], bd.members[i+1:]...)
			break
		}
	}
	dp.ifL2Bd[ifID] = 0
	// The stations learned behind it go with it. Left in the domain's table
	// they kept pointing frames for those MACs at a port that is no longer a
	// member (and kept the station out of a fresh learn on the right port)
	// until they aged out; a station that went on talking never aged at all.
	if dp.l2fib != nil {
		dp.l2fib.purgeByInterface(ifID)
	}
	e := dp.ifs.entries[ifID]
	if e.bond != nil { // an L2 bond returns to routed: every member classifies as the bond again
		for _, port := range e.bond.members {
			dp.ifs.ensurePort(port)
			dp.ifs.l2Untagged[port] = 0
			dp.ifs.untaggedIf[port] = ifID + 1
		}
	} else if e.vlan == 0 && e.port != 0xffff { // portless (VXLAN tunnel / BVI): no untagged slot
		dp.ifs.l2Untagged[e.port] = 0
		dp.ifs.untaggedIf[e.port] = ifID + 1
	}
}

// purgeByInterface deletes every (dynamic or static) entry pointing at ifID —
// used when a tunnel/interface leaves a domain so stale stations don't blackhole.
// Control-plane rate: one walk over all slots. deleteAt's backward shift can
// pull a later entry into slot i, so slot i is examined again after a delete;
// an entry shifted in from a slot already passed (a cluster wrapping past the
// end) was already found not to match.
func (t *L2Fib) purgeByInterface(ifID uint16) {
	for i := uint32(0); i < l2FibSlots; i++ {
		for s := &t.slots[i]; s.key != 0 && s.ifID == ifID; s = &t.slots[i] {
			t.deleteAt(i)
		}
	}
}

// L2AgeEpochs is how many BridgeTicks a learned station may go unseen before
// it is swept. Exported so a control plane can avoid advertising a station that
// is about to disappear underneath it.
const L2AgeEpochs = l2AgeEpochs

// AddL2FibStatic installs a permanent MAC entry in a bridge domain.
func (dp *Dataplane) AddL2FibStatic(id BdID, mac [6]byte, ifID uint16) {
	idx := dp.BdIndex(id)
	key := l2Key(idx, macU64(mac[:]))
	if dp.l2OwnEntry(key) {
		return // the router's own MAC here: no remote station takes it over
	}
	if !dp.l2fib.insertStatic(key, ifID) {
		dp.L2.LearnFull++
	}
}

// l2OwnEntry reports whether a MAC table entry is one of the router's own:
// it leads to the domain's gateway (the gateway's MAC, or the MAC of a
// virtual router this router is Active for). Only the gateway itself puts
// such an entry there or takes it away.
func (dp *Dataplane) l2OwnEntry(key uint64) bool {
	out, ok := dp.l2fib.lookup(key)
	return ok && dp.isBVI(out)
}

// DeleteL2Fib removes a MAC entry (static or learned).
func (dp *Dataplane) DeleteL2Fib(id BdID, mac [6]byte) {
	idx := dp.BdIndex(id)
	key := l2Key(idx, macU64(mac[:]))
	if dp.l2OwnEntry(key) {
		return
	}
	dp.l2fib.delete(key)
}

// LookupL2Fib returns the interface a MAC is learned on in a domain.
func (dp *Dataplane) LookupL2Fib(id BdID, mac [6]byte) (uint16, bool) {
	idx := dp.BdIndex(id)
	return dp.l2fib.lookup(l2Key(idx, macU64(mac[:])))
}

// BridgeTick ages the MAC table: call it at the aging interval (entries
// not refreshed for l2AgeEpochs ticks are removed; with a 60s tick that's
// the classic ~2-minute bridge aging).
func (dp *Dataplane) BridgeTick() {
	dp.L2.Aged += uint64(dp.l2fib.sweep())
	dp.restoreOwn()
}
