package dataplane

import (
	"sync"
	"testing"
)

// sessCheckOwners compares the capacity side of a table with its maps, for
// the two stores' own checks (polCheckTable, dnatCheckStore), which hold
// every shard lock while it runs. filed says which owner each session in the
// maps belongs to. It requires:
//
//   - every session in the maps is on exactly one list, of exactly its owner;
//   - the lists are well linked, their counts right, each in stamp order;
//   - every session is on the list of its class, as class says it;
//   - each owner's published head stamps are those of the heads of its three
//     ordered lists;
//   - the marks of the walks that rest on sessions rest on sessions of the
//     list and owner they belong to;
//   - occupancy is the number of sessions and the credit, and, unless the
//     limit was lowered under the table, not above the limit;
//   - created = active + expired + evicted + replaced: every place was given
//     back once.
func sessCheckOwners[R any](t *testing.T, c *sessCap[R], owners []*sessOwner[R], filed map[*R]int, class func(*R) uint8) {
	t.Helper()
	listed := map[*R]bool{}
	var st SessTableStats
	for i, o := range owners {
		o.addTo(&st)
		for tag := sessListFinished; tag < sessLists; tag++ {
			l := &o.lists[tag]
			n := 0
			var prev *R
			for r := l.head; r != nil; prev, r = r, c.ops.links(r).next {
				ln := c.ops.links(r)
				if ln.prev != prev {
					t.Fatalf("owner %d list %d: session %p has prev %p, want %p", i, tag, r, ln.prev, prev)
				}
				if got := *c.ops.listTag(r); got != tag {
					t.Fatalf("owner %d list %d holds a session tagged %d", i, tag, got)
				}
				if listed[r] {
					t.Fatalf("session %p is on a list twice", r)
				}
				if owner, ok := filed[r]; !ok || owner != i {
					t.Fatalf("owner %d list %d holds session %p: in the maps %v, owner %d", i, tag, r, ok, owner)
				}
				if want := class(r); want != tag {
					t.Fatalf("owner %d: a session of class %d is on list %d", i, want, tag)
				}
				if prev != nil && c.ops.links(prev).stamp > ln.stamp {
					t.Fatalf("owner %d: list %d out of stamp order", i, tag)
				}
				listed[r] = true
				if n++; n > len(filed) {
					t.Fatalf("owner %d list %d does not end", i, tag)
				}
			}
			if l.tail != prev || n != l.n {
				t.Fatalf("owner %d list %d: tail %p want %p, walked %d, counted %d", i, tag, l.tail, prev, n, l.n)
			}
		}
		for tag := sessListFinished; tag <= sessOrdered; tag++ {
			want := sessNoHead
			if h := o.lists[tag].head; h != nil {
				want = c.ops.links(h).stamp
			}
			if got := c.heads[tag-1][i].Load(); got != want {
				t.Fatalf("owner %d publishes head stamp %d for list %d, its head has %d", i, got, tag, want)
			}
		}
		if o.lists[sessListNone].n != 0 || o.lists[sessListNone].head != nil {
			t.Fatalf("owner %d has a list of sessions that are on no list", i)
		}
		if o.probe != nil && (*c.ops.listTag(o.probe) != sessListProtected || filed[o.probe] != i) {
			t.Fatalf("owner %d: the expiry probe points at a session that is not on its protected list", i)
		}
		if o.dgram != nil && (*c.ops.listTag(o.dgram) != sessListDatagram || filed[o.dgram] != i) {
			t.Fatalf("owner %d: the UDP sample's mark points at a session that is not on its UDP list", i)
		}
		for tag := sessListFinished; tag < sessLists; tag++ {
			if cur := o.cursor[tag]; cur != nil && (*c.ops.listTag(cur) != tag || filed[cur] != i) {
				t.Fatalf("owner %d: the expiry walk's mark for list %d rests on a session that is not on that list", i, tag)
			}
		}
	}
	if len(listed) != len(filed) {
		t.Fatalf("%d sessions on the lists, %d in the maps", len(listed), len(filed))
	}
	// Every place taken is a session's or an owner's credit, and there is
	// credit only while places are reserved in batches.
	credit := 0
	for i := range owners {
		credit += int(owners[i].credit.n)
	}
	occupied, limit := c.occupancy()
	if occupied != len(filed)+credit {
		t.Fatalf("occupancy %d, sessions in the maps %d and credit %d", occupied, len(filed), credit)
	}
	if credit != 0 && c.exact() {
		t.Fatalf("%d places of credit in a table that reserves singly", credit)
	}
	if occupied > limit && !sessWasLowered(&c.sessCore) {
		t.Fatalf("occupancy %d above the limit %d, which was never lower", occupied, limit)
	}
	evicted := st.EvictedFinished + st.EvictedUnanswered + st.EvictedHalfOpen + st.EvictedDatagrams
	if st.Created != uint64(len(filed))+st.Expired+evicted+st.Replaced {
		t.Fatalf("created %d != sessions %d + expired %d + evicted %d + replaced %d", st.Created, len(filed), st.Expired, evicted, st.Replaced)
	}
}

// sessLowered is the tables whose limit a test has lowered under their
// sessions: the only ones that may hold more than their limit.
var sessLowered sync.Map

// sessLower lowers (or just changes) a table's limit and remembers that the
// table may now be over it.
func sessLower(c *sessCore, n int) {
	sessLowered.Store(c, true)
	c.setLimit(n)
}

func sessWasLowered(c *sessCore) bool {
	_, ok := sessLowered.Load(c)
	return ok
}
