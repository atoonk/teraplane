package pktio

import (
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// Packets for a port that is not there are dropped, counted and freed.
func TestMultiPortWritePlainWithoutThePort(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	free := dp.Pool.NumFree()
	mp := &MultiPort{Ports: []*Port{nil}}
	for port := uint16(0); port < 2; port++ { // the first is gone, and there was no second
		ids := make([]dataplane.BufferID, 5)
		if n := dp.Pool.AllocN(ids); n != len(ids) {
			t.Fatal("no buffers")
		}
		for _, id := range ids {
			dp.Pool.Meta(id).Reset(dataplane.Headroom, 60, 0)
		}
		mp.WritePlain(dp, port, ids)
	}
	if mp.Drops != 10 || dp.Pool.NumFree() != free {
		t.Errorf("%d dropped and %d buffers free, want 10 and %d", mp.Drops, dp.Pool.NumFree(), free)
	}
}
