package dataplane

import "testing"

// The CGNAT wheel files a session at now+timeout. With a timeout shorter than
// one wheel tick (`nat timeouts icmp 5` is the allowed minimum) that is, early
// in a tick, the slot the clock is in, and in the shards the cursors have
// already passed the session is behind them: it holds its port until the wheel
// comes round, 8192 seconds later. The flow table had the same hole
// (TestFlowShortTimeoutExpiresWhereverInTheTickItStarts).
//
// The sessions here are UDP with the store's timeout set to 5 s directly. The
// configuration does not allow UDP under 10 s; it allows ICMP at 5 and a
// closed TCP session at 2, and the wheel treats every protocol alike.
func TestCGNATShortTimeoutExpiresWhereverInTheTickItStarts(t *testing.T) {
	for phase := uint32(0); phase < cgTickSec; phase++ {
		st := newTestStore(t, 1<<16)
		st.SetTimeouts(NATTimeoutSet{
			UDP: 5, ICMP: 5,
			TCPEstablished: 60, TCPTransitory: 10, TCPClosed: 5,
		})
		h := &CGStoreHandle{st: st}
		now := uint32(0)
		h.SweepSessionsAt(now)
		for now < 3*cgTickSec+phase {
			now++
			h.SweepSessionsAt(now)
		}
		const n = 512
		for i := 0; i < n; i++ {
			se, _ := st.create(mkReq(protoUDP, uint32(0x64400000+i), 5000, wanHost, 53, now))
			if se == nil {
				t.Fatalf("could not create session %d", i)
			}
		}
		for s := 0; s < 30; s++ {
			now++
			h.SweepSessionsAt(now)
		}
		if left := h.Active(); left != 0 {
			t.Errorf("created %d s into a tick: %d of %d sessions with a 5 s timeout still hold a port 30 s later", phase, left, n)
		}
	}
}
