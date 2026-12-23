package dataplane

import "testing"

// A next-table route leads a packet from the table of the interface it came in
// on into another, without translation. Its conversation stays in the first: the
// answer arrives in the second and belongs to none there, whatever was admitted
// on the way out (flow_admit.go). These tests hold that limit in place; a
// configuration that has it gets a warning (config.FilterWarnings).

const (
	leakBlue = FibID(10)
	leakRed  = FibID(20)
)

// leakRig is newAdmitRig with the inside, if0, in table blue. Blue reaches the
// outside through the main table, and the main table the inside through blue.
func leakRig(t *testing.T, at map[uint16]ACLAttach) *admitRig {
	t.Helper()
	r := newAdmitRig(t, map[uint16]bool{0: true, 1: true, 2: true}, at)
	dp := r.dp
	leakBind(dp, 0, leakBlue)
	dp.AddRouteV4NextTable(0, leakBlue, 0x0a000000, 24)
	return r
}

func leakBind(dp *Dataplane, ifID uint16, fib FibID) {
	dp.BindInterfaceV4Fib(ifID, fib)
	dp.AddNeighborStatic(ifID, aLan, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddRouteV4(0x0a000000, 24, aLan, ifID)
	dp.AddRouteV4NextTable(fib, 0, 0xcb007100, 24)
}

var leakPackets = []struct {
	name         string
	open, answer []byte
}{
	{"TCP", mkTCPFlagsPkt(aLan, aWan, 40000, 443, syn), mkTCPFlagsPkt(aWan, aLan, 443, 40000, synAck)},
	{"UDP", mkUDPPol(aLan, aWan, 7000, 53), mkUDPPol(aWan, aLan, 53, 7000)},
	{"ping", mkICMPEchoID(aLan, aWan, 8, 77), mkICMPEchoID(aWan, aLan, 0, 77)},
}

func TestLeakedAnswerIsNotEstablished(t *testing.T) {
	for _, tc := range leakPackets {
		for name, out := range map[string]map[uint16]ACLAttach{
			"the outside output permits it": {0: aclOut("est"), 1: aclOut("open")},
			"no filter there":               {0: aclOut("est")},
		} {
			t.Run(tc.name+", "+name, func(t *testing.T) {
				r := leakRig(t, out)
				r.send("the opener", 0, tc.open, true)
				r.send("the answer", 1, tc.answer, false)
				r.send("the opener again", 0, tc.open, true)
				r.send("the answer again", 1, tc.answer, false)
				r.flows("one in each table", 2)

				one := newAdmitRig(t, trackBoth, out)
				one.send("one table: the opener", 0, tc.open, true)
				one.send("one table: the answer", 1, tc.answer, true)
				one.flows("one table", 1)
			})
		}
	}
}

// Two tables use the same addresses. What passes in one admits nothing in the
// other, nor in the table both are led into.
func TestLeakedConversationsWithOneTuple(t *testing.T) {
	for _, tc := range leakPackets {
		t.Run(tc.name, func(t *testing.T) {
			r := leakRig(t, map[uint16]ACLAttach{1: aclOut("open")})
			leakBind(r.dp, 2, leakRed)
			r.send("from blue", 0, tc.open, true)
			r.send("from blue again", 0, tc.open, true)
			r.hits("blue", "open", "new", 1)
			r.hits("blue", "open", "est", 1)
			r.send("from red", 2, tc.open, true)
			r.hits("red has its own", "open", "new", 2)
			r.dp.SetACL(admitACL(map[uint16]bool{0: true, 1: true, 2: true}, map[uint16]ACLAttach{0: aclOut("est"), 2: aclOut("est")}))
			r.send("an answer", 1, tc.answer, false)
			// Red's next: main now leads there.
			r.dp.AddRouteV4NextTable(0, leakRed, 0x0a000000, 24)
			r.send("an answer to red", 1, tc.answer, false)
		})
	}
}
