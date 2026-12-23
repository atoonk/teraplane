package memif

import "testing"

func TestHandshakeInitOrder(t *testing.T) {
	for _, tt := range []struct {
		msg           MsgType
		before, after bool
	}{
		{MsgInit, true, false},
		{MsgAddRegion, false, true},
		{MsgAddRing, false, true},
		{MsgConnect, false, true},
		{MsgDisconnect, true, true},
		// Every other type in the protocol, and one outside it. A slave never
		// sends these. Before INIT the predicate refuses them; after INIT it
		// passes them on and the handshake's own switch refuses them as
		// unexpected (TestHandshakeRefusesSetupWithoutInit shows both on the
		// socket).
		{MsgNone, false, true},
		{MsgAck, false, true},
		{MsgHello, false, true},
		{MsgConnected, false, true},
		{MsgType(0x7fff), false, true},
	} {
		for _, initialized := range []bool{false, true} {
			want := tt.before
			if initialized {
				want = tt.after
			}
			if allowedAfterHello(tt.msg, initialized) != want {
				t.Errorf("message %v with initialized=%t: want allowed=%t", tt.msg, initialized, want)
			}
		}
	}
}
