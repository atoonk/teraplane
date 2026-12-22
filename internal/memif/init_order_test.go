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
