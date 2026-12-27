package runner

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// natTrafficIO gives its worker three kinds of packets without a pause, and
// counts how they leave: a host behind masquerade, a host with a 1:1 rule, and
// a client of a port forward. Only the worker touches it.
type natTrafficIO struct {
	seen [3]map[string]int
	seq  int
}

const natLiveKinds = 3

func (s *natTrafficIO) packet(kind int) (port uint16, b []byte) {
	src, dst, sp, dp := uint32(0x0a000005), uint32(0xcb007109), uint16(4000), uint16(443)
	switch kind {
	case 1:
		src = 0x0a000006
	case 2:
		port, src, dst, dp = 1, 0xcb007109, 0xcb007101, 8080
	}
	b = make([]byte, 54)
	copy(b, []byte{2, 0, 0, 0, 0, byte(port + 1), 2, 9, 9, 9, 9, 9, 8, 0})
	ip := b[14:]
	ip[0], ip[3], ip[4], ip[8], ip[9] = 0x45, 40, byte(kind), 64, 6
	binary.BigEndian.PutUint32(ip[12:], src)
	binary.BigEndian.PutUint32(ip[16:], dst)
	binary.BigEndian.PutUint16(ip[10:], dataplane.ChecksumIPv4(ip[:20]))
	binary.BigEndian.PutUint16(ip[20:], sp)
	binary.BigEndian.PutUint16(ip[22:], dp)
	ip[32], ip[33] = 0x50, 0x10
	return port, b
}

func (s *natTrafficIO) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	n := min(32, max, dataplane.MaxFrame-f.N)
	for i := range n {
		id, ok := dp.Pool.Alloc()
		if !ok {
			return i
		}
		port, b := s.packet(s.seq % natLiveKinds)
		s.seq++
		copy(dp.Pool.Data(id)[dataplane.Headroom:], b)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(b)), port)
		f.Buffers[f.N] = id
		f.N++
	}
	return n
}

func (s *natTrafficIO) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	for _, id := range f.Buffers[:f.N] {
		ip := dp.Pool.Bytes(id, dp.Pool.Meta(id))[14:]
		if ip[9] == 6 {
			a := func(b []byte) string { return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3]) }
			s.seen[ip[4]][fmt.Sprintf("%s > %s:%d", a(ip[12:]), a(ip[16:]), binary.BigEndian.Uint16(ip[22:]))]++
		}
	}
	dp.Pool.FreeN(f.Buffers[:f.N])
}

func (s *natTrafficIO) Close() error { return nil }

// Commits add the first static rules to a router that masquerades and take them
// away again, while its workers forward. From the moment a commit returns, every
// worker treats every packet by its rules. Run it with -race.
func TestNATStaticRulesComeAndGoUnderTraffic(t *testing.T) {
	masq := `masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }`
	oneToOne := `static-nat srv { internal 10.0.0.6; external 203.0.113.6; }`
	forward := `port-forward web { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.5 port 80; }`
	steps := []struct{ rules, masq, oneToOne, forward string }{
		{masq, "203.0.113.1 > 203.0.113.9:443", "203.0.113.1 > 203.0.113.9:443", ""},
		{masq + oneToOne, "203.0.113.1 > 203.0.113.9:443", "203.0.113.6 > 203.0.113.9:443", ""},
		{masq + forward, "203.0.113.1 > 203.0.113.9:443", "203.0.113.1 > 203.0.113.9:443", "203.0.113.9 > 10.0.0.5:80"},
		{masq + oneToOne + forward, "203.0.113.1 > 203.0.113.9:443", "203.0.113.6 > 203.0.113.9:443", "203.0.113.9 > 10.0.0.5:80"},
	}
	var cfgs []*config.Config
	for _, s := range steps {
		cfgs = append(cfgs, mustParse(t, natBase+"nat {\n"+s.rules+"\n}\n"))
	}
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{{Device: "eno1"}: 0, {Device: "eno2"}: 1}}
	r.buildNATStore(cfgs[0])
	var ios []*natTrafficIO
	for i := range 3 {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2, PoolSize: 1024,
			IPv4Features: []dataplane.Feature{{Name: "nat44", Fn: dataplane.Nat44Fn}}})
		dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
		dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
		dp.AddNeighborStatic(0, 0x0a000005, [6]byte{2, 2, 2, 2, 2, 5})
		dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
		dp.AddRouteV4(0x0a000000, 24, 0x0a000005, 0)
		dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
		dp.SetInterfaceAddr(1, 0xcb007101)
		dp.SetNAT(r.natConfigFor(cfgs[0]))
		s := &natTrafficIO{}
		for k := range s.seen {
			s.seen[k] = map[string]int{}
		}
		dp.Sink = s
		w := newWorker(i, dp, s, -1)
		go w.run(64)
		t.Cleanup(func() { w.requestStop(); <-w.done; w.closeWake() })
		r.Workers = append(r.Workers, w)
		ios = append(ios, s)
	}
	clear3 := func(i int, _ *dataplane.Dataplane) {
		for k := range ios[i].seen {
			ios[i].seen[k] = map[string]int{}
		}
	}
	for round := range 200 {
		n := []int{0, 1, 0, 2, 0, 3, 1, 2}[round%8]
		r.SetNAT(cfgs[n])
		r.ExecEach(clear3)
		want := [natLiveKinds]string{steps[n].masq, steps[n].oneToOne, steps[n].forward}
		var got [3][natLiveKinds]map[string]int
		deadline := time.Now().Add(20 * time.Second)
		for enough := false; !enough; {
			if time.Now().After(deadline) {
				t.Fatalf("round %d: no traffic: %v", round, got)
			}
			time.Sleep(200 * time.Microsecond)
			r.ExecEach(func(i int, _ *dataplane.Dataplane) {
				for k, m := range ios[i].seen {
					c := map[string]int{}
					for s, v := range m {
						c[s] = v
					}
					got[i][k] = c
				}
			})
			enough = true
			for i := range got {
				enough = enough && got[i][0][want[0]] > 100
			}
		}
		for i := range got {
			for k, m := range got[i] {
				for how, c := range m {
					if how != want[k] {
						t.Fatalf("round %d (%s), worker %d: %d packets of kind %d left as %q, want %q", round, steps[n].rules, i, c, k, how, want[k])
					}
				}
				if want[k] != "" && len(m) == 0 {
					t.Fatalf("round %d (%s), worker %d: no packet of kind %d came out", round, steps[n].rules, i, k)
				}
			}
		}
	}
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if n := dp.Panics; n != 0 {
			t.Errorf("worker %d panicked %d times", i, n)
		}
	})
}
