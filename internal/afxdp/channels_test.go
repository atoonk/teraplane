package afxdp

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDecideQueues pins the policy that a physical OSPF trial had to discover
// by measurement: a NIC with MORE rx queues than we bind is not spreading
// work, it is dropping it, because a queue with no socket in the xsk map gets
// XDP_ABORTED. That case must be corrected. FEWER is an ordinary configuration
// error, which narrowing cannot fix and the caller reports instead.
func TestDecideQueues(t *testing.T) {
	cases := []struct {
		name        string
		nicRx, want int
		expect      queueAction
	}{
		{"veth: one queue, one socket", 1, 1, queuesMatch},
		{"matched multi-queue", 4, 4, queuesMatch},
		{"the ixgbe case: 4 queues, 1 socket", 4, 1, queuesReduce},
		{"a big NIC with one worker", 48, 1, queuesReduce},
		{"more sockets than the NIC has queues", 2, 4, queuesTooFew},
		{"unknown queue count leaves the NIC alone", 0, 1, queuesMatch},
		{"no sockets requested leaves the NIC alone", 4, 0, queuesMatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := decideQueues(tc.nicRx, tc.want); got != tc.expect {
				t.Errorf("decideQueues(%d, %d) = %v, want %v",
					tc.nicRx, tc.want, got, tc.expect)
			}
		})
	}
}

// TestRxQueueCount reads the same place the kernel publishes real_num_rx_queues,
// which is what RSS actually spreads across -- and therefore what has to be
// covered by sockets. Driven against a fixture so it needs no NIC.
func TestRxQueueCount(t *testing.T) {
	root := t.TempDir()
	mk := func(ifname string, rx, tx int) {
		t.Helper()
		q := filepath.Join(root, "class", "net", ifname, "queues")
		for i := 0; i < rx; i++ {
			if err := os.MkdirAll(filepath.Join(q, "rx-"+itoa(i)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for i := 0; i < tx; i++ {
			if err := os.MkdirAll(filepath.Join(q, "tx-"+itoa(i)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("ixgbe0", 4, 4)
	mk("veth0", 1, 1)
	mk("lopsided", 2, 8) // tx queues must not be counted as rx

	old := sysfsRoot
	sysfsRoot = root
	t.Cleanup(func() { sysfsRoot = old })

	for _, tc := range []struct {
		ifname string
		want   int
	}{{"ixgbe0", 4}, {"veth0", 1}, {"lopsided", 2}} {
		got, err := rxQueueCount(tc.ifname)
		if err != nil {
			t.Errorf("%s: %v", tc.ifname, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: %d rx queues, want %d", tc.ifname, got, tc.want)
		}
	}

	if _, err := rxQueueCount("nosuchdev"); err == nil {
		t.Error("a missing interface reported a queue count instead of an error")
	}
}

// TestReconcileLeavesUnknowableInterfacesAlone: an interface with no sysfs
// queue directory (an unusual netdev) must not be guessed at. Returning an
// error there would refuse to open ports that work today.
func TestReconcileLeavesUnknowableInterfacesAlone(t *testing.T) {
	old := sysfsRoot
	sysfsRoot = t.TempDir() // nothing in it
	t.Cleanup(func() { sysfsRoot = old })

	tune, err := reconcileQueues("nosuchdev", 1)
	if err != nil {
		t.Errorf("an interface with no sysfs queues was refused: %v", err)
	}
	if tune != nil {
		t.Error("something was recorded as changed on an interface we cannot see")
	}
	tune.restore() // must be safe on nil
}

// TestReconcileRefusesTooFewQueues: asking for more sockets than the NIC has
// queues cannot be fixed by narrowing, so it is reported rather than attempted
// -- and the message has to name the way out.
func TestReconcileRefusesTooFewQueues(t *testing.T) {
	root := t.TempDir()
	q := filepath.Join(root, "class", "net", "small0", "queues")
	for i := 0; i < 2; i++ {
		if err := os.MkdirAll(filepath.Join(q, "rx-"+itoa(i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := sysfsRoot
	sysfsRoot = root
	t.Cleanup(func() { sysfsRoot = old })

	tune, err := reconcileQueues("small0", 4)
	if err == nil {
		t.Fatal("asking for 4 sockets on a 2-queue NIC was accepted")
	}
	if tune != nil {
		t.Error("a refused reconcile still recorded a change to restore")
	}
	for _, want := range []string{"2 rx queues", "4 were requested", "ethtool -L"} {
		if !contains(err.Error(), want) {
			t.Errorf("the refusal does not mention %q: %v", want, err)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
