package rib

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A delete the RIB makes because an interface address took the prefix says so
// (Op.Yield), and names the interface. Every other delete does not.

var (
	yEth0 = config.LogicalIf{Device: "eth0"}
	yVlan = config.LogicalIf{Device: "eth1", VLAN: 7}
	yLo   = config.LogicalIf{Device: "lo0"}
)

// yieldBase is the mirror set every case starts from; yieldMirrors adds the
// second interface's addresses, whose coming and going is what the cases test.
func yieldBase() []Entry {
	return []Entry{
		{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: yEth0},
		{Table: "main", Prefix: pfx("192.0.2.1/32"), Source: SourceLocal, If: yEth0},
		{Table: "main", Prefix: pfx("2001:db8::/64"), Source: SourceConnected, If: yEth0},
		{Table: "main", Prefix: pfx("2001:db8::1/128"), Source: SourceLocal, If: yEth0},
	}
}

func yieldMirrors() []Entry {
	return append(yieldBase(),
		Entry{Table: "main", Prefix: pfx("198.51.100.0/24"), Source: SourceConnected, If: yVlan},
		Entry{Table: "main", Prefix: pfx("198.51.100.1/32"), Source: SourceLocal, If: yVlan},
		Entry{Table: "main", Prefix: pfx("2001:db8:7::/64"), Source: SourceConnected, If: yVlan},
		Entry{Table: "main", Prefix: pfx("2001:db8:7::1/128"), Source: SourceLocal, If: yVlan},
		// a host address: its connected entry and its local entry are one prefix
		Entry{Table: "main", Prefix: pfx("10.9.9.9/32"), Source: SourceConnected, If: yLo},
		Entry{Table: "main", Prefix: pfx("10.9.9.9/32"), Source: SourceLocal, If: yLo},
	)
}

func oneOp(t *testing.T, what string, ops []Op, prefix string) Op {
	t.Helper()
	var found []Op
	for _, o := range ops {
		if o.Prefix == pfx(prefix) {
			found = append(found, o)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: want one op for %s, got %v (all ops %v)", what, prefix, found, ops)
	}
	return found[0]
}

func TestWithdrawYieldsToInterfaceAddress(t *testing.T) {
	cases := []struct {
		name   string
		prefix string
		set    func(t *testing.T, r *RIB)
		to     config.LogicalIf
		del    string
	}{
		{"discard on a connected prefix", "198.51.100.0/24",
			func(t *testing.T, r *RIB) { setDiscard(t, r, "main", "198.51.100.0/24", SourceStatic) },
			yVlan, "del main 198.51.100.0/24 (yields to eth1.7)"},
		{"next hop on a connected prefix", "198.51.100.0/24",
			func(t *testing.T, r *RIB) { setNH(t, r, "main", "198.51.100.0/24", SourceStatic, "192.0.2.9") },
			yVlan, "del main 198.51.100.0/24 (yields to eth1.7)"},
		{"discard on a local address", "198.51.100.1/32",
			func(t *testing.T, r *RIB) { setDiscard(t, r, "main", "198.51.100.1/32", SourceStatic) },
			yVlan, "del main 198.51.100.1/32 (yields to eth1.7)"},
		{"learned next hop on a local address", "198.51.100.1/32",
			func(t *testing.T, r *RIB) { setNH(t, r, "main", "198.51.100.1/32", "bgp", "192.0.2.9") },
			yVlan, "del main 198.51.100.1/32 (yields to eth1.7)"},
		{"host address", "10.9.9.9/32",
			func(t *testing.T, r *RIB) { setDiscard(t, r, "main", "10.9.9.9/32", SourceStatic) },
			yLo, "del main 10.9.9.9/32 (yields to lo0)"},
		{"ipv6 connected prefix", "2001:db8:7::/64",
			func(t *testing.T, r *RIB) { setDiscard(t, r, "main", "2001:db8:7::/64", SourceStatic) },
			yVlan, "del main 2001:db8:7::/64 (yields to eth1.7)"},
		{"ipv6 local address", "2001:db8:7::1/128",
			func(t *testing.T, r *RIB) { setNH(t, r, "main", "2001:db8:7::1/128", SourceStatic, "2001:db8::9") },
			yVlan, "del main 2001:db8:7::1/128 (yields to eth1.7)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eachMode(t, func(t *testing.T, r *RIB) {
				r.SyncConnected(yieldMirrors())
				c.set(t, r)
				if _, installed := r.ActiveSource("main", pfx(c.prefix)); installed {
					if src, _ := r.ActiveSource("main", pfx(c.prefix)); src != SourceConnected && src != SourceLocal {
						t.Fatalf("%s is held by %q while the address is configured", c.prefix, src)
					}
				}
				// The address goes: the route takes the prefix.
				add := oneOp(t, "address removed", r.SyncConnected(yieldBase()), c.prefix)
				if !add.Add || add.Yield {
					t.Fatalf("address removed: %+v", add)
				}
				// The address returns (a reverted commit): the RIB lets go, and
				// says who to.
				del := oneOp(t, "address back", r.SyncConnected(yieldMirrors()), c.prefix)
				if del.Add || !del.Yield || del.If != c.to {
					t.Fatalf("address back: %+v, want a delete yielding to %v", del, c.to)
				}
				if del.String() != c.del {
					t.Fatalf("address back: %q, want %q", del.String(), c.del)
				}
			})
		})
	}
}

// TestPlainWithdrawDoesNotYield: a delete with no interface address behind it
// leaves the slot empty, and must not ask anyone to fill it.
func TestPlainWithdrawDoesNotYield(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		r.SyncConnected(yieldMirrors())

		// the route itself is withdrawn
		setNH(t, r, "main", "203.0.113.0/24", SourceStatic, "192.0.2.9")
		del := oneOp(t, "static withdrawn", r.Delete("main", pfx("203.0.113.0/24"), SourceStatic), "203.0.113.0/24")
		if del.Add || del.Yield || del.If != (config.LogicalIf{}) {
			t.Fatalf("static withdrawn: %+v", del)
		}

		// the route loses its resolution when an address elsewhere goes
		setNH(t, r, "main", "203.0.114.0/24", "bgp", "198.51.100.9")
		del = oneOp(t, "resolution lost", r.SyncConnected(yieldBase()), "203.0.114.0/24")
		if del.Add || del.Yield || del.If != (config.LogicalIf{}) {
			t.Fatalf("resolution lost: %+v", del)
		}
		if del.String() != "del main 203.0.114.0/24" {
			t.Fatalf("resolution lost: %q", del.String())
		}

		// a better route replaces it: an add, never a yield
		setNH(t, r, "main", "203.0.115.0/24", "bgp", "192.0.2.9")
		for _, o := range setDiscard(t, r, "main", "203.0.115.0/24", SourceStatic) {
			if o.Yield {
				t.Fatalf("a replacement yielded: %+v", o)
			}
		}
	})
}

// TestDiffOpsSeesYield: the cross-check compares the yield, so a settle that
// forgot it would be reported.
func TestDiffOpsSeesYield(t *testing.T) {
	a := []Op{{Table: "main", Prefix: pfx("198.51.100.0/24"), Source: SourceStatic, Yield: true, If: yVlan}}
	b := []Op{{Table: "main", Prefix: pfx("198.51.100.0/24"), Source: SourceStatic, If: yVlan}}
	if diffOps(a, a) != "" {
		t.Fatalf("equal ops differ: %s", diffOps(a, a))
	}
	if diffOps(a, b) == "" {
		t.Fatal("diffOps does not compare Yield")
	}
	c := []Op{{Table: "main", Prefix: pfx("198.51.100.0/24"), Source: SourceStatic, Yield: true, If: yEth0}}
	if diffOps(a, c) == "" {
		t.Fatal("diffOps does not compare the interface a delete yields to")
	}
}
