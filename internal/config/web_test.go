package config

import (
	"reflect"
	"strings"
	"testing"
)

const webTestTail = "\ninterfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n"

// `system web` binds, validates, survives the printer, and setpath builds
// the same block.
func TestWebConfigRoundTrip(t *testing.T) {
	src := `system {
    web {
        listen 10.0.0.1;
        port 8443;
        allow 10.0.0.0/8;
        allow [ 192.0.2.7 2001:db8::/32 ];
    }
}` + webTestTail
	c, err := Parse("test.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	want := &WebConfig{Listen: "10.0.0.1", Port: 8443, Allow: []string{"10.0.0.0/8", "192.0.2.7", "2001:db8::/32"}}
	if !reflect.DeepEqual(c.System.Web, want) {
		t.Fatalf("bound %+v", c.System.Web)
	}
	if got := c.System.Web.AllowPrefixes(); len(got) != 3 || got[1].String() != "192.0.2.7/32" {
		t.Fatalf("AllowPrefixes: %v", got)
	}
	out := Print(c)
	c2, err := Parse("reprint.conf", out)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(c2.System.Web, want) {
		t.Fatalf("round trip changed the block:\n%+v\n%s", c2.System.Web, out)
	}

	c3 := New()
	for _, path := range [][]string{
		{"system", "web", "listen", "10.0.0.1"},
		{"system", "web", "port", "8443"},
		{"system", "web", "allow", "10.0.0.0/8"},
		{"system", "web", "allow", "192.0.2.7"},
		{"system", "web", "allow", "2001:db8::/32"},
		{"system", "web", "allow", "10.0.0.0/8"}, // twice is not an error
	} {
		if err := applyPath(c3, path, opSet); err != nil {
			t.Fatalf("set %v: %v", path, err)
		}
	}
	// Setpath normalises prefixes (192.0.2.7 -> 192.0.2.7/32), as bmp does.
	if w := c3.System.Web; w.Listen != "10.0.0.1" || w.Port != 8443 ||
		!reflect.DeepEqual(w.Allow, []string{"10.0.0.0/8", "192.0.2.7/32", "2001:db8::/32"}) {
		t.Fatalf("setpath built %+v", w)
	}
	if err := applyPath(c3, []string{"system", "web", "allow", "192.0.2.7"}, opDelete); err != nil {
		t.Fatal(err)
	}
	if len(c3.System.Web.Allow) != 2 {
		t.Fatalf("delete allow left %v", c3.System.Web.Allow)
	}
	if err := applyPath(c3, []string{"system", "web"}, opDelete); err != nil || c3.System.Web != nil {
		t.Fatalf("delete system web: %v %+v", err, c3.System.Web)
	}
}

// The page shows the running configuration, so an open listener off loopback
// is refused the way BMP's is; loopback with no allow-list is fine.
func TestWebConfigRejectsBadValues(t *testing.T) {
	ok := map[string]string{
		"loopback, no allow":  `system { web { listen 127.0.0.1; } }`,
		"v6 loopback":         `system { web { listen ::1; port 8080; } }`,
		"any address + allow": `system { web { allow 10.0.0.0/8; } }`,
	}
	for name, body := range ok {
		t.Run("ok/"+name, func(t *testing.T) {
			c, err := Parse("t.conf", body+webTestTail)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := Validate(c); err != nil {
				t.Fatalf("refused %s: %v", body, err)
			}
		})
	}
	bad := map[string]string{
		"off-loopback, no allow": `system { web { listen 10.0.0.1; } }`,
		"any address, no allow":  `system { web { port 8080; } }`,
		"listen is a name":       `system { web { listen router.example.com; allow 10.0.0.0/8; } }`,
		"bad allow":              `system { web { listen 127.0.0.1; allow nope; } }`,
		"port out of range":      `system { web { listen 127.0.0.1; port 70000; } }`,
		"unknown statement":      `system { web { listen 127.0.0.1; tls on; } }`,
		"same port as metrics":   `system { metrics { port 8080; } web { listen 127.0.0.1; port 8080; } }`,
	}
	for name, body := range bad {
		t.Run("bad/"+name, func(t *testing.T) {
			c, err := Parse("t.conf", body+webTestTail)
			if err != nil {
				return // rejected at parse: also fine
			}
			if err := Validate(c); err == nil {
				t.Fatalf("accepted %s", body)
			}
		})
	}
	// The refusal says what to do.
	c, err := Parse("t.conf", `system { web { listen 10.0.0.1; } }`+webTestTail)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "allow <prefix>") {
		t.Fatalf("refusal should name the fix: %v", err)
	}
}

// A change to either listener is a change the plan shows and no port
// restarts for. `system metrics` used to be undiffed: an edit committed and
// silently did nothing.
func TestDiffWebAndMetricsAreLive(t *testing.T) {
	base := New()
	base.Interfaces["eth0"] = &Interface{Driver: "afpacket"}
	withWeb := base.Clone()
	withWeb.System.Web = &WebConfig{Listen: "127.0.0.1"}
	withWeb.System.Metrics = &MetricsConfig{Port: 9100}
	changes := Diff(base, withWeb)
	kinds := map[Kind]Change{}
	for _, c := range changes {
		kinds[c.Kind] = c
	}
	for _, k := range []Kind{KindWeb, KindMetrics} {
		c, ok := kinds[k]
		if !ok {
			t.Fatalf("no %s change in %+v", k, changes)
		}
		if c.PortRestart || c.Verb != Add {
			t.Fatalf("%s: %+v", k, c)
		}
	}
	moved := withWeb.Clone()
	moved.System.Web.Port = 8081
	moved.System.Metrics.Port = 9101
	changes = Diff(withWeb, moved)
	if len(changes) != 2 {
		t.Fatalf("port changes: %+v", changes)
	}
	for _, c := range changes {
		if c.Verb != Modify || c.PortRestart {
			t.Fatalf("%+v", c)
		}
	}
	if len(Diff(moved, moved.Clone())) != 0 {
		t.Fatal("clone diffs against itself")
	}
}

// The `system {` guard used to list the blocks it knew about by hand, and a
// geoip- or dpdk-only system block printed as nothing at all.
func TestPrintSystemBlockForEveryMember(t *testing.T) {
	for name, body := range map[string]string{
		"geoip": `system { geoip { asn-database /var/lib/asn.mmdb; } }`,
		"dpdk":  `system { dpdk { hugepages off; } }`,
		"web":   `system { web { listen 127.0.0.1; } }`,
	} {
		c, err := Parse("t.conf", body+webTestTail)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := Print(c)
		if !strings.Contains(out, "system {") || !strings.Contains(out, name+" {") {
			t.Fatalf("%s-only system block vanished from Print:\n%s", name, out)
		}
	}
}

// TestWebAllowSetDeleteMatchesFileForm: the file keeps an allow entry as
// written (192.0.2.7, 10.0.0.1/24), so set and delete must match by the
// prefix it denotes, not by the string. A delete that silently keeps the
// entry is an operator believing an address is off the list when it is not.
func TestWebAllowSetDeleteMatchesFileForm(t *testing.T) {
	c, err := Parse("test.conf", `system {
    web {
        listen 10.0.0.1;
        allow [ 192.0.2.7 10.0.0.1/24 ];
    }
}`+webTestTail)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := ApplySet(c, "set system web allow 192.0.2.7/32"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if got := c.System.Web.Allow; len(got) != 2 {
		t.Fatalf("set of an entry already on the list added a twin: %v", got)
	}
	if err := ApplySet(c, "delete system web allow 192.0.2.7"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := ApplySet(c, "delete system web allow 10.0.0.0/24"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got := c.System.Web.Allow; len(got) != 0 {
		t.Fatalf("delete left %v on the list", got)
	}
}
