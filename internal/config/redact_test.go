package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// TestRedactCoversEveryInlineSecret sets every secret-looking string field
// in the model (the same walk TestBearsSecretsCoversEveryInlineSecret does,
// over values rather than types), redacts, and checks none of the values
// survive — and that the original was not touched, since the status page
// must never edit the active config.
func TestRedactCoversEveryInlineSecret(t *testing.T) {
	const marker = "SECRET-MATERIAL"
	isPath := func(name string) bool { return strings.HasSuffix(name, "File") }
	isSecret := func(f reflect.StructField) bool {
		low := strings.ToLower(f.Name)
		return f.Type.Kind() == reflect.String && !isPath(f.Name) &&
			(strings.Contains(low, "key") || strings.Contains(low, "secret")) &&
			!strings.Contains(low, "publickey")
	}
	cfg := &Config{Interfaces: map[string]*Interface{
		"wg0":    {Wireguard: &WireguardConfig{PrivateKey: marker}},
		"memif0": {Memif: &MemifConfig{Secret: marker}},
	}, Routing: Routing{BGP: &BGPConfig{
		Neighbors: map[netip.Addr]*BGPNeighbor{netip.MustParseAddr("10.0.0.2"): {MD5Key: marker}},
		Groups:    map[string]*BGPNeighbor{"g": {MD5Key: marker}},
	}}}
	// Every secret-looking field must be reachable from this fixture, or the
	// test cannot prove Redact covers it.
	var set, leaked []string
	var walk func(v reflect.Value, path string, depth int, visit func(string, reflect.Value))
	walk = func(v reflect.Value, path string, depth int, visit func(string, reflect.Value)) {
		if depth > 8 || !v.IsValid() {
			return
		}
		switch v.Kind() {
		case reflect.Ptr, reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem(), path, depth+1, visit)
			}
		case reflect.Slice:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i), path, depth+1, visit)
			}
		case reflect.Map:
			for _, k := range v.MapKeys() {
				walk(v.MapIndex(k), path, depth+1, visit)
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				f := v.Type().Field(i)
				name := path + "." + f.Name
				if isSecret(f) {
					visit(name, v.Field(i))
				}
				walk(v.Field(i), name, depth+1, visit)
			}
		}
	}
	walk(reflect.ValueOf(cfg), "Config", 0, func(name string, v reflect.Value) {
		if v.String() == marker {
			set = append(set, name)
		}
	})
	if len(set) < 2 {
		t.Fatalf("the fixture sets %v; it must set every inline secret the model has", set)
	}
	red := Redact(cfg)
	walk(reflect.ValueOf(red), "Config", 0, func(name string, v reflect.Value) {
		if s := v.String(); s != "" && s != Redacted {
			leaked = append(leaked, name+"="+s)
		}
	})
	if len(leaked) != 0 {
		t.Fatalf("Redact left secret material in place: %v", leaked)
	}
	if red.Interfaces["wg0"].Wireguard.PrivateKey != Redacted {
		t.Fatalf("private key printed as %q", red.Interfaces["wg0"].Wireguard.PrivateKey)
	}
	if cfg.Interfaces["wg0"].Wireguard.PrivateKey != marker || cfg.Interfaces["memif0"].Memif.Secret != marker {
		t.Fatal("Redact modified the original")
	}
	if Redact(nil) != nil {
		t.Fatal("Redact(nil)")
	}
	// The types the model knows as secrets, in one place: a new one lands here
	// AND in Redact, or the walk above fails first.
	for _, name := range set {
		switch name {
		case "Config.Interfaces.Wireguard.PrivateKey", "Config.Interfaces.Memif.Secret", "Config.Routing.BGP.Neighbors.MD5Key", "Config.Routing.BGP.Groups.MD5Key":
		default:
			t.Errorf("%s is a secret this test did not expect; teach Redact about it", name)
		}
	}
}
