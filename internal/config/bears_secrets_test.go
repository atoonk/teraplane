package config

import (
	"reflect"
	"strings"
	"testing"
)

// TestBearsSecretsCoversEveryInlineSecret walks the typed model for fields that
// look like inline key material and fails when one is not accounted for.
//
// The first version of this check searched the PRINTED config for "private-key "
// and "preshared-key " and missed `memif { secret ... }` entirely -- so a config
// carrying a memif secret kept whatever mode it already had, including 0644.
// Asking a printer what a config contains is the wrong question; a keyword
// added later is silently not a secret. This asks the model instead.
func TestBearsSecretsCoversEveryInlineSecret(t *testing.T) {
	// Fields whose NAME says secret but which name a path, not the material.
	isPath := func(name string) bool { return strings.HasSuffix(name, "File") }

	var found []string
	var walk func(t reflect.Type, path string, depth int)
	seen := map[reflect.Type]bool{}
	walk = func(rt reflect.Type, path string, depth int) {
		if depth > 6 || seen[rt] {
			return
		}
		switch rt.Kind() {
		case reflect.Ptr, reflect.Slice, reflect.Map:
			walk(rt.Elem(), path, depth+1)
			return
		case reflect.Struct:
			seen[rt] = true
			for i := 0; i < rt.NumField(); i++ {
				f := rt.Field(i)
				name := path + "." + f.Name
				low := strings.ToLower(f.Name)
				if f.Type.Kind() == reflect.String && !isPath(f.Name) &&
					(strings.Contains(low, "key") || strings.Contains(low, "secret")) &&
					!strings.Contains(low, "publickey") {
					found = append(found, name)
				}
				walk(f.Type, name, depth+1)
			}
		}
	}
	walk(reflect.TypeOf(Config{}), "Config", 0)

	// The two that exist today. If this list needs updating, BearsSecrets
	// almost certainly needs updating with it.
	known := map[string]bool{
		"Config.Interfaces.Wireguard.PrivateKey": true,
		"Config.Interfaces.Memif.Secret":         true,
		"Config.Routing.BGP.Neighbors.MD5Key":    true, // and the groups', of the same type
	}
	for _, f := range found {
		if !known[f] {
			t.Errorf("%s looks like inline key material and is not accounted for in "+
				"BearsSecrets; a config carrying it would be written with whatever "+
				"mode the file already had", f)
		}
	}
	if len(found) == 0 {
		t.Fatal("the walk found no secret-looking fields at all; it is no longer looking")
	}
}

// TestBearsSecretsDetectsBothInlineForms, behaviourally.
func TestBearsSecretsDetectsBothInlineForms(t *testing.T) {
	plain := New()
	plain.Interfaces["eth0"] = &Interface{Driver: "afpacket"}
	if plain.BearsSecrets() {
		t.Error("a config with no key material was called secret-bearing")
	}

	wg := New()
	wg.Interfaces["wg0"] = &Interface{Driver: "wireguard",
		Wireguard: &WireguardConfig{PrivateKey: "EDLiTPLAdXVHn2y01TEf5St3xN4JNgwq4maR9owJZG8="}}
	if !wg.BearsSecrets() {
		t.Error("an inline WireGuard private-key was not detected")
	}

	// The one the string match missed.
	mem := New()
	mem.Interfaces["memif0"] = &Interface{Driver: "memif",
		Memif: &MemifConfig{Socket: "/run/x.sock", Secret: "hunter2"}}
	if !mem.BearsSecrets() {
		t.Error("an inline memif secret was not detected: this is the case the " +
			"printed-text search missed, and it left the config world-readable")
	}

	// A *-file setting names a path, not the material: not a secret in THIS file.
	f := New()
	f.Interfaces["wg0"] = &Interface{Driver: "wireguard",
		Wireguard: &WireguardConfig{PrivateKeyFile: "/etc/teraplane/wg0.key"}}
	if f.BearsSecrets() {
		t.Error("a key FILE path was treated as inline key material")
	}
}
