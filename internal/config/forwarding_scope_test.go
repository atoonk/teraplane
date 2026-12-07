package config

import (
	"reflect"
	"testing"
)

// TestForwardingMatchFieldsAreClassified is the guard behind the allow-list in
// UnsupportedFields. Every field of ACLMatch must be deliberately classified as
// either legal in a forwarding policy or refused with a keyword to name it in
// the error.
//
// The point is the failure mode it prevents. A forwarding decision is taken on
// a flow's first packet and then held for the flow's life, so a term may only
// match on what is knowable then and constant afterwards. Adding a per-packet
// match field to ACLMatch — another length, another flag — and forgetting this
// file would make it silently legal in a forwarding policy, where it would
// decide a whole conversation's path from whichever packet happened to open it.
// This test turns that omission into a build failure with instructions.
func TestForwardingMatchFieldsAreClassified(t *testing.T) {
	tp := reflect.TypeOf(ACLMatch{})
	for i := 0; i < tp.NumField(); i++ {
		name := tp.Field(i).Name
		allowed := fwdAllowedMatchFields[name]
		_, refused := fwdMatchFieldKeyword[name]
		switch {
		case allowed && refused:
			t.Errorf("ACLMatch.%s is in BOTH fwdAllowedMatchFields and fwdMatchFieldKeyword; "+
				"it must be one or the other", name)
		case !allowed && !refused:
			t.Errorf("ACLMatch.%s is not classified for forwarding policies.\n"+
				"Decide whether a forwarding term may match on it:\n"+
				"  - it is known on a flow's FIRST packet and constant for the flow's life\n"+
				"    -> add %q to fwdAllowedMatchFields (internal/config/model.go)\n"+
				"  - it describes one packet, or is not known when the decision is taken\n"+
				"    -> add %q to fwdMatchFieldKeyword with the grammar keyword operators type\n"+
				"See docs/DESIGN-IBF.md and internal/config/forwarding.go.", name, name, name)
		}
	}
}

// TestUnsupportedFieldsNamesTheKeyword pins the message an operator sees: the
// keyword from the grammar, not the Go field name.
func TestUnsupportedFieldsNamesTheKeyword(t *testing.T) {
	n := 4
	m := ACLMatch{
		Protocol: "tcp", // legal, must not be reported
		TCPFlags: "syn",
		ICMPType: &n,
		State:    []string{"established"},
	}
	got := m.UnsupportedFields(MatchScopeForwarding)
	want := []string{"tcp-flags", "icmp-type", "state"}
	if len(got) != len(want) {
		t.Fatalf("UnsupportedFields = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("UnsupportedFields = %v, want %v (grammar order)", got, want)
		}
	}
	// An ACL accepts every one of them: the restriction is the forwarding
	// scope's, not the matcher's.
	if bad := m.UnsupportedFields(MatchScopeACL); len(bad) != 0 {
		t.Fatalf("MatchScopeACL rejected %v; an ACL may match on all of these", bad)
	}
}
