package config

import (
	"reflect"
	"testing"
)

// TestCloneIsolatesEverySystemPointer walks System with reflection and fails
// when a pointer field is shared between a config and its clone.
//
// Clone copies System by VALUE, which duplicates its pointers AS pointers, so
// every one needs an explicit deep copy. Three were missed (Flows, DPI, GeoIP)
// and the result was that Engine.CommitIsolated and Engine.EditCandidate --
// both of which promise the caller a private copy -- handed out a config whose
// System substructs still pointed at the ACTIVE one. Editing them mutated live
// configuration with no commit involved.
//
// Written with reflection rather than a fixed list precisely because the fixed
// list is what rotted: a pointer added to System later gets caught here.
func TestCloneIsolatesEverySystemPointer(t *testing.T) {
	src := New()
	src.System.Metrics = &MetricsConfig{Listen: "127.0.0.1", Port: 9100}
	src.System.Flows = &FlowsConfig{Enable: true, MaxFlows: 4096,
		Export: &FlowExportConfig{Collectors: []FlowCollector{{Address: "192.0.2.9", Port: 2055}},
			Interfaces: []string{"eth0"}}}
	src.System.DPI = &DPIConfig{Enable: true, MaxClassifying: 100}
	src.System.GeoIP = &GeoIPConfig{CountryDatabase: "/var/lib/x.mmdb"}
	src.System.DPDK = &DPDKSystemConfig{Hugepages: "off", MemoryMB: 256, EALArgs: []string{"--socket-mem", "1024"}}
	src.System.Web = &WebConfig{Listen: "127.0.0.1", Port: 8080, Allow: []string{"10.0.0.0/8"}}

	clone := src.Clone()

	sv := reflect.ValueOf(src.System)
	cv := reflect.ValueOf(clone.System)
	typ := sv.Type()
	checked := 0
	for i := 0; i < sv.NumField(); i++ {
		if sv.Field(i).Kind() != reflect.Ptr {
			continue
		}
		checked++
		name := typ.Field(i).Name
		sp, cp := sv.Field(i), cv.Field(i)
		if sp.IsNil() {
			t.Fatalf("System.%s was not populated by this test, so it proves nothing; "+
				"add a value for it above", name)
		}
		if cp.IsNil() {
			t.Errorf("System.%s is nil in the clone but set in the source", name)
			continue
		}
		if sp.Pointer() == cp.Pointer() {
			t.Errorf("System.%s is SHARED with the clone: editing a \"private copy\" "+
				"would mutate the original", name)
		}
	}
	if checked == 0 {
		t.Fatal("no pointer fields found in System: this test is no longer looking at anything")
	}

	// And prove it behaviourally, not only by address.
	clone.System.GeoIP.CountryDatabase = "/tmp/other.mmdb"
	clone.System.DPI.Enable = false
	clone.System.Flows.MaxFlows = 1
	clone.System.Flows.Export.Collectors[0].Address = "198.51.100.1"
	clone.System.Flows.Export.Interfaces[0] = "eth9"
	clone.System.Web.Allow[0] = "0.0.0.0/0"
	if src.System.GeoIP.CountryDatabase != "/var/lib/x.mmdb" {
		t.Error("editing the clone's GeoIP changed the source")
	}
	if !src.System.DPI.Enable {
		t.Error("editing the clone's DPI changed the source")
	}
	if src.System.Flows.MaxFlows != 4096 {
		t.Error("editing the clone's Flows changed the source")
	}
	if src.System.Flows.Export.Collectors[0].Address != "192.0.2.9" || src.System.Flows.Export.Interfaces[0] != "eth0" {
		t.Error("editing the clone's nested Flows.Export changed the source (slice shared)")
	}
	if src.System.Web.Allow[0] != "10.0.0.0/8" {
		t.Error("editing the clone's Web.Allow changed the source (slice shared)")
	}
	clone.System.DPDK.EALArgs[0] = "--no-pci"
	if src.System.DPDK.EALArgs[0] != "--socket-mem" {
		t.Error("editing the clone's DPDK.EALArgs changed the source (slice shared)")
	}
}
