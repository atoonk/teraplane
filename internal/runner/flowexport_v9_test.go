package runner

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/ipfix"
	"github.com/atoonk/teraplane/internal/netflow9"
)

// parseV9 splits a NetFlow v9 packet into (FlowSet ID -> payload) pairs,
// checking the header and the 32-bit padding a collector relies on.
func parseV9(t *testing.T, msg []byte) (count uint16, sets map[uint16][]byte) {
	t.Helper()
	if len(msg) < netflow9.HeaderLen {
		t.Fatalf("packet is %d octets", len(msg))
	}
	if v := binary.BigEndian.Uint16(msg); v != 9 {
		t.Fatalf("version %d, want 9", v)
	}
	if d := binary.BigEndian.Uint32(msg[16:]); d != 7 {
		t.Fatalf("source ID %d, want the observation domain 7", d)
	}
	count = binary.BigEndian.Uint16(msg[2:])
	sets = map[uint16][]byte{}
	for off := netflow9.HeaderLen; off+4 <= len(msg); {
		id := binary.BigEndian.Uint16(msg[off:])
		l := int(binary.BigEndian.Uint16(msg[off+2:]))
		if l < 4 || off+l > len(msg) || l%4 != 0 {
			t.Fatalf("FlowSet %d at %d claims %d octets", id, off, l)
		}
		sets[id] = append(sets[id], msg[off+4:off+l]...)
		off += l
	}
	return count, sets
}

// decodeV9Records splits a data FlowSet by the template's fixed lengths,
// leaving the padding.
func decodeV9Records(t *testing.T, tmpl netflow9.Template, payload []byte) []map[uint16][]byte {
	t.Helper()
	var out []map[uint16][]byte
	n := tmpl.RecordLen()
	for len(payload) >= n {
		rec := map[uint16][]byte{}
		off := 0
		for _, f := range tmpl.Fields {
			rec[f.ID] = payload[off : off+int(f.Length)]
			off += int(f.Length)
		}
		out = append(out, rec)
		payload = payload[n:]
	}
	return out
}

// The v9 collector receives the same record as the IPFIX one — every fixed
// field byte-for-byte — with the application name as a NUL-padded fixed
// string, the interface-name table as a v9 options template scoped on
// "interface", and every field type in the range collectors resolve through
// the IANA registry.
func TestFlowExportNetFlow9MatchesIPFIX(t *testing.T) {
	cIPFIX, ip := recvCollector(t)
	cV9, _ := recvCollector(t)
	reg := testRegistry()
	bt, _ := reg.Lookup("BitTorrent")
	e := newTestExporter(t, reg, ip, cIPFIX.LocalAddr().(*net.UDPAddr).Port)
	for _, s := range e.sinks {
		s.close()
	}
	e.configure(&config.FlowExportConfig{
		Collectors: []config.FlowCollector{
			{Address: ip, Port: cIPFIX.LocalAddr().(*net.UDPAddr).Port},
			{Address: ip, Port: cV9.LocalAddr().(*net.UDPAddr).Port, Format: config.FlowFormatNetFlow9},
		},
		ObservationDomain: 7,
	})
	if _, ok := e.sinks[1].enc.(*netflow9FlowEncoder); !ok {
		t.Fatalf("second sink encodes %T, want NetFlow v9", e.sinks[1].enc)
	}

	e.exp.EmitForTest(dataplane.FlowRecordEvent{
		Src: v4in16(10, 0, 0, 5), Dst: v4in16(10, 0, 1, 5),
		SrcPort: 40000, DstPort: 443, Proto: 6, InIf: 1,
		Packets: 10, Bytes: 5000, RevPackets: 8, RevBytes: 12000,
		TCPFlagsFwd: 0x1a, TCPFlagsRev: 0x12, ToS: 0xb8, App: bt,
		StartMilli: 1000, EndMilli: 61000, Reason: dataplane.FlowEndActive,
	})
	e.sendTemplates()
	e.drainOnce(nil)

	v4, _, _ := templatesOf(e)
	var ipfixRecs []map[uint16][]byte
	for _, m := range readMessages(t, cIPFIX, 2) {
		if d, ok := parseSets(t, m)[flowTemplateV4]; ok {
			ipfixRecs = append(ipfixRecs, decodeRecords(t, v4, d)...)
		}
	}
	v9 := e.sinks[1].enc.(*netflow9FlowEncoder)
	var v9Recs, v9Names []map[uint16][]byte
	var sawTemplates, sawOptions bool
	for _, m := range readMessages(t, cV9, 2) {
		count, sets := parseV9(t, m)
		if tmpl, ok := sets[netflow9.FlowSetTemplate]; ok {
			sawTemplates = true
			// Two templates: 324 and 325, each ID + count + 20 type/length pairs.
			if len(tmpl) < 2*(4+4*len(v4.Fields)) {
				t.Fatalf("template FlowSet is %d octets", len(tmpl))
			}
			if id := u16(tmpl); id != flowTemplateV4 {
				t.Fatalf("first template is %d", id)
			}
			for i := 0; i < len(v4.Fields); i++ {
				ft := u16(tmpl[4+4*i:])
				if ft != v4.Fields[i].ID || ft > 32767 {
					t.Fatalf("field %d has type %d, want %d", i, ft, v4.Fields[i].ID)
				}
			}
			// The application name is fixed-width in v9.
			if l := u16(tmpl[4+4*(len(v4.Fields)-1)+2:]); l != flowAppNameMax {
				t.Fatalf("applicationName length %d, want %d", l, flowAppNameMax)
			}
		}
		if opt, ok := sets[netflow9.FlowSetOptionsTemplate]; ok {
			sawOptions = true
			// ID, scope length 4, option length 4, scope (interface, 4), name (82, 32).
			want := []byte{1, 70, 0, 4, 0, 4, 0, netflow9.ScopeInterface, 0, 4, 0, ieInterfaceName, 0, flowIfNameLen}
			if !bytes.HasPrefix(opt, want) {
				t.Fatalf("options template %v, want prefix %v", opt, want)
			}
		}
		if d, ok := sets[flowTemplateV4]; ok {
			recs := decodeV9Records(t, v9.tpl[flowTplV4], d)
			if int(count) < len(recs) {
				t.Fatalf("header count %d for %d records", count, len(recs))
			}
			v9Recs = append(v9Recs, recs...)
		}
		if d, ok := sets[flowTemplateIfNames]; ok {
			v9Names = append(v9Names, decodeV9Records(t, v9.tpl[flowTplIfNames], d)...)
		}
	}
	if !sawTemplates || !sawOptions {
		t.Fatalf("templates=%v options=%v, want both", sawTemplates, sawOptions)
	}
	if len(ipfixRecs) != 2 || len(v9Recs) != 2 {
		t.Fatalf("%d IPFIX and %d v9 records, want two of each (both directions)", len(ipfixRecs), len(v9Recs))
	}
	for i := range ipfixRecs {
		for _, f := range v4.Fields {
			if f.Length == ipfix.VarLen {
				continue
			}
			if !bytes.Equal(ipfixRecs[i][f.ID], v9Recs[i][f.ID]) {
				t.Fatalf("record %d field %d: ipfix %x, v9 %x", i, f.ID, ipfixRecs[i][f.ID], v9Recs[i][f.ID])
			}
		}
		app := v9Recs[i][ieApplicationName]
		if len(app) != flowAppNameMax || string(bytes.TrimRight(app, "\x00")) != "BitTorrent" {
			t.Fatalf("record %d application %q", i, app)
		}
		if string(ipfixRecs[i][ieApplicationName]) != "BitTorrent" {
			t.Fatalf("ipfix record %d application %q", i, ipfixRecs[i][ieApplicationName])
		}
	}
	// The reply record carries the swapped ports in both formats.
	if u16(v9Recs[1][ieSourceTransportPort]) != 443 || u16(v9Recs[0][ieSourceTransportPort]) != 40000 {
		t.Fatalf("ports fwd %d rev %d", u16(v9Recs[0][ieSourceTransportPort]), u16(v9Recs[1][ieSourceTransportPort]))
	}
	if len(v9Names) != 3 || string(bytes.TrimRight(v9Names[2][ieInterfaceName], "\x00")) != "eth1.100" {
		t.Fatalf("interface names %v", v9Names)
	}
	st := e.sinks[1].stats()
	if st.Format != config.FlowFormatNetFlow9 || st.Sent < 2 || st.Templates != 1 {
		t.Fatalf("v9 stats %+v", st)
	}
}
