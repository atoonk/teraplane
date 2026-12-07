package trafficgen

import (
	"encoding/binary"
	"testing"
)

// A stateful device keys on the whole tuple, so the generator's session count
// is flows x source-port scatter. This pins that the two axes multiply rather
// than moving in lockstep (which would give max(flows, scatter) sessions).
func TestSrcPortScatterMultipliesSessions(t *testing.T) {
	const flows, scatter = 8, 16
	cfg := GenConfig{
		PacketSize: 64, Flows: flows, SrcPortScatter: scatter,
		DstIP: 0x0a000002, SrcIP: 0x0a000001, SrcPort: 10000, DstPort: 53,
		Family: 4, TTL: 64, Batch: 256,
	}
	tmpl := buildTemplate(cfg.PacketSize, cfg.DstMAC, cfg.SrcMAC, cfg.DstIP,
		cfg.TTL, cfg.SrcPort, cfg.DstPort, cfg.VLAN)
	buf := make([]byte, len(tmpl))

	seen := map[[2]uint32]bool{}
	for idx := uint64(0); idx < flows*scatter*4; idx++ {
		gf := uint16(idx % flows)
		stampPacket(buf, tmpl, gf, 0, cfg.SrcIP+uint32(gf), cfg.DstIP, 0)
		if scatter > 1 {
			setSrcPort(buf, cfg.SrcPort+uint16((idx/flows)%uint64(scatter)))
		}
		l2 := l2len(buf)
		src := binary.BigEndian.Uint32(buf[l2+12 : l2+16])
		sp := uint32(binary.BigEndian.Uint16(buf[l2+ipLen : l2+ipLen+2]))
		seen[[2]uint32{src, sp}] = true
	}
	if len(seen) != flows*scatter {
		t.Fatalf("generator produced %d distinct (src,sport) tuples, want %d (%d flows x %d ports)",
			len(seen), flows*scatter, flows, scatter)
	}
}
