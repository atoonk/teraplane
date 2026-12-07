package trafficgen

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestPcapWriteRead round-trips the writer against the reader: WritePcapHeader +
// WritePcapRecord must produce a file ReadPcap parses back byte-for-byte.
func TestPcapWriteRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cap.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := WritePcapHeader(f, 65535, 1); err != nil {
		t.Fatal(err)
	}
	p1 := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}
	p2 := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0, 1, 2, 3, 4, 5}
	if err := WritePcapRecord(f, 100, 200, p1); err != nil {
		t.Fatal(err)
	}
	if err := WritePcapRecord(f, 101, 0, p2); err != nil {
		t.Fatal(err)
	}
	f.Close()

	frames, err := ReadPcap(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want 2", len(frames))
	}
	if !bytes.Equal(frames[0], p1) || !bytes.Equal(frames[1], p2) {
		t.Errorf("round-trip mismatch:\n got %x, %x\nwant %x, %x", frames[0], frames[1], p1, p2)
	}
}
