//go:build linux && cgo && dpdk && amd64

package runner

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	pktdpdk "github.com/atoonk/packetio/dpdk"

	"github.com/atoonk/teraplane/internal/pktio"
)

const memoryAdvice = "reserve more hugepages and restart Teraplane"

// openNull opens a virtual device with one queue each way in a process with
// 256 MB for DPDK.
func openNull(n, frames int, opts ...pktdpdk.Option) (*pktdpdk.Device, error) {
	return pktdpdk.Open(fmt.Sprintf("net_null%d", n), append(opts, pktdpdk.WithRxQueues(1), pktdpdk.WithTxQueues(1),
		pktdpdk.WithFrames(frames), pktdpdk.WithFrameSize(4096), pktdpdk.WithoutHugePages(256), pktdpdk.WithoutAffinity())...)
}

// The advice hangs on packetio's words, so it is checked against the errors that
// packetio really gives, with another port open and without.
func TestDpdkOpenErrorOnMemory(t *testing.T) {
	check := func(when string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: 8 GB of frames opened in 256 MB", when)
		}
		s := dpdkOpenError{err}.Error()
		if strings.Count(s, "reserve more") != 1 || !strings.Contains(s, memoryAdvice) || strings.Contains(s, "WithPowerOfTwoFrames") {
			t.Errorf("%s: want the advice once, and no option of packetio:\n%s", when, s)
		}
	}
	_, err := openNull(90, 1<<21)
	check("alone", err)
	dev, err := openNull(91, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	_, err = openNull(92, 1<<21)
	if err != nil && !strings.Contains(err.Error(), "WithPowerOfTwoFrames") {
		t.Errorf("packetio no longer names its option, so dpdkOpenError need not cut it out: %v", err)
	}
	check("beside another port", err)

	// The same device twice is not a lack of memory.
	_, err = openNull(91, 4096)
	if err == nil {
		t.Fatal("one device opened twice")
	}
	if s := (dpdkOpenError{err}).Error(); strings.Contains(s, "reserve more") || strings.Contains(s, "WithPowerOfTwoFrames") {
		t.Errorf("advice about memory for a device that is open already:\n%s", s)
	}
}

func TestDpdkMemoryHint(t *testing.T) {
	for said, want := range map[string]bool{
		"dpdk: receive queue 3 of 1024 descriptors: -12 (Cannot allocate memory)":  true,
		"dpdk: transmit queue 3 of 1024 descriptors: -12 (Cannot allocate memory)": true,
		"dpdk: receive queue 3 of 1024 descriptors: -22 (Invalid argument)":        false,
		"dpdk: probing 0000:00:06.0: -12 (Cannot allocate memory)":                 false, // ENA, opened again
		"dpdk: configuring port 1: -22 (Invalid argument)":                         false,
		"the device addresses memory physically":                                   false,
		"":                                                                         false,
	} {
		if got := strings.Contains(dpdkMemoryHint(said), memoryAdvice); got != want {
			t.Errorf("advice %v, want %v, for %q", got, want, said)
		}
	}
	if err := errors.New("x"); !errors.Is(dpdkOpenError{err}, err) {
		t.Error("dpdkOpenError hides the error it stands for")
	}
}

// A port that has memory for the plain layout only opens with that, and the log
// says so and what to do.
func TestDpdkLogsAPlainLayoutForLackOfMemory(t *testing.T) {
	// The most frames that fit at the plain distance, to 256 frames.
	fits, not := 4096, 1<<17
	for not-fits > 256 {
		n := (fits + not) / 2
		if dev, err := openNull(93, n, pktdpdk.WithPowerOfTwoFrames()); err == nil {
			dev.Close()
			fits = n
		} else {
			not = n
		}
	}
	dev, err := openNull(93, fits)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	(&Runner{}).logDpdkOpen("dv0", dev, pktio.NewPortOnQueue("dv0", dev, 0), 1, 1)
	s := log.String()
	if !strings.Contains(s, "frame_distance=4096") || !strings.Contains(s, "does not use the faster frame layout") || strings.Count(s, memoryAdvice) != 1 {
		t.Errorf("%d frames in 256 MB: want the plain distance, that it is not the faster layout, and the advice once:\n%s", fits, s)
	}
}
