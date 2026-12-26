package vhostuser

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestResetClosesDescriptorsOnce: a descriptor comes with the SET_FEATURES
// that resets the device, which carries none. It is closed once: the message
// is handled a second time, by the new device, and by then the number can
// belong to somebody else in this process.
func TestResetClosesDescriptorsOnce(t *testing.T) {
	published := make(chan request, 64)
	s := listenWith(t, Config{Name: "vm0", afterPublish: func(r request) { published <- r }})
	f := connect(t, s)
	waitGen(t, s, 1)
	for v := 0; v < f.nv(); v++ {
		if _, err := f.call(reqGetVringBase, vringState(v, 0)); err != nil {
			t.Fatal(err)
		}
	}
	for n := 0; n < f.nv(); { // the server is back in its receive after these
		if <-published == reqGetVringBase {
			n++
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// The lock stops the server between the two times it handles the message.
	s.mu.Lock()
	err = f.send(reqSetFeatures, u64le(f.features^1<<featVirtioNetCsum), []int{int(w.Fd())})
	w.Close()
	_ = r.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, eof := r.Read(make([]byte, 1)) // io.EOF: the server's was the last write end, and is closed
	var others []int                  // enough to have its number among them
	for range 64 {
		if fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC); err == nil {
			others = append(others, fd)
		}
	}
	s.mu.Unlock()
	if err != nil || eof == nil || os.IsTimeout(eof) {
		t.Fatalf("send: %v, read: %v; the server did not close the descriptor", err, eof)
	}
	if _, err := f.call(reqGetQueueNum, nil); err != nil { // it has handled the reset
		t.Fatal(err)
	}
	for _, fd := range others {
		if err := unix.Close(fd); err != nil {
			t.Errorf("descriptor %d, opened by somebody else meanwhile, was closed: %v", fd, err)
		}
	}
}
