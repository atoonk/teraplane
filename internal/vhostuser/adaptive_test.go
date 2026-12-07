package vhostuser

// Proofs for the vhost-user side of adaptive polling: armGuestKick's arm ->
// fence -> recheck discipline, and that a guest inject after arming delivers a
// kick on the eventfd a sleeper would poll. The runner-side sleep/wake state
// machine is tested in internal/runner; here we validate the primitive.

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestArmGuestKickReCheck: armGuestKick returns true (safe to sleep) only when no
// avail entry is pending; if the guest published first, the re-check catches it.
func TestArmGuestKickReCheck(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{KeepCallFDs: true})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	d := waitReady(t, s)
	tx := txVring(0) // guest transmit ring == our receive
	v := d.vrings[tx]

	// nothing pending: arming says safe to sleep.
	if !v.armGuestKick() {
		t.Fatal("armGuestKick=false with an empty ring")
	}
	// guest injects (publishes an avail entry): the NEXT arm must see it and
	// refuse to sleep (the pre-sleep recheck).
	if err := f.InjectQ(0, ethFrame(1, 100)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if v.armGuestKick() {
		t.Fatal("armGuestKick=true while an avail entry is pending — would lose the frame")
	}
	// after we consume it, arming is safe again.
	d.receiveQueue(0, 8, nil, func([]byte, gsoMeta) bool { return true }, nil)
	if !v.armGuestKick() {
		t.Fatal("armGuestKick=false after draining")
	}
}

// TestArmThenInjectKicks: after arming (safe to sleep), a guest inject must make
// the kick eventfd readable — the signal that wakes a sleeping worker. This is
// the no-lost-wakeup guarantee for the post-arm publish case.
func TestArmThenInjectKicks(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{KeepCallFDs: true})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	d := waitReady(t, s)
	tx := txVring(0)
	v := d.vrings[tx]

	if !v.armGuestKick() { // arm: drains stale kicks, sets avail_event, rechecks
		t.Fatal("arm not safe on empty ring")
	}
	kickfd := int(v.kickfd.Load())
	if kickfd < 0 {
		t.Fatal("no kickfd")
	}
	if err := f.InjectQ(0, ethFrame(2, 100)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	// the kick must be observable via poll within a short window.
	pfd := []unix.PollFd{{Fd: int32(kickfd), Events: unix.POLLIN}}
	n, err := unix.Poll(pfd, 1000)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if n == 0 || pfd[0].Revents&unix.POLLIN == 0 {
		t.Fatal("guest inject after arming did not kick the eventfd — LOST WAKEUP")
	}
}

// TestArmGuestKickDisconnected: an unready ring is always safe to sleep (no
// producer). The runner's safety timeout bounds any reconnect latency.
func TestArmGuestKickDisconnected(t *testing.T) {
	v := newVring() // never resolved/enabled
	if !v.armGuestKick() {
		t.Fatal("armGuestKick=false on an unready ring")
	}
}

// TestPortArmWaitSurface exercises the Port/MultiPort adaptive surface end to
// end: arm both directions, inject, confirm the WaitFDs set becomes readable.
func TestPortArmWaitSurface(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{KeepCallFDs: true})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	waitReady(t, s)
	p := s.QueuePort(0)

	if !p.ArmWait() {
		t.Fatal("ArmWait=false on idle port")
	}
	fds := p.WaitFDs(nil)
	if len(fds) == 0 {
		t.Fatal("WaitFDs returned nothing to poll")
	}
	_ = f.InjectQ(0, ethFrame(3, 100))
	pfds := make([]unix.PollFd, len(fds))
	for i, fd := range fds {
		pfds[i] = unix.PollFd{Fd: fd, Events: unix.POLLIN}
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		n, _ := unix.Poll(pfds, 100)
		if n > 0 {
			return // woke
		}
	}
	t.Fatal("port WaitFDs never became readable after inject")
}
