package dataplane

import (
	"os"
	"testing"
)

// Most tests here build a frame with whatever destination MAC their helper
// was written with: they are about what happens after the frame is taken.
// So the package runs with the destination check off, and the tests that are
// about it, or about an interface whose MAC is part of the story (a virtual
// router, a bond, a bridge gateway), call strictMAC.
// TERAPLANE_TEST_STRICT_MAC=1 runs everything with the check on, to list what
// would have to change to drop this.
func TestMain(m *testing.M) {
	AcceptAnyMAC = os.Getenv("TERAPLANE_TEST_STRICT_MAC") != "1"
	os.Exit(m.Run())
}

// strictMAC turns the destination check on for one test.
func strictMAC(t testing.TB) {
	t.Helper()
	was := AcceptAnyMAC
	AcceptAnyMAC = false
	t.Cleanup(func() { AcceptAnyMAC = was })
}
