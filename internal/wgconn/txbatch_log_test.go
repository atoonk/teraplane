package wgconn

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// The default batch is brought down to fit the worker ceiling on every process
// start; that is arithmetic, not news, and it used to be a log line on every
// start, `-h` and every test binary included. A value the operator set through
// the environment and that had to be reduced is still reported.
func TestTxBatchClampIsLoggedOnlyForAnOperatorValue(t *testing.T) {
	for _, f := range []struct {
		name string
		fn   func(int) (int, error)
	}{{"tailscale", txBatchMaxFor}, {"static", txBatchMaxForZX}} {
		run := func(t *testing.T, env string) (int, string) {
			t.Helper()
			var buf bytes.Buffer
			old := log.Writer()
			log.SetOutput(&buf)
			defer log.SetOutput(old)
			t.Setenv("TERAPLANE_WG_TXBATCH", env)
			bm, err := f.fn(MaxSupportedWorkers)
			if err != nil {
				t.Fatal(err)
			}
			return bm, buf.String()
		}
		t.Run(f.name+"/default", func(t *testing.T) {
			bm, out := run(t, "")
			if bm >= txBatchDefault {
				t.Fatalf("batch %d at %d workers was not reduced: the test no longer exercises the clamp", bm, MaxSupportedWorkers)
			}
			if out != "" {
				t.Errorf("the default clamp logged: %q", out)
			}
		})
		t.Run(f.name+"/env", func(t *testing.T) {
			_, out := run(t, "256")
			if !strings.Contains(out, "clamped to") {
				t.Errorf("an operator value that was reduced logged %q, want the clamp line", out)
			}
		})
	}
}
