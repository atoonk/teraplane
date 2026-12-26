package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/client"
)

// What `clear bgp neighbor` asks the router for. A word it does not know is
// refused before the router is asked: taking "soft" for nothing would reset the
// session it was meant to keep.
func TestClearBGPNeighborArgs(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan string, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		asked <- string(b)
		io.WriteString(w, `{"result": {}}`)
	})}
	go srv.Serve(ln)
	defer srv.Close()

	const (
		hard  = `{"neighbor":"192.0.2.2","soft":false}`
		soft  = `{"neighbor":"192.0.2.2","soft":true}`
		hard6 = `{"neighbor":"2001:db8::2","soft":false}`
	)
	for _, tc := range []struct {
		args string
		want string // the request, or "" for none and an error
	}{
		{"192.0.2.2", hard},
		{"2001:db8::2", hard6},
		{"192.0.2.2 -soft", soft},
		{"192.0.2.2 --soft", soft},
		{"192.0.2.2 soft", soft},
		{"-soft 192.0.2.2", soft},
		{"soft 192.0.2.2", soft},
		{"", ""},
		{"soft", ""},
		{"192.0.2.2 sfot", ""},
		{"192.0.2.2 -hard", ""},
		{"192.0.2.2 soft in", ""},
		{"192.0.2.2 192.0.2.3", ""},
		{"all", ""},
	} {
		err := clear(context.Background(), client.New(sock), append([]string{"bgp", "neighbor"}, strings.Fields(tc.args)...))
		got := ""
		select {
		case got = <-asked:
		default:
		}
		if got != tc.want {
			t.Errorf("%q asked for %q, want %q", tc.args, got, tc.want)
		}
		if tc.want == "" && (err == nil || !strings.Contains(err.Error(), "clear bgp neighbor <ip> [-soft]")) {
			t.Errorf("%q: %v, want an error with the right form", tc.args, err)
		}
		if tc.want != "" && err != nil {
			t.Errorf("%q: %v", tc.args, err)
		}
	}
}
