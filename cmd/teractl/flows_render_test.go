package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/client"
)

// `show flows` has two columns that are easy to take for one another: how far
// the transport has come, and what the filters make of the connection. A daemon
// that does not send the second is shown as such, not as one that said no.
func TestShowFlowsAdmission(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		res, _ := json.Marshal(api.FlowState{Enabled: true, Active: 4, Flows: []api.Flow{
			{Proto: "tcp", Source: "192.0.2.1:1", Dest: "198.51.100.1:1", State: "syn-sent", Admission: "observed"},
			{Proto: "tcp", Source: "192.0.2.1:2", Dest: "198.51.100.1:2", State: "established", Admission: "pickup"},
			{Proto: "tcp", Source: "192.0.2.1:3", Dest: "198.51.100.1:3", State: "established", Admission: "admitted"},
			{Proto: "tcp", Source: "192.0.2.1:4", Dest: "198.51.100.1:4", State: "established"},
		}})
		json.NewEncoder(w).Encode(map[string]json.RawMessage{"result": res})
	})}
	go srv.Serve(ln)
	defer srv.Close()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	err = showFlows(context.Background(), client.New(sock), nil, false)
	os.Stdout = stdout
	w.Close()
	out, _ := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) > 4 && (f[0] == "PROTO" || f[0] == "tcp") {
			got[f[1]] = f[3] + " " + f[4]
		}
	}
	for source, want := range map[string]string{
		"SOURCE":      "STATE ADMISSION",
		"192.0.2.1:1": "syn-sent observed",
		"192.0.2.1:2": "established pickup",
		"192.0.2.1:3": "established admitted",
		"192.0.2.1:4": "established unknown",
	} {
		if got[source] != want {
			t.Errorf("%s: %q, want %q", source, got[source], want)
		}
	}
}
