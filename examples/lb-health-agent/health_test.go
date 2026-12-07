package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestHysteresis: a backend comes up only after `rise` successes and goes down
// only after `fall` failures — a single lost probe never flaps it.
func TestHysteresis(t *testing.T) {
	const rise, fall = 2, 3
	s := &healthState{}
	if s.up {
		t.Fatal("a new backend must start down")
	}
	if s.record(true, rise, fall); s.up {
		t.Fatal("up after 1 success (rise=2)")
	}
	if changed := s.record(true, rise, fall); !changed || !s.up {
		t.Fatal("not up after 2 successes")
	}
	// a single failure must NOT flap a healthy backend
	if s.record(false, rise, fall); !s.up {
		t.Fatal("flapped down after 1 failure (fall=3)")
	}
	s.record(false, rise, fall) // 2 failures
	if changed := s.record(false, rise, fall); !changed || s.up {
		t.Fatal("not down after 3 consecutive failures")
	}
	// coming back needs `rise` successes again; a single success is not enough
	if s.record(true, rise, fall); s.up {
		t.Fatal("up after 1 success following a down (rise=2)")
	}
	if changed := s.record(true, rise, fall); !changed || !s.up {
		t.Fatal("did not recover after 2 successes")
	}
}

func TestEffectiveWeight(t *testing.T) {
	if w := effectiveWeight(Backend{Weight: 100}); w != 100 {
		t.Fatalf("weight 100 -> %d", w)
	}
	if w := effectiveWeight(Backend{Weight: 100, Drain: true}); w != 0 {
		t.Fatalf("draining backend must be weight 0, got %d", w)
	}
	if w := effectiveWeight(Backend{}); w != 1 {
		t.Fatalf("unset weight should default to 1, got %d", w)
	}
}

func TestProbeTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if !probeTCP(addr, time.Second) {
		t.Fatal("probe of a live listener failed")
	}
	ln.Close()
	if probeTCP(addr, 300*time.Millisecond) {
		t.Fatal("probe of a closed listener succeeded")
	}
}

func TestProbeHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(503)
	}))
	defer srv.Close()
	if !probeHTTP(srv.URL+"/healthz", 200, time.Second) {
		t.Fatal("healthy endpoint probed as down")
	}
	if probeHTTP(srv.URL+"/bad", 200, time.Second) {
		t.Fatal("503 endpoint probed as up (expected 200)")
	}
	if !probeHTTP(srv.URL+"/bad", 503, time.Second) {
		t.Fatal("503 endpoint should match expectStatus 503")
	}
	if probeHTTP("http://127.0.0.1:1/", 0, 300*time.Millisecond) {
		t.Fatal("unreachable endpoint probed as up")
	}
}
