package main

import (
	"io"
	"net"
	"net/http"
	"time"
)

// healthState is a HAProxy-style rise/fall hysteresis state machine for one
// backend: it comes up only after `rise` consecutive successful probes and goes
// down only after `fall` consecutive failures, so a single lost probe never
// flaps a healthy backend in or out of rotation.
type healthState struct {
	up        bool
	successes int
	failures  int
}

// record folds one probe result into the state and reports whether up changed.
func (s *healthState) record(ok bool, rise, fall int) (changed bool) {
	if rise < 1 {
		rise = 1
	}
	if fall < 1 {
		fall = 1
	}
	if ok {
		s.failures = 0
		s.successes++
		if !s.up && s.successes >= rise {
			s.up = true
			return true
		}
	} else {
		s.successes = 0
		s.failures++
		if s.up && s.failures >= fall {
			s.up = false
			return true
		}
	}
	return false
}

// effectiveWeight is a backend's weight as programmed into the load balancer: a
// draining backend is pinned at weight 0 (existing flows served, no new flows).
func effectiveWeight(b Backend) uint16 {
	if b.Drain {
		return 0
	}
	if b.Weight == 0 {
		return 1
	}
	return b.Weight
}

// probeTCP reports whether a TCP connection to addr (host:port) succeeds.
func probeTCP(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// probeHTTP reports whether an HTTP GET of url returns the wanted status (want=0
// accepts any 2xx/3xx).
func probeHTTP(url string, want int, timeout time.Duration) bool {
	cl := &http.Client{Timeout: timeout}
	resp, err := cl.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if want == 0 {
		return resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	return resp.StatusCode == want
}
