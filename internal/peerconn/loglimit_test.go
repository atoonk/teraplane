package peerconn

import (
	"testing"
	"time"
)

func TestLogLimit(t *testing.T) {
	now := time.Unix(1000, 0)
	l := LogLimit{Now: func() time.Time { return now }}
	check := func(what string, wantSuppressed uint64, want bool) {
		t.Helper()
		if s, ok := l.Allow(); s != wantSuppressed || ok != want {
			t.Errorf("%s: Allow = %d, %v, want %d, %v", what, s, ok, wantSuppressed, want)
		}
	}
	check("the first", 0, true)
	for range 998 {
		check("within the minute", 0, false)
	}
	now = now.Add(logEvery - 1)
	check("at the end of the minute", 0, false)
	now = now.Add(1)
	check("a minute later", 999, true)
	check("the minute after that one", 0, false)
	now = now.Add(logEvery)
	check("again a minute later", 1, true)
	now = now.Add(time.Hour)
	check("long quiet", 0, true)
}
