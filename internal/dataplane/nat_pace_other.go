//go:build !linux

package dataplane

import "time"

var cgPaceEpoch = time.Now()

func cgPaceClock() int64 { return int64(time.Since(cgPaceEpoch)) }

// cgPaceSleep is the runtime's sleep where there is no nanosleep to call: a
// millisecond or more, whatever is asked.
func cgPaceSleep(ns int64) { time.Sleep(time.Duration(ns)) }
