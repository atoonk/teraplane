package server

import (
	"errors"
	"testing"

	"github.com/atoonk/teraplane/internal/engine"
)

// What `teractl commit` prints is decided here. The row that was wrong: a
// call with nothing to apply was always reported as saved, including the one
// that had just tried to write an earlier commit and failed.
func TestCommitResultSaysWhetherTheConfigIsSaved(t *testing.T) {
	diskErr := errors.New("read-only file system")
	for _, tc := range []struct {
		name          string
		in            engine.Result
		persisted     bool
		resaved       bool
		persistErrSet bool
	}{
		{"a commit that was written",
			engine.Result{Committed: true, Generation: 2, Persisted: true}, true, false, false},
		{"a commit that could not be written",
			engine.Result{Committed: true, Generation: 2, PersistErr: diskErr}, false, false, true},
		{"a commit awaiting confirmation",
			engine.Result{Committed: true, Generation: 2, Persisted: true}, true, false, false},
		{"nothing to commit, nothing to save",
			engine.Result{Generation: 2, Persisted: true}, true, false, false},
		{"nothing to commit, from an engine that leaves Persisted unset",
			engine.Result{Generation: 2}, true, false, false},
		{"nothing to commit, an earlier commit is now written",
			engine.Result{Generation: 2, Persisted: true, Resaved: true}, true, true, false},
		{"nothing to commit, an earlier commit still cannot be written",
			engine.Result{Generation: 2, PersistErr: diskErr}, false, false, true},
	} {
		got := commitResult(tc.in)
		if got.Persisted != tc.persisted || got.Resaved != tc.resaved ||
			(got.PersistError != "") != tc.persistErrSet || got.Generation != 2 {
			t.Errorf("%s: persisted=%v resaved=%v persistError=%q generation=%d",
				tc.name, got.Persisted, got.Resaved, got.PersistError, got.Generation)
		}
	}
}
