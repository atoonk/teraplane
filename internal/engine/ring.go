package engine

// The rollback ring (docs/DESIGN-MGMT.md §5): every commit stores the full
// rendered config with metadata under <stateDir>/commits/. Full snapshots,
// not deltas — cheap at this scale and immune to delta-replay bugs. The
// ring survives restarts; rollback N loads the N-th previous commit into
// the candidate (Junos semantics: rollback ≠ apply, you still commit).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const ringKeep = 50

// CommitRecord is one ring entry's metadata (the text lives in the file).
type CommitRecord struct {
	Generation uint64    `json:"generation"`
	Time       time.Time `json:"time"`
	Comment    string    `json:"comment,omitempty"`
	Text       string    `json:"text,omitempty"` // omitted in listings
}

type ring struct {
	dir string // "" = ring disabled
}

func (r ring) enabled() bool { return r.dir != "" }

// record stores a commit. Failures are reported but must not fail the
// commit itself (the dataplane is already reprogrammed).
func (r ring) record(rec CommitRecord) error {
	if !r.enabled() {
		return nil
	}
	if err := os.MkdirAll(r.dir, 0o750); err != nil {
		return err
	}
	name := filepath.Join(r.dir, fmt.Sprintf("%020d.json", rec.Time.UnixNano()))
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	// The ring stores the committed config VERBATIM, so a record of a
	// secret-bearing config is itself secret-bearing. Always private: unlike
	// the config file there is no operator-chosen mode to respect here.
	if err := atomicWrite(name, data, true); err != nil {
		return err
	}
	r.prune()
	return nil
}

// list returns entries newest-first, without config text.
func (r ring) list() ([]CommitRecord, error) {
	files, err := r.files()
	if err != nil {
		return nil, err
	}
	out := make([]CommitRecord, 0, len(files))
	for _, f := range files {
		rec, err := r.read(f)
		if err != nil {
			continue // unreadable entry: skip, don't wedge the listing
		}
		rec.Text = ""
		out = append(out, rec)
	}
	return out, nil
}

// nth returns the n-th newest entry with text (0 = the current active's
// snapshot, 1 = previous, ...). It counts what list shows: an entry that
// cannot be read is not in the listing, so it has no number here either.
// Counting files instead made every index past a damaged entry name one
// commit in `show commits` and load another.
func (r ring) nth(n int) (CommitRecord, error) {
	files, err := r.files()
	if err != nil {
		return CommitRecord{}, err
	}
	have := 0
	for _, f := range files {
		rec, err := r.read(f)
		if err != nil {
			continue
		}
		if have == n {
			return rec, nil
		}
		have++
	}
	return CommitRecord{}, fmt.Errorf("no commit %d (have %d)", n, have)
}

// newest returns the newest readable entry with its text.
func (r ring) newest() (CommitRecord, bool) {
	if !r.enabled() {
		return CommitRecord{}, false
	}
	rec, err := r.nth(0)
	return rec, err == nil
}

// removeStaleTemp deletes the temp files of records whose write was
// interrupted. files, and so prune, never see them.
func (r ring) removeStaleTemp() {
	if !r.enabled() {
		return
	}
	ents, err := os.ReadDir(r.dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.Type().IsRegular() && strings.Contains(e.Name(), ".json.tmp-") {
			_ = os.Remove(filepath.Join(r.dir, e.Name()))
		}
	}
}

func (r ring) read(path string) (CommitRecord, error) {
	var rec CommitRecord
	data, err := os.ReadFile(path)
	if err != nil {
		return rec, err
	}
	err = json.Unmarshal(data, &rec)
	return rec, err
}

// files lists entry paths newest-first (names sort by timestamp).
func (r ring) files() ([]string, error) {
	if !r.enabled() {
		return nil, fmt.Errorf("rollback ring disabled (no state dir)")
	}
	ents, err := os.ReadDir(r.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			names = append(names, filepath.Join(r.dir, e.Name()))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	return names, nil
}

func (r ring) prune() {
	files, err := r.files()
	if err != nil {
		return
	}
	for i := ringKeep; i < len(files); i++ {
		_ = os.Remove(files[i])
	}
}
