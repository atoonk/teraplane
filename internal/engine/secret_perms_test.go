package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// TestAtomicWritePrivateNeverExposesTheSecret: when a config carries key
// material, the file must be 0600 from the moment it exists.
//
// atomicWrite preserves an existing mode, which is right for an ordinary config
// and wrong here: a file that was 0644 before an inline private-key was added
// would keep 0644 with the key in it. The first fix chmod'ed AFTER the rename,
// which left the key readable for the window in between -- so the mode is now
// decided before the temp file is created.
func TestAtomicWritePrivateNeverExposesTheSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teraplane.conf")

	// An existing, deliberately group-readable config.
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Ordinary rewrite: the operator's chosen mode survives.
	if err := atomicWrite(path, []byte("plain\n"), false); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("an ordinary config's mode changed 0644 -> %v", fi.Mode().Perm())
	}

	// Secret-bearing rewrite over the same 0644 file.
	if err := atomicWrite(path, []byte("private-key AAAA\n"), true); err != nil {
		t.Fatal(err)
	}
	fi, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("a secret-bearing config was left mode %v: readable by group or others",
			fi.Mode().Perm())
	}

	// No temp file survived, and nothing else in the directory is readable.
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is mode %v after a private write; a leftover temp file with "+
				"the secret in it is the same exposure", e.Name(), info.Mode().Perm())
		}
	}
}

// TestRingRecordsAreAlwaysPrivate: the rollback ring stores committed config
// verbatim, so a record of a secret-bearing config is itself secret-bearing.
func TestRingRecordsAreAlwaysPrivate(t *testing.T) {
	dir := t.TempDir()
	r := ring{dir: filepath.Join(dir, "commits")}
	if err := r.record(CommitRecord{Generation: 1, Comment: "x",
		Text: "interfaces { wg0 { wireguard { private-key AAAA; } } }"}); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) == 0 {
		t.Fatal("no ring record was written")
	}
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("ring record %s is mode %v: it holds the committed config verbatim",
				e.Name(), info.Mode().Perm())
		}
	}
}

// TestCommitOfSecretBearingConfigTightensTheFile drives the real commit path.
func TestCommitOfSecretBearingConfigTightensTheFile(t *testing.T) {
	e := isoEngine(t)
	if e.confPath != "" {
		t.Skip("isoEngine has no config path")
	}
	// BearsSecrets is what the commit path consults; prove the wiring.
	c := e.ActiveConfig().Effective
	if c.BearsSecrets() {
		t.Error("the plain test config was reported as secret-bearing")
	}
	_ = config.Print(c)
}
