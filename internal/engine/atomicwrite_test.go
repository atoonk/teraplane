package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// A committed config and the rollback ring carry secret-bearing text (an inline
// WireGuard private key), so atomicWrite must not create or leave a
// world-readable file.
func TestAtomicWritePermissions(t *testing.T) {
	dir := t.TempDir()

	t.Run("new file is 0600, not 0644", func(t *testing.T) {
		p := filepath.Join(dir, "new.conf")
		if err := atomicWrite(p, []byte("private-key SECRET;"), false); err != nil {
			t.Fatal(err)
		}
		if m := mode(t, p); m != 0o600 {
			t.Fatalf("new file mode = %04o, want 0600", m)
		}
	})

	t.Run("existing 0600 file is not downgraded", func(t *testing.T) {
		p := filepath.Join(dir, "keep.conf")
		if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := atomicWrite(p, []byte("new"), false); err != nil {
			t.Fatal(err)
		}
		if m := mode(t, p); m != 0o600 {
			t.Fatalf("mode after rewrite = %04o, want 0600 preserved", m)
		}
	})

	t.Run("an operator's chosen mode is preserved", func(t *testing.T) {
		p := filepath.Join(dir, "grp.conf")
		if err := os.WriteFile(p, []byte("old"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := atomicWrite(p, []byte("new"), false); err != nil {
			t.Fatal(err)
		}
		if m := mode(t, p); m != 0o640 {
			t.Fatalf("mode = %04o, want 0640 preserved (operator's choice)", m)
		}
	})

	t.Run("no temp file is left behind", func(t *testing.T) {
		sub := t.TempDir()
		p := filepath.Join(sub, "clean.conf")
		if err := atomicWrite(p, []byte("x"), false); err != nil {
			t.Fatal(err)
		}
		ents, _ := os.ReadDir(sub)
		if len(ents) != 1 || ents[0].Name() != "clean.conf" {
			var names []string
			for _, e := range ents {
				names = append(names, e.Name())
			}
			t.Errorf("directory holds %v, want just clean.conf (temp residue)", names)
		}
	})
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}
