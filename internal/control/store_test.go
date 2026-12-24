package control_test

import (
	"os"
	"path/filepath"
	"testing"

	"relnet/internal/control"
)

// TestOpenDBPathIsLiteral: the path is the file, whatever characters it
// has. Unescaped in the "file:" URI, '#' and '?' cut it short and every
// "seed#N" fuzz directory shared one database "seed".
func TestOpenDBPathIsLiteral(t *testing.T) {
	root := t.TempDir()
	for i, dir := range []string{"seed#0", "seed#1", "a?b", "pct%41", "sp ace", "seed"} {
		p := filepath.Join(root, dir, "control.db")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		db, err := control.OpenDB(p)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM networks`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: fresh database has %d networks (%v): opened another file", dir, n, err)
		}
		if _, err := db.Exec(`CREATE TABLE marker (i INTEGER)`); err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		db.Close()
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%d %s: database not at its path: %v", i, dir, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "seed")); err != nil {
		t.Fatal(err)
	}
}
