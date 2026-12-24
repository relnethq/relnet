//go:build unix

package control_test

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"relnet/internal/control"
)

// S16: relnet control run by hand created relnet.db, -wal and -shm with the
// umask's mode (0644): password and token hashes readable by every user.
func TestOpenDB_CreatesPrivateFiles(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	path := filepath.Join(t.TempDir(), "relnet.db")
	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO meta (key, value) VALUES ('perm_test', 'x')`); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", filepath.Base(p), fi.Mode().Perm())
		}
	}
}

func TestOpenDB_WarnsWhenReadableByOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relnet.db")
	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	db, err = control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if !strings.Contains(buf.String(), "WARNING: "+path+" is readable by group/others") {
		t.Fatalf("no warning: %q", buf.String())
	}
}
