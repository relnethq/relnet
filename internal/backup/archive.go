// Package backup makes and restores the backups of a control server that
// uses SQLite (relnet control backup and restore).
//
// A backup is a tar archive with manifest.json first and then the files it
// lists: relnet.db (a consistent copy), relnet.key (the master key) and, on
// a server set up by the installer, control.env. With a passphrase the
// archive is encrypted (crypt.go).
package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"relnet/internal/control"
)

const (
	manifestName = "manifest.json"
	dbName       = "relnet.db"
	keyName      = "relnet.key"
	envName      = "control.env"

	manifestFormat = 1
	manifestLimit  = 64 << 10
)

// fileNames are the only files a backup may hold, in their order, with
// their size limits (0 = the size of the backup itself).
var fileNames = []struct {
	name  string
	limit int64
}{{dbName, 0}, {keyName, 4 << 10}, {envName, 1 << 20}}

// Manifest describes a backup.
type Manifest struct {
	Format        int                     `json:"format"`
	RelnetVersion string                  `json:"relnet_version"`
	SchemaVersion int                     `json:"schema_version"`
	CreatedAt     time.Time               `json:"created_at"`
	Files         map[string]ManifestFile `json:"files"`
}

// ManifestFile is the size and SHA-256 (hex) of a file of the backup.
type ManifestFile struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// writeArchive writes the files of m, taken from dir.
func writeArchive(ctx context.Context, w io.Writer, dir string, m Manifest) error {
	tw := tar.NewWriter(w)
	head, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	entry := func(name string, size int64) error {
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: 0o600, ModTime: m.CreatedAt})
	}
	if err := entry(manifestName, int64(len(head))); err != nil {
		return err
	}
	if _, err := tw.Write(head); err != nil {
		return err
	}
	for _, fn := range fileNames {
		mf, ok := m.Files[fn.name]
		if !ok {
			continue
		}
		if err := entry(fn.name, mf.Size); err != nil {
			return err
		}
		f, err := os.Open(filepath.Join(dir, fn.name))
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, ctxReader{ctx, f})
		f.Close()
		if err != nil {
			return err
		}
	}
	return tw.Close()
}

// readArchive checks the archive in r against its manifest and leaves its
// files in dir, a new private directory. max is the size of the backup.
func readArchive(ctx context.Context, r io.Reader, dir string, max int64) (Manifest, error) {
	var m Manifest
	r = ctxReader{ctx, r}
	tr := tar.NewReader(r)
	h, err := tr.Next()
	if err != nil {
		return m, archiveErr(err)
	}
	if h.Name != manifestName || h.Typeflag != tar.TypeReg || h.Size > manifestLimit {
		return m, errors.New("not a relnet backup")
	}
	head, err := io.ReadAll(tr)
	if err != nil {
		return m, archiveErr(err)
	}
	if err := json.Unmarshal(head, &m); err != nil {
		return m, fmt.Errorf("%s: %w", manifestName, err)
	}
	if m.Format != manifestFormat {
		return m, fmt.Errorf("backup format %d, this binary reads %d: use the relnet version that made it (%q)", m.Format, manifestFormat, m.RelnetVersion)
	}
	if m.SchemaVersion > control.SchemaVersion {
		return m, fmt.Errorf("the backup's database schema v%d is newer than this binary (v%d): install relnet %q or later first",
			m.SchemaVersion, control.SchemaVersion, m.RelnetVersion)
	}
	limits := map[string]int64{}
	for _, fn := range fileNames {
		limits[fn.name] = fn.limit
		if fn.limit == 0 {
			limits[fn.name] = max
		}
	}
	for name := range m.Files {
		if _, ok := limits[name]; !ok {
			return m, fmt.Errorf("%s lists an unknown file %q", manifestName, name)
		}
	}
	for _, name := range []string{dbName, keyName} {
		if _, ok := m.Files[name]; !ok {
			return m, fmt.Errorf("the backup has no %s", name)
		}
	}
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, archiveErr(err)
		}
		want, ok := m.Files[h.Name]
		if !ok || seen[h.Name] || h.Typeflag != tar.TypeReg {
			return m, fmt.Errorf("unexpected entry %q in the backup", h.Name)
		}
		seen[h.Name] = true
		if h.Size > max { // cut short, or a sparse entry
			return m, errDamaged
		}
		if h.Size > limits[h.Name] {
			return m, fmt.Errorf("%s is too large (%d bytes)", h.Name, h.Size)
		}
		size, sum, err := writeNew(filepath.Join(dir, h.Name), tr)
		if err != nil {
			return m, archiveErr(err)
		}
		if size != want.Size || sum != want.SHA256 {
			return m, fmt.Errorf("%s does not match its SHA-256 sum: %w", h.Name, errDamaged)
		}
	}
	if len(seen) != len(m.Files) {
		return m, errDamaged
	}
	// Up to the end: the last chunk of an encrypted backup says that
	// nothing is missing.
	if n, err := io.Copy(io.Discard, r); err != nil {
		return m, archiveErr(err)
	} else if n > 0 {
		return m, errDamaged
	}
	return m, nil
}

// archiveErr says what a tar error means to whoever restores.
func archiveErr(err error) error {
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return errDamaged
	case errors.Is(err, tar.ErrHeader):
		return fmt.Errorf("not a relnet backup, or damaged (%w)", err)
	}
	return err
}

// writeNew copies r to a new 0600 file and returns its size and SHA-256.
func writeNew(path string, r io.Reader) (int64, string, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return n, hex.EncodeToString(h.Sum(nil)), err
}

func sumFile(ctx context.Context, path string) (ManifestFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return ManifestFile{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, ctxReader{ctx, f})
	return ManifestFile{Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, err
}

// isEncrypted looks at the start of f and goes back to it.
func isEncrypted(f io.ReadSeeker) (bool, error) {
	b := make([]byte, len(encMagic))
	n, err := io.ReadFull(f, b)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false, err
	}
	_, err = f.Seek(0, io.SeekStart)
	return bytes.Equal(b[:n], []byte(encMagic)), err
}

// stagingDir creates a private directory for the plain copies: outside the
// data directory, where another user (the service's) could swap it when
// this runs as root. TMPDIR chooses another place; /tmp is often in memory.
func stagingDir() (string, error) {
	base := ""
	if os.Getenv("TMPDIR") == "" {
		if fi, err := os.Stat("/var/tmp"); err == nil && fi.IsDir() {
			base = "/var/tmp"
		}
	}
	return os.MkdirTemp(base, "relnet-backup-")
}

// ctxReader stops a long copy when the command is interrupted, so that its
// temporary files are removed.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
