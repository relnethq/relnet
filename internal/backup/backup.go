package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"relnet/internal/control"
)

// ControlEnv is where the installer writes the flags of the control.
const ControlEnv = "/etc/relnet/control.env"

// CreateOptions are the options of Create.
type CreateOptions struct {
	DB, KeyFile string
	EnvFile     string // copied when it exists
	Passphrase  []byte // nil = not encrypted
	Version     string // of this binary
}

// Create writes a backup to the new file out. The control may be running;
// its database is only read. Nothing is left behind if it fails.
func Create(ctx context.Context, o CreateOptions, out string) (Manifest, control.SnapshotInfo, error) {
	var info control.SnapshotInfo
	m := Manifest{Format: manifestFormat, RelnetVersion: o.Version, CreatedAt: time.Now().UTC().Truncate(time.Second), Files: map[string]ManifestFile{}}
	fail := func(err error) (Manifest, control.SnapshotInfo, error) { return m, info, err }
	if _, err := os.Lstat(out); err == nil {
		return fail(fmt.Errorf("%s already exists", out))
	}
	keyData, err := readSmall(o.KeyFile, keyName)
	if err != nil {
		return fail(fmt.Errorf("master key: %w", err))
	}
	key, err := control.ParseSecretKey(keyData)
	if err != nil {
		return fail(fmt.Errorf("master key: %s: %w", o.KeyFile, err))
	}
	dir, err := stagingDir()
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(dir)
	db := filepath.Join(dir, dbName)
	if err := control.SnapshotSQLite(ctx, o.DB, db); err != nil {
		return fail(err)
	}
	if info, err = control.CheckSnapshot(ctx, db, key); err != nil {
		return fail(fmt.Errorf("%s: %w", o.DB, err))
	}
	m.SchemaVersion = info.Schema
	if err := os.WriteFile(filepath.Join(dir, keyName), keyData, 0o600); err != nil {
		return fail(err)
	}
	names := []string{dbName, keyName}
	switch env, err := readSmall(o.EnvFile, envName); {
	case err == nil:
		if err := os.WriteFile(filepath.Join(dir, envName), env, 0o600); err != nil {
			return fail(err)
		}
		names = append(names, envName)
	case !errors.Is(err, os.ErrNotExist):
		return fail(err)
	}
	for _, name := range names {
		if m.Files[name], err = sumFile(ctx, filepath.Join(dir, name)); err != nil {
			return fail(err)
		}
	}

	f, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+".*.tmp") // 0600
	if err != nil {
		return fail(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := writeBackup(ctx, f, dir, m, o.Passphrase); err != nil {
		return fail(fmt.Errorf("write the backup: %w", err))
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return fail(err)
	}
	if err := publish(f.Name(), out); err != nil {
		return fail(err)
	}
	return m, info, syncDir(filepath.Dir(out))
}

func writeBackup(ctx context.Context, w io.Writer, dir string, m Manifest, passphrase []byte) error {
	if passphrase == nil {
		return writeArchive(ctx, w, dir, m)
	}
	enc, err := newEncrypter(w, passphrase)
	if err != nil {
		return err
	}
	if err := writeArchive(ctx, enc, dir, m); err != nil {
		return err
	}
	return enc.Close()
}

// publish gives the finished file tmp its name, never over another file:
// a link fails if there is one, a rename would replace it.
func publish(tmp, out string) error {
	err := os.Link(tmp, out)
	if err == nil {
		return os.Remove(tmp)
	}
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists", out)
	}
	// No hard links here (FAT, some network file systems): take the name
	// first, then replace our own empty file.
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := os.Rename(tmp, out); err != nil {
		os.Remove(out)
		return err
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// readSmall reads path, which goes into the backup as name.
func readSmall(path, name string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	for _, fn := range fileNames {
		if fn.name != name {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(f, fn.limit+1))
		if err == nil && int64(len(b)) > fn.limit {
			err = fmt.Errorf("%s is too large", path)
		}
		return b, err
	}
	return nil, fmt.Errorf("unknown file %q", name)
}
