package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"relnet/internal/control"
)

// RestoreOptions are the options of Restore.
type RestoreOptions struct {
	DB, KeyFile string // where they go
	Passphrase  []byte // nil = the backup is not encrypted

	step func(what string) error // tests: fails a step of the swap
}

// Restored is what Restore did.
type Restored struct {
	Manifest Manifest
	Info     control.SnapshotInfo
	Aside    []string // the files of before, renamed
	EnvFile  string   // the backup's control.env, "" = it has none
}

// Restore puts the backup file in place of the database and the key. The
// backup is checked whole before anything changes; the files there are
// renamed, not deleted, and get their names back if a step fails.
func Restore(ctx context.Context, file string, o RestoreOptions) (Restored, error) {
	var res Restored
	if filepath.Clean(o.DB) == filepath.Clean(o.KeyFile) {
		return res, errors.New("the database and the master key cannot be the same file")
	}
	dbDir, err := openTarget(o.DB)
	if err != nil {
		return res, fmt.Errorf("database: %w", err)
	}
	defer dbDir.Close()
	keyDir, err := openTarget(o.KeyFile)
	if err != nil {
		return res, fmt.Errorf("master key: %w", err)
	}
	defer keyDir.Close()

	// Held until the end: a control that starts meanwhile cannot open it.
	if dbDir.old != nil {
		f, err := dbDir.root.OpenFile(dbDir.name, os.O_RDWR, 0)
		if err != nil {
			return res, err
		}
		defer f.Close()
		if err := lockDB(f); err != nil {
			return res, fmt.Errorf("%s: %w", o.DB, err)
		}
	}

	dir, err := stagingDir()
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(dir)
	if res.Manifest, err = extract(ctx, file, dir, o.Passphrase); err != nil {
		return res, fmt.Errorf("%s: %w", file, err)
	}
	keyData, err := os.ReadFile(filepath.Join(dir, keyName))
	if err != nil {
		return res, err
	}
	key, err := control.ParseSecretKey(keyData)
	if err != nil {
		return res, fmt.Errorf("%s: %s: %w", file, keyName, err)
	}
	if res.Info, err = control.CheckSnapshot(ctx, filepath.Join(dir, dbName), key); err != nil {
		return res, fmt.Errorf("%s: %w", file, err)
	}
	if res.Info.Schema != res.Manifest.SchemaVersion {
		return res, fmt.Errorf("%s: the database has schema v%d, its manifest says v%d", file, res.Info.Schema, res.Manifest.SchemaVersion)
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	err = swap(dir, dbDir, keyDir, o, &res)
	return res, err
}

func extract(ctx context.Context, file, dir string, passphrase []byte) (Manifest, error) {
	f, err := os.Open(file)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Manifest{}, err
	}
	if !fi.Mode().IsRegular() {
		return Manifest{}, errors.New("not a regular file")
	}
	enc, err := isEncrypted(f)
	if err != nil {
		return Manifest{}, err
	}
	if !enc {
		if passphrase != nil {
			// It could have been put there in place of the encrypted one.
			return Manifest{}, errors.New("this backup is not encrypted; to restore it anyway, leave -passphrase-file out")
		}
		return readArchive(ctx, f, dir, fi.Size())
	}
	if passphrase == nil {
		return Manifest{}, errors.New("this backup is encrypted: -passphrase-file is needed")
	}
	dec, err := newDecrypter(f, passphrase)
	if err != nil {
		return Manifest{}, err
	}
	return readArchive(ctx, dec, dir, fi.Size())
}

// target is a file to replace. Its directory may belong to the service's
// user while this runs as root: os.Root keeps every step inside it.
type target struct {
	root *os.Root
	dir  string
	name string
	old  fs.FileInfo // nil = there is none
	uid  int
	gid  int
	mode fs.FileMode
}

func openTarget(path string) (*target, error) {
	t := &target{dir: filepath.Dir(path), name: filepath.Base(path), mode: 0o600}
	root, err := os.OpenRoot(t.dir)
	if err != nil {
		return nil, err
	}
	t.root = root
	owner, err := root.Lstat(t.name)
	switch {
	case err == nil:
		if !owner.Mode().IsRegular() {
			root.Close()
			return nil, fmt.Errorf("%s is not a regular file (for a symbolic link, give the path it points to)", path)
		}
		t.old = owner
		t.mode |= owner.Mode().Perm() & 0o060 // never for others
	case errors.Is(err, fs.ErrNotExist):
		owner, err = root.Stat(".") // the installer's data directory is the service's
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	st := owner.Sys().(*syscall.Stat_t)
	t.uid, t.gid = int(st.Uid), int(st.Gid)
	if t.old != nil && os.Geteuid() != 0 && t.uid != os.Geteuid() {
		root.Close()
		return nil, fmt.Errorf("%s belongs to another user: run this as root", path)
	}
	return t, nil
}

func (t *target) Close() { t.root.Close() }

func (t *target) path(name string) string { return filepath.Join(t.dir, name) }

// create copies src to the new file name, with the owner and mode of t.
func (t *target) create(name, src string) (*os.File, error) {
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	f, err := t.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(f, in)
	if err == nil && os.Geteuid() == 0 {
		err = f.Chown(t.uid, t.gid)
	}
	if err == nil {
		err = f.Chmod(t.mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		f.Close()
		_ = t.root.Remove(name)
		return nil, err
	}
	return f, nil
}

// swap puts the checked files of dir in place.
func swap(dir string, db, key *target, o RestoreOptions, res *Restored) (err error) {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	step := func(what string) error {
		if o.step == nil {
			return nil
		}
		return o.step(what)
	}

	// undo, last first, takes back what is done when a step fails.
	var undo []func() error
	defer func() {
		if err == nil {
			return
		}
		res.Aside, res.EnvFile = nil, ""
		var failed error
		for i := len(undo) - 1; i >= 0; i-- {
			failed = errors.Join(failed, undo[i]())
		}
		if failed != nil {
			err = fmt.Errorf("%w; and the files of before could not all be put back (look for .before-restore-%s): %w", err, stamp, failed)
		}
	}()
	rename := func(t *target, from, to string) error {
		if err := step("rename " + from); err != nil {
			return err
		}
		if _, err := t.root.Lstat(to); err == nil {
			return fmt.Errorf("%s already exists", t.path(to))
		}
		if err := t.root.Rename(from, to); err != nil {
			return err
		}
		undo = append(undo, func() error { return t.root.Rename(to, from) })
		return nil
	}
	// The -wal keeps its database's name, so that what was moved aside
	// still opens.
	aside := func(t *target, suffix string) error {
		name := t.name + suffix
		if _, err := t.root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		to := t.name + ".before-restore-" + stamp + suffix
		if err := rename(t, name, to); err != nil {
			return err
		}
		res.Aside = append(res.Aside, t.path(to))
		return nil
	}
	create := func(t *target, name, src string) (*os.File, error) {
		if err := step("create " + src); err != nil {
			return nil, err
		}
		f, err := t.create(name, filepath.Join(dir, src))
		if err == nil {
			undo = append(undo, func() error { return t.root.Remove(name) })
		}
		return f, err
	}

	// Everything that needs space first, under other names.
	newDB, newKey := "."+db.name+".restore-"+stamp, "."+key.name+".restore-"+stamp
	f, err := create(db, newDB, dbName)
	if err != nil {
		return err
	}
	// Open and locked until the end: no control uses it before its key is
	// in place.
	defer f.Close()
	if err := lockDB(f); err != nil {
		return err
	}
	kf, err := create(key, newKey, keyName)
	if err != nil {
		return err
	}
	kf.Close()
	if _, ok := res.Manifest.Files[envName]; ok {
		name := envName + ".restored-" + stamp
		ef, err := create(db, name, envName)
		if err != nil {
			return err
		}
		ef.Close()
		res.EnvFile = db.path(name)
	}

	// The key first: the old database, locked, holds a control back
	// until the last two renames.
	if err := aside(key, ""); err != nil {
		return err
	}
	if err := rename(key, newKey, key.name); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal", ""} {
		if err := aside(db, suffix); err != nil {
			return err
		}
	}
	if err := rename(db, newDB, db.name); err != nil {
		return err
	}
	if err := step("sync"); err != nil {
		return err
	}
	return errors.Join(syncDir(db.dir), syncDir(key.dir))
}

// lockDB takes the lock SQLite takes to write to a database file (its
// SHARED range and the bytes before it). Every connection in WAL mode, the
// control's, keeps a shared lock there as long as it is open. The lock goes
// away when this process closes any descriptor of the file.
func lockDB(f *os.File) error {
	err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &syscall.Flock_t{
		Type: syscall.F_WRLCK, Whence: io.SeekStart, Start: 0x40000000, Len: 512,
	})
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EACCES) {
		return errors.New("the database is in use: stop the control server first")
	}
	return err
}
