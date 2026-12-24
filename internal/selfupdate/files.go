package selfupdate

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// writeFile replaces path as a whole: temp file next to it, fsync, rename,
// fsync of the directory. A crash leaves the old contents or the new ones.
func writeFile(path string, data []byte, mode fs.FileMode) error {
	tmp := path + ".tmp"
	if err := writeNew(tmp, mode, func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// writeNew creates path (a leftover of an earlier try goes first) with mode,
// whatever the umask, and fsyncs what fill writes. On error nothing is left.
func writeNew(path string, mode fs.FileMode, fill func(io.Writer) error) error {
	if err := remove(path); err != nil {
		return err
	}
	// O_EXCL: never through a link somebody put there.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = fill(f)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(path)
	}
	return err
}

// syncDir makes the renames and removals in dir survive a power cut.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// remove deletes files; one that is not there is fine.
func remove(paths ...string) error {
	var errs []error
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
