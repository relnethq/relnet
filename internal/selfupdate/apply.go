package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"relnet/internal/buildinfo"
	cc "relnet/internal/controlclient"
	"relnet/internal/releasesig"
)

const (
	// downloadWithin bounds a download: the control gives up on a node that
	// reports nothing new for 10 min.
	downloadWithin = 10 * time.Minute
	retryMin       = time.Second
	retryMax       = 30 * time.Second
)

// applier is the Applier of a real machine.
type applier struct {
	p       Paths
	v       releasesig.Verifier
	current string
	mu      sync.Mutex // one Apply at a time

	// What tests replace.
	getenv func(string) string
	exe    func() (string, error)
	ppid   func() int
	owner  uint32 // who must own the binary and the launcher (root)
	now    func() time.Time
	wait   func(ctx context.Context, d time.Duration) error
	step   func(done string) // after each write of Apply
}

// NewApplier returns the Applier of p's binary.
func NewApplier(p Paths, v releasesig.Verifier, current string) Applier {
	return newApplier(p, v, current)
}

func newApplier(p Paths, v releasesig.Verifier, current string) *applier {
	return &applier{p: p, v: v, current: current, getenv: os.Getenv, exe: os.Executable, ppid: os.Getppid,
		now: time.Now, wait: sleep, step: func(string) {}}
}

func (a *applier) Supervised() error {
	// The environment alone is not enough: shells started by a unit (some
	// terminals, systemd-run) inherit INVOCATION_ID. The launcher execs
	// relnet, so under the supervisor our parent is pid 1.
	if (a.getenv("INVOCATION_ID") == "" && a.getenv("XPC_SERVICE_NAME") != LaunchdLabel) || a.ppid() != 1 {
		return fmt.Errorf("%w: not started by systemd or launchd (relnet service install)", ErrNotSupervised)
	}
	exe, err := a.exe()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotSupervised, err)
	}
	if exe != a.p.Binary {
		return fmt.Errorf("%w: running %s, not %s", ErrNotSupervised, exe, a.p.Binary)
	}
	// Their directories too: who can write there can replace the file
	// between its verification and its start.
	for _, f := range []string{a.p.Binary, filepath.Dir(a.p.Binary), a.p.Launcher, filepath.Dir(a.p.Launcher)} {
		if err := a.onlyOwner(f); err != nil {
			return fmt.Errorf("%w: %v", ErrNotSupervised, err)
		}
	}
	// And the directories above them: who can rename one can put another
	// tree in its place.
	for _, d := range []string{filepath.Dir(a.p.Binary), filepath.Dir(a.p.Launcher)} {
		if err := onlyRootWrites(d, &a.owner); err != nil {
			return fmt.Errorf("%w: %v", ErrNotSupervised, err)
		}
	}
	return nil
}

// onlyOwner: path is a.owner's (root's) and nobody else can write it.
func (a *applier) onlyOwner(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular() && !fi.IsDir():
		return fmt.Errorf("%s is not a regular file", path)
	case !ok || st.Uid != a.owner:
		return fmt.Errorf("%s does not belong to root", path)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s can be written by others than root (mode %o)", path, fi.Mode().Perm())
	}
	return nil
}

// older reports whether going from current to target is not an upgrade. A
// prerelease counts as older than its release; a build without a version
// ("dev") can go to any release.
func older(target, current string) bool {
	base, _, pre := strings.Cut(current, "-")
	c, ok := buildinfo.Compare(target, base)
	return ok && (c < 0 || c == 0 && !pre)
}

func (a *applier) Apply(ctx context.Context, o Order, fetch Fetch, progress func(state string)) error {
	if err := a.Supervised(); err != nil {
		return err
	}
	if !a.mu.TryLock() {
		return ErrPending
	}
	defer a.mu.Unlock()
	if i, err := readPending(a.p); err != nil {
		return err
	} else if i != nil {
		return ErrPending
	}

	// Nothing is asked for, nor believed, before the signature checks out.
	m, err := a.v.Verify(o.Manifest, o.Sig)
	if err != nil {
		return err
	}
	if m.Version != o.Version {
		return fmt.Errorf("%w: ordered %s, signed %s", releasesig.ErrVersionMismatch, o.Version, m.Version)
	}
	if !o.Downgrade && older(m.Version, a.current) {
		return fmt.Errorf("%w: %s → %s", ErrDowngrade, a.current, m.Version)
	}
	file, ok := m.For(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return fmt.Errorf("%w: %s/%s in %s", ErrNoAsset, runtime.GOOS, runtime.GOARCH, m.Version)
	}

	next := a.p.Binary + ".new"
	if err := a.download(ctx, next, file, fetch); err != nil {
		return err
	}
	if progress != nil {
		progress(cc.UpdateApplying)
	}
	if err = ctx.Err(); err == nil {
		err = a.swap(next, Info{Order: o.ID, From: a.current, To: m.Version, SHA256: file.SHA256})
	}
	if err != nil {
		_ = os.Remove(next)
	}
	return err
}

// download leaves file, verified and on disk, at path.
func (a *applier) download(ctx context.Context, path string, file releasesig.File, fetch Fetch) error {
	ctx, cancel := context.WithTimeout(ctx, downloadWithin)
	defer cancel()
	r := &resumer{ctx: ctx, fetch: fetch, size: file.Size, wait: a.wait}
	defer r.close()
	tmp := path + ".tmp"
	if err := writeNew(tmp, 0o755, func(w io.Writer) error { return releasesig.CopyVerified(w, r, file) }); err != nil {
		return fmt.Errorf("download: %w", err)
	}
	a.step("new.tmp")
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	a.step("new")
	return nil
}

// swap puts next in place of the running binary with its rollback armed, in
// the order of PROTOCOL-M8 §5.1: whatever write is the last one to reach the
// disk, Paths.Binary is a whole binary, and a new one is never there without
// PendingFile and .old.
func (a *applier) swap(next string, i Info) error {
	bin, old := a.p.Binary, a.p.Binary+".old"
	// rename does nothing when both names are already the same file, and
	// would leave the .tmp.
	if err := remove(old+".tmp", old); err != nil {
		return err
	}
	if err := os.Link(bin, old+".tmp"); err != nil {
		return err
	}
	if err := os.Rename(old+".tmp", old); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(bin)); err != nil {
		return err
	}
	a.step("old")
	// An outcome nobody reported would be taken for this update's.
	if err := remove(filepath.Join(a.p.State, ResultFile)); err != nil {
		return err
	}
	i.At = a.now().UTC()
	i.Deadline = i.At.Add(HealthyWithin)
	err := writePending(a.p, i)
	a.step("pending")
	if err == nil {
		err = os.Rename(next, bin)
	}
	if err != nil {
		// Not swapped, so nothing is pending. If even this fails the
		// launcher sees that relnet and relnet.old are the same file.
		return errors.Join(err, remove(filepath.Join(a.p.State, PendingFile)))
	}
	a.step("swap")
	// Swapped: a failed fsync changes nothing but what a power cut leaves,
	// and either binary is fine then.
	_ = syncDir(filepath.Dir(bin))
	return nil
}

func (a *applier) Pending() (*Info, error) { return readPending(a.p) }

func (a *applier) Confirm() (bool, error) {
	i, err := readPending(a.p)
	if err != nil || i == nil {
		return false, err
	}
	// The old process after its own swap, or a release whose binary is not
	// what it says: not the one this update put here.
	if i.To != a.current {
		return false, fmt.Errorf("selfupdate: the pending update is to %q, this is %s", i.To, a.current)
	}
	// The launcher renames this same file to take the update back: exactly
	// one of the two gets it.
	if err := os.Remove(filepath.Join(a.p.State, PendingFile)); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// Or a power cut brings it back, past its deadline.
	return true, syncDir(a.p.State)
}

func (a *applier) Outcome() (*Outcome, error) { return readOutcome(a.p) }
func (a *applier) Forget() error              { return remove(filepath.Join(a.p.State, ResultFile)) }

// resumer reads the size bytes of a binary through as many connections as it
// takes, each from where the last one was cut. It gives up when the control
// refuses for good or ctx ends.
type resumer struct {
	ctx   context.Context
	fetch Fetch
	size  int64
	wait  func(context.Context, time.Duration) error

	off  int64
	body io.ReadCloser
	next time.Duration // wait before the next connection; 0 = first or progress since
}

func (r *resumer) close() {
	if r.body != nil {
		_ = r.body.Close()
		r.body = nil
	}
}

func (r *resumer) Read(p []byte) (int, error) {
	if r.off >= r.size {
		return 0, io.EOF
	}
	for {
		err := r.open()
		if err == nil {
			var n int
			n, err = r.body.Read(p[:min(int64(len(p)), r.size-r.off)])
			if n > 0 {
				r.off += int64(n)
				r.next = 0
				return n, nil // an error comes back on the next read
			}
			if err == nil {
				return 0, nil
			}
		}
		r.close()
		if r.ctx.Err() != nil {
			return 0, r.ctx.Err()
		}
		if permanent(err) {
			return 0, err
		}
		r.next = min(max(2*r.next, retryMin), retryMax)
		if werr := r.wait(r.ctx, r.next); werr != nil {
			return 0, errors.Join(werr, err)
		}
	}
}

// open makes sure there is a body that continues at off.
func (r *resumer) open() error {
	if r.body != nil {
		return nil
	}
	body, resumed, err := r.fetch(r.ctx, r.off)
	if err != nil {
		return err
	}
	r.body = body
	if !resumed && r.off > 0 { // the whole file again: skip what we have
		_, err = io.CopyN(io.Discard, body, r.off)
	}
	return err
}

// permanent: the control said no (there is no such update any more), as
// opposed to busy, restarting or rotating this node's key.
func permanent(err error) bool {
	var re *cc.RequestError
	var ce *cc.Error
	if errors.As(err, &ce) {
		return ce.Status >= 400 && ce.Status < 500 && ce.Status != 401 && ce.Status != 408 && ce.Status != 429
	}
	return errors.As(err, &re)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
