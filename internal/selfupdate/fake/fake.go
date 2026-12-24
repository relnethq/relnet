// Package fake is a selfupdate.Applier in memory: no file, no process. It
// verifies orders with a real releasesig.Verifier, so a test that uses it
// still proves what is refused.
package fake

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"sync"
	"time"

	"relnet/internal/releasesig"
	"relnet/internal/selfupdate"
)

var _ selfupdate.Applier = (*Applier)(nil)

// Applier records what it is asked. The zero value is supervised and
// accepts nothing (no Verifier): use New.
type Applier struct {
	mu sync.Mutex
	// Err is what Supervised answers (nil = supervised).
	Err error
	// ApplyErr, if set, is returned by Apply after the verification.
	ApplyErr error
	v        releasesig.Verifier
	current  string
	binary   []byte
	orders   []selfupdate.Order
	fetched  int
	pending  *selfupdate.Info
	outcome  *selfupdate.Outcome
	confirms int
}

// New is a supervised Applier running version current.
func New(v releasesig.Verifier, current string) *Applier {
	return &Applier{v: v, current: current}
}

func (f *Applier) Supervised() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Err
}

func (f *Applier) Apply(ctx context.Context, o selfupdate.Order, fetch selfupdate.Fetch, progress func(string)) error {
	f.mu.Lock()
	f.orders = append(f.orders, o)
	sup, pending, v, applyErr := f.Err, f.pending, f.v, f.ApplyErr
	f.mu.Unlock()
	if sup != nil {
		return sup
	}
	if pending != nil {
		return selfupdate.ErrPending
	}
	m, err := v.Verify(o.Manifest, o.Sig)
	if err != nil {
		return err
	}
	if m.Version != o.Version {
		return releasesig.ErrVersionMismatch
	}
	file, ok := m.For(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return selfupdate.ErrNoAsset
	}
	f.mu.Lock()
	f.fetched++
	f.mu.Unlock()
	body, _, err := fetch(ctx, 0)
	if err != nil {
		return err
	}
	defer body.Close()
	var buf bytes.Buffer
	if err := releasesig.CopyVerified(&buf, io.Reader(body), file); err != nil {
		return err
	}
	if applyErr != nil {
		return applyErr
	}
	if progress != nil {
		progress("applying")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	f.binary = buf.Bytes()
	f.pending = &selfupdate.Info{Order: o.ID, From: f.current, To: o.Version, SHA256: file.SHA256, At: now, Deadline: now.Add(selfupdate.HealthyWithin)}
	return nil
}

func (f *Applier) Pending() (*selfupdate.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pending, nil
}

func (f *Applier) Confirm() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending == nil {
		return false, nil
	}
	f.confirms++
	f.current, f.pending = f.pending.To, nil
	return true, nil
}

// SetPending makes this process the first run of update i.
func (f *Applier) SetPending(i *selfupdate.Info) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = i
}

// Rollback does the launcher's part: the old binary is back.
func (f *Applier) Rollback(reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending != nil {
		f.outcome = &selfupdate.Outcome{Info: *f.pending, Reason: reason}
		f.pending = nil
	}
}

func (f *Applier) Outcome() (*selfupdate.Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.outcome, nil
}

func (f *Applier) Forget() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.outcome = nil
	return nil
}

// Orders are the orders Apply got; Fetched how many downloads it started;
// Confirms how many updates were confirmed; Binary the last one swapped in.
func (f *Applier) Orders() []selfupdate.Order {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]selfupdate.Order(nil), f.orders...)
}

func (f *Applier) Fetched() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetched
}

func (f *Applier) Confirms() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.confirms
}

func (f *Applier) Binary() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.binary
}
