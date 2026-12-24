// Package fake is a manual clock for tests. Time only moves on Advance/Set,
// which fire every timer that became due, in deadline order.
//
// Frozen in M2 F0.
package fake

import (
	"sort"
	"sync"
	"time"

	"relnet/internal/clock"
)

var _ clock.Clock = (*Clock)(nil)

// Clock is a fake clock.Clock. The zero value is not usable; call New.
type Clock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*timer
	nextID  int
	changed chan struct{} // closed and replaced when the set of timers changes
}

type timer struct {
	id int
	at time.Time
	f  func()         // AfterFunc
	ch chan time.Time // After
}

// New returns a fake clock set to t.
func New(t time.Time) *Clock { return &Clock{now: t, changed: make(chan struct{})} }

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After returns a channel (buffered, 1) that receives the fake time once the
// clock has been advanced by at least d.
func (c *Clock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.add(d, nil, ch)
	return ch
}

// AfterFunc runs f synchronously inside the Advance/Set call that makes it
// due (never while the clock's lock is held, so f may use the clock).
func (c *Clock) AfterFunc(d time.Duration, f func()) func() bool {
	id := c.add(d, f, nil)
	return func() bool { return c.remove(id) }
}

func (c *Clock) add(d time.Duration, f func(), ch chan time.Time) int {
	c.mu.Lock()
	c.nextID++
	t := &timer{id: c.nextID, at: c.now.Add(d), f: f, ch: ch}
	c.timers = append(c.timers, t)
	c.signalLocked()
	c.mu.Unlock()
	if d <= 0 {
		c.Advance(0)
	}
	return t.id
}

func (c *Clock) remove(id int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, t := range c.timers {
		if t.id == id {
			c.timers = append(c.timers[:i], c.timers[i+1:]...)
			c.signalLocked()
			return true
		}
	}
	return false
}

func (c *Clock) signalLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// Advance moves the clock forward by d, firing due timers in deadline order.
// While a timer fires, Now returns its deadline. Timers created by a
// callback that fall inside the window fire too.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	target := c.now.Add(d)
	c.mu.Unlock()
	c.advanceTo(target)
}

// Set moves the clock to t (never backwards), firing due timers.
func (c *Clock) Set(t time.Time) { c.advanceTo(t) }

func (c *Clock) advanceTo(target time.Time) {
	for {
		c.mu.Lock()
		sort.SliceStable(c.timers, func(i, j int) bool { return c.timers[i].at.Before(c.timers[j].at) })
		if len(c.timers) == 0 || c.timers[0].at.After(target) {
			if target.After(c.now) {
				c.now = target
			}
			c.mu.Unlock()
			return
		}
		t := c.timers[0]
		c.timers = c.timers[1:]
		if t.at.After(c.now) {
			c.now = t.at
		}
		now := c.now
		c.signalLocked()
		c.mu.Unlock()
		if t.f != nil {
			t.f()
		} else {
			t.ch <- now
		}
	}
}

// Timers returns the number of pending timers.
func (c *Clock) Timers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

// BlockUntil waits (in real time, up to timeout) until at least n timers are
// pending, so a test can Advance only after the code under test armed its
// timer. It reports whether that happened.
func (c *Clock) BlockUntil(n int, timeout time.Duration) bool {
	deadline := time.After(timeout)
	for {
		c.mu.Lock()
		ok, ch := len(c.timers) >= n, c.changed
		c.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-ch:
		case <-deadline:
			return false
		}
	}
}
