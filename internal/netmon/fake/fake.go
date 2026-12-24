// Package fake is a netmon.WatchFunc a test drives: Change makes every
// running Watch call its changed func.
//
// Frozen in M6 F0.
package fake

import (
	"context"
	"sync"

	"relnet/internal/netmon"
)

// Monitor hands out Watch; the zero value is ready. If Err is set, Watch
// returns it at once (could not watch).
type Monitor struct {
	Err error

	mu       sync.Mutex
	watchers map[int]func()
	next     int
	started  int
}

// Watch is a netmon.WatchFunc.
func (m *Monitor) Watch(ctx context.Context, changed func()) error {
	m.mu.Lock()
	m.started++
	if m.Err != nil {
		m.mu.Unlock()
		return m.Err
	}
	if m.watchers == nil {
		m.watchers = map[int]func(){}
	}
	id := m.next
	m.next++
	ch := make(chan struct{}, 1)
	m.watchers[id] = func() {
		select {
		case ch <- struct{}{}:
		default: // coalesced
		}
	}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.watchers, id)
		m.mu.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
			changed()
		}
	}
}

var _ netmon.WatchFunc = (*Monitor)(nil).Watch

// Change signals a network change to every running Watch.
func (m *Monitor) Change() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.watchers {
		f()
	}
}

// Running is how many Watch calls are running now; Started how many were
// made.
func (m *Monitor) Running() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.watchers)
}

// Started is how many Watch calls were made.
func (m *Monitor) Started() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.started
}
