package fake

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMonitor(t *testing.T) {
	var m Monitor
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan struct{}, 10)
	done := make(chan error, 1)
	go func() { done <- m.Watch(ctx, func() { got <- struct{}{} }) }()
	for m.Running() != 1 {
		time.Sleep(time.Millisecond)
	}
	m.Change()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("changed not called")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Watch returned %v", err)
	}
	if m.Running() != 0 || m.Started() != 1 {
		t.Fatalf("running %d started %d", m.Running(), m.Started())
	}
	m.Err = errors.New("no routing socket")
	if err := m.Watch(context.Background(), func() {}); err != m.Err {
		t.Fatalf("Err not returned: %v", err)
	}
}
