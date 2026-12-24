package netmon

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// M6 stream X (X3): bursts of routing messages → one call per real change
// of the default route; offline and our own routes never call.
func TestMAC_Coalesce(t *testing.T) {
	var mu sync.Mutex
	fp := "en0 via 192.168.1.1 [192.168.1.20/24]"
	set := func(s string) { mu.Lock(); fp = s; mu.Unlock() }
	get := func() string { mu.Lock(); defer mu.Unlock(); return fp }
	var calls atomic.Int64
	events := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- coalesce(ctx, events, get, 20*time.Millisecond, func() { calls.Add(1) }) }()
	burst := func() {
		for range 5 {
			select {
			case events <- struct{}{}:
			default:
			}
			time.Sleep(2 * time.Millisecond)
		}
		time.Sleep(80 * time.Millisecond)
	}
	step := func(what, newFP string, want int64) {
		t.Helper()
		set(newFP)
		burst()
		if got := calls.Load(); got != want {
			t.Fatalf("%s: %d calls, want %d", what, got, want)
		}
	}
	step("our own routes (fingerprint unchanged)", get(), 0)
	step("offline", "", 0)
	step("same network back", "en0 via 192.168.1.1 [192.168.1.20/24]", 0)
	step("hotspot", "en0 via 172.20.10.1 [172.20.10.2/28]", 1)
	step("burst after it, nothing new", "en0 via 172.20.10.1 [172.20.10.2/28]", 1)
	step("ethernet", "en7 via 10.0.0.1 [10.0.0.9/24]", 2)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("returned %v", err)
	}
	ev := make(chan struct{})
	close(ev)
	if err := coalesce(context.Background(), ev, get, time.Millisecond, func() {}); !errors.Is(err, errStopped) {
		t.Fatalf("closed events: %v", err)
	}
}
