package pathbind

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/relay"
)

// closingConn is a relay connection the server closes at once with
// reason (a disabled node: the control accepts the WebSocket and closes
// it), or, with deliver, one that brings a packet and then blocks.
type closingConn struct {
	reason  int
	deliver bool
	done    chan struct{}
	once    sync.Once
}

func (c *closingConn) Send([32]byte, []byte) error { return nil }
func (c *closingConn) Recv() ([32]byte, []byte, error) {
	if c.deliver {
		c.deliver = false
		return [32]byte{9}, []byte("x"), nil
	}
	if c.reason != 0 {
		return [32]byte{}, nil, &relay.CloseError{Reason: c.reason}
	}
	<-c.done
	return [32]byte{}, nil, errors.New("closed")
}
func (c *closingConn) Close() error { c.once.Do(func() { close(c.done) }); return nil }

type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logLines) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// TestRelayRefusedIsQuiet: while the
// control refuses the relay (node disabled: closed as denied), the Bind
// says it once and retries at the maximum backoff without logging; when
// the relay takes it back it says so, once.
func TestRelayRefusedIsQuiet(t *testing.T) {
	clk := fake.New(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
	var mu sync.Mutex
	reason, deliver := relay.CloseDenied, false
	dials := make(chan struct{}, 100)
	var log logLines
	b, err := newBind(Config{
		Listen: newInternet().Public(pubA).Listen,
		Clock:  clk,
		Logf:   log.logf,
		Relay: func(context.Context) (relay.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dials <- struct{}{}
			return &closingConn{reason: reason, deliver: deliver, done: make(chan struct{})}, nil
		},
	}, deps{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()

	waitDial := func() {
		t.Helper()
		select {
		case <-dials:
		case <-time.After(5 * time.Second):
			t.Fatal("no redial")
		}
	}
	// Ten minutes refused: one line, about one dial every 15-30 s.
	waitDial()
	for range 20 {
		for {
			clk.Advance(5 * time.Second)
			select {
			case <-dials:
			case <-time.After(20 * time.Millisecond):
				continue
			}
			break
		}
	}
	if n := log.count("refused by the control"); n != 1 {
		t.Fatalf("%d \"refused\" lines, want 1: %q", n, log.lines)
	}
	// The first refusals are retried as a loss (a key rotation is refused
	// for a moment too); then quiet.
	if n := log.count("connection lost"); n != refusedQuiet-1 {
		t.Fatalf("%d \"connection lost\" lines, want %d: %q", n, refusedQuiet-1, log.lines)
	}
	// Enabled again: the next connection brings a packet.
	mu.Lock()
	reason, deliver = 0, true
	mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for log.count("relay: back") == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("never back: %q", log.lines)
		}
		clk.Advance(5 * time.Second)
		time.Sleep(20 * time.Millisecond)
	}
	if n := log.count("relay: back"); n != 1 {
		t.Fatalf("%d \"back\" lines: %q", n, log.lines)
	}
}

// An ordinary loss (not refused) is still logged every time.
func TestRelayLossStillLogged(t *testing.T) {
	clk := fake.New(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
	dials := make(chan struct{}, 100)
	var log logLines
	b, err := newBind(Config{
		Listen: newInternet().Public(pubA).Listen,
		Clock:  clk,
		Logf:   log.logf,
		Relay: func(context.Context) (relay.Conn, error) {
			dials <- struct{}{}
			return &closingConn{reason: relay.CloseIdle, done: make(chan struct{})}, nil
		},
	}, deps{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	for range 3 {
		deadline := time.Now().Add(5 * time.Second)
	wait:
		for {
			select {
			case <-dials:
				break wait
			case <-time.After(20 * time.Millisecond):
			}
			if time.Now().After(deadline) {
				t.Fatal("no redial")
			}
			clk.Advance(time.Second)
		}
	}
	if n := log.count("connection lost"); n < 2 {
		t.Fatalf("%d \"connection lost\" lines, want every loss: %q", n, log.lines)
	}
	if log.count("refused") != 0 {
		t.Fatalf("an idle close called refused: %q", log.lines)
	}
}
