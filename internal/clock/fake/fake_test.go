package fake

import (
	"testing"
	"time"
)

func TestAdvanceFiresInOrder(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := New(start)
	var got []time.Duration
	c.AfterFunc(2*time.Second, func() { got = append(got, c.Now().Sub(start)) })
	c.AfterFunc(1*time.Second, func() {
		got = append(got, c.Now().Sub(start))
		c.AfterFunc(500*time.Millisecond, func() { got = append(got, c.Now().Sub(start)) })
	})
	stop := c.AfterFunc(10*time.Second, func() { t.Error("stopped timer fired") })
	ch := c.After(3 * time.Second)

	c.Advance(2 * time.Second)
	if len(got) != 3 || got[0] != time.Second || got[1] != 1500*time.Millisecond || got[2] != 2*time.Second {
		t.Fatalf("fired %v", got)
	}
	select {
	case <-ch:
		t.Fatal("After fired early")
	default:
	}
	if !stop() || stop() {
		t.Fatal("stop semantics")
	}
	c.Advance(time.Hour)
	if v := <-ch; !v.Equal(start.Add(3 * time.Second)) {
		t.Fatalf("After delivered %v", v)
	}
	if !c.Now().Equal(start.Add(2*time.Second + time.Hour)) {
		t.Fatalf("now %v", c.Now())
	}
}

func TestBlockUntil(t *testing.T) {
	c := New(time.Now())
	go func() { time.Sleep(10 * time.Millisecond); c.After(time.Second) }()
	if !c.BlockUntil(1, 2*time.Second) {
		t.Fatal("timer never armed")
	}
	if c.BlockUntil(2, 20*time.Millisecond) {
		t.Fatal("phantom timer")
	}
}
