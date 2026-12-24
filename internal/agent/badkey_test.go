package agent

import (
	"errors"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// An auth key that cannot be sent (e.g. pasted with a newline in the middle)
// fails at once instead of being retried forever.
func TestMalformedAuthKeyFailsFast(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: "rla_abc\ndef"}).start(c.clk)
	err := n.wait(2 * time.Second)
	var re *cc.RequestError
	if !errors.As(err, &re) {
		t.Fatalf("Run returned %v, want a RequestError", err)
	}
}
