package e2e

import (
	"context"
	"testing"
)

// M2a ping (F0 + A1 + B1 + C1): agents configured only through the control
// API talk over real WireGuard, and removing a node cuts it off.

// TestM2aMeshTCP: three agents in an open network reach each other over TCP
// in every direction.
func TestM2aMeshTCP(t *testing.T) {
	e := newControl(t)
	e.network("lab", "open")
	key := e.authKey("lab")
	a, b, c := e.up("a", key), e.up("b", key), e.up("c", key)
	for _, n := range []*node{a, b, c} {
		n.listen(8080)
	}
	a.connect(b, 8080)
	b.connect(a, 8080)
	a.connect(c, 8080)
	c.connect(b, 8080)
}

// TestM2aDeleteCutsTraffic: DELETE of node b cuts an open a→b connection in
// under 2 s, and b's agent stops (it is no longer a member).
func TestM2aDeleteCutsTraffic(t *testing.T) {
	e := newControl(t)
	e.network("lab", "open")
	key := e.authKey("lab")
	a, b := e.up("a", key), e.up("b", key)
	b.listen(8080)
	conn := a.connect(b, 8080)

	if err := e.admin.DeleteNode(context.Background(), "lab", e.nodeID("lab", "b")); err != nil {
		t.Fatal(err)
	}
	waitCut(t, conn, "DELETE b")
	a.eventuallyBlocked(b, 8080)
	if err := b.waitExit(); err == nil {
		t.Error("b's agent.Run returned nil after its node was deleted, want the kicked error (exit code 3)")
	}
}
