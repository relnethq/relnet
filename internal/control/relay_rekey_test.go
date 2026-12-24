package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/relay"
)

// M8 SP5 (spike): the rekey topic goes out before the netmap one and
// round-trips.
func TestSpikeSP5RekeyTopicBeforeNetmap(t *testing.T) {
	var old, new [32]byte
	old[0], new[0] = 1, 2
	ch := &txState{bumps: map[int64]bool{7: true}, evNets: map[int64]bool{}}
	ch.noteRotated("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	ch.noteRekeyed("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	topics := ch.allTopics()
	if len(topics) != 3 || !strings.HasPrefix(topics[0], topicRekey) || topics[1] != "netmap:7" || !strings.HasPrefix(topics[2], topicKick) {
		t.Fatalf("topics %q, want rekey, netmap, kick", topics)
	}
	kind, arg, _ := strings.Cut(topics[0], ":")
	if kind+":" != topicRekey {
		t.Fatalf("kind %q", kind)
	}
	got := parseRekeyTopic(arg)
	if len(got) != 1 || got[0][0] != old || got[0][1] != new {
		t.Fatalf("parse %q = %v", arg, got)
	}
	for _, bad := range []string{"", "x", "AQ==>AQ==", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
		if parseRekeyTopic(bad) != nil {
			t.Fatalf("parse %q: not nil", bad)
		}
	}
}

// The rekey across the relay mesh (PostgreSQL): x is connected to one
// instance, y to another and the rotation comes in through the third. x
// and y keep their connections over 20 rotations, and packets flow both
// ways with each new key.
func TestSpikeSP5RekeyMeshPG(t *testing.T) {
	ns, _, key := meshStart(t, []string{"a", "b", "c"}, []bool{true, true, true})
	meshUp(t, ns...)
	reg := &cc.Client{BaseURL: ns[0].url, Token: key}
	x, y := haRegister(t, reg, "x"), haRegister(t, reg, "y")
	xc, err := haDial(ns[0].url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer xc.Close()
	yc, err := haDial(ns[1].url, y, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer yc.Close()

	var target atomic.Pointer[[32]byte] // x's key as y knows it
	target.Store(&x.wg)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			_ = xc.Send(y.wg, []byte("x"))
			_ = yc.Send(*target.Load(), target.Load()[:])
		}
	}()
	atY, atX := make(chan [32]byte, 4096), make(chan [32]byte, 4096)
	closed := make(chan error, 2)
	go func() {
		for {
			src, _, err := yc.Recv()
			if err != nil {
				closed <- fmt.Errorf("y: %w", err)
				return
			}
			atY <- src
		}
	}()
	go func() {
		for {
			_, p, err := xc.Recv()
			if err != nil {
				closed <- fmt.Errorf("x: %w", err)
				return
			}
			atX <- [32]byte(p)
		}
	}()
	// wait is how long until k comes out of ch.
	wait := func(ch chan [32]byte, k [32]byte) time.Duration {
		t.Helper()
		start, end := time.Now(), time.After(5*time.Second)
		for {
			select {
			case got := <-ch:
				if got == k {
					return time.Since(start)
				}
			case err := <-closed:
				t.Fatalf("a connection closed during the rotation: %v", err)
			case <-end:
				t.Fatal("no packet with the new key in 5s")
			}
		}
	}
	wait(atY, x.wg)
	wait(atX, x.wg)
	var worst time.Duration
	for i := range 20 {
		var next [32]byte
		_, _ = rand.Read(next[:])
		pub := base64.StdEncoding.EncodeToString(next[:])
		r, err := (&cc.Client{BaseURL: ns[2].url, Token: x.key}).RotateSelf(context.Background(), cc.SelfRotate{PublicKey: pub}, "spike-"+strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		x.key = r.NodeKey
		target.Store(&next)
		worst = max(worst, wait(atY, next)+wait(atX, next))
	}
	t.Logf("SP5 mesh: 20 rotations, 0 closes, both ways back at most %s after the answer", worst.Round(time.Millisecond))
}

// rkyMove swaps the WireGuard key of p in the database without any bus
// topic: a rotation committed whose rekey topic has not arrived.
func rkyMove(t *testing.T, n *haNode, p haPeer) (next [32]byte) {
	t.Helper()
	_, _ = rand.Read(next[:])
	ctx := context.Background()
	if _, err := n.db.ExecContext(ctx, `UPDATE nodes SET public_key = ? WHERE public_key = ?`,
		base64.StdEncoding.EncodeToString(next[:]), base64.StdEncoding.EncodeToString(p.wg[:])); err != nil {
		t.Fatal(err)
	}
	if _, err := n.db.ExecContext(ctx, `UPDATE networks SET version = version + 1`); err != nil {
		t.Fatal(err)
	}
	return next
}

func rkyStart(t *testing.T) (n *haNode, x, y haPeer) {
	t.Helper()
	n = haStart(t, filepath.Join(t.TempDir(), "c.db"), Config{InstanceID: "solo", Relay: RelayConfig{Enabled: true}}, true)
	adm := haBootstrap(t, n)
	ctx := context.Background()
	if _, err := adm.CreateNetworkWith(ctx, cc.NetworkCreate{Name: "lab", Policy: "open"}); err != nil {
		t.Fatal(err)
	}
	ak, err := adm.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	reg := &cc.Client{BaseURL: n.url, Token: ak.Key}
	return n, haRegister(t, reg, "x"), haRegister(t, reg, "y")
}

// The window between the commit and Rekey: the connection's refresh no
// longer finds the old key. It must look the node up by ID and go on with
// its current key, not close the connection.
func TestRKY_RefreshBetweenCommitAndRekey(t *testing.T) {
	n, x, y := rkyStart(t)
	xc, err := haDial(n.url, x, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer xc.Close()
	yc, err := haDial(n.url, y, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer yc.Close()
	haPass(t, xc, yc, y.wg, x.wg)
	next := rkyMove(t, n, x)
	n.s.notify.wakeAll()
	moved, closed := make(chan struct{}), make(chan error, 1)
	go func() { // one reader: a timed-out Recv must not swallow the packet
		if _, _, err := xc.Recv(); err != nil {
			closed <- err
			return
		}
		close(moved)
	}()
	for end := time.After(5 * time.Second); ; {
		_ = yc.Send(next, []byte("n"))
		select {
		case <-moved:
			return
		case err := <-closed:
			t.Fatalf("x's connection closed: %v", err)
		case <-end:
			t.Fatal("x did not move to its new key in 5s")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// A node that dials with its new key after the commit but before the map
// change wakes this instance: the cached visibility does not have the key
// yet, and it must be read again instead of closing the connection.
func TestRKY_DialBeforeNetmapWake(t *testing.T) {
	n, x, y := rkyStart(t)
	yc, err := haDial(n.url, y, 3*time.Second) // fills the cache
	if err != nil {
		t.Fatal(err)
	}
	defer yc.Close()
	old := x.wg
	x.wg = rkyMove(t, n, x)
	var id relay.Identity
	ctx := context.Background()
	if err := n.db.QueryRowContext(ctx, `SELECT id, network_pk FROM nodes WHERE public_key = ?`,
		base64.StdEncoding.EncodeToString(x.wg[:])).Scan(&id.NodeID, &id.NetPK); err != nil {
		t.Fatal(err)
	}
	id.WGKey = x.wg
	cur, peers, err := relayAuth{n.s}.PeersOf(ctx, id)
	if err != nil || cur != x.wg || !peers[y.wg] {
		t.Fatalf("PeersOf with a stale cache: cur %x peers %d err %v", cur[:4], len(peers), err)
	}
	// Never backwards: the key is the database's, not the cache's.
	id.WGKey = old
	if cur, _, err := (relayAuth{n.s}).PeersOf(ctx, id); err != nil || cur != x.wg {
		t.Fatalf("PeersOf the old key: cur %x err %v", cur[:4], err)
	}
	if _, err := n.db.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id.NodeID); err != nil {
		t.Fatal(err)
	}
	n.s.notify.wakeAll()
	if _, _, err := (relayAuth{n.s}).PeersOf(ctx, id); err == nil {
		t.Fatal("PeersOf a deleted node: no error")
	}
}
