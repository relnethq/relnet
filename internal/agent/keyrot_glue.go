package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/wg"
)

// Key rotation of the agent (stream K, PROTOCOL-M4
// "Rotation"). Signatures frozen in run.go; bodies are K's. The credential
// changes only through a.setNodeKey.
//
// The rotating node: keyRotOnMap sees key.rotate and starts a goroutine
// that makes the new key pair, saves it as NextPrivateKey, and calls
// POST /v1/self/rotate (retrying network errors with the same
// Idempotency-Key). The switch itself (a.setNodeKey + WireGuard's new
// private key) must happen on the loop goroutine; the only hook the loop
// calls besides keyRotOnMap is keyStatus (from publish, on every wake), so
// the goroutine pokes the loop and keyStatus runs keyRotStep first.
//
// The gap (bound: < 3 s in every case, relay included, with peers
// that learn the new key late). A rotation resets every session of the
// node (H14), and a handshake that the other end rejects (it does not know
// the new key yet) is only retried by WireGuard after REKEY_TIMEOUT (5 s):
// that was SP3's 5.2 s. So once the switch is done, both ends make sure
// the new pair gets a session without waiting for WireGuard's retry
// (keyRotWatch): the end with the lower public key re-adds the peer to
// WireGuard every bounceEvery until a handshake happens, and a re-added
// peer handshakes at once (the same "lower key starts" rule as
// wg.deferKeepalives, so the two ends do not collide). The rotating node
// watches all its peers; a peer watches the node whose key changed in its
// map. Measured in keyrot_test.go (netsim + relay, both directions).
//
// M7 integration (H16, TestM4bRotateRelay): a bounce throws away whatever
// session the pair was building. When the other end starts the handshake
// itself (it has data for us) we answer it as responder, and WireGuard
// only counts that as a handshake once the first data packet arrives: a
// bounce in between threw the new session away while the other end
// already used it, and its packets were lost until the next one (seconds
// over a slow relay, enough for TCP to back off for tens of seconds). So
// a pair is only bounced after bounceEvery without anything from the peer
// (its rx counter: handshake messages count, and so do the last packets of
// the old session while the peer has not learnt our new key: it is busy
// and will start the handshake itself), and at most maxBounces times.

const (
	// bounceEvery is how often the watching end restarts the handshake of
	// a pair that has no session with the new key yet.
	bounceEvery = 600 * time.Millisecond
	// firstBounce (M8 SP5) is when the first one comes: the relay keeps
	// the rotating node's connection now (relay.Server.Rekey), so the new
	// key is reachable as soon as the peers' maps have it.
	firstBounce = 150 * time.Millisecond
	// watchFor bounds that: a peer that is gone is not retried forever.
	watchFor = 20 * time.Second
	// watchTick is how often the loop checks the watched pairs.
	watchTick = 150 * time.Millisecond
	// rotateRetryAfter is how long a failed rotation waits before the map's
	// key.rotate may start another one.
	rotateRetryAfter = time.Minute
	// maxBounces bounds the bounces of one watched pair: afterwards
	// WireGuard's own retries take over.
	maxBounces = 8
)

// krState is the agent's key rotation state (agent.krs).
type krState struct {
	mu        sync.Mutex
	rotating  bool       // a rotation goroutine runs
	failedAt  time.Time  // last rotation that failed (clock time)
	done      *krDone    // POST answered: switch on the loop
	refused   bool       // POST refused: forget NextPrivateKey on the loop
	fresh     *cc.NetMap // map fetched after the switch, for the loop
	expiresAt *time.Time // the last map's key.expires_at
	rotatedAt *time.Time
	selfAsked bool          // GET /v1/self for key_rotated_at started
	retryNow  chan struct{} // cut a POST retry's backoff short (keyRotSeenCommitted)

	// loop goroutine only
	stepping bool
	peerKeys map[string][32]byte // peer ID → key in the last map
	watch    map[[32]byte]*krWatch
	ticking  bool
}

type krDone struct {
	nodeKey, priv string
	node          cc.Node
}

// krWatch is a pair whose session must come back after a key change.
type krWatch struct {
	since      time.Time // real time of the change
	lastBounce time.Time
	lower      bool // we have the lower public key: we restart the handshake
	// rx is the peer's rx counter when last looked at (rxKnown); lastRx
	// when it last grew. A bounce re-adds the peer, which starts at 0.
	rx      uint64
	rxKnown bool
	lastRx  time.Time
	bounces int
	start   bool // watched since the agent started, not after a key change
}

// every is how long w waits for its next bounce. At start it doubles each
// time: on a slow path (or a loaded machine) a handshake takes longer than
// bounceEvery, and a steady pace would throw away every one of them just
// before its answer. watchFor ends it (0.15, 0.75, 2, 4.4, 9 s...).
func (w *krWatch) every() time.Duration {
	if w.start && w.bounces > 1 {
		return bounceEvery << (w.bounces - 1)
	}
	return bounceEvery
}

func (a *agent) kr() *krState { return &a.krs }

// rotIdempotencyKey is the Idempotency-Key of the rotation to pub (base64).
func rotIdempotencyKey(pub string) string {
	h := sha256.Sum256([]byte(pub))
	return "rot-" + base64.StdEncoding.EncodeToString(h[:])[:16]
}

func krB64(k []byte) string { return base64.StdEncoding.EncodeToString(k) }

// keyRotOnMap rotates the node's keys when m.Key.Rotate says so (new key
// pair from Deps.KeyGen, NextPrivateKey saved first, POST /v1/self/rotate,
// a.setNodeKey, reconcile). Must not block the loop.
func (a *agent) keyRotOnMap(ctx context.Context, m *cc.NetMap) {
	k := a.kr()
	k.mu.Lock()
	k.expiresAt = m.Key.ExpiresAt
	askSelf := !k.selfAsked
	k.selfAsked = true
	start := m.Key.Rotate && !k.rotating && k.done == nil && a.st.NextPrivateKey == "" &&
		m.Self.PublicKey == krB64(a.id.PublicKey[:]) && // not a map from before our own rotation
		(k.failedAt.IsZero() || a.clk.Now().Sub(k.failedAt) >= rotateRetryAfter)
	if start {
		k.rotating = true
	}
	k.mu.Unlock()
	a.keyRotPeers(m)
	if askSelf {
		go a.keyRotLearnSelf(ctx)
	}
	if start {
		a.keyRotStart(ctx)
	}
}

// keyRotStart is steps 1 and 2: the next key is on disk (and in a.st)
// before the server hears of it; the POST runs in its own goroutine.
func (a *agent) keyRotStart(ctx context.Context) {
	k := a.kr()
	fail := func(format string, args ...any) {
		a.logf("relnet: key rotation: "+format, args...)
		k.mu.Lock()
		k.rotating, k.failedAt = false, a.clk.Now()
		k.mu.Unlock()
	}
	priv, err := a.keyGen()
	if err != nil {
		fail("new key: %v", err)
		return
	}
	st := *a.st
	st.NextPrivateKey = krB64(priv.Bytes())
	if err := SaveState(a.dir, &st); err != nil {
		fail("save state: %v", err)
		return
	}
	*a.st = st
	go a.keyRotRun(ctx, krB64(priv.PublicKey().Bytes()), st.NextPrivateKey)
}

// keyRotLearnSelf reads key_rotated_at once for relnet status.
func (a *agent) keyRotLearnSelf(ctx context.Context) {
	n, err := a.client.Self(ctx)
	if err != nil {
		return
	}
	k := a.kr()
	k.mu.Lock()
	if k.rotatedAt == nil {
		k.rotatedAt = n.KeyRotatedAt
	}
	k.mu.Unlock()
}

// keyRotRun is step 2, POST /v1/self/rotate (its own goroutine), retried
// with the same Idempotency-Key until it is answered.
func (a *agent) keyRotRun(ctx context.Context, pub, next string) {
	k := a.kr()
	var resp *cc.RegisterResponse
	err := a.keyRotRetry(ctx, func() (err error) {
		resp, err = a.client.RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, rotIdempotencyKey(pub))
		return err
	})
	if ctx.Err() != nil {
		return // NextPrivateKey stays: keyRotResume finishes or discards it
	}
	k.mu.Lock()
	if err != nil {
		// Refused: no rotation happened.
		a.logf("relnet: key rotation: %v", redactErr(err))
		k.refused, k.rotating, k.failedAt = true, false, a.clk.Now()
	} else {
		k.done = &krDone{nodeKey: resp.NodeKey, priv: next, node: resp.Node}
	}
	k.mu.Unlock()
	a.poke()
}

// keyRotRetry runs f until it succeeds, ctx ends or it fails with an API
// error (network errors and 5xx are retried).
func (a *agent) keyRotRetry(ctx context.Context, f func() error) error {
	k := a.kr()
	k.mu.Lock()
	if k.retryNow == nil {
		k.retryNow = make(chan struct{}, 1)
	}
	retryNow := k.retryNow
	k.mu.Unlock()
	var b backoff
	for {
		err := f()
		var ce *cc.Error
		var re *cc.RequestError
		if err == nil || (errors.As(err, &ce) && ce.Status < 500) || errors.As(err, &re) || ctx.Err() != nil {
			return err
		}
		wait := b.next()
		a.logf("relnet: key rotation: %v (retrying in %s)", redactErr(err), wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.clk.After(wait):
		case <-retryNow:
		}
	}
}

// keyRotSeenCommitted is called with a map the agent rejected: if its self
// already has the public key of the rotation in flight, the server
// committed it and only the answer was lost, so the POST is repeated now
// (a replay with the same Idempotency-Key) instead of after its backoff.
func (a *agent) keyRotSeenCommitted(m *cc.NetMap) {
	if a.st == nil || a.st.NextPrivateKey == "" {
		return
	}
	b, err := base64.StdEncoding.DecodeString(a.st.NextPrivateKey)
	if err != nil {
		return
	}
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil || m.Self.PublicKey != krB64(priv.PublicKey().Bytes()) {
		return
	}
	k := a.kr()
	k.mu.Lock()
	ch := k.retryNow
	k.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (a *agent) keyGen() (*ecdh.PrivateKey, error) {
	if a.d.KeyGen != nil {
		return a.d.KeyGen()
	}
	return newPrivateKey()
}

// keyRotStep runs on the loop goroutine (from keyStatus): it switches to
// a rotation the server confirmed, applies the map fetched afterwards and
// keeps the watched pairs' handshakes going.
func (a *agent) keyRotStep() {
	k := a.kr()
	if k.stepping || a.dp == nil {
		return
	}
	k.stepping = true
	defer func() { k.stepping = false }()
	k.mu.Lock()
	done, fresh, refused := k.done, k.fresh, k.refused
	k.done, k.fresh, k.refused = nil, nil, false
	k.mu.Unlock()
	if refused {
		if err := a.keyRotDiscard(); err != nil {
			a.logf("relnet: key rotation: %v", err)
		}
	}
	if done != nil {
		a.keyRotSwitch(done)
	}
	// The map fetched after the switch, unless the poll already brought
	// one as new. (This may run inside onMap's reconcile; onMap copes.)
	if fresh != nil && (a.m == nil || fresh.Version > a.m.Version) {
		a.onMap(fresh)
	}
	a.keyRotWatch()
}

// keyRotSwitch is step 3: the new credential and private key everywhere.
func (a *agent) keyRotSwitch(d *krDone) {
	k := a.kr()
	if err := a.setNodeKey(d.nodeKey, d.priv); err != nil {
		// The server has the new key; NextPrivateKey is on disk, so a
		// restart finishes it (keyRotResume). Try again on the next wake.
		a.logf("relnet: key rotation: %v", err)
		k.mu.Lock()
		k.done = d
		k.mu.Unlock()
		return
	}
	k.mu.Lock()
	k.rotating, k.rotatedAt = false, d.node.KeyRotatedAt
	if d.node.KeyExpiresAt != nil {
		k.expiresAt = d.node.KeyExpiresAt
	}
	k.mu.Unlock()
	a.logf("relnet: rotated this node's keys (public key %s)", d.node.PublicKey)
	// The current map with our new key: WireGuard switches now, not when
	// the server's next map arrives. Every session of the node restarts.
	if a.m != nil {
		m := *a.m
		m.Self.PublicKey = krB64(a.id.PublicKey[:])
		a.m = &m
	}
	a.keyRotWatchAll()
	a.reconcile()
	// The authoritative map, fetched with the new key (which also commits
	// the rotation on the server).
	go func() {
		ctx, cancel := context.WithTimeout(a.ctx, pollSlack)
		defer cancel()
		m, err := a.client.NetMap(ctx, -1, 0)
		if err != nil || m == nil {
			return
		}
		k.mu.Lock()
		k.fresh = m
		k.mu.Unlock()
		a.poke()
	}()
}

// keyRotWatchAll watches every peer that had a session: our key changed.
func (a *agent) keyRotWatchAll() {
	if a.cfg == nil {
		return
	}
	live := a.liveSessions()
	for _, p := range a.cfg.Peers {
		if live[p.PublicKey] {
			a.keyRotWatchPeer(p.PublicKey, false)
		}
	}
}

// keyRotPeers watches the peers whose key changed in m (same node ID).
func (a *agent) keyRotPeers(m *cc.NetMap) {
	k := a.kr()
	prev := k.peerKeys
	if prev == nil {
		defer a.keyRotWatchStart()
	}
	k.peerKeys = make(map[string][32]byte, len(m.Peers))
	for _, p := range m.Peers {
		key, err := parseKey(p.PublicKey)
		if err != nil {
			continue
		}
		k.peerKeys[p.ID] = key
		// (Whether the old key had a session cannot be told any more: the
		// map was already applied. A watch is cheap and ends by itself.)
		if old, ok := prev[p.ID]; ok && old != key {
			a.keyRotWatchPeer(key, true)
		}
	}
}

// keyRotWatchStart (M8 K2, spike SP2 §7.5) watches every peer of the first
// map: without it 1 in 8 restarts took 5-11 s to get its sessions back.
// A restarted agent has a new probe key. Until its peers have it (login
// clears the old one, publishProbeKey sends the new one once the dataplane
// is up) they hold this node as a legacy peer and their Bind drops what
// comes from it through the relay, the first handshake initiation included;
// WireGuard only repeats it after 5 s. So the handshake is restarted
// until there is one. Peers without a probe key in this map too: they may
// be starting at the same time. Only with NAT traversal: kernel WireGuard
// does not go through that.
func (a *agent) keyRotWatchStart() {
	if a.trav == nil || a.cfg == nil {
		return
	}
	k := a.kr()
	for _, p := range a.cfg.Peers {
		a.keyRotWatchPeer(p.PublicKey, true)
		k.watch[p.PublicKey].start = true
	}
}

// liveSessions are the peers with a handshake in the last handshakeFresh.
func (a *agent) liveSessions() map[[32]byte]bool {
	out := map[[32]byte]bool{}
	st, err := a.dp.Dev.Status()
	if err != nil {
		return out
	}
	now := time.Now()
	for _, p := range st {
		if !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) < handshakeFresh {
			out[p.PublicKey] = true
		}
	}
	return out
}

// keyRotWatchPeer watches key. M8 SP5: the end that learnt the other's new
// key from its map (learnt) always bounces, whichever key is lower, and
// soon (firstBounce): both ends have each other's keys by then (the
// rotation committed before the map went out). The rotating node only
// bounces as in M7 (lower key, after bounceEvery), for peers that are
// still M7 agents: its early initiations reach peers that do not know its
// new key yet.
func (a *agent) keyRotWatchPeer(key [32]byte, learnt bool) {
	k := a.kr()
	if k.watch == nil {
		k.watch = map[[32]byte]*krWatch{}
	}
	now := time.Now()
	w := &krWatch{since: now, lastBounce: now, lower: learnt || bytes.Compare(a.id.PublicKey[:], key[:]) < 0}
	if learnt {
		w.lastBounce = now.Add(firstBounce - bounceEvery)
	}
	k.watch[key] = w
	a.keyRotTick()
}

// keyRotTick pokes the loop every watchTick (real time: WireGuard's
// handshakes are) while pairs are watched.
func (a *agent) keyRotTick() {
	k := a.kr()
	if k.ticking || len(k.watch) == 0 {
		return
	}
	k.ticking = true
	time.AfterFunc(watchTick, func() {
		if a.ctx.Err() == nil {
			a.poke()
		}
	})
}

// keyRotWatch checks the watched pairs: a handshake since the change ends
// the watch; the lower end restarts the handshake every bounceEvery by
// re-adding the peer to WireGuard (a new peer handshakes at once, instead
// of after WireGuard's 5 s retry).
func (a *agent) keyRotWatch() {
	k := a.kr()
	k.ticking = false
	if len(k.watch) == 0 || a.cfg == nil {
		return
	}
	st, err := a.dp.Dev.Status()
	if err != nil {
		return
	}
	hs := map[[32]byte]time.Time{}
	rx := map[[32]byte]uint64{}
	for _, p := range st {
		hs[p.PublicKey], rx[p.PublicKey] = p.LastHandshake, p.RxBytes
	}
	now := time.Now()
	var bounce [][32]byte
	for key, w := range k.watch {
		_, configured := hs[key]
		answered := w.rxKnown && rx[key] > w.rx
		w.rx, w.rxKnown = rx[key], configured
		if answered {
			w.lastRx = now
		}
		switch {
		case hs[key].After(w.since):
			delete(k.watch, key)
		case !configured && !slices.ContainsFunc(a.cfg.Peers, func(p wg.Peer) bool { return p.PublicKey == key }):
			delete(k.watch, key) // not a peer any more
		case now.Sub(w.since) > watchFor:
			delete(k.watch, key)
			if !w.start { // at start it is just a peer that is off
				a.logf("relnet: no handshake with peer %s %s after a key change", krB64(key[:]), watchFor)
			}
		case w.lower && (w.start || w.bounces < maxBounces) && now.Sub(w.lastBounce) >= w.every() && now.Sub(w.lastRx) >= bounceEvery:
			w.lastBounce = now
			w.bounces++
			w.rx = 0 // re-added: its counters start over
			bounce = append(bounce, key)
		}
	}
	if len(bounce) > 0 {
		a.keyRotBounce(bounce)
	}
	a.keyRotTick()
}

// keyRotBounce removes peers from WireGuard and adds them back as they are
// in a.cfg.
func (a *agent) keyRotBounce(keys [][32]byte) {
	want := *a.cfg
	without := want
	without.Peers = slices.DeleteFunc(slices.Clone(want.Peers), func(p wg.Peer) bool { return slices.Contains(keys, p.PublicKey) })
	if err := a.dp.Dev.Apply(without); err != nil {
		a.logf("relnet: wireguard: %v", err)
		a.cfg = nil // reconcile applies want again
		return
	}
	if err := a.dp.Dev.Apply(want); err != nil {
		a.logf("relnet: wireguard: %v", err)
		a.cfg = nil
	}
}

// keyRotResume finishes or discards a rotation a crash interrupted
// (State.NextPrivateKey set): GET /v1/self; if the server already has the
// next public key, replay the rotation with the same Idempotency-Key.
func (a *agent) keyRotResume(ctx context.Context) error {
	next := a.st.NextPrivateKey
	b, err := base64.StdEncoding.DecodeString(next)
	var priv *ecdh.PrivateKey
	if err == nil && len(b) == 32 {
		priv, err = ecdh.X25519().NewPrivateKey(b)
	}
	if err != nil || priv == nil {
		a.logf("relnet: key rotation: discarding an unreadable next key")
		return a.keyRotDiscard()
	}
	pub := krB64(priv.PublicKey().Bytes())
	var node *cc.Node
	err = a.retry(ctx, "key rotation", func() (err error) {
		node, err = a.client.Self(ctx)
		return err
	})
	switch {
	case isCode(err, codeKeyReused):
		return ErrKeyReused
	case isStatus(err, http.StatusUnauthorized):
		return ErrKicked
	case err != nil:
		return fmt.Errorf("key rotation: %w", err)
	}
	if node.PublicKey != pub {
		// The server never took it: the old keys are still the ones.
		a.logf("relnet: key rotation: the interrupted rotation did not happen; keeping the current keys")
		return a.keyRotDiscard()
	}
	var resp *cc.RegisterResponse
	err = a.retry(ctx, "key rotation", func() (err error) {
		resp, err = a.client.RotateSelf(ctx, cc.SelfRotate{PublicKey: pub}, rotIdempotencyKey(pub))
		return err
	})
	switch {
	case isCode(err, codeKeyReused):
		return ErrKeyReused
	case err != nil:
		return fmt.Errorf("key rotation: the server has this node's next key but did not give its node key again: %w", err)
	}
	if err := a.setNodeKey(resp.NodeKey, next); err != nil {
		return err
	}
	k := a.kr()
	k.mu.Lock()
	k.rotatedAt = resp.Node.KeyRotatedAt
	k.mu.Unlock()
	a.logf("relnet: finished an interrupted key rotation (public key %s)", pub)
	return nil
}

// keyRotDiscard drops NextPrivateKey from the state.
func (a *agent) keyRotDiscard() error {
	st := *a.st
	st.NextPrivateKey = ""
	if err := SaveState(a.dir, &st); err != nil {
		return fmt.Errorf("save state: %w", err)
	}
	*a.st = st
	return nil
}

// keyStatus is status.json's key block. It runs on the loop goroutine on
// every publish, which is also where a finished rotation is switched to
// (keyRotStep; see the top of this file).
func (a *agent) keyStatus() *StatusKey {
	a.keyRotStep()
	k := a.kr()
	k.mu.Lock()
	defer k.mu.Unlock()
	// The map in force (publish may run before keyRotOnMap saw it).
	if a.m != nil {
		k.expiresAt = a.m.Key.ExpiresAt
	}
	if k.expiresAt == nil && k.rotatedAt == nil {
		return nil
	}
	s := &StatusKey{RotatedAt: k.rotatedAt, ExpiresAt: k.expiresAt}
	if k.expiresAt != nil && !k.expiresAt.After(a.clk.Now()) {
		s.Expired = true
	}
	return s
}
