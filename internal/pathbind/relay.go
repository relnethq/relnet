package pathbind

import (
	"errors"
	"math/rand/v2"
	"net"
	"slices"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"relnet/internal/relay"
)

const (
	relayInLen = 1024 // relay packets waiting for wireguard-go (drop-tail)

	// While the relay is not up, up to queueLen packets per peer wait for
	// it, for at most queueAge (PROTOCOL-M3 §3.4).
	queueLen = 8
	queueAge = 2 * time.Second

	// Reconnection backoff: backoffMin doubling up to backoffMax, with
	// jitter; reset after a connection that lasted backoffReset.
	backoffMin   = 100 * time.Millisecond
	backoffMax   = 30 * time.Second
	backoffReset = 10 * time.Second
	// refusedQuiet consecutive refusals (closed as denied or removed) make
	// the loop retry quietly at backoffMax (relayLoop).
	refusedQuiet = 5
)

type relayConn = relay.Conn

type relayPkt struct {
	data []byte
	ep   *vEndpoint
}

type queued struct {
	data []byte
	at   time.Time
}

// relayLoop keeps a relay connection up until Shutdown: dial, read until
// it fails, reconnect with backoff and jitter. A 401 is permanent.
//
// A connection the server closes as denied or removed (the node is
// disabled or out of its network: the control accepts the WebSocket and
// closes it at once) is retried as any loss at first: a key rotation is
// refused for a moment too, until the control's relay learns the new key.
// From the refusedQuiet-th refusal in a row it is said once and retried
// at the maximum backoff without logging; the loop says when the relay is
// back.
func (b *bind) relayLoop() {
	defer b.wg.Done()
	fails := 0
	refusals, refused := 0, false
	for b.ctx.Err() == nil {
		c, err := b.cfg.Relay(b.ctx)
		if err != nil {
			if b.ctx.Err() != nil {
				return
			}
			if errors.Is(err, relay.ErrUnauthorized) {
				b.logf("relay: %v; not retrying", err)
				return
			}
			b.logf("relay: %v", err)
			fails++
			if !b.sleep(backoff(fails)) {
				return
			}
			continue
		}
		start := b.clk.Now()
		b.setRelay(c)
		var rerr error
		for {
			src, pkt, err := c.Recv()
			if err != nil {
				rerr = err
				break
			}
			if refused {
				refused = false
				b.logf("relay: back")
			}
			b.fromRelay(src, pkt)
		}
		b.setRelay(nil)
		c.Close()
		if b.ctx.Err() != nil {
			return
		}
		if b.clk.Now().Sub(start) >= backoffReset {
			fails = 0
		}
		fails++
		var ce *relay.CloseError
		denied := errors.As(rerr, &ce) && (ce.Reason == relay.CloseDenied || ce.Reason == relay.CloseRemoved)
		if denied {
			refusals++
		} else {
			refusals = 0
		}
		switch {
		case denied && refusals >= refusedQuiet:
			if !refused {
				b.logf("relay: refused by the control (%v: node disabled or removed?); retrying quietly", rerr)
			}
			refused = true
			fails = max(fails, 20) // backoffMax
		case refused && b.clk.Now().Sub(start) >= backoffReset:
			refused = false // it lasted: it was taken back, then lost
			b.logf("relay: back")
			b.logf("relay: connection lost; reconnecting")
		case refused:
			// another short close while refused: still quiet
		default:
			b.logf("relay: connection lost; reconnecting")
		}
		if !b.sleep(backoff(fails)) {
			return
		}
	}
}

// backoff for the n-th consecutive failure (n ≥ 1): uniform in [d/2, d).
func backoff(n int) time.Duration {
	d := backoffMax
	if n < 20 {
		d = min(backoffMax, backoffMin<<(n-1))
	}
	return d/2 + rand.N(d/2)
}

func (b *bind) sleep(d time.Duration) bool {
	select {
	case <-b.clk.After(d):
		return true
	case <-b.ctx.Done():
		return false
	}
}

// setRelay installs (or clears) the relay connection; on connect it sends
// the queued packets that are still fresh.
func (b *bind) setRelay(c relay.Conn) {
	b.rmu.Lock()
	defer b.rmu.Unlock()
	if c != nil && b.ctx.Err() != nil {
		c.Close() // Shutdown already ran
		return
	}
	b.rconn = c
	if c == nil {
		return
	}
	now := b.clk.Now()
	for p, q := range b.queues {
		for _, m := range q {
			if now.Sub(m.at) < queueAge {
				_ = c.Send(p.key, m.data)
			}
		}
	}
	clear(b.queues)
	b.poke()
}

// sendRelay sends bufs to p through the relay, or queues them while it is
// not up.
func (b *bind) sendRelay(p *peer, bufs [][]byte) error {
	if b.cfg.Relay == nil {
		b.stats.dropNoPath.Add(uint64(len(bufs)))
		return nil
	}
	b.rmu.Lock()
	c := b.rconn
	if c == nil {
		defer b.rmu.Unlock()
		if p.gone.Load() {
			return nil
		}
		now := b.clk.Now()
		q := slices.DeleteFunc(b.queues[p], func(m queued) bool { return now.Sub(m.at) >= queueAge })
		for _, buf := range bufs {
			if len(q) >= queueLen {
				b.stats.dropQueue.Add(1)
				continue
			}
			q = append(q, queued{slices.Clone(buf), now})
		}
		b.queues[p] = q
		return nil
	}
	b.rmu.Unlock()
	for _, buf := range bufs {
		if err := c.Send(p.key, buf); err != nil {
			return nil // the relay loop reconnects; WireGuard retries
		}
	}
	return nil
}

// sendRelayProbe sends a probe to p through the relay (dropped if down).
func (b *bind) sendRelayProbe(key [32]byte, pkt []byte) {
	b.rmu.Lock()
	c := b.rconn
	b.rmu.Unlock()
	if c != nil {
		_ = c.Send(key, pkt)
	}
}

// fromRelay handles a packet the relay delivered from the node src: only
// probe-capable peers use the relay; WireGuard goes up at the peer's
// virtual endpoint, probes to the loop.
func (b *bind) fromRelay(src [32]byte, pkt []byte) {
	b.mu.RLock()
	p := b.peers[src]
	b.mu.RUnlock()
	if p == nil || p.vep == nil {
		b.stats.dropRelaySrc.Add(1)
		return
	}
	switch classify(pkt) {
	case classWG:
		if b.dropCrossed(p, pkt) {
			return
		}
		b.markTraffic(p)
		select {
		case b.relayIn <- relayPkt{data: slices.Clone(pkt), ep: p.vep}:
		default:
			b.stats.dropQueue.Add(1)
		}
	case classProbe:
		b.post(event{kind: evProbeRelay, data: slices.Clone(pkt), peer: p})
	default:
		b.stats.dropUnknown.Add(1)
	}
}

// relayReceive is the ReceiveFunc of the relay for one Open.
func (b *bind) relayReceive(done <-chan struct{}) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		var p relayPkt
		select {
		case <-done:
			return 0, net.ErrClosed
		case p = <-b.relayIn:
		}
		n := 0
		for {
			if len(p.data) <= len(bufs[n]) {
				sizes[n] = copy(bufs[n], p.data)
				eps[n] = p.ep
				n++
			} else {
				b.stats.dropQueue.Add(1)
			}
			if n == len(bufs) {
				return n, nil
			}
			select {
			case p = <-b.relayIn:
			default:
				return n, nil
			}
		}
	}
}
