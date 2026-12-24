package pathbind

import (
	"time"

	"relnet/internal/pathsel"
)

// Rebind after a network change (M6, stream X; docs/PROTOCOL-M6.md, Q21,
// SP11): the agent calls it when netmon reports a new default route.
//
//  1. The UDP socket: with Config.Listen (the agent's Bypass, macOS
//     IP_BOUND_IF) it is bound to the old interface, so a new one is
//     opened in its place (same port if possible) under wireguard-go's
//     running ReceiveFunc. The default conn.StdNetBind is not bound to
//     an interface and stays.
//  2. The relay connection is closed: relayLoop redials at once through
//     the agent's HTTP client (a new TCP connection, bound again).
//  3. The loop forgets what it learnt on the old network: confirmed and
//     reflexive paths, observed addresses, STUN mappings; peers go back
//     to the relay (or None) and are probed again, with a call-me.

// rebinder is a transport that can replace its socket.
type rebinder interface {
	rebind(port uint16) (uint16, error)
}

// Rebind implements Bind.Rebind. Safe at any time (before Open, after
// Shutdown: then it only resets what there is).
func (b *bind) Rebind() error {
	var err error
	b.omu.Lock()
	if r, ok := b.tr.(rebinder); ok && !b.shut {
		var port uint16
		if port, err = r.rebind(b.port); err == nil {
			b.port = port
		}
	}
	b.omu.Unlock()
	b.rmu.Lock()
	c := b.rconn
	b.rmu.Unlock()
	if c != nil {
		_ = c.Close() // relayLoop reconnects
	}
	b.rebindReq.Store(true)
	b.poke()
	return err
}

// rebindStep runs in the loop goroutine when Rebind asked for it.
func (b *bind) rebindStep(now time.Time) {
	if !b.rebindReq.CompareAndSwap(true, false) {
		return
	}
	s := &b.lp.stun
	clear(s.mapped)
	clear(s.pending)
	s.next, s.nextPoll = now, now
	if pr := b.lp.pr; pr != nil {
		if sel := pathsel.New(b.cfg.Path); sel != nil {
			b.lp.sel = sel
		}
		clear(pr.sent)
		clear(pr.confirmed)
		clear(pr.reflexive)
		clear(pr.observed)
		clear(pr.known) // a call-me to every peer: they learn our new candidates
	}
	b.setSelectorPeers(now)
	b.probePeers()
	b.rebinds.Add(1)
	b.logf("network change: socket rebound, paths probed again")
}
