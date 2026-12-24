package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"relnet/internal/buildinfo"
	cc "relnet/internal/controlclient"
	"relnet/internal/releasesig"
	"relnet/internal/selfupdate"
)

// Self-update glue (M8, stream U; docs/PROTOCOL-M8.md "Actualización de
// agentes"). Signatures frozen in run.go.
//
// The order of an update, all through Deps.SelfUpdate:
//
//	updateOnMap: m.Update → report downloading → Apply (it verifies before
//	  asking for the binary) → report applying → a.restart(ErrUpdated)
//	next process: updateStart arms the HealthyWithin watchdog when an
//	  update is Pending; with a map applied and the first PATCH
//	  (agent_version) accepted, updateStep confirms it; the watchdog calls
//	  a.restart(ErrUpdated) and the launcher rolls back
//	old binary again: Outcome → report failed (with why) → Forget
//
// Downloads run in their own goroutine, never in the loop; one at a time. A
// order that failed is not tried again: another one, even of the same version,
// has another NetMap.update.order, whether or not a map without any came in
// between.

// updateState is U's state (a.upd). Only the loop uses it, but for status.
type updateState struct {
	on    bool       // supervised when Run started
	ready bool       // a map was applied
	job   *updateJob // the goroutine in progress or just ended
	tried string     // the order already handled (orderKey)

	pending   *selfupdate.Info    // this process is its first run: to confirm
	stopWatch func() bool         // the watchdog of pending
	outcome   *selfupdate.Outcome // an update that was undone: to report

	mu   sync.Mutex
	last *StatusUpdate // for status.json; under mu
}

// updateJob is the one goroutine of an update.
type updateJob struct {
	order  string // orderKey; "" = the report of an outcome, which no map cancels
	cancel context.CancelFunc
	done   chan struct{}
}

// orderKey tells orders apart.
func orderKey(id, version string) string { return id + " " + version }

// updateCapabilities: "self_update" when d.SelfUpdate says this process is
// supervised.
func updateCapabilities(o *Options, d *Deps) []string {
	if d.SelfUpdate == nil || d.SelfUpdate.Supervised() != nil {
		return nil
	}
	return []string{"self_update"}
}

// updateStart runs first in Run, before login.
func (a *agent) updateStart(ctx context.Context) {
	if a.d.SelfUpdate == nil {
		return
	}
	if err := a.d.SelfUpdate.Supervised(); err != nil {
		a.logf("relnet: this agent does not update itself: %v", err)
		return
	}
	a.upd.on = true
	p, err := a.d.SelfUpdate.Pending()
	if err != nil {
		a.logf("relnet: reading the pending update: %v", err) // the launcher's guard is still there
	}
	if p != nil {
		a.upd.pending = p
		a.updateSay(p.To, "confirming", "")
		wait := min(max(p.Deadline.Sub(a.clk.Now()), 0), selfupdate.HealthyWithin)
		a.logf("relnet: first run after updating %s → %s: %s to get a map and be accepted by the control server", p.From, p.To, wait.Round(time.Second))
		a.upd.stopWatch = a.clk.AfterFunc(wait, func() {
			a.logf("relnet: the update to %s is not healthy in time: going back to the previous binary", p.To)
			a.restart(ErrUpdated)
		})
		return
	}
	o, err := a.d.SelfUpdate.Outcome()
	if err != nil {
		a.logf("relnet: reading the result of the last update: %v", err)
	}
	if o != nil {
		// The first map may still order it: that is the order that failed.
		a.upd.outcome, a.upd.tried = o, orderKey(o.Order, o.To)
	}
}

// updateConfirm makes this binary final once the map is in the dataplane
// (a.routed: filter, WireGuard and routes took it). The PATCH or register
// with this version was accepted before the first map was asked for (login).
func (a *agent) updateConfirm() {
	u := &a.upd
	if !a.routed {
		return
	}
	ok, err := a.d.SelfUpdate.Confirm()
	if err != nil {
		// The watchdog decides; say it once.
		if st := err.Error(); u.last == nil || u.last.Error != st {
			a.logf("relnet: confirming the update: %v", err)
			a.updateSay(u.pending.To, "confirming", st)
		}
		return
	}
	u.stopWatch()
	if !ok { // the launcher took it back: the binary on disk is the old one
		a.logf("relnet: too late to confirm the update to %s", u.pending.To)
		a.restart(ErrUpdated)
		return
	}
	a.logf("relnet: updated to %s", u.pending.To)
	u.pending = nil
	a.updateSay("", "", "")
}

// updateOnMap runs on the loop after a valid map was applied.
func (a *agent) updateOnMap(m *cc.NetMap) {
	a.upd.ready = true
	a.updateStep(m)
}

// updateStep does what is due now with the current map. On the loop: after
// each map and, through updateStatus, on every tick.
func (a *agent) updateStep(m *cc.NetMap) {
	u := &a.upd
	if !u.on {
		return
	}
	if u.pending != nil {
		if a.updateConfirm(); u.pending != nil {
			return
		}
	}
	want := m.Update
	if want == nil {
		u.tried = "" // cancelled, or not on offer for now: the next one counts
	}
	key := ""
	if want != nil {
		key = orderKey(want.Order, want.Version)
	}
	if u.job != nil {
		select {
		case <-u.job.done:
			u.job = nil
		default:
			if u.job.order != "" && key != u.job.order {
				u.job.cancel() // cancelled, or another one ordered
			}
			return // its end pokes the loop
		}
	}
	if o := u.outcome; o != nil {
		u.outcome = nil
		a.updateGo("", func(ctx context.Context) { a.updateUndone(ctx, o) })
		return
	}
	if want == nil || key == u.tried || want.Version == buildinfo.Version() {
		return
	}
	u.tried = key
	a.updateGo(key, func(ctx context.Context) { a.updateRun(ctx, want) })
}

// updateGo runs f as the job in progress.
func (a *agent) updateGo(order string, f func(context.Context)) {
	ctx, cancel := context.WithCancel(a.ctx)
	j := &updateJob{order: order, cancel: cancel, done: make(chan struct{})}
	a.upd.job = j
	go func() {
		defer a.poke()
		defer close(j.done)
		defer cancel()
		f(ctx)
	}()
}

// updateRun installs want, in its goroutine.
func (a *agent) updateRun(ctx context.Context, want *cc.NetMapUpdate) {
	a.logf("relnet: updating to %s", want.Version)
	progress := func(state string) {
		a.updateSay(want.Version, state, "")
		// Only informs: losing one changes nothing.
		if err := a.updateReport(ctx, cc.UpdateReport{Order: want.Order, Target: want.Version, State: state}); err != nil && ctx.Err() == nil {
			a.logf("relnet: reporting the update (%s): %v", state, redactErr(err))
		}
	}
	progress(cc.UpdateDownloading)
	err := a.d.SelfUpdate.Apply(ctx,
		selfupdate.Order{ID: want.Order, Version: want.Version, Manifest: want.Manifest, Sig: want.Sig, Downgrade: want.Downgrade},
		func(ctx context.Context, off int64) (io.ReadCloser, bool, error) {
			return a.client.UpdateBinary(ctx, want.URL, off)
		}, progress)
	switch {
	case err == nil: // even if it was cancelled meanwhile: it is done
		a.logf("relnet: %s is in place; restarting", want.Version)
		a.restart(ErrUpdated)
	case ctx.Err() != nil:
		a.logf("relnet: the update to %s was cancelled", want.Version)
		a.updateSay("", "", "")
	default:
		a.updateFailed(ctx, want.Order, want.Version, updateReason(err))
	}
}

// updateUndone reports an update the launcher undid, once.
func (a *agent) updateUndone(ctx context.Context, o *selfupdate.Outcome) {
	why := "rolled_back: " + o.Reason + " (back on " + buildinfo.Version() + ")"
	if o.Reason == "no_swap" {
		why = "interrupted: " + o.Reason + " (still on " + buildinfo.Version() + ")"
	}
	// Without its name (update.json lost) there is nothing to tell.
	if o.To != "" && !a.updateFailed(ctx, o.Order, o.To, why) {
		return // not heard: the next run reports it
	}
	if err := a.d.SelfUpdate.Forget(); err != nil {
		a.logf("relnet: forgetting the result of the last update: %v", err)
	}
}

// updateFailed tells the control until it listens (or ctx ends), and
// reports whether it did. A control that refuses the report has heard it.
func (a *agent) updateFailed(ctx context.Context, order, target, why string) bool {
	a.logf("relnet: the update to %s failed: %s", target, why)
	a.updateSay(target, cc.UpdateFailed, why)
	var b backoff
	for {
		err := a.updateReport(ctx, cc.UpdateReport{Order: order, Target: target, State: cc.UpdateFailed, Error: why})
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		// 401 and key_expired are the poll's business; it gets a new key or
		// ends the agent.
		if !retryable(err) && !isStatus(err, http.StatusUnauthorized) && !isCode(err, codeKeyExpired) {
			a.logf("relnet: the control server does not take the report of the update: %v", err)
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-a.clk.After(b.next()):
		}
	}
}

func (a *agent) updateReport(ctx context.Context, r cc.UpdateReport) error {
	ctx, cancel := context.WithTimeout(ctx, pollSlack)
	defer cancel()
	_, err := a.client.PatchSelf(ctx, cc.SelfUpdate{UpdateStatus: &r})
	return err
}

// updateReason is err for Node.update.error (at most 256 characters), led by
// a code where the control has one.
func updateReason(err error) string {
	s := err.Error()
	for _, e := range []error{releasesig.ErrUnknownKey, releasesig.ErrBadSignature, releasesig.ErrVersionMismatch, releasesig.ErrMalformed, releasesig.ErrFileMismatch} {
		if errors.Is(err, e) {
			s = "bad_signature: " + s
			break
		}
	}
	if errors.Is(err, selfupdate.ErrNoAsset) {
		s = "no_asset: " + s
	}
	if utf8.RuneCountInString(s) > 256 {
		s = string([]rune(s)[:255]) + "…"
	}
	return s
}

// updateStop ends a download in progress and the watchdog, and waits for them
// (Run is ending, with or without its context cancelled; ctx is not).
func (a *agent) updateStop(ctx context.Context) {
	if a.upd.stopWatch != nil {
		a.upd.stopWatch()
	}
	if j := a.upd.job; j != nil {
		j.cancel()
		<-j.done
	}
}

// updateSay sets what updateStatus answers (target "" = nothing).
func (a *agent) updateSay(target, state, why string) {
	a.upd.mu.Lock()
	defer a.upd.mu.Unlock()
	a.upd.last = nil
	if target != "" {
		a.upd.last = &StatusUpdate{Target: target, State: state, Error: why}
	}
}

// updateStatus is for status.json (nil = nothing to say). The loop calls it
// on every tick, so what could not be done when the map came is done here.
func (a *agent) updateStatus() *StatusUpdate {
	if a.upd.ready && a.m != nil {
		a.updateStep(a.m)
	}
	a.upd.mu.Lock()
	defer a.upd.mu.Unlock()
	return a.upd.last
}
