package agent

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	sigfake "relnet/internal/releasesig/fake"
	"relnet/internal/selfupdate"
	updfake "relnet/internal/selfupdate/fake"
)

var updBins = map[string][]byte{runtime.GOOS + "/" + runtime.GOARCH: []byte("relnet new")}

// updOrder is the map of version with r ordered (nil = no update).
func updOrder(version int64, r *sigfake.Release) *cc.NetMap {
	m := &cc.NetMap{Version: version, Policy: "open"}
	if r != nil {
		m.Update = &cc.NetMapUpdate{Version: r.Version, URL: "/v1/self/update/binary?version=" + r.Version, Manifest: r.Manifest, Sig: r.Sig}
	}
	return m
}

// updStates are the update_status reports so far, "target state".
func updStates(s *stub) (out []string) {
	for _, p := range s.selfPatches() {
		if u, ok := p["update_status"].(map[string]any); ok {
			out = append(out, u["target"].(string)+" "+u["state"].(string))
		}
	}
	return out
}

// updOrders are the reports so far, "order state".
func updOrders(s *stub) (out []string) {
	for _, p := range s.selfPatches() {
		if u, ok := p["update_status"].(map[string]any); ok {
			out = append(out, u["order"].(string)+" "+u["state"].(string))
		}
	}
	return out
}

func updNode(t *testing.T, s *stub, up selfupdate.Applier) (*node, *fake.Clock) {
	clk := fake.New(epoch)
	return newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(clk, withSelfUpdate(up)), clk
}

// Without a supervisor the agent neither announces nor obeys.
func TestUPD_NotSupervised(t *testing.T) {
	sg := sigfake.NewSigner()
	s, up := newStub(t), updfake.New(sg.Verifier(), "v0.8.0")
	up.Err = selfupdate.ErrNotSupervised
	n, _ := updNode(t, s, up)
	s.setMap(updOrder(1, sg.Release("v0.8.1", updBins)))
	eventually(t, 5*time.Second, "map applied", func() bool { return strings.Contains(n.logs.String(), "netmap version 1") })
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.Contains(strings.Join(s.registers, ""), "self_update") || len(up.Orders()) != 0 {
		t.Fatalf("registers %q, orders %v", s.registers, up.Orders())
	}
}

// A failed target is tried once per order: not again with the maps that
// still carry it, yes when the control takes it away and orders it anew.
func TestUPD_FailedOncePerOrder(t *testing.T) {
	bad := sigfake.NewSigner().Release("v0.8.1", updBins)
	s, up := newStub(t), updfake.New(sigfake.NewSigner().Verifier(), "v0.8.0")
	n, clk := updNode(t, s, up)
	want := []string{"v0.8.1 downloading", "v0.8.1 failed"}
	s.setMap(updOrder(1, bad))
	eventually(t, 5*time.Second, "failed", func() bool { return slices.Equal(updStates(s), want) })
	if st, _, _ := ReadStatus(n.opts.StateDir); st == nil {
		t.Fatal("no status")
	}
	eventually(t, 5*time.Second, "status.json", func() bool {
		st, _, _ := ReadStatus(n.opts.StateDir)
		return st != nil && st.Update != nil && st.Update.State == "failed" && strings.HasPrefix(st.Update.Error, "bad_signature: ")
	})
	s.setMap(updOrder(2, bad))
	eventually(t, 5*time.Second, "map 2", func() bool { return strings.Contains(n.logs.String(), "netmap version 2") })
	clk.Advance(tickEvery)
	s.setMap(updOrder(3, nil))
	eventually(t, 5*time.Second, "map 3", func() bool { return strings.Contains(n.logs.String(), "netmap version 3") })
	if got := updStates(s); !slices.Equal(got, want) || len(up.Orders()) != 1 {
		t.Fatalf("tried again: %q", got)
	}
	s.setMap(updOrder(4, bad))
	eventually(t, 5*time.Second, "tried again", func() bool { return slices.Equal(updStates(s), append(want, want...)) })
	if up.Fetched() != 0 {
		t.Fatal("downloaded")
	}
}

// The same version ordered again before the agent asks for a map: it never
// sees one without update, and the identifier is what makes it try again.
// Each report says which order it is about.
func TestUPD_SameVersionNewOrder(t *testing.T) {
	bad := sigfake.NewSigner().Release("v0.8.1", updBins)
	s, up := newStub(t), updfake.New(sigfake.NewSigner().Verifier(), "v0.8.0")
	n, _ := updNode(t, s, up)
	order := func(version int64, id string) {
		m := updOrder(version, bad)
		m.Update.Order = id
		s.setMap(m)
	}
	var want []string
	for i, id := range []string{"upd_1", "upd_2"} {
		order(int64(2*i+1), id)
		want = append(want, id+" downloading", id+" failed")
		eventually(t, 5*time.Second, id+" failed", func() bool { return slices.Equal(updOrders(s), want) })
		// Another map with the same order: nothing new.
		order(int64(2*i+2), id)
		eventually(t, 5*time.Second, "next map", func() bool {
			return strings.Contains(n.logs.String(), fmt.Sprintf("netmap version %d", 2*i+2))
		})
	}
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if got := updOrders(s); !slices.Equal(got, want) || len(up.Orders()) != 2 {
		t.Fatalf("reported %q, %d orders", got, len(up.Orders()))
	}
}

// A new order of the version being downloaded cuts the download and starts.
func TestUPD_NewOrderWhileDownloading(t *testing.T) {
	sg := sigfake.NewSigner()
	s, up := newStub(t), updfake.New(sg.Verifier(), "v0.8.0")
	var started atomic.Int32
	s.handle("GET /v1/self/update/binary", func(w http.ResponseWriter, r *http.Request) {
		if started.Add(1) > 1 {
			_, _ = w.Write([]byte("relnet new"))
			return
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	n, _ := updNode(t, s, up)
	m := updOrder(1, sg.Release("v0.8.1", updBins))
	m.Update.Order = "upd_1"
	s.setMap(m)
	eventually(t, 5*time.Second, "downloading", func() bool { return started.Load() == 1 })
	m = updOrder(2, sg.Release("v0.8.1", updBins))
	m.Update.Order = "upd_2"
	s.setMap(m)
	if err := n.wait(5 * time.Second); err != ErrUpdated {
		t.Fatalf("Run: %v", err)
	}
	if got := updOrders(s); !slices.Equal(got, []string{"upd_1 downloading", "upd_2 downloading", "upd_2 applying"}) {
		t.Fatalf("reported %q", got)
	}
	if p, _ := up.Pending(); p == nil || p.Order != "upd_2" {
		t.Fatalf("pending %+v", p)
	}
}

// After a rollback the first map may already carry a new order of the same
// version: the old one is reported as such and the new one is tried.
func TestUPD_RollbackAndNewOrder(t *testing.T) {
	bad := sigfake.NewSigner().Release("v0.8.1", updBins)
	s, up := newStub(t), updfake.New(sigfake.NewSigner().Verifier(), "v0.8.0")
	up.SetPending(&selfupdate.Info{Order: "upd_1", From: "v0.8.0", To: "v0.8.1", At: epoch, Deadline: epoch.Add(selfupdate.HealthyWithin)})
	up.Rollback("deadline")
	m := updOrder(1, bad)
	m.Update.Order = "upd_2"
	s.setMap(m)
	updNode(t, s, up)
	want := []string{"upd_1 failed", "upd_2 downloading", "upd_2 failed"}
	eventually(t, 5*time.Second, "both reported", func() bool { return slices.Equal(updOrders(s), want) })
}

// Cancelled while it downloads: the download ends, nothing is reported and
// the agent goes on; another target then starts.
func TestUPD_Cancelled(t *testing.T) {
	sg := sigfake.NewSigner()
	s, up := newStub(t), updfake.New(sg.Verifier(), "v0.8.0")
	var started, ended atomic.Int32
	s.handle("GET /v1/self/update/binary", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("version") == "v0.8.2" {
			_, _ = w.Write([]byte("relnet new"))
			return
		}
		_, _ = w.Write([]byte("rel"))
		w.(http.Flusher).Flush()
		started.Add(1)
		<-r.Context().Done()
		ended.Add(1)
	})
	n, _ := updNode(t, s, up)
	s.setMap(updOrder(1, sg.Release("v0.8.1", updBins)))
	eventually(t, 5*time.Second, "downloading", func() bool { return started.Load() == 1 })
	s.setMap(updOrder(2, nil))
	eventually(t, 5*time.Second, "download cut", func() bool { return ended.Load() == 1 })
	if got := updStates(s); !slices.Equal(got, []string{"v0.8.1 downloading"}) {
		t.Fatalf("reported %q", got)
	}
	s.setMap(updOrder(3, sg.Release("v0.8.2", updBins)))
	if err := n.wait(5 * time.Second); err != ErrUpdated {
		t.Fatalf("Run: %v", err)
	}
}

// Stopping the agent in the middle of a download is an ordinary stop.
func TestUPD_StopWhileDownloading(t *testing.T) {
	sg := sigfake.NewSigner()
	s, up := newStub(t), updfake.New(sg.Verifier(), "v0.8.0")
	started := make(chan struct{})
	s.handle("GET /v1/self/update/binary", func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	})
	n, _ := updNode(t, s, up)
	s.setMap(updOrder(1, sg.Release("v0.8.1", updBins)))
	<-started
	if err := n.stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if up.Binary() != nil {
		t.Fatal("swapped")
	}
}

func updPending(up *updfake.Applier) {
	up.SetPending(&selfupdate.Info{From: "v0.8.0", To: "v0.8.1", At: epoch, Deadline: epoch.Add(selfupdate.HealthyWithin)})
}

// brokenFilter refuses every Set while broken.
type brokenFilter struct {
	filter.Filter
	broken atomic.Bool
}

func (f *brokenFilter) Set(self netip.Addr, rs []filter.Rule) error {
	if f.broken.Load() {
		return errors.New("nft: no")
	}
	return f.Filter.Set(self, rs)
}

// A map the dataplane does not take is not healthy; once it does, the next
// tick confirms, without waiting for another map.
func TestUPD_ConfirmNeedsTheDataplane(t *testing.T) {
	s, up := newStub(t), updfake.New(sigfake.NewSigner().Verifier(), "v0.8.0")
	updPending(up)
	clk := fake.New(epoch)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"})
	bf := &brokenFilter{Filter: n.filter}
	bf.broken.Store(true)
	n.start(clk, withSelfUpdate(up), withRouterFilter(bf))
	s.set(1)
	eventually(t, 5*time.Second, "map refused by the filter", func() bool { return strings.Contains(n.logs.String(), "nft: no") })
	clk.Advance(tickEvery)
	if st, _, _ := ReadStatus(n.opts.StateDir); up.Confirms() != 0 || st == nil || st.Update == nil || st.Update.State != "confirming" {
		t.Fatalf("%d confirms, status %+v", up.Confirms(), st)
	}
	bf.broken.Store(false)
	for range 10 { // well inside the deadline
		if up.Confirms() == 1 {
			break
		}
		clk.Advance(tickEvery)
		time.Sleep(50 * time.Millisecond)
	}
	if up.Confirms() != 1 {
		t.Fatalf("not confirmed\n%s", n.logs)
	}
	clk.Advance(2 * selfupdate.HealthyWithin) // the watchdog is off
	if err := n.stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// late is an Applier whose update the launcher has just taken back.
type late struct{ *updfake.Applier }

func (late) Confirm() (bool, error) { return false, nil }

func TestUPD_ConfirmTooLate(t *testing.T) {
	s, up := newStub(t), updfake.New(sigfake.NewSigner().Verifier(), "v0.8.0")
	updPending(up)
	n, _ := updNode(t, s, late{up})
	s.set(1)
	if err := n.wait(5 * time.Second); err != ErrUpdated {
		t.Fatalf("Run: %v", err)
	}
}

// After a rollback the first map may still carry the order that failed: it
// is reported, not tried again. A control that refuses the report has heard.
func TestUPD_RollbackNotRetried(t *testing.T) {
	sg := sigfake.NewSigner()
	s, up := newStub(t), updfake.New(sg.Verifier(), "v0.8.0")
	updPending(up)
	up.Rollback("deadline")
	s.setMap(updOrder(1, sg.Release("v0.8.1", updBins)))
	n, _ := updNode(t, s, up)
	eventually(t, 5*time.Second, "forgotten", func() bool { o, _ := up.Outcome(); return o == nil })
	s.setMap(updOrder(2, sg.Release("v0.8.1", updBins)))
	eventually(t, 5*time.Second, "map 2", func() bool { return strings.Contains(n.logs.String(), "netmap version 2") })
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if got := updStates(s); !slices.Equal(got, []string{"v0.8.1 failed"}) || len(up.Orders()) != 0 {
		t.Fatalf("reported %q, %d orders", got, len(up.Orders()))
	}
}
