package control

// M8 R3 (TestREL_*): orders, progress and the staged rollout, one step at a
// time on the fake clock.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	sigfake "relnet/internal/releasesig/fake"
)

var updCaps = []string{capRoutes, capIPv6, capLANIngress, capDNSForward, capLANSrc, capSelfUpdate}

func updKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

type updNet struct {
	t     *testing.T
	s     *Server
	clk   *fake.Clock
	url   string
	admin *cc.Client
	sg    *sigfake.Signer
	mi    *mirror
	keys  map[string]string // node name → node key
}

// newUpdNet is network "lab" on a control that has just stored v0.8.1.
func newUpdNet(t *testing.T) *updNet {
	t.Helper()
	u := &updNet{t: t, clk: fake.New(relEpoch), sg: sigfake.NewSigner(), keys: map[string]string{}}
	u.mi = newMirror(t, u.sg.Release("v0.8.1", relBins("v0.8.1")))
	u.s = relServer(t, u.clk, u.mi.config(u.sg.Verifier()))
	hs := httptest.NewServer(u.s.Handler())
	t.Cleanup(hs.Close)
	u.url = hs.URL
	tok, err := u.s.Bootstrap(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u.admin = &cc.Client{BaseURL: hs.URL, Token: tok}
	if _, err := u.admin.CreateNetwork(context.Background(), "lab"); err != nil {
		t.Fatal(err)
	}
	if err := readOnce(t, u.s); err != nil {
		t.Fatal(err)
	}
	return u
}

func (u *updNet) publish(version string) {
	u.t.Helper()
	u.mi.publish(u.sg.Release(version, relBins(version)))
	if err := readOnce(u.t, u.s); err != nil {
		u.t.Fatal(err)
	}
}

func (u *updNet) reg(version string, names ...string) {
	u.t.Helper()
	ctx := context.Background()
	for _, name := range names {
		k, err := u.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{})
		if err != nil {
			u.t.Fatal(err)
		}
		r, err := (&cc.Client{BaseURL: u.url, Token: k.Key}).Register(ctx, cc.RegisterRequest{PublicKey: updKey(),
			Name: name, Capabilities: updCaps, AgentVersion: version, OS: "linux/amd64 · Debian 12"})
		if err != nil {
			u.t.Fatal(err)
		}
		u.keys[name] = r.NodeKey
	}
}

func (u *updNet) agent(name string) *cc.Client {
	return &cc.Client{BaseURL: u.url, Token: u.keys[name]}
}

func (u *updNet) patch(name string, req cc.SelfUpdate) {
	u.t.Helper()
	if _, err := u.agent(name).PatchSelf(context.Background(), req); err != nil {
		u.t.Fatalf("%s: %v", name, err)
	}
}

// report is about the current order of name.
func (u *updNet) report(name, target, state, why string) {
	u.t.Helper()
	u.patch(name, cc.SelfUpdate{UpdateStatus: &cc.UpdateReport{Order: u.orderID(name), Target: target, State: state, Error: why}})
}

// orderID is the identifier of name's last order.
func (u *updNet) orderID(name string) string {
	u.t.Helper()
	var ord updateOrder
	if _, err := readMeta(context.Background(), u.s.db, metaUpdateOrder+u.node(name).ID, &ord); err != nil {
		u.t.Fatal(err)
	}
	return ord.ID
}

func (u *updNet) runs(name, version string) {
	u.t.Helper()
	u.patch(name, cc.SelfUpdate{AgentVersion: version})
}

func (u *updNet) node(name string) *cc.Node {
	u.t.Helper()
	n, err := u.admin.GetNode(context.Background(), "lab", name)
	if err != nil {
		u.t.Fatal(err)
	}
	return n
}

func (u *updNet) order(name, version string) error {
	_, err := u.admin.RequestUpdate(context.Background(), "lab", name, cc.NodeUpdateRequest{Version: version})
	return err
}

// state checks name's update as "state target".
func (u *updNet) state(name, want string) {
	u.t.Helper()
	n := u.node(name)
	got := n.Update.State
	if n.Update.Target != nil {
		got += " " + *n.Update.Target
	}
	if got != want {
		u.t.Fatalf("%s: update %q (error %v), want %q", name, got, deref(n.Update.Error), want)
	}
}

func (u *updNet) version() (v int64) {
	return int64(countRows(u.t, u.s.db, `SELECT version FROM networks`))
}

func (u *updNet) netmap(name string) *cc.NetMap {
	u.t.Helper()
	b, err := u.s.buildNetMap(context.Background(), int64(countRows(u.t, u.s.db, `SELECT pk FROM nodes WHERE name = ?`, name)))
	if err != nil {
		u.t.Fatal(err)
	}
	var m cc.NetMap
	raw, _ := json.Marshal(b)
	if err := json.Unmarshal(raw, &m); err != nil {
		u.t.Fatal(err)
	}
	return &m
}

// events are the data of the events of a type, oldest first.
func (u *updNet) events(typ string) []map[string]any {
	u.t.Helper()
	raw, err := queryStrings(context.Background(), u.s.db, `SELECT data FROM events WHERE type = ? ORDER BY seq`, typ)
	if err != nil {
		u.t.Fatal(err)
	}
	var out []map[string]any
	for _, r := range raw {
		var m map[string]any
		if err := json.Unmarshal([]byte(r), &m); err != nil {
			u.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func wantErr(t *testing.T, err error, code string) {
	t.Helper()
	var ae *cc.Error
	if !errors.As(err, &ae) || ae.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func TestREL_OrderAndProgress(t *testing.T) {
	u := newUpdNet(t)
	ctx := context.Background()
	u.reg("v0.8.0", "db", "web")
	if n := u.node("db"); !n.UpdateAvailable || n.UpdateBlocked != nil {
		t.Fatalf("db %+v", n)
	}
	wantErr(t, u.order("db", "v0.9.9"), "update_not_available")
	wantErr(t, u.order("db", "latest"), "validation_failed")

	v := u.version()
	if err := u.order("db", ""); err != nil {
		t.Fatal(err)
	}
	u.state("db", "pending v0.8.1")
	if u.version() == v {
		t.Fatal("an order does not bump the map")
	}
	// The same order again changes nothing.
	v = u.version()
	if err := u.order("db", "v0.8.1"); err != nil || u.version() != v || len(u.events(EventNodeUpdateRequested)) != 1 {
		t.Fatalf("the same order: %v, version %d → %d", err, v, u.version())
	}
	if by, _ := u.events(EventNodeUpdateRequested)[0]["by"].(string); !strings.HasPrefix(by, "token:") {
		t.Errorf("by %q", by)
	}
	if m := u.netmap("db"); m.Update == nil || m.Update.Downgrade || m.Update.Version != "v0.8.1" {
		t.Fatalf("map %+v", m.Update)
	}
	if m := u.netmap("web"); m.Update != nil {
		t.Fatal("web got db's update")
	}

	// Progress: forward only, only of the target ordered, without bumps.
	u.report("db", "v0.8.0", "failed", "another target")
	u.state("db", "pending v0.8.1")
	u.report("db", "v0.8.1", "downloading", "")
	u.state("db", "downloading v0.8.1")
	u.report("db", "v0.8.1", "applying", "")
	at := u.node("db").Update.At
	u.clk.Advance(time.Minute)
	u.report("db", "v0.8.1", "downloading", "")
	u.state("db", "applying v0.8.1")
	if !u.node("db").Update.At.Equal(*at) {
		t.Error("a late report moved update_at")
	}
	if u.version() != v {
		t.Error("progress bumped the map")
	}
	_, err := u.agent("db").PatchSelf(ctx, cc.SelfUpdate{UpdateStatus: &cc.UpdateReport{Target: "v0.8.1", State: "done"}})
	wantErr(t, err, "validation_failed")
	// Applying: neither cancelled nor sent elsewhere.
	wantErr(t, u.admin.CancelUpdate(ctx, "lab", "db"), "conflict")

	u.runs("db", "v0.8.1")
	u.state("db", "done v0.8.1")
	evs := u.events(EventNodeAgentUpdated)
	if len(evs) != 1 || evs[0]["previous_version"] != "v0.8.0" || evs[0]["agent_version"] != "v0.8.1" {
		t.Fatalf("agent_updated %v", evs)
	}
	if m := u.netmap("db"); m.Update != nil {
		t.Fatal("done and still in the map")
	}
	u.runs("db", "v0.8.1")
	if len(u.events(EventNodeAgentUpdated)) != 1 {
		t.Fatal("done twice")
	}
	wantErr(t, u.order("db", ""), "update_not_available") // it runs it

	// Done, and then rolled back by the launcher.
	u.patch("db", cc.SelfUpdate{AgentVersion: "v0.8.0", UpdateStatus: &cc.UpdateReport{Order: u.orderID("db"), Target: "v0.8.1", State: "failed", Error: "rolled_back crash_loop"}})
	u.state("db", "failed v0.8.1")
	if evs := u.events(EventNodeUpdateFailed); len(evs) != 1 || !strings.Contains(fmt.Sprint(evs[0]["update"]), "crash_loop") {
		t.Fatalf("update_failed %v", evs)
	}
	// Cancelling: a failure is forgotten, and again is fine.
	for range 2 {
		if err := u.admin.CancelUpdate(ctx, "lab", "db"); err != nil {
			t.Fatal(err)
		}
		u.state("db", "none")
	}
}

// An older release only when an admin names it.
func TestREL_Downgrade(t *testing.T) {
	u := newUpdNet(t)
	u.publish("v0.8.2")
	u.reg("v0.8.2", "db")
	u.reg("v0.8.0", "web")
	wantErr(t, u.order("db", ""), "update_not_available")
	if err := u.order("db", "v0.8.1"); err != nil {
		t.Fatal(err)
	}
	if m := u.netmap("db"); m.Update == nil || !m.Update.Downgrade {
		t.Fatalf("map %+v", m.Update)
	}
	u.runs("db", "v0.8.2") // it says what it runs while it waits: still ordered
	u.state("db", "pending v0.8.1")
	u.runs("db", "v0.8.1")
	u.state("db", "done v0.8.1")
	// Ordered to v0.8.1 and moved to a newer one by hand: not taken back.
	if err := u.order("web", "v0.8.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := u.s.db.Exec(`UPDATE nodes SET agent_version = 'v0.8.2' WHERE name = 'web'`); err != nil {
		t.Fatal(err)
	}
	if m := u.netmap("web"); m.Update != nil {
		t.Fatalf("a downgrade nobody named: %+v", m.Update)
	}
	u.runs("web", "v0.8.2")
	u.state("web", "none")
}

// 10 minutes without progress fail an update that has started, never one
// that waits for its node.
func TestREL_Timeout(t *testing.T) {
	u := newUpdNet(t)
	u.reg("v0.8.0", "off", "slow")
	for _, n := range []string{"off", "slow"} {
		if err := u.order(n, ""); err != nil {
			t.Fatal(err)
		}
	}
	u.report("slow", "v0.8.1", "downloading", "")
	step := func() {
		if err := u.s.stepUpdates(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	u.clk.Advance(10*time.Minute - time.Second)
	step()
	u.state("slow", "downloading v0.8.1")
	u.clk.Advance(time.Second)
	step()
	u.state("slow", "failed v0.8.1")
	u.clk.Advance(1000 * time.Hour)
	step()
	u.state("off", "pending v0.8.1")
	// The agent that was only slow makes it in the end.
	u.runs("slow", "v0.8.1")
	u.state("slow", "done v0.8.1")
}

// A failure and a cancellation wake the agent's long-poll with a map without
// update, and the next order with another.
func TestREL_SameVersionAgain(t *testing.T) {
	u := newUpdNet(t)
	ctx := context.Background()
	u.reg("v0.8.0", "db")
	db := u.agent("db")
	var since int64
	// poll is the agent's next map, which must come because of change.
	poll := func(what string, change func(), update bool) {
		t.Helper()
		type answer struct {
			m   *cc.NetMap
			err error
		}
		got := make(chan answer, 1)
		go func() {
			m, err := db.NetMap(ctx, since, 20*time.Second)
			got <- answer{m, err}
		}()
		change()
		a := <-got
		if a.err != nil || a.m == nil || a.m.Version == since || (a.m.Update != nil) != update {
			t.Fatalf("%s: map %+v (since %d), %v", what, a.m, since, a.err)
		}
		since = a.m.Version
	}
	order := func() {
		t.Helper()
		if err := u.order("db", "v0.8.1"); err != nil {
			t.Fatal(err)
		}
	}
	since = u.version()
	poll("order", order, true)
	u.report("db", "v0.8.1", "downloading", "")
	poll("failure", func() { u.report("db", "v0.8.1", "failed", "bad_signature: x") }, false)
	poll("the same order after a failure", order, true)
	u.state("db", "pending v0.8.1")
	poll("cancellation", func() {
		if err := u.admin.CancelUpdate(ctx, "lab", "db"); err != nil {
			t.Fatal(err)
		}
	}, false)
	poll("the same order after a cancellation", order, true)
}

// Every order has its own identifier, also of the same version and without a
// map in between; a report of an earlier one, or of none, changes nothing.
func TestREL_ReportOfAnOldOrder(t *testing.T) {
	u := newUpdNet(t)
	ctx := context.Background()
	u.reg("v0.8.0", "db")
	order := func() string {
		t.Helper()
		if err := u.order("db", "v0.8.1"); err != nil {
			t.Fatal(err)
		}
		m := u.netmap("db")
		if m.Update == nil || m.Update.Order == "" || m.Update.Order != u.orderID("db") {
			t.Fatalf("map %+v", m.Update)
		}
		return m.Update.Order
	}
	say := func(id, state string) {
		t.Helper()
		u.patch("db", cc.SelfUpdate{UpdateStatus: &cc.UpdateReport{Order: id, Target: "v0.8.1", State: state, Error: "x"}})
	}
	first := order()
	if order() != first {
		t.Fatal("asking again for the order in flight made another")
	}
	say(first, "failed")
	u.state("db", "failed v0.8.1")
	second := order()
	if err := u.admin.CancelUpdate(ctx, "lab", "db"); err != nil {
		t.Fatal(err)
	}
	third := order()
	if first == second || second == third || first == third {
		t.Fatalf("orders %q %q %q", first, second, third)
	}
	v := u.version()
	for _, id := range []string{first, second, ""} {
		for _, st := range []string{"downloading", "applying", "failed"} {
			say(id, st)
			u.state("db", "pending v0.8.1")
		}
	}
	if n := len(u.events(EventNodeUpdateFailed)); n != 1 || u.version() != v {
		t.Fatalf("%d failures, version %d → %d", n, v, u.version())
	}
	say(third, "downloading")
	u.state("db", "downloading v0.8.1")
	// Done, and an old rollback told late: still done. Its own: failed.
	u.runs("db", "v0.8.1")
	say(first, "failed")
	u.state("db", "done v0.8.1")
	say(third, "failed")
	u.state("db", "failed v0.8.1")
}

// A disabled node gets its update too; without the capability there is
// nothing in the map.
func TestREL_DisabledAndNoCapability(t *testing.T) {
	u := newUpdNet(t)
	ctx := context.Background()
	u.reg("v0.8.0", "db")
	if _, err := u.admin.DisableNode(ctx, "lab", "db"); err != nil {
		t.Fatal(err)
	}
	if err := u.order("db", ""); err != nil {
		t.Fatal(err)
	}
	if m := u.netmap("db"); m.Disabled == nil || m.Update == nil {
		t.Fatalf("disabled node: %+v", m.Update)
	}
	u.patch("db", cc.SelfUpdate{Capabilities: updCaps[:len(updCaps)-1]})
	if m := u.netmap("db"); m.Update != nil {
		t.Fatal("update for an agent without self_update")
	}
}

// ---- rollout ----

func (u *updNet) auto(v string) {
	u.t.Helper()
	if _, err := u.admin.UpdateNetwork(context.Background(), "lab", cc.NetworkUpdate{AutoUpdate: v}); err != nil {
		u.t.Fatal(err)
	}
}

// step takes one step with everyone in online just seen, and returns the
// nodes with an order their agent has not started.
func (u *updNet) step(online ...string) []string {
	u.t.Helper()
	u.clk.Advance(rolloutEvery)
	for _, n := range online {
		if _, err := u.s.db.Exec(`UPDATE nodes SET last_seen_at = ? WHERE name = ?`, ms(u.clk.Now()), n); err != nil {
			u.t.Fatal(err)
		}
	}
	if err := u.s.stepUpdates(context.Background()); err != nil {
		u.t.Fatal(err)
	}
	p, err := queryStrings(context.Background(), u.s.db, `SELECT name FROM nodes WHERE update_state = 'pending' ORDER BY pk`)
	if err != nil {
		u.t.Fatal(err)
	}
	return p
}

func (u *updNet) wantStep(online []string, want ...string) {
	u.t.Helper()
	if got := u.step(online...); !slices.Equal(got, want) {
		u.t.Fatalf("pending %q, want %q", got, want)
	}
}

func names(n int) (out []string) {
	for i := range n {
		out = append(out, fmt.Sprintf("n%02d", i))
	}
	return out
}

func TestREL_Rollout(t *testing.T) {
	u := newUpdNet(t)
	all := names(32)
	u.reg("v0.8.0", all...)
	u.wantStep(all) // notify: nothing
	u.auto("auto")
	u.wantStep(all, "n00") // the canary
	u.wantStep(all, "n00") // and nobody else until it is done
	if evs := u.events(EventNodeUpdateRequested); len(evs) != 1 || evs[0]["by"] != "auto" {
		t.Fatalf("events %v", evs)
	}
	u.runs("n00", "v0.8.1")
	u.wantStep(all, "n01", "n02", "n03") // 10 % of 31
	u.runs("n01", "v0.8.1")
	u.runs("n02", "v0.8.1")
	u.report("n03", "v0.8.1", "downloading", "")
	u.wantStep(all) // the whole batch first
	u.runs("n03", "v0.8.1")
	u.wantStep(all, "n04", "n05") // 10 % of 28
	// One failure stops it all, and takes back what has not started.
	u.report("n04", "v0.8.1", "failed", "bad_signature")
	u.wantStep(all)
	u.state("n05", "none")
	for range 5 {
		u.wantStep(all)
	}
	// An admin deletes the failure: on it goes.
	if err := u.admin.CancelUpdate(context.Background(), "lab", "n04"); err != nil {
		t.Fatal(err)
	}
	u.wantStep(all, "n04", "n05")
	u.report("n04", "v0.8.1", "failed", "again")
	u.wantStep(all)
	// A newer release starts over, with a canary.
	u.publish("v0.8.2")
	u.wantStep(all, "n00")
	// Turned off: the order that has not started goes away.
	u.auto("notify")
	u.wantStep(all)
	u.wantStep(all)
}

// A node that goes away does not hold the rollout (PROTOCOL-M8 §4.3).
func TestREL_RolloutDisconnected(t *testing.T) {
	u := newUpdNet(t)
	u.reg("v0.8.0", "a", "b", "c", "d")
	u.auto("auto")
	u.wantStep([]string{"a", "b", "c", "d"}, "a")
	// The canary goes off before it starts: another one takes its place,
	// alone.
	u.clk.Advance(rolloutOnline)
	u.wantStep([]string{"b", "c", "d"}, "b")
	u.state("a", "none")
	// So does this one: no batch follows one without any done.
	u.clk.Advance(rolloutOnline)
	u.wantStep([]string{"c", "d"}, "c")
	u.runs("c", "v0.8.1")
	// Back, it is a candidate again.
	u.wantStep([]string{"a", "c", "d"}, "a")
	u.runs("a", "v0.8.1")
	u.wantStep([]string{"a", "c", "d"}, "d")
	// Off after it started: 10 minutes, and the rollout stops.
	u.report("d", "v0.8.1", "downloading", "")
	u.clk.Advance(rolloutOnline)
	u.wantStep([]string{"a", "b", "c"})
	u.state("d", "downloading v0.8.1")
	u.clk.Advance(updateStall)
	u.wantStep([]string{"a", "b", "c"})
	u.state("d", "failed v0.8.1")
	u.wantStep([]string{"a", "b", "c"})
}

// The rollout neither takes back an admin's order nor waits for it.
func TestREL_RolloutAndAdminOrders(t *testing.T) {
	u := newUpdNet(t)
	u.reg("v0.8.0", "a", "b", "c")
	if err := u.order("a", ""); err != nil {
		t.Fatal(err)
	}
	u.auto("auto")
	u.clk.Advance(rolloutOnline)
	u.wantStep([]string{"b", "c"}, "a", "b") // a is off, its order stays
	// An admin orders what the rollout had ordered: theirs now.
	if err := u.order("b", ""); err != nil {
		t.Fatal(err)
	}
	u.clk.Advance(rolloutOnline)
	u.wantStep([]string{"c"}, "a", "b", "c")
	if n := len(u.events(EventNodeUpdateRequested)); n != 3 {
		t.Fatalf("%d orders", n)
	}
}

// auto_update off says nothing of a newer release, in what is stored and in
// what the agent has just said; an admin can still order.
func TestREL_OffSaysNothing(t *testing.T) {
	u := newUpdNet(t)
	u.auto("off")
	u.reg("v0.8.0", "db")
	if u.node("db").UpdateAvailable {
		t.Fatal("off, and the node is marked")
	}
	n, err := u.agent("db").PatchSelf(context.Background(), cc.SelfUpdate{AgentVersion: "v0.7.9"})
	if err != nil || n.UpdateAvailable {
		t.Fatalf("after a new version: available %v, %v", n.UpdateAvailable, err)
	}
	u.auto("notify")
	if !u.node("db").UpdateAvailable {
		t.Fatal("notify, and the node is not marked")
	}
	u.auto("off")
	if err := u.order("db", ""); err != nil {
		t.Fatal(err)
	}
}

// auto never goes back, and leaves alone who cannot be updated.
func TestREL_RolloutCandidates(t *testing.T) {
	u := newUpdNet(t)
	u.reg("v0.8.2", "newer")
	u.reg("dev", "dev")
	u.reg("v0.8.1", "same")
	u.reg("v0.8.0", "byhand", "arm", "ok")
	u.patch("byhand", cc.SelfUpdate{Capabilities: updCaps[:len(updCaps)-1]})
	u.patch("arm", cc.SelfUpdate{OS: "linux/arm64"})
	u.auto("auto")
	all := []string{"newer", "dev", "same", "byhand", "arm", "ok"}
	u.wantStep(all, "ok")
	u.runs("ok", "v0.8.1")
	u.wantStep(all)
	for name, want := range map[string]string{"byhand": "no_supervisor", "arm": "no_asset", "ok": "<nil>"} {
		if got := deref(u.node(name).UpdateBlocked); got != want {
			t.Errorf("%s: blocked %q, want %q", name, got, want)
		}
	}
}

// What meta keeps about a node goes away with it.
func TestREL_OrphanOrders(t *testing.T) {
	u := newUpdNet(t)
	u.reg("v0.8.0", "a", "b")
	for _, n := range []string{"a", "b"} {
		if err := u.order(n, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := u.admin.DeleteNode(context.Background(), "lab", u.node("a").ID); err != nil {
		t.Fatal(err)
	}
	u.s.dropOrphanOrders(context.Background())
	if n := countRows(t, u.s.db, `SELECT count(*) FROM meta WHERE key LIKE 'update_order:%'`); n != 1 {
		t.Fatalf("%d orders kept, want b's", n)
	}
	if b := u.netmap("b"); b.Update == nil || !bytes.Contains(b.Update.Manifest, []byte("v0.8.1")) {
		t.Fatal("b lost its update")
	}
}
