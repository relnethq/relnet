package control_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

// ---- helpers ----

type hookReq struct {
	ID, TS, Sig string
	Body        []byte
	Event       cc.Event
}

// receiver is a webhook endpoint answering with a programmable status.
type receiver struct {
	*httptest.Server
	got    chan hookReq
	status atomic.Int32
}

func newReceiver(t *testing.T) *receiver {
	rc := &receiver{got: make(chan hookReq, 1000)}
	rc.status.Store(http.StatusNoContent)
	rc.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h := hookReq{ID: r.Header.Get("webhook-id"), TS: r.Header.Get("webhook-timestamp"), Sig: r.Header.Get("webhook-signature"), Body: body}
		if err := json.Unmarshal(body, &h.Event); err != nil {
			t.Errorf("webhook body: %v: %s", err, body)
		}
		w.WriteHeader(int(rc.status.Load()))
		rc.got <- h
	}))
	t.Cleanup(rc.Close)
	return rc
}

// next waits (real time) for the next request.
func (rc *receiver) next(t *testing.T) hookReq {
	t.Helper()
	select {
	case h := <-rc.got:
		return h
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook request")
		return hookReq{}
	}
}

// none checks that no request arrives for a short while.
func (rc *receiver) none(t *testing.T) {
	t.Helper()
	select {
	case h := <-rc.got:
		t.Fatalf("unexpected webhook request %s %s", h.Event.Type, h.ID)
	case <-time.After(150 * time.Millisecond):
	}
}

// runDelivery starts the server's background work until the test ends.
func runDelivery(t *testing.T, e *env) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.srv.Run(ctx, time.Hour); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// verifySignature is an independent Standard Webhooks verifier.
func verifySignature(secret, id, ts string, body []byte, header string) bool {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(body)
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	for _, sig := range strings.Fields(header) {
		if v, ok := strings.CutPrefix(sig, "v1,"); ok && hmac.Equal([]byte(v), []byte(want)) {
			return true
		}
	}
	return false
}

// deliveriesUntil is the delivery history of a webhook of lab once its last
// attempt is the wanted one: the server records an attempt after the receiver
// has answered. After 5 s it returns what there is.
func deliveriesUntil(t *testing.T, e *env, id string, last func(cc.WebhookDelivery) bool) []cc.WebhookDelivery {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		ds := must[[]cc.WebhookDelivery](t)(e.admin.Deliveries(context.Background(), "lab", id))
		if (len(ds) > 0 && last(ds[len(ds)-1])) || time.Now().After(end) {
			return ds
		}
	}
}

func webhook(t *testing.T, e *env, network string, req cc.WebhookCreate) *cc.Webhook {
	t.Helper()
	return must[*cc.Webhook](t)(e.admin.CreateWebhook(context.Background(), network, req))
}

func authKey(t *testing.T, e *env, network string) {
	t.Helper()
	must[*cc.AuthKey](t)(e.admin.CreateAuthKey(context.Background(), network, cc.AuthKeyCreate{}))
}

// ---- tests ----

func TestWebhookCRUD(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "a"))
	b := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "b"))

	wh := webhook(t, e, "b", cc.WebhookCreate{URL: "https://hooks.example.com/x", Description: "ci", EventTypes: []string{"node.registered"}})
	if !strings.HasPrefix(wh.ID, "wh_") || !strings.HasPrefix(wh.Secret, "whsec_") || wh.NetworkID != b.ID ||
		!wh.Enabled || wh.Status != "active" || wh.LastDeliveryAt != nil || wh.LastError != nil {
		t.Fatalf("created: %+v", wh)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(wh.Secret, "whsec_"))
	if err != nil || len(key) < 24 {
		t.Fatalf("secret %q: %v", wh.Secret, err)
	}
	got := must[*cc.Webhook](t)(e.admin.GetWebhook(ctx, "b", wh.ID))
	if got.Secret != "" || got.URL != wh.URL || !slices.Equal(got.EventTypes, []string{"node.registered"}) {
		t.Fatalf("get: %+v", got)
	}
	var raw map[string]any
	must[int](t)(e.admin.Do(ctx, "GET", "/v1/networks/b/webhooks/"+wh.ID, nil, &raw, nil))
	if _, ok := raw["secret"]; ok {
		t.Fatal("GET returns the secret")
	}
	off := webhook(t, e, "b", cc.WebhookCreate{URL: "http://10.0.0.1:9000/", Enabled: new(false)})
	if off.Enabled || off.Status != "disabled" || off.EventTypes == nil || len(off.EventTypes) != 0 {
		t.Fatalf("disabled at creation: %+v", off)
	}
	list := must[[]cc.Webhook](t)(e.admin.ListWebhooks(ctx, "b"))
	if len(list) != 2 || list[0].ID != wh.ID || list[1].Secret != "" {
		t.Fatalf("list: %+v", list)
	}
	if l := must[[]cc.Webhook](t)(e.admin.ListWebhooks(ctx, "a")); len(l) != 0 {
		t.Fatalf("a's list: %+v", l)
	}

	// Merge patch: absent fields stay, event_types [] or null = all.
	up := must[*cc.Webhook](t)(e.admin.UpdateWebhook(ctx, "b", wh.ID, cc.WebhookUpdate{Description: new("prod")}))
	if up.Description != "prod" || up.URL != wh.URL || len(up.EventTypes) != 1 {
		t.Fatalf("patch description: %+v", up)
	}
	up = must[*cc.Webhook](t)(e.admin.UpdateWebhook(ctx, "b", wh.ID, cc.WebhookUpdate{EventTypes: []string{}, URL: new("http://hooks.example.com/y")}))
	if len(up.EventTypes) != 0 || up.URL != "http://hooks.example.com/y" {
		t.Fatalf("patch types/url: %+v", up)
	}
	up = must[*cc.Webhook](t)(e.admin.UpdateWebhook(ctx, "b", wh.ID, cc.WebhookUpdate{Enabled: new(false)}))
	if up.Enabled || up.Status != "disabled" {
		t.Fatalf("disable: %+v", up)
	}
	up = must[*cc.Webhook](t)(e.admin.UpdateWebhook(ctx, "b", wh.ID, cc.WebhookUpdate{Enabled: new(true)}))
	if !up.Enabled || up.Status != "active" {
		t.Fatalf("enable: %+v", up)
	}
	var nulled cc.Webhook
	must[int](t)(e.admin.Do(ctx, "PATCH", "/v1/networks/b/webhooks/"+wh.ID, map[string]any{"description": nil, "event_types": nil}, &nulled, nil))
	if nulled.Description != "" || nulled.EventTypes == nil || len(nulled.EventTypes) != 0 {
		t.Fatalf("null patch: %+v", nulled)
	}

	// Validation.
	for _, bad := range []cc.WebhookCreate{
		{URL: "ftp://x/"}, {URL: "hooks.example.com"}, {URL: "http://"}, {URL: ""},
		{URL: "https://x/", EventTypes: []string{"node.exploded"}},
		{URL: "https://x/", Description: strings.Repeat("d", 201)},
		{URL: "https://x/" + strings.Repeat("p", 2048)},
	} {
		_, err := e.admin.CreateWebhook(ctx, "b", bad)
		wantCode(t, err, "validation_failed")
	}
	for _, bad := range []map[string]any{{"url": nil}, {"enabled": nil}, {"url": "gopher://x"}, {"event_types": []string{"x"}}} {
		_, err := e.admin.Do(ctx, "PATCH", "/v1/networks/b/webhooks/"+wh.ID, bad, nil, nil)
		wantCode(t, err, "validation_failed")
	}
	_, err = e.admin.Do(ctx, "PATCH", "/v1/networks/b/webhooks/"+wh.ID, map[string]any{"secret": "x"}, nil, nil)
	wantCode(t, err, "invalid_request")

	// Scope (P25): a network token manages its own network's webhooks
	// (including the secret at creation); other networks are 404.
	tb, ta := e.client(networkToken(t, e, "b")), e.client(networkToken(t, e, "a"))
	mine := must[*cc.Webhook](t)(tb.CreateWebhook(ctx, "b", cc.WebhookCreate{URL: "https://x.example/"}))
	if !strings.HasPrefix(mine.Secret, "whsec_") {
		t.Fatalf("network token create: %+v", mine)
	}
	must[*cc.Webhook](t)(tb.UpdateWebhook(ctx, "b", wh.ID, cc.WebhookUpdate{Description: new("by b")}))
	must[[]cc.WebhookDelivery](t)(tb.Deliveries(ctx, "b", wh.ID))
	_, err = ta.GetWebhook(ctx, "b", wh.ID)
	wantCode(t, err, "not_found")
	_, err = ta.CreateWebhook(ctx, "b", cc.WebhookCreate{URL: "https://x.example/"})
	wantCode(t, err, "not_found")
	_, err = ta.TestWebhook(ctx, "b", wh.ID)
	wantCode(t, err, "not_found")
	wantCode(t, ta.DeleteWebhook(ctx, "b", wh.ID), "not_found")
	_, err = e.admin.GetWebhook(ctx, "a", wh.ID) // right id, wrong network
	wantCode(t, err, "not_found")

	if err := tb.DeleteWebhook(ctx, "b", wh.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.admin.GetWebhook(ctx, "b", wh.ID)
	wantCode(t, err, "not_found")
}

// The official Standard Webhooks test vector, then a real delivery checked
// with the same verifier.
func TestSignatureMatchesSpec(t *testing.T) {
	const (
		secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
		id     = "msg_p5jXN8AQM9LWM0D4loKWxJek"
		ts     = "1614265330"
		body   = `{"test": 2432232314}`
		sig    = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
	)
	if !verifySignature(secret, id, ts, []byte(body), sig) {
		t.Fatal("verifier rejects the spec vector")
	}
	if verifySignature(secret, id, ts, []byte(body+" "), sig) {
		t.Fatal("verifier accepts a tampered body")
	}

	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	rc := newReceiver(t)
	wh := webhook(t, e, "lab", cc.WebhookCreate{URL: rc.URL + "/hook"})
	runDelivery(t, e)
	authKey(t, e, "lab") // events before the webhook (network.created) are not delivered

	h := rc.next(t)
	if h.Event.Type != "auth_key.created" || h.ID != h.Event.ID || !strings.HasPrefix(h.ID, "evt_") {
		t.Fatalf("delivery: %+v", h)
	}
	if h.TS != strconv.FormatInt(testEpoch.Unix(), 10) { // the fake clock
		t.Fatalf("webhook-timestamp %s", h.TS)
	}
	if !verifySignature(wh.Secret, h.ID, h.TS, h.Body, h.Sig) {
		t.Fatalf("bad signature %s", h.Sig)
	}
	l := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Types: []string{"auth_key.created"}}))
	if !bytes.Equal(bytes.TrimSpace(l.Data[0].Data), bytes.TrimSpace(h.Event.Data)) || l.Data[0].Seq != h.Event.Seq {
		t.Fatalf("body differs from the log:\n%s\n%s", h.Event.Data, l.Data[0].Data)
	}
	rc.none(t)
	ds := must[[]cc.WebhookDelivery](t)(e.admin.Deliveries(ctx, "lab", wh.ID))
	if len(ds) != 1 || ds[0].Attempt != 1 || ds[0].StatusCode == nil || *ds[0].StatusCode != 204 || ds[0].Error != nil || ds[0].EventID != h.ID {
		t.Fatalf("deliveries: %+v", ds)
	}
	got := must[*cc.Webhook](t)(e.admin.GetWebhook(ctx, "lab", wh.ID))
	if got.Status != "active" || got.LastDeliveryAt == nil || got.LastError != nil {
		t.Fatalf("after success: %+v", got)
	}
}

// A failing endpoint is retried exactly at 5s, 30s, 2m, 10m, 30m, 1h, 1h of
// the domain clock, with the same webhook-id; later events wait behind it
// and are delivered in order once it recovers.
func TestWebhookRetryBackoffAndOrder(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	rc := newReceiver(t)
	rc.status.Store(500)
	wh := webhook(t, e, "lab", cc.WebhookCreate{URL: rc.URL})
	runDelivery(t, e)

	authKey(t, e, "lab")
	first := rc.next(t)
	authKey(t, e, "lab") // queued behind the failing one
	authKey(t, e, "lab")
	for i, step := range []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour, time.Hour} {
		if !e.clock.BlockUntil(1, 2*time.Second) {
			t.Fatalf("retry %d: no timer armed", i+1)
		}
		e.clock.Advance(step - time.Millisecond)
		rc.none(t)
		e.clock.Advance(time.Millisecond)
		h := rc.next(t)
		if h.ID != first.ID || h.Event.Seq != first.Event.Seq {
			t.Fatalf("retry %d delivered %s, want %s", i+1, h.ID, first.ID)
		}
	}
	got := must[*cc.Webhook](t)(e.admin.GetWebhook(ctx, "lab", wh.ID))
	if got.Status != "failing" || got.LastError == nil || *got.LastError != "HTTP 500" {
		t.Fatalf("while failing: %+v", got)
	}
	ds := deliveriesUntil(t, e, wh.ID, func(d cc.WebhookDelivery) bool { return d.Attempt == 8 })
	if len(ds) != 8 || ds[7].Attempt != 8 || *ds[7].StatusCode != 500 {
		t.Fatalf("deliveries: %+v", ds)
	}

	rc.status.Store(200)
	e.clock.BlockUntil(1, 2*time.Second)
	e.clock.Advance(time.Hour)
	seqs := []int64{rc.next(t).Event.Seq, rc.next(t).Event.Seq, rc.next(t).Event.Seq}
	if seqs[0] != first.Event.Seq || !slices.IsSorted(seqs) || len(slices.Compact(slices.Clone(seqs))) != 3 {
		t.Fatalf("order after recovery: %v", seqs)
	}
	rc.none(t)
	got = must[*cc.Webhook](t)(e.admin.GetWebhook(ctx, "lab", wh.ID))
	if got.Status != "active" || got.LastError != nil {
		t.Fatalf("after recovery: %+v", got)
	}
}

// After 24 h failing the webhook is disabled with a webhook.disabled event;
// re-enabling it resumes from the event that failed.
func TestWebhookDisabledAfter24hAndResumed(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	net := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	rc := newReceiver(t)
	rc.status.Store(503)
	wh := webhook(t, e, "lab", cc.WebhookCreate{URL: rc.URL, EventTypes: []string{"auth_key.created"}})
	other := newReceiver(t)
	webhook(t, e, "lab", cc.WebhookCreate{URL: other.URL, EventTypes: []string{"webhook.disabled"}})
	runDelivery(t, e)

	authKey(t, e, "lab")
	first := rc.next(t)
	start, realDeadline := e.clock.Now(), time.Now().Add(20*time.Second)
	attempts := 1
	for {
		got := must[*cc.Webhook](t)(e.admin.GetWebhook(ctx, "lab", wh.ID))
		if got.Status == "disabled" {
			if got.Enabled {
				t.Fatal("disabled webhook still enabled")
			}
			break
		}
		if e.clock.Now().Sub(start) > 26*time.Hour || time.Now().After(realDeadline) {
			t.Fatalf("still %s after %v", got.Status, e.clock.Now().Sub(start))
		}
		if !e.clock.BlockUntil(1, time.Second) {
			continue // the last attempt disabled it (no timer): re-check
		}
		e.clock.Advance(time.Hour)
		if h := rc.next(t); h.ID != first.ID {
			t.Fatalf("retried %s", h.ID)
		}
		attempts++
		time.Sleep(20 * time.Millisecond) // let the attempt be recorded
	}
	if el := e.clock.Now().Sub(start); el < 24*time.Hour || attempts < 20 {
		t.Fatalf("disabled after %v / %d attempts", el, attempts)
	}
	if e.clock.Timers() != 0 {
		t.Fatalf("disabled webhook keeps %d timers", e.clock.Timers())
	}
	dis := other.next(t)
	var data cc.Webhook
	if err := json.Unmarshal(dis.Event.Data, &data); err != nil || dis.Event.Type != "webhook.disabled" ||
		data.ID != wh.ID || data.Status != "disabled" || *dis.Event.NetworkID != net.ID {
		t.Fatalf("webhook.disabled: %+v %s", dis.Event, dis.Event.Data)
	}
	assertNoSecretsInEvents(t, e)

	rc.status.Store(200)
	authKey(t, e, "lab") // queued while disabled
	rc.none(t)
	up := must[*cc.Webhook](t)(e.admin.UpdateWebhook(ctx, "lab", wh.ID, cc.WebhookUpdate{Enabled: new(true)}))
	if !up.Enabled || up.Status != "active" {
		t.Fatalf("re-enabled: %+v", up)
	}
	if h := rc.next(t); h.ID != first.ID {
		t.Fatalf("resumed at %s, want %s", h.ID, first.ID)
	}
	if h := rc.next(t); h.Event.Type != "auth_key.created" || h.Event.Seq <= first.Event.Seq {
		t.Fatalf("then: %+v", h.Event)
	}
}

// event_types filters; webhook.test reaches only its webhook, whatever its
// event_types.
func TestWebhookEventTypesAndTest(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "other"))
	nodesOnly, all := newReceiver(t), newReceiver(t)
	whN := webhook(t, e, "lab", cc.WebhookCreate{URL: nodesOnly.URL, EventTypes: []string{"node.registered"}})
	webhook(t, e, "lab", cc.WebhookCreate{URL: all.URL})
	runDelivery(t, e)

	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	authKey(t, e, "other") // other network: nobody here gets it
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	if h := nodesOnly.next(t); h.Event.Type != "node.registered" {
		t.Fatalf("filtered webhook got %s", h.Event.Type)
	}
	if a, b := all.next(t), all.next(t); a.Event.Type != "auth_key.created" || b.Event.Type != "node.registered" {
		t.Fatalf("unfiltered webhook got %s, %s", a.Event.Type, b.Event.Type)
	}

	ev := must[*cc.Event](t)(e.admin.TestWebhook(ctx, "lab", whN.ID))
	var data map[string]string
	if err := json.Unmarshal(ev.Data, &data); err != nil || ev.Type != "webhook.test" || data["webhook_id"] != whN.ID || ev.Seq == 0 {
		t.Fatalf("test event: %+v", ev)
	}
	if h := nodesOnly.next(t); h.ID != ev.ID {
		t.Fatalf("test delivered %s", h.ID)
	}
	nodesOnly.none(t)
	all.none(t)
	status, _ := e.admin.Do(ctx, "POST", "/v1/networks/lab/webhooks/"+whN.ID+"/test", nil, nil, nil)
	if status != http.StatusAccepted {
		t.Fatalf("test status %d", status)
	}
}

// Deleting a network deletes its webhooks and their history; delivery
// history keeps the last 100 attempts.
func TestWebhooksGoWithNetworkAndHistoryIsCapped(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	rc := newReceiver(t)
	wh := webhook(t, e, "lab", cc.WebhookCreate{URL: rc.URL})
	runDelivery(t, e)
	for range 105 {
		must[*cc.Event](t)(e.admin.TestWebhook(ctx, "lab", wh.ID))
	}
	var last hookReq
	for range 105 {
		last = rc.next(t)
	}
	ds := deliveriesUntil(t, e, wh.ID, func(d cc.WebhookDelivery) bool { return d.EventID == last.ID })
	if len(ds) != 100 || ds[99].EventID != last.ID {
		t.Fatalf("history: %d, last %v", len(ds), ds[len(ds)-1])
	}
	page := must[*cc.List[cc.WebhookDelivery]](t)(func() (*cc.List[cc.WebhookDelivery], error) {
		var l cc.List[cc.WebhookDelivery]
		_, err := e.admin.Do(ctx, "GET", "/v1/networks/lab/webhooks/"+wh.ID+"/deliveries?limit=10", nil, &l, nil)
		return &l, err
	}())
	if len(page.Data) != 10 || page.NextCursor == nil || page.Data[0].ID != ds[0].ID {
		t.Fatalf("page: %+v", page)
	}

	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab", nil, nil, nil))
	var hooks, deliveries int
	if err := e.db.QueryRow(`SELECT (SELECT count(*) FROM webhooks), (SELECT count(*) FROM webhook_deliveries)`).Scan(&hooks, &deliveries); err != nil {
		t.Fatal(err)
	}
	if hooks != 0 || deliveries != 0 {
		t.Fatalf("after deleting the network: %d webhooks, %d deliveries", hooks, deliveries)
	}
	rc.none(t) // network.deleted is not delivered: its webhooks went with it
}

// The signing secret is stored sealed: neither the row nor the database
// files contain it.
func TestSecretNotInDBPlaintext(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks, func(c *control.Config) {
		c.SecretKey = bytes.Repeat([]byte{7}, 32)
	})
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	wh := webhook(t, e, "lab", cc.WebhookCreate{URL: "https://hooks.example.com/"})
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(wh.Secret, "whsec_"))

	var sealed []byte
	if err := e.db.QueryRow(`SELECT secret FROM webhooks WHERE id = ?`, wh.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	for _, needle := range [][]byte{[]byte(wh.Secret), []byte(strings.TrimPrefix(wh.Secret, "whsec_")), key} {
		if bytes.Contains(sealed, needle) {
			t.Fatal("secret column holds the secret in clear")
		}
	}
	if len(sealed) < len(key)+28 {
		t.Fatalf("sealed secret too short: %d bytes", len(sealed))
	}
	if pgdbtest.Enabled() {
		return // sqliteOnly: the rest reads the database files
	}
	if _, err := e.db.Exec(`PRAGMA wal_checkpoint(FULL)`); err != nil {
		t.Fatal(err)
	}
	var path string
	if err := e.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(path + "*")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(strings.TrimPrefix(wh.Secret, "whsec_"))) || bytes.Contains(b, key) {
			t.Fatalf("%s contains the webhook secret", filepath.Base(f))
		}
	}
}

// By default (private destinations denied), loopback/private/link-local URLs are
// refused at creation and on update (the dial-time anti-rebinding guard is
// covered by TestSSRFDialGuardBlocksRebind).
func TestSSRFBlocksLoopback(t *testing.T) {
	e := newEnv(t) // the guard is on by default (S7)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	for _, u := range []string{
		"http://127.0.0.1:8080/", "http://localhost/", "http://[::1]/", "http://10.1.2.3/",
		"http://192.168.1.1/", "http://169.254.169.254/latest/meta-data", "http://100.64.0.7/",
		"http://[fe80::1]/", "http://0.0.0.0/", "http://[::ffff:127.0.0.1]/",
		// IPv6 that carries a private IPv4 (S7): NAT64 and 6to4.
		"http://[64:ff9b::a9fe:a9fe]/", "http://[64:ff9b::7f00:1]/", "http://[2002:a9fe:a9fe::1]/",
		"http://[2002:7f00:1::1]/", "http://[64:ff9b:1::a00:1]/", "http://[fd00:ec2::254]/",
	} {
		_, err := e.admin.CreateWebhook(ctx, "lab", cc.WebhookCreate{URL: u})
		wantCode(t, err, "webhook_url_forbidden")
	}
	wh := webhook(t, e, "lab", cc.WebhookCreate{URL: "https://1.1.1.1/hook"})
	_, err := e.admin.UpdateWebhook(ctx, "lab", wh.ID, cc.WebhookUpdate{URL: new("http://127.0.0.1/")})
	wantCode(t, err, "webhook_url_forbidden")

	// With -webhook-allow-private, private destinations are fine (LAN, labs).
	open := newEnv(t, allowPrivateWebhooks)
	must[*cc.Network](t)(open.admin.CreateNetwork(ctx, "lab"))
	webhook(t, open, "lab", cc.WebhookCreate{URL: "http://127.0.0.1:8080/"})
}

// Redirects are never followed: a 3xx is a failed attempt.
func TestWebhookNeverFollowsRedirects(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	target := newReceiver(t)
	var hits atomic.Int32
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redir.Close)
	wh := webhook(t, e, "lab", cc.WebhookCreate{URL: redir.URL})
	runDelivery(t, e)
	must[*cc.Event](t)(e.admin.TestWebhook(ctx, "lab", wh.ID))
	deadline := time.Now().Add(3 * time.Second)
	for {
		ds := must[[]cc.WebhookDelivery](t)(e.admin.Deliveries(ctx, "lab", wh.ID))
		if len(ds) == 1 {
			if ds[0].StatusCode == nil || *ds[0].StatusCode != 307 || ds[0].Error == nil {
				t.Fatalf("delivery: %+v", ds[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no delivery recorded")
		}
		time.Sleep(20 * time.Millisecond)
	}
	target.none(t)
	if hits.Load() != 1 {
		t.Fatalf("redirector hit %d times", hits.Load())
	}
}

// Webhook delivery never holds the database: with 50 webhooks stuck on a
// hanging endpoint, a netmap long-poll still wakes within 200 ms of a change.
func TestHangingWebhooksDoNotBlockNetmap(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	release := make(chan struct{})
	var inflight atomic.Int32
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inflight.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); hang.Close() })
	for range 50 {
		webhook(t, e, "lab", cc.WebhookCreate{URL: hang.URL})
	}
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	runDelivery(t, e)
	deadline := time.Now().Add(5 * time.Second)
	for inflight.Load() < 50 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d webhooks in flight", inflight.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}

	a := e.client(must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "a"})).NodeKey)
	m := must[*cc.NetMap](t)(a.NetMap(ctx, -1, 0))
	type res struct {
		m  *cc.NetMap
		at time.Time
	}
	got := make(chan res, 1)
	go func() {
		m2, err := a.NetMap(ctx, m.Version, 10*time.Second)
		if err != nil {
			t.Error(err)
		}
		got <- res{m2, time.Now()}
	}()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "b"}))
	select {
	case r := <-got:
		if d := r.at.Sub(start); d > 200*time.Millisecond {
			t.Fatalf("netmap woke after %v", d)
		}
		if r.m == nil || len(r.m.Peers) != 1 {
			t.Fatalf("netmap: %+v", r.m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("netmap long-poll not woken")
	}
}

// Idempotency records keep responses with secrets for 24 h: the stored body
// is sealed, a retry still replays the original secret, and records stored
// in clear before sealing still replay.
func TestIdempotencyBodyEncrypted(t *testing.T) {
	e := newEnv(t, allowPrivateWebhooks, func(c *control.Config) { c.SecretKey = bytes.Repeat([]byte{9}, 32) })
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	hdr := http.Header{"Idempotency-Key": {"create-hook-1"}}
	req := cc.WebhookCreate{URL: "https://hooks.example.com/"}
	var first, replay cc.Webhook
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/webhooks", req, &first, hdr))
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/webhooks", req, &replay, hdr))
	if !strings.HasPrefix(first.Secret, "whsec_") || replay.Secret != first.Secret || replay.ID != first.ID {
		t.Fatalf("replay: %+v vs %+v", replay, first)
	}
	var key cc.AuthKey
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/auth-keys", cc.AuthKeyCreate{}, &key, http.Header{"Idempotency-Key": {"ak-1"}}))

	rows, err := e.db.Query(`SELECT key, body FROM idempotency`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var (
			k    string
			body []byte
		)
		if err := rows.Scan(&k, &body); err != nil {
			t.Fatal(err)
		}
		n++
		if secretRe.Match(body) || bytes.Contains(body, []byte(strings.TrimPrefix(first.Secret, "whsec_"))) ||
			bytes.Contains(body, []byte(`"id"`)) {
			t.Errorf("idempotency body of %s stored in clear: %q", k, body)
		}
	}
	rows.Close()
	if n != 2 {
		t.Fatalf("%d idempotency rows", n)
	}

	// A record from before sealing (plain JSON) still replays.
	var scope string
	if err := e.db.QueryRow(`SELECT scope FROM idempotency WHERE key = 'ak-1'`).Scan(&scope); err != nil {
		t.Fatal(err)
	}
	reqBody := must[[]byte](t)(json.Marshal(map[string]string{"name": "legacy"})) // as cc.Client sends it
	sum := sha256.Sum256(append([]byte("POST /v1/networks\n"), reqBody...))
	if _, err := e.db.Exec(`INSERT INTO idempotency (scope, key, req_hash, status, body, created_at) VALUES (?, 'old', ?, 201, ?, 0)`,
		scope, sum[:], []byte(`{"id":"net_legacy","name":"legacy"}`)); err != nil {
		t.Fatal(err)
	}
	var legacy cc.Network
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks", map[string]string{"name": "legacy"}, &legacy, http.Header{"Idempotency-Key": {"old"}}))
	if legacy.ID != "net_legacy" {
		t.Fatalf("legacy replay: %+v", legacy)
	}

	// A body sealed for another (scope, key) does not open: 500, not a leak.
	if _, err := e.db.Exec(`UPDATE idempotency SET body = (SELECT body FROM idempotency WHERE key = 'ak-1') WHERE key = 'create-hook-1'`); err != nil {
		t.Fatal(err)
	}
	status, _ := e.admin.Do(ctx, "POST", "/v1/networks/lab/webhooks", req, nil, hdr)
	if status != http.StatusInternalServerError {
		t.Fatalf("swapped sealed body: status %d", status)
	}
}

// H5: a request left "in progress" by an instance that died (or for more
// than a minute) is taken over by the retry instead of 409 for 24 h; a
// fresh one still answers 409.
func TestIdempotencyAbandonedIsTakenOver(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	var probe cc.AuthKey
	must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/auth-keys", cc.AuthKeyCreate{}, &probe, http.Header{"Idempotency-Key": {"probe"}}))
	var scope, owner string
	if err := e.db.QueryRow(`SELECT scope, owner FROM idempotency WHERE key = 'probe'`).Scan(&scope, &owner); err != nil || owner == "" {
		t.Fatalf("owner not recorded: %q %v", owner, err)
	}
	body := must[[]byte](t)(json.Marshal(cc.AuthKeyCreate{}))
	sum := sha256.Sum256(append([]byte("POST /v1/networks/lab/auth-keys\n"), body...))
	now := e.clock.Now().UnixMilli()
	for key, created := range map[string]int64{"fresh": now, "stale": now - 61_000} {
		if _, err := e.db.Exec(`INSERT INTO idempotency (scope, key, req_hash, status, created_at, owner) VALUES (?, ?, ?, 0, ?, ?)`,
			scope, key, sum[:], created, owner); err != nil {
			t.Fatal(err)
		}
	}
	status, err := e.admin.Do(ctx, "POST", "/v1/networks/lab/auth-keys", cc.AuthKeyCreate{}, nil, http.Header{"Idempotency-Key": {"fresh"}})
	if status != http.StatusConflict {
		t.Fatalf("fresh in-progress key: %d %v", status, err)
	}
	var k cc.AuthKey
	if status := must[int](t)(e.admin.Do(ctx, "POST", "/v1/networks/lab/auth-keys", cc.AuthKeyCreate{}, &k, http.Header{"Idempotency-Key": {"stale"}})); status != http.StatusCreated || k.Key == "" {
		t.Fatalf("stale key not taken over: %d %+v", status, k)
	}
}
