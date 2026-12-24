package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

// relnet nodes update -version|-cancel: what goes to the API.
func TestREL_NodesUpdateCLI(t *testing.T) {
	var got []string
	target := "v0.8.1"
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(b)))
		if r.Method == "DELETE" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(cc.Node{Update: cc.NodeUpdateStatus{Target: &target, State: cc.UpdatePending}})
	}))
	defer hs.Close()
	c := &cc.Client{BaseURL: hs.URL, Token: "rlt_x"}
	var out, msg bytes.Buffer
	for _, a := range []struct {
		version string
		cancel  bool
	}{{"latest", false}, {"v0.8.1", false}, {"", true}} {
		if err := nodeAgentUpdate(&out, &msg, c, "lab", "db", a.version, a.cancel, false); err != nil {
			t.Fatal(err)
		}
	}
	const path = " /v1/networks/lab/nodes/db/update "
	want := []string{"POST" + path + "{}", "POST" + path + `{"version":"v0.8.1"}`, "DELETE" + path}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("requests %q, want %q", got, want)
	}
	if !strings.Contains(msg.String(), "pending v0.8.1") || out.Len() != 0 {
		t.Fatalf("says %q, prints %q", msg.String(), out.String())
	}
	if err := nodeAgentUpdate(&out, &msg, c, "lab", "db", "", false, false); err == nil {
		t.Fatal("empty -version accepted")
	}
}

// The UPDATE column goes last.
func TestREL_NodesListUpdate(t *testing.T) {
	target, why, blocked := "v0.8.1", "bad_signature", "no_supervisor"
	nodes := []cc.Node{
		{Update: cc.NodeUpdateStatus{State: cc.UpdateFailed, Target: &target, Error: &why}},
		{Update: cc.NodeUpdateStatus{State: cc.UpdateNone}, UpdateAvailable: true, UpdateBlocked: &blocked},
		{Update: cc.NodeUpdateStatus{State: cc.UpdateNone}, UpdateBlocked: &blocked},
		{}, // a control before M8
	}
	var b bytes.Buffer
	printNodes(&b, nodes)
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	for i, want := range []string{"STATE    UPDATE", "failed v0.8.1 (bad_signature)", "blocked: no_supervisor", "  -", "  -"} {
		if !strings.HasSuffix(lines[i], want) {
			t.Errorf("line %d %q, want …%q", i, lines[i], want)
		}
	}
}

func TestREL_ReleaseStatus(t *testing.T) {
	v := "v0.8.1"
	e := "bad signature"
	var b bytes.Buffer
	printReleaseStatus(&b, &cc.Release{Enabled: true, Latest: &v, Error: &e})
	if want := "latest:    v0.8.1\nmanifest:  -\nsignature: not verified\nstored:    no\nerror:     bad signature\n"; b.String() != want {
		t.Fatalf("got %q", b.String())
	}
}

// U11: without -update-source, release status names that flag, not the
// server's -update-check-url (which is relnet version -check's).
func TestReleaseStatusNotConfigured(t *testing.T) {
	c := kControl(t)
	r, err := c.Release(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	printReleaseStatus(&b, r)
	if !strings.Contains(b.String(), "-update-source") || strings.Contains(b.String(), "-update-check-url") {
		t.Fatalf("got %q", b.String())
	}
}
