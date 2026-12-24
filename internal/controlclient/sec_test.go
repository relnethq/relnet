package controlclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Audit A8: a redirect from the control to http:// (same host, another
// port) or to another host never carries the bearer; a redirect inside the
// same origin is still followed.
func TestAuditA8_NoBearerOnCrossOriginRedirect(t *testing.T) {
	var leaked atomic.Value
	leaked.Store("")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "" {
			leaked.Store(a)
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer plain.Close()
	other := strings.Replace(plain.URL, "127.0.0.1", "localhost", 1) // another host, same scheme
	var target string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/v1/ok", http.StatusFound)
		case "/v1/ok":
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.Redirect(w, r, target+"/x", http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Token: "rln_secret", HTTP: srv.Client()}

	for _, to := range []string{plain.URL, other} {
		target = to
		_, _, err := c.DoHeader(context.Background(), "GET", "/v1/netmap", nil, nil, nil)
		if !errors.Is(err, ErrRedirect) {
			t.Errorf("redirect to %s: err %v, want ErrRedirect", to, err)
		}
		if _, _, err := c.UpdateBinary(context.Background(), "/v1/update/bin", 0); !errors.Is(err, ErrRedirect) {
			t.Errorf("update redirect to %s: err %v, want ErrRedirect", to, err)
		}
	}
	if got := leaked.Load().(string); got != "" {
		t.Fatalf("bearer sent after a cross-origin redirect: %q", got)
	}

	var out struct{ OK bool }
	if _, _, err := c.DoHeader(context.Background(), "GET", "/same", nil, &out, nil); err != nil || !out.OK {
		t.Fatalf("same-origin redirect: %v %+v", err, out)
	}
}

// Audit A14: an endless response is cut at MaxResponse with an error, not
// read into memory whole.
func TestAuditA14_ResponseSizeBounded(t *testing.T) {
	var sent atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(`{"peers":[` + strings.Repeat(" ", 1<<20-10))
		for sent.Load() < 3*MaxResponse { // stops when the client hangs up
			n, err := w.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
			chunk = []byte(strings.Repeat(" ", 1<<20))
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Token: "rln_x"}
	var out map[string]any
	_, _, err := c.DoHeader(context.Background(), "GET", "/v1/netmap", nil, &out, nil)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err %v, want ErrTooLarge", err)
	}
}
