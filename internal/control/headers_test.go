package control_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"relnet/internal/control"
)

// S10: no HSTS, and the API's answers (some carry secrets) went without
// nosniff and no-store.
func TestHeaders_APIAndHSTS(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/v1/whoami", "/v1/setup", "/v1/nope"} {
		res, err := http.Get(e.url + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s (%d): nosniff %q, cache %q", path, res.StatusCode, res.Header.Get("X-Content-Type-Options"), res.Header.Get("Cache-Control"))
		}
		if h := res.Header.Get("Strict-Transport-Security"); h != "" {
			t.Errorf("%s over plain http: HSTS %q", path, h)
		}
	}

	// Over TLS, and behind a proxy with an https public URL: HSTS.
	srv := control.New(control.Config{DB: e.db})
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	res, err := hc.Get(ts.URL + "/v1/setup")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if h := res.Header.Get("Strict-Transport-Security"); h != "max-age=31536000" {
		t.Errorf("TLS: HSTS %q", h)
	}
	e2 := newEnv(t, func(c *control.Config) { c.PublicURL = "https://relnet.example" })
	res, err = http.Get(e2.url + "/v1/setup")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if h := res.Header.Get("Strict-Transport-Security"); h != "max-age=31536000" {
		t.Errorf("https public URL: HSTS %q", h)
	}
}
