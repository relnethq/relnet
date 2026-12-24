package controlclient

import "testing"

func TestResolveURL(t *testing.T) {
	for _, tc := range []struct{ base, ref, want string }{
		{"https://ctl.example.com", "/v1/relay", "https://ctl.example.com/v1/relay"},
		{"https://ctl.example.com:7443/", "/v1/relay", "https://ctl.example.com:7443/v1/relay"},
		{"http://127.0.0.1:7070", "https://relay.example.com/v1/relay", "https://relay.example.com/v1/relay"},
		{"https://ctl.example.com/api/", "v1/relay", "https://ctl.example.com/api/v1/relay"},
	} {
		got, err := ResolveURL(tc.base, tc.ref)
		if err != nil || got != tc.want {
			t.Errorf("ResolveURL(%q, %q) = %q, %v; want %q", tc.base, tc.ref, got, err, tc.want)
		}
	}
	for _, base := range []string{"", "/relative", "::bad"} {
		if _, err := ResolveURL(base, "/v1/relay"); err == nil {
			t.Errorf("base %q accepted", base)
		}
	}
}
