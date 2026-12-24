package control_test

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"relnet/internal/control"
)

// S4/B12: failed sign-ins from other addresses locked the owner out (the
// limit was per email only).
func TestLocalAuth_EmailLimitNoRemoteLockout(t *testing.T) {
	e := newEnv(t, func(c *control.Config) { c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} })
	setupAdmin(t, e)
	try := func(ip, pass string) int {
		t.Helper()
		req, _ := http.NewRequest("POST", e.url+"/v1/auth/session",
			strings.NewReader(`{"email":"admin@example.com","password":"`+pass+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", ip)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for i := 0; i < 20; i++ {
		try(fmt.Sprintf("203.0.113.%d", i+1), "wrong wrong wrong")
		try(fmt.Sprintf("2001:db8:%x::1", i+1), "wrong wrong wrong")
	}
	if got := try("198.51.100.7", adminPass); got != http.StatusCreated {
		t.Fatalf("owner with the right password from its own address: %d, want 201", got)
	}
	// One attacker still runs out of attempts, also rotating inside its /64.
	got := 0
	for i := 0; i < 12 && got != http.StatusTooManyRequests; i++ {
		got = try(fmt.Sprintf("2001:db8:ffff::%x", i+1), "wrong wrong wrong")
	}
	if got != http.StatusTooManyRequests {
		t.Fatalf("12 failures from one /64: %d, want 429", got)
	}
}
