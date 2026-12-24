package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The Standard Webhooks spec vector.
const (
	vecSecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	vecID     = "msg_p5jXN8AQM9LWM0D4loKWxJek"
	vecTS     = "1614265330"
	vecBody   = `{"test": 2432232314}`
	vecSig    = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
)

func TestReceiverVerifies(t *testing.T) {
	at := time.Unix(1614265330, 0).Add(time.Minute)
	var out bytes.Buffer
	h := handler(vecSecret, 5*time.Minute, &out, func() time.Time { return at })
	send := func(body, sig, ts string) int {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("webhook-id", vecID)
		r.Header.Set("webhook-timestamp", ts)
		r.Header.Set("webhook-signature", sig)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := send(vecBody, "v1,bogus "+vecSig, vecTS); c != http.StatusNoContent {
		t.Fatalf("valid signature: %d %s", c, out.String())
	}
	if !strings.Contains(out.String(), `{"test":2432232314}`) {
		t.Fatalf("output: %q", out.String())
	}
	for _, tc := range []struct{ body, sig, ts string }{
		{vecBody + " ", vecSig, vecTS},  // tampered body
		{vecBody, "v1,AAAA", vecTS},     // wrong signature
		{vecBody, vecSig, "1614265331"}, // timestamp not signed
		{vecBody, vecSig, ""},           // missing header
	} {
		out.Reset()
		if c := send(tc.body, tc.sig, tc.ts); c != http.StatusUnauthorized || !strings.HasPrefix(out.String(), "firma inválida") {
			t.Errorf("%+v: %d %q", tc, c, out.String())
		}
	}
	// Outside the tolerance the (valid) signature is refused.
	at = at.Add(10 * time.Minute)
	out.Reset()
	if c := send(vecBody, vecSig, vecTS); c != http.StatusUnauthorized {
		t.Fatalf("stale timestamp accepted: %d", c)
	}
}
