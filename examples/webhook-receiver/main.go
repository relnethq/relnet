// Command webhook-receiver is a minimal relnet webhook endpoint: it checks
// the Standard Webhooks signature of every request and prints each event as
// one line on stdout ("<type> <event JSON>"), or "firma inválida" (invalid
// signature) when the check fails.
//
//	WEBHOOK_SECRET=whsec_... go run ./examples/webhook-receiver -listen localhost:9000
//
// It uses only the standard library; copy verify into your own receiver.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	listen := flag.String("listen", "localhost:9000", "listen address")
	tolerance := flag.Duration("tolerance", 5*time.Minute, "max clock skew of webhook-timestamp (0 = do not check)")
	flag.Parse()
	secret := os.Getenv("WEBHOOK_SECRET")
	if !strings.HasPrefix(secret, "whsec_") {
		log.Fatal("set WEBHOOK_SECRET to the whsec_... secret printed by `relnet webhook create`")
	}
	log.Printf("listening on http://%s", *listen)
	log.Fatal(http.ListenAndServe(*listen, handler(secret, *tolerance, os.Stdout, time.Now)))
}

func handler(secret string, tolerance time.Duration, out io.Writer, now func() time.Time) http.Handler {
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if err := verify(secret, r.Header, body, tolerance, now()); err != nil {
			fmt.Fprintf(out, "firma inválida: %v\n", err)
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		var ev struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(body, &ev)
		var compact bytes.Buffer
		if json.Compact(&compact, body) != nil {
			compact.Reset()
			compact.Write(body)
		}
		fmt.Fprintf(out, "%s %s\n", ev.Type, compact.Bytes())
		w.WriteHeader(http.StatusNoContent)
	})
}

// verify checks a Standard Webhooks signature: webhook-signature holds one
// or more space-separated "v1,<base64 HMAC-SHA256(key, id.timestamp.body)>",
// where key is the base64 part of the secret after "whsec_".
func verify(secret string, h http.Header, body []byte, tolerance time.Duration, now time.Time) error {
	id, ts, sigs := h.Get("webhook-id"), h.Get("webhook-timestamp"), h.Get("webhook-signature")
	if id == "" || ts == "" || sigs == "" {
		return errors.New("missing webhook-id, webhook-timestamp or webhook-signature")
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return errors.New("bad webhook-timestamp")
	}
	if skew := now.Sub(time.Unix(sec, 0)); tolerance > 0 && (skew > tolerance || skew < -tolerance) {
		return fmt.Errorf("timestamp off by %s", skew.Round(time.Second))
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return errors.New("bad secret")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(body)
	want := []byte(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	for _, s := range strings.Fields(sigs) {
		if v, ok := strings.CutPrefix(s, "v1,"); ok && hmac.Equal([]byte(v), want) {
			return nil
		}
	}
	return errors.New("no matching signature")
}
