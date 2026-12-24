package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// shortTimeouts shrinks the control's HTTP timeouts for a test.
func shortTimeouts(t *testing.T, read, idle time.Duration) {
	h, r, i := httpReadHeaderTimeout, httpReadTimeout, httpIdleTimeout
	httpReadHeaderTimeout, httpReadTimeout, httpIdleTimeout = read, read, idle
	t.Cleanup(func() { httpReadHeaderTimeout, httpReadTimeout, httpIdleTimeout = h, r, i })
}

func serveTest(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := newHTTPServer(h)
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
	return ln.Addr().String()
}

// closedWithin reports whether the server closes c within d.
func closedWithin(t *testing.T, c net.Conn, d time.Duration) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return true
}

// S8/B9: a client sending its body byte by byte held the connection (and a
// goroutine) for as long as it liked.
func TestHTTPServer_SlowBodyIsCut(t *testing.T) {
	shortTimeouts(t, 300*time.Millisecond, time.Minute)
	addr := serveTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
	}))
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST /v1/auth/session HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{")
	if !closedWithin(t, c, 3*time.Second) {
		t.Fatal("a slow body keeps the connection open")
	}
}

// S8/B9: idle keep-alive connections are closed.
func TestHTTPServer_IdleIsClosed(t *testing.T) {
	shortTimeouts(t, time.Minute, 300*time.Millisecond)
	addr := serveTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if !closedWithin(t, c, 3*time.Second) {
		t.Fatal("an idle keep-alive connection stays open")
	}
}

// ReadTimeout must not cut a long-poll: once the body is read, the handler
// may take longer than ReadTimeout and its context stays alive.
func TestHTTPServer_LongPollOutlivesReadTimeout(t *testing.T) {
	shortTimeouts(t, 200*time.Millisecond, time.Minute)
	addr := serveTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		select {
		case <-r.Context().Done():
			http.Error(w, "canceled", http.StatusServiceUnavailable)
		case <-time.After(time.Second):
			_, _ = io.WriteString(w, "ok")
		}
	}))
	res, err := http.Post("http://"+addr+"/v1/poll", "application/json", strings.NewReader(`{"wait":"60s"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("long-poll: %d %q", res.StatusCode, b)
	}
}
