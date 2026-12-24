package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

var validSubdomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Server accepts tunnel clients on the control port and routes public HTTP
// requests to them by subdomain.
type Server struct {
	Domain string // public base domain, e.g. "localhost:8080" or "tun.example.com"
	Token  string // shared secret; empty disables auth (dev only)

	mu       sync.RWMutex
	sessions map[string]*yamux.Session // nil value = reserved, handshake in progress
}

func NewServer(domain, token string) *Server {
	return &Server{Domain: domain, Token: token, sessions: map[string]*yamux.Session{}}
}

// ListenControl accepts tunnel clients until the listener fails.
func (s *Server) ListenControl(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("control listening on %s", addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleClient(c)
	}
}

func (s *Server) handleClient(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)

	var h hello
	if err := readJSON(br, &h); err != nil {
		c.Close()
		return
	}
	if s.Token != "" && subtle.ConstantTimeCompare([]byte(h.Token), []byte(s.Token)) != 1 {
		_ = writeJSON(c, welcome{Error: "invalid token"})
		c.Close()
		return
	}

	sub := h.Subdomain
	if sub == "" {
		sub = randomName()
	}
	if !validSubdomain.MatchString(sub) {
		_ = writeJSON(c, welcome{Error: "invalid subdomain"})
		c.Close()
		return
	}

	s.mu.Lock()
	if _, taken := s.sessions[sub]; taken {
		s.mu.Unlock()
		_ = writeJSON(c, welcome{Error: "subdomain in use"})
		c.Close()
		return
	}
	s.sessions[sub] = nil // reserve
	s.mu.Unlock()

	release := func() {
		s.mu.Lock()
		delete(s.sessions, sub)
		s.mu.Unlock()
	}

	if err := writeJSON(c, welcome{URL: fmt.Sprintf("http://%s.%s", sub, s.Domain)}); err != nil {
		release()
		c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})

	// The server opens streams, so it is the yamux "client".
	sess, err := yamux.Client(&bufConn{Conn: c, r: br}, nil)
	if err != nil {
		release()
		c.Close()
		return
	}
	s.mu.Lock()
	s.sessions[sub] = sess
	s.mu.Unlock()
	log.Printf("tunnel up: %s (%s)", sub, c.RemoteAddr())

	<-sess.CloseChan()
	release()
	log.Printf("tunnel down: %s", sub)
}

// ServeHTTP routes a public request to the tunnel that owns its subdomain.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sub, ok := strings.CutSuffix(stripPort(r.Host), "."+stripPort(s.Domain))
	if !ok {
		http.Error(w, "no tunnel for this host", http.StatusNotFound)
		return
	}
	s.mu.RLock()
	sess := s.sessions[sub]
	s.mu.RUnlock()
	if sess == nil {
		http.Error(w, "tunnel "+sub+" not found", http.StatusBadGateway)
		return
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = r.Host
			pr.SetXForwarded()
		},
		Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return sess.Open()
			},
			DisableKeepAlives: true, // one stream per request, for now
		},
	}
	proxy.ServeHTTP(w, r)
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func randomName() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
