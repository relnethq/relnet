package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// HTTPS with a certificate from Let's Encrypt (ACME), obtained and renewed
// by the control itself: relnet control -acme-domain relnet.example.com
// serves the API and the panel on :443 and answers the HTTP-01 challenge on
// :80 (which otherwise redirects to https). The domain must resolve to this
// machine and ports 80 and 443 must be reachable from the Internet.
//
// One instance only: the certificate cache is a directory, not shared
// through PostgreSQL (refused with a postgres:// -db).

type acmeFlags struct {
	domain, email, cache, directory, httpListen string
}

func (f *acmeFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.domain, "acme-domain", "", "get and renew a TLS certificate for this domain from Let's Encrypt; serves https on -listen (default :443) and the ACME challenge on -acme-http")
	fs.StringVar(&f.email, "acme-email", "", "contact email for the Let's Encrypt account (expiry warnings)")
	fs.StringVar(&f.cache, "acme-cache", "acme", "directory keeping the ACME account and certificates (created 0700)")
	fs.StringVar(&f.directory, "acme-directory", "", "ACME directory URL (default Let's Encrypt production; e.g. the staging URL for tests)")
	fs.StringVar(&f.httpListen, "acme-http", ":80", "HTTP listen address for the ACME challenge and the redirect to https")
}

// check validates the flags against the rest of the control's.
func (f acmeFlags) check(tlsCert string, pg bool) error {
	if f.domain == "" {
		if f.email != "" || f.directory != "" {
			return errors.New("-acme-email and -acme-directory need -acme-domain")
		}
		return nil
	}
	switch {
	case tlsCert != "":
		return errors.New("-acme-domain and -tls-cert are exclusive")
	case pg:
		return errors.New("-acme-domain works with one instance (SQLite): with several, terminate TLS in the load balancer")
	case strings.ContainsAny(f.domain, "/:* ") || !strings.Contains(f.domain, "."):
		return fmt.Errorf("-acme-domain %q must be a plain host name like relnet.example.com", f.domain)
	case f.httpListen == "":
		return errors.New("-acme-http is needed for the HTTP-01 challenge")
	}
	return nil
}

func (f acmeFlags) manager() *autocert.Manager {
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(f.domain),
		Cache:      autocert.DirCache(f.cache),
		Email:      f.email,
	}
	if f.directory != "" {
		m.Client = &acme.Client{DirectoryURL: f.directory}
	}
	return m
}

// serveACME serves h over https with certificates from m on ln, and the
// challenge (plus a redirect to https) on f.httpListen, until ctx ends.
// ready runs once both listen.
func (f acmeFlags) serve(ctx context.Context, ln net.Listener, h http.Handler, ready func()) error {
	m := f.manager()
	tlsCfg := m.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12
	hs := newHTTPServer(h)
	hs.TLSConfig = tlsCfg
	challenge := newHTTPServer(m.HTTPHandler(nil))
	httpLn, err := net.Listen("tcp", f.httpListen)
	if err != nil {
		return fmt.Errorf("-acme-http: %w (Let's Encrypt checks the domain on port 80)", err)
	}
	go func() {
		if err := challenge.Serve(httpLn); err != nil && err != http.ErrServerClosed {
			log.Printf("acme: http listener: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = challenge.Shutdown(shutdown)
		_ = hs.Shutdown(shutdown)
	}()
	// Ask for the certificate now, not on the first visit, so a DNS or
	// firewall mistake shows in the log at start.
	go func() {
		hello := &tls.ClientHelloInfo{ServerName: f.domain, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
		if _, err := m.GetCertificate(hello); err != nil {
			log.Printf("acme: no certificate for %s yet: %v (does %s resolve to this machine, and are ports 80 and 443 open?)", f.domain, err, f.domain)
		} else {
			log.Printf("acme: certificate for %s ready", f.domain)
		}
	}()
	log.Printf("control API on https://%s (Let's Encrypt; challenge on %s)", f.domain, f.httpListen)
	ready()
	err = hs.ServeTLS(ln, "", "")
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
