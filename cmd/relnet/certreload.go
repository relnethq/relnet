package main

import (
	"crypto/tls"
	"log"
	"os"
	"sync"
	"time"
)

// certCheckEvery is how often, at most, relnet control -tls-cert looks at
// the certificate files for a new pair.
const certCheckEvery = 30 * time.Second

// certReloader serves -tls-cert/-tls-key and loads them again when either
// file changes (a renewed certificate is used without a restart). It looks
// at the files at most once every `every`, during a handshake. A pair that
// does not load (renewal half written, a typo) leaves the previous one in
// use, and is tried again when a file changes again.
type certReloader struct {
	certFile, keyFile string
	every             time.Duration
	now               func() time.Time

	mu      sync.Mutex
	cert    *tls.Certificate
	stamp   [2]fileStamp
	checked time.Time
}

// fileStamp is what says that a file changed.
type fileStamp struct {
	mod  time.Time
	size int64
}

func stampOf(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{fi.ModTime(), fi.Size()}, nil
}

// newCertReloader loads the pair once: an error here is fatal for the caller.
func newCertReloader(certFile, keyFile string, every time.Duration) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile, every: every, now: time.Now}
	st, err := r.stamps()
	if err != nil {
		return nil, err
	}
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r.cert, r.stamp, r.checked = &c, st, r.now()
	return r, nil
}

func (r *certReloader) stamps() ([2]fileStamp, error) {
	var st [2]fileStamp
	var err error
	if st[0], err = stampOf(r.certFile); err != nil {
		return st, err
	}
	st[1], err = stampOf(r.keyFile)
	return st, err
}

// GetCertificate is tls.Config.GetCertificate.
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.now(); now.Sub(r.checked) >= r.every {
		r.checked = now
		r.reload()
	}
	return r.cert, nil
}

func (r *certReloader) reload() {
	st, err := r.stamps()
	if err != nil {
		log.Printf("tls: %v; still serving the certificate loaded before", err)
		return
	}
	if st == r.stamp {
		return
	}
	r.stamp = st
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		log.Printf("tls: %s changed but does not load (%v); still serving the certificate loaded before", r.certFile, err)
		return
	}
	r.cert = &c
	if c.Leaf != nil {
		log.Printf("tls: loaded the new certificate in %s (valid until %s)", r.certFile, c.Leaf.NotAfter.Format(time.RFC3339))
	} else {
		log.Printf("tls: loaded the new certificate in %s", r.certFile)
	}
}
