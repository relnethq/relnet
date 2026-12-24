// Command viaspike is the M8 F0 SP7/SP8 lab tool (scripts/spike-via.sh): the translator on its TUN (via.Open), a test
// server for the two "same /24" LANs, a UDP client, the synthetic via
// DNS and a Go HTTP client (Happy Eyeballs). Lab tool, not part of relnet.
//
//	viaspike tun -via64 P -mesh64 P -site N [-stats FILE]   via.Open, as the agent runs it
//	viaspike serve -id A [-http :8080] [-udp :9000]     GET / → "A"; GET /bytes?n=N → N bytes; UDP: "A" + echo
//	viaspike udp -addr [ip]:port [-size N]               prints "<id> <len>"; "refused" + exit 3 on ICMP unreachable
//	viaspike dns -listen 127.0.0.1:53 -via64 P -suffix mesh -sites 7,8
//	viaspike get URL                                     Go resolver + Happy Eyeballs; prints "<body> <seconds>"
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	mdns "relnet/internal/dns"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: viaspike tun|serve|udp|dns|get ...")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "tun":
		err = runTUN(ctx, os.Args[2:])
	case "serve":
		err = serve(ctx, os.Args[2:])
	case "udp":
		err = udp(os.Args[2:])
	case "dns":
		err = dns(ctx, os.Args[2:])
	case "get":
		err = get(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "viaspike:", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	id := fs.String("id", "", "identity answered")
	httpAddr := fs.String("http", ":8080", "HTTP listen address")
	udpAddr := fs.String("udp", ":9000", "UDP listen address")
	fs.Parse(args)
	pc, err := net.ListenPacket("udp", *udpAddr)
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			out := append([]byte(*id+" "), buf[:n]...)
			pc.WriteTo(out, from)
		}
	}()
	zero := make([]byte, 1<<20)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, *id) })
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		for n > 0 {
			k := min(n, len(zero))
			if _, err := w.Write(zero[:k]); err != nil {
				return
			}
			n -= k
		}
	})
	srv := &http.Server{Addr: *httpAddr, Handler: mux}
	go func() {
		<-ctx.Done()
		srv.Close()
		pc.Close()
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func udp(args []string) error {
	fs := flag.NewFlagSet("udp", flag.ExitOnError)
	addr := fs.String("addr", "", "[ip]:port")
	size := fs.Int("size", 4, "payload size")
	timeout := fs.Duration("timeout", 2*time.Second, "")
	fs.Parse(args)
	c, err := net.Dial("udp", *addr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(*timeout))
	if _, err := c.Write(make([]byte, *size)); err != nil {
		return err
	}
	buf := make([]byte, 65536)
	n, err := c.Read(buf)
	if errors.Is(err, syscall.ECONNREFUSED) {
		fmt.Println("refused")
		os.Exit(3)
	}
	if err != nil {
		return err
	}
	id, _, _ := strings.Cut(string(buf[:n]), " ")
	fmt.Println(id, n-len(id)-1)
	return nil
}

func dns(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dns", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:53", "")
	via64 := fs.String("via64", "", "via /64")
	suffix := fs.String("suffix", "mesh", "")
	sites := fs.String("sites", "", "comma-separated site ids")
	fs.Parse(args)
	p, err := netip.ParsePrefix(*via64)
	if err != nil {
		return err
	}
	s := mdns.ViaZone{Prefix: p, Suffix: *suffix, Sites: map[uint32]bool{}}
	for _, v := range strings.Split(*sites, ",") {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return err
		}
		s.Sites[uint32(n)] = true
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return nil
		}
		if b := respond(s, buf[:n]); b != nil {
			pc.WriteTo(b, from)
		}
	}
}

// respond builds the answer to the DNS query q with s (REFUSED outside it).
func respond(s mdns.ViaZone, q []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(q) != nil || len(m.Questions) != 1 {
		return nil
	}
	qq := m.Questions[0]
	m.Response, m.Authoritative = true, true
	m.Additionals, m.Answers = nil, nil
	rc, a, ptr, ok := s.Answer(qq.Name.String(), qq.Type)
	if !ok {
		rc = dnsmessage.RCodeRefused
	}
	m.RCode = rc
	h := dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: 5}
	if a.IsValid() {
		h.Type = dnsmessage.TypeAAAA
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
	}
	if ptr != "" {
		if n, err := dnsmessage.NewName(ptr + "."); err == nil {
			h.Type = dnsmessage.TypePTR
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.PTRResource{PTR: n}})
		}
	}
	b, _ := m.Pack()
	return b
}

func get(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: get URL")
	}
	start := time.Now()
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get(args[0])
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	fmt.Printf("%s %.3f\n", strings.TrimSpace(string(b)), time.Since(start).Seconds())
	return nil
}
