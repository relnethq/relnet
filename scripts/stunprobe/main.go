// Command stunprobe measures a NAT's mapping behaviour for the root NAT lab
// (scripts/nat-lab.sh): from one local UDP port it asks
// several STUN servers (relnet's STUN subset, internal/stun) and prints the
// mapping each one saw. The same port mapped to the same public ip:port for
// every server = endpoint-independent mapping (MASQUERADE); different ports
// = destination-dependent (symmetric, MASQUERADE --random-fully).
//
//	stunprobe [-local :4000] [-timeout 2s] SERVER...   one line "SERVER MAPPED" per server, then
//	                                                   "mapping same|different"; exit 1 if a server
//	                                                   did not answer
//	stunprobe -serve ADDR...                           answer Binding requests on ADDR (lab self-test,
//	                                                   when no relnet control serves STUN)
//
// Lab tool, not part of the relnet binary.
package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"relnet/internal/stun"
)

func main() {
	local := flag.String("local", ":4000", "local UDP address the requests leave from")
	timeout := flag.Duration("timeout", 2*time.Second, "how long to wait for each answer")
	serve := flag.Bool("serve", false, "answer Binding requests on the given addresses instead")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: stunprobe [-local ADDR] [-timeout D] SERVER... | stunprobe -serve ADDR...")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *serve {
		errc := make(chan error, flag.NArg())
		for _, a := range flag.Args() {
			go func() { errc <- serveOn(a) }()
		}
		fmt.Fprintln(os.Stderr, "stunprobe:", <-errc)
		os.Exit(1)
	}
	os.Exit(probe(*local, *timeout, flag.Args()))
}

func probe(local string, timeout time.Duration, servers []string) int {
	pc, err := net.ListenPacket("udp4", local)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stunprobe:", err)
		return 1
	}
	defer pc.Close()
	var seen []netip.AddrPort
	rc := 0
	for _, s := range servers {
		srv, err := netip.ParseAddrPort(s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "stunprobe: server %q: %v\n", s, err)
			return 2
		}
		m, err := ask(pc, srv, timeout)
		if err != nil {
			fmt.Printf("%s none\n", srv)
			fmt.Fprintf(os.Stderr, "stunprobe: %s: %v\n", srv, err)
			rc = 1
			continue
		}
		fmt.Printf("%s %s\n", srv, m)
		seen = append(seen, m)
	}
	if rc == 0 && len(seen) > 1 {
		verdict := "same"
		for _, m := range seen[1:] {
			if m != seen[0] {
				verdict = "different"
			}
		}
		fmt.Println("mapping", verdict)
	}
	return rc
}

// ask sends one relnet Binding request (padded to stun.RequestLen, so the
// ratio-1 rule lets the server answer) and waits for its response.
func ask(pc net.PacketConn, srv netip.AddrPort, timeout time.Duration) (netip.AddrPort, error) {
	var id stun.TxID
	_, _ = rand.Read(id[:])
	if _, err := pc.WriteTo(stun.Request(id), net.UDPAddrFromAddrPort(srv)); err != nil {
		return netip.AddrPort{}, err
	}
	_ = pc.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1500)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return netip.AddrPort{}, fmt.Errorf("no answer in %s", timeout)
			}
			return netip.AddrPort{}, err
		}
		got, mapped, err := stun.ParseResponse(buf[:n])
		if err == nil && got == id {
			return mapped, nil
		}
	}
}

func serveOn(addr string) error {
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return err
	}
	defer pc.Close()
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		b := buf[:n]
		// A relnet Binding request: type 0x0001, at least as long as the
		// answer (ratio 1).
		if !stun.Is(b) || b[0] != 0x00 || b[1] != 0x01 || n < stun.ResponseLen6 {
			continue
		}
		var id stun.TxID
		copy(id[:], b[8:20])
		_, _ = pc.WriteTo(stun.Response(id, from.(*net.UDPAddr).AddrPort()), from)
	}
}
