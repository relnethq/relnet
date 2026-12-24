package dnstest

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// answer replies to req with one A record 100.64.0.9 (or NXDOMAIN for
// "nope."), echoing the question.
func answer(t *testing.T, req []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(req); err != nil {
		t.Errorf("unpack: %v", err)
		return nil
	}
	m.Response, m.Authoritative = true, true
	q := m.Questions[0]
	if q.Name.String() == "nope." {
		m.RCode = dnsmessage.RCodeNameError
	} else {
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 5},
			Body:   &dnsmessage.AResource{A: [4]byte{100, 64, 0, 9}},
		}}
	}
	b, err := m.Pack()
	if err != nil {
		t.Errorf("pack: %v", err)
	}
	return b
}

func TestQueryUDPAndTCP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(answer(t, buf[:n]), src)
		}
	}()
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err == nil {
				req := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, req); err == nil {
					resp := answer(t, req)
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
				}
			}
			c.Close()
		}
	}()
	ctx := context.Background()
	for name, q := range map[string]func(context.Context, string, string, dnsmessage.Type) (*dnsmessage.Message, error){"udp": Query, "tcp": QueryTCP} {
		m, err := q(ctx, pc.LocalAddr().String(), "db.mesh", dnsmessage.TypeA)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := Addrs(m); !slices.Equal(got, []string{"100.64.0.9"}) || m.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("%s: %v %v", name, got, m.RCode)
		}
		m, err = q(ctx, pc.LocalAddr().String(), "nope.", dnsmessage.TypeA)
		if err != nil || m.RCode != dnsmessage.RCodeNameError {
			t.Fatalf("%s nope: %v %v", name, m, err)
		}
	}
}

func TestQueryTimesOut(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200e6)
	defer cancel()
	if _, err := Query(ctx, pc.LocalAddr().String(), "db.mesh", dnsmessage.TypeA); err == nil {
		t.Fatal("no error without an answer")
	}
}
