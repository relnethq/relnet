// Package dnstest is a minimal DNS client for tests of the resolver
// (internal/dns) and of the agent: one question, one answer, over UDP or
// TCP. Frozen in M4 F0 (only the integrator changes it). Test-only.
package dnstest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Query asks addr ("ip:port") over UDP for name (with or without the
// trailing dot) and qtype, and returns the parsed response. A response
// whose ID or question does not match is an error. The default timeout is
// 2 s unless ctx has an earlier deadline.
func Query(ctx context.Context, addr, name string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	return query(ctx, "udp", addr, name, qtype)
}

// QueryTCP is Query over TCP (2-byte length prefix, RFC 1035 4.2.2).
func QueryTCP(ctx context.Context, addr, name string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	return query(ctx, "tcp", addr, name, qtype)
}

func query(ctx context.Context, network, addr, name string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	qn, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	id := uint16(rand.N(1 << 16))
	q := dnsmessage.Question{Name: qn, Type: qtype, Class: dnsmessage.ClassINET}
	req, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}).Pack()
	if err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	var resp []byte
	if network == "tcp" {
		msg := binary.BigEndian.AppendUint16(nil, uint16(len(req)))
		if _, err := c.Write(append(msg, req...)); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		resp = make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, resp); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.Write(req); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		resp = buf[:n]
	}
	var m dnsmessage.Message
	if err := m.Unpack(resp); err != nil {
		return nil, fmt.Errorf("dnstest: bad response: %w", err)
	}
	if m.ID != id || !m.Response {
		return nil, errors.New("dnstest: response does not match the query")
	}
	if len(m.Questions) != 1 || !strings.EqualFold(m.Questions[0].Name.String(), name) || m.Questions[0].Type != qtype {
		return nil, fmt.Errorf("dnstest: response question %v does not match", m.Questions)
	}
	return &m, nil
}

// Addrs returns the A (and AAAA, M6) records' addresses of m, in order.
func Addrs(m *dnsmessage.Message) []string {
	var out []string
	for _, a := range m.Answers {
		switch r := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, net.IP(r.A[:]).String())
		case *dnsmessage.AAAAResource: // M6
			out = append(out, net.IP(r.AAAA[:]).String())
		}
	}
	return out
}
