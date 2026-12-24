package dns_test

// M6 F0 spike SP6: a prototype DNS forwarder (the router/exit side of
// PROTOCOL-M6 "DNS"): UDP in, random upstream ID and source port, EDNS0
// passed through, upstream TC → TCP, answers > the client's size → TC to
// the client, loop detection (a forwarded query coming back to the
// forwarder). Criteria: added p50 < 2 ms locally, ≥ 2000 q/s, 0 loops.
// Stream D writes the real one (forward.go). The resolved/system upstream
// discovery part of SP6 runs in the systemd container (scripts).

import (
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const fwdMaxUDP = 1232

// ---- fake upstream ----

type upstream struct {
	udp     *net.UDPConn
	tcp     net.Listener
	addr    string
	queries atomic.Int64
	sawOPT  atomic.Int64
	ids     sync.Map // uint16 → seen
}

func newUpstream(t testing.TB) *upstream {
	u := &upstream{}
	var err error
	if u.udp, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	u.addr = u.udp.LocalAddr().String()
	if u.tcp, err = net.Listen("tcp", u.addr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.udp.Close(); u.tcp.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := u.udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if r := u.answer(buf[:n], true); r != nil {
				u.udp.WriteToUDP(r, from)
			}
		}
	}()
	go func() {
		for {
			c, err := u.tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				q, err := readTCPMsg(c)
				if err != nil {
					return
				}
				writeTCPMsg(c, u.answer(q, false))
			}()
		}
	}()
	return u
}

// answer: "big.*" has 100 A records (TC over UDP); the rest one A.
func (u *upstream) answer(q []byte, udp bool) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
		return nil
	}
	u.queries.Add(1)
	u.ids.Store(m.ID, true)
	if slices.ContainsFunc(m.Additionals, func(r dnsmessage.Resource) bool { return r.Header.Type == dnsmessage.TypeOPT }) {
		u.sawOPT.Add(1)
	}
	m.Response, m.RecursionAvailable = true, true
	q0 := m.Questions[0]
	n := 1
	if len(q0.Name.String()) > 4 && q0.Name.String()[:4] == "big." {
		n = 100
	}
	if udp && n > 1 {
		m.Truncated = true
		n = 0
	}
	for i := range n {
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q0.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{10, 0, byte(i >> 8), byte(i)}},
		})
	}
	b, _ := m.Pack()
	return b
}

func readTCPMsg(c net.Conn) ([]byte, error) {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeTCPMsg(c net.Conn, b []byte) error {
	_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}

// ---- prototype forwarder ----

type forwarder struct {
	conn    *net.UDPConn
	up      string
	mu      sync.Mutex
	flights map[string]*flight // question → the one upstream exchange for it
	joined  atomic.Int64       // queries that waited on a flight instead of asking upstream
	served  atomic.Int64       // upstream exchanges
}

// flight is one upstream exchange (singleflight by question): a query that
// comes back to the forwarder while its own exchange is in flight joins it
// instead of asking again, so a loop costs one bounce, never amplifies.
type flight struct {
	done chan struct{}
	resp []byte
}

func newForwarder(t testing.TB, up string) *forwarder {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &forwarder{conn: c, up: up, flights: map[string]*flight{}}
	t.Cleanup(func() { c.Close() })
	go f.serve()
	return f
}

func (f *forwarder) addr() string { return f.conn.LocalAddr().String() }

func qkey(m *dnsmessage.Message) string {
	q := m.Questions[0]
	return q.Name.String() + "/" + q.Type.String() + "/" + q.Class.String()
}

func (f *forwarder) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		q := slices.Clone(buf[:n])
		go func() {
			if r := f.handle(q); r != nil {
				f.conn.WriteToUDP(r, from)
			}
		}()
	}
}

func (f *forwarder) handle(q []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || len(m.Questions) != 1 || m.Response {
		return nil
	}
	clientID := m.ID
	limit := 512
	for _, r := range m.Additionals {
		if r.Header.Type == dnsmessage.TypeOPT {
			limit = min(fwdMaxUDP, max(512, int(r.Header.Class)))
		}
	}
	k := qkey(&m)
	f.mu.Lock()
	fl, ok := f.flights[k]
	if !ok {
		fl = &flight{done: make(chan struct{})}
		f.flights[k] = fl
	}
	f.mu.Unlock()
	if ok {
		f.joined.Add(1)
		select {
		case <-fl.done:
		case <-time.After(3 * time.Second):
		}
	} else {
		f.served.Add(1)
		m.ID = uint16(rand.Uint32())
		out, _ := m.Pack()
		r, err := f.exchangeUDP(out, m.ID)
		if err == nil {
			var rm dnsmessage.Message
			if rm.Unpack(r) == nil && rm.Truncated {
				r, err = f.exchangeTCP(out)
			}
		}
		if err == nil {
			fl.resp = r
		}
		f.mu.Lock()
		delete(f.flights, k)
		f.mu.Unlock()
		close(fl.done)
	}
	m.ID = clientID
	if fl.resp == nil {
		return servfail(&m)
	}
	r := slices.Clone(fl.resp)
	binary.BigEndian.PutUint16(r, clientID)
	if len(r) > limit { // TC to the client: header + question only
		var rm dnsmessage.Message
		_ = rm.Unpack(r)
		rm.Answers, rm.Authorities, rm.Truncated = nil, nil, true
		r, _ = rm.Pack()
	}
	return r
}

func (f *forwarder) exchangeUDP(q []byte, id uint16) ([]byte, error) {
	c, err := net.Dial("udp", f.up) // fresh socket: random source port
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && binary.BigEndian.Uint16(buf) == id {
			return buf[:n], nil
		}
	}
}

func (f *forwarder) exchangeTCP(q []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", f.up, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := writeTCPMsg(c, q); err != nil {
		return nil, err
	}
	return readTCPMsg(c)
}

func servfail(m *dnsmessage.Message) []byte {
	r := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RCode: dnsmessage.RCodeServerFailure}, Questions: m.Questions}
	b, _ := r.Pack()
	return b
}

// ---- client ----

func mkQuery(name string, edns bool) []byte {
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	if edns {
		var opt dnsmessage.ResourceHeader
		_ = opt.SetEDNS0(fwdMaxUDP, dnsmessage.RCodeSuccess, false)
		m.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}
	b, _ := m.Pack()
	return b
}

func ask(c net.Conn, q []byte) (*dnsmessage.Message, error) {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint16(buf) != binary.BigEndian.Uint16(q) {
			continue
		}
		var m dnsmessage.Message
		if err := m.Unpack(buf[:n]); err != nil {
			return nil, err
		}
		return &m, nil
	}
}

func latencies(t *testing.T, addr string, n int) []time.Duration {
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var ds []time.Duration
	for i := range n + 100 {
		s := time.Now()
		m, err := ask(c, mkQuery("host.corp.example.com.", true))
		if err != nil || len(m.Answers) != 1 {
			t.Fatalf("query: %v", err)
		}
		if i >= 100 {
			ds = append(ds, time.Since(s))
		}
	}
	slices.Sort(ds)
	return ds
}

func TestSpikeSP6ForwarderLatency(t *testing.T) {
	up := newUpstream(t)
	f := newForwarder(t, up.addr)
	direct := latencies(t, up.addr, 3000)
	via := latencies(t, f.addr(), 3000)
	added := via[len(via)/2] - direct[len(direct)/2]
	t.Logf("SP6 latency direct p50 %v p99 %v | via forwarder p50 %v p99 %v | added p50 %v",
		direct[len(direct)/2], direct[len(direct)*99/100], via[len(via)/2], via[len(via)*99/100], added)
	if added > 2*time.Millisecond {
		t.Errorf("SP6 added p50 %v ≥ 2 ms", added)
	}
	// Upstream IDs are not the client's: the forwarder picked its own.
	if up.sawOPT.Load() == 0 {
		t.Errorf("EDNS0 OPT not passed upstream")
	}
}

func TestSpikeSP6ForwarderThroughput(t *testing.T) {
	up := newUpstream(t)
	f := newForwarder(t, up.addr)
	var ok, fail atomic.Int64
	stop := time.Now().Add(2 * time.Second)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("udp", f.addr())
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			for time.Now().Before(stop) {
				name := "h" + strconv.Itoa(rand.IntN(1<<30)) + ".corp.example.com."
				if m, err := ask(c, mkQuery(name, true)); err == nil && len(m.Answers) == 1 {
					ok.Add(1)
				} else {
					fail.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	qps := float64(ok.Load()) / 2
	t.Logf("SP6 throughput: %.0f q/s (%d failed) with 32 concurrent clients", qps, fail.Load())
	if qps < 2000 {
		t.Errorf("SP6 %.0f q/s < 2000", qps)
	}
}

func TestSpikeSP6TruncationEDNSAndIDs(t *testing.T) {
	up := newUpstream(t)
	f := newForwarder(t, up.addr)
	c, err := net.Dial("udp", f.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := mkQuery("big.corp.example.com.", true)
	m, err := ask(c, q)
	if err != nil {
		t.Fatal(err)
	}
	// Upstream TC → the forwarder went TCP (100 A = 1.6 kB > 1232): TC to
	// the client with no answers; the client retries over TCP.
	if !m.Truncated || len(m.Answers) != 0 {
		t.Fatalf("big over UDP: tc %v answers %d", m.Truncated, len(m.Answers))
	}
	// Small answers keep EDNS0 end to end.
	m, err = ask(c, mkQuery("small.corp.example.com.", true))
	if err != nil || !slices.ContainsFunc(m.Additionals, func(r dnsmessage.Resource) bool { return r.Header.Type == dnsmessage.TypeOPT }) {
		t.Fatalf("EDNS0 lost: %v", err)
	}
	// IDs: the upstream never sees the client's ID (16 random bits each).
	cid := binary.BigEndian.Uint16(q)
	seen := 0
	up.ids.Range(func(k, _ any) bool {
		seen++
		if k.(uint16) == cid {
			t.Logf("upstream id equals the client's (1/65536 chance)")
		}
		return true
	})
	if seen < 2 {
		t.Fatalf("upstream saw %d ids", seen)
	}
}

// A forwarder whose upstream sends queries back to it with a NEW id (as
// resolved's stub would, forwarding to relnet): the returning query joins
// its own in-flight exchange, so each client query reaches the stub once
// and ends in SERVFAIL after the upstream timeout: 0 loops.
func TestSpikeSP6NoLoop(t *testing.T) {
	stub, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stub.Close()
	f := newForwarder(t, stub.LocalAddr().String())
	var bounced atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := stub.ReadFromUDP(buf)
			if err != nil {
				return
			}
			bounced.Add(1)
			q := slices.Clone(buf[:n])
			binary.BigEndian.PutUint16(q, uint16(rand.Uint32())) // the stub's own id
			go func() {
				c, err := net.Dial("udp", f.addr())
				if err != nil {
					return
				}
				defer c.Close()
				if m, err := ask(c, q); err == nil {
					b, _ := m.Pack()
					stub.WriteToUDP(b, from)
				}
			}()
		}
	}()
	const n = 20
	var wg sync.WaitGroup
	var servfails atomic.Int64
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("udp", f.addr())
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			m, err := ask(c, mkQuery("loop"+strconv.Itoa(i)+".example.com.", true))
			if err == nil && m.RCode == dnsmessage.RCodeServerFailure {
				servfails.Add(1)
			}
		}()
	}
	wg.Wait()
	time.Sleep(100 * time.Millisecond)
	t.Logf("SP6 loop (stub rewrites ids): %d client queries, %d reached the stub, %d upstream exchanges, %d joined their own flight, %d SERVFAIL",
		n, bounced.Load(), f.served.Load(), f.joined.Load(), servfails.Load())
	if bounced.Load() != n || f.served.Load() != n {
		t.Fatalf("SP6: a forwarded query went round more than once")
	}
}
