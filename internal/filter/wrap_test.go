package filter

import (
	"os"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

type recTUN struct {
	written [][]byte
	toRead  [][]byte
}

func (r *recTUN) File() *os.File { return nil }
func (r *recTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := min(len(bufs), len(r.toRead))
	for i := 0; i < n; i++ {
		sizes[i] = copy(bufs[i][offset:], r.toRead[i])
	}
	return n, nil
}
func (r *recTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		r.written = append(r.written, b[offset:])
	}
	return len(bufs), nil
}
func (r *recTUN) MTU() (int, error)        { return 1280, nil }
func (r *recTUN) Name() (string, error)    { return "rec", nil }
func (r *recTUN) Events() <-chan tun.Event { return nil }
func (r *recTUN) Close() error             { return nil }
func (r *recTUN) BatchSize() int           { return 4 }

func withOffset(off int, pkts ...[]byte) [][]byte {
	var out [][]byte
	for _, p := range pkts {
		out = append(out, append(make([]byte, off), p...))
	}
	return out
}

func TestWrapWriteDropsDeniedKeepsOrder(t *testing.T) {
	rec := &recTUN{}
	dev, f := Wrap(rec, nil)
	if err := f.Set(self, []Rule{{Src: peerA, Ports: []uint16{5432}}}); err != nil {
		t.Fatal(err)
	}
	ok1 := tcp(peerA, self, 1, 5432, tcpSYN)
	bad := tcp(peerA, self, 1, 22, tcpSYN)
	ok2 := udp(peerA, self, 2, 5432)
	n, err := dev.Write(withOffset(16, ok1, bad, ok2, bad), 16)
	if err != nil || n != 4 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if len(rec.written) != 2 || string(rec.written[0]) != string(ok1) || string(rec.written[1]) != string(ok2) {
		t.Fatalf("written %d packets", len(rec.written))
	}
	rec.written = nil
	if n, err := dev.Write(withOffset(16, bad), 16); err != nil || n != 1 || len(rec.written) != 0 {
		t.Fatalf("all-denied batch: n=%d err=%v written=%d", n, err, len(rec.written))
	}
}

func TestWrapReadDropsIPv6(t *testing.T) {
	rec := &recTUN{toRead: [][]byte{udp(self, peerA, 1, 53), ip6()}}
	dev, _ := Wrap(rec, nil)
	bufs := [][]byte{make([]byte, 1500), make([]byte, 1500)}
	sizes := make([]int, 2)
	n, err := dev.Read(bufs, sizes, 16)
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if sizes[0] == 0 || sizes[1] != 0 {
		t.Fatalf("sizes %v", sizes)
	}
}
