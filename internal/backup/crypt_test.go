package backup

import (
	"bytes"
	"io"
	"slices"
	"testing"
)

// The encryption alone, without the sizes and sums of the archive inside:
// any cut, in particular between two chunks, is an error.
func TestEncryption(t *testing.T) {
	pass := []byte("p")
	for _, size := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 2 * chunkSize} {
		plain := bytes.Repeat([]byte{7}, size)
		var b bytes.Buffer
		e, err := newEncrypter(&b, pass)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Write(plain); err != nil {
			t.Fatal(err)
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		open := func(raw []byte) ([]byte, error) {
			d, err := newDecrypter(bytes.NewReader(raw), pass)
			if err != nil {
				return nil, err
			}
			return io.ReadAll(d)
		}
		raw := b.Bytes()
		if got, err := open(raw); err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%d bytes: read %d, %v", size, len(got), err)
		}
		head := len(encMagic) + saltSize
		for _, cut := range []int{head, head + chunkSize + 16, len(raw) - 1} {
			if cut >= len(raw) {
				continue
			}
			if _, err := open(raw[:cut]); err == nil {
				t.Errorf("%d bytes cut at %d: no error", size, cut)
			}
		}
	}
}

// Every chunk has a nonce of its own and opens only in its place, whatever
// the archive inside would notice.
func TestEncryption_ChunksInPlace(t *testing.T) {
	pass := []byte("p")
	seal := func(plain []byte) (head []byte, chunks [][]byte) {
		t.Helper()
		var b bytes.Buffer
		e, err := newEncrypter(&b, pass)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Write(plain); err != nil {
			t.Fatal(err)
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		n := len(encMagic) + saltSize
		return b.Bytes()[:n], slices.Collect(slices.Chunk(b.Bytes()[n:], chunkSize+e.aead.Overhead()))
	}

	if _, same := seal(make([]byte, 4*chunkSize)); len(same) != 4 || bytes.Equal(same[0], same[1]) || bytes.Equal(same[1], same[2]) {
		t.Fatalf("%d chunks; equal ones are encrypted alike", len(same))
	}

	var plain []byte
	for i := range 4 {
		plain = append(plain, bytes.Repeat([]byte{byte(i)}, chunkSize)...)
	}
	head, c := seal(plain)
	for _, tc := range []struct {
		name   string
		chunks [][]byte
		ok     bool
	}{
		{"as written", c, true},
		{"swapped", [][]byte{c[0], c[2], c[1], c[3]}, false},
		{"first two swapped", [][]byte{c[1], c[0], c[2], c[3]}, false},
		{"one removed", [][]byte{c[0], c[2], c[3]}, false},
		{"one repeated", [][]byte{c[0], c[1], c[1], c[2], c[3]}, false},
		{"last removed", c[:3], false},
		{"something after the last", [][]byte{c[0], c[1], c[2], c[3], c[3]}, false},
	} {
		d, err := newDecrypter(bytes.NewReader(slices.Concat(head, slices.Concat(tc.chunks...))), pass)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(d)
		if (err == nil) != tc.ok || tc.ok && !bytes.Equal(got, plain) {
			t.Errorf("%s: read %d bytes, %v", tc.name, len(got), err)
		}
	}
}
