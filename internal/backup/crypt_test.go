package backup

import (
	"bytes"
	"io"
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
