package backup

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

// An encrypted backup is encMagic | 32-byte salt | chunks. The key is
// scrypt(passphrase, salt), so every file has its own. Each chunk is
// ChaCha20-Poly1305 over chunkSize bytes of the archive (the last one may be
// shorter), with the header as additional data and the nonce
//
//	chunk number (11 bytes, big endian) | 1 in the last chunk, else 0
//
// so chunks that were removed, reordered or added do not open. The cost of
// scrypt goes with the version in encMagic, never in the file.
const (
	encMagic  = "relnet-backup-encrypted-v1\n"
	saltSize  = 32
	chunkSize = 64 << 10

	scryptN = 1 << 17 // 128 MiB
	scryptR = 8
	scryptP = 1
)

var errDamaged = errors.New("the backup is damaged or incomplete")

// ReadPassphrase is the first line of a -passphrase-file.
func ReadPassphrase(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4<<10+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 4<<10 {
		return nil, fmt.Errorf("%s: too long for a passphrase", path)
	}
	b = bytes.TrimRight(b, "\r\n")
	if bytes.ContainsAny(b, "\r\n") {
		return nil, fmt.Errorf("%s: want the passphrase on a single line", path)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s: the passphrase is empty", path)
	}
	return b, nil
}

func newAEAD(passphrase, salt []byte) (cipher.AEAD, error) {
	key, err := scrypt.Key(passphrase, salt, scryptN, scryptR, scryptP, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

func chunkNonce(n uint64, last bool) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(nonce[3:11], n)
	if last {
		nonce[11] = 1
	}
	return nonce
}

type encrypter struct {
	w      io.Writer
	aead   cipher.AEAD
	header []byte
	buf    []byte
	n      uint64
}

// newEncrypter writes the header; Close writes the last chunk.
func newEncrypter(w io.Writer, passphrase []byte) (*encrypter, error) {
	header := append([]byte(encMagic), make([]byte, saltSize)...)
	salt := header[len(encMagic):]
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	aead, err := newAEAD(passphrase, salt)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(header); err != nil {
		return nil, err
	}
	return &encrypter{w: w, aead: aead, header: header}, nil
}

func (e *encrypter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if len(e.buf) == chunkSize { // more follows: not the last one
			if err := e.flush(false); err != nil {
				return 0, err
			}
		}
		k := min(chunkSize-len(e.buf), len(p))
		e.buf = append(e.buf, p[:k]...)
		p = p[k:]
	}
	return n, nil
}

func (e *encrypter) flush(last bool) error {
	_, err := e.w.Write(e.aead.Seal(nil, chunkNonce(e.n, last), e.buf, e.header))
	e.n++
	e.buf = e.buf[:0]
	return err
}

func (e *encrypter) Close() error { return e.flush(true) }

type decrypter struct {
	r      *bufio.Reader
	aead   cipher.AEAD
	header []byte
	plain  []byte // opened, not read yet
	n      uint64
	last   bool
}

// newDecrypter reads the archive of an encrypted backup: r starts at its
// header.
func newDecrypter(r io.Reader, passphrase []byte) (*decrypter, error) {
	header := make([]byte, len(encMagic)+saltSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, errDamaged
	}
	aead, err := newAEAD(passphrase, header[len(encMagic):])
	if err != nil {
		return nil, err
	}
	return &decrypter{r: bufio.NewReaderSize(r, chunkSize), aead: aead, header: header}, nil
}

func (d *decrypter) Read(p []byte) (int, error) {
	for len(d.plain) == 0 {
		if d.last {
			return 0, io.EOF
		}
		sealed := make([]byte, chunkSize+d.aead.Overhead())
		n, err := io.ReadFull(d.r, sealed)
		switch {
		case err == io.EOF || err == io.ErrUnexpectedEOF:
			d.last = true
		case err != nil:
			return 0, err
		default:
			if _, err := d.r.Peek(1); err == io.EOF {
				d.last = true
			} else if err != nil {
				return 0, err
			}
		}
		plain, err := d.aead.Open(nil, chunkNonce(d.n, d.last), sealed[:n], d.header)
		if err != nil {
			if d.n == 0 {
				return 0, errors.New("wrong passphrase, or the backup is damaged")
			}
			return 0, errDamaged
		}
		d.plain = plain
		d.n++
	}
	n := copy(p, d.plain)
	d.plain = d.plain[n:]
	return n, nil
}
