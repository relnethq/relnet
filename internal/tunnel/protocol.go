// Package tunnel implements the public HTTP tunnel: a server with a public
// address and clients that expose local services through an outbound,
// multiplexed connection.
//
// Wire protocol (control port):
//
//  1. Client sends one JSON line: hello{token, subdomain}.
//  2. Server answers one JSON line: welcome{url} or welcome{error}.
//  3. The same TCP connection becomes a yamux session. The server opens
//     one stream per incoming public request; the client pipes each stream
//     to the local service.
package tunnel

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
)

type hello struct {
	Token     string `json:"token"`
	Subdomain string `json:"subdomain,omitempty"`
}

type welcome struct {
	URL   string `json:"url,omitempty"`
	Error string `json:"error,omitempty"`
}

func writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func readJSON(r *bufio.Reader, v any) error {
	line, err := r.ReadBytes('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v)
}

// bufConn keeps bytes already buffered during the handshake so yamux
// does not lose them.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }
