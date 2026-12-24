package tunnel

import (
	"bufio"
	"errors"
	"io"
	"log"
	"net"
	"strconv"

	"github.com/hashicorp/yamux"
)

// Client exposes a local TCP address through a tunnel server.
type Client struct {
	Server    string // control address, e.g. "localhost:7000"
	Token     string
	Subdomain string // optional; random if empty
	Local     string // local address to expose, e.g. "localhost:3000"
}

// Run connects once and serves until the connection drops.
func (c *Client) Run() error {
	conn, err := net.Dial("tcp", c.Server)
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := writeJSON(conn, hello{Token: c.Token, Subdomain: c.Subdomain}); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	var w welcome
	if err := readJSON(br, &w); err != nil {
		return err
	}
	if w.Error != "" {
		return errors.New(w.Error)
	}
	log.Printf("forwarding %s -> %s", w.URL, c.Local)

	sess, err := yamux.Server(&bufConn{Conn: conn, r: br}, nil)
	if err != nil {
		return err
	}
	for {
		st, err := sess.Accept()
		if err != nil {
			return err
		}
		go c.handle(st)
	}
}

func (c *Client) handle(st net.Conn) {
	defer st.Close()
	local, err := net.Dial("tcp", c.Local)
	if err != nil {
		log.Printf("local %s unreachable: %v", c.Local, err)
		msg := "local service unreachable\n"
		_, _ = io.WriteString(st, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: "+strconv.Itoa(len(msg))+"\r\n\r\n"+msg)
		return
	}
	defer local.Close()

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(local, st); done <- struct{}{} }()
	go func() { _, _ = io.Copy(st, local); done <- struct{}{} }()
	<-done
}
