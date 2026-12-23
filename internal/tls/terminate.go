package tls

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"time"
)

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func terminateTLS(src net.Conn, hello []byte, config *tls.Config) (*tls.Conn, error) {
	conn := tls.Server(&replayConn{
		Conn:   src,
		reader: io.MultiReader(bytes.NewReader(hello), src),
	}, config)
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	if err := conn.Handshake(); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return conn, nil
}
