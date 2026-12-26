package xnet

import (
	"bufio"
	"io"
	"net"
)

// BufferedConn preserves bytes read ahead during a protocol handshake.
type BufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func NewBufferedConn(conn net.Conn, reader *bufio.Reader) *BufferedConn {
	return &BufferedConn{Conn: conn, reader: reader}
}

func (c *BufferedConn) Read(p []byte) (int, error) {
	if c.reader.Buffered() == 0 {
		return c.Conn.Read(p)
	}
	return c.reader.Read(p)
}

// WriteTo drains buffered data before copying from the underlying connection.
func (c *BufferedConn) WriteTo(w io.Writer) (int64, error) {
	return c.reader.WriteTo(w)
}

// ReadFrom preserves the underlying connection's fast path for writes.
func (c *BufferedConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}
