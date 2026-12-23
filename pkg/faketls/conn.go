package faketls

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

const maxRecordSize = 16384

var errRecord = errors.New("faketls: invalid record")

// Conn wraps an established Fake TLS connection.
// The handshake must be completed before using Conn.
type Conn struct {
	net.Conn
	readMu    sync.Mutex
	writeMu   sync.Mutex
	remaining int
}

// NewConn wraps a connection after the Fake TLS handshake.
func NewConn(conn net.Conn) *Conn {
	return &Conn{Conn: conn}
}

func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	// Read a new record header only after consuming the previous payload.
	for c.remaining == 0 {
		var header [5]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, err
		}
		if header[0] != 0x17 || header[1] != 3 || header[2] != 3 {
			return 0, errRecord
		}
		c.remaining = size
		size := int(binary.BigEndian.Uint16(header[3:]))
		if size > maxRecordSize {
			return 0, errRecord
		}
	}

	if len(p) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.Conn.Read(p)
	c.remaining -= n
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	// Reuse the record buffer for the entire write.
	buf := make([]byte, 5+min(len(p), maxRecordSize))
	n := 0
	for len(p) > 0 {
		size := min(len(p), maxRecordSize)
		// Application data records carry the original obfuscated bytes.
		b := buf[:5+size]
		b[0], b[1], b[2] = 0x17, 3, 3
		binary.BigEndian.PutUint16(b[3:], uint16(size))
		copy(b[5:], p[:size])
		written, err := c.Conn.Write(b)
		n += max(0, written-5)
		if err != nil {
			return n, err
		}
		if written != len(b) {
			return n, io.ErrShortWrite
		}
		p = p[size:]
	}
	return n, nil
}
