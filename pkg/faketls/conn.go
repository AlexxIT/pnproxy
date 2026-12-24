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
		size := int(binary.BigEndian.Uint16(header[3:]))
		if size > maxRecordSize {
			return 0, errRecord
		}
		c.remaining = size
	}

	if len(p) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.Conn.Read(p)
	c.remaining -= n
	if err == io.EOF && c.remaining != 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	// Write the record header and payload without copying the payload.
	header := [5]byte{0x17, 3, 3}
	n := 0
	for len(p) > 0 {
		size := min(len(p), maxRecordSize)
		binary.BigEndian.PutUint16(header[3:], uint16(size))
		buffers := net.Buffers{header[:], p[:size]}
		written, err := buffers.WriteTo(c.Conn)
		n += max(0, int(written)-len(header))
		if err != nil {
			return n, err
		}
		if written != int64(len(header)+size) {
			return n, io.ErrShortWrite
		}
		p = p[size:]
	}
	return n, nil
}
