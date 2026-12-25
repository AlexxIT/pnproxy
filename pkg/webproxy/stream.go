package webproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	initialWindow = 4 << 20
	streamChunk   = 64 << 10
)

var errWindow = errors.New("webproxy: invalid stream window")

// stream manages TCP I/O and flow-control credit in both directions.
type stream struct {
	id         uint32
	conn       net.Conn
	mu         sync.Mutex
	ready      sync.Cond
	sendCredit uint32
	closed     bool
	readBuf    []byte // owned by the single reader
}

func newStream(id uint32, conn net.Conn) *stream {
	s := &stream{
		id:         id,
		conn:       conn,
		sendCredit: initialWindow,
	}
	s.ready.L = &s.mu
	return s
}

func (s *stream) close() {
	s.mu.Lock()
	s.closed = true
	s.ready.Broadcast()
	s.mu.Unlock()
	_ = s.conn.Close()
}

// grant adds credit for backend reads.
func (s *stream) grant(delta uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if delta == 0 || delta > initialWindow-s.sendCredit {
		return errWindow
	}
	s.sendCredit += delta
	s.ready.Signal()
	return nil
}

// write delivers client DATA and returns credit only after delivery.
// Calls must be serialized by the stream's writer.
func (s *stream) write(p []byte) (frame, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return frame{}, net.ErrClosed
	}
	if len(p) == 0 {
		return frame{}, errWindow
	}

	_ = s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	n, err := s.conn.Write(p)
	_ = s.conn.SetWriteDeadline(time.Time{})
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return frame{}, err
	}

	return frame{typ: frameWindow, streamID: s.id, payload: binary.BigEndian.AppendUint32(nil, uint32(n))}, nil
}

// read waits for client credit before reading from the backend.
// Only one reader may call read at a time.
func (s *stream) read() (frame, error) {
	s.mu.Lock()
	for s.sendCredit == 0 && !s.closed {
		s.ready.Wait()
	}

	if s.closed {
		s.mu.Unlock()
		return frame{}, net.ErrClosed
	}

	size := min(s.sendCredit, uint32(streamChunk))
	s.mu.Unlock()

	if cap(s.readBuf) < int(size) {
		s.readBuf = make([]byte, size)
	}
	n, err := s.conn.Read(s.readBuf[:size])
	s.mu.Lock()
	s.sendCredit -= uint32(n)
	s.mu.Unlock()
	if n != 0 {
		p := s.readBuf[:n]
		// Transfer large reads; copy small reads to reuse the buffer.
		if n >= cap(s.readBuf)/2 {
			s.readBuf = nil
		} else {
			p = bytes.Clone(p)
		}
		return frame{typ: frameData, streamID: s.id, payload: p}, err
	}

	return frame{}, err
}
