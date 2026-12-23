package webproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	maxSessionStreams = 64
	maxQueuedFrames   = 128
	maxCarrierBatch   = 2 << 20
)

var errSession = errors.New("webproxy: invalid session operation")

// sessionStream tracks a logical stream, including its pending TCP dial.
type sessionStream struct {
	stream *stream
	writes chan []byte
	done   chan struct{}
	credit uint32
}

type session struct {
	ctx     context.Context
	cancel  context.CancelFunc
	dial    func(context.Context) (net.Conn, error)
	mu      sync.Mutex
	streams map[uint32]*sessionStream
	used    []uint64
	output  chan frame
	slots   chan struct{}
}

func newSession(address string) *session {
	ctx, cancel := context.WithCancel(context.Background())
	dialer := net.Dialer{Timeout: 5 * time.Second}
	return &session{
		ctx:    ctx,
		cancel: cancel,
		dial: func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		},
		streams: make(map[uint32]*sessionStream),
		output:  make(chan frame, maxQueuedFrames),
	}
}

func (s *session) close() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, st := range s.streams {
		s.remove(id, st)
	}
}

// remove must be called with the session lock held.
func (s *session) remove(id uint32, st *sessionStream) {
	delete(s.streams, id)
	close(st.done)
	if st.stream != nil {
		st.stream.close()
	}
}

func (s *session) emit(f frame) bool {
	select {
	case <-s.ctx.Done():
		return false
	case s.output <- f:
		return true
	}
}

func (s *session) finish(id uint32, st *sessionStream) {
	s.mu.Lock()
	if s.streams[id] != st {
		s.mu.Unlock()
		return
	}
	s.remove(id, st)
	s.mu.Unlock()
	s.emit(frame{typ: frameClose, streamID: id})
}

// handleBatch is called by the single carrier reader.
func (s *session) handleBatch(b []byte) error {
	if len(b) > maxCarrierBatch {
		return errFrame
	}
	frames, err := parseFrames(b, true)
	if err != nil {
		return err
	}

	for _, f := range frames {
		if err = s.handle(f); err != nil {
			return err
		}
	}

	return nil
}

func (s *session) handle(f frame) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}

	st := s.streams[f.streamID]
	switch f.typ {
	case frameOpen:
		if s.used == nil {
			s.used = make([]uint64, 1<<18)
		}
		if s.used[f.streamID/64]&(uint64(1)<<(f.streamID%64)) != 0 {
			return errSession
		}
		s.used[f.streamID/64] |= uint64(1) << (f.streamID % 64)
		if len(s.streams) >= maxSessionStreams || !s.acquireSlot() {
			select {
			case s.output <- frame{typ: frameClose, streamID: f.streamID}:
				return nil
			default:
				return errSession
			}
		}

		st = &sessionStream{
			writes: make(chan []byte, maxQueuedFrames),
			done:   make(chan struct{}),
			credit: initialWindow,
		}
		s.streams[f.streamID] = st
		go s.run(f.streamID, st)
	case frameData, frameWindow, frameClose:
		if st == nil {
			if s.used != nil && s.used[f.streamID/64]&(uint64(1)<<(f.streamID%64)) != 0 {
				return nil
			}
			return errSession
		}
		switch f.typ {
		case frameData:
			if len(f.payload) > int(st.credit) {
				return errWindow
			}
			// Reserve credit before releasing the lock. The writer needs the
			// same lock to return credit while the queue is full.
			st.credit -= uint32(len(f.payload))
			s.mu.Unlock()
			err := s.queueWrite(st, f.payload)
			s.mu.Lock()
			return err
		case frameWindow:
			if st.stream == nil {
				return errWindow
			}
			return st.stream.grant(binary.BigEndian.Uint32(f.payload))
		case frameClose:
			s.remove(f.streamID, st)
		}
	default:
		return errSession
	}

	return nil
}

func (s *session) run(id uint32, st *sessionStream) {
	defer s.finish(id, st)
	if s.slots != nil {
		defer func() { <-s.slots }()
	}

	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	go func() {
		select {
		case <-st.done:
			cancel()
		case <-ctx.Done():
		}
	}()

	conn, err := s.dial(ctx)
	if err != nil {
		return
	}
	s.mu.Lock()
	if s.streams[id] != st {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}

	st.stream = newStream(id, conn)
	stream := st.stream
	s.mu.Unlock()

	// Serialize writes to the backend independently of the reader.
	go func() {
		defer s.finish(id, st)
		for {
			select {
			case <-st.done:
				return
			case p := <-st.writes:
				f, err := stream.write(p)
				if err != nil {
					return
				}
				s.mu.Lock()
				st.credit += uint32(len(p))
				s.mu.Unlock()
				if !s.emit(f) {
					return
				}
			}
		}
	}()

	for {
		f, err := stream.read()
		if len(f.payload) != 0 && !s.emit(f) {
			return
		}
		if err != nil {
			return
		}
	}
}

// queueWrite waits for temporary backend backpressure without holding s.mu.
func (s *session) queueWrite(st *sessionStream, payload []byte) error {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		return net.ErrClosed
	case <-st.done:
		return nil
	case st.writes <- append([]byte(nil), payload...):
		return nil
	case <-timer.C:
		return errSession
	}
}

// acquireSlot reserves backend capacity before starting a dial.
func (s *session) acquireSlot() bool {
	if s.slots == nil {
		return true
	}
	select {
	case s.slots <- struct{}{}:
		return true
	default:
		return false
	}
}
