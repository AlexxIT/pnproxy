package webproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
)

const (
	maxSessionStreams = 64
	maxQueuedFrames   = 128
	maxCarrierBatch   = 2 << 20
)

var (
	errSession = errors.New("webproxy: invalid session operation")
	errBuffer  = errors.New("webproxy: buffer limit exceeded")
)

// bufferBudget bounds DATA retained by all sessions of a server.
type bufferBudget struct {
	limit int64
	used  atomic.Int64
}

func (b *bufferBudget) reserve(n int) bool {
	if b == nil {
		return true
	}

	for used := b.used.Load(); used+int64(n) <= b.limit; used = b.used.Load() {
		if b.used.CompareAndSwap(used, used+int64(n)) {
			return true
		}
	}
	return false
}

func (b *bufferBudget) release(n int) {
	if b != nil && n != 0 {
		b.used.Add(-int64(n))
	}
}

// sessionStream tracks a logical stream, including its pending TCP dial.
type sessionStream struct {
	ctx      context.Context
	cancel   context.CancelFunc
	stream   *stream
	writesMu sync.Mutex
	writes   chan []byte
	credit   atomic.Int32
}

type session struct {
	ctx      context.Context
	cancel   context.CancelFunc
	dial     func(context.Context) (net.Conn, error)
	mu       sync.Mutex
	streams  map[uint32]*sessionStream
	used     []uint64
	outputMu sync.RWMutex
	output   chan frame
	slots    chan struct{}
	budget   *bufferBudget
	frames   []frame
}

func newSession(dial func(context.Context) (net.Conn, error)) *session {
	ctx, cancel := context.WithCancel(context.Background())
	return &session{
		ctx:     ctx,
		cancel:  cancel,
		dial:    dial,
		streams: make(map[uint32]*sessionStream),
		output:  make(chan frame, maxQueuedFrames),
	}
}

func (s *session) close() {
	s.cancel()
	s.mu.Lock()
	for id, st := range s.streams {
		s.remove(id, st)
	}
	s.mu.Unlock()

	s.outputMu.Lock()
	defer s.outputMu.Unlock()
	for {
		select {
		case f := <-s.output:
			s.releaseOutput(f)
		default:
			return
		}
	}
}

// remove must be called with the session lock held.
func (s *session) remove(id uint32, st *sessionStream) {
	delete(s.streams, id)
	st.cancel()
	if st.stream != nil {
		st.stream.close()
	}

	// Serialize queue cleanup with enqueue.
	st.writesMu.Lock()
	defer st.writesMu.Unlock()
	for {
		select {
		case p := <-st.writes:
			s.budget.release(len(p))
		default:
			return
		}
	}
}

func (s *session) emit(f frame) bool {
	return s.emitContext(s.ctx, f)
}

func (s *session) emitContext(ctx context.Context, f frame) bool {
	if ctx.Err() != nil {
		return false
	}
	if f.typ == frameData {
		s.outputMu.RLock()
		defer s.outputMu.RUnlock()
		if s.ctx.Err() != nil || !s.budget.reserve(cap(f.payload)) {
			return false
		}
	}

	select {
	case <-s.ctx.Done():
		s.releaseOutput(f)
		return false
	case <-ctx.Done():
		s.releaseOutput(f)
		return false
	case s.output <- f:
		return true
	}
}

func (s *session) releaseOutput(f frame) {
	if f.typ == frameData {
		s.budget.release(cap(f.payload))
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
	// Never block the carrier reader on a full output queue.
	select {
	case <-s.ctx.Done():
	case s.output <- frame{typ: frameClose, streamID: id}:
	default:
		s.cancel()
	}
}

// handleBatch is called by the single carrier reader.
func (s *session) handleBatch(b []byte) error {
	if len(b) > maxCarrierBatch {
		return errFrame
	}
	frames, err := parseFramesInto(s.frames[:0], b, true)
	if err != nil {
		clear(s.frames[:cap(s.frames)])
		return err
	}
	// The payloads borrow the carrier buffer; do not retain them between batches.
	defer clear(frames)
	if cap(frames) <= 256 {
		s.frames = frames[:0]
	} else {
		s.frames = nil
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
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return net.ErrClosed
	}

	st := s.streams[f.streamID]
	if f.typ == frameData && st != nil {
		if len(f.payload) > int(st.credit.Load()) {
			s.mu.Unlock()
			return errWindow
		}

		st.credit.Add(-int32(len(f.payload)))
		s.mu.Unlock()
		if err := s.queueWrite(st, f.payload); err != errBuffer {
			return err
		}

		// Exhaustion of the shared DATA budget must not kill other streams.
		s.finish(f.streamID, st)
		return nil
	}

	defer s.mu.Unlock()
	word, bit := int(f.streamID/64), uint64(1)<<(f.streamID%64)
	used := word < len(s.used) && s.used[word]&bit != 0

	switch f.typ {
	case frameOpen:
		if used {
			return errSession
		}
		if word >= len(s.used) {
			size := min(maxStreamID/64+1, max(word+1, 2*len(s.used)))
			bits := make([]uint64, size)
			copy(bits, s.used)
			s.used = bits
		}
		s.used[word] |= bit
		if len(s.streams) >= maxSessionStreams || !s.acquireSlot() {
			select {
			case s.output <- frame{typ: frameClose, streamID: f.streamID}:
				return nil
			default:
				return errSession
			}
		}

		ctx, cancel := context.WithCancel(s.ctx)
		st = &sessionStream{
			ctx:    ctx,
			cancel: cancel,
			writes: make(chan []byte, maxQueuedFrames),
		}
		st.credit.Store(initialWindow)
		s.streams[f.streamID] = st
		go s.run(f.streamID, st)
	case frameData, frameWindow, frameClose:
		if st == nil {
			if used {
				return nil
			}
			return errSession
		}
		if f.typ == frameWindow {
			if st.stream == nil {
				return errWindow
			}
			return st.stream.grant(binary.BigEndian.Uint32(f.payload))
		}
		s.remove(f.streamID, st)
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

	conn, err := s.dial(st.ctx)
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
			case <-st.ctx.Done():
				return
			case p := <-st.writes:
				f, err := stream.write(p)
				s.budget.release(len(p))
				if err != nil {
					return
				}
				st.credit.Add(int32(len(p)))
				if !s.emitContext(st.ctx, f) {
					return
				}
			}
		}
	}()

	for {
		f, err := stream.read()
		if len(f.payload) != 0 && !s.emitContext(st.ctx, f) {
			return
		}
		if err != nil {
			return
		}
	}
}

// queueWrite rejects excess DATA without blocking the carrier reader.
func (s *session) queueWrite(st *sessionStream, payload []byte) error {
	st.writesMu.Lock()
	defer st.writesMu.Unlock()
	if st.ctx.Err() != nil {
		if s.ctx.Err() != nil {
			return net.ErrClosed
		}
		return nil
	}
	if !s.budget.reserve(len(payload)) {
		return errBuffer
	}

	// Copy DATA before retaining it beyond the carrier batch.
	p := make([]byte, len(payload))
	copy(p, payload)
	select {
	case <-st.ctx.Done():
	case st.writes <- p:
		return nil
	default:
		s.budget.release(len(p))
		return errBuffer
	}

	s.budget.release(len(p))
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	return nil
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
