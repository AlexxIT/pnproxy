package webproxy

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestBackendSlotReleased(t *testing.T) {
	s := newSession(nil)
	defer s.close()
	s.slots = make(chan struct{}, 1)
	started := make(chan struct{})
	s.dial = func(ctx context.Context) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := s.handle(frame{typ: frameOpen, streamID: 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	// A second stream must be rejected without closing the session.
	if err := s.handle(frame{typ: frameOpen, streamID: 2}); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-s.output:
		if f.typ != frameClose || f.streamID != 2 {
			t.Fatal(f)
		}
	case <-time.After(time.Second):
		t.Fatal("missing CLOSE")
	}
	if err := s.handle(frame{typ: frameClose, streamID: 1}); err != nil {
		t.Fatal(err)
	}
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for len(s.slots) != 0 {
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("backend slot leaked")
		}
	}
}

func TestQueueWriteUnblocksOnClose(t *testing.T) {
	s := newSession(nil)
	defer s.close()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	st := &sessionStream{ctx: ctx, writes: make(chan []byte, 1)}
	st.writes <- []byte{1}
	result := make(chan error, 1)
	go func() { result <- s.queueWrite(st, []byte{2}) }()
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("writer did not unblock")
	}
}

func TestSessionUsedIDs(t *testing.T) {
	s := newSession(nil)
	defer s.close()
	s.slots = make(chan struct{}, 1)
	s.slots <- struct{}{}

	for _, id := range []uint32{1, 65, maxStreamID} {
		if err := s.handle(frame{typ: frameOpen, streamID: id}); err != nil {
			t.Fatal(err)
		}
		if f := <-s.output; f.typ != frameClose || f.streamID != id {
			t.Fatal(f)
		}
		if id == 1 && len(s.used) != 1 {
			t.Fatal("small stream ID allocated full bitmap")
		}
	}
	if len(s.used) != maxStreamID/64+1 {
		t.Fatal("invalid bitmap size")
	}
	for _, id := range []uint32{1, 65, maxStreamID} {
		if err := s.handle(frame{typ: frameOpen, streamID: id}); err != errSession {
			t.Fatal("reused stream ID", id, err)
		}
		if err := s.handle(frame{typ: frameData, streamID: id, payload: []byte{1}}); err != nil {
			t.Fatal("late DATA on retired stream", id, err)
		}
	}
	if err := s.handle(frame{typ: frameClose, streamID: 2}); err != errSession {
		t.Fatal("accepted unknown stream", err)
	}
}

func TestSharedBufferBudget(t *testing.T) {
	budget := &bufferBudget{limit: 8}
	a, b := newSession(nil), newSession(nil)
	defer a.close()
	defer b.close()
	for _, s := range []*session{a, b} {
		s.budget = budget
		s.dial = func(ctx context.Context) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	for _, s := range []*session{a, b} {
		if err := s.handle(frame{typ: frameOpen, streamID: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.handle(frame{typ: frameOpen, streamID: 2}); err != nil {
		t.Fatal(err)
	}

	if err := a.handle(frame{typ: frameData, streamID: 1, payload: make([]byte, 6)}); err != nil {
		t.Fatal(err)
	}
	if err := b.handle(frame{typ: frameData, streamID: 1, payload: make([]byte, 3)}); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-b.output:
		if f.typ != frameClose || f.streamID != 1 {
			t.Fatal(f)
		}
	case <-time.After(time.Second):
		t.Fatal("missing CLOSE on buffer exhaustion")
	}
	if b.ctx.Err() != nil || budget.used.Load() != 6 {
		t.Fatal("other session or buffer budget affected")
	}

	a.close()
	if budget.used.Load() != 0 {
		t.Fatal("budget leaked on cancelled dial")
	}
	if err := b.handle(frame{typ: frameData, streamID: 2, payload: make([]byte, 4)}); err != nil {
		t.Fatal(err)
	}
	if budget.used.Load() != 4 {
		t.Fatal("remaining stream failed")
	}
	if b.emit(frame{typ: frameData, streamID: 2, payload: make([]byte, 5)}) {
		t.Fatal("outbound data exceeded shared budget")
	}
	if !b.emit(frame{typ: frameData, streamID: 2, payload: make([]byte, 4)}) {
		t.Fatal("outbound data rejected within budget")
	}
	b.close()
	if budget.used.Load() != 0 {
		t.Fatal("budget leaked on session close")
	}
}

func TestBufferBudgetOnBlockedEnqueue(t *testing.T) {
	s := newSession(nil)
	defer s.close()
	s.budget = &bufferBudget{limit: 2}

	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	st := &sessionStream{ctx: ctx, cancel: cancel, writes: make(chan []byte, 1)}
	s.streams[1] = st
	if err := s.queueWrite(st, []byte{1}); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() { result <- s.queueWrite(st, []byte{2}) }()
	deadline := time.After(time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for s.budget.used.Load() != 2 {
		select {
		case <-deadline:
			t.Fatal("enqueue did not reserve budget")
		case <-ticker.C:
		}
	}

	s.close()
	select {
	case err := <-result:
		if err != net.ErrClosed {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("enqueue blocked after close")
	}
	if s.budget.used.Load() != 0 {
		t.Fatal("blocked enqueue leaked budget")
	}
}

func TestBatchValidationBeforeApply(t *testing.T) {
	s := newSession(nil)
	defer s.close()

	data, err := appendFrame(nil, frame{typ: frameOpen, streamID: 1}, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.handleBatch(append(data, 0)); err != errFrame {
		t.Fatal("accepted truncated batch", err)
	}
	if len(s.streams) != 0 || len(s.used) != 0 {
		t.Fatal("partially applied invalid batch")
	}
}

func TestOutboundBufferLimitClosesStream(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := newSession(nil)
	defer s.close()
	s.budget = &bufferBudget{limit: 1}
	s.dial = func(context.Context) (net.Conn, error) { return a, nil }

	if err := s.handle(frame{typ: frameOpen, streamID: 1}); err != nil {
		t.Fatal(err)
	}
	_ = b.SetDeadline(time.Now().Add(time.Second))
	if _, err := b.Write([]byte{1, 2}); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-s.output:
		if f.typ != frameClose || f.streamID != 1 {
			t.Fatal(f)
		}
	case <-time.After(time.Second):
		t.Fatal("missing CLOSE on outbound buffer exhaustion")
	}
	if s.ctx.Err() != nil || s.budget.used.Load() != 0 {
		t.Fatal("unexpected session state after outbound exhaustion")
	}
}

func TestBufferBudgetOnWriteError(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := newSession(nil)
	defer s.close()
	s.budget = &bufferBudget{limit: 4}
	s.dial = func(context.Context) (net.Conn, error) { return a, nil }

	if err := s.handle(frame{typ: frameOpen, streamID: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.handle(frame{typ: frameData, streamID: 1, payload: []byte{1, 2, 3}}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	st := s.streams[1]
	s.mu.Unlock()
	deadline := time.After(time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for len(st.writes) != 0 {
		select {
		case <-deadline:
			t.Fatal("backend writer did not take queued DATA")
		case <-ticker.C:
		}
	}

	b.Close()
	select {
	case f := <-s.output:
		if f.typ != frameClose || f.streamID != 1 {
			t.Fatal(f)
		}
	case <-time.After(time.Second):
		t.Fatal("missing CLOSE on backend error")
	}

	deadline = time.After(time.Second)
	for s.budget.used.Load() != 0 {
		select {
		case <-deadline:
			t.Fatal("buffer budget leaked after write error")
		case <-ticker.C:
		}
	}
}

func TestBufferBudgetOnBlockedOutput(t *testing.T) {
	s := newSession(nil)
	defer s.close()
	s.budget = &bufferBudget{limit: maxQueuedFrames + 1}
	for range maxQueuedFrames {
		if !s.emit(frame{typ: frameData, streamID: 1, payload: []byte{1}}) {
			t.Fatal("output rejected within budget")
		}
	}

	result := make(chan bool, 1)
	go func() { result <- s.emit(frame{typ: frameData, streamID: 1, payload: []byte{2}}) }()
	deadline := time.After(time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for s.budget.used.Load() != maxQueuedFrames+1 {
		select {
		case <-deadline:
			t.Fatal("output did not reserve budget")
		case <-ticker.C:
		}
	}

	s.close()
	select {
	case ok := <-result:
		if ok {
			t.Fatal("output accepted after cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("output blocked after cancellation")
	}
	if s.budget.used.Load() != 0 {
		t.Fatal("blocked output leaked budget")
	}
}
