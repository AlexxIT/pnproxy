package webproxy

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestBackendSlotReleased(t *testing.T) {
	s := newSession("")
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
	s := newSession("")
	defer s.close()
	st := &sessionStream{writes: make(chan []byte, 1), done: make(chan struct{})}
	st.writes <- []byte{1}
	result := make(chan error, 1)
	go func() { result <- s.queueWrite(st, []byte{2}) }()
	close(st.done)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("writer did not unblock")
	}
}
