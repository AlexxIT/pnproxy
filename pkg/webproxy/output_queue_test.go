package webproxy

import (
	"context"
	"testing"
	"time"
)

func TestFinishOnFullOutput(t *testing.T) {
	s := newSession(nil)
	defer s.close()
	ctx, cancel := context.WithCancel(s.ctx)
	st := &sessionStream{ctx: ctx, cancel: cancel, writes: make(chan []byte, 1)}
	s.streams[1] = st
	for range cap(s.output) {
		s.output <- frame{typ: frameClose, streamID: 2}
	}

	done := make(chan struct{})
	go func() {
		s.finish(1, st)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("finish blocked on full output")
	}
	if s.ctx.Err() == nil {
		t.Fatal("session not cancelled")
	}
}
