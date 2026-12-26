package webproxy

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestSessionStream(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := newSession(nil)
	defer s.close()
	s.budget = &bufferBudget{limit: 1024}
	s.dial = func(context.Context) (net.Conn, error) { return a, nil }
	if err := s.handle(frame{typ: frameOpen, streamID: 1}); err != nil {
		t.Fatal(err)
	}

	if err := s.handle(frame{typ: frameData, streamID: 1, payload: []byte("abc")}); err != nil {
		t.Fatal(err)
	}
	_ = b.SetDeadline(time.Now().Add(time.Second))
	p := make([]byte, 3)
	if _, err := b.Read(p); err != nil || string(p) != "abc" {
		t.Fatalf("backend: %q %v", p, err)
	}
	select {
	case f := <-s.output:
		if f.typ != frameWindow {
			t.Fatal(f)
		}
		if n := s.budget.used.Load(); n != 0 {
			t.Fatal("buffer budget not released after write", n)
		}
	case <-time.After(time.Second):
		t.Fatal("missing window")
	}

	if _, err := b.Write([]byte("xyz")); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-s.output:
		if f.typ != frameData || string(f.payload) != "xyz" {
			t.Fatal(f)
		}
		s.releaseOutput(f)
		if n := s.budget.used.Load(); n != 0 {
			t.Fatal("buffer budget not released after output", n)
		}
	case <-time.After(time.Second):
		t.Fatal("missing data")
	}

	if err := s.handle(frame{typ: frameClose, streamID: 1}); err != nil {
		t.Fatal(err)
	}

	if err := s.handle(frame{typ: frameOpen, streamID: 1}); err == nil {
		t.Fatal("reused stream ID")
	}
}
