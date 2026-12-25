package webproxy

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestStreamCredit(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := newStream(1, a)
	defer s.close()
	go func() { _, _ = b.Write([]byte("abc")) }()
	f, err := s.read()
	if err != nil || string(f.payload) != "abc" || s.sendCredit != initialWindow-3 {
		t.Fatalf("read: %v %v", f, err)
	}

	if err = s.grant(4); err != errWindow {
		t.Fatal("accepted excess credit")
	}

	if err = s.grant(3); err != nil {
		t.Fatal(err)
	}
	go func() { p := make([]byte, 3); _, _ = b.Read(p) }()
	f, err = s.write([]byte("abc"))
	if err != nil || f.typ != frameWindow || binary.BigEndian.Uint32(f.payload) != 3 {
		t.Fatalf("write: %v %v", f, err)
	}
}

func TestStreamCloseUnblocksReader(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := newStream(1, a)
	s.sendCredit = 0
	done := make(chan error, 1)
	go func() { _, err := s.read(); done <- err }()
	s.close()
	select {
	case err := <-done:
		if err != net.ErrClosed {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("reader blocked")
	}
}

func TestStreamReadPayloadOwnership(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := newStream(1, a)
	defer s.close()

	go func() {
		_, _ = b.Write([]byte("abc"))
		_, _ = b.Write([]byte("xyz"))
	}()
	first, err := s.read()
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.read()
	if err != nil {
		t.Fatal(err)
	}
	if string(first.payload) != "abc" || string(second.payload) != "xyz" {
		t.Fatal("read buffer reused while payload was still queued")
	}
}
