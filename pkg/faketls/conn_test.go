package faketls

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	deadline := time.Now().Add(time.Second)
	_ = a.SetDeadline(deadline)
	_ = b.SetDeadline(deadline)

	src, dst := NewConn(a), NewConn(b)
	payload := bytes.Repeat([]byte{1, 2, 3}, maxRecordSize)
	done := make(chan error, 1)
	go func() {
		_, err := src.Write(payload)
		done <- err
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(dst, got); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
}

func TestInvalidRecord(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	_ = a.SetDeadline(time.Now().Add(time.Second))
	_ = b.SetDeadline(time.Now().Add(time.Second))
	go func() {
		_, _ = a.Write([]byte{0x16, 3, 3, 0, 0})
	}()
	if _, err := NewConn(b).Read(make([]byte, 1)); err != errRecord {
		t.Fatal(err)
	}
}
