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

func TestFragmentedRecord(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline := time.Now().Add(time.Second)
	_ = a.SetDeadline(deadline)
	_ = b.SetDeadline(deadline)

	done := make(chan error, 1)
	go func() {
		defer a.Close()
		for _, v := range []byte{0x17, 3, 3, 0, 3, 1, 2, 3} {
			if _, err := a.Write([]byte{v}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	c := NewConn(b)
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("payload = %x, err = %v", got, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTruncatedRecord(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(time.Second))
	go func() {
		defer a.Close()
		_, _ = a.Write([]byte{0x17, 3, 3, 0, 3, 1, 2})
	}()
	got, err := io.ReadAll(NewConn(b))
	if err != io.ErrUnexpectedEOF || !bytes.Equal(got, []byte{1, 2}) {
		t.Fatalf("payload = %x, err = %v", got, err)
	}
}
