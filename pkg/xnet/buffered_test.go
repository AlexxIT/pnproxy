package xnet

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBufferedConn(t *testing.T) {
	src, peer := net.Pipe()
	defer src.Close()
	defer peer.Close()

	deadline := time.Now().Add(5 * time.Second)
	_ = src.SetDeadline(deadline)
	_ = peer.SetDeadline(deadline)

	reader := bufio.NewReader(src)
	go func() {
		_, _ = peer.Write([]byte("header\npayload"))
		_, _ = peer.Write([]byte("more"))
		_ = peer.Close()
	}()

	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if reader.Buffered() == 0 {
		t.Fatal("expected buffered payload")
	}

	conn := NewBufferedConn(src, reader)
	p := make([]byte, len("pay"))
	if _, err := io.ReadFull(conn, p); err != nil || string(p) != "pay" {
		t.Fatalf("read = %q, err = %v", p, err)
	}

	var out strings.Builder
	if n, err := conn.WriteTo(&out); err != nil || n != 8 || out.String() != "loadmore" {
		t.Fatalf("WriteTo = %d, %q, %v", n, out.String(), err)
	}
}

func TestBufferedConnReadFrom(t *testing.T) {
	src, peer := net.Pipe()
	defer src.Close()
	defer peer.Close()

	deadline := time.Now().Add(5 * time.Second)
	_ = src.SetDeadline(deadline)
	_ = peer.SetDeadline(deadline)

	conn := NewBufferedConn(src, bufio.NewReader(src))
	done := make(chan error, 1)
	go func() {
		_, err := conn.ReadFrom(strings.NewReader("payload"))
		done <- err
	}()

	p := make([]byte, len("payload"))
	if _, err := io.ReadFull(peer, p); err != nil || string(p) != "payload" {
		t.Fatalf("read = %q, err = %v", p, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
