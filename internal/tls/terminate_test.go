package tls

import (
	"bytes"
	"io"
	"net"
	"testing"
)

func TestReplayConn(t *testing.T) {
	src, dst := net.Pipe()
	defer src.Close()
	defer dst.Close()

	go func() {
		defer dst.Close()
		_, _ = dst.Write([]byte("world"))
	}()

	conn := &replayConn{
		Conn:   src,
		reader: io.MultiReader(bytes.NewReader([]byte("hello ")), src),
	}

	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "hello world" {
		t.Fatalf("got %q, err %v", got, err)
	}
}
