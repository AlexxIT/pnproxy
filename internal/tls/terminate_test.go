package tls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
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

func TestReplayConnYamuxTimeout(t *testing.T) {
	a, b := net.Pipe()
	clientSession, err := yamux.Client(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()

	serverSession, err := yamux.Server(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()

	clientStream, err := clientSession.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer clientStream.Close()

	serverStream, err := serverSession.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer serverStream.Close()

	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	client := tls.Client(clientStream, &tls.Config{RootCAs: pool, ServerName: fixture.Certificate().DNSNames[0]})
	server := tls.Server(&replayConn{Conn: serverStream, reader: serverStream}, fixture.TLS)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() { done <- client.Handshake() }()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// HTTP hijacking aborts a pending TLS read by setting a deadline in the past.
	if err := server.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}

	var buf [1]byte
	_, err = server.Read(buf[:])
	if err == nil {
		t.Fatal("expected read error")
	}

	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	go func() { _, err := client.Write([]byte("x")); done <- err }()
	_, err = io.ReadFull(server, buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if buf[0] != 'x' {
		t.Fatalf("got %q, want 'x'", buf[0])
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
