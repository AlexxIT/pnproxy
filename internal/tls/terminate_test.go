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
	"github.com/stretchr/testify/require"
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
	require.NoError(t, err)
	defer clientSession.Close()
	serverSession, err := yamux.Server(b, nil)
	require.NoError(t, err)
	defer serverSession.Close()

	clientStream, err := clientSession.Open()
	require.NoError(t, err)
	defer clientStream.Close()
	serverStream, err := serverSession.Accept()
	require.NoError(t, err)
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
	require.NoError(t, server.Handshake())
	require.NoError(t, <-done)

	// HTTP hijacking aborts a pending TLS read by setting a deadline in the past.
	require.NoError(t, server.SetReadDeadline(time.Now().Add(-time.Second)))
	var buf [1]byte
	_, err = server.Read(buf[:])
	require.Error(t, err)
	require.NoError(t, server.SetReadDeadline(time.Now().Add(5*time.Second)))
	go func() { _, err := client.Write([]byte("x")); done <- err }()
	_, err = io.ReadFull(server, buf[:])
	require.NoError(t, err)
	require.Equal(t, byte('x'), buf[0])
	require.NoError(t, <-done)
}
