package tls

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/AlexxIT/pnproxy/pkg/faketls"
)

func mtproxyHello(secret []byte) []byte {
	hello := make([]byte, 91)
	copy(hello, []byte{22, 3, 1, 0, 86, 1, 0, 0, 82, 3, 3})
	hello[43] = 32
	copy(hello[76:], []byte{0, 2, 0x13, 1, 1, 0, 0, 7, 0, 43, 0, 3, 2, 3, 4})
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(hello)
	copy(hello[11:43], mac.Sum(nil))
	timestamp := binary.LittleEndian.Uint32(hello[39:43]) ^ uint32(time.Now().Unix())
	binary.LittleEndian.PutUint32(hello[39:43], timestamp)
	return hello
}

func TestMTProxyPass(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	handler := handleMTProxy(url.Values{"host": {host}, "port": {port}, "secret": {"00000000000000000000000000000000"}})
	if handler == nil {
		t.Fatal("invalid handler")
	}
	src, client := net.Pipe()
	defer src.Close()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() { done <- handler(src, "", mtproxyHello(make([]byte, 16))) }()

	readMTProxyServerHello(t, client)
	if _, err = client.Write([]byte{20, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	backend, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	_ = backend.SetDeadline(time.Now().Add(5 * time.Second))
	conn := faketls.NewConn(client)
	payload := bytes.Repeat([]byte{0x42}, 64)
	if _, err = conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err = io.ReadFull(backend, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("backend payload mismatch")
	}
	if _, err = backend.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("client payload mismatch")
	}
	_ = client.Close()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return")
	}
}

func TestMTProxyPassInvalidSecret(t *testing.T) {
	handler := handleMTProxy(url.Values{"host": {"127.0.0.1"}, "port": {"8888"}, "secret": {"00000000000000000000000000000000"}})
	if handler == nil {
		t.Fatal("invalid handler")
	}
	src, client := net.Pipe()
	defer src.Close()
	defer client.Close()
	hello := mtproxyHello(bytes.Repeat([]byte{1}, 16))
	if err := handler(src, "", hello); err != faketls.ErrHandshake {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMTProxyPassBackendFailure(t *testing.T) {
	// The first Dial fails after the handshake. The second action must not run.
	handler := handleMulti([]any{
		"mtproxy_pass host 127.0.0.1 port 65536 secret 00000000000000000000000000000000",
		"raw_pass host 127.0.0.1 port 65536",
	})
	if handler == nil {
		t.Fatal("invalid handler")
	}
	src, client := net.Pipe()
	defer src.Close()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() { done <- handler(src, "", mtproxyHello(make([]byte, 16))) }()

	readMTProxyServerHello(t, client)
	if _, err := client.Write([]byte{20, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, errTLSConsumed) || errors.Is(err, faketls.ErrHandshake) {
			t.Fatalf("unexpected backend error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return")
	}
}

func readMTProxyServerHello(t *testing.T, client net.Conn) {
	t.Helper()
	for _, typ := range []byte{22, 20, 23} {
		var header [5]byte
		if _, err := io.ReadFull(client, header[:]); err != nil {
			t.Fatal(err)
		}
		if header[0] != typ {
			t.Fatalf("record type: %d", header[0])
		}
		if _, err := io.CopyN(io.Discard, client, int64(binary.BigEndian.Uint16(header[3:]))); err != nil {
			t.Fatal(err)
		}
	}
}
