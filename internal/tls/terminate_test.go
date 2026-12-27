package tls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AlexxIT/pnproxy/pkg/xnet"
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

func TestTerminateTLSHandshakeError(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	certErr := errors.New("certificate unavailable")

	for _, tt := range []struct {
		name        string
		configure   func(*tls.Config, *tls.Config)
		clientError bool
		cause       error
	}{
		{"ALPN", func(server, client *tls.Config) {
			server.NextProtos = []string{"pnproxy-tunnel/1"}
			client.NextProtos = []string{"http/1.1"}
		}, true, nil},
		{"version", func(server, client *tls.Config) {
			server.MinVersion = tls.VersionTLS13
			client.MaxVersion = tls.VersionTLS12
		}, true, nil},
		{"certificate failure", func(server, client *tls.Config) {
			server.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return nil, certErr
			}
		}, false, certErr},
		{"missing certificate", func(server, client *tls.Config) {
			server.Certificates = nil
			server.GetCertificate = nil
		}, false, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := fixture.TLS.Clone()
			client := &tls.Config{ServerName: fixture.Certificate().DNSNames[0]}
			tt.configure(server, client)
			configureCertificateDeadline(server)

			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			_ = a.SetDeadline(time.Now().Add(5 * time.Second))
			done := make(chan error, 1)
			go func() {
				defer b.Close()
				_, err := terminateTLS(b, nil, server)
				done <- err
			}()

			if err := tls.Client(a, client).Handshake(); err == nil {
				t.Fatal("expected handshake failure")
			}
			err := <-done
			var clientErr *xnet.ClientError
			if err == nil || errors.As(err, &clientErr) != tt.clientError {
				t.Fatalf("unexpected classification: %v", err)
			}
			if tt.cause != nil && !errors.Is(err, tt.cause) {
				t.Fatalf("lost cause: %v", err)
			}
		})
	}
}

func TestTLSConsumed(t *testing.T) {
	cause := &net.OpError{Op: "dial", Err: errors.New("backend unavailable")}
	for _, err := range []error{cause, &xnet.ClientError{Err: cause}} {
		consumed := tlsConsumed(err)
		if !errors.Is(consumed, errTLSConsumed) || !errors.Is(consumed, cause) {
			t.Fatalf("lost control marker or cause: %v", consumed)
		}
		var opErr *net.OpError
		if !errors.As(consumed, &opErr) || opErr != cause {
			t.Fatalf("lost typed cause: %v", consumed)
		}
		if consumed.Error() != err.Error() {
			t.Fatalf("unexpected log text: %q", consumed.Error())
		}
	}
}
