package tls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/AlexxIT/pnproxy/internal/sni"
	"github.com/AlexxIT/pnproxy/internal/tunnel"
	"github.com/AlexxIT/pnproxy/pkg/tlshello"
	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"golang.org/x/crypto/acme"
)

func TestTunnelServerACME(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	previous := serverTLSConfig
	serverTLSConfig = server.TLS.Clone()
	defer func() { serverTLSConfig = previous }()

	name := server.Certificate().DNSNames[0]
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	handler := handleTunnelServer(url.Values{"secret": {"secret"}})
	if handler == nil {
		t.Fatal("nil tunnel handler")
	}
	sni.Register(name, handler, nil)
	defer sni.Register(name, nil, nil)

	for _, alpn := range []string{acme.ALPNProto, tunnel.ALPN} {
		a, b := net.Pipe()
		_ = a.SetDeadline(time.Now().Add(5 * time.Second))
		go sni.Handle(b, false, "")
		conn := tls.Client(a, &tls.Config{ServerName: name, RootCAs: pool, NextProtos: []string{alpn}})
		if err := conn.Handshake(); err != nil {
			t.Fatal(err)
		}
		if got := conn.ConnectionState().NegotiatedProtocol; got != alpn {
			t.Fatalf("got ALPN %q, want %q", got, alpn)
		}
		_ = a.Close()
	}
}

func TestTunnelUnexpectedALPN(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	previous := serverTLSConfig
	serverTLSConfig = fixture.TLS.Clone()
	defer func() { serverTLSConfig = previous }()

	handler := handleTunnelServer(url.Values{"secret": {"secret"}})
	name := fixture.Certificate().DNSNames[0]
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer b.Close()
		hello, err := tlshello.ReadClientHello(b)
		if err == nil {
			err = handler(b, name, hello)
		}
		done <- err
	}()

	// A TLS client without ALPN can complete TLS but not start a tunnel.
	conn := tls.Client(a, &tls.Config{ServerName: name, RootCAs: pool})
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	var clientErr *xnet.ClientError
	if err := <-done; !errors.Is(err, errTLSConsumed) || !errors.As(err, &clientErr) {
		t.Fatalf("expected rejected client, got %v", err)
	}
}
