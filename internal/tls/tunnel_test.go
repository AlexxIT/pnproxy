package tls

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/AlexxIT/pnproxy/internal/sni"
	"github.com/AlexxIT/pnproxy/internal/tunnel"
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
