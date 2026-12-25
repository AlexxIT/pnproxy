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
	"github.com/stretchr/testify/require"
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
	handler := handleTunnelServer(url.Values{"password": {"secret"}})
	require.NotNil(t, handler)
	sni.Register(name, handler, nil)
	defer sni.Register(name, nil, nil)

	for _, alpn := range []string{acme.ALPNProto, tunnel.ALPN} {
		a, b := net.Pipe()
		_ = a.SetDeadline(time.Now().Add(5 * time.Second))
		go sni.Handle(b, false, "")
		conn := tls.Client(a, &tls.Config{ServerName: name, RootCAs: pool, NextProtos: []string{alpn}})
		require.NoError(t, conn.Handshake())
		require.Equal(t, alpn, conn.ConnectionState().NegotiatedProtocol)
		_ = a.Close()
	}
}
