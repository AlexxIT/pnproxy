package tls

import (
	"errors"
	"net"
	"net/url"

	"github.com/AlexxIT/pnproxy/internal/tunnel"
	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"golang.org/x/crypto/acme"
)

func handleTunnelServer(params url.Values) handlerFunc {
	secret := params.Get("secret")
	if serverTLSConfig == nil || secret == "" {
		return nil
	}

	config := serverTLSConfig.Clone()
	config.NextProtos = []string{tunnel.ALPN, acme.ALPNProto}
	configureCertificateDeadline(config)

	return func(src net.Conn, _ string, hello []byte) error {
		conn, err := terminateTLS(src, hello, config)
		if err != nil {
			return tlsConsumed(err)
		}
		defer conn.Close()

		switch conn.ConnectionState().NegotiatedProtocol {
		case acme.ALPNProto:
			// The handshake itself completes ACME validation.
			return nil
		case tunnel.ALPN:
			err = tunnel.Serve(conn, secret)
		default:
			err = &xnet.ClientError{Err: errors.New("tunnel: unexpected ALPN")}
		}

		if err != nil {
			return tlsConsumed(err)
		}
		return nil
	}
}

func handleTunnelRawPass(params url.Values) handlerFunc {
	name := params.Get("name")
	return func(src net.Conn, _ string, hello []byte) error {
		return tunnel.Pass(src, name, hello)
	}
}
