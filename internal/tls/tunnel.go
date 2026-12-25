package tls

import (
	"errors"
	"net"
	"net/url"

	"github.com/AlexxIT/pnproxy/internal/tunnel"
	"golang.org/x/crypto/acme"
)

func handleTunnelServer(params url.Values) handlerFunc {
	password := params.Get("password")
	if serverTLSConfig == nil || password == "" {
		return nil
	}

	config := serverTLSConfig.Clone()
	config.NextProtos = []string{tunnel.ALPN, acme.ALPNProto}
	configureCertificateDeadline(config)

	return func(src net.Conn, _ string, hello []byte) error {
		conn, err := terminateTLS(src, hello, config)
		if err != nil {
			return errors.Join(errTLSConsumed, err)
		}
		defer conn.Close()

		switch conn.ConnectionState().NegotiatedProtocol {
		case acme.ALPNProto:
			// The handshake itself completes ACME validation.
			return nil
		case tunnel.ALPN:
			err = tunnel.Serve(conn, password)
		default:
			err = errors.New("tunnel: unexpected ALPN")
		}

		if err != nil {
			return errors.Join(errTLSConsumed, err)
		}
		return nil
	}
}

func handleTunnelRawPass(params url.Values) handlerFunc {
	username := params.Get("username")
	return func(src net.Conn, _ string, hello []byte) error {
		return tunnel.Pass(src, username, hello)
	}
}
