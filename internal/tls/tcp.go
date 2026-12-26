package tls

import (
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"golang.org/x/crypto/acme"
)

func handleTCP(params url.Values) handlerFunc {
	if params.Get("host") == "" || params.Get("port") == "" {
		return nil
	}

	address := net.JoinHostPort(params.Get("host"), params.Get("port"))
	dialer := app.NewDialer(app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second))

	return handleTCPStream(func(conn net.Conn) error {
		dst, err := dialer.Dial("tcp", address)
		if err != nil {
			return err
		}
		defer dst.Close()

		xnet.Relay(dst, conn)
		return nil
	})
}

// handleTCPStream terminates TLS for non-HTTP protocols, including ACME.
func handleTCPStream(handler func(net.Conn) error) handlerFunc {
	if serverTLSConfig == nil {
		return nil
	}

	config := serverTLSConfig.Clone()
	config.NextProtos = nil
	configureCertificateDeadline(config)

	// Only negotiate ALPN for ACME TLS-ALPN-01 validation.
	challengeConfig := config.Clone()
	challengeConfig.NextProtos = []string{acme.ALPNProto}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto {
			return challengeConfig, nil
		}
		return nil, nil
	}

	return func(src net.Conn, _ string, hello []byte) error {
		conn, err := terminateTLS(src, hello, config)
		if err != nil {
			return errors.Join(errTLSConsumed, err)
		}
		defer conn.Close()

		// ACME validation does not require an upstream connection.
		if conn.ConnectionState().NegotiatedProtocol == acme.ALPNProto {
			return nil
		}

		if err = handler(conn); err != nil {
			return errors.Join(errTLSConsumed, err)
		}
		return nil
	}
}
