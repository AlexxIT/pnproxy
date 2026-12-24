package tls

import (
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg"
	"golang.org/x/crypto/acme"
)

var serverTLSConfig *tls.Config

// errTLSConsumed prevents fallback after the TLS handshake has started.
var errTLSConsumed = errors.New("TLS connection already consumed")

func handleTCP(params url.Values) handlerFunc {
	if serverTLSConfig == nil || params.Get("host") == "" || params.Get("port") == "" {
		return nil
	}

	config := serverTLSConfig.Clone()
	config.NextProtos = []string{acme.ALPNProto}
	configureCertificateDeadline(config)

	address := net.JoinHostPort(params.Get("host"), params.Get("port"))
	dialer := app.NewDialer(pkg.ParseTimeout(params.Get("connect_timeout"), 5*time.Second))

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

		dst, err := dialer.Dial("tcp", address)
		if err != nil {
			return errors.Join(errTLSConsumed, err)
		}
		defer dst.Close()

		ioCopy(dst, conn)
		return nil
	}
}
