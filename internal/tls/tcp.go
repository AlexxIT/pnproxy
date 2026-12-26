package tls

import (
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"golang.org/x/crypto/acme"
)

func handleTCP(params url.Values) handlerFunc {
	if serverTLSConfig == nil || params.Get("host") == "" || params.Get("port") == "" {
		return nil
	}

	config := serverTLSConfig.Clone()
	config.NextProtos = []string{acme.ALPNProto}
	configureCertificateDeadline(config)

	address := net.JoinHostPort(params.Get("host"), params.Get("port"))
	dialer := app.NewDialer(app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second))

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

		xnet.Relay(dst, conn)
		return nil
	}
}
