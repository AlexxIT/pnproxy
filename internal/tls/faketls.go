package tls

import (
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/faketls"
	"github.com/AlexxIT/pnproxy/pkg/xnet"
)

func handleFakeTLS(params url.Values) handlerFunc {
	host, port := params.Get("host"), params.Get("port")
	if host == "" || port == "" {
		return nil
	}

	secret, err := hex.DecodeString(params.Get("secret"))
	if err != nil || len(secret) != 16 {
		return nil
	}

	server := faketls.NewServer([16]byte(secret))
	address := net.JoinHostPort(host, port)
	connectTimeout := app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second)
	dialer := app.NewDialer(connectTimeout)

	return func(src net.Conn, _ string, hello []byte) error {
		_ = src.SetDeadline(time.Now().Add(5 * time.Second))
		conn, err := server.Handshake(src, hello)
		_ = src.SetDeadline(time.Time{})
		if errors.Is(err, faketls.ErrHandshake) {
			return err
		}
		if err != nil {
			return errors.Join(errTLSConsumed, err)
		}

		// The backend uses the same secret and receives the unwrapped stream.
		dst, err := dialer.Dial("tcp", address)
		if err != nil {
			return errors.Join(errTLSConsumed, err)
		}
		//noinspection GoUnhandledErrorResult
		defer dst.Close()

		xnet.Relay(dst, conn)
		return nil
	}
}
