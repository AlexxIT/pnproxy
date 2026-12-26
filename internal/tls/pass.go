package tls

import (
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/byedpi"
	"github.com/AlexxIT/pnproxy/pkg/xnet"
)

func handleRawPass(params url.Values, useByeDPI bool) handlerFunc {
	forceHost := params.Get("host")
	port := params.Get("port")
	if port == "" {
		port = "443"
	}

	connectTimeout := app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second)
	responseTimeout := app.ParseTimeout(params.Get("response_timeout"), 0)

	dialer := app.NewDialer(connectTimeout)

	return func(src net.Conn, host string, hello []byte) error {
		if forceHost != "" {
			host = forceHost
		}

		dst, err := dialer.Dial("tcp", net.JoinHostPort(host, port))
		if err != nil {
			return err
		}
		//noinspection GoUnhandledErrorResult
		defer dst.Close()

		// Desynchronize only the initial ClientHello, then relay over raw TCP.
		conn := dst
		if useByeDPI {
			conn = byedpi.NewDesyncConn(dst.(*net.TCPConn))
			if conn == nil {
				return byedpi.ErrUnsupported
			}
		}

		if err = exchangeHello(conn, src, hello, responseTimeout); err != nil {
			return err
		}

		hello = nil
		xnet.Relay(dst, src)
		return nil
	}
}

func exchangeHello(dst, src net.Conn, clientHello []byte, timeout time.Duration) error {
	if timeout <= 0 {
		_, err := dst.Write(clientHello)
		return err
	}

	_ = dst.SetDeadline(time.Now().Add(timeout))

	if _, err := dst.Write(clientHello); err != nil {
		return err
	}

	serverHello := make([]byte, 4096)
	n, err := dst.Read(serverHello)
	if err != nil {
		return err
	}

	if n, err = src.Write(serverHello[:n]); err != nil {
		if n > 0 {
			return errors.Join(errTLSConsumed, err)
		}
		return err
	}

	_ = dst.SetDeadline(time.Time{})
	return nil
}
