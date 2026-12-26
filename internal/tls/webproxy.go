package tls

import (
	"net"
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/webproxy"
)

func handleWebProxy(params url.Values) handlerFunc {
	host, port := params.Get("host"), params.Get("port")
	if serverTLSConfig == nil || host == "" || port == "" {
		return nil
	}

	address := net.JoinHostPort(host, port)
	dialer := app.NewDialer(app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second))
	handler, err := webproxy.NewHandlerWithDialer(address, params.Get("secret"), dialer)
	if err != nil {
		return nil
	}

	return handleHTTP(handler)
}
