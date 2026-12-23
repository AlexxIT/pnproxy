package tls

import (
	"net"
	"net/url"

	"github.com/AlexxIT/pnproxy/internal/webproxy"
)

func handleMTProxy(params url.Values) handlerFunc {
	host, port := params.Get("host"), params.Get("port")
	if host == "" || port == "" {
		return nil
	}
	handler, err := webproxy.NewHandler(net.JoinHostPort(host, port), params.Get("secret"))
	if err != nil {
		return nil
	}
	return handleHTTP(handler)
}
