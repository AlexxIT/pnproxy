package tls

import (
	"net"
	"net/http/httputil"
	"net/url"

	"github.com/AlexxIT/pnproxy/internal/app"
)

func handleHTTPPass(params url.Values) handlerFunc {
	host := params.Get("host")
	if host == "" {
		return nil
	}

	port := params.Get("port")
	if port == "" {
		port = "80"
	}

	target := &url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(host, port),
	}

	transport := app.NewTransport()
	transport.Proxy = nil

	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			// Preserve the original Host for upstream virtual hosts.
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		},
	}

	return handleHTTP(proxy)
}
