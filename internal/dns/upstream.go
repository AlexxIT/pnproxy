package dns

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/doh"
	"github.com/rs/zerolog/log"
)

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func parseDefaultAction(raw string) dialFunc {
	if strings.TrimSpace(raw) != "" {
		fields, params := app.ParseAction(raw)
		if server(params) == "" {
			log.Warn().Msg("[dns] missing or unknown upstream server")
			return nil
		}

		switch fields[0] {
		case "dns":
			return dialDNS(params)
		case "doh":
			return dialDOH(params)
		case "dot":
			return dialDOT(params)
		}
	}
	return nil
}

func dialDNS(params url.Values) dialFunc {
	dialer := app.NewDialer(5 * time.Second)
	address := net.JoinHostPort(server(params), "53")
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		// Allow the resolver to retry truncated UDP responses over TCP.
		return dialer.DialContext(ctx, network, address)
	}
}

func dialDOT(params url.Values) dialFunc {
	dialer := tls.Dialer{
		NetDialer: app.NewDialer(5 * time.Second),
		Config: &tls.Config{
			ClientSessionCache: tls.NewLRUClientSessionCache(1),
		},
	}
	address := net.JoinHostPort(server(params), "853")
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", address)
	}
}

func dialDOH(params url.Values) dialFunc {
	address := server(params)

	// Build the DoH URL once during initialization.
	if ip := net.ParseIP(address); ip != nil {
		address = ip.String()
		if ip.To4() == nil {
			address = "[" + address + "]"
		}
		address = "https://" + address + "/dns-query"
	}

	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return doh.NewConn(ctx, dohClient, address), nil
	}
}

var dohClient = newDoHClient()

func newDoHClient() *http.Client {
	dialer := app.NewDialer(30 * time.Second)
	dialer.KeepAlive = 30 * time.Second
	dialer.Resolver = &net.Resolver{}

	transport := app.NewTransport()
	transport.DialContext = dialer.DialContext

	return &http.Client{Transport: transport}
}
