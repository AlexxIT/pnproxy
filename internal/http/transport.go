package http

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/rs/zerolog/log"
)

// removeHopByHopHeaders removes headers specific to a single connection.
func removeHopByHopHeaders(header http.Header) {
	// Remove headers nominated by the Connection header first.
	for _, value := range header.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}

	// Remove standard and legacy hop-by-hop headers.
	for _, name := range []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"TE",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		header.Del(name)
	}
}

func handleTransport(transport http.RoundTripper) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.URL.Scheme = "http"
		r.URL.Host = r.Host
		r.Header.Set("Host", r.Host)

		removeHopByHopHeaders(r.Header)

		res, err := transport.RoundTrip(r)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				log.Debug().Err(err).Caller().Send()
			} else {
				log.Warn().Err(err).Caller().Send()
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer res.Body.Close()

		removeHopByHopHeaders(res.Header)

		header := w.Header()
		for k, vv := range res.Header {
			for _, v := range vv {
				header.Add(k, v)
			}
		}

		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}
}

// Share the connection pool between all raw_pass rules.
var rawHandler = func() http.HandlerFunc {
	transport := app.NewTransport()
	transport.Proxy = nil

	return handleTransport(transport)
}()

func handleProxy(params url.Values) http.HandlerFunc {
	if params.Has("proxy") {
		app.ParseProxyParam(params)
	}

	if !params.Has("host") {
		return nil
	}

	proxyURL := &url.URL{Host: params.Get("host")}
	if params.Has("type") {
		proxyURL.Scheme = params.Get("type")
	} else {
		proxyURL.Scheme = "http"
	}

	switch proxyURL.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		log.Warn().Msgf("[http] unknown proxy type: %s", proxyURL.Scheme)
		return nil
	}

	if params.Has("port") {
		proxyURL.Host = net.JoinHostPort(proxyURL.Host, params.Get("port"))
	}
	if params.Has("username") {
		if params.Has("password") {
			proxyURL.User = url.UserPassword(params.Get("username"), params.Get("password"))
		} else {
			proxyURL.User = url.User(params.Get("username"))
		}
	}

	transport := app.NewTransport()
	transport.Proxy = http.ProxyURL(proxyURL)

	return handleTransport(transport)
}
