package http

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/rs/zerolog/log"
)

// parseActions uses the common action for both inputs unless overridden.
func parseActions(action, listen, proxy string) (http.HandlerFunc, http.HandlerFunc) {
	common := parseAction(action)
	listenHandler, proxyHandler := common, common

	if listen != "" {
		listenHandler = parseAction(listen)
	}
	if proxy != "" {
		proxyHandler = parseAction(proxy)
	}

	return listenHandler, proxyHandler
}

func parseAction(raw string) http.HandlerFunc {
	if strings.TrimSpace(raw) != "" {
		fields, params := app.ParseAction(raw)
		switch fields[0] {
		case "reject":
			return func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			}
		case "redirect":
			return handleRedirect(params)
		case "raw_pass":
			return handleRaw(params)
		case "proxy_pass":
			return handleProxy(params)
		default:
		}
	}
	return nil
}

func handleRedirect(params url.Values) http.HandlerFunc {
	code := http.StatusTemporaryRedirect
	if params.Has("code") {
		code, _ = strconv.Atoi(params.Get("code"))
		switch code {
		case 301, 302, 303, 307, 308:
		default:
			log.Warn().Msgf("[http] invalid redirect code: %s", params.Get("code"))
			return nil
		}
	}
	scheme := "https"
	if params.Has("scheme") {
		scheme = params.Get("scheme")
	}

	return func(w http.ResponseWriter, r *http.Request) {
		// Preserve the path and query even when the proxy clears RequestURI.
		s := fmt.Sprintf("%s://%s%s", scheme, r.Host, r.URL.RequestURI())
		w.Header().Add("Location", s)
		w.WriteHeader(code)
	}
}
