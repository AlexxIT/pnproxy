package http

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/internal/hosts"
	"github.com/rs/zerolog/log"
)

func Init() {
	var cfg struct {
		HTTP struct {
			Listen string `yaml:"listen"`
			Rules  []struct {
				Name         string `yaml:"name"`
				Action       string `yaml:"action"`
				ListenAction string `yaml:"listen_action"`
				ProxyAction  string `yaml:"proxy_action"`
			}
			Default struct {
				Action       string `yaml:"action"`
				ListenAction string `yaml:"listen_action"`
				ProxyAction  string `yaml:"proxy_action"`
			} `yaml:"default"`
		} `yaml:"http"`
	}

	cfg.HTTP.Default.Action = "raw_pass"

	app.LoadConfig(&cfg)

	for _, rule := range cfg.HTTP.Rules {
		listen, proxy := parseActions(rule.Action, rule.ListenAction, rule.ProxyAction)
		if listen == nil && proxy == nil {
			log.Warn().Msgf("[http] wrong actions for rule: %s", rule.Name)
			continue
		}

		for _, name := range strings.Fields(rule.Name) {
			handlers[name] = handlerRule{listen: listen, proxy: proxy}
		}
	}

	listen, proxy := parseActions(cfg.HTTP.Default.Action, cfg.HTTP.Default.ListenAction, cfg.HTTP.Default.ProxyAction)
	defaultHandler = handlerRule{listen: listen, proxy: proxy}

	if cfg.HTTP.Listen != "" {
		go serve(cfg.HTTP.Listen)
	}
}

func Handle(w http.ResponseWriter, r *http.Request, isProxy bool) {
	// Strip the port without splitting IPv6 addresses.
	domain := r.Host
	if host, _, err := net.SplitHostPort(domain); err == nil {
		domain = host
	}

	// Normalize the host for rule lookup without changing the request.
	domain = strings.ToLower(strings.TrimSuffix(strings.Trim(domain, "[]"), "."))

	handler, rule := findHandler(domain, isProxy)
	if handler == nil {
		log.Warn().Msgf("[http] skip remote_addr=%s domain=%s", r.RemoteAddr, domain)

		// Reject requests without a matching action.
		w.WriteHeader(http.StatusForbidden)
		return
	}

	log.Debug().Msgf("[http] open remote_addr=%s domain=%s rule=%s", r.RemoteAddr, domain, rule)

	handler(w, r)
}

type handlerRule struct {
	listen http.HandlerFunc
	proxy  http.HandlerFunc
}

func (r handlerRule) handler(isProxy bool) http.HandlerFunc {
	if isProxy {
		return r.proxy
	}

	return r.listen
}

var handlers = map[string]handlerRule{}
var defaultHandler handlerRule

func findHandler(host string, isProxy bool) (http.HandlerFunc, string) {
	if handler := handlers[host].handler(isProxy); handler != nil {
		return handler, host
	}

	rule := hosts.Resolve(host)
	if handler := handlers[rule].handler(isProxy); handler != nil {
		return handler, rule
	}

	return defaultHandler.handler(isProxy), "default"
}

func serve(address string) {
	log.Info().Msgf("[http] listen=%s", address)
	srv := &http.Server{
		Addr: address,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			Handle(w, r, false)
		}),

		// Limit the time spent waiting for request headers and idle clients.
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := app.ListenAndServe(srv); err != nil {
		log.Error().Err(err).Caller().Send()
	}
}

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
			log.Warn().Err(err).Caller().Send()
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

func handleRaw(params url.Values) http.HandlerFunc {
	return rawHandler
}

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
