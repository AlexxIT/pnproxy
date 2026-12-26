package http

import (
	"net"
	"net/http"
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
