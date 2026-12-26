package tls

import (
	"net"
	"strings"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/internal/sni"
	"github.com/rs/zerolog/log"
)

func Init() {
	var cfg struct {
		TLS struct {
			ACME   acmeConfig `yaml:"acme"`
			Listen string     `yaml:"listen"`
			Rules  []struct {
				Name         string `yaml:"name"`
				Action       any    `yaml:"action"`
				ListenAction any    `yaml:"listen_action"`
				ProxyAction  any    `yaml:"proxy_action"`
			}
			Default struct {
				Action       any `yaml:"action"`
				ListenAction any `yaml:"listen_action"`
				ProxyAction  any `yaml:"proxy_action"`
			} `yaml:"default"`
		} `yaml:"tls"`
	}

	cfg.TLS.Default.Action = "raw_pass"

	app.LoadConfig(&cfg)

	serverTLSConfig = cfg.TLS.ACME.TLSConfig()

	for _, rule := range cfg.TLS.Rules {
		listen, proxy := parseActions(rule.Action, rule.ListenAction, rule.ProxyAction)
		if listen == nil && proxy == nil {
			log.Warn().Msgf("[tls] wrong actions for rule: %s", rule.Name)
			continue
		}

		for _, name := range strings.Fields(rule.Name) {
			sni.Register(name, listen, proxy)
		}
	}

	listen, proxy := parseActions(cfg.TLS.Default.Action, cfg.TLS.Default.ListenAction, cfg.TLS.Default.ProxyAction)
	sni.SetDefault(listen, proxy)

	if cfg.TLS.Listen != "" {
		go serve(cfg.TLS.Listen)
	}
}

func Handle(src net.Conn) {
	sni.Handle(src, false, "")
}

func serve(address string) {
	log.Info().Msgf("[tls] listen=%s", address)

	ln, err := net.Listen("tcp", address)
	if err != nil {
		log.Error().Err(err).Caller().Send()
		return
	}

	app.RegisterListener(ln.Addr())

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Error().Err(err).Caller().Send()
			return
		}
		go Handle(conn)
	}
}
