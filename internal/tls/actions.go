package tls

import (
	"errors"
	"net"
	"strings"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/internal/sni"
	"github.com/rs/zerolog/log"
)

type handlerFunc = sni.HandlerFunc

// parseActions uses the common action for both inputs unless overridden.
func parseActions(action, listen, proxy any) (handlerFunc, handlerFunc) {
	common := parseAction(action)
	listenHandler, proxyHandler := common, common

	if listen != nil {
		listenHandler = parseAction(listen)
	}
	if proxy != nil {
		proxyHandler = parseAction(proxy)
	}

	return listenHandler, proxyHandler
}

func parseAction(raw any) handlerFunc {
	switch raw := raw.(type) {
	case string:
		if strings.TrimSpace(raw) != "" {
			fields, params := app.ParseAction(raw)
			switch fields[0] {
			case "reject":
				return func(conn net.Conn, host string, hello []byte) error {
					return nil
				}
			case "raw_pass":
				return handleRawPass(params, false)
			case "bye_pass":
				return handleRawPass(params, true)
			case "proxy_pass":
				return handleProxy(params)
			case "tcp_pass":
				return handleTCP(params)
			case "faketls_pass":
				return handleFakeTLS(params)
			case "webproxy_pass":
				return handleWebProxy(params)
			case "http_pass":
				return handleHTTPPass(params)
			case "https_proxy":
				return handleHTTPSProxy(params)
			case "trojan_proxy":
				return handleTrojanProxy(params)
			case "vless_proxy":
				return handleVlessProxy(params)
			case "tunnel_server":
				return handleTunnelServer(params)
			case "tunnel_raw_pass":
				return handleTunnelRawPass(params)
			}
		}
	case []any:
		return handleMulti(raw)
	}
	return nil
}

func handleMulti(actions []any) handlerFunc {
	var handlers []handlerFunc

	for _, action := range actions {
		handler := parseAction(action)
		if handler == nil {
			log.Warn().Msgf("[tls] wrong action: %s", action)
			continue
		}
		handlers = append(handlers, handler)
	}

	if len(handlers) == 0 {
		return nil
	}

	return func(conn net.Conn, host string, hello []byte) (err error) {
		for _, handler := range handlers {
			err = handler(conn, host, hello)
			if err == nil || errors.Is(err, errTLSConsumed) {
				return
			}
			log.Debug().Err(err).Msg("[tls] can't handle")
		}
		return
	}
}
