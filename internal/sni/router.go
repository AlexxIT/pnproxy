package sni

import (
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AlexxIT/pnproxy/internal/hosts"
	"github.com/AlexxIT/pnproxy/pkg/tlshello"
	"github.com/rs/zerolog/log"
)

const defaultMaxConcurrent = 1024

var activeConnections atomic.Int32

func Handle(src net.Conn, isProxy bool, fallbackHost string) {
	//noinspection GoUnhandledErrorResult
	defer src.Close()
	defer activeConnections.Add(-1)

	if activeConnections.Add(1) > defaultMaxConcurrent {
		return
	}

	remote := src.RemoteAddr().String()

	_ = src.SetReadDeadline(time.Now().Add(5 * time.Second))

	hello, err := tlshello.ReadClientHello(src)
	if err != nil {
		log.Warn().Err(err).Caller().Send()
		return
	}

	_ = src.SetReadDeadline(time.Time{})

	domain := tlshello.ParseSNI(hello)
	if domain == "" {
		domain = fallbackHost
	}
	if domain == "" {
		log.Warn().Msgf("[tls] skip empty domain remote_addr=%s", remote)
		return
	}

	domain = strings.ToLower(domain)

	handler, rule := findHandler(domain, isProxy)
	if handler == nil {
		log.Warn().Msgf("[tls] skip remote_addr=%s domain=%s", remote, domain)
		return
	}

	log.Debug().Msgf("[tls] open remote_addr=%s domain=%s rule=%s", remote, domain, rule)

	err = handler(src, domain, hello)

	if err != nil {
		log.Warn().Err(err).Msgf("[tls] close remote_addr=%s", remote)
	} else {
		log.Trace().Msgf("[tls] close remote_addr=%s", remote)
	}
}

type HandlerFunc func(src net.Conn, host string, hello []byte) error

type handlerRule struct {
	listen HandlerFunc
	proxy  HandlerFunc
}

func (r handlerRule) handler(isProxy bool) HandlerFunc {
	if isProxy {
		return r.proxy
	}

	return r.listen
}

var handlers = map[string]handlerRule{}
var defaultHandler handlerRule

func findHandler(host string, isProxy bool) (HandlerFunc, string) {
	if handler := handlers[host].handler(isProxy); handler != nil {
		return handler, host
	}

	rule := hosts.Resolve(host)
	if handler := handlers[rule].handler(isProxy); handler != nil {
		return handler, rule
	}

	return defaultHandler.handler(isProxy), "default"
}

// Register adds handlers for a domain or hosts rule.
func Register(name string, listen, proxy HandlerFunc) {
	handlers[name] = handlerRule{listen: listen, proxy: proxy}
}

func SetDefault(listen, proxy HandlerFunc) {
	defaultHandler = handlerRule{listen: listen, proxy: proxy}
}
