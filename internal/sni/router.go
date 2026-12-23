package sni

import (
	"net"
	"sync/atomic"
	"time"

	"github.com/AlexxIT/pnproxy/internal/hosts"
	"github.com/rs/zerolog/log"
)

const defaultMaxConcurrent = 1024

var activeConnections atomic.Int32

func Handle(src net.Conn) {
	//noinspection GoUnhandledErrorResult
	defer src.Close()
	defer activeConnections.Add(-1)

	if activeConnections.Add(1) > defaultMaxConcurrent {
		return
	}

	remote := src.RemoteAddr().String()

	_ = src.SetReadDeadline(time.Now().Add(5 * time.Second))

	hello, err := readClientHello(src)
	if err != nil {
		log.Warn().Err(err).Caller().Send()
		return
	}

	_ = src.SetReadDeadline(time.Time{})

	domain := parseSNI(hello)
	if domain == "" {
		log.Warn().Msgf("[tls] skip empty domain remote_addr=%s", remote)
		return
	}

	handler, rule := findHandler(domain)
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

var handlers = map[string]HandlerFunc{}
var defaultHandler HandlerFunc

func findHandler(host string) (HandlerFunc, string) {
	if handler := handlers[host]; handler != nil {
		return handler, host
	}

	rule := hosts.Resolve(host)
	if handler := handlers[rule]; handler != nil {
		return handler, rule
	}

	return defaultHandler, "default"
}

// Register adds a handler for a domain or hosts rule.
func Register(name string, handler HandlerFunc) {
	handlers[name] = handler
}

func SetDefault(handler HandlerFunc) {
	defaultHandler = handler
}
