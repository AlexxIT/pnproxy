package sni

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AlexxIT/pnproxy/internal/hosts"
	"github.com/AlexxIT/pnproxy/pkg/tlshello"
	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"github.com/rs/zerolog"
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
		log.Debug().Err(err).Msgf("[tls] client hello remote_addr=%s", remote)
		return
	}

	_ = src.SetReadDeadline(time.Time{})

	domain := tlshello.ParseSNI(hello)
	if domain == "" {
		domain = fallbackHost
	}
	if domain == "" {
		log.Debug().Msgf("[tls] skip empty domain remote_addr=%s", remote)
		return
	}

	domain = strings.ToLower(domain)

	handler, rule := findHandler(domain, isProxy)
	if handler == nil {
		log.Debug().Msgf("[tls] skip remote_addr=%s domain=%s", remote, domain)
		return
	}

	log.Debug().Msgf("[tls] open remote_addr=%s domain=%s rule=%s", remote, domain, rule)

	err = handler(src, domain, hello)

	connectionLog(err).Msgf("[tls] close remote_addr=%s domain=%s", remote, domain)
}

func connectionLog(err error) *zerolog.Event {
	if err == nil {
		return log.Trace()
	}

	var clientErr *xnet.ClientError
	if errors.As(err, &clientErr) {
		return log.Debug().Err(err)
	}

	for _, target := range []error{
		io.EOF,
		net.ErrClosed,
		context.Canceled,
		syscall.ECONNRESET,
		syscall.EPIPE,
	} {
		if errors.Is(err, target) {
			return log.Debug().Err(err)
		}
	}

	return log.Warn().Err(err)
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
	return hosts.FindRule(host, defaultHandler.handler(isProxy), func(name string) (HandlerFunc, bool) {
		handler := handlers[name].handler(isProxy)
		return handler, handler != nil
	})
}

// Register adds handlers for a domain or hosts rule.
func Register(name string, listen, proxy HandlerFunc) {
	handlers[name] = handlerRule{listen: listen, proxy: proxy}
}

func SetDefault(listen, proxy HandlerFunc) {
	defaultHandler = handlerRule{listen: listen, proxy: proxy}
}
