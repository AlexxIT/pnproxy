package tls

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/internal/sni"
	"github.com/AlexxIT/pnproxy/pkg"
	"github.com/AlexxIT/pnproxy/pkg/byedpi"
	"github.com/rs/zerolog/log"
	"golang.org/x/net/proxy"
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

type handlerFunc = sni.HandlerFunc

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
				return handleRaw(params)
			case "bye_pass":
				return handleByePass(params)
			case "proxy_pass":
				return handleProxy(params)
			case "tcp_pass":
				return handleTCP(params)
			case "mtproxy_pass":
				return handleMTProxy(params)
			case "http_pass":
				return handleHTTPPass(params)
			case "https_proxy":
				return handleHTTPSProxy(params)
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

func handleRaw(params url.Values) handlerFunc {
	return handleRawPass(params, false)
}

func handleByePass(params url.Values) handlerFunc {
	return handleRawPass(params, true)
}

func handleRawPass(params url.Values, useByeDPI bool) handlerFunc {
	forceHost := params.Get("host")
	port := params.Get("port")
	if port == "" {
		port = "443"
	}

	connectTimeout := pkg.ParseTimeout(params.Get("connect_timeout"), 5*time.Second)
	responseTimeout := pkg.ParseTimeout(params.Get("response_timeout"), 0)

	dialer := app.NewDialer(connectTimeout)

	return func(src net.Conn, host string, hello []byte) error {
		if forceHost != "" {
			host = forceHost
		}

		dst, err := dialer.Dial("tcp", net.JoinHostPort(host, port))
		if err != nil {
			return err
		}
		//noinspection GoUnhandledErrorResult
		defer dst.Close()

		// Desynchronize only the initial ClientHello, then relay over raw TCP.
		conn := dst
		if useByeDPI {
			conn = byedpi.NewDesyncConn(dst.(*net.TCPConn))
			if conn == nil {
				return byedpi.ErrUnsupported
			}
		}

		if err = exchangeHello(conn, src, hello, responseTimeout); err != nil {
			return err
		}

		hello = nil
		ioCopy(dst, src)
		return nil
	}
}

func handleProxy(params url.Values) handlerFunc {
	if params.Has("proxy") {
		app.ParseProxyParam(params)
	}

	if !params.Has("host") || !params.Has("port") {
		return nil
	}

	switch s := params.Get("type"); s {
	case "", "http":
		return handleProxyHTTP(params)
	case "socks5", "socks5h":
		return handleProxySOCKS5(params)
	default:
		log.Warn().Msgf("[tls] unknown proxy type: %s", s)
		return nil
	}
}

func handleProxyHTTP(params url.Values) handlerFunc {
	address := net.JoinHostPort(params.Get("host"), params.Get("port"))
	connect := ""
	if params.Has("username") {
		auth := base64.StdEncoding.EncodeToString(
			[]byte(params.Get("username") + ":" + params.Get("password")),
		)
		connect = "Proxy-Authorization: Basic " + auth + "\r\n"
	}

	connectTimeout := pkg.ParseTimeout(params.Get("connect_timeout"), 5*time.Second)
	responseTimeout := pkg.ParseTimeout(params.Get("response_timeout"), 0)
	proxyConnectTimeout := pkg.ParseTimeout(params.Get("proxy_connect_timeout"), 5*time.Second)

	dialer := app.NewDialer(proxyConnectTimeout)

	return func(src net.Conn, host string, hello []byte) error {
		if strings.ContainsAny(host, "\r\n\t ") {
			return errors.New("proxy CONNECT: invalid host")
		}

		dst, err := dialer.Dial("tcp", address)
		if err != nil {
			return err
		}
		//noinspection GoUnhandledErrorResult
		defer dst.Close()

		if connectTimeout > 0 {
			_ = dst.SetDeadline(time.Now().Add(connectTimeout))
		}

		target := net.JoinHostPort(host, "443")
		if _, err = dst.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n" + connect + "\r\n")); err != nil {
			return err
		}

		reader := bufio.NewReader(dst)
		res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err != nil {
			return err
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return fmt.Errorf("proxy CONNECT: %s", res.Status)
		}

		if reader.Buffered() > 0 {
			dst = &proxyBufferedConn{Conn: dst, reader: reader}
		}
		_ = dst.SetDeadline(time.Time{})

		if err = exchangeHello(dst, src, hello, responseTimeout); err != nil {
			return err
		}

		hello = nil
		ioCopy(dst, src)
		return nil
	}
}

type proxyBufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *proxyBufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func handleProxySOCKS5(params url.Values) handlerFunc {
	address := net.JoinHostPort(params.Get("host"), params.Get("port"))

	var auth *proxy.Auth
	if params.Has("username") {
		auth = &proxy.Auth{
			User:     params.Get("username"),
			Password: params.Get("password"),
		}
	}

	connectTimeout := pkg.ParseTimeout(params.Get("connect_timeout"), 5*time.Second)
	responseTimeout := pkg.ParseTimeout(params.Get("response_timeout"), 0)
	proxyConnectTimeout := pkg.ParseTimeout(params.Get("proxy_connect_timeout"), 5*time.Second)

	forward := app.NewDialer(proxyConnectTimeout)

	dialer, err := proxy.SOCKS5("tcp", address, auth, forward)
	if err != nil {
		return nil
	}

	return func(src net.Conn, host string, hello []byte) error {
		dst, err := proxyDialWithTimeout(dialer, "tcp", net.JoinHostPort(host, "443"), connectTimeout)
		if err != nil {
			return err
		}
		//noinspection GoUnhandledErrorResult
		defer dst.Close()

		if err = exchangeHello(dst, src, hello, responseTimeout); err != nil {
			return err
		}

		hello = nil
		ioCopy(dst, src)
		return nil
	}
}

func proxyDialWithTimeout(dialer proxy.Dialer, network, address string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		return dialer.Dial(network, address)
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return dialer.(proxy.ContextDialer).DialContext(ctx, network, address)
}

func exchangeHello(dst, src net.Conn, clientHello []byte, timeout time.Duration) error {
	if timeout <= 0 {
		_, err := dst.Write(clientHello)
		return err
	}

	_ = dst.SetDeadline(time.Now().Add(timeout))

	if _, err := dst.Write(clientHello); err != nil {
		return err
	}

	serverHello := make([]byte, 4096)
	n, err := dst.Read(serverHello)
	if err != nil {
		return err
	}

	if n, err = src.Write(serverHello[:n]); err != nil {
		if n > 0 {
			return errors.Join(errTLSConsumed, err)
		}
		return err
	}

	_ = dst.SetDeadline(time.Time{})
	return nil
}

func ioCopy(dst, src net.Conn) {
	go func() {
		_, _ = io.Copy(dst, src)
		_ = dst.Close()
	}()

	_, _ = io.Copy(src, dst)
	_ = src.Close()
}
