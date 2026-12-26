package tls

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"github.com/rs/zerolog/log"
	"golang.org/x/net/proxy"
)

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

	connectTimeout := app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second)
	responseTimeout := app.ParseTimeout(params.Get("response_timeout"), 0)
	proxyConnectTimeout := app.ParseTimeout(params.Get("proxy_connect_timeout"), 5*time.Second)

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
			dst = xnet.NewBufferedConn(dst, reader)
		}
		_ = dst.SetDeadline(time.Time{})

		if err = exchangeHello(dst, src, hello, responseTimeout); err != nil {
			return err
		}

		hello = nil
		xnet.Relay(dst, src)
		return nil
	}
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

	connectTimeout := app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second)
	responseTimeout := app.ParseTimeout(params.Get("response_timeout"), 0)
	proxyConnectTimeout := app.ParseTimeout(params.Get("proxy_connect_timeout"), 5*time.Second)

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
		xnet.Relay(dst, src)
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
