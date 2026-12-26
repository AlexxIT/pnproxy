package hosts

import (
	"context"
	"errors"
	"io"
	"net/url"
	"strconv"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
)

func handleHTTPGet(params url.Values) func(host string) int {
	directChecker := httpChecker{
		ReadLimit: atoi(params.Get("read_size")),
		Parallel:  atoi(params.Get("parallel")),
		Timeout:   app.ParseTimeout(params.Get("timeout"), 5*time.Second),
	}

	proxyChecker := httpChecker{
		Proxy:   params.Get("proxy"),
		Timeout: app.ParseTimeout(params.Get("proxy_timeout"), directChecker.Timeout),
	}

	sniChecker := httpChecker{
		SNI:     params.Get("sni"),
		Timeout: app.ParseTimeout(params.Get("sni_timeout"), directChecker.Timeout),
	}

	statusChecker := httpChecker{
		Proxy:   params.Get("status_proxy"),
		Timeout: app.ParseTimeout(params.Get("status_timeout"), directChecker.Timeout),
	}

	statusCodes := map[int]bool{}
	for _, s := range params["status_code"] {
		if i, _ := strconv.Atoi(s); i > 0 {
			statusCodes[i] = true
		}
	}
	if statusChecker.Proxy == "" && proxyChecker.Proxy != "" {
		statusChecker.Proxy = proxyChecker.Proxy
	}

	return func(host string) int {
		rawURL := "https://" + host

		statusCode, size, err := directChecker.check(rawURL)
		if statusCode > 0 {
			// Check if proxy status code better than direct status.
			if statusChecker.Proxy != "" && statusCodes[statusCode] {
				proxyCode, _, _ := statusChecker.check(rawURL)
				if proxyCode > 0 && !statusCodes[proxyCode] {
					return ProxyStatusOK
				}
			}

			if size >= directChecker.ReadLimit {
				return DirectOK
			} else if errors.Is(err, context.DeadlineExceeded) {
				return DirectThrottled
			} else {
				return DirectNoBody
			}
		} else if size > 0 {
			return DirectNoHTTP
		}

		if size == 0 && sniChecker.SNI != "" {
			// One second will be enought.
			_, size, err = sniChecker.check(rawURL)
			// Some sites can close connection before TLS handshake (it is good).
			if size > 0 || errors.Is(err, io.EOF) {
				return DirectSNIBlocked
			}
		}

		if size <= 0 && proxyChecker.Proxy != "" {
			statusCode, _, _ = proxyChecker.check(rawURL)
			if statusCode > 0 {
				return ProxyOK
			} else {
				return ProxyError
			}
		}

		return DirectError
	}
}

func atoi(str string) int {
	i, _ := strconv.Atoi(str)
	return i
}

const (
	DirectOK = iota + 1
	DirectNoBody
	DirectNoHTTP
	DirectThrottled
	DirectSNIBlocked
	ProxyOK
	ProxyStatusOK
	ProxyError
	DirectError
)

func statusName(status int) string {
	switch status {
	case DirectOK:
		return "direct_ok"
	case DirectNoBody:
		return "direct_no_body"
	case DirectNoHTTP:
		return "direct_no_http"
	case DirectThrottled:
		return "direct_throttled"
	case DirectSNIBlocked:
		return "direct_sni_blocked"
	case ProxyOK:
		return "proxy_ok"
	case ProxyStatusOK:
		return "proxy_status_ok"
	case ProxyError:
		return "proxy_error"
	case DirectError:
		return "direct_error"
	}
	return ""
}
