package app

import (
	"net/url"
	"strconv"
	"strings"
	"time"
)

func ParseAction(raw string) (fields []string, params url.Values) {
	fields = strings.Fields(raw)
	params = url.Values{}
	for i := 1; i+1 < len(fields); i += 2 {
		k := fields[i]
		v := fields[i+1]
		params[k] = append(params[k], v)
	}
	return
}

func ParseProxyParam(params url.Values) {
	proxyURL, err := url.Parse(params.Get("proxy"))
	if err != nil || proxyURL.Host == "" {
		return
	}

	scheme := strings.ToLower(proxyURL.Scheme)
	if scheme != "http" && scheme != "socks5" {
		return
	}

	params.Set("host", proxyURL.Hostname())
	port := proxyURL.Port()
	if port == "" {
		if scheme == "socks5" {
			port = "1080"
		} else {
			port = "80"
		}
	}
	params.Set("port", port)
	params.Set("type", scheme)

	if proxyURL.User != nil {
		params.Set("username", proxyURL.User.Username())
		if password, ok := proxyURL.User.Password(); ok {
			params.Set("password", password)
		}
	}
}

func ParseTimeout(s string, def time.Duration) time.Duration {
	if s != "" {
		if d, err := time.ParseDuration(s); err == nil && d >= 0 {
			return d
		}
		if i, err := strconv.Atoi(s); err == nil && i > 0 {
			return time.Duration(i) * time.Second
		}
	}
	return def
}
