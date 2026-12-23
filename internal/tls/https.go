package tls

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"

	"github.com/AlexxIT/pnproxy/internal/proxy"
)

func handleHTTPSProxy(params url.Values) handlerFunc {
	username := params.Get("username")
	password := params.Get("password")
	if username == "" || password == "" {
		return nil
	}

	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))

	return handleHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(auth)) != 1 {
			w.Header().Set("Proxy-Authenticate", `Basic realm="pnproxy"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}

		// Do not forward proxy credentials to the upstream server.
		r.Header.Del("Proxy-Authorization")
		proxy.Handle(w, r)
	}))
}
