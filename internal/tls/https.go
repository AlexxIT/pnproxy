package tls

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"

	"github.com/AlexxIT/pnproxy/internal/proxy"
)

func handleHTTPSProxy(params url.Values) handlerFunc {
	username := params.Get("username")
	password := params.Get("password")
	if username == "" && password != "" {
		return nil
	}

	auth := sha256.Sum256([]byte("Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))))

	return handleHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if username != "" {
			actual := sha256.Sum256([]byte(r.Header.Get("Proxy-Authorization")))
			if subtle.ConstantTimeCompare(actual[:], auth[:]) != 1 {
				w.Header().Set("Proxy-Authenticate", `Basic realm="pnproxy"`)
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
		}

		// Do not forward proxy credentials to the upstream server.
		r.Header.Del("Proxy-Authorization")
		proxy.Handle(w, r)
	}))
}
