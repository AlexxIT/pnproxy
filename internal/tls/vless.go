package tls

import (
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/vless"
)

func handleVlessProxy(params url.Values) handlerFunc {
	dialer := app.NewDialer(app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second))
	server, err := vless.NewServer(params.Get("uuid"), dialer)
	if err != nil {
		return nil
	}
	return handleTCPStream(server.Serve)
}
