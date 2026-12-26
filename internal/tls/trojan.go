package tls

import (
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/trojan"
)

func handleTrojanProxy(params url.Values) handlerFunc {
	dialer := app.NewDialer(app.ParseTimeout(params.Get("connect_timeout"), 5*time.Second))
	server, err := trojan.NewServer(params.Get("password"), dialer)
	if err != nil {
		return nil
	}
	return handleTCPStream(server.Serve)
}
