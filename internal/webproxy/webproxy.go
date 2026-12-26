package webproxy

import (
	"net"
	"net/http"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/pkg/webproxy"
	"github.com/rs/zerolog/log"
)

// Init starts the standalone WEB proxy listener when configured.
func Init() {
	var cfg struct {
		WebProxy struct {
			Listen  string `yaml:"listen"`
			Backend string `yaml:"backend"`
			Secret  string `yaml:"secret"`
		} `yaml:"webproxy"`
	}

	app.LoadConfig(&cfg)

	if cfg.WebProxy.Listen == "" {
		return
	}

	if _, _, err := net.SplitHostPort(cfg.WebProxy.Backend); err != nil {
		log.Error().Err(err).Msg("[webproxy] invalid backend")
		return
	}

	dialer := app.NewDialer(5 * time.Second)
	handler, err := webproxy.NewHandlerWithDialer(cfg.WebProxy.Backend, cfg.WebProxy.Secret, dialer)
	if err != nil {
		log.Error().Err(err).Msg("[webproxy] invalid config")
		return
	}

	go serve(cfg.WebProxy.Listen, handler)
}

func serve(address string, handler http.Handler) {
	log.Info().Msgf("[webproxy] listen=%s", address)

	srv := &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if err := app.ListenAndServe(srv); err != nil {
		log.Error().Err(err).Caller().Send()
	}
}
