package tunnel

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/internal/sni"

	"github.com/hashicorp/yamux"
	"github.com/rs/zerolog/log"
)

func Init() {
	var cfg struct {
		Tunnel struct {
			URL string `yaml:"url"`
		} `yaml:"tunnel"`
	}

	app.LoadConfig(&cfg)
	if cfg.Tunnel.URL == "" {
		return
	}

	u, err := url.Parse(cfg.Tunnel.URL)
	if err != nil {
		log.Error().Err(err).Send()
		return
	}

	if u.Scheme != "tls" || u.User == nil || u.User.Username() == "" {
		log.Error().Msg("[tunnel] expected tls://username:password@host")
		return
	}

	// Keep one outgoing session and reconnect after it closes.
	go func() {
		for {
			err := connect(u)
			log.Warn().Err(err).Msgf("[tunnel] disconnected from %s", u.Host)
			time.Sleep(5 * time.Second)
		}
	}()
}

func connect(u *url.URL) error {
	port := u.Port()
	if port == "" {
		port = "443"
	}

	src, err := app.NewDialer(5*time.Second).Dial("tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return err
	}
	defer src.Close()

	conn := tls.Client(src, &tls.Config{ServerName: u.Hostname(), NextProtos: []string{ALPN}})
	// Allow time for ACME certificate issuance on the public server.
	_ = conn.SetDeadline(time.Now().Add(2*time.Minute + 5*time.Second))
	if err = conn.Handshake(); err != nil {
		return err
	}

	if conn.ConnectionState().NegotiatedProtocol != ALPN {
		return errors.New("tunnel: unexpected ALPN")
	}

	_ = conn.SetDeadline(time.Time{})

	session, err := yamux.Client(conn, nil)
	if err != nil {
		return err
	}
	defer session.Close()

	password, _ := u.User.Password()

	if err = requestRegistration(session, u.User.Username(), password); err != nil {
		return err
	}

	log.Info().Msgf("[tunnel] connected to %s", u.Host)

	for {
		stream, err := session.Accept()
		if err != nil {
			return err
		}
		go sni.Handle(stream, false, "")
	}
}

func requestRegistration(session *yamux.Session, username, password string) error {
	control, err := session.Open()
	if err != nil {
		return err
	}
	defer control.Close()

	_ = control.SetDeadline(time.Now().Add(registrationTimeout))
	return json.NewEncoder(control).Encode(registration{username, password})
}
