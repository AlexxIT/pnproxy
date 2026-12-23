package tls

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

func handleHTTP(handler http.Handler) handlerFunc {
	if serverTLSConfig == nil {
		return nil
	}

	config := serverTLSConfig.Clone()
	config.NextProtos = []string{"http/1.1", acme.ALPNProto}
	configureCertificateDeadline(config)

	return func(src net.Conn, _ string, hello []byte) error {
		conn, err := terminateTLS(src, hello, config)
		if err != nil {
			return errors.Join(errTLSConsumed, err)
		}
		defer conn.Close()

		if conn.ConnectionState().NegotiatedProtocol == acme.ALPNProto {
			return nil
		}

		// Keep the TLS handler alive until HTTP closes or hijacks the connection.
		ln := &httpListener{conn: conn, done: make(chan struct{})}
		srv := &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       60 * time.Second,
		}

		// Hijacked connections remain owned by the HTTP handler until it returns.
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if ln.hijacked {
					_ = ln.Close()
				}
			}()
			handler.ServeHTTP(w, r)
		})
		srv.ConnState = func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateClosed:
				_ = ln.Close()
			case http.StateHijacked:
				ln.hijacked = true
			}
		}

		err = srv.Serve(ln)
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		return errors.Join(errTLSConsumed, err)
	}
}

// httpListener exposes a single accepted connection to http.Server.
type httpListener struct {
	conn     net.Conn
	done     chan struct{}
	once     sync.Once
	accepted bool
	hijacked bool
}

func (l *httpListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}

	<-l.done
	return nil, net.ErrClosed
}

func (l *httpListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *httpListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}
