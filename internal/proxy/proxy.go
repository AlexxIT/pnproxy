package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	ihttp "github.com/AlexxIT/pnproxy/internal/http"
	"github.com/AlexxIT/pnproxy/internal/sni"
	"github.com/rs/zerolog/log"
)

func Init() {
	var cfg struct {
		Proxy struct {
			Listen string `yaml:"listen"`
		} `yaml:"proxy"`
	}

	app.LoadConfig(&cfg)

	if cfg.Proxy.Listen != "" {
		go serve(cfg.Proxy.Listen)
	}
}

func serve(address string) {
	log.Info().Msgf("[proxy] listen=%s", address)
	srv := &http.Server{
		Addr:    address,
		Handler: http.HandlerFunc(Handle),

		// Limit the time spent waiting for request headers and idle clients.
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := app.ListenAndServe(srv); err != nil {
		log.Error().Err(err).Caller().Send()
	}
}

func Handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		src, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			log.Warn().Err(err).Caller().Send()
			return
		}
		if _, err = src.Write([]byte("HTTP/1.0 200 Connection established\r\n\r\n")); err != nil {
			_ = src.Close()
			log.Warn().Err(err).Caller().Send()
			return
		}
		if rw.Reader.Buffered() > 0 {
			src = &bufferedConn{Conn: src, reader: rw.Reader}
		}

		host, _, _ := net.SplitHostPort(r.Host)
		sni.Handle(src, true, host)
	} else {
		r.RequestURI = ""

		ihttp.Handle(w, r, true)
	}
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader.Buffered() == 0 {
		return c.Conn.Read(p)
	}
	return c.reader.Read(p)
}

// WriteTo drains buffered data before copying from the underlying connection.
func (c *bufferedConn) WriteTo(w io.Writer) (int64, error) {
	return c.reader.WriteTo(w)
}

// ReadFrom preserves the underlying connection's fast path for writes.
func (c *bufferedConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}
