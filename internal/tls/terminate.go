package tls

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/hashicorp/yamux"
)

var serverTLSConfig *tls.Config

// errTLSConsumed prevents fallback after the TLS handshake has started.
var errTLSConsumed = errors.New("TLS connection already consumed")

// replayConn replays the ClientHello consumed by the SNI router.
type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	// TLS treats non-temporary read errors as permanent, even after a deadline reset.
	if err == yamux.ErrTimeout {
		err = os.ErrDeadlineExceeded
	}
	return n, err
}

func configureCertificateDeadline(config *tls.Config) {
	// Certificate acquisition may take longer than a normal handshake.
	if getCertificate := config.GetCertificate; getCertificate != nil {
		config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if err := hello.Conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
				return nil, err
			}

			cert, err := getCertificate(hello)
			if err != nil {
				return nil, err
			}
			if err = hello.Conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return nil, err
			}
			return cert, nil
		}
	}
}

func terminateTLS(src net.Conn, hello []byte, config *tls.Config) (*tls.Conn, error) {
	conn := tls.Server(&replayConn{
		Conn:   src,
		reader: io.MultiReader(bytes.NewReader(hello), src),
	}, config)

	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	if err := conn.Handshake(); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}

	return conn, nil
}
