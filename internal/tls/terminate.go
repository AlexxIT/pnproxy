package tls

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"time"
)

// replayConn replays the ClientHello consumed by the SNI router.
type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func terminateTLS(src net.Conn, hello []byte, config *tls.Config) (*tls.Conn, error) {
	// Certificate acquisition may take longer than a normal handshake.
	if getCertificate := config.GetCertificate; getCertificate != nil {
		config = config.Clone()
		config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if err := src.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
				return nil, err
			}

			cert, err := getCertificate(hello)
			if err != nil {
				return nil, err
			}
			if err = src.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return nil, err
			}
			return cert, nil
		}
	}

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
