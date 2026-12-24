package dns

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
)

var dohClient = newDoHClient()

func newDoHClient() *http.Client {
	dialer := app.NewDialer(30 * time.Second)
	dialer.KeepAlive = 30 * time.Second
	dialer.Resolver = &net.Resolver{}

	transport := app.NewTransport()
	transport.DialContext = dialer.DialContext

	return &http.Client{Transport: transport}
}

type dohConn struct {
	ctx      context.Context
	server   string
	deadline time.Time
	request  []byte
}

func newDoHConn(ctx context.Context, server string) *dohConn {
	return &dohConn{ctx: ctx, server: server}
}

func (d *dohConn) Read(b []byte) (n int, err error) {
	if d.request == nil {
		return 0, io.EOF
	}

	req := d.request
	d.request = nil
	res, err := d.query(req)
	if err != nil {
		return 0, err
	}

	return copy(b, res), nil
}

func (d *dohConn) Write(b []byte) (n int, err error) {
	d.request = bytes.Clone(b)
	return len(b), nil
}

func (d *dohConn) Close() error {
	return nil
}

func (d *dohConn) LocalAddr() net.Addr {
	return nil
}

func (d *dohConn) RemoteAddr() net.Addr {
	return nil
}

func (d *dohConn) SetDeadline(t time.Time) error {
	d.deadline = t
	return nil
}

func (d *dohConn) SetReadDeadline(t time.Time) error {
	return d.SetDeadline(t)
}

func (d *dohConn) SetWriteDeadline(t time.Time) error {
	return d.SetDeadline(t)
}

func (d *dohConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := d.Read(p)
	return n, nil, err
}

func (d *dohConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return d.Write(p)
}

func (d *dohConn) query(b []byte) ([]byte, error) {
	deadline := d.deadline
	if deadline.IsZero() {
		deadline = time.Now().Add(5 * time.Second)
	}

	ctx, cancel := context.WithDeadline(d.ctx, deadline)
	defer cancel()

	// https://datatracker.ietf.org/doc/html/rfc8484
	req, err := http.NewRequestWithContext(ctx, "POST", d.server, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")

	res, err := dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	// DoH responses with an HTTP error status do not contain a DNS reply.
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("doh: unexpected HTTP status: %s", res.Status)
	}

	mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/dns-message" {
		return nil, fmt.Errorf("doh: unexpected content type")
	}

	// A DNS message cannot exceed 65535 bytes (RFC 8484).
	const maxMessageSize = 65535
	body, err := io.ReadAll(io.LimitReader(res.Body, maxMessageSize+1))
	if len(body) > maxMessageSize {
		return nil, fmt.Errorf("doh: response too large")
	}
	return body, err
}
