// Package vless implements the basic VLESS protocol over a secure transport.
package vless

import (
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/AlexxIT/pnproxy/pkg/xnet"
)

// Server authenticates VLESS clients and proxies TCP and UDP requests.
type Server struct {
	auth   [16]byte
	dialer *net.Dialer
}

// NewServer creates a VLESS server with a required UUID.
// A nil dialer uses the default five-second connection timeout.
func NewServer(uuid string, dialer *net.Dialer) (*Server, error) {
	// Accept the canonical UUID format, with either lowercase or uppercase hex.
	if len(uuid) != 36 || uuid[8] != '-' || uuid[13] != '-' || uuid[18] != '-' || uuid[23] != '-' {
		return nil, errors.New("vless: invalid UUID")
	}

	auth, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil || len(auth) != 16 {
		return nil, errors.New("vless: invalid UUID")
	}

	if dialer == nil {
		dialer = &net.Dialer{Timeout: 5 * time.Second}
	}

	return &Server{
		auth:   [16]byte(auth),
		dialer: dialer,
	}, nil
}

// Serve handles one VLESS connection over an already established transport.
// The caller is responsible for closing conn.
func (s *Server) Serve(conn net.Conn) error {
	// Limit the time spent waiting for the request header.
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}

	network, address, err := readRequest(conn, s.auth)
	if err != nil {
		return &xnet.ClientError{Err: err}
	}

	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}

	dst, err := s.dialer.Dial(network, address)
	if err != nil {
		return err
	}
	defer dst.Close()

	// The response contains only the version and the empty addons length.
	if _, err := conn.Write([]byte{0, 0}); err != nil {
		return err
	}

	if network == "udp" {
		relayUDP(dst, conn)
	} else {
		xnet.Relay(dst, conn)
	}

	return nil
}
