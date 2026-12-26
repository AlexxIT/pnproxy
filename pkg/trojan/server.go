package trojan

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/AlexxIT/pnproxy/pkg/xnet"
)

// Server authenticates Trojan clients and proxies TCP CONNECT requests.
type Server struct {
	auth   []byte
	dialer *net.Dialer
}

// NewServer creates a Trojan server with a required password.
// A nil dialer uses the default five-second connection timeout.
func NewServer(password string, dialer *net.Dialer) (*Server, error) {
	if password == "" {
		return nil, errors.New("trojan: empty password")
	}
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 5 * time.Second}
	}

	sum := sha256.Sum224([]byte(password))
	return &Server{
		auth:   []byte(hex.EncodeToString(sum[:])),
		dialer: dialer,
	}, nil
}

// Serve handles one Trojan connection over an already established transport.
// The caller is responsible for closing conn.
func (s *Server) Serve(conn net.Conn) error {
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	address, err := readRequest(conn, s.auth)
	if err != nil {
		return err
	}
	if err = conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}

	dst, err := s.dialer.Dial("tcp", address)
	if err != nil {
		return err
	}
	defer dst.Close()

	// Trojan CONNECT has no response header.
	xnet.Relay(dst, conn)
	return nil
}

// readRequest reads exactly the request header, leaving the payload unread.
func readRequest(r io.Reader, auth []byte) (string, error) {
	// SHA-224 hex digest, CRLF, CMD, ATYP.
	var header [60]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare(header[:56], auth) != 1 || string(header[56:58]) != "\r\n" {
		return "", errors.New("trojan: invalid authentication")
	}
	if header[58] != 1 {
		return "", errors.New("trojan: unsupported command")
	}

	var size int
	switch header[59] {
	case 1:
		size = net.IPv4len
	case 3:
		if _, err := io.ReadFull(r, header[:1]); err != nil {
			return "", err
		}
		size = int(header[0])
		if size == 0 {
			return "", errors.New("trojan: empty domain")
		}
	case 4:
		size = net.IPv6len
	default:
		return "", errors.New("trojan: unsupported address type")
	}

	// DST.ADDR, DST.PORT (network byte order), CRLF.
	var buf [255 + 4]byte
	if _, err := io.ReadFull(r, buf[:size+4]); err != nil {
		return "", err
	}
	port := int(buf[size])<<8 | int(buf[size+1])
	if port == 0 || string(buf[size+2:size+4]) != "\r\n" {
		return "", errors.New("trojan: invalid destination")
	}

	var host string
	if header[59] == 3 {
		host = string(buf[:size])
		if strings.ContainsAny(host, "\x00\r\n\t :[]") {
			return "", errors.New("trojan: invalid domain")
		}
	} else {
		host = net.IP(buf[:size]).String()
	}

	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}
